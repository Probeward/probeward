//! The core side of the Warden: when a maintenance session is queued, how long each state may
//! last, and what is written and published when a session moves. The Warden's own API is in
//! `crate::api::warden`, the administrator's in `crate::api::wardens`; the Warden process itself
//! is `crate::warden`.
//!
//! Every function that decides something about time takes `now` from its caller.

pub mod notify;
pub mod scrub;

use crate::events::{EventBus, ServerEvent};
use chrono::TimeDelta;
use probeward_engine::{NodeRef as ENode, resolve_settings};
use probeward_model::{
    CredentialId, DeviceId, INCIDENT_ROLE, IncidentId, NodeSettings, Playbook, SensorId,
    SessionHost, SessionId, SessionOutcome, SessionState, Timestamp, WardenId, WardenMode,
    WardenPolicy,
};
use probeward_store::{
    Incident, MaintenanceSession, NewMaintenanceSession, NewTimelineEntry, NodeRef, OPEN_STATES,
    SessionChange, Store, TimelineKind,
};
use serde_json::json;
use std::net::IpAddr;

/// A queued session nobody claimed within this long expires.
pub const CLAIM_WITHIN: TimeDelta = TimeDelta::minutes(10);
/// An investigation must finish this long after its claim, or it fails.
pub const INVESTIGATE_FOR: TimeDelta = TimeDelta::minutes(15);
/// A proposal nobody approved or rejected within this long expires.
pub const DECIDE_WITHIN: TimeDelta = TimeDelta::hours(24);
/// An approved action must be claimed within this long of its approval, or it expires.
pub const EXECUTE_CLAIM_WITHIN: TimeDelta = TimeDelta::minutes(10);
/// An approved action must finish this long after its claim, or it fails.
pub const EXECUTE_FOR: TimeDelta = TimeDelta::minutes(5);
/// At most this many sessions are created for one device within [`DEVICE_WINDOW`]: a flapping
/// service must not keep a Warden busy, nor be restarted again and again.
pub const MAX_SESSIONS_PER_DEVICE: i64 = 3;
pub const DEVICE_WINDOW: TimeDelta = TimeDelta::hours(1);
/// At most this many sessions wait for one Warden; beyond it new incidents get none.
pub const MAX_WAITING_PER_WARDEN: i64 = 10;
/// How long a Warden waits between claims when nothing waits for it.
pub const POLL_SECS: u32 = 15;
/// How long a recovery check waits for the sensor's next poll.
pub const RECOVERY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// How often the sweep looks for sessions past their deadline and incidents whose start delay
/// is over.
pub const SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

// Deciding whether to queue ------------------------------------------------------------------------

/// Why no session was queued for an incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The effective mode is off.
    Off,
    /// Every Warden is switched off.
    SwitchedOff,
    /// The sensor's probe has no Warden.
    NoWarden,
    /// The probe's Warden is disabled.
    WardenDisabled,
    /// A session for the device is under way or waits.
    DeviceBusy,
    /// Too many sessions for the device in the last hour.
    DeviceLimit,
    /// Too many sessions wait for the Warden.
    Backlog,
}

impl Skip {
    /// Whether the sensor's timeline says so. The first four are how things are set up and
    /// would only fill the timeline; the last three are a Warden that would have worked and
    /// did not, which a person reading the incident should know.
    pub fn recorded(self) -> bool {
        matches!(self, Skip::DeviceBusy | Skip::DeviceLimit | Skip::Backlog)
    }

    pub fn reason(self) -> String {
        match self {
            Skip::Off => "the Warden policy is off".into(),
            Skip::SwitchedOff => "every Warden is switched off".into(),
            Skip::NoWarden => "the probe has no Warden".into(),
            Skip::WardenDisabled => "the probe's Warden is disabled".into(),
            Skip::DeviceBusy => "a Warden session for this device is already under way".into(),
            Skip::DeviceLimit => format!(
                "{MAX_SESSIONS_PER_DEVICE} Warden sessions were already created for this device \
                 in the last hour"
            ),
            Skip::Backlog => {
                format!("{MAX_WAITING_PER_WARDEN} sessions already wait for the probe's Warden")
            }
        }
    }
}

/// What [`decide`] looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub mode: WardenMode,
    pub switched_on: bool,
    /// The probe's Warden and whether it is enabled.
    pub warden: Option<(WardenId, bool)>,
    pub device_busy: bool,
    pub created_for_device_last_hour: i64,
    pub waiting_for_warden: i64,
}

/// Whether the setup lets a session be queued at all, and for which Warden: the policy, the
/// switch and the probe's Warden. The limits are left to [`decide`].
pub fn setup(f: &Facts) -> Result<WardenId, Skip> {
    if f.mode == WardenMode::Off {
        return Err(Skip::Off);
    }
    if !f.switched_on {
        return Err(Skip::SwitchedOff);
    }
    let Some((warden, enabled)) = f.warden else {
        return Err(Skip::NoWarden);
    };
    if !enabled {
        return Err(Skip::WardenDisabled);
    }
    Ok(warden)
}

/// Whether to queue a session, and for which Warden.
pub fn decide(f: &Facts) -> Result<WardenId, Skip> {
    let warden = setup(f)?;
    if f.device_busy {
        return Err(Skip::DeviceBusy);
    }
    if f.created_for_device_last_hour >= MAX_SESSIONS_PER_DEVICE {
        return Err(Skip::DeviceLimit);
    }
    if f.waiting_for_warden >= MAX_WAITING_PER_WARDEN {
        return Err(Skip::Backlog);
    }
    Ok(warden)
}

/// When the core decides on a session for an incident that opened at `opened_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// The policy's start delay is over (or zero): decide now.
    Now,
    /// Wait until then; if the incident closes first, no session is queued.
    At(Timestamp),
}

/// When to decide on a session under `policy` for an incident that opened at `opened_at`.
pub fn start(policy: &WardenPolicy, opened_at: Timestamp, now: Timestamp) -> Start {
    let due = opened_at + TimeDelta::seconds(i64::from(policy.start_delay_secs));
    if due <= now {
        Start::Now
    } else {
        Start::At(due)
    }
}

/// A start delay in words, for the timeline.
pub fn delay_words(secs: u32) -> String {
    let (n, unit) = if secs > 0 && secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else if secs > 0 && secs.is_multiple_of(60) {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// The mode a session runs in: without a playbook nothing can be proposed or run, so propose
/// and fix fall back to report.
pub fn effective_mode(policy: &WardenPolicy, playbook_found: bool) -> WardenMode {
    match policy.mode {
        WardenMode::Propose | WardenMode::Fix if !playbook_found => WardenMode::Report,
        m => m,
    }
}

/// The effective settings of a node.
async fn effective(
    store: &Store,
    node: NodeRef,
    now: Timestamp,
) -> probeward_store::Result<probeward_engine::EffectiveSettings> {
    let mut path = store.tree().path_to_root(node).await?;
    path.reverse();
    let pairs: Vec<(ENode, &NodeSettings)> = path
        .iter()
        .map(|p| (crate::api::tree::engine_ref(p.node), &p.settings))
        .collect();
    Ok(resolve_settings(&pairs, now))
}

/// The policy in force for a sensor.
pub async fn policy_for(
    store: &Store,
    sensor: SensorId,
    now: Timestamp,
) -> probeward_store::Result<Option<WardenPolicy>> {
    Ok(effective(store, NodeRef::Sensor(sensor), now)
        .await?
        .warden
        .value)
}

/// One host of the session: where it is polled, the SSH credential the session may use there
/// and the host key a sensor recorded. `node` is where the credential is resolved: the
/// incident's sensor for its own device, the device itself for the playbook's other hosts.
async fn host(
    store: &Store,
    role: &str,
    device: DeviceId,
    node: NodeRef,
    now: Timestamp,
) -> probeward_store::Result<Option<SessionHost>> {
    let d = match store.tree().device(device).await {
        Ok(d) => d,
        // A playbook can name a device deleted since; the session goes ahead without it.
        Err(probeward_store::Error::NotFound { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    let wanted: Option<CredentialId> = effective(store, node, now).await?.ssh_credential.value;
    let sessions = store.maintenance_sessions();
    let credential = match wanted {
        Some(c) => sessions
            .releasable_on(&[c], d.address)
            .await?
            .contains(&c)
            .then_some(c),
        None => None,
    };
    let (host_key, port) = match sessions.host_key_of(device).await? {
        Some((k, p)) => (Some(k), p),
        None => (None, None),
    };
    Ok(Some(SessionHost {
        role: role.to_owned(),
        device,
        name: d.name,
        address: polled_at(d.address),
        ssh_port: port.unwrap_or(22),
        credential,
        host_key,
    }))
}

fn polled_at(a: IpAddr) -> String {
    a.to_string()
}

/// What a session for `inc` would be about: its sensor, its device and the policy in force,
/// or `None` when it gets no session whatever the facts. Probe incidents and simulated
/// incidents get none: there is no host to look at, or nothing really failed.
async fn eligible(
    store: &Store,
    inc: &Incident,
    now: Timestamp,
) -> probeward_store::Result<Option<(SensorId, DeviceId, WardenPolicy)>> {
    let (Some(sensor), Some(device)) = (inc.sensor_id, inc.device_id) else {
        return Ok(None);
    };
    if inc.simulated || !inc.is_open() {
        return Ok(None);
    }
    match policy_for(store, sensor, now).await? {
        Some(policy) if policy.mode != WardenMode::Off => Ok(Some((sensor, device, policy))),
        _ => Ok(None),
    }
}

/// What [`decide`] needs to know about `inc` at `now`.
async fn facts(
    store: &Store,
    inc: &Incident,
    device: DeviceId,
    policy: &WardenPolicy,
    now: Timestamp,
) -> probeward_store::Result<Facts> {
    let sessions = store.maintenance_sessions();
    let warden = store.wardens().for_probe(inc.probe_id).await?;
    Ok(Facts {
        mode: policy.mode,
        switched_on: store.settings().wardens_enabled().await?,
        warden: warden.as_ref().map(|w| (w.id, w.enabled)),
        device_busy: sessions.open_for_device(device).await?,
        created_for_device_last_hour: sessions
            .created_for_device_since(device, now - DEVICE_WINDOW)
            .await?,
        waiting_for_warden: match &warden {
            Some(w) => sessions.waiting_for_warden(w.id).await?,
            None => 0,
        },
    })
}

/// A newly opened incident: queue its session, if everything allows it, or hold it back until
/// the policy's start delay is over. A held-back incident is only remembered when the setup
/// would let it have a session; the limits are checked when it is queued.
pub async fn incident_opened(
    store: &Store,
    events: &EventBus,
    inc: &Incident,
    now: Timestamp,
) -> probeward_store::Result<Option<MaintenanceSession>> {
    let Some((sensor, device, policy)) = eligible(store, inc, now).await? else {
        return Ok(None);
    };
    if let Start::At(due) = start(&policy, inc.opened_at, now) {
        if setup(&facts(store, inc, device, &policy, now).await?).is_ok() {
            store
                .maintenance_sessions()
                .defer(inc.id, due, policy.start_delay_secs)
                .await?;
        }
        return Ok(None);
    }
    queue(store, events, inc, sensor, device, &policy, now).await
}

/// Queue the sessions of every held-back incident whose start delay is over at `now`, deciding
/// on each as if it had just opened. The policy is read again: what holds now is what counts.
/// One incident that cannot be queued does not hold up the others.
pub async fn start_deferred(
    store: &Store,
    events: &EventBus,
    now: Timestamp,
) -> probeward_store::Result<Vec<MaintenanceSession>> {
    let mut queued = Vec::new();
    for id in store.maintenance_sessions().take_due_deferrals(now).await? {
        match start_one(store, events, id, now).await {
            Ok(Some(s)) => queued.push(s),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, incident = %id, "could not queue a delayed Warden session");
            }
        }
    }
    Ok(queued)
}

async fn start_one(
    store: &Store,
    events: &EventBus,
    id: IncidentId,
    now: Timestamp,
) -> probeward_store::Result<Option<MaintenanceSession>> {
    let inc = match store.incidents().get(id).await {
        Ok(i) => i,
        Err(probeward_store::Error::NotFound { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some((sensor, device, policy)) = eligible(store, &inc, now).await? else {
        return Ok(None);
    };
    queue(store, events, &inc, sensor, device, &policy, now).await
}

/// Queue a session for `inc` now, if the setup and the limits allow it. Skips for a busy
/// device, the device limit and a full queue are written to the sensor's timeline. Deadlines
/// count from `now`.
async fn queue(
    store: &Store,
    events: &EventBus,
    inc: &Incident,
    sensor: SensorId,
    device: DeviceId,
    policy: &WardenPolicy,
    now: Timestamp,
) -> probeward_store::Result<Option<MaintenanceSession>> {
    let facts = facts(store, inc, device, policy, now).await?;
    let warden = match decide(&facts) {
        Ok(w) => w,
        Err(skip) => {
            if skip.recorded() {
                let mut e = NewTimelineEntry::new(
                    now,
                    TimelineKind::Warden,
                    format!("No Warden session: {}", skip.reason()),
                );
                e.sensor_id = Some(sensor);
                e.incident_id = Some(inc.id);
                e.detail = json!({"skipped": skip.reason()});
                store.timeline().append(&[e]).await?;
            }
            return Ok(None);
        }
    };
    let stored = match policy.playbook {
        Some(id) => store.playbooks().find(id).await?,
        None => None,
    };
    let mode = effective_mode(policy, stored.is_some());
    let playbook: Option<Playbook> = stored.as_ref().map(|p| p.playbook.clone());
    let mut hosts = Vec::new();
    if let Some(h) = host(store, INCIDENT_ROLE, device, NodeRef::Sensor(sensor), now).await? {
        hosts.push(h);
    }
    for ph in playbook.iter().flat_map(|p| &p.hosts) {
        if let Some(h) = host(store, &ph.role, ph.device, NodeRef::Device(ph.device), now).await? {
            hosts.push(h);
        }
    }
    let s = store
        .maintenance_sessions()
        .create(&NewMaintenanceSession {
            id: SessionId::new(),
            incident_id: inc.id,
            sensor_id: sensor,
            device_id: device,
            probe_id: inc.probe_id,
            warden_id: warden,
            mode,
            harness: policy.harness,
            playbook_id: stored.as_ref().map(|p| p.id),
            playbook,
            hosts,
            created_at: now,
            deadline_at: now + CLAIM_WITHIN,
        })
        .await?;
    publish(events, &s);
    Ok(Some(s))
}

// Moving sessions ----------------------------------------------------------------------------------

pub fn publish(events: &EventBus, s: &MaintenanceSession) {
    events.publish(ServerEvent::MaintenanceSessionChanged {
        session_id: s.id.0,
        incident_id: s.incident_id.0,
        sensor_id: s.sensor_id.0,
        state: s.state.as_str().into(),
    });
}

fn outcome_words(o: SessionOutcome) -> &'static str {
    match o {
        SessionOutcome::Reported => "a report",
        SessionOutcome::Proposed => "a proposal",
        SessionOutcome::Fixed => "fixed, the incident closed",
        SessionOutcome::NotFixed => "an action ran, the incident is still open",
    }
}

/// The timeline line for a session that just moved to its current state, if it gets one: when
/// it starts, proposes, finishes, fails or expires.
pub fn timeline_summary(s: &MaintenanceSession) -> Option<String> {
    let reason = s.reason.as_deref().unwrap_or("no reason given");
    Some(match s.state {
        SessionState::Running => format!("Warden started investigating ({})", s.mode.as_str()),
        SessionState::Executing => format!(
            "Warden started the approved action `{}`",
            s.proposal.as_ref().map_or("", |p| p.action.as_str())
        ),
        SessionState::AwaitingApproval => format!(
            "Warden proposes the action `{}` and waits for approval",
            s.proposal.as_ref().map_or("", |p| p.action.as_str())
        ),
        SessionState::Finished => format!(
            "Warden finished: {}",
            s.outcome.map_or("done", outcome_words)
        ),
        SessionState::Failed => format!("Warden session failed: {reason}"),
        SessionState::Expired => format!("Warden session expired: {reason}"),
        SessionState::Queued
        | SessionState::Approved
        | SessionState::Cancelled
        | SessionState::Rejected => return None,
    })
}

/// Write the timeline entry and publish the event for a session that just moved.
pub async fn moved(
    store: &Store,
    events: &EventBus,
    s: &MaintenanceSession,
    now: Timestamp,
) -> probeward_store::Result<()> {
    if let Some(summary) = timeline_summary(s) {
        let mut e = NewTimelineEntry::new(now, TimelineKind::Warden, summary);
        e.sensor_id = Some(s.sensor_id);
        e.incident_id = Some(s.incident_id);
        e.detail = json!({
            "session_id": s.id,
            "state": s.state.as_str(),
            "mode": s.mode.as_str(),
            "outcome": s.outcome.map(|o| o.as_str()),
        });
        store.timeline().append(&[e]).await?;
    }
    publish(events, s);
    Ok(())
}

/// Move a session if it is still in one of `from`, then record the move. `None` when someone
/// else moved it first.
pub async fn transition(
    store: &Store,
    events: &EventBus,
    id: SessionId,
    from: &[SessionState],
    ch: &SessionChange,
    now: Timestamp,
) -> probeward_store::Result<Option<MaintenanceSession>> {
    let moved_to = store
        .maintenance_sessions()
        .transition(id, from, ch)
        .await?;
    if let Some(s) = &moved_to {
        moved(store, events, s, now).await?;
    }
    Ok(moved_to)
}

/// A change that ends a session.
pub fn ending(state: SessionState, reason: &str, now: Timestamp) -> SessionChange {
    SessionChange {
        state: Some(state),
        finished_at: Some(now),
        reason: Some(reason.to_owned()),
        ..Default::default()
    }
}

/// What a session past its deadline becomes, and why.
pub fn overdue(s: &MaintenanceSession) -> Option<(SessionState, String)> {
    Some(match s.state {
        SessionState::Queued => (
            SessionState::Expired,
            format!(
                "no Warden claimed it within {} minutes",
                CLAIM_WITHIN.num_minutes()
            ),
        ),
        SessionState::Running => (
            SessionState::Failed,
            format!(
                "the investigation did not finish within {} minutes",
                INVESTIGATE_FOR.num_minutes()
            ),
        ),
        SessionState::AwaitingApproval => (
            SessionState::Expired,
            format!(
                "nobody approved or rejected the proposal within {} hours",
                DECIDE_WITHIN.num_hours()
            ),
        ),
        SessionState::Approved => (
            SessionState::Expired,
            format!(
                "no Warden took up the approved action within {} minutes",
                EXECUTE_CLAIM_WITHIN.num_minutes()
            ),
        ),
        SessionState::Executing => (
            SessionState::Failed,
            format!(
                "the action did not finish within {} minutes",
                EXECUTE_FOR.num_minutes()
            ),
        ),
        _ => return None,
    })
}

/// End every session past its deadline at `now`. Returns how many were ended.
pub async fn sweep(
    store: &Store,
    events: &EventBus,
    now: Timestamp,
) -> probeward_store::Result<usize> {
    Ok(sweep_sessions(store, events, now).await?.len())
}

/// [`sweep`], and send each ended session's notification.
pub async fn sweep_and_notify(
    state: &crate::state::AppState,
    now: Timestamp,
) -> probeward_store::Result<usize> {
    let ended = sweep_sessions(&state.store, &state.events, now).await?;
    if !ended.is_empty() {
        let public = public_url(state).await;
        for s in &ended {
            notify::send(&state.store, s, &public, now).await;
        }
    }
    Ok(ended.len())
}

/// The base URL people reach, for links in notifications: the one set in the settings, else the
/// configured one.
pub async fn public_url(state: &crate::state::AppState) -> String {
    match state.store.settings().public_url().await {
        Ok(Some(u)) if !u.trim().is_empty() => u,
        _ => state.config.public_url.clone(),
    }
}

/// End every session past its deadline at `now`, and return them as they ended.
async fn sweep_sessions(
    store: &Store,
    events: &EventBus,
    now: Timestamp,
) -> probeward_store::Result<Vec<MaintenanceSession>> {
    let mut ended = Vec::new();
    for s in store.maintenance_sessions().due(now).await? {
        let Some((state, reason)) = overdue(&s) else {
            continue;
        };
        if let Some(moved) = transition(
            store,
            events,
            s.id,
            &[s.state],
            &ending(state, &reason, now),
            now,
        )
        .await?
        {
            ended.push(moved);
        }
    }
    Ok(ended)
}

/// Every [`SWEEP_EVERY`] until stopped: queue the sessions whose start delay is over, then end
/// the sessions past their deadline.
pub async fn run_sweeper(
    state: crate::state::AppState,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(SWEEP_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        if let Err(e) = start_deferred(&state.store, &state.events, state.now()).await {
            tracing::warn!(error = %e, "starting delayed Warden sessions failed");
        }
        if let Err(e) = sweep_and_notify(&state, state.now()).await {
            tracing::warn!(error = %e, "Warden session sweep failed");
        }
    }
}

/// The incident closed: a session that has not started has nothing left to do, and a proposal
/// or an approved action no longer has an incident to fix.
pub async fn incident_closed(
    store: &Store,
    events: &EventBus,
    incident: IncidentId,
    now: Timestamp,
) -> probeward_store::Result<()> {
    if let Some(delay) = store.maintenance_sessions().take_deferral(incident).await? {
        let inc = store.incidents().get(incident).await?;
        let reason = format!(
            "the incident closed before the Warden delay of {} was over",
            delay_words(delay)
        );
        let mut e = NewTimelineEntry::new(
            now,
            TimelineKind::Warden,
            format!("No Warden session: {reason}"),
        );
        e.sensor_id = inc.sensor_id;
        e.incident_id = Some(incident);
        e.detail = json!({"skipped": reason});
        store.timeline().append(&[e]).await?;
    }
    let open = store
        .maintenance_sessions()
        .for_incident(incident, OPEN_STATES)
        .await?;
    for s in open {
        let (state, reason) = match s.state {
            SessionState::Queued => (
                SessionState::Cancelled,
                "the incident recovered by itself before a Warden started",
            ),
            SessionState::AwaitingApproval => (
                SessionState::Expired,
                "the incident closed before anyone decided on the proposal",
            ),
            SessionState::Approved => (
                SessionState::Cancelled,
                "the incident closed before the approved action was carried out",
            ),
            // A Warden at work finishes and reports; it learns from its recovery check.
            _ => continue,
        };
        transition(
            store,
            events,
            s.id,
            &[s.state],
            &ending(state, reason, now),
            now,
        )
        .await?;
    }
    Ok(())
}

/// Turn every Warden on or off. Off ends every session that has not ended: queued ones and
/// approved actions are not handed out, proposals cannot be approved, and a Warden at work is
/// told to stop by its next call.
pub async fn switch(
    store: &Store,
    events: &EventBus,
    on: bool,
    now: Timestamp,
) -> probeward_store::Result<usize> {
    store.settings().set_wardens_enabled(on, now).await?;
    if on {
        return Ok(0);
    }
    let mut n = 0;
    for s in store
        .maintenance_sessions()
        .in_states(OPEN_STATES, None)
        .await?
    {
        let ch = ending(
            SessionState::Cancelled,
            "every Warden was switched off",
            now,
        );
        if transition(store, events, s.id, &[s.state], &ch, now)
            .await?
            .is_some()
        {
            n += 1;
        }
    }
    Ok(n)
}

/// End the open sessions of a Warden that was disabled or deleted.
pub async fn stop_warden(
    store: &Store,
    events: &EventBus,
    warden: WardenId,
    reason: &str,
    now: Timestamp,
) -> probeward_store::Result<usize> {
    let mut n = 0;
    for s in store
        .maintenance_sessions()
        .in_states(OPEN_STATES, Some(warden))
        .await?
    {
        let ch = ending(SessionState::Cancelled, reason, now);
        if transition(store, events, s.id, &[s.state], &ch, now)
            .await?
            .is_some()
        {
            n += 1;
        }
    }
    Ok(n)
}

/// Whether the Warden must stop working on `s`: it ended, or its deadline passed.
pub fn must_stop(s: &MaintenanceSession, now: Timestamp) -> bool {
    s.state.is_terminal() || s.deadline_at <= now
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            mode: WardenMode::Report,
            switched_on: true,
            warden: Some((WardenId(uuid::Uuid::from_u128(1)), true)),
            device_busy: false,
            created_for_device_last_hour: 0,
            waiting_for_warden: 0,
        }
    }

    #[test]
    fn every_condition_must_hold_and_the_last_three_are_recorded() {
        assert!(decide(&facts()).is_ok());
        type Change = fn(&mut Facts);
        let cases: [(Change, Skip); 7] = [
            (|f| f.mode = WardenMode::Off, Skip::Off),
            (|f| f.switched_on = false, Skip::SwitchedOff),
            (|f| f.warden = None, Skip::NoWarden),
            (
                |f| f.warden = Some((WardenId(uuid::Uuid::from_u128(1)), false)),
                Skip::WardenDisabled,
            ),
            (|f| f.device_busy = true, Skip::DeviceBusy),
            (
                |f| f.created_for_device_last_hour = MAX_SESSIONS_PER_DEVICE,
                Skip::DeviceLimit,
            ),
            (
                |f| f.waiting_for_warden = MAX_WAITING_PER_WARDEN,
                Skip::Backlog,
            ),
        ];
        for (change, want) in cases {
            let mut f = facts();
            change(&mut f);
            assert_eq!(decide(&f), Err(want));
            assert_eq!(
                want.recorded(),
                matches!(want, Skip::DeviceBusy | Skip::DeviceLimit | Skip::Backlog)
            );
        }
        let mut f = facts();
        f.created_for_device_last_hour = MAX_SESSIONS_PER_DEVICE - 1;
        f.waiting_for_warden = MAX_WAITING_PER_WARDEN - 1;
        assert!(decide(&f).is_ok());
    }

    #[test]
    fn the_setup_ignores_the_limits_that_decide_applies() {
        let mut f = facts();
        f.device_busy = true;
        f.created_for_device_last_hour = MAX_SESSIONS_PER_DEVICE;
        f.waiting_for_warden = MAX_WAITING_PER_WARDEN;
        assert!(setup(&f).is_ok());
        assert_eq!(decide(&f), Err(Skip::DeviceBusy));
        f.warden = None;
        assert_eq!(setup(&f), Err(Skip::NoWarden));
        let mut f = facts();
        f.switched_on = false;
        assert_eq!(setup(&f), Err(Skip::SwitchedOff));
        f.mode = WardenMode::Off;
        assert_eq!(setup(&f), Err(Skip::Off));
    }

    fn policy(start_delay_secs: u32) -> WardenPolicy {
        WardenPolicy {
            mode: WardenMode::Report,
            playbook: None,
            harness: None,
            start_delay_secs,
        }
    }

    #[test]
    fn a_session_starts_once_the_incident_has_been_open_for_the_delay() {
        let opened = chrono::DateTime::parse_from_rfc3339("2026-12-05T02:00:00Z")
            .map(|t| t.to_utc())
            .unwrap_or_default();
        let five = policy(300);
        assert_eq!(
            start(&five, opened, opened),
            Start::At(opened + TimeDelta::minutes(5))
        );
        assert_eq!(
            start(&five, opened, opened + TimeDelta::seconds(299)),
            Start::At(opened + TimeDelta::minutes(5))
        );
        assert_eq!(
            start(&five, opened, opened + TimeDelta::minutes(5)),
            Start::Now
        );
        assert_eq!(
            start(&five, opened, opened + TimeDelta::hours(2)),
            Start::Now
        );
        // No delay keeps the old behaviour: at once.
        assert_eq!(start(&policy(0), opened, opened), Start::Now);
        let day = policy(WardenPolicy::MAX_START_DELAY_SECS);
        assert_eq!(
            start(&day, opened, opened),
            Start::At(opened + TimeDelta::days(1))
        );
    }

    #[test]
    fn a_policy_without_a_delay_waits_five_minutes() -> Result<(), serde_json::Error> {
        let p: WardenPolicy = serde_json::from_value(json!({"mode": "report"}))?;
        assert_eq!(p.start_delay_secs, 300);
        let p: WardenPolicy =
            serde_json::from_value(json!({"mode": "report", "start_delay_secs": 0}))?;
        assert_eq!(p.start_delay_secs, 0);
        assert_eq!(serde_json::to_value(&p)?["start_delay_secs"], 0);
        Ok(())
    }

    #[test]
    fn delays_read_in_the_largest_whole_unit() {
        for (secs, want) in [
            (0, "0 seconds"),
            (1, "1 second"),
            (90, "90 seconds"),
            (60, "1 minute"),
            (300, "5 minutes"),
            (3600, "1 hour"),
            (5400, "90 minutes"),
            (86_400, "24 hours"),
        ] {
            assert_eq!(delay_words(secs), want);
        }
    }

    #[test]
    fn without_a_playbook_propose_and_fix_only_report() {
        for (mode, found, want) in [
            (WardenMode::Fix, false, WardenMode::Report),
            (WardenMode::Propose, false, WardenMode::Report),
            (WardenMode::Fix, true, WardenMode::Fix),
            (WardenMode::Propose, true, WardenMode::Propose),
            (WardenMode::Report, true, WardenMode::Report),
        ] {
            let p = WardenPolicy {
                mode,
                playbook: None,
                harness: None,
                start_delay_secs: 0,
            };
            assert_eq!(effective_mode(&p, found), want);
        }
    }
}
