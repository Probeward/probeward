//! The engine: a synchronous, deterministic state machine.

mod anomalies;
mod calendars;

use crate::config::{
    ConfigError, DependencyKind, DeviceConfig, EngineConfig, GroupConfig, GroupParent, ProbeConfig,
    SensorConfig, effective_dependencies, validate_config,
};
use crate::derived::{self, Evaluation, Reading, SourceState, UnreadableSource};
use crate::inherit::clamp_timeout_ms;
use crate::schedule::{CATCH_UP_WINDOW_MS, add_ms, duration_ms, next_slot_after, poll_offset_ms};
use crate::state::{
    DeviceChanges, EngineState, PauseState, ProbeState, STATE_VERSION, ScheduledDelivery,
    SensorState, SettleState, SimulationState,
};
use crate::types::*;
use probeward_model::{
    BandState, ChannelKey, ChannelValue, DerivedSpec, DestinationId, DeviceId, EventId,
    FailureKind, Freshness, GroupId, Health, IncidentId, Limits, NotifyRule, Pause, PollOutcome,
    ProbeId, ScheduleId, SensorId, Timestamp, UserId, evaluate_limits,
};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use uuid::Uuid;

/// A sensor whose last completed poll is older than this many intervals (plus its timeout) is
/// shown as `Unknown` with reason `Stale`. Polls normally always complete, because a poll that
/// overruns its deadline counts as a failed poll; staleness therefore means polls are not
/// getting to run at all (for example a device's concurrency limit is starving them).
pub const STALE_AFTER_INTERVALS: i64 = 3;

/// A failing dependency explains a failure only if it last had a good poll no earlier than this
/// before the failure began. A dependency that never answers (a router whose management address
/// drops pings while traffic still flows) or one that has been down for days then cannot silence
/// what is behind it for ever.
pub const CAUSE_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// How many state changes per device are kept for the "recent state changes" of a payload.
pub const RECENT_CHANGES_PER_DEVICE: usize = 10;

/// Why the engine could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineError {
    InvalidConfig(Vec<ConfigError>),
    UnsupportedStateVersion { found: u32, supported: u32 },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::InvalidConfig(errs) => {
                let s: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
                write!(f, "invalid configuration: {}", s.join("; "))
            }
            EngineError::UnsupportedStateVersion { found, supported } => write!(
                f,
                "engine state version {found} is not supported (expected {supported})"
            ),
        }
    }
}

impl std::error::Error for EngineError {}

/// A read-only view of one sensor's current state.
#[derive(Clone, Debug, PartialEq)]
pub struct SensorView {
    pub id: SensorId,
    pub status: SensorStatus,
    pub last_good: Option<GoodSample>,
    pub last_result: Option<LastResult>,
    /// What is currently wrong, if anything: the failure or the limit crossed.
    pub trigger: Option<Trigger>,
    pub consecutive_failures: u32,
    pub open_incident: Option<Incident>,
    pub missed_intervals: u64,
    /// The next slot on the sensor's regular grid.
    pub next_due: Timestamp,
    pub offset_ms: u64,
    pub polling: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Sensor(SensorId),
    Probe(ProbeId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WakeKind {
    Due(SensorId),
    Extra(SensorId),
    Deadline(SensorId, PollId),
    Repeat(Owner, IncidentId),
    PauseExpiry(SensorId),
    Stale(SensorId),
    /// A schedule or maintenance window changes state.
    Calendar(calendars::CalKey),
    /// Repeats for destinations that were told late, on their own cadence.
    ScheduledRepeat(SensorId, IncidentId, ScheduleId),
    /// The same for a probe incident.
    ProbeScheduledRepeat(ProbeId, IncidentId, ScheduleId),
    /// A device's settling time ends.
    SettleEnd(DeviceId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wake {
    at: Timestamp,
    seq: u64,
    kind: WakeKind,
}

impl Ord for Wake {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}
impl PartialOrd for Wake {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug)]
struct Running {
    poll: PollId,
    started: Timestamp,
    deadline: Timestamp,
    reason: PollReason,
}

struct SensorRt {
    cfg: SensorConfig,
    probe: ProbeId,
    deps: Vec<(SensorId, DependencyKind)>,
    interval_ms: i64,
    timeout_ms: i64,
    offset_ms: i64,
    next_due: Timestamp,
    extra: Option<(Timestamp, PollReason)>,
    running: Option<Running>,
    queued: Option<PollReason>,
    stale_check: Option<Timestamp>,
    /// Push sensors only: where the silence is measured from. The last report, or when the
    /// sensor was installed, resumed or its probe reconnected, whichever is later. Not
    /// persisted: after a restart a sender gets a full window to report.
    push_anchor: Timestamp,
    /// When the engine started the last poll that completed. Not persisted: after a restart a
    /// dependency simply counts as not yet verified.
    last_poll_started: Option<Timestamp>,
    /// Derived sensors only: the parameters and the class of every source at the last
    /// evaluation. Not persisted: after a restart the sensor evaluates once.
    last_eval: Option<(DerivedSpec, Vec<SourceState>)>,
    st: SensorState,
}

struct DeviceRt {
    cfg: DeviceConfig,
    running: u32,
    queue: VecDeque<SensorId>,
}

/// A probe that is not connected and has no incident was lost during a maintenance window
/// covering it: its incident opens when the window ends, if it is still away then.
struct ProbeRt {
    cfg: ProbeConfig,
    connected: bool,
    incident: Option<Incident>,
    scheduled: Vec<ScheduledDelivery>,
}

enum DepVerdict {
    Blocked(SensorId),
    Unverified(Vec<SensorId>),
    Clear,
}

/// The engine. See the crate documentation for the rules it implements.
pub struct Engine {
    now: Timestamp,
    probes: BTreeMap<ProbeId, ProbeRt>,
    groups: HashMap<GroupId, GroupConfig>,
    devices: HashMap<DeviceId, DeviceRt>,
    device_order: Vec<DeviceId>,
    sensors: HashMap<SensorId, SensorRt>,
    sensor_order: Vec<SensorId>,
    dependents: HashMap<SensorId, Vec<SensorId>>,
    heap: BinaryHeap<Reverse<Wake>>,
    seq: u64,
    next_id: u64,
    next_poll: u64,
    recent: HashMap<DeviceId, VecDeque<StateChangeSummary>>,
    touched: Vec<(SensorId, SensorStatus)>,
    reeval: VecDeque<SensorId>,
    /// Which derived sensors read each sensor.
    derived_of: HashMap<SensorId, Vec<SensorId>>,
    /// Derived sensors with a source that was touched since they were last looked at.
    derived_dirty: BTreeSet<SensorId>,
    cal: calendars::CalendarRt,
    /// Devices that hold back new incidents after a recovery or a restart.
    settling: BTreeMap<DeviceId, SettleState>,
    /// The usual range of each watched channel for the current slot. Not persisted: the runtime
    /// sends it again after a restart.
    bands: HashMap<(SensorId, ChannelKey), BandState>,
}

fn health_trigger(
    outcome: &PollOutcome,
    limits: &BTreeMap<probeward_model::ChannelKey, Limits>,
) -> (Option<Health>, Option<Trigger>) {
    match outcome {
        PollOutcome::Failed { kind, message } => (
            None,
            Some(Trigger::Failure {
                kind: *kind,
                message: message.clone(),
            }),
        ),
        PollOutcome::Ok {
            channels,
            verdict,
            message,
            ..
        } => {
            let mut worst = Health::Up;
            let mut trigger = None;
            for ChannelValue { key, value } in channels {
                let (Some(v), Some(l)) = (value, limits.get(key)) else {
                    continue;
                };
                let h = evaluate_limits(*v, l);
                if h > worst {
                    worst = h;
                    let (bound, limit) = breached_bound(*v, l, h);
                    trigger = Some(Trigger::Limit {
                        channel: key.clone(),
                        value: *v,
                        bound,
                        limit,
                        health: h,
                    });
                }
            }
            if let Some(vd) = verdict
                && *vd > worst
            {
                worst = *vd;
                trigger = Some(Trigger::Verdict {
                    health: *vd,
                    message: message.clone(),
                });
            }
            (Some(worst), trigger)
        }
    }
}

fn breached_bound(v: f64, l: &Limits, h: Health) -> (LimitBound, f64) {
    let pick = |max: Option<f64>, min: Option<f64>, bmax, bmin| match (max, min) {
        (Some(m), _) if v > m => (bmax, m),
        (_, Some(m)) => (bmin, m),
        (Some(m), None) => (bmax, m),
        (None, None) => (bmax, f64::NAN),
    };
    match h {
        Health::Down => pick(
            l.error_max,
            l.error_min,
            LimitBound::ErrorMax,
            LimitBound::ErrorMin,
        ),
        _ => pick(
            l.warn_max,
            l.warn_min,
            LimitBound::WarnMax,
            LimitBound::WarnMin,
        ),
    }
}

fn dedup_destinations<'a>(rules: impl Iterator<Item = &'a NotifyRule>) -> Vec<DestinationId> {
    let mut out: Vec<DestinationId> = Vec::new();
    for r in rules {
        if !out.contains(&r.destination) {
            out.push(r.destination);
        }
    }
    out
}

/// Drop from an open incident the destinations that its owner's current notify rules no longer
/// name, so a rule changed while the incident is open stops the repeats and the recovery there.
/// A destination added meanwhile is not told; it hears about the next incident.
fn prune_destinations(
    inc: &mut Incident,
    scheduled: &mut Vec<ScheduledDelivery>,
    rules: &[NotifyRule],
) {
    let severity = inc.severity;
    inc.destinations.retain(|d| {
        rules
            .iter()
            .any(|r| r.destination == *d && (severity == Severity::Down || r.on_warning))
    });
    let (id, kept) = (inc.id, &inc.destinations);
    scheduled.retain(|sd| sd.incident != id || kept.contains(&sd.destination));
}

fn pause_active(p: &Pause, now: Timestamp) -> bool {
    p.until.is_none_or(|u| u > now)
}

impl Engine {
    /// Build an engine from a configuration and, after a restart, the last snapshot.
    ///
    /// Returns the effects of construction: closing incidents of sensors that no longer exist,
    /// ending pauses that expired during the downtime, and the first polls that are already
    /// due. Restoring never re-pages an incident that is already open.
    pub fn new(
        config: EngineConfig,
        restored: Option<EngineState>,
        now: Timestamp,
    ) -> Result<(Engine, Vec<Effect>), EngineError> {
        validate_config(&config).map_err(EngineError::InvalidConfig)?;
        let mut e = Engine {
            now,
            probes: BTreeMap::new(),
            groups: HashMap::new(),
            devices: HashMap::new(),
            device_order: Vec::new(),
            sensors: HashMap::new(),
            sensor_order: Vec::new(),
            dependents: HashMap::new(),
            heap: BinaryHeap::new(),
            seq: 0,
            next_id: 0,
            next_poll: 0,
            recent: HashMap::new(),
            touched: Vec::new(),
            reeval: VecDeque::new(),
            derived_of: HashMap::new(),
            derived_dirty: BTreeSet::new(),
            cal: calendars::CalendarRt::default(),
            settling: BTreeMap::new(),
            bands: HashMap::new(),
        };
        let mut restored_sensors = HashMap::new();
        let mut restored_probes = HashMap::new();
        if let Some(state) = restored {
            if state.version != STATE_VERSION {
                return Err(EngineError::UnsupportedStateVersion {
                    found: state.version,
                    supported: STATE_VERSION,
                });
            }
            e.next_id = state.next_id;
            e.next_poll = state.next_poll;
            for dc in state.recent_changes {
                e.recent.insert(dc.device, dc.changes.into_iter().collect());
            }
            for s in state.sensors {
                restored_sensors.insert(s.id, s);
            }
            for p in state.probes {
                restored_probes.insert(p.id, p);
            }
            // The wake runs at once when settling ended during the downtime, which opens the
            // incidents that were held.
            for st in state.settling {
                e.push_wake(st.until, WakeKind::SettleEnd(st.device));
                e.settling.insert(st.device, st);
            }
        }
        let mut out = Vec::new();
        e.install(now, config, restored_sensors, restored_probes, &mut out);
        e.run_timers(now, &mut out);
        e.flush(now, &mut out);
        e.evaluate_derived_sources(now, &mut out);
        Ok((e, out))
    }

    /// Apply a new configuration at runtime. State of sensors that still exist is kept; removed
    /// sensors' state is dropped and their open incidents are closed without a recovery page.
    /// An invalid configuration (including a dependency cycle) is rejected and nothing changes.
    pub fn apply_config(
        &mut self,
        now: Timestamp,
        config: EngineConfig,
    ) -> Result<Vec<Effect>, Vec<ConfigError>> {
        validate_config(&config)?;
        self.advance(now);
        let mut out = Vec::new();
        self.install(now, config, HashMap::new(), HashMap::new(), &mut out);
        self.run_timers(now, &mut out);
        self.flush(now, &mut out);
        self.evaluate_derived_sources(now, &mut out);
        Ok(out)
    }

    /// Feed one input. Timers due at or before `now` run after the input.
    pub fn handle(&mut self, now: Timestamp, input: Input) -> Vec<Effect> {
        self.advance(now);
        let mut out = Vec::new();
        self.calendar_catch_up(now, &mut out);
        match input {
            Input::Tick => {}
            Input::PollFinished {
                sensor,
                poll,
                started,
                finished,
                outcome,
            } => self.poll_finished(now, sensor, poll, started, finished, outcome, &mut out),
            Input::ReplayedSample {
                sensor,
                started,
                finished,
                outcome,
            } => self.replayed(sensor, started, finished, outcome, &mut out),
            Input::Pushed {
                sensor,
                at,
                outcome,
            } => self.pushed(now, sensor, at, outcome, &mut out),
            Input::ScanNow { sensor, by } => self.scan_now(now, sensor, by, &mut out),
            Input::Acknowledge { target, by, note } => {
                self.acknowledge(now, target, by, note, &mut out)
            }
            Input::SimulateError { sensor, by } => self.simulate(now, sensor, by, &mut out),
            Input::ClearSimulation { sensor, by } => {
                self.clear_simulation(now, sensor, by, &mut out)
            }
            Input::ProbeDisconnected { probe } => self.on_probe_disconnected(now, probe, &mut out),
            Input::ProbeConnected { probe } => self.on_probe_connected(now, probe, &mut out),
            Input::PollAbandoned { sensor, poll } => self.abandon_poll(now, sensor, poll, &mut out),
            Input::Bands { bands, .. } => self.set_bands(now, bands, &mut out),
        }
        self.flush(now, &mut out);
        self.run_timers(now, &mut out);
        self.flush(now, &mut out);
        self.evaluate_derived_sources(now, &mut out);
        out
    }

    /// When the engine next needs [`Input::Tick`] (or any input). `None` only when there are no
    /// sensors and no open incidents with repeats. It may occasionally return a time at which
    /// nothing turns out to be due; a tick then does nothing.
    pub fn next_wakeup(&self) -> Option<Timestamp> {
        self.heap.peek().map(|Reverse(w)| w.at)
    }

    /// A serialisable snapshot of the engine's state.
    pub fn snapshot(&self) -> EngineState {
        let sensors = self
            .sensor_order
            .iter()
            .filter_map(|id| self.sensors.get(id))
            .map(|s| {
                let mut st = s.st.clone();
                st.next_due = Some(s.next_due);
                st.interval_ms = s.interval_ms;
                st
            })
            .collect();
        let probes = self
            .probes
            .values()
            .map(|p| ProbeState {
                id: p.cfg.id,
                connected: p.connected,
                incident: p.incident.clone(),
                scheduled: p.scheduled.clone(),
            })
            .collect();
        let recent_changes = self
            .device_order
            .iter()
            .filter_map(|d| {
                self.recent.get(d).map(|c| DeviceChanges {
                    device: *d,
                    changes: c.iter().cloned().collect(),
                })
            })
            .collect();
        EngineState {
            version: STATE_VERSION,
            taken_at: self.now,
            next_id: self.next_id,
            next_poll: self.next_poll,
            sensors,
            probes,
            recent_changes,
            settling: self.settling.values().cloned().collect(),
        }
    }

    // ----- read accessors -------------------------------------------------------------

    pub fn sensor(&self, id: SensorId) -> Option<SensorView> {
        let s = self.sensors.get(&id)?;
        Some(SensorView {
            id,
            status: self.status(s),
            last_good: s.st.last_good.clone(),
            last_result: s.st.last_result.clone(),
            trigger: s.st.trigger.clone(),
            consecutive_failures: s.st.fail_streak,
            open_incident: s.st.incident.clone(),
            missed_intervals: s.st.missed,
            next_due: s.next_due,
            offset_ms: u64::try_from(s.offset_ms).unwrap_or(0),
            polling: s.running.is_some(),
        })
    }

    pub fn sensor_status(&self, id: SensorId) -> Option<SensorStatus> {
        self.sensors.get(&id).map(|s| self.status(s))
    }

    /// Every open incident, probe incidents first, then sensors in configuration order.
    pub fn open_incidents(&self) -> Vec<&Incident> {
        let mut v: Vec<&Incident> = self
            .probes
            .values()
            .filter_map(|p| p.incident.as_ref())
            .collect();
        v.extend(
            self.sensor_order
                .iter()
                .filter_map(|id| self.sensors.get(id))
                .filter_map(|s| s.st.incident.as_ref()),
        );
        v
    }

    pub fn incident(&self, id: IncidentId) -> Option<&Incident> {
        self.open_incidents().into_iter().find(|i| i.id == id)
    }

    pub fn probe_connected(&self, id: ProbeId) -> Option<bool> {
        self.probes.get(&id).map(|p| p.connected)
    }

    /// Recent state changes of a device, oldest first.
    pub fn recent_changes(&self, device: DeviceId) -> Vec<StateChangeSummary> {
        self.recent
            .get(&device)
            .map(|c| c.iter().cloned().collect())
            .unwrap_or_default()
    }

    // ----- internals: bookkeeping ---------------------------------------------------

    fn advance(&mut self, now: Timestamp) {
        if now > self.now {
            self.now = now;
        }
    }

    fn push_wake(&mut self, at: Timestamp, kind: WakeKind) {
        self.seq += 1;
        self.heap.push(Reverse(Wake {
            at,
            seq: self.seq,
            kind,
        }));
    }

    /// Deterministic, time-ordered identifiers: the 48-bit millisecond timestamp of `now`
    /// followed by a counter that survives restarts in the snapshot.
    fn new_uuid(&mut self, now: Timestamp) -> Uuid {
        self.next_id += 1;
        let mut bytes = [0u8; 10];
        bytes[0] = 0x50;
        bytes[1] = 0x57;
        bytes[2..10].copy_from_slice(&self.next_id.to_be_bytes());
        let ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
        uuid::Builder::from_unix_timestamp_millis(ms, &bytes).into_uuid()
    }

    fn status(&self, s: &SensorRt) -> SensorStatus {
        SensorStatus {
            health: s.st.health,
            freshness: s.st.freshness,
            unknown_reason: s.st.unknown_reason,
            failing: s.st.last_failed || s.st.health == Some(Health::Down),
            handling: Handling {
                acknowledged: s
                    .st
                    .incident
                    .as_ref()
                    .is_some_and(|i| i.acknowledged.is_some()),
                paused: s.st.paused.is_some(),
                suppressed_by: s.st.suppressed_by,
                awaiting_dependency: s.st.awaiting,
                simulated: s.st.simulation.is_some(),
                maintenance: s.st.maintenance.clone().map(Box::new),
                outside_schedule: s.st.outside_schedule.clone().map(Box::new),
            },
        }
    }

    /// Remember a sensor's status before changing it, so [`Self::flush`] can report the change.
    fn touch(&mut self, id: SensorId) {
        if let Some(readers) = self.derived_of.get(&id) {
            self.derived_dirty.extend(readers.iter().copied());
        }
        if self.touched.iter().any(|(t, _)| *t == id) {
            return;
        }
        if let Some(s) = self.sensors.get(&id) {
            let st = self.status(s);
            self.touched.push((id, st));
        }
    }

    /// Emit a state change for every touched sensor whose status differs.
    fn flush(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        let touched = std::mem::take(&mut self.touched);
        for (id, before) in touched {
            let Some(s) = self.sensors.get(&id) else {
                continue;
            };
            let after = self.status(s);
            if after == before {
                continue;
            }
            let device = s.cfg.device;
            let simulated = before.handling.simulated || after.handling.simulated;
            let summary = StateChangeSummary {
                at: now,
                sensor: id,
                sensor_name: s.cfg.name.clone(),
                before: before.clone(),
                after: after.clone(),
            };
            let ring = self.recent.entry(device).or_default();
            ring.push_back(summary);
            while ring.len() > RECENT_CHANGES_PER_DEVICE {
                ring.pop_front();
            }
            out.push(Effect::SensorStateChanged {
                sensor: id,
                device,
                at: now,
                before: before.clone(),
                after: after.clone(),
                simulated,
            });
            out.push(Effect::Timeline(TimelineEntry {
                at: now,
                sensor: Some(id),
                device: Some(device),
                probe: None,
                incident: None,
                simulated,
                kind: TimelineKind::StateChanged { before, after },
            }));
        }
    }

    fn timeline(&self, now: Timestamp, sensor: SensorId, kind: TimelineKind) -> Effect {
        let s = self.sensors.get(&sensor);
        Effect::Timeline(TimelineEntry {
            at: now,
            sensor: Some(sensor),
            device: s.map(|s| s.cfg.device),
            probe: s.map(|s| s.probe),
            incident: s.and_then(|s| s.st.incident.as_ref().map(|i| i.id)),
            simulated: s.is_some_and(|s| s.st.simulation.is_some()),
            kind,
        })
    }

    /// A push sensor's reports arrive at the core whatever its probe does, so it never waits
    /// on its probe's connection.
    fn probe_ok(&self, s: &SensorRt) -> bool {
        Self::never_polled(s) || self.probes.get(&s.probe).is_some_and(|p| p.connected)
    }

    /// Not paused (by hand, by its monitoring schedule or by a window that stops polling) and
    /// its probe is reporting: results count towards its state.
    fn active(&self, s: &SensorRt) -> bool {
        !Self::halted(s) && self.probe_ok(s)
    }

    /// A push sensor is never polled: its senders report on their own schedule.
    fn can_poll(&self, s: &SensorRt) -> bool {
        self.active(s) && !Self::never_polled(s)
    }

    /// A push sensor's results arrive from outside and a derived sensor's are computed here:
    /// neither is polled, neither runs on a probe, and neither waits on its probe's connection.
    fn never_polled(s: &SensorRt) -> bool {
        s.cfg.push.is_some() || s.cfg.derived.is_some()
    }

    // ----- configuration ------------------------------------------------------------

    fn install(
        &mut self,
        now: Timestamp,
        mut config: EngineConfig,
        mut restored_sensors: HashMap<SensorId, SensorState>,
        mut restored_probes: HashMap<ProbeId, ProbeState>,
        out: &mut Vec<Effect>,
    ) {
        self.install_calendars(
            now,
            std::mem::take(&mut config.schedules),
            std::mem::take(&mut config.windows),
        );

        // Probes.
        let mut probes = BTreeMap::new();
        for pc in config.probes {
            let rt = match self.probes.remove(&pc.id) {
                Some(mut rt) => {
                    rt.cfg = pc;
                    rt
                }
                None => match restored_probes.remove(&pc.id) {
                    Some(ps) => {
                        if let Some(inc) = &ps.incident
                            && let Some(at) = inc.next_repeat
                        {
                            let at = at.max(now);
                            self.push_wake(at, WakeKind::Repeat(Owner::Probe(pc.id), inc.id));
                        }
                        let mut incident = ps.incident;
                        if let Some(i) = incident.as_mut()
                            && let Some(at) = i.next_repeat
                        {
                            i.next_repeat = Some(at.max(now));
                        }
                        let current = incident.as_ref().map(|i| i.id);
                        let mut scheduled = ps.scheduled;
                        scheduled.retain(|d| Some(d.incident) == current);
                        ProbeRt {
                            cfg: pc,
                            connected: ps.connected,
                            incident,
                            scheduled,
                        }
                    }
                    None => ProbeRt {
                        cfg: pc,
                        connected: true,
                        incident: None,
                        scheduled: Vec::new(),
                    },
                },
            };
            probes.insert(rt.cfg.id, rt);
        }
        let removed_probes = std::mem::replace(&mut self.probes, probes);
        let mut leftover_probes: Vec<ProbeState> = restored_probes.into_values().collect();
        leftover_probes.sort_by_key(|p| p.id);
        let leftover_probes = leftover_probes.into_iter().map(|p| (p.id, p.incident));
        for (id, incident) in removed_probes
            .into_iter()
            .map(|(id, rt)| (id, rt.incident))
            .chain(leftover_probes)
        {
            if let Some(inc) = incident {
                out.push(Effect::IncidentClosed {
                    incident: inc.id,
                    at: now,
                    reason: CloseReason::ProbeRemoved,
                });
            }
            out.push(Effect::Timeline(TimelineEntry {
                at: now,
                sensor: None,
                device: None,
                probe: Some(id),
                incident: None,
                simulated: false,
                kind: TimelineKind::ProbeRemoved,
            }));
        }

        self.groups = config.groups.into_iter().map(|g| (g.id, g)).collect();

        // Devices: keep queues; running counts are recomputed below.
        let mut devices = HashMap::new();
        self.device_order = config.devices.iter().map(|d| d.id).collect();
        for dc in config.devices {
            let queue = self
                .devices
                .remove(&dc.id)
                .map(|d| d.queue)
                .unwrap_or_default();
            devices.insert(
                dc.id,
                DeviceRt {
                    cfg: dc,
                    running: 0,
                    queue,
                },
            );
        }
        self.devices = devices;
        self.recent.retain(|d, _| self.devices.contains_key(d));

        // Sensors.
        let mut sensors = HashMap::new();
        let mut fresh: HashSet<SensorId> = HashSet::new();
        self.sensor_order = config.sensors.iter().map(|s| s.id).collect();
        for sc in config.sensors {
            let Some(dev) = self.devices.get(&sc.device) else {
                continue;
            };
            let probe = dev.cfg.probe;
            let deps = effective_dependencies(&sc, &dev.cfg);
            let interval_ms = duration_ms(sc.interval).max(1);
            let (timeout_ms, _) = clamp_timeout_ms(
                u64::try_from(duration_ms(sc.timeout)).unwrap_or(0),
                u64::try_from(interval_ms).unwrap_or(1),
            );
            let timeout_ms = i64::try_from(timeout_ms).unwrap_or(interval_ms / 2);
            let offset_ms = i64::try_from(poll_offset_ms(
                sc.id,
                u64::try_from(interval_ms).unwrap_or(1),
            ))
            .unwrap_or(0);
            let id = sc.id;
            let rt = match self.sensors.remove(&id) {
                Some(mut rt) => {
                    if rt.cfg.device != sc.device {
                        // Moved to another device: forget polls counted against the old one.
                        if let Some(r) = rt.running.take() {
                            out.push(Effect::CancelPoll {
                                sensor: id,
                                poll: r.poll,
                            });
                        }
                        rt.queued = None;
                    }
                    let regrid = rt.interval_ms != interval_ms;
                    rt.cfg = sc;
                    rt.probe = probe;
                    rt.deps = deps;
                    rt.interval_ms = interval_ms;
                    rt.timeout_ms = timeout_ms;
                    rt.offset_ms = offset_ms;
                    if regrid {
                        rt.next_due = next_slot_after(now, offset_ms, interval_ms);
                        let at = rt.next_due;
                        sensors.insert(id, rt);
                        self.push_wake(at, WakeKind::Due(id));
                        continue;
                    }
                    rt
                }
                None => {
                    let mut st = restored_sensors
                        .remove(&id)
                        .unwrap_or_else(|| SensorState::new(id));
                    st.awaiting = None;
                    if st.last_up.is_none()
                        && let Some(g) = &st.last_good
                        && g.health != Health::Down
                    {
                        // A snapshot from before the cause window was kept: the last good
                        // sample is the best record of when the sensor last answered.
                        st.last_up = Some(g.started);
                    }
                    let keep_slot = st.interval_ms == interval_ms
                        && st.next_due.is_some_and(|d| d > now)
                        && st.last_result.is_some();
                    let next_due = match st.next_due {
                        Some(d) if keep_slot => d,
                        _ => now,
                    };
                    if let Some(inc) = st.incident.as_mut()
                        && let Some(at) = inc.next_repeat
                    {
                        // A repeat that fell due during downtime is sent once, now.
                        inc.next_repeat = Some(at.max(now));
                    }
                    let rt = SensorRt {
                        cfg: sc,
                        probe,
                        deps,
                        interval_ms,
                        timeout_ms,
                        offset_ms,
                        next_due,
                        extra: None,
                        running: None,
                        queued: None,
                        stale_check: None,
                        push_anchor: now,
                        last_poll_started: None,
                        last_eval: None,
                        st,
                    };
                    if !keep_slot {
                        fresh.insert(id);
                    }
                    rt
                }
            };
            sensors.insert(id, rt);
        }
        // Sensors restored or kept: (re)arm their timers. Pushing duplicates is harmless,
        // because a wake is honoured only if it still matches the sensor's state.
        let removed = std::mem::replace(&mut self.sensors, sensors);
        let mut removed: Vec<(SensorId, SensorRt)> = removed.into_iter().collect();
        removed.sort_by_key(|(id, _)| *id);
        for (id, mut rt) in removed {
            let anomalies = std::mem::take(&mut rt.st.anomalies);
            self.anomalies_removed(now, id, Some(rt.cfg.device), Some(rt.probe), anomalies, out);
            if let Some(r) = rt.running {
                out.push(Effect::CancelPoll {
                    sensor: id,
                    poll: r.poll,
                });
            }
            self.sensor_removed(now, id, rt.cfg.device, rt.probe, rt.st.incident, out);
        }
        let mut leftovers: Vec<SensorState> = restored_sensors.into_values().collect();
        leftovers.sort_by_key(|s| s.id);
        for st in leftovers {
            self.anomalies_removed(now, st.id, None, None, st.anomalies, out);
            if let Some(inc) = st.incident {
                let (device, probe) = match inc.subject {
                    IncidentSubject::Sensor { device, probe, .. } => (Some(device), Some(probe)),
                    IncidentSubject::Probe { probe } => (None, Some(probe)),
                };
                out.push(Effect::IncidentClosed {
                    incident: inc.id,
                    at: now,
                    reason: CloseReason::SensorRemoved,
                });
                out.push(Effect::Timeline(TimelineEntry {
                    at: now,
                    sensor: Some(st.id),
                    device,
                    probe,
                    incident: Some(inc.id),
                    simulated: false,
                    kind: TimelineKind::SensorRemoved,
                }));
            }
        }

        // Dependents index, in configuration order.
        self.dependents.clear();
        for id in self.sensor_order.clone() {
            let deps: Vec<SensorId> = self
                .sensors
                .get(&id)
                .map(|s| s.deps.iter().map(|(d, _)| *d).collect())
                .unwrap_or_default();
            for d in deps {
                self.dependents.entry(d).or_default().push(id);
            }
        }

        self.derived_of.clear();
        for id in self.sensor_order.clone() {
            let Some(spec) = self.sensors.get(&id).and_then(|s| s.cfg.derived.as_ref()) else {
                continue;
            };
            for src in spec.sources() {
                self.derived_of.entry(src).or_default().push(id);
            }
            // A new sensor, a changed one and one restored after a restart evaluate once; an
            // unchanged one finds nothing different and does nothing.
            self.derived_dirty.insert(id);
        }
        self.derived_dirty.retain(|d| self.sensors.contains_key(d));

        self.index_coverage();

        for s in self.sensors.values_mut() {
            if let Some(inc) = s.st.incident.as_mut() {
                prune_destinations(inc, &mut s.st.scheduled, &s.cfg.notify);
            }
        }
        for p in self.probes.values_mut() {
            if let Some(inc) = p.incident.as_mut() {
                prune_destinations(inc, &mut p.scheduled, &p.cfg.notify);
            }
        }

        // Timers.
        for id in self.sensor_order.clone() {
            let fresh_one = fresh.contains(&id);
            let Some(s) = self.sensors.get_mut(&id) else {
                continue;
            };
            let mut wakes = Vec::new();
            if fresh_one {
                wakes.extend(Self::first_poll_plan(s, now));
            } else {
                wakes.push((s.next_due, WakeKind::Due(id)));
            }
            if let Some(inc) = &s.st.incident
                && let Some(at) = inc.next_repeat
            {
                wakes.push((at, WakeKind::Repeat(Owner::Sensor(id), inc.id)));
            }
            if let Some(PauseState { until: Some(u), .. }) = &s.st.paused {
                wakes.push((*u, WakeKind::PauseExpiry(id)));
            }
            for (at, k) in wakes {
                self.push_wake(at, k);
            }
            self.arm_stale(id);
        }

        // Running counts and queues.
        for d in self.devices.values_mut() {
            d.running = 0;
        }
        for s in self.sensors.values() {
            if s.running.is_some()
                && let Some(d) = self.devices.get_mut(&s.cfg.device)
            {
                d.running += 1;
            }
        }
        for did in self.device_order.clone() {
            let Some(d) = self.devices.get_mut(&did) else {
                continue;
            };
            let sensors = &self.sensors;
            let mut seen = HashSet::new();
            d.queue.retain(|sid| {
                seen.insert(*sid)
                    && sensors
                        .get(sid)
                        .is_some_and(|s| s.queued.is_some() && s.cfg.device == did)
            });
            self.drain_queue(now, did, out);
        }

        // Pauses, then dependency decisions under the new graph.
        for id in self.sensor_order.clone() {
            self.sync_anomaly_settings(now, id, out);
            self.sync_pause(now, id, out);
        }
        self.sync_all_calendars(now, out);
        for id in self.sensor_order.clone() {
            if let Some(s) = self.sensors.get(&id)
                && (s.st.fail_streak > 0 || s.st.suppressed_by.is_some())
            {
                self.reeval.push_back(id);
            }
        }
        self.process_reeval(now, out);
    }

    /// Plan the first poll of an overdue or new sensor: its next regular slot if that is close,
    /// otherwise a catch-up poll spread over [`CATCH_UP_WINDOW_MS`] by the sensor's offset.
    fn first_poll_plan(s: &mut SensorRt, now: Timestamp) -> Vec<(Timestamp, WakeKind)> {
        let id = s.cfg.id;
        let slot = next_slot_after(add_ms(now, -1), s.offset_ms, s.interval_ms);
        s.next_due = slot;
        let mut v = vec![(slot, WakeKind::Due(id))];
        let window = s.interval_ms.clamp(1, CATCH_UP_WINDOW_MS);
        if (slot - now).num_milliseconds() > window {
            let at = add_ms(now, s.offset_ms % window);
            s.extra = Some((at, PollReason::CatchUp));
            v.push((at, WakeKind::Extra(id)));
        }
        v
    }

    fn sensor_removed(
        &mut self,
        now: Timestamp,
        id: SensorId,
        device: DeviceId,
        probe: ProbeId,
        incident: Option<Incident>,
        out: &mut Vec<Effect>,
    ) {
        let inc_id = incident.as_ref().map(|i| i.id);
        if let Some(i) = incident {
            out.push(Effect::IncidentClosed {
                incident: i.id,
                at: now,
                reason: CloseReason::SensorRemoved,
            });
        }
        out.push(Effect::Timeline(TimelineEntry {
            at: now,
            sensor: Some(id),
            device: Some(device),
            probe: Some(probe),
            incident: inc_id,
            simulated: false,
            kind: TimelineKind::SensorRemoved,
        }));
    }

    // ----- timers ----------------------------------------------------------------------

    fn run_timers(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        while let Some(Reverse(w)) = self.heap.peek().copied() {
            if w.at > now {
                break;
            }
            self.heap.pop();
            match w.kind {
                WakeKind::Due(id) => self.on_due(now, id, w.at, out),
                WakeKind::Extra(id) => self.on_extra(now, id, w.at, out),
                WakeKind::Deadline(id, poll) => self.on_deadline(now, id, poll, out),
                WakeKind::Repeat(owner, inc) => self.on_repeat(now, owner, inc, w.at, out),
                WakeKind::PauseExpiry(id) => {
                    let matches = self
                        .sensors
                        .get(&id)
                        .and_then(|s| s.st.paused.as_ref())
                        .is_some_and(|p| p.until == Some(w.at));
                    if matches {
                        self.sync_pause(now, id, out);
                    }
                }
                WakeKind::Stale(id) => self.on_stale(now, id, w.at, out),
                WakeKind::Calendar(key) => self.on_calendar(now, key, w.at, out),
                WakeKind::ScheduledRepeat(id, inc, sched) => {
                    self.on_scheduled_repeat(now, id, inc, sched, w.at, out)
                }
                WakeKind::ProbeScheduledRepeat(id, inc, sched) => {
                    self.on_probe_scheduled_repeat(now, id, inc, sched, w.at, out)
                }
                WakeKind::SettleEnd(device) => self.on_settle_end(now, device, w.at, out),
            }
            self.flush(now, out);
        }
    }

    fn on_due(&mut self, now: Timestamp, id: SensorId, at: Timestamp, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        if s.next_due != at {
            return;
        }
        let mut next = add_ms(at, s.interval_ms);
        let mut lagged = 0u64;
        if next <= now {
            // The runtime fell behind by more than an interval: those slots are gone.
            lagged = u64::try_from((now - at).num_milliseconds() / s.interval_ms).unwrap_or(0);
            next = next_slot_after(now, s.offset_ms, s.interval_ms);
        }
        s.next_due = next;
        self.push_wake(next, WakeKind::Due(id));
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if s.cfg.derived.is_some() {
            if self.active(s) {
                self.evaluate_derived(now, id, out);
            }
            return;
        }
        if !self.can_poll(s) {
            return;
        }
        let busy_regular = matches!(s.running, Some(r) if r.reason == PollReason::Regular)
            || s.queued == Some(PollReason::Regular);
        let busy = s.running.is_some() || s.queued.is_some();
        if (busy_regular || lagged > 0)
            && let Some(s) = self.sensors.get_mut(&id)
        {
            s.st.missed += u64::from(busy_regular) + lagged;
            out.push(Effect::IntervalMissed {
                sensor: id,
                slot: at,
                total: s.st.missed,
            });
        }
        if busy {
            // An extra poll (scan now, verification, catch-up) covers this slot.
            return;
        }
        self.request_poll(now, id, PollReason::Regular, out);
    }

    fn on_extra(&mut self, now: Timestamp, id: SensorId, at: Timestamp, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        let Some((when, reason)) = s.extra else {
            return;
        };
        if when != at {
            return;
        }
        s.extra = None;
        self.request_poll(now, id, reason, out);
    }

    fn on_deadline(&mut self, now: Timestamp, id: SensorId, poll: PollId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let Some(r) = s.running else { return };
        if r.poll != poll {
            return;
        }
        let secs = s.timeout_ms as f64 / 1000.0;
        let outcome = PollOutcome::failed(
            FailureKind::Timeout,
            format!("no result within the {secs} s timeout"),
        );
        self.complete_poll(now, id, r, r.started, r.deadline, outcome, out);
    }

    fn on_repeat(
        &mut self,
        now: Timestamp,
        owner: Owner,
        inc_id: IncidentId,
        at: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        let (interval_ms, hold) = match owner {
            Owner::Sensor(id) => {
                let Some(s) = self.sensors.get(&id) else {
                    return;
                };
                let hold = Self::halted(s)
                    || Self::quiet(s)
                    || !self.probe_ok(s)
                    || s.st.suppressed_by.is_some();
                (duration_ms(s.cfg.repeat_interval), hold)
            }
            Owner::Probe(id) => {
                let Some(p) = self.probes.get(&id) else {
                    return;
                };
                (
                    duration_ms(p.cfg.repeat_interval),
                    self.probe_quiet(id).is_some(),
                )
            }
        };
        let inc = match owner {
            Owner::Sensor(id) => self
                .sensors
                .get_mut(&id)
                .and_then(|s| s.st.incident.as_mut()),
            Owner::Probe(id) => self.probes.get_mut(&id).and_then(|p| p.incident.as_mut()),
        };
        let Some(inc) = inc else { return };
        if inc.id != inc_id || inc.next_repeat != Some(at) || inc.acknowledged.is_some() {
            return;
        }
        if interval_ms <= 0 {
            inc.next_repeat = None;
            return;
        }
        let mut next = add_ms(at, interval_ms);
        if next <= now {
            next = add_ms(now, interval_ms);
        }
        inc.next_repeat = Some(next);
        let snapshot = inc.clone();
        self.push_wake(next, WakeKind::Repeat(owner, inc_id));
        if hold {
            // Paused, outside its schedule, in maintenance, probe not reporting or
            // suppressed: no repeat now, keep the cadence.
            return;
        }
        let to = self.recipients(&snapshot, EventKind::Repeated);
        if to.is_empty() && !snapshot.destinations.is_empty() {
            // Every destination is outside its notification schedule.
            return;
        }
        let inc = match owner {
            Owner::Sensor(id) => self
                .sensors
                .get_mut(&id)
                .and_then(|s| s.st.incident.as_mut()),
            Owner::Probe(id) => self.probes.get_mut(&id).and_then(|p| p.incident.as_mut()),
        };
        let Some(inc) = inc else { return };
        inc.repeats_sent += 1;
        let n = inc.repeats_sent;
        let snapshot = inc.clone();
        out.push(Effect::IncidentRepeated {
            incident: inc_id,
            at: now,
            repeat_number: n,
        });
        self.notify_to(now, &snapshot, EventKind::Repeated, to, false, None, out);
    }

    /// When a sensor becomes silent. A polled sensor is stale [`STALE_AFTER_INTERVALS`] intervals
    /// plus its timeout after its last result; a push sensor one interval plus its grace after
    /// its last report.
    fn stale_due(s: &SensorRt) -> Option<Timestamp> {
        if s.cfg.derived.is_some() {
            // Evaluated here on its own interval: it is never silent, only undecided.
            return None;
        }
        match s.cfg.push {
            Some(p) => Some(add_ms(s.push_anchor, s.interval_ms + duration_ms(p.grace))),
            None => s.st.last_result.as_ref().map(|r| {
                add_ms(
                    r.finished,
                    s.interval_ms * STALE_AFTER_INTERVALS + s.timeout_ms,
                )
            }),
        }
    }

    fn arm_stale(&mut self, id: SensorId) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        let Some(at) = Self::stale_due(s) else {
            return;
        };
        if s.stale_check.is_some_and(|c| c <= at) {
            return;
        }
        s.stale_check = Some(at);
        self.push_wake(at, WakeKind::Stale(id));
    }

    fn on_stale(&mut self, now: Timestamp, id: SensorId, at: Timestamp, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        if s.stale_check != Some(at) {
            return;
        }
        s.stale_check = None;
        let Some(due) = Self::stale_due(s) else {
            return;
        };
        if due > now {
            s.stale_check = Some(due);
            self.push_wake(due, WakeKind::Stale(id));
            return;
        }
        if s.cfg.push.is_some() {
            self.on_push_silent(now, id, due, out);
            return;
        }
        let last = s.st.last_result.as_ref().map(|r| r.finished);
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if Self::halted(s) || !self.probe_ok(s) || s.st.freshness == Freshness::Unknown {
            return;
        }
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.freshness = Freshness::Unknown;
            s.st.unknown_reason = Some(UnknownReason::Stale { last_result: last });
        }
    }

    /// A push sensor's sender did not report within the interval plus grace. By default the
    /// sensor only becomes `Unknown` (stale). With `stale_is_failure` the silent interval is a
    /// failed poll, and the next one is measured a full interval later, so the failure count
    /// opens an incident after that many silent intervals in a row.
    fn on_push_silent(
        &mut self,
        now: Timestamp,
        id: SensorId,
        due: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let Some(p) = s.cfg.push else {
            return;
        };
        // Paused or cut off from the core: re-armed when that ends.
        if Self::halted(s) || !self.probe_ok(s) {
            return;
        }
        if p.stale_is_failure {
            let message = format!(
                "no report received within {} s plus {} s grace",
                s.interval_ms / 1000,
                duration_ms(p.grace) / 1000
            );
            if let Some(s) = self.sensors.get_mut(&id) {
                s.push_anchor = add_ms(due, -duration_ms(p.grace));
            }
            let outcome = PollOutcome::failed(FailureKind::Timeout, message);
            self.apply_result(now, id, None, due, due, due, outcome, out);
            return;
        }
        if s.st.freshness == Freshness::Unknown {
            return;
        }
        let last = s.st.last_result.as_ref().map(|r| r.finished);
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.freshness = Freshness::Unknown;
            s.st.unknown_reason = Some(UnknownReason::Stale { last_result: last });
        }
    }

    /// A push sensor's sender reported: the report is the poll result.
    fn pushed(
        &mut self,
        now: Timestamp,
        id: SensorId,
        at: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            out.push(Effect::ControlRejected(Rejection::UnknownSensor));
            return;
        };
        if s.cfg.push.is_none() {
            out.push(Effect::ControlRejected(Rejection::UnknownSensor));
            return;
        }
        // Paused, outside its schedule or in a stop-polling window: kept as history, never state.
        if Self::halted(s) {
            self.record_history(id, at, at, outcome, out);
            return;
        }
        if let Some(s) = self.sensors.get_mut(&id) {
            s.push_anchor = at.min(now);
        }
        self.apply_result(now, id, None, at, at, at, outcome, out);
    }

    // ----- derived sensors -----------------------------------------------------------

    /// How a source looks now. The class is what rules count; the channel values are only those
    /// of a fresh sample, because the last good sample of a failing or silent source is old.
    fn read_source(&self, id: SensorId) -> Reading {
        let Some(s) = self.sensors.get(&id) else {
            return Reading {
                id,
                name: format!("sensor {id}"),
                state: SourceState::Unknown(UnreadableSource::Deleted),
                channels: Vec::new(),
            };
        };
        let unreadable = |why| (SourceState::Unknown(why), Vec::new());
        let (state, channels) = if Self::halted(s) {
            unreadable(UnreadableSource::Paused)
        } else if !self.probe_ok(s) {
            unreadable(UnreadableSource::ProbeNotReporting)
        } else {
            match s.st.freshness {
                Freshness::Unknown => unreadable(match s.st.unknown_reason {
                    Some(UnknownReason::NeverSampled) | None => UnreadableSource::NeverSampled,
                    Some(UnknownReason::Stale { .. }) => UnreadableSource::Stale,
                    Some(UnknownReason::ProbeNotReporting { .. }) => {
                        UnreadableSource::ProbeNotReporting
                    }
                    Some(UnknownReason::SourcesUnknown) => UnreadableSource::NoReadings,
                    Some(_) => UnreadableSource::Waiting,
                }),
                // Confirmed failing is down, the same test a dependency is held to; one lost
                // poll is a warning, so a blip does not turn a process red.
                Freshness::CollectionFailure => (
                    if s.st.fail_streak >= s.cfg.failure_count {
                        SourceState::Down
                    } else {
                        SourceState::Warning
                    },
                    Vec::new(),
                ),
                Freshness::Fresh => {
                    let state = match s.st.health {
                        Some(Health::Down) => SourceState::Down,
                        Some(Health::Warning) => SourceState::Warning,
                        _ => SourceState::Up,
                    };
                    let channels =
                        s.st.last_good
                            .as_ref()
                            .map(|g| g.channels.clone())
                            .unwrap_or_default();
                    (state, channels)
                }
            }
        };
        Reading {
            id,
            name: s.cfg.name.clone(),
            state,
            channels,
        }
    }

    /// Evaluate every derived sensor that has a source whose class changed since it last did.
    /// A value that only moved waits for the sensor's next slot. A derived sensor can read
    /// another, so the pass goes on until nothing is left; the configuration has no cycle, and
    /// the bound is only a guard against one that slipped through.
    fn evaluate_derived_sources(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        let mut budget = self.sensors.len().saturating_mul(8).saturating_add(64);
        while let Some(id) = self.derived_dirty.pop_first() {
            if budget == 0 {
                self.derived_dirty.clear();
                break;
            }
            budget -= 1;
            let Some(s) = self.sensors.get(&id) else {
                continue;
            };
            let Some(spec) = s.cfg.derived.as_ref() else {
                continue;
            };
            if !self.active(s) {
                continue;
            }
            let states: Vec<SourceState> = spec
                .sources()
                .into_iter()
                .map(|src| self.read_source(src).state)
                .collect();
            if s.last_eval
                .as_ref()
                .is_some_and(|(sp, st)| sp == spec && *st == states)
            {
                continue;
            }
            self.evaluate_derived(now, id, out);
            self.flush(now, out);
        }
    }

    /// Compute a derived sensor's result from its sources as they are now and take it in like
    /// a poll result. When no source can be read the sensor becomes `Unknown`: nothing is
    /// decided, no failure is counted and an open incident is left as it is.
    fn evaluate_derived(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(spec) = self.sensors.get(&id).and_then(|s| s.cfg.derived.clone()) else {
            return;
        };
        let readings: Vec<Reading> = spec
            .sources()
            .into_iter()
            .map(|src| self.read_source(src))
            .collect();
        let states = readings.iter().map(|r| r.state).collect();
        let result = derived::evaluate(&spec, &readings);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.last_eval = Some((spec, states));
        }
        match result {
            Evaluation::Outcome(outcome) => {
                self.apply_result(now, id, None, now, now, now, outcome, out);
            }
            Evaluation::Undecided => {
                self.touch(id);
                if let Some(s) = self.sensors.get_mut(&id) {
                    s.st.freshness = Freshness::Unknown;
                    s.st.unknown_reason = Some(UnknownReason::SourcesUnknown);
                }
            }
        }
    }

    // ----- polling -------------------------------------------------------------------

    /// Start a poll now, or queue it for a device slot. Does nothing if the sensor is paused,
    /// its probe is not reporting, or a poll is already running or queued.
    fn request_poll(
        &mut self,
        now: Timestamp,
        id: SensorId,
        reason: PollReason,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if s.cfg.derived.is_some() {
            // Nothing to start: the answer is computed here, at once.
            if self.active(s) {
                self.evaluate_derived(now, id, out);
            }
            return;
        }
        if !self.can_poll(s) || s.running.is_some() || s.queued.is_some() {
            return;
        }
        let did = s.cfg.device;
        let Some(d) = self.devices.get_mut(&did) else {
            return;
        };
        if d.running < d.cfg.max_concurrent_polls {
            self.start_poll(now, id, reason, out);
        } else {
            if reason.is_priority() {
                d.queue.push_front(id);
            } else {
                d.queue.push_back(id);
            }
            if let Some(s) = self.sensors.get_mut(&id) {
                s.queued = Some(reason);
            }
        }
    }

    fn start_poll(
        &mut self,
        now: Timestamp,
        id: SensorId,
        reason: PollReason,
        out: &mut Vec<Effect>,
    ) {
        self.next_poll += 1;
        let poll = PollId(self.next_poll);
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        let deadline = add_ms(now, s.timeout_ms);
        s.running = Some(Running {
            poll,
            started: now,
            deadline,
            reason,
        });
        s.queued = None;
        // Any poll satisfies a pending catch-up.
        s.extra = None;
        let req = PollRequest {
            poll,
            sensor: id,
            device: s.cfg.device,
            probe: s.probe,
            kind: s.cfg.kind.clone(),
            reason,
            started: now,
            deadline,
        };
        if let Some(d) = self.devices.get_mut(&req.device) {
            d.running += 1;
        }
        self.push_wake(deadline, WakeKind::Deadline(id, poll));
        out.push(Effect::StartPoll(req));
    }

    /// Fill free slots of a device from its queue, in order.
    fn drain_queue(&mut self, now: Timestamp, did: DeviceId, out: &mut Vec<Effect>) {
        loop {
            let Some(d) = self.devices.get_mut(&did) else {
                return;
            };
            if d.running >= d.cfg.max_concurrent_polls {
                return;
            }
            let Some(id) = d.queue.pop_front() else {
                return;
            };
            let Some(s) = self.sensors.get(&id) else {
                continue;
            };
            let Some(reason) = s.queued else { continue };
            if s.cfg.device != did || !self.can_poll(s) {
                if let Some(s) = self.sensors.get_mut(&id) {
                    s.queued = None;
                }
                continue;
            }
            self.start_poll(now, id, reason, out);
        }
    }

    /// Forget a running or queued poll (pause, probe loss). A late result is then ignored.
    fn cancel_poll(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        s.queued = None;
        s.extra = None;
        if let Some(r) = s.running.take() {
            out.push(Effect::CancelPoll {
                sensor: id,
                poll: r.poll,
            });
            let did = s.cfg.device;
            if let Some(d) = self.devices.get_mut(&did) {
                d.running = d.running.saturating_sub(1);
            }
            self.drain_queue(now, did, out);
        }
    }

    /// Forget a running poll the runtime could not carry out. Unlike a cancel there is nothing
    /// to stop, and unlike a timeout it is not evidence about the target.
    fn abandon_poll(&mut self, now: Timestamp, id: SensorId, poll: PollId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        if s.running.is_none_or(|r| r.poll != poll) {
            return;
        }
        s.running = None;
        let did = s.cfg.device;
        if let Some(d) = self.devices.get_mut(&did) {
            d.running = d.running.saturating_sub(1);
        }
        self.drain_queue(now, did, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_finished(
        &mut self,
        now: Timestamp,
        id: SensorId,
        poll: PollId,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let Some(r) = s.running else { return };
        if r.poll != poll {
            // A result for a poll that timed out or was abandoned.
            return;
        }
        let outcome = if finished > r.deadline {
            let secs = s.timeout_ms as f64 / 1000.0;
            PollOutcome::failed(
                FailureKind::Timeout,
                format!("result arrived after the {secs} s timeout"),
            )
        } else {
            outcome
        };
        let finished = finished.min(r.deadline);
        self.complete_poll(now, id, r, started, finished, outcome, out);
    }

    fn replayed(
        &mut self,
        id: SensorId,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        // A push sensor is never polled by a probe, so nothing of it can be replayed.
        if self
            .sensors
            .get(&id)
            .is_some_and(|s| !Self::never_polled(s))
        {
            self.record_history(id, started, finished, outcome, out);
        }
    }

    /// A result that goes into history and changes no state.
    fn record_history(
        &mut self,
        id: SensorId,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let (health, _) = health_trigger(&outcome, &s.cfg.limits);
        out.push(Effect::RecordSample(SampleRecord {
            sensor: id,
            device: s.cfg.device,
            poll: None,
            started,
            finished,
            duration_ms: (finished - started).num_milliseconds(),
            outcome,
            health,
            replayed: true,
        }));
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_poll(
        &mut self,
        now: Timestamp,
        id: SensorId,
        r: Running,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        self.touch(id);
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        s.running = None;
        let did = s.cfg.device;
        if let Some(d) = self.devices.get_mut(&did) {
            d.running = d.running.saturating_sub(1);
        }
        self.apply_result(
            now,
            id,
            Some(r.poll),
            r.started,
            started,
            finished,
            outcome,
            out,
        );
        self.drain_queue(now, did, out);
    }

    /// The poll did not reach the target because its credential could not be read from the
    /// external store. The result goes into history, but nothing is decided: no failure counted, health and last good
    /// sample kept, an open incident left as it is (neither repeated into a new one nor
    /// recovered). The sensor shows as `Unknown` with the reason, and the next poll that has a
    /// credential decides again. The result still counts as a completed poll, so the sensor
    /// does not also go stale.
    #[allow(clippy::too_many_arguments)]
    fn credential_unavailable(
        &mut self,
        id: SensorId,
        poll: Option<PollId>,
        poll_started: Timestamp,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        message: &str,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        out.push(Effect::RecordSample(SampleRecord {
            sensor: id,
            device: s.cfg.device,
            poll,
            started,
            finished,
            duration_ms: (finished - started).num_milliseconds(),
            outcome,
            health: None,
            replayed: false,
        }));
        s.st.last_result = Some(LastResult {
            started,
            finished,
            ok: false,
            failure: Some(FailureKind::CredentialUnavailable),
            message: Some(message.to_owned()),
        });
        s.st.freshness = Freshness::Unknown;
        s.st.unknown_reason = Some(UnknownReason::CredentialUnavailable);
        s.last_poll_started = Some(poll_started);
        self.arm_stale(id);
    }

    /// Take a result into the sensor's state and decide what it means: the sample, health,
    /// failure streaks, suppression and incidents. A finished poll and a push report both end
    /// here; `poll` is `None` for a push, and `poll_started` is when the engine began the work
    /// that produced the result (the push time for a push).
    #[allow(clippy::too_many_arguments)]
    fn apply_result(
        &mut self,
        now: Timestamp,
        id: SensorId,
        poll: Option<PollId>,
        poll_started: Timestamp,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
        out: &mut Vec<Effect>,
    ) {
        self.touch(id);
        if let PollOutcome::Failed {
            kind: FailureKind::CredentialUnavailable,
            message,
        } = &outcome
        {
            let message = message.clone();
            self.credential_unavailable(
                id,
                poll,
                poll_started,
                started,
                finished,
                outcome,
                &message,
                out,
            );
            return;
        }
        let was_blocking = self.blocks(id);
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        let did = s.cfg.device;
        let (health, trigger) = health_trigger(&outcome, &s.cfg.limits);
        let restarted = s.cfg.restart_channel.as_ref().is_some_and(|key| {
            matches!(&outcome, PollOutcome::Ok { channels, .. }
                if channels.iter().any(|c| &c.key == key && c.value.is_some_and(|v| v > 0.0)))
        });
        out.push(Effect::RecordSample(SampleRecord {
            sensor: id,
            device: did,
            poll,
            started,
            finished,
            duration_ms: (finished - started).num_milliseconds(),
            outcome: outcome.clone(),
            health,
            replayed: false,
        }));

        let (ok, failure, message) = match &outcome {
            PollOutcome::Ok { message, .. } => (true, None, message.clone()),
            PollOutcome::Failed { kind, message } => (false, Some(*kind), Some(message.clone())),
        };
        s.st.last_result = Some(LastResult {
            started,
            finished,
            ok,
            failure,
            message: message.clone(),
        });
        // Dependency checks compare against when the engine started the poll.
        if let (true, Some(h), PollOutcome::Ok { channels, .. }) = (ok, health, &outcome) {
            s.st.health = Some(h);
            s.st.freshness = Freshness::Fresh;
            s.st.unknown_reason = None;
            s.st.last_failed = false;
            s.st.last_good = Some(GoodSample {
                started,
                finished,
                channels: channels.clone(),
                health: h,
                message,
            });
        } else {
            s.st.freshness = Freshness::CollectionFailure;
            s.st.unknown_reason = None;
            s.st.last_failed = true;
        }
        s.last_poll_started = Some(poll_started);

        let failing = !ok || health == Some(Health::Down);
        let mut lifted = None;
        if failing {
            if s.st.fail_streak == 0 {
                s.st.streak_started = Some(poll_started);
            }
            if s.st.outage_started.is_none() {
                s.st.outage_started = Some(poll_started);
            }
            s.st.fail_streak = s.st.fail_streak.saturating_add(1);
            s.st.warn_streak = s.st.warn_streak.saturating_add(1);
            s.st.trigger = trigger;
        } else {
            s.st.fail_streak = 0;
            s.st.streak_started = None;
            s.st.awaiting = None;
            s.st.last_up = Some(poll_started);
            s.st.outage_started = None;
            if health == Some(Health::Warning) {
                s.st.warn_streak = s.st.warn_streak.saturating_add(1);
            } else {
                s.st.warn_streak = 0;
                s.st.held = false;
            }
            s.st.trigger = trigger;
            lifted = s.st.suppressed_by.take();
        }
        self.arm_stale(id);
        // Before anything is decided, so that what fails again straight after is held.
        if !failing && was_blocking {
            self.settle_after(now, id, false);
        }
        if restarted {
            self.settle_after(now, id, true);
        }
        if let Some(by) = lifted {
            let reason = "the sensor recovered".to_string();
            out.push(self.timeline(
                now,
                id,
                TimelineKind::SuppressionLifted {
                    by,
                    repolled: false,
                    reason,
                },
            ));
        }

        // Dependents first: a master check that has just been confirmed failing suppresses its
        // waiting siblings before its own incident is opened, so the opening lists them.
        if let Some(deps) = self.dependents.get(&id) {
            for d in deps.clone() {
                if let Some(x) = self.sensors.get(&d)
                    && (x.st.fail_streak > 0
                        || x.st.suppressed_by.is_some()
                        || x.st.awaiting.is_some())
                {
                    self.reeval.push_back(d);
                }
            }
        }
        self.process_reeval(now, out);
        self.flush(now, out);

        if failing {
            self.failure_decision(now, id, out);
        } else {
            self.success_decision(now, id, out);
        }
        self.process_reeval(now, out);
        if let PollOutcome::Ok { channels, .. } = &outcome {
            self.evaluate_anomalies(now, id, channels, out);
        }
    }

    // ----- alerting -----------------------------------------------------------------------

    fn blocks(&self, id: SensorId) -> bool {
        self.sensors
            .get(&id)
            .is_some_and(|s| !Self::halted(s) && s.st.fail_streak >= s.cfg.failure_count)
    }

    /// Whether `dep` had a good poll recently enough before `dependant`'s current failure began
    /// to be its cause. A dependency that never had one cannot be.
    fn explains(&self, dep: SensorId, dependant: SensorId) -> bool {
        // Already suppressed by it: the outage is the same one, even when the dependant's
        // streak was counted afresh (after a maintenance window, say).
        if self
            .sensors
            .get(&dependant)
            .is_some_and(|s| s.st.suppressed_by == Some(dep))
        {
            return true;
        }
        let Some(up) = self.sensors.get(&dep).and_then(|d| d.st.last_up) else {
            return false;
        };
        let since = self
            .sensors
            .get(&dependant)
            .and_then(|s| s.st.outage_started.or(s.st.streak_started))
            .unwrap_or(self.now);
        add_ms(up, duration_ms(CAUSE_WINDOW)) >= since
    }

    /// `dep` is confirmed failing and explains `dependant`'s failure.
    fn blocks_for(&self, dep: SensorId, dependant: SensorId) -> bool {
        self.blocks(dep) && self.explains(dep, dependant)
    }

    /// A dependency that is confirmed failing but is too old to explain `id`'s failure.
    fn unexplaining_dependency(&self, id: SensorId) -> Option<SensorId> {
        let s = self.sensors.get(&id)?;
        s.deps
            .iter()
            .map(|(d, _)| *d)
            .find(|d| self.blocks(*d) && !self.explains(*d, id))
    }

    fn dep_verdict(&self, id: SensorId) -> DepVerdict {
        let Some(s) = self.sensors.get(&id) else {
            return DepVerdict::Clear;
        };
        for (d, _) in &s.deps {
            if self.blocks_for(*d, id) {
                return DepVerdict::Blocked(*d);
            }
        }
        let since = s.st.streak_started;
        let mut unverified = Vec::new();
        for (d, _) in &s.deps {
            let Some(x) = self.sensors.get(d) else {
                continue;
            };
            // A paused dependency, or one whose probe is not reporting, cannot be asked.
            if !self.can_poll(x) {
                continue;
            }
            let polled_since = match (x.last_poll_started, since) {
                (Some(t), Some(s0)) => t >= s0,
                (Some(_), None) => true,
                (None, _) => false,
            };
            // A failing dependency that could never explain this failure is not waited for.
            if x.st.fail_streak > 0 {
                if self.explains(*d, id) {
                    unverified.push(*d);
                }
            } else if !polled_since {
                unverified.push(*d);
            }
        }
        if unverified.is_empty() {
            DepVerdict::Clear
        } else {
            DepVerdict::Unverified(unverified)
        }
    }

    fn set_suppressed(
        &mut self,
        now: Timestamp,
        id: SensorId,
        by: Option<SensorId>,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let prev = s.st.suppressed_by;
        if prev == by {
            return;
        }
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.suppressed_by = by;
        }
        match (prev, by) {
            (_, Some(b)) => {
                let reason = self.suppression_reason(id, b);
                let root = self.suppression_root(b);
                out.push(self.timeline(
                    now,
                    id,
                    TimelineKind::Suppressed {
                        by: b,
                        root,
                        reason,
                    },
                ));
            }
            (Some(b), None) => {
                let reason = format!("{} is no longer failing", self.describe(b));
                out.push(self.timeline(
                    now,
                    id,
                    TimelineKind::SuppressionLifted {
                        by: b,
                        repolled: false,
                        reason,
                    },
                ));
            }
            (None, None) => {}
        }
    }

    fn set_awaiting(
        &mut self,
        now: Timestamp,
        id: SensorId,
        dep: Option<SensorId>,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if s.st.awaiting == dep {
            return;
        }
        let was_awaiting = s.st.awaiting.is_some();
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.awaiting = dep;
        }
        if let (Some(d), false) = (dep, was_awaiting) {
            out.push(self.timeline(now, id, TimelineKind::AwaitingDependency { dependency: d }));
        }
    }

    fn describe(&self, id: SensorId) -> String {
        match self.sensors.get(&id) {
            Some(s) => {
                let dev = self
                    .devices
                    .get(&s.cfg.device)
                    .map(|d| d.cfg.name.as_str())
                    .unwrap_or("?");
                format!("{} on {}", s.cfg.name, dev)
            }
            None => id.to_string(),
        }
    }

    fn suppression_reason(&self, id: SensorId, by: SensorId) -> String {
        let kind = self
            .sensors
            .get(&id)
            .and_then(|s| s.deps.iter().find(|(d, _)| *d == by).map(|(_, k)| *k));
        let what = match kind {
            Some(DependencyKind::MasterCheck) => "master check",
            _ => "dependency",
        };
        format!("{what} {} is failing", self.describe(by))
    }

    fn suppression_root(&self, by: SensorId) -> SensorId {
        let mut cur = by;
        for _ in 0..self.sensors.len() {
            match self.sensors.get(&cur).and_then(|s| s.st.suppressed_by) {
                Some(next) => cur = next,
                None => break,
            }
        }
        cur
    }

    fn has_real_incident(&self, id: SensorId) -> bool {
        self.sensors
            .get(&id)
            .and_then(|s| s.st.incident.as_ref())
            .is_some_and(|i| !i.simulated)
    }

    /// The sensor's last poll was failing. Decide suppression, waiting for a dependency, or an
    /// incident.
    fn failure_decision(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if !self.active(s) || s.st.fail_streak == 0 {
            return;
        }
        let confirmed = s.st.fail_streak >= s.cfg.failure_count;
        // In maintenance suppression is still tracked, but nothing waits to page.
        let quiet = Self::quiet(s);
        match self.dep_verdict(id) {
            DepVerdict::Blocked(d) => {
                self.set_awaiting(now, id, None, out);
                self.set_suppressed(now, id, Some(d), out);
                return;
            }
            DepVerdict::Unverified(list) => {
                self.set_suppressed(now, id, None, out);
                if confirmed && !quiet && !self.has_real_incident(id) {
                    self.set_awaiting(now, id, list.first().copied(), out);
                    for d in list {
                        self.request_poll(now, d, PollReason::Verification, out);
                    }
                }
                return;
            }
            DepVerdict::Clear => {
                self.set_suppressed(now, id, None, out);
                self.set_awaiting(now, id, None, out);
            }
        }
        if !confirmed || quiet {
            return;
        }
        if self.hold_for_settling(now, id, out) {
            return;
        }
        let current = self
            .sensors
            .get(&id)
            .and_then(|s| s.st.incident.as_ref())
            .map(|i| (i.simulated, i.severity, i.id));
        if !matches!(current, Some((false, Severity::Down, _)))
            && let Some(d) = self.unexplaining_dependency(id)
        {
            let reason = self.not_explaining_reason(d);
            out.push(self.timeline(
                now,
                id,
                TimelineKind::NotSuppressed {
                    dependency: d,
                    reason,
                },
            ));
        }
        match current {
            None => self.open_sensor_incident(now, id, Severity::Down, false, out),
            Some((true, _, inc)) => {
                self.close_sensor_incident(now, id, CloseReason::SupersededByRealFailure, out);
                self.touch(id);
                if let Some(s) = self.sensors.get_mut(&id) {
                    s.st.simulation = None;
                }
                let mut t = self.timeline(now, id, TimelineKind::SimulationEndedByRealFailure);
                if let Effect::Timeline(e) = &mut t {
                    e.incident = Some(inc);
                    e.simulated = true;
                }
                out.push(t);
                self.open_sensor_incident(now, id, Severity::Down, false, out);
            }
            Some((false, Severity::Warning, _)) => {
                self.close_sensor_incident(now, id, CloseReason::Escalated, out);
                self.open_sensor_incident(now, id, Severity::Down, false, out);
            }
            Some((false, Severity::Down, _)) => {}
        }
    }

    /// The sensor's last poll succeeded and is not `Down`.
    fn success_decision(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if !self.active(s) {
            return;
        }
        let health = s.st.health;
        if let Some(inc) = &s.st.incident
            && !inc.simulated
            && (inc.severity == Severity::Down || health == Some(Health::Up))
        {
            self.recover_sensor_incident(now, id, false, out);
        }
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if health == Some(Health::Warning)
            && s.st.incident.is_none()
            && s.st.warn_streak >= s.cfg.failure_count
            && s.cfg.notify.iter().any(|r| r.on_warning)
            && !Self::quiet(s)
            && !s.deps.iter().any(|(d, _)| self.blocks_for(*d, id))
            && !self.hold_for_settling(now, id, out)
        {
            self.open_sensor_incident(now, id, Severity::Warning, false, out);
        }
    }

    fn process_reeval(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        // Each step either settles a sensor or resets a failure streak, so this terminates;
        // the bound is a guard against a bug turning into a hang.
        let mut budget = 16 * (self.sensors.len() + 16) * (self.sensors.len() + 16);
        while let Some(id) = self.reeval.pop_front() {
            if budget == 0 {
                self.reeval.clear();
                return;
            }
            budget -= 1;
            self.reevaluate(now, id, out);
        }
    }

    /// One of the sensor's dependencies changed. Lift, keep or move its suppression, or settle
    /// a decision that was waiting on the dependency.
    fn reevaluate(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if !self.active(s) {
            return;
        }
        if let Some(by) = s.st.suppressed_by {
            if self.blocks_for(by, id) {
                return;
            }
            if s.st.fail_streak > 0
                && let DepVerdict::Blocked(other) = self.dep_verdict(id)
            {
                self.set_suppressed(now, id, Some(other), out);
                return;
            }
            // The dependency recovered: poll again promptly and count failures afresh.
            let was_blocking = self.blocks(id);
            self.touch(id);
            if let Some(s) = self.sensors.get_mut(&id) {
                s.st.suppressed_by = None;
                s.st.awaiting = None;
                s.st.fail_streak = 0;
                s.st.streak_started = None;
                s.st.warn_streak = 0;
            }
            let reason = format!("{} is no longer failing; polling again", self.describe(by));
            out.push(self.timeline(
                now,
                id,
                TimelineKind::SuppressionLifted {
                    by,
                    repolled: true,
                    reason,
                },
            ));
            self.request_poll(now, id, PollReason::DependencyRecovered, out);
            if was_blocking {
                self.queue_dependents(id);
            }
            return;
        }
        if s.st.fail_streak == 0 {
            self.set_awaiting(now, id, None, out);
            return;
        }
        self.failure_decision(now, id, out);
    }

    fn not_explaining_reason(&self, dep: SensorId) -> String {
        let what = self.describe(dep);
        let minutes = CAUSE_WINDOW.as_secs() / 60;
        match self.sensors.get(&dep).and_then(|d| d.st.last_up) {
            None => format!(
                "{what} is failing but has never answered, so it does not explain this failure"
            ),
            Some(t) => format!(
                "{what} is failing but last answered at {}, more than the cause window of {minutes} minutes before this failure began, so it does not explain it",
                t.format("%Y-%m-%d %H:%M:%S UTC")
            ),
        }
    }

    // ----- settling ------------------------------------------------------------------------

    /// Start settling on the devices affected by `cause` recovering from a confirmed failure
    /// (itself, when it is its device's master check, and every device with a sensor that
    /// depends on it, directly or through other dependencies) or, for a restart, on its own
    /// device. A device that already settles keeps the later end.
    fn settle_after(&mut self, now: Timestamp, cause: SensorId, restart: bool) {
        let mut devices: BTreeSet<DeviceId> = BTreeSet::new();
        if let Some(s) = self.sensors.get(&cause) {
            let own = s.cfg.device;
            let is_master = self
                .devices
                .get(&own)
                .is_some_and(|d| d.cfg.master_check == Some(cause));
            if restart || is_master {
                devices.insert(own);
            }
        }
        if !restart {
            let mut seen: HashSet<SensorId> = HashSet::new();
            let mut stack = vec![cause];
            while let Some(x) = stack.pop() {
                for d in self.dependents.get(&x).into_iter().flatten() {
                    if seen.insert(*d) {
                        if let Some(s) = self.sensors.get(d) {
                            devices.insert(s.cfg.device);
                        }
                        stack.push(*d);
                    }
                }
            }
        }
        for device in devices {
            let ms = self
                .devices
                .get(&device)
                .map_or(0, |d| duration_ms(d.cfg.settle));
            if ms <= 0 {
                continue;
            }
            let until = add_ms(now, ms);
            if self.settling.get(&device).is_some_and(|s| s.until >= until) {
                continue;
            }
            self.settling.insert(
                device,
                SettleState {
                    device,
                    since: now,
                    until,
                    cause,
                    restart,
                },
            );
            self.push_wake(until, WakeKind::SettleEnd(device));
        }
    }

    /// The sensor is confirmed failing (or warning) and would open an incident, but its device
    /// is settling. Says so once on the timeline and returns true. The device's master check
    /// and the sensors that report restarts are never held.
    fn hold_for_settling(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) -> bool {
        let Some(s) = self.sensors.get(&id) else {
            return false;
        };
        if s.cfg.restart_channel.is_some()
            || s.st
                .incident
                .as_ref()
                .is_some_and(|i| !i.simulated && i.severity == Severity::Down)
        {
            return false;
        }
        let device = s.cfg.device;
        if self
            .devices
            .get(&device)
            .is_some_and(|d| d.cfg.master_check == Some(id))
        {
            return false;
        }
        let Some(st) = self.settling.get(&device).filter(|st| st.until > now) else {
            return false;
        };
        if !s.st.held {
            let secs = (now - st.since).num_seconds().max(0);
            let ago = if secs < 60 {
                format!("{secs} s")
            } else {
                format!("{} min", secs / 60)
            };
            let verb = if st.restart { "restarted" } else { "recovered" };
            let reason = format!(
                "settling: {} {verb} {ago} ago; no incident opens before {}",
                self.describe(st.cause),
                st.until.format("%H:%M:%S UTC")
            );
            out.push(self.timeline(now, id, TimelineKind::HeldWhileSettling { reason }));
            if let Some(s) = self.sensors.get_mut(&id) {
                s.st.held = true;
            }
        }
        true
    }

    /// Settling ends: what was held and still fails opens its incident now, once.
    fn on_settle_end(
        &mut self,
        now: Timestamp,
        device: DeviceId,
        at: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        if self.settling.get(&device).is_none_or(|s| s.until != at) {
            return;
        }
        self.settling.remove(&device);
        let held: Vec<SensorId> = self
            .sensor_order
            .iter()
            .copied()
            .filter(|id| {
                self.sensors
                    .get(id)
                    .is_some_and(|s| s.cfg.device == device && s.st.held)
            })
            .collect();
        for id in held {
            if let Some(s) = self.sensors.get_mut(&id) {
                s.st.held = false;
            }
            let failing = self.sensors.get(&id).is_some_and(|s| s.st.fail_streak > 0);
            if failing {
                self.failure_decision(now, id, out);
            } else {
                self.success_decision(now, id, out);
            }
        }
        self.process_reeval(now, out);
    }

    fn queue_dependents(&mut self, id: SensorId) {
        if let Some(deps) = self.dependents.get(&id) {
            self.reeval.extend(deps.iter().copied());
        }
    }

    // ----- incidents -----------------------------------------------------------------------

    fn open_sensor_incident(
        &mut self,
        now: Timestamp,
        id: SensorId,
        severity: Severity,
        simulated_by: bool,
        out: &mut Vec<Effect>,
    ) {
        if self.sensors.get(&id).is_none_or(Self::quiet) {
            return;
        }
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.held = false;
        }
        self.flush(now, out);
        let uuid = self.new_uuid(now);
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let destinations = match severity {
            Severity::Down => dedup_destinations(s.cfg.notify.iter()),
            Severity::Warning => dedup_destinations(s.cfg.notify.iter().filter(|r| r.on_warning)),
        };
        let rules: Vec<NotifyRule> = match severity {
            Severity::Down => s.cfg.notify.clone(),
            Severity::Warning => s
                .cfg
                .notify
                .iter()
                .filter(|r| r.on_warning)
                .cloned()
                .collect(),
        };
        let (scheduled, waiting) =
            self.plan_scheduled(now, IncidentId(uuid), &rules, &destinations);
        let trigger = match (&s.st.simulation, &s.st.trigger) {
            (Some(sim), _) if simulated_by => Trigger::Simulated { by: sim.by },
            (_, Some(t)) => t.clone(),
            (_, None) => Trigger::Failure {
                kind: FailureKind::Internal,
                message: "no trigger recorded".into(),
            },
        };
        let repeat_ms = duration_ms(s.cfg.repeat_interval);
        let next_repeat = (repeat_ms > 0).then(|| add_ms(now, repeat_ms));
        let inc = Incident {
            id: IncidentId(uuid),
            subject: IncidentSubject::Sensor {
                sensor: id,
                device: s.cfg.device,
                probe: s.probe,
            },
            severity,
            opened_at: now,
            trigger,
            simulated: simulated_by,
            destinations,
            acknowledged: None,
            repeats_sent: 0,
            next_repeat,
        };
        if let Some(at) = next_repeat {
            self.push_wake(at, WakeKind::Repeat(Owner::Sensor(id), inc.id));
        }
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.incident = Some(inc.clone());
            s.st.scheduled = scheduled;
        }
        out.push(Effect::IncidentOpened(inc.clone()));
        self.held_entries(now, id, waiting, out);
        self.notify(now, &inc, EventKind::Opened, out);
    }

    fn recover_sensor_incident(
        &mut self,
        now: Timestamp,
        id: SensorId,
        simulated: bool,
        out: &mut Vec<Effect>,
    ) {
        self.flush(now, out);
        self.touch(id);
        // Inside a maintenance window the incident closes quietly.
        let quiet = self.quiet_recovery_entry(now, id);
        let Some(inc) = self.sensors.get_mut(&id).and_then(|s| s.st.incident.take()) else {
            return;
        };
        out.push(Effect::IncidentRecovered {
            incident: inc.id,
            at: now,
            simulated,
        });
        match quiet {
            Some(entry) => out.push(entry),
            None => self.notify(now, &inc, EventKind::Recovered, out),
        }
    }

    fn close_sensor_incident(
        &mut self,
        now: Timestamp,
        id: SensorId,
        reason: CloseReason,
        out: &mut Vec<Effect>,
    ) {
        self.touch(id);
        let Some(inc) = self.sensors.get_mut(&id).and_then(|s| s.st.incident.take()) else {
            return;
        };
        out.push(Effect::IncidentClosed {
            incident: inc.id,
            at: now,
            reason,
        });
    }

    fn notify(&mut self, now: Timestamp, inc: &Incident, kind: EventKind, out: &mut Vec<Effect>) {
        let to = self.recipients(inc, kind);
        self.notify_to(now, inc, kind, to, false, None, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn notify_to(
        &mut self,
        now: Timestamp,
        inc: &Incident,
        kind: EventKind,
        to: Vec<DestinationId>,
        delayed: bool,
        repeat_number: Option<u32>,
        out: &mut Vec<Effect>,
    ) {
        if to.is_empty() {
            return;
        }
        self.flush(now, out);
        let event_id = EventId(self.new_uuid(now));
        let mut ev = self.build_event(now, event_id, inc, kind);
        ev.destinations = to;
        ev.delayed = delayed;
        if let Some(n) = repeat_number {
            ev.repeat_number = n;
        }
        out.push(Effect::Notify(Box::new(ev)));
    }

    fn group_path(&self, mut group: Option<GroupId>) -> Vec<GroupRef> {
        let mut v = Vec::new();
        for _ in 0..=self.groups.len() {
            let Some(g) = group.and_then(|g| self.groups.get(&g)) else {
                break;
            };
            v.push(GroupRef {
                id: g.id,
                name: g.name.clone(),
            });
            group = match g.parent {
                GroupParent::Group(p) => Some(p),
                GroupParent::Probe(_) => None,
            };
        }
        v.reverse();
        v
    }

    fn sensor_ref(&self, s: &SensorRt) -> SensorRef {
        SensorRef {
            id: s.cfg.id,
            name: s.cfg.name.clone(),
            kind: s.cfg.kind.clone(),
        }
    }

    fn device_ref(&self, id: DeviceId) -> DeviceRef {
        DeviceRef {
            id,
            name: self
                .devices
                .get(&id)
                .map(|d| d.cfg.name.clone())
                .unwrap_or_default(),
        }
    }

    fn build_event(
        &self,
        now: Timestamp,
        event_id: EventId,
        inc: &Incident,
        kind: EventKind,
    ) -> NotificationEvent {
        let repeat_number = if kind == EventKind::Repeated {
            inc.repeats_sent
        } else {
            0
        };
        let mut ev = NotificationEvent {
            event_id,
            kind,
            simulated: inc.simulated,
            at: now,
            incident: inc.id,
            severity: inc.severity,
            opened_at: inc.opened_at,
            repeat_number,
            probe: ProbeRef {
                id: ProbeId(Uuid::nil()),
                name: String::new(),
            },
            device: None,
            group_path: Vec::new(),
            sensor: None,
            status: None,
            trigger: inc.trigger.clone(),
            last_good: None,
            dependency_path: Vec::new(),
            suppressed: Vec::new(),
            recent_changes: Vec::new(),
            acknowledged: inc.acknowledged.clone(),
            destinations: inc.destinations.clone(),
            delayed: false,
        };
        let probe_id = match inc.subject {
            IncidentSubject::Probe { probe } => probe,
            IncidentSubject::Sensor { probe, .. } => probe,
        };
        ev.probe = ProbeRef {
            id: probe_id,
            name: self
                .probes
                .get(&probe_id)
                .map(|p| p.cfg.name.clone())
                .unwrap_or_default(),
        };
        let IncidentSubject::Sensor { sensor, device, .. } = inc.subject else {
            return ev;
        };
        let Some(s) = self.sensors.get(&sensor) else {
            return ev;
        };
        ev.device = Some(self.device_ref(device));
        ev.group_path = self.group_path(self.devices.get(&device).and_then(|d| d.cfg.group));
        ev.sensor = Some(self.sensor_ref(s));
        ev.status = Some(self.status(s));
        ev.last_good = s.st.last_good.as_ref().map(|g| LastGood {
            sample: g.clone(),
            age_secs: (now - g.finished).num_seconds(),
        });

        // Dependency chain, nearest first.
        let mut seen = HashSet::new();
        let mut queue: VecDeque<SensorId> = VecDeque::from([sensor]);
        seen.insert(sensor);
        while let Some(cur) = queue.pop_front() {
            let Some(cs) = self.sensors.get(&cur) else {
                continue;
            };
            for (d, k) in &cs.deps {
                let Some(ds) = self.sensors.get(d) else {
                    continue;
                };
                ev.dependency_path.push(DependencyLink {
                    from: cur,
                    sensor: self.sensor_ref(ds),
                    device: self.device_ref(ds.cfg.device),
                    kind: *k,
                    status: self.status(ds),
                });
                if seen.insert(*d) {
                    queue.push_back(*d);
                }
            }
        }

        // Checks suppressed under this one, transitively.
        let mut seen = HashSet::from([sensor]);
        let mut queue: VecDeque<SensorId> = VecDeque::from([sensor]);
        while let Some(cur) = queue.pop_front() {
            for d in self.dependents.get(&cur).into_iter().flatten() {
                let Some(ds) = self.sensors.get(d) else {
                    continue;
                };
                if ds.st.suppressed_by == Some(cur) && seen.insert(*d) {
                    ev.suppressed.push(SuppressedCheck {
                        sensor: self.sensor_ref(ds),
                        device: self.device_ref(ds.cfg.device),
                        by: cur,
                        reason: self.suppression_reason(*d, cur),
                    });
                    queue.push_back(*d);
                }
            }
        }
        ev.recent_changes = self.recent_changes(device);
        ev
    }

    // ----- control actions -------------------------------------------------------------

    fn scan_now(
        &mut self,
        now: Timestamp,
        id: SensorId,
        by: Option<UserId>,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            out.push(Effect::ControlRejected(Rejection::UnknownSensor));
            return;
        };
        if let Some(r) = Self::halt_rejection(s) {
            out.push(Effect::ControlRejected(r));
            return;
        }
        if !self.probe_ok(s) {
            out.push(Effect::ControlRejected(Rejection::ProbeNotReporting));
            return;
        }
        let started = s.running.is_none() && s.queued.is_none();
        out.push(self.timeline(now, id, TimelineKind::ScanNow { by, started }));
        self.request_poll(now, id, PollReason::ScanNow, out);
    }

    fn acknowledge(
        &mut self,
        now: Timestamp,
        target: AckTarget,
        by: UserId,
        note: Option<String>,
        out: &mut Vec<Effect>,
    ) {
        let owner = match target {
            AckTarget::Sensor(id) => match self.sensors.get(&id) {
                None => {
                    out.push(Effect::ControlRejected(Rejection::UnknownSensor));
                    return;
                }
                Some(s) if s.st.incident.is_none() => {
                    out.push(Effect::ControlRejected(Rejection::NoOpenIncident));
                    return;
                }
                Some(_) => Owner::Sensor(id),
            },
            AckTarget::Incident(inc) => {
                let probe = self
                    .probes
                    .values()
                    .find(|p| p.incident.as_ref().is_some_and(|i| i.id == inc))
                    .map(|p| Owner::Probe(p.cfg.id));
                let sensor = || {
                    self.sensor_order
                        .iter()
                        .find(|id| {
                            self.sensors
                                .get(id)
                                .and_then(|s| s.st.incident.as_ref())
                                .is_some_and(|i| i.id == inc)
                        })
                        .map(|id| Owner::Sensor(*id))
                };
                match probe.or_else(sensor) {
                    Some(o) => o,
                    None => {
                        out.push(Effect::ControlRejected(Rejection::UnknownIncident));
                        return;
                    }
                }
            }
        };
        let ack = Acknowledgement {
            by,
            at: now,
            note: note.clone(),
        };
        if let Owner::Sensor(id) = owner {
            self.touch(id);
        }
        let inc = match owner {
            Owner::Sensor(id) => self
                .sensors
                .get_mut(&id)
                .and_then(|s| s.st.incident.as_mut()),
            Owner::Probe(id) => self.probes.get_mut(&id).and_then(|p| p.incident.as_mut()),
        };
        let Some(inc) = inc else { return };
        inc.acknowledged = Some(ack.clone());
        inc.next_repeat = None;
        let inc_id = inc.id;
        let simulated = inc.simulated;
        if let Owner::Sensor(id) = owner
            && let Some(s) = self.sensors.get_mut(&id)
        {
            for sd in &mut s.st.scheduled {
                sd.next_repeat = None;
            }
        }
        out.push(Effect::IncidentAcknowledged {
            incident: inc_id,
            at: now,
            acknowledgement: ack,
        });
        let (sensor, device, probe) = match owner {
            Owner::Sensor(id) => {
                let s = self.sensors.get(&id);
                (Some(id), s.map(|s| s.cfg.device), s.map(|s| s.probe))
            }
            Owner::Probe(p) => (None, None, Some(p)),
        };
        out.push(Effect::Timeline(TimelineEntry {
            at: now,
            sensor,
            device,
            probe,
            incident: Some(inc_id),
            simulated,
            kind: TimelineKind::Acknowledged { by, note },
        }));
    }

    fn simulate(&mut self, now: Timestamp, id: SensorId, by: UserId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            out.push(Effect::ControlRejected(Rejection::UnknownSensor));
            return;
        };
        let rejection = if let Some(r) = Self::halt_rejection(s) {
            Some(r)
        } else if !self.probe_ok(s) {
            Some(Rejection::ProbeNotReporting)
        } else if s.st.simulation.is_some() {
            Some(Rejection::AlreadySimulated)
        } else if s.st.incident.is_some() {
            Some(Rejection::IncidentAlreadyOpen)
        } else {
            None
        };
        if let Some(r) = rejection {
            out.push(Effect::ControlRejected(r));
            return;
        }
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.simulation = Some(SimulationState { by, since: now });
        }
        out.push(self.timeline(now, id, TimelineKind::SimulationStarted { by }));
        self.open_sensor_incident(now, id, Severity::Down, true, out);
    }

    fn clear_simulation(
        &mut self,
        now: Timestamp,
        id: SensorId,
        by: UserId,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            out.push(Effect::ControlRejected(Rejection::UnknownSensor));
            return;
        };
        if s.st.simulation.is_none() {
            out.push(Effect::ControlRejected(Rejection::NotSimulated));
            return;
        }
        if s.st.incident.as_ref().is_some_and(|i| i.simulated) {
            self.recover_sensor_incident(now, id, true, out);
        }
        out.push(self.timeline(now, id, TimelineKind::SimulationCleared { by }));
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.simulation = None;
        }
        self.flush(now, out);
        self.request_poll(now, id, PollReason::SimulationCleared, out);
    }

    // ----- pause ---------------------------------------------------------------------------

    fn sync_pause(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let desired = s.cfg.pause.clone().filter(|p| pause_active(p, now));
        let current = s.st.paused.clone();
        match (current, desired) {
            (None, None) => {}
            (None, Some(p)) => self.start_pause(now, id, p, out),
            (Some(cur), Some(p)) => {
                if cur.until != p.until
                    && let Some(u) = p.until
                {
                    self.push_wake(u, WakeKind::PauseExpiry(id));
                }
                if let Some(s) = self.sensors.get_mut(&id) {
                    s.st.paused = Some(PauseState {
                        until: p.until,
                        by: p.by,
                        reason: p.reason,
                    });
                }
            }
            (Some(cur), None) => {
                let expired = cur.until.is_some_and(|u| u <= now);
                self.end_pause(now, id, expired, out);
            }
        }
    }

    fn start_pause(&mut self, now: Timestamp, id: SensorId, p: Pause, out: &mut Vec<Effect>) {
        let was_blocking = self.blocks(id);
        self.cancel_poll(now, id, out);
        self.clear_anomalies(now, id, "paused", |_| true, out);
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.paused = Some(PauseState {
                until: p.until,
                by: p.by,
                reason: p.reason.clone(),
            });
            // Failures before the pause do not count towards anything after it.
            s.st.fail_streak = 0;
            s.st.streak_started = None;
            s.st.warn_streak = 0;
            s.st.awaiting = None;
            s.st.suppressed_by = None;
        }
        if let Some(u) = p.until {
            self.push_wake(u, WakeKind::PauseExpiry(id));
        }
        out.push(self.timeline(
            now,
            id,
            TimelineKind::PauseStarted {
                until: p.until,
                by: p.by,
                reason: p.reason,
            },
        ));
        if was_blocking {
            self.queue_dependents(id);
        }
    }

    fn end_pause(&mut self, now: Timestamp, id: SensorId, expired: bool, out: &mut Vec<Effect>) {
        self.touch(id);
        let mut repeat = None;
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.paused = None;
            if s.st.last_result.is_some() {
                s.st.freshness = Freshness::Unknown;
                s.st.unknown_reason = Some(UnknownReason::AwaitingPollAfterPause);
            }
            let repeat_ms = duration_ms(s.cfg.repeat_interval);
            if let Some(inc) = s.st.incident.as_mut()
                && inc.acknowledged.is_none()
                && repeat_ms > 0
            {
                let at = add_ms(now, repeat_ms);
                inc.next_repeat = Some(at);
                repeat = Some((at, inc.id));
            }
        }
        if let Some((at, inc)) = repeat {
            self.push_wake(at, WakeKind::Repeat(Owner::Sensor(id), inc));
        }
        out.push(self.timeline(now, id, TimelineKind::PauseEnded { expired }));
        if let Some(s) = self.sensors.get_mut(&id)
            && s.cfg.push.is_some()
        {
            // Nothing is polled after a pause: the sender gets a full window to report.
            s.push_anchor = now;
            s.stale_check = None;
        }
        self.arm_stale(id);
        self.request_poll(now, id, PollReason::PauseEnded, out);
        self.release_scheduled(now, id, out);
    }

    /// Why a control that needs polling is refused while the sensor is halted.
    fn halt_rejection(s: &SensorRt) -> Option<Rejection> {
        if s.st.paused.is_some() {
            Some(Rejection::Paused)
        } else if s.st.outside_schedule.is_some() {
            Some(Rejection::OutsideSchedule)
        } else if s.st.maintenance.as_ref().is_some_and(|m| m.stop_polling) {
            Some(Rejection::InMaintenance)
        } else {
            None
        }
    }

    // ----- probes --------------------------------------------------------------------------

    /// The sensors whose results come through this probe; push sensors report to the core.
    fn probe_sensors(&self, probe: ProbeId) -> Vec<SensorId> {
        self.sensor_order
            .iter()
            .copied()
            .filter(|id| {
                self.sensors
                    .get(id)
                    .is_some_and(|s| s.probe == probe && !Self::never_polled(s))
            })
            .collect()
    }

    fn on_probe_disconnected(&mut self, now: Timestamp, probe: ProbeId, out: &mut Vec<Effect>) {
        let Some(p) = self.probes.get_mut(&probe) else {
            out.push(Effect::ControlRejected(Rejection::UnknownProbe));
            return;
        };
        if !p.connected {
            return;
        }
        p.connected = false;
        for id in self.probe_sensors(probe) {
            self.cancel_poll(now, id, out);
            self.touch(id);
            if let Some(s) = self.sensors.get_mut(&id) {
                s.st.awaiting = None;
                s.st.freshness = Freshness::Unknown;
                s.st.unknown_reason = Some(UnknownReason::ProbeNotReporting { probe });
            }
        }
        self.flush(now, out);
        out.push(self.probe_timeline(now, probe, TimelineKind::ProbeDisconnected));
        if let Some(m) = self.probe_quiet(probe) {
            out.push(self.probe_timeline(
                now,
                probe,
                TimelineKind::ProbeLossHeld {
                    window: m.window,
                    name: m.name,
                    until: m.until,
                },
            ));
            return;
        }
        self.open_probe_incident(now, probe, out);
    }

    /// One probe incident, notified to the probe's destinations whose schedule is open.
    pub(super) fn open_probe_incident(
        &mut self,
        now: Timestamp,
        probe: ProbeId,
        out: &mut Vec<Effect>,
    ) {
        let uuid = self.new_uuid(now);
        let Some(p) = self.probes.get(&probe) else {
            return;
        };
        let destinations = dedup_destinations(p.cfg.notify.iter());
        let (scheduled, waiting) =
            self.plan_scheduled(now, IncidentId(uuid), &p.cfg.notify, &destinations);
        let repeat_ms = duration_ms(p.cfg.repeat_interval);
        let next_repeat = (repeat_ms > 0).then(|| add_ms(now, repeat_ms));
        let inc = Incident {
            id: IncidentId(uuid),
            subject: IncidentSubject::Probe { probe },
            severity: Severity::Down,
            opened_at: now,
            trigger: Trigger::ProbeNotReporting,
            simulated: false,
            destinations,
            acknowledged: None,
            repeats_sent: 0,
            next_repeat,
        };
        if let Some(p) = self.probes.get_mut(&probe) {
            p.incident = Some(inc.clone());
            p.scheduled = scheduled;
        }
        if let Some(at) = next_repeat {
            self.push_wake(at, WakeKind::Repeat(Owner::Probe(probe), inc.id));
        }
        out.push(Effect::IncidentOpened(inc.clone()));
        for (sched, destinations) in waiting {
            out.push(self.probe_timeline(
                now,
                probe,
                TimelineKind::NotificationHeld {
                    destinations,
                    schedule: sched,
                    name: self.schedule_name(sched),
                },
            ));
        }
        self.notify(now, &inc, EventKind::Opened, out);
    }

    pub(super) fn probe_timeline(
        &self,
        now: Timestamp,
        probe: ProbeId,
        kind: TimelineKind,
    ) -> Effect {
        Effect::Timeline(TimelineEntry {
            at: now,
            sensor: None,
            device: None,
            probe: Some(probe),
            incident: self
                .probes
                .get(&probe)
                .and_then(|p| p.incident.as_ref().map(|i| i.id)),
            simulated: false,
            kind,
        })
    }

    fn on_probe_connected(&mut self, now: Timestamp, probe: ProbeId, out: &mut Vec<Effect>) {
        let Some(p) = self.probes.get_mut(&probe) else {
            out.push(Effect::ControlRejected(Rejection::UnknownProbe));
            return;
        };
        if p.connected {
            return;
        }
        p.connected = true;
        let incident = p.incident.take();
        if let Some(inc) = incident {
            out.push(Effect::IncidentRecovered {
                incident: inc.id,
                at: now,
                simulated: false,
            });
            // Back inside a window covering the probe: closed without a recovery notification.
            match self.probe_quiet(probe) {
                Some(m) => out.push(Effect::Timeline(TimelineEntry {
                    at: now,
                    sensor: None,
                    device: None,
                    probe: Some(probe),
                    incident: Some(inc.id),
                    simulated: false,
                    kind: TimelineKind::RecoveredInMaintenance {
                        window: m.window,
                        name: m.name,
                    },
                })),
                None => self.notify(now, &inc, EventKind::Recovered, out),
            }
        }
        if let Some(p) = self.probes.get_mut(&probe) {
            p.scheduled.clear();
        }
        out.push(Effect::Timeline(TimelineEntry {
            at: now,
            sensor: None,
            device: None,
            probe: Some(probe),
            incident: None,
            simulated: false,
            kind: TimelineKind::ProbeConnected,
        }));
        for id in self.probe_sensors(probe) {
            let was_blocking = self.blocks(id);
            self.touch(id);
            let mut wakes = Vec::new();
            if let Some(s) = self.sensors.get_mut(&id) {
                // State is reconciled from fresh scans; failures before the outage do not count.
                s.st.fail_streak = 0;
                s.st.streak_started = None;
                s.st.warn_streak = 0;
                s.st.suppressed_by = None;
                s.st.awaiting = None;
                if s.st.last_result.is_some() {
                    s.st.unknown_reason = Some(UnknownReason::AwaitingPollAfterReconnect);
                } else {
                    s.st.unknown_reason = Some(UnknownReason::NeverSampled);
                }
                if !Self::halted(s) {
                    wakes = Self::first_poll_plan(s, now);
                }
                if s.cfg.push.is_some() {
                    s.push_anchor = now;
                    s.stale_check = None;
                }
            }
            for (at, k) in wakes {
                self.push_wake(at, k);
            }
            self.arm_stale(id);
            if was_blocking {
                self.queue_dependents(id);
            }
        }
        self.process_reeval(now, out);
    }
}
