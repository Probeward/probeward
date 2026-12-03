//! The journal writer: incidents, notifications and the timeline, written in the order the
//! engine produced them.
//!
//! The loop hands every incident, notification and timeline effect to this task and never
//! waits for it. The queue is unbounded on purpose: these effects are rare (state changes, not
//! samples), and losing an incident or a page is worse than holding memory while the database
//! is away. Its depth is reported; above [`super::health::JOURNAL_SATURATED`] the pipeline
//! counts as unhealthy (so the heartbeat stops), and timeline-only entries are dropped and
//! counted from then on. Incident and notification effects are never dropped.
//!
//! Engine snapshots go through the same queue: one is handed to the snapshot saver only once
//! everything queued before it is written. A snapshot stored ahead of its incident and
//! notification would make a restarted engine believe a page went out that never did; the
//! other way round, a restart from an older snapshot at worst pages twice. At most one
//! snapshot waits in the queue; the loop takes a newer one once it has gone through.
//!
//! A write that fails because the database is unreachable is retried until it succeeds, with
//! a growing pause, before anything after it is written, so order is kept. A write the
//! database refuses outright (for example an incident for a sensor deleted meanwhile) is
//! logged, counted and skipped.

use super::bundle::Bundle;
use super::health::{JOURNAL_SATURATED, LoopHealth};
use super::writers::{SnapshotJob, is_transient};
use crate::catalog::{ChannelName, SensorCatalog, resolve_channel_names};
use crate::clock::Clock;
use crate::dto::IncidentDto;
use crate::events::{EventBus, ServerEvent};
use crate::notify::payload::{self, Lookup, trigger_text};
use probeward_engine::{
    Acknowledgement, Effect, Incident, IncidentSubject as EngineSubject, NotificationEvent,
    SensorStatus, Severity, TimelineEntry, TimelineKind as EK, Trigger,
};
use probeward_model::{
    ChannelKey, DeviceId, Freshness, Health, IncidentId, SensorId, Timestamp, UserId,
};
use probeward_store::{
    Actor, Error, IncidentSubject, NewEvent, NewIncident, NewTimelineEntry, Store, TimelineKind,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot, watch};

pub enum JournalItem {
    Effect(Box<Effect>),
    /// A missed interval, already rate-limited by the loop.
    Missed {
        sensor: SensorId,
        slot: Timestamp,
        total: u64,
    },
    /// Channel names and units a poll reported, to be stored as the sensor's latest.
    Descriptors {
        sensor: SensorId,
        descriptors: Vec<probeward_model::ChannelDescriptor>,
        observed_at: Timestamp,
    },
    /// The messages a receiver sensor matched in a poll, kept for the sensor's page. Never
    /// dropped under saturation, like incidents: they are what a person reads to see why a
    /// receiver sensor changed.
    Events {
        sensor: SensorId,
        events: Vec<probeward_model::SensorEvent>,
    },
    /// Answered once everything before it is written.
    Barrier(oneshot::Sender<()>),
    /// Handed to the snapshot saver once everything before it is written.
    Snapshot(SnapshotJob),
}

impl JournalItem {
    fn timeline_only(&self) -> bool {
        match self {
            JournalItem::Effect(e) => matches!(**e, Effect::Timeline(_)),
            JournalItem::Missed { .. } => true,
            _ => false,
        }
    }
}

/// The loop's side of the journal queue.
#[derive(Clone)]
pub struct JournalTx {
    tx: mpsc::UnboundedSender<JournalItem>,
    health: Arc<LoopHealth>,
}

impl JournalTx {
    pub fn push(&self, item: JournalItem) {
        let depth = self.health.journal_pending.load(Ordering::Relaxed);
        if depth > JOURNAL_SATURATED && item.timeline_only() {
            self.health.timeline_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.health.journal_pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.send(item).is_err() {
            self.health.journal_pending.fetch_sub(1, Ordering::Relaxed);
            tracing::error!("the journal writer is gone; an effect was not written");
        }
    }

    /// Whether a snapshot already waits in the queue, so a newer one need not be taken yet.
    pub fn snapshot_waiting(&self) -> bool {
        self.health.snapshot_queued.load(Ordering::Relaxed)
    }

    /// Queue a snapshot behind everything pushed so far. Never dropped under saturation:
    /// only timeline entries are.
    pub fn push_snapshot(&self, job: SnapshotJob) {
        self.health.snapshot_queued.store(true, Ordering::Relaxed);
        self.push(JournalItem::Snapshot(job));
    }
}

pub fn channel(health: Arc<LoopHealth>) -> (JournalTx, mpsc::UnboundedReceiver<JournalItem>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (JournalTx { tx, health }, rx)
}

pub struct Journal {
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    pub events: EventBus,
    pub catalog: Arc<dyn SensorCatalog>,
    pub bundle: watch::Receiver<Arc<Bundle>>,
    pub health: Arc<LoopHealth>,
    pub delivery_wake: Arc<Notify>,
    /// Used when no public URL is stored in the settings.
    pub default_public_url: String,
    /// Where snapshots go once they come up in the queue.
    pub snapshots: Option<watch::Sender<Option<SnapshotJob>>>,
    users: HashMap<UserId, String>,
    /// What polls reported about each sensor's channels, loaded when a notification or incident
    /// first needs it and dropped when newer descriptors are written.
    reported: HashMap<SensorId, Vec<probeward_model::ChannelDescriptor>>,
}

impl Journal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Store,
        clock: Arc<dyn Clock>,
        events: EventBus,
        catalog: Arc<dyn SensorCatalog>,
        bundle: watch::Receiver<Arc<Bundle>>,
        health: Arc<LoopHealth>,
        delivery_wake: Arc<Notify>,
        default_public_url: String,
    ) -> Self {
        Journal {
            store,
            clock,
            events,
            catalog,
            bundle,
            health,
            delivery_wake,
            default_public_url,
            snapshots: None,
            users: HashMap::new(),
            reported: HashMap::new(),
        }
    }

    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<JournalItem>) {
        let mut pending: Option<JournalItem> = None;
        loop {
            let item = match pending.take() {
                Some(i) => i,
                None => match rx.recv().await {
                    Some(i) => i,
                    None => return,
                },
            };
            self.health.journal_pending.fetch_sub(1, Ordering::Relaxed);
            // Consecutive timeline entries go in one statement.
            if item.timeline_only() {
                let mut batch = vec![item];
                while batch.len() < 500 {
                    match rx.try_recv() {
                        Ok(next) if next.timeline_only() => {
                            self.health.journal_pending.fetch_sub(1, Ordering::Relaxed);
                            batch.push(next);
                        }
                        Ok(next) => {
                            pending = Some(next);
                            // It is counted again when taken from `pending`.
                            self.health.journal_pending.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let entries: Vec<NewTimelineEntry> = {
                    let bundle = self.bundle.borrow().clone();
                    let mut out = Vec::with_capacity(batch.len());
                    for i in &batch {
                        match i {
                            JournalItem::Effect(e) => {
                                if let Effect::Timeline(t) = e.as_ref() {
                                    out.push(self.timeline_entry(&bundle, t))
                                }
                            }
                            JournalItem::Missed {
                                sensor,
                                slot,
                                total,
                            } => out.push(missed_entry(&bundle, *sensor, *slot, *total)),
                            _ => {}
                        }
                    }
                    out
                };
                self.resolve_actor_names(&entries).await;
                let entries: Vec<NewTimelineEntry> =
                    entries.into_iter().map(|e| self.name_actor(e)).collect();
                let store = self.store.clone();
                self.retrying("timeline", || {
                    let store = store.clone();
                    let entries = entries.clone();
                    async move { store.timeline().append(&entries).await.map(|_| ()) }
                })
                .await;
                continue;
            }
            match item {
                JournalItem::Barrier(tx) => {
                    let _ = tx.send(());
                }
                JournalItem::Snapshot(job) => {
                    self.health.snapshot_queued.store(false, Ordering::Relaxed);
                    if let Some(s) = &self.snapshots {
                        s.send_replace(Some(job));
                    }
                }
                JournalItem::Descriptors {
                    sensor,
                    descriptors,
                    observed_at,
                } => {
                    let store = self.store.clone();
                    self.retrying("channel descriptors", || {
                        let store = store.clone();
                        let descriptors = descriptors.clone();
                        async move {
                            store
                                .sensor_channels()
                                .record(sensor, &descriptors, observed_at)
                                .await
                        }
                    })
                    .await;
                    self.reported.remove(&sensor);
                }
                JournalItem::Events { sensor, events } => {
                    let store = self.store.clone();
                    self.retrying("sensor events", || {
                        let store = store.clone();
                        let events = events.clone();
                        async move { store.sensor_events().record(sensor, &events).await }
                    })
                    .await;
                }
                JournalItem::Effect(effect) => self.effect(*effect).await,
                JournalItem::Missed { .. } => {}
            }
        }
    }

    /// Run `op` until it succeeds or fails for a reason retrying cannot fix.
    async fn retrying<T, F, Fut>(&self, what: &str, mut op: F) -> Option<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, Error>>,
    {
        let mut pause = Duration::from_millis(250);
        loop {
            match op().await {
                Ok(v) => {
                    if self.health.journal_failing.swap(false, Ordering::Relaxed) {
                        tracing::info!("journal writes work again");
                        self.health.set_write_error(None);
                    }
                    return Some(v);
                }
                Err(e) if is_transient(&e) => {
                    if !self.health.journal_failing.swap(true, Ordering::Relaxed) {
                        tracing::error!(error = %e, what, "cannot write to the database; holding incidents and notifications and retrying");
                    }
                    self.health.set_write_error(Some(format!("{what}: {e}")));
                    // I/O pacing, not monitoring logic: real time, so retries continue in
                    // tests that hold the injected clock still.
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_secs(5));
                }
                Err(e) => {
                    self.health.journal_skipped.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(error = %e, what, "the database refused a journal write; skipped");
                    return None;
                }
            }
        }
    }

    async fn effect(&mut self, effect: Effect) {
        match effect {
            Effect::IncidentOpened(inc) => self.incident_opened(inc).await,
            Effect::IncidentRepeated { incident, .. } => self.publish_changed(incident).await,
            Effect::IncidentRecovered { incident, at, .. }
            | Effect::IncidentClosed { incident, at, .. } => {
                self.incident_closed(incident, at).await
            }
            Effect::IncidentAcknowledged {
                incident,
                at,
                acknowledgement,
            } => self.acknowledged(incident, at, acknowledgement).await,
            Effect::Notify(ev) => self.notify(*ev).await,
            other => {
                tracing::debug!(?other, "journal ignores an effect it does not write");
            }
        }
    }

    async fn incident_opened(&mut self, inc: Incident) {
        let bundle = self.bundle.borrow().clone();
        let subject = match inc.subject {
            EngineSubject::Sensor { sensor, .. } => IncidentSubject::Sensor(sensor),
            EngineSubject::Probe { probe } => IncidentSubject::Probe(probe),
        };
        let sensor = match inc.subject {
            EngineSubject::Sensor { sensor, .. } => Some(sensor),
            EngineSubject::Probe { .. } => None,
        };
        let names = match sensor {
            Some(s) => self.channel_names(&bundle, s).await,
            None => Vec::new(),
        };
        let new = NewIncident {
            id: inc.id,
            subject,
            severity: severity_label(&inc).into(),
            summary: incident_summary(&bundle, &inc, &names),
            opened_at: inc.opened_at,
            simulated: inc.simulated,
            facts: serde_json::to_value(&inc).unwrap_or_default(),
        };
        let store = self.store.clone();
        let opened = self
            .retrying("incident", || {
                let store = store.clone();
                let new = new.clone();
                async move {
                    let incidents = store.incidents();
                    match incidents.open(&new).await {
                        Ok(i) => Ok(i),
                        Err(Error::Conflict(_)) => {
                            // An incident left open by an earlier run the engine no longer
                            // knows (a lost snapshot): close it, then open this one.
                            if let Some(stale) = incidents.open_for(new.subject).await? {
                                tracing::warn!(stale = %stale.id, "closing an incident the engine no longer tracks");
                                match incidents.close(stale.id, new.opened_at).await {
                                    Ok(_) | Err(Error::Conflict(_)) => {}
                                    Err(e) => return Err(e),
                                }
                            }
                            incidents.open(&new).await
                        }
                        Err(e) => Err(e),
                    }
                }
            })
            .await;
        match opened {
            Some(i) => {
                self.events.publish(ServerEvent::IncidentOpened {
                    incident: IncidentDto::from(&i),
                });
                // A Warden session is extra help, never part of alerting: a failure here is
                // logged and the incident goes on as it would without one.
                let now = self.clock.now();
                if let Err(e) =
                    crate::wardens::incident_opened(&self.store, &self.events, &i, now).await
                {
                    tracing::warn!(error = %e, incident = %i.id, "could not queue a Warden session");
                }
            }
            None => tracing::warn!(incident = %inc.id, sensor = ?sensor, "incident not stored"),
        }
    }

    async fn publish_changed(&self, id: IncidentId) {
        if let Ok(i) = self.store.incidents().get(id).await {
            self.events.publish(ServerEvent::IncidentChanged {
                incident: IncidentDto::from(&i),
            });
        }
    }

    async fn incident_closed(&mut self, id: IncidentId, at: Timestamp) {
        let store = self.store.clone();
        let closed = self
            .retrying("incident close", || {
                let store = store.clone();
                async move {
                    match store.incidents().close(id, at).await {
                        Ok(i) => Ok(Some(i)),
                        // Already closed, or never stored: nothing left to do.
                        Err(Error::Conflict(_)) | Err(Error::NotFound { .. }) => Ok(None),
                        Err(e) => Err(e),
                    }
                }
            })
            .await
            .flatten();
        if let Some(i) = closed {
            self.events.publish(ServerEvent::IncidentClosed {
                incident: IncidentDto::from(&i),
            });
            if let Err(e) = crate::wardens::incident_closed(&self.store, &self.events, id, at).await
            {
                tracing::warn!(error = %e, incident = %id, "could not end the incident's Warden sessions");
            }
        }
    }

    async fn acknowledged(&mut self, id: IncidentId, at: Timestamp, ack: Acknowledgement) {
        let store = self.store.clone();
        let by = ack.by;
        let done = self
            .retrying("acknowledgement", || {
                let store = store.clone();
                let note = ack.note.clone();
                async move {
                    match store
                        .incidents()
                        .acknowledge(id, by, note.as_deref(), at)
                        .await
                    {
                        Ok(i) => Ok(Some(i)),
                        Err(Error::Conflict(_)) | Err(Error::NotFound { .. }) => Ok(None),
                        Err(e) => Err(e),
                    }
                }
            })
            .await
            .flatten();
        if let Some(i) = done {
            self.events.publish(ServerEvent::IncidentChanged {
                incident: IncidentDto::from(&i),
            });
        }
    }

    async fn user_name(&mut self, id: UserId) -> Option<String> {
        if let Some(n) = self.users.get(&id) {
            return Some(n.clone());
        }
        match self.store.users().get(id).await {
            Ok(u) => {
                let n = u.display_name.unwrap_or(u.username);
                self.users.insert(id, n.clone());
                Some(n)
            }
            Err(_) => None,
        }
    }

    async fn resolve_actor_names(&mut self, entries: &[NewTimelineEntry]) {
        for e in entries {
            if let Some(id) = acting_user(&e.detail) {
                self.user_name(id).await;
            }
        }
    }

    fn name_actor(&self, mut e: NewTimelineEntry) -> NewTimelineEntry {
        if let Some(id) = acting_user(&e.detail) {
            let name = self
                .users
                .get(&id)
                .cloned()
                .unwrap_or_else(|| id.to_string());
            e.summary = e.summary.replace("{user}", &name);
            e.actor = Actor::User { id, name };
        }
        e
    }

    /// The display name and unit of a channel for a timeline line. It cannot wait for the
    /// database, so channels only a poll reported show by key until a notification or incident
    /// has loaded them.
    fn channel_label(
        &self,
        bundle: &Bundle,
        sensor: Option<SensorId>,
        channel: &ChannelKey,
    ) -> (String, String) {
        let fallback = (channel.as_str().to_owned(), String::new());
        let Some(spec) = sensor.and_then(|s| bundle.sensors.get(&s)) else {
            return fallback;
        };
        let kind = self.catalog.kind(&spec.kind);
        let declared = self.catalog.declared_channels(&spec.kind, &spec.params);
        let reported = sensor
            .and_then(|s| self.reported.get(&s))
            .map_or(&[][..], Vec::as_slice);
        resolve_channel_names(kind.as_ref(), &declared, reported)
            .into_iter()
            .find(|c| c.key == channel.as_str())
            .map_or(fallback, |c| (c.name, c.unit))
    }

    fn timeline_entry(&self, bundle: &Bundle, t: &TimelineEntry) -> NewTimelineEntry {
        let s = t.sensor.map(|s| sensor_label(bundle, s));
        let subject = s.clone().unwrap_or_else(|| {
            t.probe
                .and_then(|p| bundle.config.probes.iter().find(|x| x.id == p))
                .map(|p| format!("Probe {}", p.name))
                .unwrap_or_else(|| "A removed node".into())
        });
        let sim = if t.simulated { "SIMULATED: " } else { "" };
        let (kind, summary) = match &t.kind {
            EK::StateChanged { before, after } => (
                TimelineKind::StateChange,
                format!("{sim}{subject}: {} → {}", describe(before), describe(after)),
            ),
            EK::Suppressed { by, reason, .. } => (
                TimelineKind::Suppression,
                format!(
                    "{subject} is failing but suppressed by {}: {reason}",
                    sensor_label(bundle, *by)
                ),
            ),
            EK::SuppressionLifted { reason, .. } => (
                TimelineKind::Suppression,
                format!("{subject} is no longer suppressed: {reason}"),
            ),
            EK::AwaitingDependency { dependency } => (
                TimelineKind::Suppression,
                format!(
                    "{subject} reached its failure count; checking {} before paging",
                    sensor_label(bundle, *dependency)
                ),
            ),
            EK::NotSuppressed { reason, .. } => (
                TimelineKind::Suppression,
                format!("{subject} is failing and is not suppressed: {reason}"),
            ),
            EK::HeldWhileSettling { reason } => (
                TimelineKind::Suppression,
                format!("{subject} is failing and no incident opens yet: {reason}"),
            ),
            EK::Acknowledged { note, .. } => (
                TimelineKind::ControlAction,
                format!(
                    "{{user}} acknowledged {subject}{}",
                    note.as_ref().map(|n| format!(": {n}")).unwrap_or_default()
                ),
            ),
            EK::PauseStarted { until, reason, .. } => (
                TimelineKind::ControlAction,
                format!(
                    "{subject} paused{}{}",
                    until
                        .map(|u| format!(" until {}", u.to_rfc3339()))
                        .unwrap_or_default(),
                    reason
                        .as_ref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                ),
            ),
            EK::PauseEnded { expired } => (
                TimelineKind::ControlAction,
                if *expired {
                    format!("Timed pause of {subject} expired; polling before deciding health")
                } else {
                    format!("{subject} resumed")
                },
            ),
            EK::ScanNow { by, started } => (
                TimelineKind::ControlAction,
                format!(
                    "Scan now on {subject}{}{}",
                    if by.is_some() { " by {user}" } else { "" },
                    if *started {
                        ""
                    } else {
                        " (a poll was already running or queued)"
                    }
                ),
            ),
            EK::AnomalyStarted {
                channel,
                breach,
                value,
                lower,
                upper,
                ..
            } => {
                let (name, unit) = self.channel_label(bundle, t.sensor, channel);
                (
                    TimelineKind::Anomaly,
                    format!(
                        "{subject}: {name} is {} its usual range ({} against {} to {})",
                        match breach {
                            probeward_model::Breach::Above => "above",
                            probeward_model::Breach::Below => "below",
                        },
                        payload::with_unit(*value, &unit),
                        payload::fmt_number(*lower),
                        payload::with_unit(*upper, &unit),
                    ),
                )
            }
            EK::AnomalyEnded { channel, reason } => {
                let (name, _) = self.channel_label(bundle, t.sensor, channel);
                (
                    TimelineKind::Anomaly,
                    format!("{subject}: {name} anomaly ended: {reason}"),
                )
            }
            EK::SimulationStarted { .. } => (
                TimelineKind::Simulation,
                format!("SIMULATED error started on {subject} by {{user}}"),
            ),
            EK::SimulationCleared { .. } => (
                TimelineKind::Simulation,
                format!("SIMULATED error on {subject} cleared by {{user}}"),
            ),
            EK::SimulationEndedByRealFailure => (
                TimelineKind::Simulation,
                format!("Simulation on {subject} ended: a real failure was confirmed"),
            ),
            EK::ProbeDisconnected => (
                TimelineKind::StateChange,
                format!("{subject} stopped reporting"),
            ),
            EK::ProbeConnected => (TimelineKind::StateChange, format!("{subject} is reporting")),
            EK::SensorRemoved => (
                TimelineKind::StateChange,
                format!("{subject} was removed from the configuration"),
            ),
            EK::ProbeRemoved => (
                TimelineKind::StateChange,
                format!("{subject} was removed from the configuration"),
            ),
            // Schedule and maintenance entries share the existing kinds; `detail.type` tells
            // them apart.
            EK::ScheduleClosed { name, until, .. } => (
                TimelineKind::StateChange,
                format!(
                    "{subject} is outside its monitoring schedule {name}{}; not polled",
                    until
                        .map(|u| format!(" until {}", u.to_rfc3339()))
                        .unwrap_or_default()
                ),
            ),
            EK::ScheduleOpened { name, .. } => (
                TimelineKind::StateChange,
                format!(
                    "Monitoring schedule {name} opened for {subject}; polling before deciding health"
                ),
            ),
            EK::MaintenanceStarted {
                name,
                until,
                stop_polling,
                ..
            } => (
                TimelineKind::StateChange,
                format!(
                    "{subject} is in maintenance window {name} until {}{}",
                    until.to_rfc3339(),
                    if *stop_polling {
                        "; polling stopped"
                    } else {
                        ""
                    }
                ),
            ),
            EK::MaintenanceEnded { name, .. } => (
                TimelineKind::StateChange,
                format!(
                    "Maintenance window {name} ended for {subject}; polling before deciding health"
                ),
            ),
            EK::RecoveredInMaintenance { name, .. } => (
                TimelineKind::StateChange,
                format!(
                    "{sim}{subject} recovered during maintenance window {name}; closed without a notification"
                ),
            ),
            EK::ProbeLossHeld { name, until, .. } => (
                TimelineKind::StateChange,
                format!(
                    "{subject} stopped reporting during maintenance window {name}; an incident opens only if it is still away at {}",
                    until.to_rfc3339()
                ),
            ),
            EK::NotificationHeld {
                destinations, name, ..
            } => (
                TimelineKind::Delivery,
                format!(
                    "{sim}Notification about {subject} held for {}: notification schedule {name} is closed",
                    destination_count(destinations.len())
                ),
            ),
            EK::DelayedNotificationSent {
                destinations, name, ..
            } => (
                TimelineKind::Delivery,
                format!(
                    "{sim}Delayed notification about {subject} sent to {}: notification schedule {name} opened",
                    destination_count(destinations.len())
                ),
            ),
        };
        let mut detail = serde_json::to_value(&t.kind).unwrap_or_default();
        if let Some(o) = detail.as_object_mut() {
            o.insert("simulated".into(), t.simulated.into());
        }
        let mut e = NewTimelineEntry::new(t.at, kind, summary);
        e.sensor_id = t.sensor;
        e.device_id = t.device;
        e.probe_id = t.probe;
        e.incident_id = t.incident;
        e.detail = detail;
        e
    }

    /// Every channel of `sensor` with its name, unit and value labels, resolved as the API does:
    /// parameters, then the template, then what polls reported. Parameters and the template are
    /// at hand; what polls reported is one bounded query the first time, then kept until the
    /// sensor's descriptors change.
    async fn channel_names(&mut self, bundle: &Bundle, sensor: SensorId) -> Vec<ChannelName> {
        let spec = bundle.sensors.get(&sensor);
        let kind = spec.and_then(|s| self.catalog.kind(&s.kind));
        let declared = spec
            .map(|s| self.catalog.declared_channels(&s.kind, &s.params))
            .unwrap_or_default();
        if !self.reported.contains_key(&sensor) {
            let found = match self.store.sensor_channels().for_sensor(sensor).await {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!(error = %e, "cannot read channel names; notifications use the template's");
                    Vec::new()
                }
            };
            self.reported.insert(sensor, found);
        }
        let reported = self.reported.get(&sensor).map_or(&[][..], Vec::as_slice);
        resolve_channel_names(kind.as_ref(), &declared, reported)
    }

    async fn public_url(&self) -> String {
        match self.store.settings().public_url().await {
            Ok(Some(u)) if !u.trim().is_empty() => u,
            _ => self.default_public_url.clone(),
        }
    }

    async fn notify(&mut self, ev: NotificationEvent) {
        let mut ids = Vec::new();
        if let Some(a) = &ev.acknowledged {
            ids.push(a.by);
        }
        if let Trigger::Simulated { by } = &ev.trigger {
            ids.push(*by);
        }
        let mut users = HashMap::new();
        for id in ids {
            if let Some(n) = self.user_name(id).await {
                users.insert(id, n);
            }
        }
        let public = self.public_url().await;
        let bundle = self.bundle.borrow().clone();
        let names = match &ev.sensor {
            Some(s) => self.channel_names(&bundle, s.id).await,
            None => Vec::new(),
        };
        let lookup = JournalLookup {
            bundle: &bundle,
            names: &names,
            users: &users,
            public: &public,
        };
        let p = payload::build(&ev, &lookup);
        let body = match serde_json::to_value(&p) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "cannot serialise a notification payload");
                return;
            }
        };
        let wanted: Vec<uuid::Uuid> = ev.destinations.iter().map(|d| d.0).collect();
        let store = self.store.clone();
        let (event_id, incident, at) = (ev.event_id, ev.incident, ev.at);
        let event_type = p.event_type.as_str().to_owned();
        let stored = self
            .retrying("notification", || {
                let store = store.clone();
                let wanted = wanted.clone();
                let body = body.clone();
                let event_type = event_type.clone();
                async move {
                    // A destination deleted since the rule was resolved is left out, so it cannot
                    // hold up the others.
                    let existing: Vec<uuid::Uuid> = sqlx::query_scalar(
                        "SELECT id FROM notification_destinations WHERE id = ANY($1)",
                    )
                    .bind(&wanted)
                    .fetch_all(store.pool())
                    .await
                    .map_err(Error::from)?;
                    if existing.is_empty() {
                        return Ok(false);
                    }
                    let mut new = NewEvent {
                        id: event_id,
                        event_type,
                        incident_id: Some(incident),
                        payload: body,
                        created_at: at,
                        destinations: existing
                            .into_iter()
                            .map(probeward_model::DestinationId)
                            .collect(),
                    };
                    match store.notifications().enqueue(&new).await {
                        Ok(()) => {}
                        // The incident row was refused earlier: keep the page without the link.
                        Err(e) if e.sql_state().as_deref() == Some("23503") => {
                            new.incident_id = None;
                            store.notifications().enqueue(&new).await?;
                        }
                        // Already stored by an earlier attempt whose answer was lost.
                        Err(Error::Conflict(_)) => {}
                        Err(e) => return Err(e),
                    }
                    Ok(true)
                }
            })
            .await
            .unwrap_or(false);
        if stored {
            self.delivery_wake.notify_one();
        } else {
            tracing::info!(event = %ev.event_id, "notification has no existing destination; nothing to deliver");
        }
    }
}

/// The user behind a control action's timeline entry. (`by` in a suppression names a sensor.)
fn acting_user(detail: &serde_json::Value) -> Option<UserId> {
    let user_kinds = [
        "acknowledged",
        "pause_started",
        "scan_now",
        "simulation_started",
        "simulation_cleared",
    ];
    let t = detail.get("type")?.as_str()?;
    if !user_kinds.contains(&t) {
        return None;
    }
    let id = uuid::Uuid::parse_str(detail.get("by")?.as_str()?).ok()?;
    Some(UserId(id))
}

struct JournalLookup<'a> {
    bundle: &'a Bundle,
    /// The event's sensor's channels, resolved the way the API resolves them.
    names: &'a [ChannelName],
    users: &'a HashMap<UserId, String>,
    public: &'a str,
}

impl Lookup for JournalLookup<'_> {
    fn channel(&self, _kind: &str, key: &ChannelKey) -> Option<(String, String)> {
        let c = self.names.iter().find(|c| c.key == key.as_str())?;
        Some((c.name.clone(), c.unit.clone()))
    }

    fn value_label(&self, key: &ChannelKey, value: f64) -> Option<String> {
        self.names
            .iter()
            .find(|c| c.key == key.as_str())?
            .label_for(value)
            .map(|l| l.label.clone())
    }

    fn device_address(&self, device: DeviceId) -> Option<IpAddr> {
        self.bundle.devices.get(&device).map(|d| d.address)
    }

    fn user_name(&self, user: UserId) -> Option<String> {
        self.users.get(&user).cloned()
    }

    fn public_url(&self) -> &str {
        self.public
    }
}

/// The stored severity: what the engine decided. Whether it came from failing polls or from
/// limits is in the incident's trigger, not here.
fn severity_label(inc: &Incident) -> &'static str {
    match (&inc.trigger, inc.severity) {
        (Trigger::ProbeNotReporting, _) => "probe_lost",
        (_, Severity::Warning) => "warning",
        (_, Severity::Down) => "down",
    }
}

/// `HTTP on web1`.
pub fn sensor_label(bundle: &Bundle, id: SensorId) -> String {
    match bundle.config.sensors.iter().find(|s| s.id == id) {
        Some(s) => match bundle.devices.get(&s.device) {
            Some(d) => format!("{} on {}", s.name, d.name),
            None => s.name.clone(),
        },
        None => format!("sensor {id}"),
    }
}

fn incident_summary(bundle: &Bundle, inc: &Incident, names: &[ChannelName]) -> String {
    let what = match inc.subject {
        EngineSubject::Sensor { sensor, .. } => sensor_label(bundle, sensor),
        EngineSubject::Probe { probe } => bundle
            .config
            .probes
            .iter()
            .find(|p| p.id == probe)
            .map(|p| format!("Probe {}", p.name))
            .unwrap_or_else(|| "A probe".into()),
    };
    let t = match &inc.trigger {
        Trigger::Limit {
            channel,
            value,
            bound,
            limit,
            health,
        } => {
            let meta = names.iter().find(|c| c.key == channel.as_str());
            let (name, unit) = meta
                .map(|c| (c.name.clone(), c.unit.clone()))
                .unwrap_or_else(|| (channel.0.clone(), String::new()));
            payload::TriggerInfo::Limit {
                channel: payload::ChannelInfo {
                    key: channel.0.clone(),
                    name,
                    unit,
                },
                value: *value,
                value_label: meta
                    .and_then(|c| c.label_for(*value))
                    .map(|l| l.label.clone()),
                limit: *limit,
                bound: *bound,
                health: *health,
            }
        }
        Trigger::Failure { kind, message } => payload::TriggerInfo::Failure {
            kind: *kind,
            message: message.clone(),
        },
        Trigger::Verdict { health, message } => payload::TriggerInfo::Verdict {
            health: *health,
            message: message.clone(),
        },
        Trigger::Simulated { by } => payload::TriggerInfo::Simulated {
            by_user_id: by.0,
            by_name: None,
        },
        Trigger::ProbeNotReporting => payload::TriggerInfo::ProbeNotReporting,
    };
    let sim = if inc.simulated { "SIMULATED: " } else { "" };
    format!("{sim}{what}: {}", trigger_text(&t))
}

fn missed_entry(
    bundle: &Bundle,
    sensor: SensorId,
    slot: Timestamp,
    total: u64,
) -> NewTimelineEntry {
    let mut e = NewTimelineEntry::new(
        slot,
        TimelineKind::StateChange,
        format!(
            "{} missed a polling interval: the previous poll was still running ({total} missed so far)",
            sensor_label(bundle, sensor)
        ),
    );
    e.sensor_id = Some(sensor);
    e.detail = serde_json::json!({"type": "interval_missed", "slot": slot, "total": total});
    e
}

fn destination_count(n: usize) -> String {
    if n == 1 {
        "1 destination".into()
    } else {
        format!("{n} destinations")
    }
}

/// `up`, `down (suppressed)`, `collection failure`, `unknown`, `paused`.
pub fn describe(s: &SensorStatus) -> String {
    let base = match s.freshness {
        Freshness::Unknown => "unknown".to_owned(),
        Freshness::CollectionFailure => "collection failure".to_owned(),
        Freshness::Fresh => match s.health {
            Some(Health::Up) => "up".to_owned(),
            Some(Health::Warning) => "warning".to_owned(),
            Some(Health::Down) => "down".to_owned(),
            None => "unknown".to_owned(),
        },
    };
    let mut tags = Vec::new();
    if s.handling.paused {
        tags.push("paused");
    }
    if s.handling.suppressed_by.is_some() {
        tags.push("suppressed");
    }
    if s.handling.acknowledged {
        tags.push("acknowledged");
    }
    if s.handling.simulated {
        tags.push("simulated");
    }
    if s.handling.maintenance.is_some() {
        tags.push("maintenance");
    }
    if s.handling.outside_schedule.is_some() {
        tags.push("outside schedule");
    }
    if tags.is_empty() {
        base
    } else {
        format!("{base} ({})", tags.join(", "))
    }
}
