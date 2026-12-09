//! Inputs, effects and the observation types they carry.

use crate::config::DependencyKind;
use probeward_model::{
    BandState, Breach, ChannelKey, ChannelValue, DestinationId, DeviceId, EventId, FailureKind,
    Freshness, GroupId, Health, IncidentId, MaintenanceWindowId, PollOutcome, ProbeId, ScheduleId,
    SensorId, Timestamp, UserId,
};
use serde::{Deserialize, Serialize};

/// Identifies one poll the engine asked for. A result is accepted only for the poll that is
/// currently running for its sensor; anything else (a late result after a timeout, a result for
/// a poll abandoned by a pause) is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PollId(pub u64);

/// Why a poll was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollReason {
    /// A slot on the sensor's regular grid.
    Regular,
    /// An operator's Scan Now.
    ScanNow,
    /// Another sensor that depends on this one is failing; this poll confirms whether this one
    /// is failing too before the dependent may page.
    Verification,
    /// A dependency recovered; the previously suppressed sensor is polled again promptly.
    DependencyRecovered,
    /// The sensor's timed pause expired or it was resumed: polled before health is decided.
    PauseEnded,
    /// First poll of a sensor that is overdue: new, restored after a restart, or on a probe
    /// that reconnected.
    CatchUp,
    /// A simulation was cleared; real state is reconciled from a fresh scan.
    SimulationCleared,
    /// The sensor's monitoring schedule opened: polled before health is decided.
    ScheduleOpened,
    /// A maintenance window covering the sensor ended: polled before health is decided.
    MaintenanceEnded,
}

impl PollReason {
    /// Polls that answer a question someone is waiting on jump the per-device queue.
    pub(crate) fn is_priority(self) -> bool {
        matches!(
            self,
            PollReason::ScanNow | PollReason::Verification | PollReason::DependencyRecovered
        )
    }
}

/// What to acknowledge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum AckTarget {
    Incident(IncidentId),
    /// The open incident of this sensor.
    Sensor(SensorId),
}

/// Something that happened, fed to [`crate::Engine::handle`].
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// Nothing but the passage of time. Timers due at or before `now` run on every input, so a
    /// tick is only needed when nothing else arrives.
    Tick,
    /// A poll the engine started has finished. `started` and `finished` are the runtime's
    /// measurements and are recorded with the sample.
    PollFinished {
        sensor: SensorId,
        poll: PollId,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
    },
    /// A historical sample a probe buffered while disconnected. It is recorded as history only:
    /// it never changes current state and never opens or closes an incident.
    ReplayedSample {
        sensor: SensorId,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
    },
    /// A push sensor's sender reported. This is the poll result of a sensor that is never
    /// polled: it is stored, evaluated against limits and counted towards the failure count
    /// exactly like a finished poll. `at` is when the report arrived. While the sensor is
    /// paused or its probe is not reporting the report is kept as history only.
    Pushed {
        sensor: SensorId,
        at: Timestamp,
        outcome: PollOutcome,
    },
    ScanNow {
        sensor: SensorId,
        by: Option<UserId>,
    },
    Acknowledge {
        target: AckTarget,
        by: UserId,
        note: Option<String>,
    },
    SimulateError {
        sensor: SensorId,
        by: UserId,
    },
    ClearSimulation {
        sensor: SensorId,
        by: UserId,
    },
    ProbeDisconnected {
        probe: ProbeId,
    },
    ProbeConnected {
        probe: ProbeId,
    },
    /// The runtime could not carry out a poll the engine started: it belongs to a remote probe
    /// that has no session at the moment, or the session ended while the poll was out. The
    /// poll is forgotten without a result: no sample, no failure counted, the device slot is
    /// freed. Only the poll that is currently running is affected; anything else is ignored.
    PollAbandoned {
        sensor: SensorId,
        poll: PollId,
    },
    /// The usual range of every watched channel for the 5-minute slot that starts at
    /// `slot_start`. It replaces the bands given before: a channel that is not listed has no
    /// band and is not evaluated. The runtime sends it at every slot boundary and after a
    /// restart; bands are not part of the engine's snapshot.
    Bands {
        slot_start: Timestamp,
        bands: Vec<(SensorId, ChannelKey, BandState)>,
    },
}

/// Why a sensor's freshness is `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnknownReason {
    /// The sensor has never completed a poll.
    NeverSampled,
    /// No poll has completed for [`crate::STALE_AFTER_INTERVALS`] intervals (plus the timeout).
    Stale { last_result: Option<Timestamp> },
    /// The sensor's probe is not reporting.
    ProbeNotReporting { probe: ProbeId },
    /// A pause just ended; the sensor is being polled before its health is decided.
    AwaitingPollAfterPause,
    /// The probe reconnected; the sensor is being polled afresh.
    AwaitingPollAfterReconnect,
    /// The monitoring schedule opened; the sensor is being polled before its health is decided.
    AwaitingPollAfterSchedule,
    /// A maintenance window that stopped polling ended; the sensor is being polled before its
    /// health is decided.
    AwaitingPollAfterMaintenance,
    /// A derived sensor has no source it can read, so there is nothing to decide from.
    SourcesUnknown,
    /// The sensor's credential is kept in an external store that cannot be read, so the target
    /// was not polled. Probeward's own configuration problem, not a verdict on the target.
    CredentialUnavailable,
}

/// The maintenance window a sensor is in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceHandling {
    pub window: MaintenanceWindowId,
    pub name: String,
    /// When the current occurrence ends.
    pub until: Timestamp,
    /// Polling is stopped too, as during a pause.
    pub stop_polling: bool,
}

/// The monitoring schedule a sensor is outside of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutsideScheduleHandling {
    pub schedule: ScheduleId,
    pub name: String,
    /// When the schedule next opens. `None` if it does not open within the look-ahead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
}

/// What the operator or the system is doing about a sensor. Never changes measured health.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handling {
    /// Its open incident is acknowledged.
    pub acknowledged: bool,
    pub paused: bool,
    /// Suppressed because this dependency is confirmed failing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by: Option<SensorId>,
    /// The sensor has reached its failure count, but this dependency is being polled first to
    /// tell a dead host from an independent failure. No page is sent while this is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awaiting_dependency: Option<SensorId>,
    /// A simulated error is active.
    pub simulated: bool,
    /// In a maintenance window: no incident opens and nothing is notified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<Box<MaintenanceHandling>>,
    /// Outside its monitoring schedule: not polled, no incident opens or repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_schedule: Option<Box<OutsideScheduleHandling>>,
}

/// The visible state of a sensor. A [`Effect::SensorStateChanged`] is emitted whenever it
/// changes; counters and timestamps are not part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    /// From the last successful poll. `None` until one succeeds.
    pub health: Option<Health>,
    pub freshness: Freshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<UnknownReason>,
    /// The last poll failed, or the last health is `Down`.
    pub failing: bool,
    pub handling: Handling,
}

/// A successful poll's result, kept as "last good sample".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GoodSample {
    pub started: Timestamp,
    pub finished: Timestamp,
    pub channels: Vec<ChannelValue>,
    pub health: Health,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// The last completed poll, successful or not.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastResult {
    pub started: Timestamp,
    pub finished: Timestamp,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Which bound of a channel's limits was crossed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitBound {
    ErrorMax,
    ErrorMin,
    WarnMax,
    WarnMin,
}

/// Why a sensor is failing or in warning: what triggered its incident.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Trigger {
    /// The poll failed (collection failure).
    Failure {
        kind: FailureKind,
        message: String,
    },
    /// A channel crossed a limit. The unit comes from the sensor template, which the engine
    /// does not know; the server adds it to the payload.
    Limit {
        channel: ChannelKey,
        value: f64,
        bound: LimitBound,
        limit: f64,
        health: Health,
    },
    /// The sensor's own verdict (for example an unexpected HTTP status).
    Verdict {
        health: Health,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Simulated {
        by: UserId,
    },
    ProbeNotReporting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Opened only when a notify rule opts in to warnings, and paged only to those rules.
    Warning,
    Down,
}

/// What an incident is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IncidentSubject {
    Sensor {
        sensor: SensorId,
        device: DeviceId,
        probe: ProbeId,
    },
    Probe {
        probe: ProbeId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledgement {
    pub by: UserId,
    pub at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An open incident.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: IncidentId,
    pub subject: IncidentSubject,
    pub severity: Severity,
    pub opened_at: Timestamp,
    pub trigger: Trigger,
    /// Opened by Simulate Error. Every notification about it is marked simulated.
    pub simulated: bool,
    /// Who was paged on opening. Repeats and the recovery go to the same destinations, less any
    /// that the notify rules have stopped naming since.
    pub destinations: Vec<DestinationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<Acknowledgement>,
    pub repeats_sent: u32,
    /// When the next repeat is due. `None` once acknowledged or when repeats are disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_repeat: Option<Timestamp>,
}

/// Why an incident was closed without a recovery notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// The sensor was removed from the configuration.
    SensorRemoved,
    /// The probe was removed from the configuration.
    ProbeRemoved,
    /// A warning incident was replaced by a down incident for the same sensor.
    Escalated,
    /// A simulated incident gave way to a real one.
    SupersededByRealFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Opened,
    Repeated,
    Recovered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorRef {
    pub id: SensorId,
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRef {
    pub id: DeviceId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRef {
    pub id: GroupId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRef {
    pub id: ProbeId,
    pub name: String,
}

/// The last good sample and how old it was when the event was built.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastGood {
    pub sample: GoodSample,
    pub age_secs: i64,
}

/// One link of a sensor's dependency chain, with that dependency's state when the event was
/// built.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DependencyLink {
    /// The sensor that depends.
    pub from: SensorId,
    pub sensor: SensorRef,
    pub device: DeviceRef,
    pub kind: DependencyKind,
    pub status: SensorStatus,
}

/// A check suppressed under an incident.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SuppressedCheck {
    pub sensor: SensorRef,
    pub device: DeviceRef,
    /// The dependency it is directly suppressed by.
    pub by: SensorId,
    pub reason: String,
}

/// One entry of a device's recent state changes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StateChangeSummary {
    pub at: Timestamp,
    pub sensor: SensorId,
    pub sensor_name: String,
    pub before: SensorStatus,
    pub after: SensorStatus,
}

/// A notification to deliver. It carries everything the webhook payload needs except
/// what only the server knows (schema version, links, channel units, the `test` event type).
/// The server delivers it to each of `destinations`, and retries reuse `event_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub event_id: EventId,
    pub kind: EventKind,
    /// Caused by Simulate Error. The payload's event type is then `simulated`.
    pub simulated: bool,
    pub at: Timestamp,
    pub incident: IncidentId,
    pub severity: Severity,
    pub opened_at: Timestamp,
    /// 1 for the first repeat, and so on. 0 for opened and recovered.
    pub repeat_number: u32,
    pub probe: ProbeRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceRef>,
    /// Outermost group first. Empty for a probe incident or a device directly under its probe.
    pub group_path: Vec<GroupRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<SensorRef>,
    /// The sensor's current state. `None` for a probe incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SensorStatus>,
    pub trigger: Trigger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good: Option<LastGood>,
    /// Every sensor this one depends on, directly or transitively, nearest first.
    pub dependency_path: Vec<DependencyLink>,
    /// Checks currently suppressed under this incident, directly or transitively.
    pub suppressed: Vec<SuppressedCheck>,
    /// The device's most recent state changes, oldest first.
    pub recent_changes: Vec<StateChangeSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<Acknowledgement>,
    pub destinations: Vec<DestinationId>,
    /// Sent when the destinations' notification schedule opened, after the incident had
    /// opened outside it.
    #[serde(default)]
    pub delayed: bool,
}

impl NotificationEvent {
    /// The payload event type: `simulated` for anything caused by Simulate Error,
    /// otherwise `opened`, `repeated` or `recovered`. (`test` is the server's own.)
    pub fn payload_event_type(&self) -> &'static str {
        if self.simulated {
            return "simulated";
        }
        match self.kind {
            EventKind::Opened => "opened",
            EventKind::Repeated => "repeated",
            EventKind::Recovered => "recovered",
        }
    }
}

/// A timeline entry: state changes, suppressions with their reason, control actions,
/// simulations and probe connectivity. Incident lifecycle has its own effects.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<SensorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<IncidentId>,
    pub simulated: bool,
    pub kind: TimelineKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TimelineKind {
    StateChanged {
        before: SensorStatus,
        after: SensorStatus,
    },
    /// A failing sensor is suppressed: no incident, no page. `root` is the end of the chain
    /// (for example the switch when a server's ping is itself suppressed by the switch).
    Suppressed {
        by: SensorId,
        root: SensorId,
        reason: String,
    },
    /// Suppression ended. `repolled` is true when the dependency recovered and the sensor is
    /// being polled again, with its failure count starting afresh.
    SuppressionLifted {
        by: SensorId,
        repolled: bool,
        reason: String,
    },
    /// The sensor reached its failure count; this dependency is polled first.
    AwaitingDependency {
        dependency: SensorId,
    },
    /// A dependency is confirmed failing but does not explain this failure, because it had not
    /// answered for longer than the cause window when the failure began (or never answered).
    /// The sensor pages after its own failure count.
    NotSuppressed {
        dependency: SensorId,
        reason: String,
    },
    /// The sensor is confirmed failing but its device is settling, so no incident opens yet. It
    /// opens when settling ends, if the sensor is still failing.
    HeldWhileSettling {
        reason: String,
    },
    Acknowledged {
        by: UserId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    PauseStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<UserId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// `expired` is true when a timed pause ran out, false when it was lifted by a
    /// configuration change.
    PauseEnded {
        expired: bool,
    },
    ScanNow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<UserId>,
        /// False when a poll was already running or queued, so none was added.
        started: bool,
    },
    SimulationStarted {
        by: UserId,
    },
    SimulationCleared {
        by: UserId,
    },
    /// A real failure was confirmed during a simulation, which ended it.
    SimulationEndedByRealFailure,
    /// A channel left its usual range for enough recent polls. Shown, never paged.
    AnomalyStarted {
        channel: ChannelKey,
        breach: Breach,
        value: f64,
        lower: f64,
        usual: f64,
        upper: f64,
    },
    /// The channel is back in range or no longer evaluated; `reason` says which.
    AnomalyEnded {
        channel: ChannelKey,
        reason: String,
    },
    ProbeDisconnected,
    ProbeConnected,
    /// The sensor was removed from the configuration. Its open incident, if any, was closed
    /// without a recovery notification.
    SensorRemoved,
    ProbeRemoved,
    /// The sensor's monitoring schedule closed: polling stops until it opens.
    ScheduleClosed {
        schedule: ScheduleId,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
    },
    ScheduleOpened {
        schedule: ScheduleId,
        name: String,
    },
    MaintenanceStarted {
        window: MaintenanceWindowId,
        name: String,
        until: Timestamp,
        stop_polling: bool,
    },
    /// The last window covering the sensor ended; it is polled before health is decided.
    MaintenanceEnded {
        window: MaintenanceWindowId,
        name: String,
    },
    /// The sensor recovered inside a maintenance window: its incident closed without a
    /// recovery notification.
    RecoveredInMaintenance {
        window: MaintenanceWindowId,
        name: String,
    },
    /// The probe stopped reporting inside a maintenance window covering it: no incident opens
    /// unless it is still away when the window ends.
    ProbeLossHeld {
        window: MaintenanceWindowId,
        name: String,
        until: Timestamp,
    },
    /// Destinations not notified now because their notification schedule is closed.
    NotificationHeld {
        destinations: Vec<DestinationId>,
        schedule: ScheduleId,
        name: String,
    },
    /// The notification schedule opened on an open incident: these destinations were told
    /// now, marked as delayed.
    DelayedNotificationSent {
        destinations: Vec<DestinationId>,
        schedule: ScheduleId,
        name: String,
    },
}

/// Why a control input could not be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    UnknownSensor,
    UnknownProbe,
    NoOpenIncident,
    UnknownIncident,
    Paused,
    ProbeNotReporting,
    /// Simulate Error while a real incident is open.
    IncidentAlreadyOpen,
    AlreadySimulated,
    NotSimulated,
    /// Outside the sensor's monitoring schedule nothing is polled.
    OutsideSchedule,
    /// In a maintenance window that stops polling.
    InMaintenance,
}

/// A sample to store as history.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SampleRecord {
    pub sensor: SensorId,
    pub device: DeviceId,
    /// `None` for a replayed sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll: Option<PollId>,
    pub started: Timestamp,
    pub finished: Timestamp,
    pub duration_ms: i64,
    pub outcome: PollOutcome,
    /// Health evaluated from a successful outcome; `None` for a failed poll.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
    /// Buffered by a probe and replayed after reconnecting.
    pub replayed: bool,
}

/// A poll for the runtime to carry out. It must report back with [`Input::PollFinished`]
/// carrying the same `poll`, and should give up at `deadline`: the engine treats the poll as
/// failed with [`FailureKind::Timeout`] then and frees the device's slot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PollRequest {
    pub poll: PollId,
    pub sensor: SensorId,
    pub device: DeviceId,
    pub probe: ProbeId,
    pub kind: String,
    pub reason: PollReason,
    pub started: Timestamp,
    pub deadline: Timestamp,
}

/// An anomaly as it started: the value that tipped it and the band it was measured against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnomalyRecord {
    pub sensor: SensorId,
    pub device: DeviceId,
    pub channel: ChannelKey,
    pub at: Timestamp,
    pub breach: Breach,
    pub value: f64,
    pub lower: f64,
    pub usual: f64,
    pub upper: f64,
}

/// Something for the runtime to carry out or persist, in the order given.
#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    StartPoll(PollRequest),
    /// The engine abandoned a running poll (the sensor was paused, its probe stopped reporting,
    /// or it moved to another device). The runtime should stop it; a result for it is ignored.
    CancelPoll {
        sensor: SensorId,
        poll: PollId,
    },
    RecordSample(SampleRecord),
    /// A regular slot came while the previous regular poll was still running (or still waiting
    /// for a device slot), so it was skipped. `total` is the sensor's running count.
    IntervalMissed {
        sensor: SensorId,
        slot: Timestamp,
        total: u64,
    },
    SensorStateChanged {
        sensor: SensorId,
        device: DeviceId,
        at: Timestamp,
        before: SensorStatus,
        after: SensorStatus,
        simulated: bool,
    },
    IncidentOpened(Incident),
    IncidentRepeated {
        incident: IncidentId,
        at: Timestamp,
        repeat_number: u32,
    },
    /// Closed by a good scan (or by clearing a simulation); a recovery notification goes out.
    IncidentRecovered {
        incident: IncidentId,
        at: Timestamp,
        simulated: bool,
    },
    /// Closed without a recovery notification.
    IncidentClosed {
        incident: IncidentId,
        at: Timestamp,
        reason: CloseReason,
    },
    IncidentAcknowledged {
        incident: IncidentId,
        at: Timestamp,
        acknowledgement: Acknowledgement,
    },
    Notify(Box<NotificationEvent>),
    Timeline(TimelineEntry),
    /// A channel has been outside its usual range for enough recent polls. Shown, never paged.
    AnomalyStarted(AnomalyRecord),
    /// The channel is back in range, or is no longer evaluated (settings off, learning, pause,
    /// maintenance, sensor removed).
    AnomalyEnded {
        sensor: SensorId,
        device: DeviceId,
        channel: ChannelKey,
        at: Timestamp,
    },
    /// A control input could not be applied; nothing else changed.
    ControlRejected(Rejection),
}
