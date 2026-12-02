//! The serialisable engine state used to survive restarts.

use crate::types::{
    AnomalyRecord, GoodSample, Incident, LastResult, MaintenanceHandling, OutsideScheduleHandling,
    StateChangeSummary, Trigger, UnknownReason,
};
use probeward_model::{
    Breach, ChannelKey, DestinationId, DeviceId, Freshness, Health, IncidentId, ProbeId,
    ScheduleId, SensorId, Timestamp, UserId,
};
use serde::{Deserialize, Serialize};

/// Version of the [`EngineState`] format. A snapshot of another version is refused rather than
/// guessed at.
pub const STATE_VERSION: u32 = 1;

/// Everything the engine needs to resume after a restart without re-paging: per-sensor
/// observation, failure counters, open incidents with their acknowledgements and repeat timers,
/// pauses, simulations and probe incidents.
///
/// Treat it as opaque: store it as JSON and hand it back to [`crate::Engine::new`]. Polls that
/// were running when it was taken are not part of it; they are simply not counted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EngineState {
    pub version: u32,
    /// The latest `now` the engine had seen when the snapshot was taken.
    pub taken_at: Timestamp,
    pub(crate) next_id: u64,
    pub(crate) next_poll: u64,
    pub(crate) sensors: Vec<SensorState>,
    pub(crate) probes: Vec<ProbeState>,
    pub(crate) recent_changes: Vec<DeviceChanges>,
    /// Devices that are settling. Absent in snapshots from before settling existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) settling: Vec<SettleState>,
}

/// A device that is holding back new incidents after a recovery or a restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SettleState {
    pub device: DeviceId,
    pub since: Timestamp,
    pub until: Timestamp,
    /// The sensor whose recovery or restart started it.
    pub cause: SensorId,
    pub restart: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct DeviceChanges {
    pub device: DeviceId,
    pub changes: Vec<StateChangeSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PauseState {
    pub until: Option<Timestamp>,
    pub by: Option<UserId>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SimulationState {
    pub by: UserId,
    pub since: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SensorState {
    pub id: SensorId,
    pub health: Option<Health>,
    pub freshness: Freshness,
    pub unknown_reason: Option<UnknownReason>,
    pub last_failed: bool,
    pub last_good: Option<GoodSample>,
    pub last_result: Option<LastResult>,
    pub fail_streak: u32,
    /// When the first poll of the current failing streak started.
    pub streak_started: Option<Timestamp>,
    pub warn_streak: u32,
    pub trigger: Option<Trigger>,
    pub incident: Option<Incident>,
    pub suppressed_by: Option<SensorId>,
    /// Not restored: re-established by the next failing poll.
    pub awaiting: Option<SensorId>,
    pub paused: Option<PauseState>,
    pub simulation: Option<SimulationState>,
    pub missed: u64,
    pub next_due: Option<Timestamp>,
    pub interval_ms: i64,
    /// When the last good poll (ok and not `Down`) started. A failing dependency only explains
    /// failures that began soon after this. Absent in older snapshots.
    #[serde(default)]
    pub last_up: Option<Timestamp>,
    /// When the first failing poll since the last good one started. Unlike `streak_started` it
    /// is not reset when the failure count is counted afresh (a maintenance window ended, a
    /// dependency recovered), so a dependency is judged against the outage as a whole.
    #[serde(default)]
    pub outage_started: Option<Timestamp>,
    /// Confirmed failing but not paged because the device is settling. Only so that the
    /// timeline says so once.
    #[serde(default)]
    pub held: bool,
    /// Added after the first release of the format: absent in older snapshots.
    #[serde(default)]
    pub maintenance: Option<MaintenanceHandling>,
    #[serde(default)]
    pub outside_schedule: Option<OutsideScheduleHandling>,
    /// Destinations of the open incident that are notified only while their notification
    /// schedule is open. Entries for any other incident are stale and ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled: Vec<ScheduledDelivery>,
    /// Anomaly windows and active anomalies per watched channel. Absent in older snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<AnomalyChannelState>,
}

/// The recent evaluations of one watched channel and the anomaly that is active on it, if any.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct AnomalyChannelState {
    pub channel: ChannelKey,
    /// The last `persist_m` evaluations, oldest first: the side that breached, or `None`.
    pub window: Vec<Option<Breach>>,
    #[serde(default)]
    pub active: Option<AnomalyRecord>,
}

/// One destination of an incident that is notified only while its schedule is open.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ScheduledDelivery {
    pub incident: IncidentId,
    pub destination: DestinationId,
    pub schedule: ScheduleId,
    /// When the destination was first told about the incident. `None` while it waits for
    /// its schedule to open.
    #[serde(default)]
    pub told_at: Option<Timestamp>,
    /// Told after the incident opened, when the schedule opened. It then repeats on its own
    /// cadence counted from that moment instead of the incident's.
    #[serde(default)]
    pub delayed: bool,
    #[serde(default)]
    pub repeats_sent: u32,
    #[serde(default)]
    pub next_repeat: Option<Timestamp>,
}

impl SensorState {
    pub(crate) fn new(id: SensorId) -> Self {
        Self {
            id,
            health: None,
            freshness: Freshness::Unknown,
            unknown_reason: Some(UnknownReason::NeverSampled),
            last_failed: false,
            last_good: None,
            last_result: None,
            fail_streak: 0,
            streak_started: None,
            warn_streak: 0,
            trigger: None,
            incident: None,
            suppressed_by: None,
            awaiting: None,
            paused: None,
            simulation: None,
            missed: 0,
            next_due: None,
            interval_ms: 0,
            last_up: None,
            outage_started: None,
            held: false,
            maintenance: None,
            outside_schedule: None,
            scheduled: Vec::new(),
            anomalies: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProbeState {
    pub id: ProbeId,
    pub connected: bool,
    pub incident: Option<Incident>,
    /// Destinations of the open incident with a notification schedule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled: Vec<ScheduledDelivery>,
}
