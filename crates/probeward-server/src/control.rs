//! The instant-controls seam between the API and the runtime.
//!
//! The runtime owns the engine; the API never touches it directly. Each [`ControlPlane`] method
//! mirrors one control variant of [`probeward_engine::Input`] and answers once the engine has
//! accepted or rejected it. [`NoRuntime`] is used when no runtime is attached (for example in
//! API tests or a process started only to serve the UI): every control answers 503.

use async_trait::async_trait;
use probeward_engine::{AckTarget, Rejection};
use probeward_model::{DestinationId, PollOutcome, SensorId, Timestamp, UserId};
use serde::Serialize;
use utoipa::ToSchema;

/// Why a control was not carried out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// The engine refused the input.
    Rejected(Rejection),
    /// No runtime is attached, or it is shutting down.
    Unavailable(String),
    /// The runtime failed while handling it.
    Failed(String),
}

impl From<Rejection> for ControlError {
    fn from(r: Rejection) -> Self {
        ControlError::Rejected(r)
    }
}

/// Health of the runtime, for `GET /api/v1/system/status`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct RuntimeHealth {
    /// False when no runtime is attached.
    pub attached: bool,
    /// True when the engine loop keeps up, the writers keep up and delivery works.
    pub healthy: bool,
    /// Human-readable detail, e.g. `engine loop running` or why it is not.
    pub detail: String,
    /// The engine loop and the writers behind it. Absent without a runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineHealth>,
    /// The notification delivery worker. Absent without a runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliveryHealthDto>,
    /// The external heartbeat. Absent without a runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<HeartbeatHealth>,
}

/// The engine loop, its queues and writers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct EngineHealth {
    /// The loop task is running.
    pub loop_alive: bool,
    /// When the loop last finished an iteration.
    pub last_iteration_at: Option<chrono::DateTime<chrono::Utc>>,
    /// How late the loop handled its last due timer, in milliseconds.
    pub lag_ms: i64,
    /// Configuration revision the engine runs.
    pub config_revision: i64,
    /// Why the last configuration was refused, if it was.
    pub config_error: Option<String>,
    pub polls_in_flight: u64,
    pub polls_started: u64,
    /// Samples waiting to be written (queue plus writer buffer).
    pub samples_pending: u64,
    /// Samples dropped because the writer could not keep up. Never resets.
    pub samples_dropped: u64,
    pub samples_written: u64,
    /// Incident, notification and timeline writes waiting.
    pub journal_pending: u64,
    /// Journal writes that failed permanently and were skipped.
    pub journal_skipped: u64,
    /// Timeline-only entries dropped because the journal was saturated.
    pub timeline_dropped: u64,
    pub status_pending: u64,
    pub last_snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
    pub snapshot_bytes: u64,
    pub snapshot_save_ms: u64,
    /// The last database error any writer hit, cleared once writes succeed again.
    pub last_write_error: Option<String>,
}

/// The delivery worker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeliveryHealthDto {
    pub healthy: bool,
    pub detail: String,
    pub last_pass_at: Option<chrono::DateTime<chrono::Utc>>,
    pub in_flight: u64,
    pub delivered: u64,
    pub retried: u64,
    pub exhausted: u64,
    /// Deliveries due for a while that no worker has taken (a stuck or dead worker).
    pub overdue: u64,
}

/// The external heartbeat. The URL is masked: it may carry a secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct HeartbeatHealth {
    pub configured: bool,
    /// `scheme://host[:port]/…`.
    pub url_masked: Option<String>,
    pub interval_secs: Option<u32>,
    pub last_success_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_attempt_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why the last heartbeat was not sent (an unhealthy part) or failed.
    pub withheld_reason: Option<String>,
    pub last_error: Option<String>,
}

/// What the API can ask of the runtime.
#[async_trait]
pub trait ControlPlane: Send + Sync + 'static {
    /// `Input::ScanNow`.
    async fn scan_now(&self, sensor: SensorId, by: Option<UserId>) -> Result<(), ControlError>;

    /// `Input::Acknowledge`.
    async fn acknowledge(
        &self,
        target: AckTarget,
        by: UserId,
        note: Option<String>,
    ) -> Result<(), ControlError>;

    /// `Input::SimulateError`.
    async fn simulate_error(&self, sensor: SensorId, by: UserId) -> Result<(), ControlError>;

    /// `Input::ClearSimulation`.
    async fn clear_simulation(&self, sensor: SensorId, by: UserId) -> Result<(), ControlError>;

    /// `Input::Pushed`: a push sensor's sender reported. `at` is when the report arrived.
    async fn push(
        &self,
        _sensor: SensorId,
        _at: Timestamp,
        _outcome: PollOutcome,
    ) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    /// Send a test notification to one destination now, through the real channel. Errors carry
    /// the channel's reason (never the secret).
    async fn send_test_notification(
        &self,
        destination: DestinationId,
        by: UserId,
    ) -> Result<(), ControlError>;

    /// Forget a sensor's stored poll state (counter baselines, a learnt SSH host key), so the
    /// next poll starts afresh. The caller deletes the stored row; the runtime drops its copy
    /// and ignores state from a poll already running.
    async fn clear_sensor_state(&self, _sensor: SensorId) -> Result<(), ControlError> {
        Ok(())
    }

    /// The runtime's latest status of one sensor, which can be newer than the stored row:
    /// rows are written in batches, events go out at once. `None` without a runtime.
    fn live_status(&self, _sensor: SensorId) -> Option<probeward_store::SensorStatus> {
        None
    }

    /// [`Self::live_status`] of every sensor the runtime knows.
    fn live_statuses(&self) -> Vec<probeward_store::SensorStatus> {
        Vec::new()
    }

    /// The anomalies active now, oldest first. Empty without a runtime.
    fn active_anomalies(&self) -> Vec<crate::anomalies::ActiveAnomaly> {
        Vec::new()
    }

    fn health(&self) -> RuntimeHealth;
}

/// The control plane when no runtime is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRuntime;

const NO_RUNTIME: &str = "the monitoring runtime is not running in this process";

#[async_trait]
impl ControlPlane for NoRuntime {
    async fn scan_now(&self, _: SensorId, _: Option<UserId>) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    async fn acknowledge(
        &self,
        _: AckTarget,
        _: UserId,
        _: Option<String>,
    ) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    async fn simulate_error(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    async fn clear_simulation(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    async fn send_test_notification(
        &self,
        _: DestinationId,
        _: UserId,
    ) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(NO_RUNTIME.into()))
    }

    fn health(&self) -> RuntimeHealth {
        RuntimeHealth {
            attached: false,
            healthy: false,
            detail: NO_RUNTIME.into(),
            ..RuntimeHealth::default()
        }
    }
}
