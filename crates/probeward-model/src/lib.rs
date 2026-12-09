//! Shared domain types for Probeward.
//!
//! This crate is the contract between the engine, the sensors, the store and the server.
//! It has no I/O and no async. Keep it small: types that only one crate needs live in that crate.

mod anomaly;
mod calendar;
mod channel;
mod credential;
mod credential_ref;
mod derived;
mod event;
mod hostname;
mod ids;
mod limits;
mod poll;
mod settings;
mod status;
mod warden;

pub use anomaly::{
    AnomalyDirection, AnomalySettings, BandState, BaselineMode, Breach, SLOTS_PER_WEEK,
    Sensitivity, breach,
};
pub use calendar::{
    LocalTime, MaintenanceAdjustment, MonthDay, ScheduleChoice, ScheduleSpec, WeekOfMonth, Weekday,
    WeeklyRange, WindowTiming,
};
pub use channel::{
    ChannelDescriptor, MAX_DESCRIPTORS, MAX_LABEL_CHARS, MAX_LABELS, MAX_NAME_CHARS,
    MAX_UNIT_CHARS, ValueLabel, canonical_unit, clean_text,
};
pub use credential::{
    Credential, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level, WindowsAuth, WindowsTransport,
};
pub use credential_ref::{
    AssembleError, CredentialReference, ExternalStore, MAX_STORE_KEY, MAX_STORE_PATH,
    ReferenceError, check_store_path,
};
pub use derived::{
    Aggregate, BUSINESS_PROCESS_KIND, COMBINED_KIND, CombinedChannel, CombinedSpec, DerivedSpec,
    InputChannel, MAX_CHANNEL_INPUTS, MAX_COMBINED_CHANNELS, MAX_PROCESS_SOURCES, MissingInputs,
    ProcessSpec, Rule, RuleState, SpecError, UnknownAs,
};
pub use event::{
    MAX_EVENT_KEY_CHARS, MAX_EVENT_SUMMARY_CHARS, MAX_EVENTS_PER_POLL, MAX_EVENTS_PER_SENSOR,
    SensorEvent,
};
pub use hostname::{MAX_HOSTNAME_CHARS, check_hostname};
pub use ids::{
    ChannelKey, CredentialId, DestinationId, DeviceId, EventId, GroupId, IncidentId,
    MaintenanceWindowId, PlaybookId, ProbeId, ScheduleId, SensorId, SessionId, UserId, WardenId,
};
pub use limits::{Limits, evaluate_limits};
pub use poll::{ChannelValue, FailureKind, PollOutcome, PollTarget};
pub use settings::{NodeSettings, NotifyRule, Pause};
pub use status::{Freshness, Health};
pub use warden::*;

/// All timestamps are UTC.
pub type Timestamp = chrono::DateTime<chrono::Utc>;
