//! PostgreSQL storage for Probeward: schema and migrations, repositories for configuration and
//! history, metrics storage with retention, and the credential vault.
//!
//! The entry point is [`Store`]. Repositories are cheap views over its connection pool, so
//! `store.tree().load()` and friends can be called freely. Functions whose behaviour depends on
//! the current time take it as an argument and never read the clock themselves.

mod access;
mod audit;
pub mod baselines;
mod calendars;
mod channels;
mod config_apply;
mod convert;
mod destinations;
mod discovery;
mod engine_state;
mod error;
mod events;
mod incidents;
pub mod metrics;
pub mod migrate;
mod notifications;
mod oidc;
mod paging;
mod probes;
mod settings;
mod timeline;
mod tokens;
mod topology;
mod tree;
mod users;
pub mod vault;
mod wardens;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use access::{Grant, GrantNode, GrantSource, Grants, OidcGrant, Placed, Placement};
pub use audit::{
    AuditEntry, AuditLog, AuditQuery, NewAuditEntry, append_with as append_audit_with,
};
pub use calendars::{
    MaintenanceWindow, MaintenanceWindowUpdate, MaintenanceWindows, NewMaintenanceWindow,
    NewSchedule, Schedule, ScheduleUser, Schedules,
};
pub use channels::SensorChannels;
pub use config_apply::{ApplyStats, ConfigApply, ConfigChanges, ProbeWrite, ScheduleWrite};
pub use destinations::{
    DEFAULT_GROUP_ABOVE, Destination, DestinationKind, DestinationUpdate, Destinations,
    MAX_GROUP_ABOVE, NewDestination, group_above,
};
pub use discovery::{
    Discovery, DiscoveryJob, DiscoveryJobId, DiscoveryResult, DiscoveryStatus, NewDiscoveryJob,
};
pub use engine_state::{
    EngineSnapshot, EngineSnapshots, SensorPollStates, SensorStatus, SensorStatuses,
    StatusMaintenance, StatusOutsideSchedule,
};
pub use error::{Error, Result};
pub use events::{SensorEvents, StoredEvent};
pub use incidents::{Incident, IncidentCursor, IncidentSubject, Incidents, NewIncident};
pub use ipnetwork;
pub use notifications::{
    ClaimedDelivery, Delivery, DeliveryStatus, GroupRef, MAX_GROUP_MEMBERS, NewEvent,
    NotificationEvent, Notifications, should_group,
};
pub use oidc::{LoginAttempt, Oidc, TakenLogin};
pub use paging::{Actor, LogCursor, Page, Scope, Visible};
pub use probes::{IssuedCert, ProbeStatus, Probes, RemoteProbe};
pub use settings::{HeartbeatSettings, Settings, SmtpSettings, SmtpTls};
pub use timeline::{NewTimelineEntry, Timeline, TimelineEntry, TimelineKind, TimelineQuery};
pub use tokens::{ApiToken, ApiTokens, NewApiToken, PushToken, PushTokens, TokenScope};
pub use topology::{
    KEEP_PER_SCOPE, NewTopologyScan, Topology, TopologyScan, TopologyScanId, TopologyStatus,
};
pub use tree::{
    AppliedDiscovery, DeletePreview, Dependency, Dependent, Device, DeviceUpdate, DiscoveredDevice,
    Group, GroupUpdate, NewDevice, NewGroup, NewSensor, NodeRef, ParentRef, PathNode, Probe,
    ProbeUpdate, Reuse, Sensor, SensorUpdate, Tree, TreeRepo, TreeShape,
};
pub use users::{
    LoginThrottle, NewSession, NewUser, Role, Session, Sessions, ThrottleState, User, UserUpdate,
    Users,
};
pub use wardens::{
    MaintenanceSession, MaintenanceSessions, NewMaintenanceSession, NewSessionEvent, NewWarden,
    OPEN_STATES, PlaybookUse, Playbooks, Release, ReleaseRecord, SessionChange, SessionCursor,
    SessionEvent, SessionQuery, SessionStepKind, StoredPlaybook, Warden, WardenHelloRecord,
    Wardens,
};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// Handle to the database. Cloning is cheap and shares the pool.
#[derive(Clone, Debug)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Connect and bring the schema up to date. This is what the server runs on start.
    pub async fn connect_and_migrate(url: &str) -> Result<Store> {
        let store = Store::connect(url, 16).await?;
        store.migrate().await?;
        Ok(store)
    }

    /// Connect without migrating.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Store> {
        let options = PgConnectOptions::from_str(url)?
            .application_name("probeward")
            .log_slow_statements(tracing::log::LevelFilter::Warn, Duration::from_secs(2));
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await?;
        Ok(Store { pool })
    }

    pub fn from_pool(pool: PgPool) -> Store {
        Store { pool }
    }

    /// Apply all pending migrations. Concurrent callers are serialised by an advisory lock.
    pub async fn migrate(&self) -> Result<()> {
        migrate::MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// A trivial round trip, for the heartbeat's "database healthy" condition.
    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Open the credential vault with the master key file at `key_path` (created on first start
    /// when the database has no vault key yet). Fails loudly if the key does not match.
    pub async fn open_vault(
        &self,
        key_path: &Path,
        now: probeward_model::Timestamp,
    ) -> Result<vault::Vault> {
        vault::Vault::open(self.pool.clone(), key_path, now).await
    }

    /// A metrics store over this database. Keep one for the life of the process: it caches the
    /// set of existing partitions.
    pub fn metrics(&self) -> metrics::PgMetricsStore {
        metrics::PgMetricsStore::new(self.pool.clone())
    }

    pub fn users(&self) -> Users<'_> {
        Users::new(&self.pool)
    }
    pub fn sessions(&self) -> Sessions<'_> {
        Sessions::new(&self.pool)
    }
    pub fn login_throttle(&self) -> LoginThrottle<'_> {
        LoginThrottle::new(&self.pool)
    }
    pub fn tree(&self) -> TreeRepo<'_> {
        TreeRepo::new(&self.pool)
    }
    pub fn destinations(&self) -> Destinations<'_> {
        Destinations::new(&self.pool)
    }
    pub fn schedules(&self) -> Schedules<'_> {
        Schedules::new(&self.pool)
    }
    pub fn maintenance_windows(&self) -> MaintenanceWindows<'_> {
        MaintenanceWindows::new(&self.pool)
    }
    pub fn settings(&self) -> Settings<'_> {
        Settings::new(&self.pool)
    }
    pub fn incidents(&self) -> Incidents<'_> {
        Incidents::new(&self.pool)
    }
    pub fn notifications(&self) -> Notifications<'_> {
        Notifications::new(&self.pool)
    }
    pub fn timeline(&self) -> Timeline<'_> {
        Timeline::new(&self.pool)
    }
    pub fn config_apply(&self) -> ConfigApply<'_> {
        ConfigApply::new(&self.pool)
    }

    pub fn audit(&self) -> AuditLog<'_> {
        AuditLog::new(&self.pool)
    }
    pub fn engine_snapshots(&self) -> EngineSnapshots<'_> {
        EngineSnapshots::new(&self.pool)
    }
    pub fn sensor_poll_states(&self) -> SensorPollStates<'_> {
        SensorPollStates::new(&self.pool)
    }
    pub fn sensor_statuses(&self) -> SensorStatuses<'_> {
        SensorStatuses::new(&self.pool)
    }
    pub fn sensor_channels(&self) -> SensorChannels<'_> {
        SensorChannels::new(&self.pool)
    }
    pub fn sensor_events(&self) -> SensorEvents<'_> {
        SensorEvents::new(&self.pool)
    }
    pub fn api_tokens(&self) -> ApiTokens<'_> {
        ApiTokens::new(&self.pool)
    }
    pub fn push_tokens(&self) -> PushTokens<'_> {
        PushTokens::new(&self.pool)
    }
    pub fn discovery(&self) -> Discovery<'_> {
        Discovery::new(&self.pool)
    }
    pub fn topology_scans(&self) -> Topology<'_> {
        Topology::new(&self.pool)
    }
    pub fn baselines(&self) -> baselines::ChannelBaselines<'_> {
        baselines::ChannelBaselines::new(&self.pool)
    }
    pub fn probes(&self) -> Probes<'_> {
        Probes::new(&self.pool)
    }
    pub fn wardens(&self) -> Wardens<'_> {
        Wardens::new(&self.pool)
    }
    pub fn playbooks(&self) -> Playbooks<'_> {
        Playbooks::new(&self.pool)
    }
    pub fn maintenance_sessions(&self) -> MaintenanceSessions<'_> {
        MaintenanceSessions::new(&self.pool)
    }
    pub fn grants(&self) -> Grants<'_> {
        Grants::new(&self.pool)
    }
    pub fn oidc(&self) -> Oidc<'_> {
        Oidc::new(&self.pool)
    }
}
