//! The live-push bus behind `GET /api/v1/events`.
//!
//! Everything that changes what the UI shows is published here as a [`ServerEvent`]. The API
//! publishes configuration events ([`ServerEvent::TreeChanged`], [`ServerEvent::SettingsChanged`],
//! [`ServerEvent::DiscoveryProgress`] when a job is created, applied or cancelled); the runtime
//! publishes sensor status, incident, delivery and discovery progress through the same
//! [`EventBus`]. Each connected browser has its own receiver; one that falls behind by more than
//! [`EventBus::CAPACITY`] events is told to resync rather than being sent a partial history.

use crate::dto::{DeliveryDto, IncidentDto, SensorStatusDto};
use serde::Serialize;
use tokio::sync::broadcast;
use utoipa::ToSchema;
use uuid::Uuid;

/// One live update. Serialised as the SSE `data` field; the SSE `event` field carries `type`.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    /// The tree, a node's settings, a dependency or a master check changed.
    /// Reload `GET /api/v1/tree` (or the affected node) if `revision` is newer than yours.
    TreeChanged { revision: i64 },
    /// Global settings changed.
    SettingsChanged,
    /// A sensor's visible status changed (published by the runtime).
    SensorStatusChanged {
        sensor_id: Uuid,
        status: SensorStatusDto,
    },
    /// An incident opened (published by the runtime).
    IncidentOpened { incident: IncidentDto },
    /// An open incident changed: acknowledged, repeated, escalated (published by the runtime).
    IncidentChanged { incident: IncidentDto },
    /// An incident closed, with or without a recovery (published by the runtime).
    IncidentClosed { incident: IncidentDto },
    /// A notification delivery changed state (published by the runtime).
    DeliveryStatusChanged { delivery: DeliveryDto },
    /// A discovery job was created, progressed, finished, was applied or cancelled.
    DiscoveryProgress {
        job_id: Uuid,
        status: String,
        addresses_total: i32,
        addresses_scanned: i32,
        addresses_responded: i32,
    },
    /// Sent by the server to one client that fell behind: events were dropped, reload
    /// everything. Never published on the bus.
    Resync { missed: u64 },
    /// A remote probe was created, paired, revoked, deleted or changed its connection or
    /// buffer state. Reload `GET /api/v1/probes`.
    ProbeChanged { probe_id: Uuid },
    /// The grants of `user_id` (of everyone, when `null`) changed. Sent only to the streams it
    /// concerns: reload the session's capabilities and the tree.
    AccessChanged { user_id: Option<Uuid> },
    /// A Warden's maintenance session was created or changed state. Reload
    /// `GET /api/v1/maintenance-sessions/{session_id}`.
    MaintenanceSessionChanged {
        session_id: Uuid,
        incident_id: Uuid,
        sensor_id: Uuid,
        /// The new state, as in the session.
        state: String,
    },
}

impl ServerEvent {
    /// The SSE `event:` name.
    pub fn name(&self) -> &'static str {
        match self {
            ServerEvent::TreeChanged { .. } => "tree_changed",
            ServerEvent::SettingsChanged => "settings_changed",
            ServerEvent::SensorStatusChanged { .. } => "sensor_status_changed",
            ServerEvent::IncidentOpened { .. } => "incident_opened",
            ServerEvent::IncidentChanged { .. } => "incident_changed",
            ServerEvent::IncidentClosed { .. } => "incident_closed",
            ServerEvent::DeliveryStatusChanged { .. } => "delivery_status_changed",
            ServerEvent::DiscoveryProgress { .. } => "discovery_progress",
            ServerEvent::Resync { .. } => "resync",
            ServerEvent::ProbeChanged { .. } => "probe_changed",
            ServerEvent::AccessChanged { .. } => "access_changed",
            ServerEvent::MaintenanceSessionChanged { .. } => "maintenance_session_changed",
        }
    }
}

/// A cloneable handle to the broadcast channel.
#[derive(Clone, Debug)]
pub struct EventBus {
    tx: broadcast::Sender<ServerEvent>,
    /// Set once the server shuts down, to end every live stream.
    closing: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    /// Events buffered per subscriber before it is told to resync.
    pub const CAPACITY: usize = 1024;

    pub fn new() -> Self {
        Self::with_capacity(Self::CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        let (closing, _) = tokio::sync::watch::channel(false);
        EventBus {
            tx,
            closing: std::sync::Arc::new(closing),
        }
    }

    /// End every live stream, and any opened from now on. A graceful shutdown waits for open
    /// connections, and an event stream never finishes by itself.
    pub fn close(&self) {
        self.closing.send_replace(true);
    }

    /// Resolves once [`EventBus::close`] has been called, at once if it already was.
    pub fn closing(&self) -> tokio::sync::watch::Receiver<bool> {
        self.closing.subscribe()
    }

    /// Publish to every connected client. Publishing with nobody listening is not an error.
    pub fn publish(&self, event: ServerEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServerEvent> {
        self.tx.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }
}
