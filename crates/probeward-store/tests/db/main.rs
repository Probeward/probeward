//! Database integration tests. Each test runs in its own freshly created database
//! (see `probeward_store::testkit`), so the suite is safe to run in parallel.

// The database belongs to the core, which runs on Linux; the vault and backup tests check
// Unix file modes.
#![cfg(unix)]

mod backup;
mod baselines;
mod calendars;
mod channels;
mod discovery;
mod engine_state;
mod events;
mod incidents;
mod logs;
mod metrics;
mod migrations;
mod notifications;
mod probes;
mod rollups;
mod runtime;
mod settings;
mod topology;
mod tree;
mod users;
mod vault;
mod wardens;

use chrono::TimeZone;
use probeward_model::{DeviceId, ProbeId, SensorId, Timestamp};
use probeward_store::testkit::TestDatabase;
use probeward_store::{NewDevice, NewGroup, NewSensor, ParentRef, Store};

pub type R = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// A fixed "now" so tests never depend on the wall clock.
pub fn t0() -> Timestamp {
    chrono::Utc
        .with_ymd_and_hms(2026, 11, 27, 12, 0, 0)
        .single()
        .expect("valid fixed time")
}

pub fn secs(n: i64) -> chrono::Duration {
    chrono::Duration::seconds(n)
}

pub async fn db() -> TestDatabase {
    TestDatabase::migrated()
        .await
        .expect("create test database (is the dev PostgreSQL running?)")
}

/// A new open "down" incident on `sensor`.
pub fn incident(sensor: SensorId, at: Timestamp) -> probeward_store::NewIncident {
    probeward_store::NewIncident {
        id: probeward_model::IncidentId::new(),
        subject: probeward_store::IncidentSubject::Sensor(sensor),
        severity: "down".into(),
        summary: "Ping failed".into(),
        opened_at: at,
        simulated: false,
        facts: serde_json::json!({"rtt_ms": null}),
    }
}

/// A probe, one group, one device and two sensors.
pub struct Small {
    pub probe: ProbeId,
    pub group: probeward_model::GroupId,
    pub device: DeviceId,
    pub ping: SensorId,
    pub http: SensorId,
}

pub async fn small_tree(store: &Store) -> Small {
    let tree = store.tree();
    let probe = tree.ensure_local_probe("Local probe").await.expect("probe");
    let group = tree
        .create_group(&NewGroup::new(ParentRef::Probe(probe.id), "Servers"))
        .await
        .expect("group");
    let device = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(group.id),
            "web-1",
            "192.0.2.10".parse().expect("ip"),
        ))
        .await
        .expect("device");
    let ping = tree
        .create_sensor(&NewSensor::new(device.id, "ping", "Ping"))
        .await
        .expect("ping");
    let http = tree
        .create_sensor(&NewSensor::new(device.id, "http_status", "HTTP"))
        .await
        .expect("http");
    Small {
        probe: probe.id,
        group: group.id,
        device: device.id,
        ping: ping.id,
        http: http.id,
    }
}
