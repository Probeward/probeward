//! Metrics read from figures the core keeps anyway: the runtime's health counters, the live
//! sensor statuses, the database pool and the remote probes' stored status. Nothing here
//! measures anything new, and nothing has an attribute that grows with the estate.

use super::MetricSource;
use super::metrics::{Batch, Def, kv};
use crate::state::AppState;
use async_trait::async_trait;
use probeward_model::{Freshness, Health};

macro_rules! def {
    ($id:ident, $name:expr, $unit:expr, $desc:expr) => {
        const $id: Def = Def {
            name: $name,
            unit: $unit,
            description: $desc,
        };
    };
}

def!(
    LAG,
    "probeward.engine.loop.lag",
    "s",
    "How late the engine loop handled its last due timer"
);
def!(
    POLLS_STARTED,
    "probeward.polls.started",
    "{poll}",
    "Polls started"
);
def!(
    POLLS_IN_FLIGHT,
    "probeward.polls.in_flight",
    "{poll}",
    "Polls running now"
);
def!(
    SAMPLES_WRITTEN,
    "probeward.samples.written",
    "{sample}",
    "Samples written to the database"
);
def!(
    SAMPLES_DROPPED,
    "probeward.samples.dropped",
    "{sample}",
    "Samples dropped because the writer could not keep up"
);
def!(
    SAMPLES_PENDING,
    "probeward.samples.pending",
    "{sample}",
    "Samples waiting to be written (queue plus writer buffer)"
);
def!(
    JOURNAL_PENDING,
    "probeward.journal.pending",
    "{item}",
    "Incident, notification and timeline writes waiting"
);
def!(
    JOURNAL_SKIPPED,
    "probeward.journal.skipped",
    "{item}",
    "Journal writes that failed permanently and were skipped"
);
def!(
    TIMELINE_DROPPED,
    "probeward.timeline.dropped",
    "{item}",
    "Timeline entries dropped because the journal was saturated"
);
def!(
    STATUS_PENDING,
    "probeward.status.pending",
    "{row}",
    "Sensor status rows waiting to be written"
);
def!(
    SNAPSHOT_SECONDS,
    "probeward.snapshot.duration",
    "s",
    "How long the last engine snapshot took to save"
);
def!(
    SNAPSHOT_BYTES,
    "probeward.snapshot.size",
    "By",
    "Size of the last engine snapshot"
);
def!(
    DELIVERY_IN_FLIGHT,
    "probeward.notifications.in_flight",
    "{delivery}",
    "Notification deliveries being attempted now"
);
def!(
    DELIVERY_OVERDUE,
    "probeward.notifications.overdue",
    "{delivery}",
    "Deliveries due for a while that no worker has taken"
);
def!(
    DELIVERY_EXHAUSTED,
    "probeward.notifications.exhausted",
    "{delivery}",
    "Deliveries given up on"
);
def!(
    INCIDENTS_OPEN,
    "probeward.incidents.open",
    "{incident}",
    "Open incidents"
);
def!(
    SENSORS,
    "probeward.sensors",
    "{sensor}",
    "Sensors by state: up, warning, down, unknown, paused"
);
def!(
    DB_CONNECTIONS,
    "db.client.connection.count",
    "{connection}",
    "Database connections, by state"
);
def!(
    DB_MAX,
    "db.client.connection.max",
    "{connection}",
    "Largest number of database connections allowed"
);
def!(
    PROBES_CONNECTED,
    "probeward.probes.connected",
    "{probe}",
    "Remote probes with a session now"
);
def!(
    PROBE_BUFFERED,
    "probeward.probe.buffered_samples",
    "{sample}",
    "Samples a remote probe holds that the core has not acknowledged"
);
def!(
    PROBE_REPLAYED,
    "probeward.probe.replayed_samples",
    "{sample}",
    "Samples a remote probe replayed after an outage"
);
def!(
    PROBE_LOST,
    "probeward.probe.lost_samples",
    "{sample}",
    "Samples a remote probe lost because its buffer was full"
);
def!(
    PROBE_DUPLICATE,
    "probeward.probe.duplicate_samples",
    "{sample}",
    "Replayed samples the core already had"
);

pub struct CoreSource {
    pub state: AppState,
}

#[async_trait]
impl MetricSource for CoreSource {
    async fn gather(&self, b: &mut Batch) {
        let health = self.state.control.health();
        if let Some(e) = &health.engine {
            b.gauge(&LAG, vec![], e.lag_ms as f64 / 1000.0);
            b.sum(&POLLS_STARTED, vec![], e.polls_started);
            b.gauge(&POLLS_IN_FLIGHT, vec![], e.polls_in_flight);
            b.sum(&SAMPLES_WRITTEN, vec![], e.samples_written);
            b.sum(&SAMPLES_DROPPED, vec![], e.samples_dropped);
            b.gauge(&SAMPLES_PENDING, vec![], e.samples_pending);
            b.gauge(&JOURNAL_PENDING, vec![], e.journal_pending);
            b.sum(&JOURNAL_SKIPPED, vec![], e.journal_skipped);
            b.sum(&TIMELINE_DROPPED, vec![], e.timeline_dropped);
            b.gauge(&STATUS_PENDING, vec![], e.status_pending);
            b.gauge(
                &SNAPSHOT_SECONDS,
                vec![],
                e.snapshot_save_ms as f64 / 1000.0,
            );
            b.gauge(&SNAPSHOT_BYTES, vec![], e.snapshot_bytes);
        }
        if let Some(d) = &health.delivery {
            b.gauge(&DELIVERY_IN_FLIGHT, vec![], d.in_flight);
            b.gauge(&DELIVERY_OVERDUE, vec![], d.overdue);
            b.sum(&DELIVERY_EXHAUSTED, vec![], d.exhausted);
        }
        if health.attached {
            let statuses = self.state.control.live_statuses();
            let mut by_state = [0u64; 5];
            let mut incidents = 0u64;
            for s in &statuses {
                incidents += u64::from(s.open_incident_id.is_some());
                let i = if s.paused {
                    4
                } else if s.freshness != Freshness::Fresh {
                    3
                } else {
                    match s.health {
                        Some(Health::Up) => 0,
                        Some(Health::Warning) => 1,
                        Some(Health::Down) => 2,
                        None => 3,
                    }
                };
                by_state[i] += 1;
            }
            for (name, n) in ["up", "warning", "down", "unknown", "paused"]
                .into_iter()
                .zip(by_state)
            {
                b.gauge(&SENSORS, vec![kv("probeward.sensor.state", name)], n);
            }
            b.gauge(&INCIDENTS_OPEN, vec![], incidents);
        }
        let pool = self.state.store.pool();
        let size = pool.size() as usize;
        let idle = pool.num_idle();
        b.gauge(
            &DB_CONNECTIONS,
            vec![kv("db.client.connection.state", "idle")],
            idle,
        );
        b.gauge(
            &DB_CONNECTIONS,
            vec![kv("db.client.connection.state", "used")],
            size.saturating_sub(idle),
        );
        b.gauge(
            &DB_MAX,
            vec![],
            u64::from(pool.options().get_max_connections()),
        );
        self.probes(b).await;
    }
}

impl CoreSource {
    /// One row per paired probe: few, so the probe id is an attribute.
    async fn probes(&self, b: &mut Batch) {
        let rows: Result<Vec<ProbeRow>, _> = sqlx::query_as(
            "SELECT probe_id, connected, buffered_samples, lost_samples, replayed_samples,
                    duplicate_samples
               FROM probe_remote WHERE paired_at IS NOT NULL",
        )
        .fetch_all(self.state.store.pool())
        .await;
        let Ok(rows) = rows else {
            return;
        };
        b.gauge(
            &PROBES_CONNECTED,
            vec![],
            rows.iter().filter(|r| r.connected).count(),
        );
        let n = |v: i64| u64::try_from(v).unwrap_or(0);
        for r in rows {
            let a = || vec![kv("probeward.probe.id", r.probe_id.to_string())];
            b.gauge(&PROBE_BUFFERED, a(), n(r.buffered_samples));
            b.sum(&PROBE_LOST, a(), n(r.lost_samples));
            b.sum(&PROBE_REPLAYED, a(), n(r.replayed_samples));
            b.sum(&PROBE_DUPLICATE, a(), n(r.duplicate_samples));
        }
    }
}

#[derive(sqlx::FromRow)]
struct ProbeRow {
    probe_id: uuid::Uuid,
    connected: bool,
    buffered_samples: i64,
    lost_samples: i64,
    replayed_samples: i64,
    duplicate_samples: i64,
}
