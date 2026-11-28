//! The tasks that write the engine loop's output to the database, so the loop itself never
//! waits on SQL.
//!
//! - Samples go through a bounded queue into a bounded buffer and are inserted in batches
//!   about once a second or when a batch fills. While the database is down the buffer keeps
//!   them and retries; once the buffer is full the writer stops taking from the queue, the
//!   queue fills, and the loop drops further samples and counts them. Dropped samples are
//!   history only: no incident or notification depends on them.
//! - Status rows coalesce per sensor (latest wins) and are upserted about once a second.
//! - Poll state coalesces per sensor in the poller and is written behind the same way.
//! - Snapshots are latest-wins: a newer snapshot replaces one not yet saved. Saves use the
//!   stored revision as a compare-and-set, so a second process cannot silently overwrite this
//!   one's state (or the other way round); on a conflict this process stops saving and
//!   reports itself unhealthy.
//!
//! The writers pace themselves with Tokio's timer, not the injected clock: their cadence is
//! I/O batching, not monitoring logic, and it must keep flushing in tests that hold the
//! clock still.

use super::health::LoopHealth;
use super::poller::Poller;
use crate::clock::Clock;
use probeward_model::SensorId;
use probeward_store::metrics::{MetricsStore, Scan};
use probeward_store::{Error, SensorStatus, Store};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// A database error worth retrying. Only errors about the data itself are final: a data
/// exception (22), an integrity violation (23), a statement the server cannot run (42, 0A) or
/// a raised exception (P0). Everything else (lost connections, a database that refuses
/// sessions, an exhausted server, conflicts) is retried, because skipping a write loses an
/// incident or a notification while retrying only delays it.
pub fn is_transient(e: &Error) -> bool {
    match e {
        Error::Database(sqlx::Error::Database(db)) => match db.code() {
            Some(code) => {
                let c = code.as_ref();
                !["22", "23", "42", "0A", "P0"]
                    .iter()
                    .any(|class| c.starts_with(class))
            }
            None => true,
        },
        Error::Database(_) => true,
        _ => false,
    }
}

/// Tuning shared by the writers.
#[derive(Clone, Debug)]
pub struct WriterConfig {
    pub flush_every: Duration,
    /// Samples per insert statement.
    pub sample_batch: usize,
    /// Samples the writer holds while the database is unavailable.
    pub sample_buffer: usize,
}

impl Default for WriterConfig {
    fn default() -> Self {
        WriterConfig {
            flush_every: Duration::from_secs(1),
            sample_batch: 2_000,
            sample_buffer: 200_000,
        }
    }
}

pub async fn sample_writer(
    metrics: Arc<dyn MetricsStore>,
    clock: Arc<dyn Clock>,
    mut rx: mpsc::Receiver<Scan>,
    health: Arc<LoopHealth>,
    cfg: WriterConfig,
) {
    let mut buf: Vec<Scan> = Vec::new();
    let mut tick = tokio::time::interval(cfg.flush_every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut open = true;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                flush_samples(&*metrics, &*clock, &mut buf, &health, &cfg).await;
            }
            msg = rx.recv(), if open && buf.len() < cfg.sample_buffer => match msg {
                Some(s) => {
                    health.samples_queued.fetch_sub(1, Ordering::Relaxed);
                    buf.push(s);
                    // Take whatever else is already queued without a wake-up per sample.
                    while buf.len() < cfg.sample_buffer {
                        match rx.try_recv() {
                            Ok(s) => {
                                health.samples_queued.fetch_sub(1, Ordering::Relaxed);
                                buf.push(s);
                            }
                            Err(_) => break,
                        }
                    }
                    health.samples_buffered.store(buf.len() as u64, Ordering::Relaxed);
                    if buf.len() >= cfg.sample_batch {
                        flush_samples(&*metrics, &*clock, &mut buf, &health, &cfg).await;
                    }
                }
                None => open = false,
            },
        }
        if !open {
            // Shutdown: a few last tries, then whatever is left is lost history.
            for _ in 0..3 {
                flush_samples(&*metrics, &*clock, &mut buf, &health, &cfg).await;
                if buf.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if !buf.is_empty() {
                tracing::warn!(
                    samples = buf.len(),
                    "samples not written at shutdown: the database is unavailable"
                );
            }
            return;
        }
    }
}

async fn flush_samples(
    metrics: &dyn MetricsStore,
    clock: &dyn Clock,
    buf: &mut Vec<Scan>,
    health: &LoopHealth,
    cfg: &WriterConfig,
) {
    while !buf.is_empty() {
        let n = buf.len().min(cfg.sample_batch);
        match metrics.insert(clock.now(), &buf[..n]).await {
            Ok(report) => {
                buf.drain(..n);
                health
                    .samples_written
                    .fetch_add(report.inserted, Ordering::Relaxed);
                if health.samples_failing.swap(false, Ordering::Relaxed) {
                    tracing::info!("sample writes work again");
                    health.set_write_error(None);
                }
            }
            Err(e) if is_transient(&e) => {
                if !health.samples_failing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(error = %e, buffered = buf.len(), "cannot write samples; keeping them and retrying");
                }
                health.set_write_error(Some(format!("samples: {e}")));
                break;
            }
            Err(e) => {
                // The database refuses this batch outright; retrying cannot help.
                tracing::error!(error = %e, samples = n, "samples refused by the database and dropped");
                buf.drain(..n);
                health
                    .samples_dropped
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
    health
        .samples_buffered
        .store(buf.len() as u64, Ordering::Relaxed);
}

/// Status rows waiting to be written, latest per sensor, and a copy of the latest row of every
/// sensor for the API.
///
/// The event for a change goes out at once but the row reaches the database up to a flush
/// later. A client that reloads in between would read the old row from the database and, as
/// no further event comes, show it until the next change. The API therefore reads `latest`.
#[derive(Default)]
pub struct StatusBuffer {
    rows: Mutex<HashMap<SensorId, SensorStatus>>,
    latest: Mutex<HashMap<SensorId, SensorStatus>>,
}

impl StatusBuffer {
    pub fn put(&self, s: SensorStatus) {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(s.sensor_id, s.clone());
        let mut g = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(s.sensor_id, s);
    }

    /// The latest row of one sensor, written or not.
    pub fn latest(&self, sensor: SensorId) -> Option<SensorStatus> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sensor)
            .cloned()
    }

    /// The latest row of every sensor the runtime knows.
    pub fn latest_all(&self) -> Vec<SensorStatus> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Forget sensors that are no longer configured.
    pub fn retain(&self, keep: &std::collections::HashSet<SensorId>) {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| keep.contains(k));
    }

    pub fn len(&self) -> usize {
        self.rows.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn take(&self) -> Vec<SensorStatus> {
        let mut g = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        g.drain().map(|(_, v)| v).collect()
    }

    fn restore(&self, rows: Vec<SensorStatus>) {
        let mut g = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        for r in rows {
            g.entry(r.sensor_id).or_insert(r);
        }
    }
}

/// Write status rows and poll state until `stop` turns true, then once more.
pub async fn state_writer(
    store: Store,
    clock: Arc<dyn Clock>,
    status: Arc<StatusBuffer>,
    poller: Arc<Poller>,
    health: Arc<LoopHealth>,
    cfg: WriterConfig,
    mut stop: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(cfg.flush_every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let stopping = tokio::select! {
            _ = tick.tick() => false,
            _ = stop.changed() => true,
        } || *stop.borrow();
        flush_state(&store, &*clock, &status, &poller, &health).await;
        if stopping {
            return;
        }
    }
}

pub async fn flush_state(
    store: &Store,
    clock: &dyn Clock,
    status: &StatusBuffer,
    poller: &Poller,
    health: &LoopHealth,
) {
    let rows = status.take();
    if !rows.is_empty() {
        for chunk in rows.chunks(5_000) {
            if let Err(e) = store.sensor_statuses().upsert(chunk).await {
                if is_transient(&e) {
                    status.restore(chunk.to_vec());
                } else {
                    tracing::error!(error = %e, "status rows refused by the database");
                }
                health.set_write_error(Some(format!("sensor status: {e}")));
            }
        }
    }
    health
        .status_pending
        .store(status.len() as u64, Ordering::Relaxed);
    let states = poller.take_dirty_states();
    if !states.is_empty()
        && let Err(e) = store.sensor_poll_states().put(&states, clock.now()).await
    {
        if is_transient(&e) {
            poller.restore_dirty_states(states);
        } else {
            tracing::error!(error = %e, "poll state refused by the database");
        }
        health.set_write_error(Some(format!("poll state: {e}")));
    }
}

/// A snapshot ready to save.
#[derive(Clone)]
pub struct SnapshotJob {
    pub data: Arc<Vec<u8>>,
    pub format_version: i32,
    pub config_revision: i64,
    pub taken_at: probeward_model::Timestamp,
}

/// Saves snapshots, newest first, with the revision as compare-and-set.
pub struct SnapshotSaver {
    store: Store,
    health: Arc<LoopHealth>,
    revision: tokio::sync::Mutex<Option<i64>>,
}

impl SnapshotSaver {
    pub fn new(store: Store, health: Arc<LoopHealth>, loaded_revision: Option<i64>) -> Arc<Self> {
        Arc::new(SnapshotSaver {
            store,
            health,
            revision: tokio::sync::Mutex::new(loaded_revision),
        })
    }

    /// Save one snapshot. Errors are reported and counted; a transient failure is simply
    /// superseded by the next snapshot.
    pub async fn save(&self, job: &SnapshotJob) -> bool {
        use tracing::Instrument;
        let span = crate::otel_span!(
            "engine.snapshot.save",
            probeward.snapshot.bytes = job.data.len() as u64,
            probeward.config.revision = job.config_revision,
            otel.error = tracing::field::Empty,
        );
        let saved = self.save_snapshot(job).instrument(span.clone()).await;
        if !saved {
            span.record("otel.error", "not saved");
        }
        saved
    }

    async fn save_snapshot(&self, job: &SnapshotJob) -> bool {
        if self.health.snapshot_conflict.load(Ordering::Relaxed) {
            return false;
        }
        let mut rev = self.revision.lock().await;
        let started = Instant::now();
        match self
            .store
            .engine_snapshots()
            .save(
                &job.data,
                job.format_version,
                job.config_revision,
                job.taken_at,
                Some(*rev),
            )
            .await
        {
            Ok(r) => {
                *rev = Some(r);
                self.health.snapshot_saved(
                    job.taken_at,
                    job.data.len(),
                    started.elapsed().as_millis() as u64,
                );
                true
            }
            Err(Error::Conflict(m)) => {
                tracing::error!(
                    detail = %m,
                    "the engine snapshot was written by another process; this process stops saving snapshots"
                );
                self.health.snapshot_conflict.store(true, Ordering::Relaxed);
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot save the engine snapshot; the next one will retry");
                self.health
                    .set_write_error(Some(format!("engine snapshot: {e}")));
                false
            }
        }
    }
}

pub async fn snapshot_writer(
    saver: Arc<SnapshotSaver>,
    mut rx: watch::Receiver<Option<SnapshotJob>>,
) {
    while rx.changed().await.is_ok() {
        let job = rx.borrow_and_update().clone();
        if let Some(job) = job {
            saver.save(&job).await;
        }
    }
}
