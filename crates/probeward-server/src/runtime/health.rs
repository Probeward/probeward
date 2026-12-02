//! Counters the loop, the writers and the worker update, read by `GET /system/status` and by
//! the heartbeat's health gate.

use crate::control::{DeliveryHealthDto, EngineHealth, HeartbeatHealth};
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::Timestamp;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

fn ms_to_ts(ms: i64) -> Option<DateTime<Utc>> {
    if ms == 0 {
        None
    } else {
        DateTime::from_timestamp_millis(ms)
    }
}

/// Above this many unwritten journal items the pipeline counts as saturated.
pub const JOURNAL_SATURATED: u64 = 20_000;
/// The loop counts as stalled when it has not finished an iteration for this long. It always
/// wakes at least every few seconds, so this is generous.
pub const LOOP_STALL: TimeDelta = TimeDelta::seconds(30);
/// A loop more than this late on its timers is not keeping up.
pub const MAX_LAG_MS: i64 = 10_000;

#[derive(Debug, Default)]
pub struct LoopHealth {
    pub alive: AtomicBool,
    last_iteration_ms: AtomicI64,
    pub lag_ms: AtomicI64,
    pub config_revision: AtomicI64,
    config_error: Mutex<Option<String>>,
    pub polls_in_flight: AtomicU64,
    pub polls_started: AtomicU64,
    pub samples_queued: AtomicU64,
    pub samples_buffered: AtomicU64,
    pub samples_dropped: AtomicU64,
    pub samples_written: AtomicU64,
    /// Set when the sample writer last failed and cleared on success.
    pub samples_failing: AtomicBool,
    pub journal_pending: AtomicU64,
    pub journal_skipped: AtomicU64,
    pub journal_failing: AtomicBool,
    pub timeline_dropped: AtomicU64,
    pub status_pending: AtomicU64,
    last_snapshot_ms: AtomicI64,
    pub snapshot_bytes: AtomicU64,
    pub snapshot_save_ms: AtomicU64,
    /// Another process saved a snapshot over ours: we stopped saving.
    pub snapshot_conflict: AtomicBool,
    /// A snapshot waits in the journal queue for what was produced before it to be written.
    pub snapshot_queued: AtomicBool,
    /// The slot start (milliseconds) of the bands last handed to the engine, how many bands
    /// there were, and how many times bands were handed over.
    pub bands_slot_ms: AtomicI64,
    pub bands_count: AtomicU64,
    pub bands_sent: AtomicU64,
    last_write_error: Mutex<Option<String>>,
}

impl LoopHealth {
    pub fn iteration(&self, now: Timestamp, lag_ms: i64) {
        self.last_iteration_ms
            .store(now.timestamp_millis(), Ordering::Relaxed);
        self.lag_ms.store(lag_ms.max(0), Ordering::Relaxed);
    }

    pub fn last_iteration(&self) -> Option<Timestamp> {
        ms_to_ts(self.last_iteration_ms.load(Ordering::Relaxed))
    }

    pub fn snapshot_saved(&self, at: Timestamp, bytes: usize, took_ms: u64) {
        self.last_snapshot_ms
            .store(at.timestamp_millis(), Ordering::Relaxed);
        self.snapshot_bytes.store(bytes as u64, Ordering::Relaxed);
        self.snapshot_save_ms.store(took_ms, Ordering::Relaxed);
    }

    pub fn set_config_error(&self, e: Option<String>) {
        if let Ok(mut g) = self.config_error.lock() {
            *g = e;
        }
    }

    pub fn set_write_error(&self, e: Option<String>) {
        if let Ok(mut g) = self.last_write_error.lock() {
            *g = e;
        }
    }

    pub fn write_error(&self) -> Option<String> {
        self.last_write_error.lock().ok().and_then(|g| g.clone())
    }

    pub fn dto(&self) -> EngineHealth {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        EngineHealth {
            loop_alive: self.alive.load(Ordering::Relaxed),
            last_iteration_at: self.last_iteration(),
            lag_ms: self.lag_ms.load(Ordering::Relaxed),
            config_revision: self.config_revision.load(Ordering::Relaxed),
            config_error: self.config_error.lock().ok().and_then(|g| g.clone()),
            polls_in_flight: l(&self.polls_in_flight),
            polls_started: l(&self.polls_started),
            samples_pending: l(&self.samples_queued) + l(&self.samples_buffered),
            samples_dropped: l(&self.samples_dropped),
            samples_written: l(&self.samples_written),
            journal_pending: l(&self.journal_pending),
            journal_skipped: l(&self.journal_skipped),
            timeline_dropped: l(&self.timeline_dropped),
            status_pending: l(&self.status_pending),
            last_snapshot_at: ms_to_ts(self.last_snapshot_ms.load(Ordering::Relaxed)),
            snapshot_bytes: l(&self.snapshot_bytes),
            snapshot_save_ms: l(&self.snapshot_save_ms),
            last_write_error: self.write_error(),
        }
    }

    /// Why the engine side is not healthy at `now`, or `None` when it is.
    pub fn problem(&self, now: Timestamp, sample_capacity: u64) -> Option<String> {
        if !self.alive.load(Ordering::Relaxed) {
            return Some("the engine loop is not running".into());
        }
        match self.last_iteration() {
            None => return Some("the engine loop has not started yet".into()),
            Some(t) if now - t > LOOP_STALL => {
                return Some(format!(
                    "the engine loop has not run for {} s",
                    (now - t).num_seconds()
                ));
            }
            _ => {}
        }
        let lag = self.lag_ms.load(Ordering::Relaxed);
        if lag > MAX_LAG_MS {
            return Some(format!("the engine loop is {lag} ms behind its schedule"));
        }
        if self.snapshot_conflict.load(Ordering::Relaxed) {
            return Some(
                "another Probeward process is writing the engine snapshot; this one stopped saving"
                    .into(),
            );
        }
        if self.journal_failing.load(Ordering::Relaxed) {
            return Some("incidents and notifications cannot be written to the database".into());
        }
        let journal = self.journal_pending.load(Ordering::Relaxed);
        if journal > JOURNAL_SATURATED {
            return Some(format!(
                "{journal} incident and notification writes are waiting"
            ));
        }
        if self.samples_failing.load(Ordering::Relaxed) {
            return Some("samples cannot be written to the database".into());
        }
        let pending = self.samples_queued.load(Ordering::Relaxed)
            + self.samples_buffered.load(Ordering::Relaxed);
        if pending >= sample_capacity {
            return Some("the sample queue is full".into());
        }
        None
    }
}

/// What the heartbeat task last did.
#[derive(Debug, Default)]
pub struct HeartbeatState {
    inner: Mutex<HeartbeatHealth>,
}

impl HeartbeatState {
    pub fn get(&self) -> HeartbeatHealth {
        self.inner.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn update(&self, f: impl FnOnce(&mut HeartbeatHealth)) {
        if let Ok(mut g) = self.inner.lock() {
            f(&mut g);
        }
    }
}

/// Overdue deliveries, sampled by the worker's health check.
#[derive(Debug, Default)]
pub struct DeliveryOverdue {
    pub overdue: AtomicU64,
    pub checked_ms: AtomicI64,
}

pub fn delivery_dto(
    h: &crate::notify::worker::DeliveryHealth,
    overdue: &DeliveryOverdue,
    problem: Option<String>,
) -> DeliveryHealthDto {
    DeliveryHealthDto {
        healthy: problem.is_none(),
        detail: problem.unwrap_or_else(|| "delivering".into()),
        last_pass_at: h.last_pass(),
        in_flight: h.in_flight.load(Ordering::Relaxed) as u64,
        delivered: h.delivered.load(Ordering::Relaxed),
        retried: h.retried.load(Ordering::Relaxed),
        exhausted: h.exhausted.load(Ordering::Relaxed),
        overdue: overdue.overdue.load(Ordering::Relaxed),
    }
}
