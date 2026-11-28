//! Metrics storage: one row per sensor scan, behind [`MetricsStore`] so another backend can be
//! added later. [`PgMetricsStore`] is the PostgreSQL implementation (daily range partitions,
//! retention by dropping whole partitions). See `docs/storage.md` for the layout decision.

mod pg;
pub mod rollup;

pub use pg::PgMetricsStore;

use crate::error::Result;
use async_trait::async_trait;
use chrono::NaiveDate;
use probeward_model::{ChannelKey, ChannelValue, FailureKind, Health, SensorId, Timestamp};

/// How a poll ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScanOutcome {
    Ok,
    Failed(FailureKind),
}

/// One sensor scan to store.
#[derive(Clone, Debug, PartialEq)]
pub struct Scan {
    pub sensor_id: SensorId,
    pub ts: Timestamp,
    pub outcome: ScanOutcome,
    /// Health from a successful poll; `None` for a failed one.
    pub health: Option<Health>,
    pub duration_ms: u32,
    /// Values keyed by stable channel key. Order does not matter for meaning.
    pub channels: Vec<ChannelValue>,
}

/// A stored scan, as read back.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanRecord {
    pub ts: Timestamp,
    pub outcome: ScanOutcome,
    pub health: Option<Health>,
    pub duration_ms: u32,
    pub channels: Vec<ChannelValue>,
}

/// One time bucket of a downsampled channel.
#[derive(Clone, Debug, PartialEq)]
pub struct SeriesPoint {
    pub bucket_start: Timestamp,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
    /// Number of known values in the bucket.
    pub count: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChannelSeries {
    pub key: ChannelKey,
    pub points: Vec<SeriesPoint>,
}

/// A chart-ready series: buckets of `bucket_secs` starting at the query's `from`.
#[derive(Clone, Debug, PartialEq)]
pub struct Downsampled {
    pub bucket_secs: i64,
    pub channels: Vec<ChannelSeries>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutcomePoint {
    pub ts: Timestamp,
    pub outcome: ScanOutcome,
    pub health: Option<Health>,
    pub duration_ms: u32,
}

/// One failed poll: when, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedPoll {
    pub ts: Timestamp,
    pub kind: FailureKind,
}

/// What an insert did with a batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InsertReport {
    pub inserted: u64,
    /// Scans already stored for the same sensor and timestamp (replayed retransmissions).
    pub duplicates: u64,
    /// Older than the retention window: their partition is gone or about to be.
    pub rejected_expired: u64,
    /// More than a day in the future, which means a broken clock somewhere.
    pub rejected_future: u64,
    /// Scans naming the same channel twice.
    pub rejected_invalid: u64,
    /// Partitions created on demand for this batch.
    pub partitions_created: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub dropped: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PartitionUsage {
    pub name: String,
    pub day: NaiveDate,
    /// Heap, indexes and TOAST.
    pub bytes: i64,
    /// From planner statistics where available, else counted.
    pub rows: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiskUsage {
    pub database_bytes: i64,
    pub scan_bytes: i64,
    /// Every scan partition, oldest first.
    pub partitions: Vec<PartitionUsage>,
    /// Average over the complete days in the reporting window, if there are any.
    pub bytes_per_day: Option<f64>,
    pub rows_per_day: Option<f64>,
    pub bytes_per_scan: Option<f64>,
}

/// How long the disk lasts at the current growth rate.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RetentionEstimate {
    pub bytes_per_day: f64,
    /// Days of raw history that the scan data already stored plus `free_bytes` can hold.
    pub affordable_days: f64,
    /// `None` when retention expiry keeps the size bounded within the free space;
    /// otherwise days until the free space runs out.
    pub days_until_full: Option<f64>,
}

/// Estimate days of retention the current growth rate allows. `free_bytes` is supplied by the
/// caller (free space on the database volume). `None` without a growth rate yet.
pub fn estimate_retention(
    usage: &DiskUsage,
    free_bytes: u64,
    retention_days: u32,
) -> Option<RetentionEstimate> {
    let per_day = usage.bytes_per_day.filter(|b| *b > 0.0)?;
    let affordable_days = (usage.scan_bytes.max(0) as f64 + free_bytes as f64) / per_day;
    // Steady state holds the retention window plus the partially filled current day.
    let needed = f64::from(retention_days) + 1.0;
    let days_until_full = if affordable_days >= needed {
        None
    } else {
        Some(free_bytes as f64 / per_day)
    };
    Some(RetentionEstimate {
        bytes_per_day: per_day,
        affordable_days,
        days_until_full,
    })
}

/// Storage for sensor scans.
#[async_trait]
pub trait MetricsStore: Send + Sync {
    /// Store a batch. Scans outside the accepted window are counted, not stored; a scan already
    /// stored for the same sensor and timestamp is skipped as a duplicate.
    async fn insert(&self, now: Timestamp, scans: &[Scan]) -> Result<InsertReport>;

    /// Raw scans of one sensor in `[from, to)`, oldest first, optionally only some channels.
    async fn raw(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        channels: Option<&[ChannelKey]>,
    ) -> Result<Vec<ScanRecord>>;

    /// At most `max_points` buckets per channel with min, avg and max, for charts.
    async fn downsampled(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        max_points: u32,
        channels: Option<&[ChannelKey]>,
    ) -> Result<Downsampled>;

    /// The newest `n` scans of a sensor, newest first.
    async fn latest(&self, sensor: SensorId, n: u32) -> Result<Vec<ScanRecord>>;

    /// Outcome, health and duration of each scan in `[from, to)`, oldest first.
    async fn outcomes(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<OutcomePoint>>;

    /// The failed polls of a sensor in `[from, to)`, newest first, at most `limit`: what a
    /// chart marks, since the downsampled series only carries values.
    async fn failed_polls(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        limit: u32,
    ) -> Result<Vec<FailedPoll>>;

    /// Make sure storage exists for the day of `now` and `days_ahead` days after it.
    async fn ensure_partitions(&self, now: Timestamp, days_ahead: u32) -> Result<Vec<String>>;

    /// Drop history older than `retention_days` before `now`, a whole day at a time.
    async fn expire(&self, now: Timestamp, retention_days: u32) -> Result<RetentionReport>;

    /// Sizes and growth over the `window_days` complete days before `now`.
    async fn disk_usage(&self, now: Timestamp, window_days: u32) -> Result<DiskUsage>;

    /// Delete all history of these sensors.
    async fn delete_history(&self, sensors: &[SensorId]) -> Result<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(scan_bytes: i64, per_day: Option<f64>) -> DiskUsage {
        DiskUsage {
            database_bytes: scan_bytes,
            scan_bytes,
            partitions: Vec::new(),
            bytes_per_day: per_day,
            rows_per_day: None,
            bytes_per_scan: None,
        }
    }

    #[test]
    fn estimate_needs_a_growth_rate() {
        assert_eq!(estimate_retention(&usage(0, None), 1000, 30), None);
        assert_eq!(estimate_retention(&usage(0, Some(0.0)), 1000, 30), None);
    }

    #[test]
    fn estimate_bounded_by_retention() {
        // 10 days stored at 100 B/day, 10 kB free: room for 110 days > 31 needed.
        let e = estimate_retention(&usage(1000, Some(100.0)), 10_000, 30);
        let e = e.map(|e| (e.affordable_days, e.days_until_full));
        assert_eq!(e, Some((110.0, None)));
    }

    #[test]
    fn estimate_runs_out() {
        // 10 days stored, 500 B free: 15 days affordable < 31 needed, full in 5 days.
        let e = estimate_retention(&usage(1000, Some(100.0)), 500, 30);
        let e = e.map(|e| (e.affordable_days, e.days_until_full));
        assert_eq!(e, Some((15.0, Some(5.0))));
    }
}
