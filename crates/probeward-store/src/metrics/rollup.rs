//! Rollups: 5-minute and hourly aggregates of scan history. See `docs/storage.md`.
//!
//! # Design
//!
//! * **Levels.** Raw scans, then 5-minute buckets computed from raw, then hourly buckets
//!   computed from the 5-minute rows. A bucket stores min, max, sum and count per channel (so
//!   an hourly bucket is an exact merge of twelve 5-minute buckets) and the poll counts by
//!   health. Buckets are aligned to the UTC epoch; nothing here depends on a time zone.
//! * **Watermark.** `rollup_state` keeps one watermark per level. A pass folds the window
//!   between the watermark and `now - LAG` and moves the watermark in the same transaction, so
//!   a crash or restart at any point leaves either the old or the new state. Folding a window
//!   twice produces the same rows (upsert from the source data).
//! * **Late data.** Raw samples that arrive after the watermark has passed their bucket (a
//!   remote probe replaying its buffer) are not found by a watermark scan. `insert` therefore
//!   marks the 5-minute bucket of every scan older than [`LATE_AFTER`] in `rollup_dirty`, in
//!   the same transaction that stores the scan. A pass recomputes each marked bucket from raw
//!   (and the hourly bucket it belongs to from the 5-minute rows) and deletes exactly the marks
//!   it processed. Scans younger than [`LATE_AFTER`] are never marked: the watermark stays
//!   [`LAG`] behind `now`, so by the time it passes them they are long committed.
//! * **Deleted sensors.** A fold locks the sensors it writes for with `FOR KEY SHARE NOWAIT`
//!   in the transaction that writes the rows; deleting a sensor takes `FOR UPDATE` first and
//!   removes scans and rollups. Either the fold commits first (and the delete removes its
//!   rows) or the delete commits first (and the fold finds no sensor). `NOWAIT` makes the fold
//!   retry rather than wait, so the two cannot deadlock.
//! * **Retention.** Whole partitions are dropped: 5-minute rows by day, hourly rows by month.

use super::pg::PgMetricsStore;
use super::{ChannelSeries, MetricsStore, SeriesPoint};
use crate::error::{Error, Result};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Days, Duration, NaiveDate, TimeZone, Utc};
use probeward_model::{ChannelKey, SensorId, Timestamp};
use sqlx::{PgConnection, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// A scan older than this at insert time marks its bucket for recomputation.
pub const LATE_AFTER: Duration = Duration::minutes(10);
/// A pass folds buckets that ended at least this long ago. It must exceed [`LATE_AFTER`] by
/// more than the longest an insert transaction can stay open, which is what keeps unmarked
/// scans visible to the fold that reads their bucket.
pub const LAG: Duration = Duration::minutes(15);

pub const DEFAULT_5M_RETENTION_DAYS: u32 = 90;
pub const DEFAULT_1H_RETENTION_DAYS: u32 = 730;

const ROLLUP_LOCK: i64 = 0x7072_6f62_6573_726c; // "probesrl": partitions of rollup tables
const ROLLUP_RUN_LOCK: i64 = 0x7072_6f62_6573_7275; // "probesru": one rollup pass at a time
const EPOCH: &str = "TIMESTAMPTZ '1970-01-01 00:00:00+00'";
const LOCK_NOT_AVAILABLE: &str = "55P03";
/// Marked buckets handled per transaction.
const DIRTY_BATCH: i64 = 20_000;
/// Attempts when a sensor is being deleted while a fold wants its lock.
const LOCK_RETRIES: u32 = 5;
/// Ranges up to this long are served from raw scans.
const RAW_UP_TO_SECS: i64 = 48 * 3600;

/// A resolution of stored history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level {
    Raw,
    Min5,
    Hour1,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Raw => "raw",
            Level::Min5 => "5m",
            Level::Hour1 => "1h",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "raw" => Some(Level::Raw),
            "5m" => Some(Level::Min5),
            "1h" => Some(Level::Hour1),
            _ => None,
        }
    }

    /// Width of one stored bucket; 0 for raw scans.
    pub fn native_secs(self) -> i64 {
        match self {
            Level::Raw => 0,
            Level::Min5 => 300,
            Level::Hour1 => 3600,
        }
    }

    fn table(self) -> Option<&'static str> {
        match self {
            Level::Raw => None,
            Level::Min5 => Some("rollup_5m"),
            Level::Hour1 => Some("rollup_1h"),
        }
    }
}

/// Retention of the rollup levels, in days.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollupConfig {
    pub retention_5m_days: u32,
    pub retention_1h_days: u32,
}

impl Default for RollupConfig {
    fn default() -> Self {
        RollupConfig {
            retention_5m_days: DEFAULT_5M_RETENTION_DAYS,
            retention_1h_days: DEFAULT_1H_RETENTION_DAYS,
        }
    }
}

/// What one rollup pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollupReport {
    /// Another pass held the lock; nothing was done.
    pub skipped: bool,
    /// Late 5-minute buckets recomputed.
    pub late_buckets: u64,
    /// Rows written or rewritten, both levels.
    pub rows_written: u64,
    pub chunks_5m: u32,
    pub chunks_1h: u32,
    /// The chunk budget ran out before the watermarks reached their targets.
    pub behind: bool,
    pub watermark_5m: Option<Timestamp>,
    pub watermark_1h: Option<Timestamp>,
}

/// Which rollup partitions retention dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollupRetentionReport {
    pub dropped: Vec<String>,
}

/// Size and progress of one stored level.
#[derive(Clone, Debug, PartialEq)]
pub struct LevelUsage {
    pub level: Level,
    /// Heap, indexes and TOAST of every partition.
    pub bytes: i64,
    pub rows: i64,
    pub partitions: usize,
    /// Buckets ending at or before this are computed. `None` before the first pass.
    pub watermark: Option<Timestamp>,
    /// Start of the oldest partition.
    pub oldest: Option<Timestamp>,
}

/// A range of one sensor's history at a chosen resolution.
#[derive(Clone, Debug)]
pub struct SeriesQuery<'a> {
    pub sensor: SensorId,
    pub from: Timestamp,
    pub to: Timestamp,
    /// At most this many buckets per channel.
    pub max_points: u32,
    /// `None` picks the level from the range and resolution.
    pub level: Option<Level>,
    pub channels: Option<&'a [ChannelKey]>,
}

/// Poll outcomes of one bucket of a series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutcomeBucket {
    pub bucket_start: Timestamp,
    pub polls: i64,
    pub failed: i64,
    pub up: i64,
    pub warn: i64,
    pub down: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    /// The level that served the data. A rollup level may have its newest buckets filled from
    /// raw scans, see `tail_from`.
    pub level: Level,
    pub bucket_secs: i64,
    pub channels: Vec<ChannelSeries>,
    /// Poll counts per bucket (rollup levels only; empty for raw).
    pub buckets: Vec<OutcomeBucket>,
    /// For a rollup level: buckets from here on were computed from raw scans because the
    /// rollup had not reached them yet.
    pub tail_from: Option<Timestamp>,
}

/// Poll counts of one sensor over a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Availability {
    /// The range actually summed. Rollup levels round `from` down to a bucket boundary.
    pub from: Timestamp,
    pub to: Timestamp,
    pub level: Level,
    pub polls: i64,
    pub failed: i64,
    pub up: i64,
    pub warn: i64,
    pub down: i64,
}

impl Availability {
    /// Share of polls that found the sensor up or warning, in percent. Down polls and failed
    /// polls count against it. `None` without polls.
    pub fn percent(&self) -> Option<f64> {
        (self.polls > 0).then(|| (self.up + self.warn) as f64 * 100.0 / self.polls as f64)
    }
}

/// Rollup storage and queries; implemented by [`PgMetricsStore`].
#[async_trait]
pub trait RollupStore: Send + Sync {
    /// One pass of the rollup job: recompute late buckets, then advance both watermarks as far
    /// as `now` allows, folding at most `max_chunks` windows per level.
    async fn run_rollups(
        &self,
        now: Timestamp,
        cfg: RollupConfig,
        max_chunks: u32,
    ) -> Result<RollupReport>;

    /// Drop rollup partitions older than each level's retention.
    async fn expire_rollups(
        &self,
        now: Timestamp,
        cfg: RollupConfig,
    ) -> Result<RollupRetentionReport>;

    /// A chart-ready series at the requested or automatically chosen level.
    async fn series(&self, q: &SeriesQuery<'_>) -> Result<Series>;

    /// Poll counts for an availability figure over `[from, to)`.
    async fn availability(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Availability>;

    /// Size and progress of both rollup levels.
    async fn rollup_usage(&self) -> Result<Vec<LevelUsage>>;
}

// ---- Time helpers -------------------------------------------------------------------------

fn floor_to(ts: Timestamp, width: i64) -> Timestamp {
    let s = ts.timestamp().div_euclid(width) * width;
    DateTime::from_timestamp(s, 0).unwrap_or(ts)
}

fn day_start(day: NaiveDate) -> Timestamp {
    Utc.from_utc_datetime(&day.and_time(chrono::NaiveTime::MIN))
}

fn cutoff_start(now: Timestamp, retention_days: u32) -> Timestamp {
    day_start((now - Duration::days(i64::from(retention_days.max(1)))).date_naive())
}

fn month_start(ts: Timestamp) -> NaiveDate {
    NaiveDate::from_ymd_opt(ts.year(), ts.month(), 1).unwrap_or(ts.date_naive())
}

fn next_month(first: NaiveDate) -> NaiveDate {
    let (y, m) = if first.month() == 12 {
        (first.year() + 1, 1)
    } else {
        (first.year(), first.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(first)
}

/// Name and bounds of the partition of `level` that holds `ts`.
fn partition_for(level: Level, ts: Timestamp) -> Option<(String, Timestamp, Timestamp)> {
    match level {
        Level::Raw => None,
        Level::Min5 => {
            let d = ts.date_naive();
            let next = d.checked_add_days(Days::new(1))?;
            Some((
                format!("rollup_5m_p{}", d.format("%Y%m%d")),
                day_start(d),
                day_start(next),
            ))
        }
        Level::Hour1 => {
            let m = month_start(ts);
            Some((
                format!("rollup_1h_p{}", m.format("%Y%m")),
                day_start(m),
                day_start(next_month(m)),
            ))
        }
    }
}

/// Bounds of a partition from its name.
fn partition_bounds(level: Level, name: &str) -> Option<(Timestamp, Timestamp)> {
    match level {
        Level::Raw => None,
        Level::Min5 => {
            let digits = name.strip_prefix("rollup_5m_p")?;
            if digits.len() != 8 {
                return None;
            }
            let d = NaiveDate::parse_from_str(digits, "%Y%m%d").ok()?;
            Some((day_start(d), day_start(d.checked_add_days(Days::new(1))?)))
        }
        Level::Hour1 => {
            let digits = name.strip_prefix("rollup_1h_p")?;
            if digits.len() != 6 {
                return None;
            }
            let d = NaiveDate::parse_from_str(&format!("{digits}01"), "%Y%m%d").ok()?;
            Some((day_start(d), day_start(next_month(d))))
        }
    }
}

// ---- Hooks used by the raw insert and delete paths -----------------------------------------

/// Mark the 5-minute buckets of these scans for recomputation.
pub(super) async fn mark_dirty(conn: &mut PgConnection, scans: &[&super::Scan]) -> Result<()> {
    if scans.is_empty() {
        return Ok(());
    }
    let sensors: Vec<Uuid> = scans.iter().map(|s| s.sensor_id.0).collect();
    let ts: Vec<Timestamp> = scans.iter().map(|s| s.ts).collect();
    // `seq` changes on a re-mark, so a pass that is processing the old mark cannot delete the
    // new one. DISTINCT: one command may not update the same row twice.
    sqlx::query(&format!(
        "INSERT INTO rollup_dirty (sensor_id, bucket, seq)
         SELECT d.sensor_id, d.bucket, nextval('rollup_dirty_seq') FROM (
             SELECT DISTINCT u.sensor_id, date_bin('5 minutes', u.ts, {EPOCH}) AS bucket
             FROM UNNEST($1::uuid[], $2::timestamptz[]) AS u(sensor_id, ts)) d
         ON CONFLICT (sensor_id, bucket) DO UPDATE SET seq = EXCLUDED.seq"
    ))
    .bind(&sensors)
    .bind(&ts)
    .execute(conn)
    .await?;
    Ok(())
}

/// Delete the history of these sensors at every level, after locking their rows so that a
/// rollup fold that is writing for them finishes first. Returns the raw scans removed.
pub(crate) async fn delete_sensors_on(conn: &mut PgConnection, ids: &[Uuid]) -> Result<u64> {
    sqlx::query("SELECT id FROM sensors WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
    let scans = sqlx::query("DELETE FROM scans WHERE sensor_id = ANY($1)")
        .bind(ids)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    for table in ["rollup_5m", "rollup_1h", "rollup_dirty"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE sensor_id = ANY($1)"))
            .bind(ids)
            .execute(&mut *conn)
            .await?;
    }
    Ok(scans)
}

// ---- SQL ----------------------------------------------------------------------------------

/// SQL that aggregates the source rows of `target` into the temporary table `pw_agg`:
/// `(sensor_id, b, polls, failed, up, warn, down, keys, stats)`. Unscoped, it reads the window
/// `[$1, $2)`; scoped, the buckets listed in the temporary table `pw_scope(sensor_id, bucket)`.
fn agg_sql(target: Level, scoped: bool) -> String {
    let (src, totals, chan) = match target {
        Level::Min5 => {
            let from = if scoped {
                "scans s JOIN pw_scope p ON p.sensor_id = s.sensor_id
                 AND s.ts >= p.bucket AND s.ts < p.bucket + interval '5 minutes'"
            } else {
                "scans s WHERE s.ts >= $1 AND s.ts < $2"
            };
            (
                format!(
                    "SELECT s.sensor_id, date_bin('5 minutes', s.ts, {EPOCH}) AS b, s.outcome,
                            s.health, s.channel_set, s.vals FROM {from}"
                ),
                "SELECT sensor_id, b, count(*)::int4 AS polls,
                        (count(*) FILTER (WHERE outcome <> 0))::int4 AS failed,
                        (count(*) FILTER (WHERE outcome = 0 AND health = 0))::int4 AS up,
                        (count(*) FILTER (WHERE outcome = 0 AND health = 1))::int4 AS warn,
                        (count(*) FILTER (WHERE outcome = 0 AND health = 2))::int4 AS down
                 FROM src GROUP BY 1, 2"
                    .to_owned(),
                "SELECT s.sensor_id, s.b, u.key, min(u.v) AS mn, max(u.v) AS mx,
                        sum(u.v) AS sm, count(u.v)::float8 AS ct
                 FROM src s JOIN channel_sets cs ON cs.id = s.channel_set
                 CROSS JOIN LATERAL unnest(cs.keys, s.vals) AS u(key, v)
                 WHERE u.v IS NOT NULL GROUP BY 1, 2, 3"
                    .to_owned(),
            )
        }
        _ => {
            let from = if scoped {
                "rollup_5m r JOIN pw_scope p ON p.sensor_id = r.sensor_id
                 AND r.bucket >= p.bucket AND r.bucket < p.bucket + interval '1 hour'"
            } else {
                "rollup_5m r WHERE r.bucket >= $1 AND r.bucket < $2"
            };
            (
                format!(
                    "SELECT r.sensor_id, date_bin('1 hour', r.bucket, {EPOCH}) AS b, r.polls,
                            r.failed, r.up, r.warn, r.down, r.channel_set, r.stats FROM {from}"
                ),
                "SELECT sensor_id, b, sum(polls)::int4 AS polls, sum(failed)::int4 AS failed,
                        sum(up)::int4 AS up, sum(warn)::int4 AS warn, sum(down)::int4 AS down
                 FROM src GROUP BY 1, 2"
                    .to_owned(),
                "SELECT s.sensor_id, s.b, u.key,
                        min(s.stats[4 * (u.ord::int - 1) + 1]) AS mn,
                        max(s.stats[4 * (u.ord::int - 1) + 2]) AS mx,
                        sum(s.stats[4 * (u.ord::int - 1) + 3]) AS sm,
                        sum(s.stats[4 * (u.ord::int - 1) + 4]) AS ct
                 FROM src s JOIN channel_sets cs ON cs.id = s.channel_set
                 CROSS JOIN LATERAL unnest(cs.keys) WITH ORDINALITY AS u(key, ord)
                 GROUP BY 1, 2, 3"
                    .to_owned(),
            )
        }
    };
    // Keys are ordered bytewise, as the raw insert path sorts them, so the same key list maps to
    // the same dictionary entry from either side.
    format!(
        "CREATE TEMP TABLE pw_agg ON COMMIT DROP AS
         WITH src AS ({src}),
         totals AS ({totals}),
         chan AS ({chan}),
         packed AS (
             SELECT c.sensor_id, c.b,
                    array_agg(c.key ORDER BY c.key COLLATE \"C\") FILTER (WHERE x.i = 1) AS keys,
                    array_agg(x.val ORDER BY c.key COLLATE \"C\", x.i) AS stats
             FROM chan c
             CROSS JOIN LATERAL unnest(ARRAY[c.mn, c.mx, c.sm, c.ct]) WITH ORDINALITY AS x(val, i)
             GROUP BY 1, 2)
         SELECT t.sensor_id, t.b, t.polls, t.failed, t.up, t.warn, t.down,
                coalesce(p.keys, '{{}}'::text[]) AS keys,
                coalesce(p.stats, '{{}}'::float8[]) AS stats
         FROM totals t LEFT JOIN packed p ON p.sensor_id = t.sensor_id AND p.b = t.b"
    )
}

fn upsert_sql(table: &str) -> String {
    format!(
        "INSERT INTO {table} (sensor_id, bucket, polls, failed, up, warn, down, channel_set, stats)
         SELECT a.sensor_id, a.b, a.polls, a.failed, a.up, a.warn, a.down, cs.id, a.stats
         FROM pw_agg a
         JOIN unnest($1::uuid[]) AS l(id) ON l.id = a.sensor_id
         JOIN channel_sets cs ON cs.keys = a.keys
         ON CONFLICT (sensor_id, bucket) DO UPDATE SET
             polls = EXCLUDED.polls, failed = EXCLUDED.failed, up = EXCLUDED.up,
             warn = EXCLUDED.warn, down = EXCLUDED.down,
             channel_set = EXCLUDED.channel_set, stats = EXCLUDED.stats"
    )
}

/// Make sure the dictionary has every key list in `pw_agg`, then lock the sensors those rows
/// belong to. Returns the ids that still exist. Fails with 55P03 if one is being deleted.
async fn prepare_agg(tx: &mut Transaction<'_, Postgres>) -> Result<Vec<Uuid>> {
    sqlx::query(
        "INSERT INTO channel_sets (keys) SELECT DISTINCT keys FROM pw_agg
         ON CONFLICT (keys) DO NOTHING",
    )
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT id FROM sensors WHERE id IN (SELECT DISTINCT sensor_id FROM pw_agg)
         ORDER BY id FOR KEY SHARE NOWAIT",
    )
    .fetch_all(&mut **tx)
    .await?)
}

async fn set_watermark(
    tx: &mut Transaction<'_, Postgres>,
    level: Level,
    watermark: Timestamp,
    now: Timestamp,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO rollup_state (level, watermark, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT (level) DO UPDATE SET watermark = $2, updated_at = $3",
    )
    .bind(level.as_str())
    .bind(watermark)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn lock_unavailable(e: &Error) -> bool {
    e.sql_state().as_deref() == Some(LOCK_NOT_AVAILABLE)
}

/// Run `f` again a few times while a sensor delete holds a lock the fold needs.
macro_rules! retrying {
    ($body:expr) => {{
        let mut attempt = 0;
        loop {
            let r: Result<_> = async { $body }.await;
            match r {
                Err(e) if lock_unavailable(&e) && attempt + 1 < LOCK_RETRIES => {
                    attempt += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                other => break other,
            }
        }
    }};
}

impl PgMetricsStore {
    /// Existing partitions of a rollup table: name, bounds.
    async fn rollup_partition_list(
        &self,
        level: Level,
    ) -> Result<Vec<(String, Timestamp, Timestamp)>> {
        let Some(table) = level.table() else {
            return Ok(Vec::new());
        };
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
             WHERE i.inhparent = $1::regclass ORDER BY c.relname",
        )
        .bind(table)
        .fetch_all(&self.pool)
        .await?;
        Ok(names
            .into_iter()
            .filter_map(|n| partition_bounds(level, &n).map(|(a, b)| (n, a, b)))
            .collect())
    }

    /// Start of the oldest raw partition.
    async fn raw_start(&self) -> Result<Option<Timestamp>> {
        Ok(self.partitions().await?.first().map(|(d, _)| day_start(*d)))
    }

    async fn watermarks(&self) -> Result<HashMap<Level, Timestamp>> {
        let rows: Vec<(String, Timestamp)> =
            sqlx::query_as("SELECT level, watermark FROM rollup_state")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(l, w)| Level::parse(&l).map(|l| (l, w)))
            .collect())
    }

    /// Create the rollup partition that holds `ts`, unless it exists.
    async fn ensure_rollup_partition(&self, level: Level, ts: Timestamp) -> Result<()> {
        let (Some(table), Some((name, from, to))) = (level.table(), partition_for(level, ts))
        else {
            return Ok(());
        };
        if self
            .rollup_partitions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&name)
        {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ROLLUP_LOCK)
            .execute(&mut *tx)
            .await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                            WHERE i.inhparent = $1::regclass AND c.relname = $2)",
        )
        .bind(table)
        .bind(&name)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            let (lower, upper) = (from.to_rfc3339(), to.to_rfc3339());
            for stmt in [
                format!("DROP TABLE IF EXISTS {name}"),
                format!(
                    "CREATE TABLE {name} (LIKE {table} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"
                ),
                format!(
                    "ALTER TABLE {name} ADD CONSTRAINT {name}_range
                     CHECK (bucket >= '{lower}' AND bucket < '{upper}')"
                ),
                format!(
                    "ALTER TABLE {table} ATTACH PARTITION {name}
                     FOR VALUES FROM ('{lower}') TO ('{upper}')"
                ),
            ] {
                sqlx::query(&stmt).execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        self.rollup_partitions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name);
        Ok(())
    }

    async fn advance_watermark(&self, level: Level, to: Timestamp, now: Timestamp) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        set_watermark(&mut tx, level, to, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Fold the window `[from, to)` of source data into `target`, and move its watermark to
    /// `to`, in one transaction. Returns the rows written.
    async fn fold_window(
        &self,
        target: Level,
        from: Timestamp,
        to: Timestamp,
        now: Timestamp,
    ) -> Result<u64> {
        let Some(table) = target.table() else {
            return Ok(0);
        };
        self.ensure_rollup_partition(target, from).await?;
        let agg = agg_sql(target, false);
        let upsert = upsert_sql(table);
        retrying!({
            let mut tx = self.pool.begin().await?;
            sqlx::query(&agg)
                .bind(from)
                .bind(to)
                .execute(&mut *tx)
                .await?;
            let live = prepare_agg(&mut tx).await?;
            let written = sqlx::query(&upsert)
                .bind(&live)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            set_watermark(&mut tx, target, to, now).await?;
            tx.commit().await?;
            Ok(written)
        })
    }

    /// Recompute marked 5-minute buckets and the hourly buckets they fall in. Returns the
    /// number of marks handled.
    async fn fold_dirty(
        &self,
        marks: &[(Uuid, Timestamp, i64)],
        wm_1h: Option<Timestamp>,
    ) -> Result<(u64, u64)> {
        let sensors: Vec<Uuid> = marks.iter().map(|m| m.0).collect();
        let buckets: Vec<Timestamp> = marks.iter().map(|m| m.1).collect();
        let seqs: Vec<i64> = marks.iter().map(|m| m.2).collect();
        for b in &buckets {
            self.ensure_rollup_partition(Level::Min5, *b).await?;
            if wm_1h.is_some_and(|w| *b < w) {
                self.ensure_rollup_partition(Level::Hour1, *b).await?;
            }
        }
        let agg5 = agg_sql(Level::Min5, true);
        let agg1 = agg_sql(Level::Hour1, true);
        let up5 = upsert_sql("rollup_5m");
        let up1 = upsert_sql("rollup_1h");
        let wm1 = wm_1h.unwrap_or_else(|| at(0));
        retrying!({
            let mut tx = self.pool.begin().await?;
            sqlx::query(
                "CREATE TEMP TABLE pw_scope ON COMMIT DROP AS
                 SELECT * FROM unnest($1::uuid[], $2::timestamptz[]) AS t(sensor_id, bucket)",
            )
            .bind(&sensors)
            .bind(&buckets)
            .execute(&mut *tx)
            .await?;
            sqlx::query(&agg5).execute(&mut *tx).await?;
            let live = prepare_agg(&mut tx).await?;
            // Buckets that no longer have any raw scan lose their row.
            sqlx::query(
                "DELETE FROM rollup_5m r USING pw_scope p
                 WHERE r.sensor_id = p.sensor_id AND r.bucket = p.bucket",
            )
            .execute(&mut *tx)
            .await?;
            let mut written = sqlx::query(&up5)
                .bind(&live)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            sqlx::query("DROP TABLE pw_agg").execute(&mut *tx).await?;
            // The hours the buckets belong to, as far as the hourly watermark has passed them;
            // later hours are built from the corrected 5-minute rows when it gets there.
            sqlx::query(&format!(
                "CREATE TEMP TABLE pw_scope_h ON COMMIT DROP AS
                 SELECT DISTINCT sensor_id, date_bin('1 hour', bucket, {EPOCH}) AS bucket
                 FROM pw_scope
                 WHERE date_bin('1 hour', bucket, {EPOCH}) + interval '1 hour' <= $1"
            ))
            .bind(wm1)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DROP TABLE pw_scope").execute(&mut *tx).await?;
            sqlx::query("ALTER TABLE pw_scope_h RENAME TO pw_scope")
                .execute(&mut *tx)
                .await?;
            sqlx::query(&agg1).execute(&mut *tx).await?;
            let live = prepare_agg(&mut tx).await?;
            sqlx::query(
                "DELETE FROM rollup_1h r USING pw_scope p
                 WHERE r.sensor_id = p.sensor_id AND r.bucket = p.bucket",
            )
            .execute(&mut *tx)
            .await?;
            written += sqlx::query(&up1)
                .bind(&live)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            let cleared = sqlx::query(
                "DELETE FROM rollup_dirty d
                 USING unnest($1::uuid[], $2::timestamptz[], $3::int8[]) AS m(sensor_id, bucket, seq)
                 WHERE d.sensor_id = m.sensor_id AND d.bucket = m.bucket AND d.seq = m.seq",
            )
            .bind(&sensors)
            .bind(&buckets)
            .bind(&seqs)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            tx.commit().await?;
            Ok((cleared, written))
        })
    }

    async fn run_locked(
        &self,
        now: Timestamp,
        cfg: RollupConfig,
        max_chunks: u32,
        report: &mut RollupReport,
    ) -> Result<()> {
        let Some(raw_start) = self.raw_start().await? else {
            return Ok(());
        };
        let cutoff_5m = cutoff_start(now, cfg.retention_5m_days);
        let cutoff_1h = cutoff_start(now, cfg.retention_1h_days);
        let marks = self.watermarks().await?;

        // Where 5-minute folding starts the first time, and the earliest it can ever start:
        // nothing older exists as raw data, and nothing older would be kept.
        let first_5m = floor_to(raw_start.max(cutoff_5m), 3600);
        let mut wm5 = marks
            .get(&Level::Min5)
            .copied()
            .unwrap_or(first_5m)
            .max(first_5m);
        let target5 = floor_to(now - LAG, 300);
        let had_state_5m = marks.contains_key(&Level::Min5);
        if !had_state_5m || marks.get(&Level::Min5).copied() != Some(wm5) {
            let mut tx = self.pool.begin().await?;
            set_watermark(&mut tx, Level::Min5, wm5, now).await?;
            tx.commit().await?;
        }

        // Hourly rows are built from 5-minute rows, which exist from the oldest 5-minute
        // partition (or from where folding starts).
        let oldest_5m = self
            .rollup_partition_list(Level::Min5)
            .await?
            .first()
            .map(|p| p.1)
            .unwrap_or(first_5m);
        let first_1h = oldest_5m.min(first_5m).max(cutoff_1h).max(cutoff_5m);
        let mut wm1 = marks
            .get(&Level::Hour1)
            .copied()
            .unwrap_or(first_1h)
            .max(first_1h);
        if marks.get(&Level::Hour1).copied() != Some(wm1) {
            let mut tx = self.pool.begin().await?;
            set_watermark(&mut tx, Level::Hour1, wm1, now).await?;
            tx.commit().await?;
        }

        // Late buckets first. Marks older than anything kept, or older than the raw data that
        // could recompute them, are dropped: recomputing from nothing would erase good rows.
        let floor = raw_start.max(cutoff_5m);
        sqlx::query("DELETE FROM rollup_dirty WHERE bucket < $1")
            .bind(floor)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM rollup_dirty WHERE sensor_id NOT IN (SELECT id FROM sensors)")
            .execute(&self.pool)
            .await?;
        let mut batches = 0;
        loop {
            if batches >= max_chunks {
                report.behind = true;
                break;
            }
            let rows: Vec<(Uuid, Timestamp, i64)> = sqlx::query_as(
                "SELECT sensor_id, bucket, seq FROM rollup_dirty WHERE bucket < $1
                 ORDER BY bucket, sensor_id LIMIT $2",
            )
            .bind(wm5)
            .bind(DIRTY_BATCH)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }
            let (cleared, written) = self.fold_dirty(&rows, Some(wm1)).await?;
            report.late_buckets += cleared;
            report.rows_written += written;
            batches += 1;
            if cleared == 0 {
                // Every mark was re-marked meanwhile; the next pass takes them.
                break;
            }
        }

        // Advance the 5-minute watermark in windows of at most one hour, never across an
        // hour boundary, so a window sits inside one partition.
        let raw_days: BTreeSet<NaiveDate> = self
            .partitions()
            .await?
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        let mut chunks = 0;
        while wm5 < target5 {
            if !raw_days.contains(&wm5.date_naive()) {
                // No raw partition means no raw scans for the day: jump to the next one.
                let to = raw_days
                    .range(wm5.date_naive()..)
                    .next()
                    .map_or(target5, |d| day_start(*d).min(target5));
                self.advance_watermark(Level::Min5, to, now).await?;
                wm5 = to;
                continue;
            }
            if chunks >= max_chunks {
                report.behind = true;
                break;
            }
            let to = (floor_to(wm5, 3600) + Duration::hours(1)).min(target5);
            report.rows_written += self.fold_window(Level::Min5, wm5, to, now).await?;
            wm5 = to;
            chunks += 1;
        }
        report.chunks_5m = chunks;

        // Hourly: windows of up to a day, inside one month.
        let target1 = floor_to(wm5, 3600);
        let five_days: BTreeSet<NaiveDate> = self
            .rollup_partition_list(Level::Min5)
            .await?
            .into_iter()
            .map(|p| p.1.date_naive())
            .collect();
        let mut chunks = 0;
        while wm1 < target1 {
            if !five_days.contains(&wm1.date_naive()) {
                let to = five_days
                    .range(wm1.date_naive()..)
                    .next()
                    .map_or(target1, |d| day_start(*d).min(target1));
                self.advance_watermark(Level::Hour1, to, now).await?;
                wm1 = to;
                continue;
            }
            if chunks >= max_chunks {
                report.behind = true;
                break;
            }
            let next_midnight = day_start(wm1.date_naive() + Days::new(1));
            let to = next_midnight.min(target1);
            report.rows_written += self.fold_window(Level::Hour1, wm1, to, now).await?;
            wm1 = to;
            chunks += 1;
        }
        report.chunks_1h = chunks;
        report.watermark_5m = Some(wm5);
        report.watermark_1h = Some(wm1);
        Ok(())
    }

    /// Detach and drop partitions of `level` that end at or before `cutoff`.
    async fn expire_level(&self, level: Level, cutoff: Timestamp) -> Result<Vec<String>> {
        let Some(table) = level.table() else {
            return Ok(Vec::new());
        };
        let pattern = match level {
            Level::Min5 => "^rollup_5m_p[0-9]{8}$",
            _ => "^rollup_1h_p[0-9]{6}$",
        };
        let mut conn = self.pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(ROLLUP_LOCK)
            .execute(&mut *conn)
            .await?;
        let result = self
            .expire_level_locked(&mut conn, table, level, pattern, cutoff)
            .await;
        let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(ROLLUP_LOCK)
            .execute(&mut *conn)
            .await;
        if unlocked.is_err() {
            conn.detach();
        }
        let dropped = result?;
        let mut cache = self
            .rollup_partitions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for d in &dropped {
            cache.remove(d);
        }
        Ok(dropped)
    }

    async fn expire_level_locked(
        &self,
        conn: &mut PgConnection,
        table: &str,
        level: Level,
        pattern: &str,
        cutoff: Timestamp,
    ) -> Result<Vec<String>> {
        let rows: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT c.relname::text, c.relispartition, coalesce(i.inhdetachpending, false)
             FROM pg_class c
             LEFT JOIN pg_inherits i ON i.inhrelid = c.oid AND i.inhparent = $1::regclass
             WHERE c.relkind = 'r' AND c.relname ~ $2
               AND c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = $1::regclass)
             ORDER BY c.relname",
        )
        .bind(table)
        .bind(pattern)
        .fetch_all(&mut *conn)
        .await?;
        let mut dropped = Vec::new();
        for (name, attached, detach_pending) in rows {
            let Some((_, end)) = partition_bounds(level, &name) else {
                continue;
            };
            if end > cutoff {
                continue;
            }
            if detach_pending {
                sqlx::query(&format!(
                    "ALTER TABLE {table} DETACH PARTITION {name} FINALIZE"
                ))
                .execute(&mut *conn)
                .await?;
            } else if attached {
                sqlx::query(&format!(
                    "ALTER TABLE {table} DETACH PARTITION {name} CONCURRENTLY"
                ))
                .execute(&mut *conn)
                .await?;
            }
            sqlx::query(&format!("DROP TABLE IF EXISTS {name}"))
                .execute(&mut *conn)
                .await?;
            dropped.push(name);
        }
        Ok(dropped)
    }

    /// Which level serves a request, given the preferred one: the first of the preferred level
    /// and the coarser ones whose data reaches back to `from`; failing that, the preferred
    /// level if it has data at all, else raw.
    async fn choose_level(&self, preferred: Level, from: Timestamp) -> Result<Level> {
        let marks = self.watermarks().await?;
        let raw_start = self.raw_start().await?;
        let mut coverage: HashMap<Level, Option<Timestamp>> = HashMap::new();
        coverage.insert(Level::Raw, raw_start);
        for l in [Level::Min5, Level::Hour1] {
            let oldest = if marks.contains_key(&l) {
                self.rollup_partition_list(l).await?.first().map(|p| p.1)
            } else {
                None
            };
            coverage.insert(l, oldest);
        }
        let order = [Level::Raw, Level::Min5, Level::Hour1];
        let candidates = order.iter().copied().filter(|l| *l >= preferred);
        for l in candidates {
            if coverage
                .get(&l)
                .copied()
                .flatten()
                .is_some_and(|s| s <= from)
            {
                return Ok(l);
            }
        }
        let has_data = |l: Level| coverage.get(&l).copied().flatten().is_some();
        Ok(if has_data(preferred) {
            preferred
        } else {
            Level::Raw
        })
    }

    async fn rollup_points(
        &self,
        table: &str,
        q: &SeriesQuery<'_>,
        from: Timestamp,
        to: Timestamp,
        width: i64,
        only: Option<&[String]>,
    ) -> Result<Vec<(i64, String, f64, f64, f64, f64)>> {
        Ok(sqlx::query_as(&format!(
            "SELECT floor(extract(epoch FROM r.bucket)::float8 / $5::float8)::int8 AS g, u.key,
                    min(r.stats[4 * (u.ord::int - 1) + 1]), max(r.stats[4 * (u.ord::int - 1) + 2]),
                    sum(r.stats[4 * (u.ord::int - 1) + 3]), sum(r.stats[4 * (u.ord::int - 1) + 4])
             FROM {table} r JOIN channel_sets cs ON cs.id = r.channel_set
             CROSS JOIN LATERAL unnest(cs.keys) WITH ORDINALITY AS u(key, ord)
             WHERE r.sensor_id = $1 AND r.bucket >= $2 AND r.bucket < $3
               AND ($4::text[] IS NULL OR u.key = ANY($4))
             GROUP BY 1, 2"
        ))
        .bind(q.sensor.0)
        .bind(from)
        .bind(to)
        .bind(only)
        .bind(width as f64)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn raw_points(
        &self,
        q: &SeriesQuery<'_>,
        from: Timestamp,
        to: Timestamp,
        width: i64,
        only: Option<&[String]>,
    ) -> Result<Vec<(i64, String, f64, f64, f64, f64)>> {
        Ok(sqlx::query_as(
            "SELECT floor(extract(epoch FROM s.ts)::float8 / $5::float8)::int8 AS g, u.key,
                    min(u.v), max(u.v), sum(u.v), count(u.v)::float8
             FROM scans s JOIN channel_sets cs ON cs.id = s.channel_set
             CROSS JOIN LATERAL unnest(cs.keys, s.vals) AS u(key, v)
             WHERE s.sensor_id = $1 AND s.ts >= $2 AND s.ts < $3 AND u.v IS NOT NULL
               AND ($4::text[] IS NULL OR u.key = ANY($4))
             GROUP BY 1, 2",
        )
        .bind(q.sensor.0)
        .bind(from)
        .bind(to)
        .bind(only)
        .bind(width as f64)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Poll counts per group of `width` seconds, from a rollup table or from raw scans.
    async fn outcome_groups(
        &self,
        table: Option<&str>,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        width: i64,
    ) -> Result<Vec<(i64, i64, i64, i64, i64, i64)>> {
        let sql = match table {
            Some(t) => format!(
                "SELECT floor(extract(epoch FROM bucket)::float8 / $4::float8)::int8,
                        sum(polls)::int8, sum(failed)::int8, sum(up)::int8, sum(warn)::int8,
                        sum(down)::int8
                 FROM {t} WHERE sensor_id = $1 AND bucket >= $2 AND bucket < $3 GROUP BY 1"
            ),
            None => "SELECT floor(extract(epoch FROM ts)::float8 / $4::float8)::int8,
                            count(*), count(*) FILTER (WHERE outcome <> 0),
                            count(*) FILTER (WHERE outcome = 0 AND health = 0),
                            count(*) FILTER (WHERE outcome = 0 AND health = 1),
                            count(*) FILTER (WHERE outcome = 0 AND health = 2)
                     FROM scans WHERE sensor_id = $1 AND ts >= $2 AND ts < $3 GROUP BY 1"
                .to_owned(),
        };
        Ok(sqlx::query_as(&sql)
            .bind(sensor.0)
            .bind(from)
            .bind(to)
            .bind(width as f64)
            .fetch_all(&self.pool)
            .await?)
    }
}

fn at(secs: i64) -> Timestamp {
    DateTime::from_timestamp(secs, 0).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

#[async_trait]
impl RollupStore for PgMetricsStore {
    async fn run_rollups(
        &self,
        now: Timestamp,
        cfg: RollupConfig,
        max_chunks: u32,
    ) -> Result<RollupReport> {
        let mut lock_conn = self.pool.acquire().await?;
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(ROLLUP_RUN_LOCK)
            .fetch_one(&mut *lock_conn)
            .await?;
        let mut report = RollupReport::default();
        if !got {
            report.skipped = true;
            return Ok(report);
        }
        let result = self.run_locked(now, cfg, max_chunks, &mut report).await;
        let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(ROLLUP_RUN_LOCK)
            .execute(&mut *lock_conn)
            .await;
        if unlocked.is_err() {
            lock_conn.detach();
        }
        result?;
        Ok(report)
    }

    async fn expire_rollups(
        &self,
        now: Timestamp,
        cfg: RollupConfig,
    ) -> Result<RollupRetentionReport> {
        let mut dropped = self
            .expire_level(Level::Min5, cutoff_start(now, cfg.retention_5m_days))
            .await?;
        dropped.extend(
            self.expire_level(Level::Hour1, cutoff_start(now, cfg.retention_1h_days))
                .await?,
        );
        Ok(RollupRetentionReport { dropped })
    }

    async fn series(&self, q: &SeriesQuery<'_>) -> Result<Series> {
        if q.to <= q.from {
            return Ok(Series {
                level: Level::Raw,
                bucket_secs: 1,
                channels: Vec::new(),
                buckets: Vec::new(),
                tail_from: None,
            });
        }
        let span = (q.to - q.from).num_seconds().max(1);
        let max_points = i64::from(q.max_points.max(1));
        let desired = (span + max_points - 1) / max_points;
        let level = match q.level {
            Some(l) => l,
            None => {
                // Raw is exact and cheap over a day or two; rollups take over beyond that, or
                // earlier when a point would span 5 minutes or more.
                let preferred = if span <= RAW_UP_TO_SECS || desired < 300 {
                    Level::Raw
                } else if desired < 3600 {
                    Level::Min5
                } else {
                    Level::Hour1
                };
                self.choose_level(preferred, q.from).await?
            }
        };
        if level == Level::Raw {
            let d = self
                .downsampled(q.sensor, q.from, q.to, q.max_points, q.channels)
                .await?;
            return Ok(Series {
                level,
                bucket_secs: d.bucket_secs,
                channels: d.channels,
                buckets: Vec::new(),
                tail_from: None,
            });
        }

        let table = level.table().unwrap_or("rollup_5m");
        let native = level.native_secs();
        let width = ((desired + native - 1) / native).max(1) * native;
        let only: Option<Vec<String>> = q.channels.map(|c| c.iter().map(|k| k.0.clone()).collect());
        let only = only.as_deref();
        // Rollup rows are used up to the watermark, rounded down to a whole output bucket so
        // that no output bucket mixes the two sources; the rest comes from raw scans.
        let wm = self.watermarks().await?.get(&level).copied();
        let start = at(q.from.timestamp().div_euclid(width) * width);
        let tail_start = match wm {
            Some(w) => at(w.timestamp().div_euclid(width) * width),
            None => start,
        };
        let rollup_to = tail_start.min(q.to);
        let mut cells: BTreeMap<(String, i64), (f64, f64, f64, f64)> = BTreeMap::new();
        let mut merge = |rows: Vec<(i64, String, f64, f64, f64, f64)>| {
            for (g, key, mn, mx, sm, ct) in rows {
                cells
                    .entry((key, g))
                    .and_modify(|c| {
                        c.0 = c.0.min(mn);
                        c.1 = c.1.max(mx);
                        c.2 += sm;
                        c.3 += ct;
                    })
                    .or_insert((mn, mx, sm, ct));
            }
        };
        let mut groups: BTreeMap<i64, (i64, i64, i64, i64, i64)> = BTreeMap::new();
        let mut add_groups = |rows: Vec<(i64, i64, i64, i64, i64, i64)>| {
            for (g, polls, failed, up, warn, down) in rows {
                let e = groups.entry(g).or_default();
                e.0 += polls;
                e.1 += failed;
                e.2 += up;
                e.3 += warn;
                e.4 += down;
            }
        };
        if start < rollup_to {
            merge(
                self.rollup_points(table, q, start, rollup_to, width, only)
                    .await?,
            );
            add_groups(
                self.outcome_groups(Some(table), q.sensor, start, rollup_to, width)
                    .await?,
            );
        }
        let tail_from = (tail_start < q.to).then_some(tail_start.max(start));
        if let Some(t) = tail_from {
            merge(self.raw_points(q, t, q.to, width, only).await?);
            add_groups(self.outcome_groups(None, q.sensor, t, q.to, width).await?);
        }
        let mut channels: Vec<ChannelSeries> = Vec::new();
        for ((key, g), (mn, mx, sm, ct)) in cells {
            if ct <= 0.0 {
                continue;
            }
            let point = SeriesPoint {
                bucket_start: at(g * width),
                min: mn,
                avg: sm / ct,
                max: mx,
                count: ct as i64,
            };
            match channels.last_mut() {
                Some(c) if c.key.0 == key => c.points.push(point),
                _ => channels.push(ChannelSeries {
                    key: ChannelKey(key),
                    points: vec![point],
                }),
            }
        }
        let buckets = groups
            .into_iter()
            .map(|(g, (polls, failed, up, warn, down))| OutcomeBucket {
                bucket_start: at(g * width),
                polls,
                failed,
                up,
                warn,
                down,
            })
            .collect();
        Ok(Series {
            level,
            bucket_secs: width,
            channels,
            buckets,
            tail_from,
        })
    }

    async fn availability(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Availability> {
        let span = (to - from).num_seconds().max(0);
        let preferred = if span <= 48 * 3600 {
            Level::Raw
        } else if span <= 14 * 86_400 {
            Level::Min5
        } else {
            Level::Hour1
        };
        let level = self.choose_level(preferred, from).await?;
        let mut total = Availability {
            from,
            to,
            level,
            polls: 0,
            failed: 0,
            up: 0,
            warn: 0,
            down: 0,
        };
        if to <= from {
            return Ok(total);
        }
        let mut add = |rows: Vec<(i64, i64, i64, i64, i64, i64)>| {
            for (_, polls, failed, up, warn, down) in rows {
                total.polls += polls;
                total.failed += failed;
                total.up += up;
                total.warn += warn;
                total.down += down;
            }
        };
        // One group per query: the width only has to exceed the range.
        let whole = 1_i64 << 40;
        let mut raw_from = from;
        if let Some(table) = level.table() {
            let native = level.native_secs();
            let start = at(from.timestamp().div_euclid(native) * native);
            let wm = self.watermarks().await?.get(&level).copied();
            let rollup_to = wm.map_or(start, |w| w.min(to));
            if start < rollup_to {
                add(self
                    .outcome_groups(Some(table), sensor, start, rollup_to, whole)
                    .await?);
                total.from = start;
                raw_from = rollup_to;
            }
        }
        if raw_from < to {
            add(self
                .outcome_groups(None, sensor, raw_from, to, whole)
                .await?);
        }
        Ok(total)
    }

    async fn rollup_usage(&self) -> Result<Vec<LevelUsage>> {
        let marks = self.watermarks().await?;
        let mut out = Vec::new();
        for level in [Level::Min5, Level::Hour1] {
            let Some(table) = level.table() else { continue };
            let rows: Vec<(String, i64, f32)> = sqlx::query_as(
                "SELECT c.relname::text, pg_total_relation_size(c.oid), c.reltuples
                 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                 WHERE i.inhparent = $1::regclass ORDER BY c.relname",
            )
            .bind(table)
            .fetch_all(&self.pool)
            .await?;
            let mut usage = LevelUsage {
                level,
                bytes: 0,
                rows: 0,
                partitions: 0,
                watermark: marks.get(&level).copied(),
                oldest: None,
            };
            for (name, bytes, reltuples) in rows {
                let Some((start, _)) = partition_bounds(level, &name) else {
                    continue;
                };
                let count = if reltuples >= 0.0 {
                    reltuples as i64
                } else {
                    sqlx::query_scalar(&format!("SELECT count(*) FROM {name}"))
                        .fetch_one(&self.pool)
                        .await?
                };
                usage.bytes += bytes;
                usage.rows += count;
                usage.partitions += 1;
                usage.oldest = Some(usage.oldest.map_or(start, |o| o.min(start)));
            }
            out.push(usage);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions_and_names() {
        let ts = Utc
            .with_ymd_and_hms(2026, 12, 31, 23, 59, 0)
            .single()
            .unwrap();
        let (n, a, b) = partition_for(Level::Min5, ts).unwrap();
        assert_eq!(n, "rollup_5m_p20261231");
        assert_eq!(partition_bounds(Level::Min5, &n), Some((a, b)));
        assert_eq!(
            b,
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).single().unwrap()
        );
        let (n, a, b) = partition_for(Level::Hour1, ts).unwrap();
        assert_eq!(n, "rollup_1h_p202612");
        assert_eq!(partition_bounds(Level::Hour1, &n), Some((a, b)));
        assert_eq!(
            b,
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).single().unwrap()
        );
        assert_eq!(partition_bounds(Level::Hour1, "rollup_1h_p2026"), None);
    }

    #[test]
    fn flooring_is_epoch_aligned() {
        let ts = Utc
            .with_ymd_and_hms(2026, 3, 29, 1, 59, 59)
            .single()
            .unwrap();
        assert_eq!(
            floor_to(ts, 300),
            Utc.with_ymd_and_hms(2026, 3, 29, 1, 55, 0)
                .single()
                .unwrap()
        );
        assert_eq!(
            floor_to(ts, 3600),
            Utc.with_ymd_and_hms(2026, 3, 29, 1, 0, 0).single().unwrap()
        );
    }

    #[test]
    fn availability_percent() {
        let a = Availability {
            from: at(0),
            to: at(1),
            level: Level::Raw,
            polls: 10,
            failed: 1,
            up: 7,
            warn: 1,
            down: 1,
        };
        assert_eq!(a.percent(), Some(80.0));
        assert_eq!(Availability { polls: 0, ..a }.percent(), None);
    }
}
