use super::{
    ChannelSeries, DiskUsage, Downsampled, FailedPoll, InsertReport, MetricsStore, OutcomePoint,
    PartitionUsage, RetentionReport, Scan, ScanOutcome, ScanRecord, SeriesPoint,
};
use crate::convert::{failure_code, failure_from_code, health_code, health_from_code};
use crate::error::{Error, Result};
use async_trait::async_trait;
use chrono::{Days, NaiveDate, TimeZone, Utc};
use probeward_model::{ChannelKey, ChannelValue, SensorId, Timestamp};
use sqlx::{PgConnection, PgPool};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use uuid::Uuid;

/// Advisory lock key serialising partition creation and removal across processes.
const PARTITION_LOCK: i64 = 0x7072_6f62_6573_6361; // "probesca"
/// Scans further ahead than this are refused: the clock that produced them is wrong.
const MAX_FUTURE: chrono::Duration = chrono::Duration::days(1);
/// Rows per INSERT statement.
const CHUNK: usize = 5000;
const NO_PARTITION: &str = "23514";

/// `ts, outcome, health, duration_ms, channel_set, vals` as selected from `scans`.
type ScanRow = (Timestamp, i16, Option<i16>, i32, i32, Vec<Option<f64>>);

#[derive(Default)]
struct Cache {
    /// Days that have a partition, or `None` before the first look.
    partitions: Option<BTreeSet<NaiveDate>>,
    channel_sets: HashMap<Vec<String>, i32>,
    keys_by_set: HashMap<i32, Arc<Vec<ChannelKey>>>,
}

/// PostgreSQL scan storage. Create one per process and share it: it caches the set of
/// existing partitions and the channel-set dictionary.
#[derive(Clone)]
pub struct PgMetricsStore {
    pub(super) pool: PgPool,
    cache: Arc<Mutex<Cache>>,
    retention_days: Arc<AtomicU32>,
    /// Rollup partitions known to exist, by table name.
    pub(super) rollup_partitions: Arc<Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for PgMetricsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgMetricsStore")
            .field(
                "retention_days",
                &self.retention_days.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

pub(crate) fn partition_name(day: NaiveDate) -> String {
    format!("scans_p{}", day.format("%Y%m%d"))
}

fn partition_day(name: &str) -> Option<NaiveDate> {
    let digits = name.strip_prefix("scans_p")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    NaiveDate::parse_from_str(digits, "%Y%m%d").ok()
}

fn day_start(day: NaiveDate) -> Timestamp {
    Utc.from_utc_datetime(&day.and_time(chrono::NaiveTime::MIN))
}

fn next_day(day: NaiveDate) -> Result<NaiveDate> {
    day.checked_add_days(Days::new(1))
        .ok_or_else(|| Error::Invalid(format!("no day after {day}")))
}

/// The oldest day whose data is still kept at `now` with `retention_days`.
fn cutoff_day(now: Timestamp, retention_days: u32) -> NaiveDate {
    (now - chrono::Duration::days(i64::from(retention_days))).date_naive()
}

fn outcome_code(o: ScanOutcome) -> i16 {
    match o {
        ScanOutcome::Ok => 0,
        ScanOutcome::Failed(k) => failure_code(k),
    }
}

fn outcome_from(code: i16) -> Result<ScanOutcome> {
    if code == 0 {
        Ok(ScanOutcome::Ok)
    } else {
        failure_from_code(code).map(ScanOutcome::Failed)
    }
}

fn lock(cache: &Mutex<Cache>) -> MutexGuard<'_, Cache> {
    // The cache only ever holds data that is also in the database, so a panic elsewhere
    // cannot leave it inconsistent enough to matter.
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

impl PgMetricsStore {
    pub fn new(pool: PgPool) -> Self {
        PgMetricsStore {
            pool,
            cache: Arc::default(),
            retention_days: Arc::new(AtomicU32::new(30)),
            rollup_partitions: Arc::default(),
        }
    }

    /// The retention window used to refuse expired scans on insert. `expire` also sets it.
    pub fn set_retention_days(&self, days: u32) {
        self.retention_days.store(days.max(1), Ordering::Relaxed);
    }

    /// Existing scan partitions by day.
    pub async fn partitions(&self) -> Result<Vec<(NaiveDate, String)>> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
             WHERE i.inhparent = 'scans'::regclass ORDER BY c.relname",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(names
            .into_iter()
            .filter_map(|n| partition_day(&n).map(|d| (d, n)))
            .collect())
    }

    async fn refresh_partitions(&self) -> Result<BTreeSet<NaiveDate>> {
        let days: BTreeSet<NaiveDate> = self
            .partitions()
            .await?
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        lock(&self.cache).partitions = Some(days.clone());
        Ok(days)
    }

    /// Create the partition for `day` unless it exists. Returns its name if it was created.
    ///
    /// The partition is built as a plain table and then attached, which needs only a SHARE
    /// UPDATE EXCLUSIVE lock on `scans`, so inserts and queries keep running meanwhile.
    pub async fn ensure_partition(&self, day: NaiveDate) -> Result<Option<String>> {
        let name = partition_name(day);
        let from = day_start(day);
        let to = day_start(next_day(day)?);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(PARTITION_LOCK)
            .execute(&mut *tx)
            .await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                            WHERE i.inhparent = 'scans'::regclass AND c.relname = $1)",
        )
        .bind(&name)
        .fetch_one(&mut *tx)
        .await?;
        let created = if exists {
            None
        } else {
            // A leftover table of the same name (detached but not dropped by an interrupted
            // expiry) is dropped first; its day is being recreated, so it is not wanted.
            let lower = from.to_rfc3339();
            let upper = to.to_rfc3339();
            for stmt in [
                format!("DROP TABLE IF EXISTS {name}"),
                format!(
                    "CREATE TABLE {name} (LIKE scans INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"
                ),
                format!(
                    "ALTER TABLE {name} ADD CONSTRAINT {name}_range
                     CHECK (ts >= '{lower}' AND ts < '{upper}')"
                ),
                format!(
                    "ALTER TABLE scans ATTACH PARTITION {name} FOR VALUES FROM ('{lower}') TO ('{upper}')"
                ),
            ] {
                sqlx::query(&stmt).execute(&mut *tx).await?;
            }
            Some(name)
        };
        tx.commit().await?;
        if let Some(days) = lock(&self.cache).partitions.as_mut() {
            days.insert(day);
        }
        Ok(created)
    }

    async fn channel_set(&self, keys: &[String]) -> Result<i32> {
        if let Some(id) = lock(&self.cache).channel_sets.get(keys) {
            return Ok(*id);
        }
        let inserted: Option<i32> = sqlx::query_scalar(
            "INSERT INTO channel_sets (keys) VALUES ($1) ON CONFLICT (keys) DO NOTHING RETURNING id",
        )
        .bind(keys)
        .fetch_optional(&self.pool)
        .await?;
        let id = match inserted {
            Some(id) => id,
            None => {
                sqlx::query_scalar("SELECT id FROM channel_sets WHERE keys = $1")
                    .bind(keys)
                    .fetch_one(&self.pool)
                    .await?
            }
        };
        let mut cache = lock(&self.cache);
        cache.channel_sets.insert(keys.to_vec(), id);
        cache.keys_by_set.insert(
            id,
            Arc::new(keys.iter().map(|k| ChannelKey::new(k.as_str())).collect()),
        );
        Ok(id)
    }

    async fn keys_of(&self, ids: &HashSet<i32>) -> Result<HashMap<i32, Arc<Vec<ChannelKey>>>> {
        let mut out = HashMap::new();
        let mut missing = Vec::new();
        {
            let cache = lock(&self.cache);
            for id in ids {
                match cache.keys_by_set.get(id) {
                    Some(k) => {
                        out.insert(*id, k.clone());
                    }
                    None => missing.push(*id),
                }
            }
        }
        if !missing.is_empty() {
            let rows: Vec<(i32, Vec<String>)> =
                sqlx::query_as("SELECT id, keys FROM channel_sets WHERE id = ANY($1)")
                    .bind(&missing)
                    .fetch_all(&self.pool)
                    .await?;
            let mut cache = lock(&self.cache);
            for (id, keys) in rows {
                let k: Arc<Vec<ChannelKey>> =
                    Arc::new(keys.iter().map(|k| ChannelKey::new(k.as_str())).collect());
                cache.channel_sets.insert(keys, id);
                cache.keys_by_set.insert(id, k.clone());
                out.insert(id, k);
            }
        }
        Ok(out)
    }

    /// Store the rows and, for those old enough that a rollup may already have passed them,
    /// mark their 5-minute buckets for recomputation, all in one transaction: a late scan is
    /// never stored without its mark, nor marked without being stored.
    async fn insert_batch(&self, now: Timestamp, rows: &[(&Scan, i32)]) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        let inserted = self.insert_rows(&mut tx, rows).await?;
        let cutoff = now - super::rollup::LATE_AFTER;
        let late: Vec<&Scan> = rows
            .iter()
            .map(|(s, _)| *s)
            .filter(|s| s.ts < cutoff)
            .collect();
        super::rollup::mark_dirty(&mut tx, &late).await?;
        tx.commit().await?;
        Ok(inserted)
    }

    async fn insert_rows(&self, conn: &mut PgConnection, rows: &[(&Scan, i32)]) -> Result<u64> {
        let mut inserted = 0;
        for chunk in rows.chunks(CHUNK) {
            let n = chunk.len();
            let mut sensor = Vec::with_capacity(n);
            let mut ts = Vec::with_capacity(n);
            let mut outcome = Vec::with_capacity(n);
            let mut health = Vec::with_capacity(n);
            let mut duration = Vec::with_capacity(n);
            let mut set = Vec::with_capacity(n);
            let mut offset = Vec::with_capacity(n);
            let mut len = Vec::with_capacity(n);
            let mut flat: Vec<Option<f64>> = Vec::with_capacity(n * 4);
            for (scan, set_id) in chunk {
                sensor.push(scan.sensor_id.0);
                ts.push(scan.ts);
                outcome.push(outcome_code(scan.outcome));
                health.push(scan.health.map(health_code));
                duration.push(i32::try_from(scan.duration_ms).unwrap_or(i32::MAX));
                set.push(*set_id);
                offset.push(i32::try_from(flat.len()).unwrap_or(i32::MAX));
                len.push(i32::try_from(scan.channels.len()).unwrap_or(i32::MAX));
                let mut sorted: Vec<&ChannelValue> = scan.channels.iter().collect();
                sorted.sort_by(|a, b| a.key.cmp(&b.key));
                flat.extend(sorted.into_iter().map(|c| c.value));
            }
            // Values travel as one flat array and are sliced per row in SQL, which keeps the
            // whole batch in a single binary round trip.
            inserted += sqlx::query(
                "INSERT INTO scans (sensor_id, ts, outcome, health, duration_ms, channel_set, vals)
                 SELECT u.sensor_id, u.ts, u.outcome, u.health, u.duration_ms, u.channel_set,
                        coalesce(($7::float8[])[u.off + 1 : u.off + u.len], '{}')
                 FROM UNNEST($1::uuid[], $2::timestamptz[], $3::int2[], $4::int2[], $5::int4[],
                             $6::int4[], $8::int4[], $9::int4[])
                      AS u(sensor_id, ts, outcome, health, duration_ms, channel_set, off, len)
                 ON CONFLICT (sensor_id, ts) DO NOTHING",
            )
            .bind(&sensor)
            .bind(&ts)
            .bind(&outcome)
            .bind(&health)
            .bind(&duration)
            .bind(&set)
            .bind(&flat)
            .bind(&offset)
            .bind(&len)
            .execute(&mut *conn)
            .await?
            .rows_affected();
        }
        Ok(inserted)
    }

    fn records(
        &self,
        rows: Vec<ScanRow>,
        keys: &HashMap<i32, Arc<Vec<ChannelKey>>>,
        only: Option<&[ChannelKey]>,
    ) -> Result<Vec<ScanRecord>> {
        rows.into_iter()
            .map(|(ts, outcome, health, duration, set, vals)| {
                let names = keys
                    .get(&set)
                    .ok_or_else(|| Error::decode("channel set", set))?;
                if names.len() != vals.len() {
                    return Err(Error::decode(
                        "scan values",
                        format!("channel set {set} length"),
                    ));
                }
                let channels = names
                    .iter()
                    .zip(vals)
                    .filter(|(k, _)| only.is_none_or(|o| o.contains(k)))
                    .map(|(k, v)| ChannelValue {
                        key: k.clone(),
                        value: v,
                    })
                    .collect();
                Ok(ScanRecord {
                    ts,
                    outcome: outcome_from(outcome)?,
                    health: health.map(health_from_code).transpose()?,
                    duration_ms: duration.max(0) as u32,
                    channels,
                })
            })
            .collect()
    }

    async fn expire_locked(
        &self,
        conn: &mut PgConnection,
        cutoff: NaiveDate,
    ) -> Result<Vec<String>> {
        // Attached partitions, half-detached ones (an interrupted DETACH CONCURRENTLY) and
        // detached-but-not-dropped leftovers (interrupted between detach and drop) all match.
        let rows: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT c.relname::text, c.relispartition, coalesce(i.inhdetachpending, false)
             FROM pg_class c
             LEFT JOIN pg_inherits i ON i.inhrelid = c.oid AND i.inhparent = 'scans'::regclass
             WHERE c.relkind = 'r' AND c.relname ~ '^scans_p[0-9]{8}$'
               AND c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = 'scans'::regclass)
             ORDER BY c.relname",
        )
        .fetch_all(&mut *conn)
        .await?;
        let mut dropped = Vec::new();
        for (name, attached, detach_pending) in rows {
            let Some(day) = partition_day(&name) else {
                continue;
            };
            if day >= cutoff {
                continue;
            }
            if detach_pending {
                sqlx::query(&format!(
                    "ALTER TABLE scans DETACH PARTITION {name} FINALIZE"
                ))
                .execute(&mut *conn)
                .await?;
            } else if attached {
                // CONCURRENTLY waits for transactions using `scans` instead of blocking them.
                sqlx::query(&format!(
                    "ALTER TABLE scans DETACH PARTITION {name} CONCURRENTLY"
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
}

#[async_trait]
impl MetricsStore for PgMetricsStore {
    async fn insert(&self, now: Timestamp, scans: &[Scan]) -> Result<InsertReport> {
        let mut report = InsertReport::default();
        let cutoff = cutoff_day(now, self.retention_days.load(Ordering::Relaxed));
        let horizon = now + MAX_FUTURE;
        let mut accepted: Vec<&Scan> = Vec::with_capacity(scans.len());
        for s in scans {
            if s.ts.date_naive() < cutoff {
                report.rejected_expired += 1;
            } else if s.ts > horizon {
                report.rejected_future += 1;
            } else {
                let mut keys: Vec<&str> = s.channels.iter().map(|c| c.key.as_str()).collect();
                keys.sort_unstable();
                if keys.windows(2).any(|w| w[0] == w[1]) {
                    report.rejected_invalid += 1;
                } else {
                    accepted.push(s);
                }
            }
        }
        if accepted.is_empty() {
            return Ok(report);
        }

        let needed: BTreeSet<NaiveDate> = accepted.iter().map(|s| s.ts.date_naive()).collect();
        let known = lock(&self.cache).partitions.clone().unwrap_or_default();
        let known = if needed.is_subset(&known) {
            known
        } else {
            self.refresh_partitions().await?
        };
        for day in needed.difference(&known) {
            if let Some(name) = self.ensure_partition(*day).await? {
                report.partitions_created.push(name);
            }
        }

        // Values are stored in channel-key order, so the same set of keys always maps to the
        // same channel set no matter how the sensor ordered them.
        let mut rows = Vec::with_capacity(accepted.len());
        for s in &accepted {
            let mut keys: Vec<String> = s.channels.iter().map(|c| c.key.0.clone()).collect();
            keys.sort_unstable();
            rows.push((*s, self.channel_set(&keys).await?));
        }

        let mut attempted = rows.len() as u64;
        let inserted = match self.insert_batch(now, &rows).await {
            Ok(n) => n,
            Err(e) if e.sql_state().as_deref() == Some(NO_PARTITION) => {
                // A partition vanished under us (expired concurrently); re-check and retry once
                // with whatever still has a home.
                let days = self.refresh_partitions().await?;
                let (keep, gone): (Vec<_>, Vec<_>) = rows
                    .into_iter()
                    .partition(|(s, _)| days.contains(&s.ts.date_naive()));
                report.rejected_expired += gone.len() as u64;
                attempted -= gone.len() as u64;
                self.insert_batch(now, &keep).await?
            }
            Err(e) => return Err(e),
        };
        report.inserted = inserted;
        report.duplicates = attempted.saturating_sub(inserted);
        Ok(report)
    }

    async fn raw(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        channels: Option<&[ChannelKey]>,
    ) -> Result<Vec<ScanRecord>> {
        let rows: Vec<ScanRow> = sqlx::query_as(
            "SELECT ts, outcome, health, duration_ms, channel_set, vals FROM scans
             WHERE sensor_id = $1 AND ts >= $2 AND ts < $3 ORDER BY ts",
        )
        .bind(sensor.0)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        let ids: HashSet<i32> = rows.iter().map(|r| r.4).collect();
        let keys = self.keys_of(&ids).await?;
        self.records(rows, &keys, channels)
    }

    async fn downsampled(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        max_points: u32,
        channels: Option<&[ChannelKey]>,
    ) -> Result<Downsampled> {
        if to <= from {
            return Ok(Downsampled {
                bucket_secs: 1,
                channels: Vec::new(),
            });
        }
        let span = (to - from).num_seconds().max(1);
        let max_points = i64::from(max_points.max(1));
        let bucket_secs = ((span + max_points - 1) / max_points).max(1);
        let only: Option<Vec<String>> = channels.map(|c| c.iter().map(|k| k.0.clone()).collect());
        let rows: Vec<(i64, String, f64, f64, f64, i64)> = sqlx::query_as(
            "SELECT floor(extract(epoch FROM s.ts - $2) / $4)::int8 AS bucket, u.key,
                    min(u.v), avg(u.v), max(u.v), count(u.v)
             FROM scans s
             JOIN channel_sets cs ON cs.id = s.channel_set
             CROSS JOIN LATERAL unnest(cs.keys, s.vals) AS u(key, v)
             WHERE s.sensor_id = $1 AND s.ts >= $2 AND s.ts < $3 AND u.v IS NOT NULL
               AND ($5::text[] IS NULL OR u.key = ANY($5))
             GROUP BY 1, 2 ORDER BY 2, 1",
        )
        .bind(sensor.0)
        .bind(from)
        .bind(to)
        .bind(bucket_secs as f64)
        .bind(only)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<ChannelSeries> = Vec::new();
        for (bucket, key, min, avg, max, count) in rows {
            let point = SeriesPoint {
                bucket_start: from + chrono::Duration::seconds(bucket * bucket_secs),
                min,
                avg,
                max,
                count,
            };
            match out.last_mut() {
                Some(series) if series.key.0 == key => series.points.push(point),
                _ => out.push(ChannelSeries {
                    key: ChannelKey(key),
                    points: vec![point],
                }),
            }
        }
        Ok(Downsampled {
            bucket_secs,
            channels: out,
        })
    }

    async fn latest(&self, sensor: SensorId, n: u32) -> Result<Vec<ScanRecord>> {
        let rows: Vec<ScanRow> = sqlx::query_as(
            "SELECT ts, outcome, health, duration_ms, channel_set, vals FROM scans
             WHERE sensor_id = $1 ORDER BY ts DESC LIMIT $2",
        )
        .bind(sensor.0)
        .bind(i64::from(n))
        .fetch_all(&self.pool)
        .await?;
        let ids: HashSet<i32> = rows.iter().map(|r| r.4).collect();
        let keys = self.keys_of(&ids).await?;
        self.records(rows, &keys, None)
    }

    async fn outcomes(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<OutcomePoint>> {
        let rows: Vec<(Timestamp, i16, Option<i16>, i32)> = sqlx::query_as(
            "SELECT ts, outcome, health, duration_ms FROM scans
             WHERE sensor_id = $1 AND ts >= $2 AND ts < $3 ORDER BY ts",
        )
        .bind(sensor.0)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(ts, o, h, d)| {
                Ok(OutcomePoint {
                    ts,
                    outcome: outcome_from(o)?,
                    health: h.map(health_from_code).transpose()?,
                    duration_ms: d.max(0) as u32,
                })
            })
            .collect()
    }

    async fn failed_polls(
        &self,
        sensor: SensorId,
        from: Timestamp,
        to: Timestamp,
        limit: u32,
    ) -> Result<Vec<FailedPoll>> {
        let rows: Vec<(Timestamp, i16)> = sqlx::query_as(
            "SELECT ts, outcome FROM scans
             WHERE sensor_id = $1 AND ts >= $2 AND ts < $3 AND outcome <> 0
             ORDER BY ts DESC LIMIT $4",
        )
        .bind(sensor.0)
        .bind(from)
        .bind(to)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(ts, o)| {
                Ok(FailedPoll {
                    ts,
                    kind: failure_from_code(o)?,
                })
            })
            .collect()
    }

    async fn ensure_partitions(&self, now: Timestamp, days_ahead: u32) -> Result<Vec<String>> {
        let mut created = Vec::new();
        let mut day = now.date_naive();
        for _ in 0..=days_ahead {
            if let Some(name) = self.ensure_partition(day).await? {
                created.push(name);
            }
            day = next_day(day)?;
        }
        Ok(created)
    }

    async fn expire(&self, now: Timestamp, retention_days: u32) -> Result<RetentionReport> {
        self.set_retention_days(retention_days);
        let cutoff = cutoff_day(now, retention_days.max(1));
        let mut conn = self.pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(PARTITION_LOCK)
            .execute(&mut *conn)
            .await?;
        let result = self.expire_locked(&mut conn, cutoff).await;
        let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(PARTITION_LOCK)
            .execute(&mut *conn)
            .await;
        if unlocked.is_err() {
            // Closing the connection is the only other way to release a session lock.
            conn.detach();
        }
        let dropped = result?;
        if let Some(days) = lock(&self.cache).partitions.as_mut() {
            days.retain(|d| *d >= cutoff);
        }
        Ok(RetentionReport { dropped })
    }

    async fn disk_usage(&self, now: Timestamp, window_days: u32) -> Result<DiskUsage> {
        let database_bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<(String, i64, f32)> = sqlx::query_as(
            "SELECT c.relname::text, pg_total_relation_size(c.oid), c.reltuples
             FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
             WHERE i.inhparent = 'scans'::regclass ORDER BY c.relname",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut partitions = Vec::with_capacity(rows.len());
        for (name, bytes, reltuples) in rows {
            let Some(day) = partition_day(&name) else {
                continue;
            };
            let rows = if reltuples >= 0.0 {
                reltuples as i64
            } else {
                // Never analysed: count it. Only a young partition is in this state.
                sqlx::query_scalar(&format!("SELECT count(*) FROM {name}"))
                    .fetch_one(&self.pool)
                    .await?
            };
            partitions.push(PartitionUsage {
                name,
                day,
                bytes,
                rows,
            });
        }
        let today = now.date_naive();
        let first = today
            .checked_sub_days(Days::new(u64::from(window_days)))
            .unwrap_or(NaiveDate::MIN);
        let complete: Vec<&PartitionUsage> = partitions
            .iter()
            .filter(|p| p.day >= first && p.day < today && p.rows > 0)
            .collect();
        let days = complete.len() as f64;
        let (bytes, scans) = complete
            .iter()
            .fold((0i64, 0i64), |(b, r), p| (b + p.bytes, r + p.rows));
        let scan_bytes = partitions.iter().map(|p| p.bytes).sum();
        let all_rows: i64 = partitions.iter().map(|p| p.rows).sum();
        let bytes_per_scan = if scans > 0 {
            Some(bytes as f64 / scans as f64)
        } else if all_rows > 0 {
            Some(scan_bytes as f64 / all_rows as f64)
        } else {
            None
        };
        Ok(DiskUsage {
            database_bytes,
            scan_bytes,
            partitions,
            bytes_per_day: (days > 0.0).then(|| bytes as f64 / days),
            rows_per_day: (days > 0.0).then(|| scans as f64 / days),
            bytes_per_scan,
        })
    }

    async fn delete_history(&self, sensors: &[SensorId]) -> Result<u64> {
        let ids: Vec<Uuid> = sensors.iter().map(|s| s.0).collect();
        let mut tx = self.pool.begin().await?;
        let n = super::rollup::delete_sensors_on(&mut tx, &ids).await?;
        tx.commit().await?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_names_round_trip() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 27);
        assert_eq!(d.map(partition_name).as_deref(), Some("scans_p20261127"));
        assert_eq!(partition_day("scans_p20261127"), d);
        assert_eq!(partition_day("scans_p2026112"), None);
        assert_eq!(partition_day("scans_pabcdefgh"), None);
        assert_eq!(partition_day("other_p20261127"), None);
    }

    #[test]
    fn cutoff_keeps_at_least_the_retention_window() {
        let now = Utc.with_ymd_and_hms(2026, 11, 27, 12, 0, 0).single();
        let cutoff = now.map(|n| cutoff_day(n, 30));
        assert_eq!(cutoff, NaiveDate::from_ymd_opt(2026, 10, 28));
    }
}
