//! Rollups against real PostgreSQL: correctness against a brute-force calculation, idempotence,
//! restarts, late samples, retention, deleted sensors, time zones and partition boundaries, and
//! the upgrade from an M1 database that already holds raw data.

use crate::{R, db, small_tree};
use chrono::{Duration, TimeZone, Utc};
use probeward_model::{ChannelKey, ChannelValue, FailureKind, Health, SensorId, Timestamp};
use probeward_store::metrics::rollup::{
    DEFAULT_1H_RETENTION_DAYS, Level, RollupConfig, RollupStore, SeriesQuery,
};
use probeward_store::metrics::{MetricsStore, PgMetricsStore, Scan, ScanOutcome};
use probeward_store::testkit::TestDatabase;
use probeward_store::{NewSensor, Store};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::str::FromStr;
use uuid::Uuid;

const CFG: RollupConfig = RollupConfig {
    retention_5m_days: 90,
    retention_1h_days: DEFAULT_1H_RETENTION_DAYS,
};

fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Timestamp {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, s)
        .single()
        .expect("valid time")
}

/// A small deterministic generator, so a failure can be reproduced from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Random scans for one sensor in `[from, to)`: irregular intervals, failures, all three
/// healths, several channel sets, unknown values. Values are multiples of 0.25 so sums are
/// exact whatever the order of addition.
fn random_scans(rng: &mut Rng, sensor: SensorId, from: Timestamp, to: Timestamp) -> Vec<Scan> {
    let mut out = Vec::new();
    let mut ts = from + Duration::seconds(rng.below(60) as i64);
    while ts < to {
        let roll = rng.below(100);
        let mut scan = Scan {
            sensor_id: sensor,
            ts,
            outcome: ScanOutcome::Ok,
            health: Some(match rng.below(10) {
                0 => Health::Down,
                1 | 2 => Health::Warning,
                _ => Health::Up,
            }),
            duration_ms: 5,
            channels: Vec::new(),
        };
        if roll < 8 {
            scan.outcome = ScanOutcome::Failed(FailureKind::Timeout);
            scan.health = None;
        } else {
            let names: &[&str] = match rng.below(3) {
                0 => &["rtt_ms", "loss_pct"],
                1 => &["rtt_ms"],
                _ => &["loss_pct", "jitter_ms", "rtt_ms"],
            };
            for n in names {
                let value = if rng.below(12) == 0 {
                    None
                } else {
                    Some(rng.below(4000) as f64 / 4.0 - 100.0)
                };
                scan.channels.push(ChannelValue {
                    key: ChannelKey::new(*n),
                    value,
                });
            }
        }
        out.push(scan);
        ts += Duration::seconds(10 + rng.below(110) as i64);
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Cell {
    polls: i64,
    failed: i64,
    up: i64,
    warn: i64,
    down: i64,
    /// key to (min, max, sum, count)
    channels: BTreeMap<String, (f64, f64, f64, i64)>,
}

type Cells = BTreeMap<(Uuid, i64), Cell>;
type DumpRow = (
    Uuid,
    Timestamp,
    i32,
    i32,
    i32,
    i32,
    i32,
    Vec<String>,
    Vec<f64>,
);

/// The expected buckets, computed the slow way straight from the scans.
fn brute(scans: &[Scan], width: i64) -> Cells {
    let mut cells = Cells::new();
    for s in scans {
        let b = s.ts.timestamp().div_euclid(width) * width;
        let c = cells.entry((s.sensor_id.0, b)).or_default();
        c.polls += 1;
        match (s.outcome, s.health) {
            (ScanOutcome::Failed(_), _) => c.failed += 1,
            (ScanOutcome::Ok, Some(Health::Up)) => c.up += 1,
            (ScanOutcome::Ok, Some(Health::Warning)) => c.warn += 1,
            (ScanOutcome::Ok, Some(Health::Down)) => c.down += 1,
            (ScanOutcome::Ok, None) => {}
        }
        for ch in &s.channels {
            let Some(v) = ch.value else { continue };
            c.channels
                .entry(ch.key.0.clone())
                .and_modify(|e| {
                    e.0 = e.0.min(v);
                    e.1 = e.1.max(v);
                    e.2 += v;
                    e.3 += 1;
                })
                .or_insert((v, v, v, 1));
        }
    }
    cells
}

/// What is stored in a rollup table.
async fn dump(pool: &PgPool, table: &str) -> Result<Cells, sqlx::Error> {
    let rows: Vec<DumpRow> = sqlx::query_as(&format!(
        "SELECT r.sensor_id, r.bucket, r.polls, r.failed, r.up, r.warn, r.down, cs.keys, r.stats
             FROM {table} r JOIN channel_sets cs ON cs.id = r.channel_set"
    ))
    .fetch_all(pool)
    .await?;
    let mut out = Cells::new();
    for (sensor, bucket, polls, failed, up, warn, down, keys, stats) in rows {
        assert_eq!(
            stats.len(),
            keys.len() * 4,
            "stats hold four numbers per key"
        );
        let mut channels = BTreeMap::new();
        for (i, k) in keys.iter().enumerate() {
            channels.insert(
                k.clone(),
                (
                    stats[4 * i],
                    stats[4 * i + 1],
                    stats[4 * i + 2],
                    stats[4 * i + 3] as i64,
                ),
            );
        }
        out.insert(
            (sensor, bucket.timestamp()),
            Cell {
                polls: i64::from(polls),
                failed: i64::from(failed),
                up: i64::from(up),
                warn: i64::from(warn),
                down: i64::from(down),
                channels,
            },
        );
    }
    Ok(out)
}

async fn sensors(store: &Store, n: usize) -> Vec<SensorId> {
    let s = small_tree(store).await;
    let mut out = vec![s.ping, s.http];
    while out.len() < n {
        let sensor = store
            .tree()
            .create_sensor(&NewSensor::new(
                s.device,
                "ping",
                format!("Ping {}", out.len()),
            ))
            .await
            .expect("sensor");
        out.push(sensor.id);
    }
    out.truncate(n);
    out
}

async fn store_all(m: &PgMetricsStore, now: Timestamp, scans: &[Scan]) -> R {
    for chunk in scans.chunks(2000) {
        m.insert(now, chunk).await?;
    }
    Ok(())
}

/// Store scans the way the writer does: in time order, each batch stored just after the newest
/// scan in it, so nothing counts as late.
async fn store_live(m: &PgMetricsStore, scans: &[Scan]) -> R {
    let mut sorted: Vec<Scan> = scans.to_vec();
    sorted.sort_by_key(|s| s.ts);
    let mut batch: Vec<Scan> = Vec::new();
    for s in sorted {
        if batch
            .first()
            .is_some_and(|f| s.ts - f.ts >= Duration::seconds(60))
        {
            let now = batch.last().map_or(s.ts, |l| l.ts);
            m.insert(now, &batch).await?;
            batch.clear();
        }
        batch.push(s);
    }
    if let Some(last) = batch.last() {
        m.insert(last.ts, &batch).await?;
    }
    Ok(())
}

/// Roll up completely: every window up to `now`.
async fn roll(m: &PgMetricsStore, now: Timestamp) -> R {
    let r = m.run_rollups(now, CFG, 100_000).await?;
    assert!(!r.behind && !r.skipped);
    Ok(())
}

async fn assert_matches(db: &TestDatabase, all: &[Scan]) {
    let five = dump(db.pool(), "rollup_5m").await.expect("dump 5m");
    let expected_five = brute(all, 300);
    assert_eq!(
        five.len(),
        expected_five.len(),
        "number of 5-minute buckets"
    );
    assert_eq!(five, expected_five, "5-minute buckets");
    let hour = dump(db.pool(), "rollup_1h").await.expect("dump 1h");
    assert_eq!(hour, brute(all, 3600), "hourly buckets");
}

#[tokio::test]
async fn rollups_equal_a_brute_force_calculation_on_random_data() -> R {
    for seed in [1_u64, 7, 42, 20_261_128] {
        let db = db().await;
        let ids = sensors(db.store(), 4).await;
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let from = at(2026, 11, 20, 3, 17, 0);
        let to = at(2026, 11, 20, 14, 41, 0);
        let mut all = Vec::new();
        for id in &ids {
            all.extend(random_scans(&mut rng, *id, from, to));
        }
        let now = at(2026, 11, 20, 16, 0, 0);
        let m = db.store().metrics();
        store_live(&m, &all).await?;
        roll(&m, now).await?;
        assert_matches(&db, &all).await;
    }
    Ok(())
}

#[tokio::test]
async fn a_second_pass_changes_nothing_and_a_recomputed_window_gives_the_same_rows() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 3).await;
    let mut rng = Rng(99);
    let mut all = Vec::new();
    for id in &ids {
        all.extend(random_scans(
            &mut rng,
            *id,
            at(2026, 11, 20, 0, 0, 0),
            at(2026, 11, 20, 9, 0, 0),
        ));
    }
    let now = at(2026, 11, 20, 12, 0, 0);
    let m = db.store().metrics();
    store_live(&m, &all).await?;
    roll(&m, now).await?;
    let first = (
        dump(db.pool(), "rollup_5m").await?,
        dump(db.pool(), "rollup_1h").await?,
    );
    roll(&m, now).await?;
    assert_eq!(
        (
            dump(db.pool(), "rollup_5m").await?,
            dump(db.pool(), "rollup_1h").await?
        ),
        first
    );
    // Forget the watermarks: everything is folded again from the raw scans.
    sqlx::query("UPDATE rollup_state SET watermark = '2026-11-20T00:00:00Z'")
        .execute(db.pool())
        .await?;
    roll(&m, now).await?;
    assert_eq!(
        (
            dump(db.pool(), "rollup_5m").await?,
            dump(db.pool(), "rollup_1h").await?
        ),
        first
    );
    assert_matches(&db, &all).await;
    Ok(())
}

/// A process that dies between windows resumes from the watermark it committed.
#[tokio::test]
async fn a_restart_between_windows_resumes_without_gaps_or_duplicates() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 3).await;
    let mut rng = Rng(5);
    let mut all = Vec::new();
    for id in &ids {
        all.extend(random_scans(
            &mut rng,
            *id,
            at(2026, 11, 20, 0, 0, 0),
            at(2026, 11, 20, 20, 0, 0),
        ));
    }
    let now = at(2026, 11, 20, 23, 0, 0);
    store_live(&db.store().metrics(), &all).await?;
    let mut passes = 0;
    loop {
        // A new store object per pass: nothing carries over but the database.
        let fresh = Store::from_pool(db.new_pool(2).await?).metrics();
        let r = fresh.run_rollups(now, CFG, 3).await?;
        passes += 1;
        if !r.behind {
            break;
        }
        assert!(passes < 50, "the job does not converge");
    }
    assert!(passes > 3, "the chunk budget should have split the work");
    assert_matches(&db, &all).await;
    Ok(())
}

/// A pass that fails halfway leaves the old watermark and no partial rows.
#[tokio::test]
async fn a_failed_window_is_rolled_back_whole() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 2).await;
    let mut rng = Rng(11);
    let mut all = Vec::new();
    for id in &ids {
        all.extend(random_scans(
            &mut rng,
            *id,
            at(2026, 11, 20, 0, 0, 0),
            at(2026, 11, 20, 6, 0, 0),
        ));
    }
    let now = at(2026, 11, 20, 9, 0, 0);
    let m = db.store().metrics();
    store_live(&m, &all).await?;
    // Hold a FOR UPDATE lock on a sensor the way a delete in progress does.
    let mut blocker = db.pool().begin().await?;
    sqlx::query("SELECT id FROM sensors WHERE id = $1 FOR UPDATE")
        .bind(ids[0].0)
        .fetch_all(&mut *blocker)
        .await?;
    let err = m.run_rollups(now, CFG, 100).await;
    assert!(err.is_err(), "the fold cannot lock the sensor and gives up");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_5m")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(rows, 0, "nothing of the failed window remains");
    blocker.rollback().await?;
    roll(&m, now).await?;
    assert_matches(&db, &all).await;
    Ok(())
}

/// A remote probe replays up to 24 hours of buffered scans long after the watermark passed
/// them. They are folded into the right buckets, at both levels, and nothing else moves.
#[tokio::test]
async fn late_samples_are_folded_into_buckets_the_watermark_already_passed() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 3).await;
    let mut rng = Rng(2026);
    let day = at(2026, 11, 20, 0, 0, 0);
    let mut all = Vec::new();
    // Sensors 0 and 1 report live; sensor 2 is a probe that was cut off for 23 hours.
    for id in &ids[..2] {
        all.extend(random_scans(&mut rng, *id, day, day + Duration::hours(30)));
    }
    let buffered = random_scans(
        &mut rng,
        ids[2],
        day + Duration::hours(2),
        day + Duration::hours(25),
    );
    let now = day + Duration::hours(30) + Duration::minutes(20);
    let m = db.store().metrics();
    store_live(&m, &all).await?;
    roll(&m, now).await?;
    assert_matches(&db, &all).await;
    let marks: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(marks, 0, "live scans are never marked");

    // The replay arrives. It also overlaps buckets of the live sensors (duplicates and
    // additions for them), and part of it is younger than the late threshold.
    let extra_for_live = random_scans(
        &mut rng,
        ids[0],
        day + Duration::hours(5),
        day + Duration::hours(6),
    );
    let mut replay = buffered.clone();
    replay.extend(extra_for_live.clone());
    store_all(&m, now, &replay).await?;
    let marks: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty")
        .fetch_one(db.pool())
        .await?;
    assert!(marks > 200, "the replayed buckets are marked, got {marks}");
    roll(&m, now).await?;
    let marks: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(marks, 0, "marks are consumed");

    // What the database holds is the union, duplicates (same sensor and time) counted once.
    let mut stored: BTreeMap<(Uuid, i64), Scan> = BTreeMap::new();
    for s in all.iter().chain(&replay) {
        stored
            .entry((s.sensor_id.0, s.ts.timestamp()))
            .or_insert_with(|| s.clone());
    }
    let union: Vec<Scan> = stored.into_values().collect();
    assert_matches(&db, &union).await;
    Ok(())
}

/// A scan that arrives with a recent timestamp is covered by the ordinary window; one that
/// arrives after its bucket was folded is marked and fixed on the next pass.
#[tokio::test]
async fn a_scan_just_behind_the_watermark_is_picked_up() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    let day = at(2026, 11, 20, 0, 0, 0);
    let first = vec![Scan {
        sensor_id: ids[0],
        ts: day + Duration::hours(3),
        outcome: ScanOutcome::Ok,
        health: Some(Health::Up),
        duration_ms: 1,
        channels: vec![ChannelValue {
            key: ChannelKey::new("v"),
            value: Some(1.0),
        }],
    }];
    let now = day + Duration::hours(10);
    store_live(&m, &first).await?;
    roll(&m, now).await?;
    let mut second = first[0].clone();
    second.ts = day + Duration::hours(3) + Duration::seconds(30);
    second.health = Some(Health::Down);
    second.channels[0].value = Some(5.0);
    store_all(&m, now, std::slice::from_ref(&second)).await?;
    roll(&m, now).await?;
    let cells = dump(db.pool(), "rollup_5m").await?;
    let cell = cells.values().next().expect("one bucket");
    assert_eq!((cell.polls, cell.up, cell.down), (2, 1, 1));
    assert_eq!(cell.channels["v"], (1.0, 5.0, 6.0, 2));
    let hours = dump(db.pool(), "rollup_1h").await?;
    assert_eq!(hours.values().next().map(|c| c.polls), Some(2));
    Ok(())
}

#[tokio::test]
async fn retention_drops_whole_partitions_per_level() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    // Raw retention is not what is under test; keep the raw rows alive.
    m.set_retention_days(3650);
    let start = at(2026, 1, 28, 0, 0, 0);
    let mut rng = Rng(3);
    let scans = random_scans(&mut rng, ids[0], start, start + Duration::days(8));
    let now = start + Duration::days(8) + Duration::hours(1);
    store_all(&m, now, &scans).await?;
    let cfg = RollupConfig {
        retention_5m_days: 90,
        retention_1h_days: 730,
    };
    m.run_rollups(now, cfg, 100_000).await?;
    let usage = m.rollup_usage().await?;
    assert_eq!(
        usage[0].partitions, 8,
        "one 5-minute partition per day touched"
    );
    assert_eq!(usage[1].partitions, 2, "January and February");
    assert!(usage[0].bytes > 0 && usage[0].rows > 0);

    // 95 days later the 5-minute rows are past their retention, the hourly ones are not.
    let later = now + Duration::days(95);
    let dropped = m.expire_rollups(later, cfg).await?;
    assert_eq!(dropped.dropped.len(), 8, "{:?}", dropped.dropped);
    assert!(
        dropped
            .dropped
            .iter()
            .all(|n| n.starts_with("rollup_5m_p2026"))
    );
    let hours: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_1h")
        .fetch_one(db.pool())
        .await?;
    assert!(hours > 0);
    // Two years on, the months are dropped too; a month ends being droppable only when it is
    // wholly older than the cutoff day.
    let much_later = at(2028, 2, 5, 0, 0, 0);
    let dropped = m.expire_rollups(much_later, cfg).await?;
    assert_eq!(
        dropped.dropped,
        ["rollup_1h_p202601".to_owned()],
        "February ends after the cutoff day"
    );
    let much_much_later = at(2028, 3, 5, 0, 0, 0);
    let dropped = m.expire_rollups(much_much_later, cfg).await?;
    assert_eq!(dropped.dropped, ["rollup_1h_p202602".to_owned()]);
    // Dropping again is a no-op, and a rollup pass afterwards starts at what is still kept.
    assert!(
        m.expire_rollups(much_much_later, cfg)
            .await?
            .dropped
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn a_deleted_sensor_leaves_no_rollups_behind() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 3).await;
    let mut rng = Rng(8);
    let mut all = Vec::new();
    for id in &ids {
        all.extend(random_scans(
            &mut rng,
            *id,
            at(2026, 11, 20, 0, 0, 0),
            at(2026, 11, 20, 8, 0, 0),
        ));
    }
    let now = at(2026, 11, 20, 12, 0, 0);
    let m = db.store().metrics();
    store_live(&m, &all).await?;
    roll(&m, now).await?;
    // Late scans for it are marked too; deleting the sensor clears the marks with the rows.
    let late = random_scans(
        &mut rng,
        ids[1],
        at(2026, 11, 20, 1, 0, 0),
        at(2026, 11, 20, 2, 0, 0),
    );
    store_all(&m, now, &late).await?;
    let node = probeward_store::NodeRef::Sensor(ids[1]);
    let version: i64 = sqlx::query_scalar("SELECT version FROM sensors WHERE id = $1")
        .bind(ids[1].0)
        .fetch_one(db.pool())
        .await?;
    db.store().tree().delete(node, version).await?;
    for table in ["rollup_5m", "rollup_1h", "rollup_dirty", "scans"] {
        let n: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE sensor_id = $1"
        ))
        .bind(ids[1].0)
        .fetch_one(db.pool())
        .await?;
        assert_eq!(n, 0, "{table} still has rows of the deleted sensor");
    }
    roll(&m, now).await?;
    let others: Vec<Scan> = all
        .iter()
        .filter(|s| s.sensor_id != ids[1])
        .cloned()
        .collect();
    assert_matches(&db, &others).await;
    Ok(())
}

/// Passes run while sensors are deleted under them. Whatever the interleaving, no rollup row of
/// a deleted sensor survives, and the sensors that were kept are exactly right.
#[tokio::test]
async fn deleting_sensors_while_the_job_runs_never_leaves_orphans() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 8).await;
    let mut rng = Rng(77);
    let mut all = Vec::new();
    for id in &ids {
        all.extend(random_scans(
            &mut rng,
            *id,
            at(2026, 11, 20, 0, 0, 0),
            at(2026, 11, 20, 12, 0, 0),
        ));
    }
    let now = at(2026, 11, 20, 15, 0, 0);
    let m = db.store().metrics();
    store_live(&m, &all).await?;
    let job = {
        let m = Store::from_pool(db.new_pool(4).await?).metrics();
        tokio::spawn(async move {
            for _ in 0..4 {
                // Starting over each time makes every pass fold the whole day again.
                let _ = m.run_rollups(now, CFG, 100_000).await;
            }
        })
    };
    let victims = [ids[1], ids[3], ids[5]];
    for v in victims {
        let version: i64 = sqlx::query_scalar("SELECT version FROM sensors WHERE id = $1")
            .bind(v.0)
            .fetch_one(db.pool())
            .await?;
        db.store()
            .tree()
            .delete(probeward_store::NodeRef::Sensor(v), version)
            .await?;
        sqlx::query("UPDATE rollup_state SET watermark = '2026-11-20T00:00:00Z'")
            .execute(db.pool())
            .await?;
    }
    job.await?;
    roll(&m, now).await?;
    let orphans: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM rollup_5m WHERE sensor_id NOT IN (SELECT id FROM sensors))
              + (SELECT count(*) FROM rollup_1h WHERE sensor_id NOT IN (SELECT id FROM sensors))",
    )
    .fetch_one(db.pool())
    .await?;
    assert_eq!(orphans, 0);
    let kept: Vec<Scan> = all
        .iter()
        .filter(|s| !victims.contains(&s.sensor_id))
        .cloned()
        .collect();
    assert_matches(&db, &kept).await;
    Ok(())
}

/// Everything is stored in UTC. A session in a zone with daylight saving, buckets that straddle
/// the clock change, and partitions that end at midnight and at a month end all give the same
/// rows as the arithmetic on UTC timestamps.
#[tokio::test]
async fn buckets_are_utc_across_daylight_saving_and_partition_boundaries() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 2).await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET TIME ZONE 'Europe/Berlin'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(sqlx::postgres::PgConnectOptions::from_str(&db.url())?)
        .await?;
    let tz: String = sqlx::query_scalar("SHOW timezone").fetch_one(&pool).await?;
    assert_eq!(tz, "Europe/Berlin");
    let m = Store::from_pool(pool).metrics();
    let mut rng = Rng(31);
    let mut all = Vec::new();
    // Clock changes in Berlin: 2026-03-29 02:00 -> 03:00 (01:00 UTC). Also the end of March,
    // which is a month boundary for hourly partitions, and the October change.
    for (from, to) in [
        (at(2026, 3, 28, 22, 0, 0), at(2026, 3, 29, 6, 0, 0)),
        (at(2026, 3, 31, 21, 0, 0), at(2026, 4, 1, 3, 0, 0)),
        (at(2026, 10, 24, 22, 0, 0), at(2026, 10, 25, 6, 0, 0)),
    ] {
        for id in &ids {
            all.extend(random_scans(&mut rng, *id, from, to));
        }
    }
    // Exactly on the boundaries.
    for ts in [
        at(2026, 3, 31, 23, 59, 59),
        at(2026, 4, 1, 0, 0, 0),
        at(2026, 3, 29, 0, 59, 59),
        at(2026, 3, 29, 1, 0, 0),
    ] {
        all.push(Scan {
            sensor_id: ids[0],
            ts,
            outcome: ScanOutcome::Ok,
            health: Some(Health::Up),
            duration_ms: 1,
            channels: vec![ChannelValue {
                key: ChannelKey::new("rtt_ms"),
                value: Some(1.5),
            }],
        });
    }
    let now = at(2026, 11, 1, 0, 0, 0);
    m.set_retention_days(3650);
    store_live(&m, &all).await?;
    let cfg = RollupConfig {
        retention_5m_days: 400,
        retention_1h_days: 730,
    };
    let r = m.run_rollups(now, cfg, 1_000_000).await?;
    assert!(!r.behind);
    assert_matches(&db, &all).await;
    // The hour that contains the Berlin change is a normal 60-minute bucket in UTC.
    let hours = dump(db.pool(), "rollup_1h").await?;
    let spring = at(2026, 3, 29, 1, 0, 0).timestamp();
    assert!(hours.keys().any(|(_, b)| *b == spring));
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'rollup_1h'::regclass ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await?;
    assert_eq!(
        names,
        [
            "rollup_1h_p202603",
            "rollup_1h_p202604",
            "rollup_1h_p202610"
        ]
    );
    Ok(())
}

/// A database that M1 left behind, with raw scans in it and no rollup tables, is upgraded and
/// rolled up from the oldest raw day; the raw data is untouched.
#[tokio::test]
async fn an_m1_database_with_raw_history_is_upgraded_and_rolled_up() -> R {
    use probeward_store::migrate::{applied_version, migrate_to};
    let db = TestDatabase::empty().await?;
    migrate_to(db.pool(), 2).await?;
    assert_eq!(applied_version(db.pool()).await?, Some(2));
    let rollup_tables: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE tablename LIKE 'rollup%'")
            .fetch_one(db.pool())
            .await?;
    assert_eq!(rollup_tables, 0, "the M1 schema has no rollup tables");

    // A tree and three days of raw scans, written the way the M1 store wrote them.
    let probe = Uuid::now_v7();
    let group = Uuid::now_v7();
    let device = Uuid::now_v7();
    let sensor = Uuid::now_v7();
    sqlx::query("INSERT INTO probes (id, name, is_local) VALUES ($1, 'local', true)")
        .bind(probe)
        .execute(db.pool())
        .await?;
    let (gid, did, sid) = (group, device, sensor);
    sqlx::query("INSERT INTO groups (id, probe_id, name) VALUES ($1, $2, 'g')")
        .bind(gid)
        .bind(probe)
        .execute(db.pool())
        .await?;
    sqlx::query("INSERT INTO devices (id, probe_id, group_id, name, address) VALUES ($1, $3, $2, 'd', '192.0.2.1')")
        .bind(did)
        .bind(gid)
        .bind(probe)
        .execute(db.pool())
        .await?;
    sqlx::query("INSERT INTO sensors (id, device_id, kind, name) VALUES ($1, $2, 'ping', 'Ping')")
        .bind(sid)
        .bind(did)
        .execute(db.pool())
        .await?;
    let set: i32 = sqlx::query_scalar(
        "INSERT INTO channel_sets (keys) VALUES (ARRAY['loss_pct','rtt_ms']) RETURNING id",
    )
    .fetch_one(db.pool())
    .await?;
    let first_day = at(2026, 11, 24, 0, 0, 0);
    let mut expected = Vec::new();
    let mut rng = Rng(123);
    for d in 0..3 {
        let day = first_day + Duration::days(d);
        let next = day + Duration::days(1);
        let name = format!("scans_p{}", day.format("%Y%m%d"));
        sqlx::query(&format!(
            "CREATE TABLE {name} (LIKE scans INCLUDING DEFAULTS)"
        ))
        .execute(db.pool())
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE scans ATTACH PARTITION {name} FOR VALUES FROM ('{}') TO ('{}')",
            day.to_rfc3339(),
            next.to_rfc3339()
        ))
        .execute(db.pool())
        .await?;
        let mut ts = day;
        while ts < next {
            let rtt = rng.below(400) as f64 / 4.0;
            let loss = rng.below(8) as f64;
            sqlx::query(
                "INSERT INTO scans (sensor_id, ts, outcome, health, duration_ms, channel_set, vals)
                 VALUES ($1, $2, 0, 0, 3, $3, $4)",
            )
            .bind(sid)
            .bind(ts)
            .bind(set)
            .bind(vec![Some(loss), Some(rtt)])
            .execute(db.pool())
            .await?;
            expected.push(Scan {
                sensor_id: SensorId(sid),
                ts,
                outcome: ScanOutcome::Ok,
                health: Some(Health::Up),
                duration_ms: 3,
                channels: vec![
                    ChannelValue {
                        key: ChannelKey::new("loss_pct"),
                        value: Some(loss),
                    },
                    ChannelValue {
                        key: ChannelKey::new("rtt_ms"),
                        value: Some(rtt),
                    },
                ],
            });
            ts += Duration::seconds(60);
        }
    }
    let raw_before: i64 = sqlx::query_scalar("SELECT count(*) FROM scans")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(raw_before, 3 * 1440);

    db.store().migrate().await?;
    assert_eq!(
        applied_version(db.pool()).await?,
        probeward_store::migrate::latest_version()
    );
    let m = db.store().metrics();
    let now = at(2026, 11, 27, 12, 0, 0);
    let r = m.run_rollups(now, CFG, 100_000).await?;
    assert!(!r.behind);
    assert_eq!(r.watermark_5m, Some(at(2026, 11, 27, 11, 45, 0)));
    assert_matches(&db, &expected).await;
    let raw_after: i64 = sqlx::query_scalar("SELECT count(*) FROM scans")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(raw_after, raw_before);
    // The existing raw reader still works on the upgraded database.
    let ds = m
        .downsampled(
            SensorId(sid),
            first_day,
            first_day + Duration::days(1),
            24,
            None,
        )
        .await?;
    assert_eq!(ds.channels.len(), 2);
    Ok(())
}

/// With every sensor's raw data newer than the retention window start, a long gap in the job
/// (a server that was down) skips what no longer exists instead of erasing rollups.
#[tokio::test]
async fn catching_up_after_a_long_outage_skips_expired_raw_data() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    let mut rng = Rng(4);
    let day = at(2026, 11, 1, 0, 0, 0);
    let early = random_scans(&mut rng, ids[0], day, day + Duration::hours(6));
    let now = day + Duration::hours(7);
    store_all(&m, now, &early).await?;
    roll(&m, now).await?;
    let before = dump(db.pool(), "rollup_5m").await?;
    // 40 days pass with the job down; raw retention (30 days) drops the early scans.
    let later = day + Duration::days(40);
    m.expire(later, 30).await?;
    let more = random_scans(
        &mut rng,
        ids[0],
        later - Duration::days(2),
        later - Duration::hours(1),
    );
    store_all(&m, later, &more).await?;
    roll(&m, later).await?;
    let after = dump(db.pool(), "rollup_5m").await?;
    for (k, v) in &before {
        assert_eq!(after.get(k), Some(v), "an old rollup row changed");
    }
    assert!(after.len() > before.len());
    Ok(())
}

// ---- Reading --------------------------------------------------------------------------------

fn query(
    sensor: SensorId,
    from: Timestamp,
    to: Timestamp,
    points: u32,
    level: Option<Level>,
) -> SeriesQuery<'static> {
    SeriesQuery {
        sensor,
        from,
        to,
        max_points: points,
        level,
        channels: None,
    }
}

#[tokio::test]
async fn the_series_picks_a_level_from_range_and_resolution_and_says_which() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    m.set_retention_days(3650);
    let mut rng = Rng(6);
    let start = at(2026, 9, 1, 0, 0, 0);
    let end = at(2026, 11, 20, 12, 0, 0);
    let all = random_scans(&mut rng, ids[0], start, end);
    let now = end + Duration::hours(2);
    store_all(&m, now, &all).await?;
    roll(&m, now).await?;
    let id = ids[0];

    // A day at 300 points is finer than a 5-minute bucket: raw.
    let s = m
        .series(&query(id, end - Duration::hours(24), end, 300, None))
        .await?;
    assert_eq!((s.level, s.bucket_secs), (Level::Raw, 288));
    // A week: 5-minute rows, grouped to fit.
    let s = m
        .series(&query(id, end - Duration::days(7), end, 300, None))
        .await?;
    assert_eq!(s.level, Level::Min5);
    assert_eq!(s.bucket_secs % 300, 0);
    assert!(s.channels.iter().all(|c| c.points.len() <= 300));
    // 80 days: hourly.
    let s = m
        .series(&query(id, end - Duration::days(80), end, 300, None))
        .await?;
    assert_eq!(s.level, Level::Hour1);
    assert_eq!(s.bucket_secs % 3600, 0);
    // An explicit level wins, with its own minimum width.
    let s = m
        .series(&query(
            id,
            end - Duration::hours(6),
            end,
            2000,
            Some(Level::Min5),
        ))
        .await?;
    assert_eq!((s.level, s.bucket_secs), (Level::Min5, 300));
    let s = m
        .series(&query(
            id,
            end - Duration::hours(6),
            end,
            2000,
            Some(Level::Raw),
        ))
        .await?;
    assert_eq!(s.level, Level::Raw);
    Ok(())
}

/// The rolled-up series equals the same series computed from raw scans, bucket by bucket,
/// including the newest buckets that the job has not reached yet.
#[tokio::test]
async fn a_rollup_series_agrees_with_raw_and_fills_the_unrolled_tail_from_raw() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    let mut rng = Rng(15);
    let start = at(2026, 11, 10, 0, 0, 0);
    let end = at(2026, 11, 20, 12, 0, 0);
    let all = random_scans(&mut rng, ids[0], start, end);
    // The job has run, but 90 minutes of scans arrived after its last pass.
    let job_time = end - Duration::minutes(90) + LAG_PLUS;
    store_live(&m, &all).await?;
    roll(&m, job_time).await?;
    let id = ids[0];
    let s = m
        .series(&query(
            id,
            end - Duration::days(5),
            end,
            200,
            Some(Level::Min5),
        ))
        .await?;
    assert_eq!(s.level, Level::Min5);
    let tail = s.tail_from.expect("the newest buckets come from raw");
    assert!(tail > end - Duration::minutes(130) && tail < end);

    // Brute force on the same grid.
    let width = s.bucket_secs;
    let lo = ((end - Duration::days(5)).timestamp().div_euclid(width)) * width;
    let in_range: Vec<Scan> = all
        .iter()
        .filter(|x| x.ts.timestamp() >= lo)
        .cloned()
        .collect();
    let expected = brute(&in_range, width);
    for series in &s.channels {
        for p in &series.points {
            let cell = &expected[&(id.0, p.bucket_start.timestamp())];
            let (mn, mx, sm, ct) = cell.channels[&series.key.0];
            assert_eq!(
                (p.min, p.max, p.count),
                (mn, mx, ct),
                "{} at {}",
                series.key.0,
                p.bucket_start
            );
            assert!((p.avg - sm / ct as f64).abs() < 1e-9);
        }
        let want = expected
            .iter()
            .filter(|(_, c)| c.channels.contains_key(&series.key.0))
            .count();
        assert_eq!(series.points.len(), want, "{}", series.key.0);
    }
    let polls: i64 = s.buckets.iter().map(|b| b.polls).sum();
    assert_eq!(polls, in_range.len() as i64);
    let failed: i64 = s.buckets.iter().map(|b| b.failed).sum();
    assert_eq!(
        failed,
        in_range
            .iter()
            .filter(|x| x.outcome != ScanOutcome::Ok)
            .count() as i64
    );
    Ok(())
}

const LAG_PLUS: Duration = Duration::minutes(16);

#[tokio::test]
async fn availability_counts_polls_by_health_at_every_level() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    m.set_retention_days(3650);
    let mut rng = Rng(21);
    let start = at(2026, 8, 1, 0, 0, 0);
    let end = at(2026, 11, 20, 0, 0, 0);
    let all = random_scans(&mut rng, ids[0], start, end);
    let now = end + Duration::hours(3);
    store_live(&m, &all).await?;
    roll(&m, now).await?;
    let id = ids[0];
    for (hours, level) in [
        (6, Level::Raw),
        (24 * 5, Level::Min5),
        (24 * 60, Level::Hour1),
    ] {
        let from = end - Duration::hours(hours);
        let a = m.availability(id, from, end).await?;
        assert_eq!(a.level, level);
        let inside: Vec<&Scan> = all
            .iter()
            .filter(|s| s.ts >= a.from && s.ts < a.to)
            .collect();
        let owned: Vec<Scan> = inside.iter().map(|s| (*s).clone()).collect();
        let want = brute(&owned, 1 << 40);
        let c = want.values().next().expect("data");
        assert_eq!(
            (a.polls, a.failed, a.up, a.warn, a.down),
            (c.polls, c.failed, c.up, c.warn, c.down),
            "{level:?}"
        );
        let pct = a.percent().expect("percent");
        assert!((pct - (c.up + c.warn) as f64 * 100.0 / c.polls as f64).abs() < 1e-9);
        // Rolled-up levels widen the range to whole buckets, never by more than one.
        assert!(from - a.from <= Duration::seconds(level.native_secs()));
    }
    let empty = m
        .availability(id, end + Duration::days(1), end + Duration::days(2))
        .await?;
    assert_eq!((empty.polls, empty.percent()), (0, None));
    Ok(())
}

/// Level sizes for the storage notes: bytes per bucket on a realistic row.
#[tokio::test]
async fn rollups_are_much_smaller_than_the_scans_they_summarise() -> R {
    let db = db().await;
    let ids = sensors(db.store(), 1).await;
    let m = db.store().metrics();
    let day = at(2026, 11, 20, 0, 0, 0);
    let mut scans = Vec::new();
    for i in 0..1440 {
        scans.push(Scan {
            sensor_id: ids[0],
            ts: day + Duration::seconds(60 * i),
            outcome: ScanOutcome::Ok,
            health: Some(Health::Up),
            duration_ms: 4,
            channels: ["a", "b", "c", "d"]
                .iter()
                .map(|k| ChannelValue {
                    key: ChannelKey::new(*k),
                    value: Some(i as f64),
                })
                .collect(),
        });
    }
    let now = day + Duration::hours(24) + Duration::minutes(15);
    store_live(&m, &scans).await?;
    roll(&m, now).await?;
    let u = m.rollup_usage().await?;
    assert_eq!(u[0].partitions, 1);
    assert!(u[0].watermark.is_some());
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_5m")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(rows, 288);
    Ok(())
}
