//! Rollup benchmark through the real `PgMetricsStore`, run by hand:
//!
//! ```text
//! cargo run --release -p probeward-store --features testkit --example rollup_bench -- \
//!     [sensors=10000] [days=1] [interval_secs=60] [channels=4]
//! ```
//!
//! It loads synthetic scans the way the writer stores them (live, so nothing counts as late),
//! then measures: the first catch-up over all of that history, a steady-state pass (15 minutes
//! of new scans), the recomputation of a replayed 24 hours for 100 sensors, bytes per bucket at
//! both levels, and series latency from each level. The database is dropped at the end.

use chrono::{Duration, TimeZone, Utc};
use probeward_model::{ChannelKey, ChannelValue, Health, SensorId};
use probeward_store::metrics::rollup::{Level, RollupConfig, RollupStore, SeriesQuery};
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
use probeward_store::testkit::TestDatabase;
use std::time::Instant;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn arg(i: usize, default: u64) -> u64 {
    std::env::args()
        .nth(i)
        .and_then(|a| a.parse().ok())
        .unwrap_or(default)
}

struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

#[tokio::main]
async fn main() -> Res<()> {
    let sensors = arg(1, 10_000) as usize;
    let days = arg(2, 1) as i64;
    let interval = arg(3, 60) as i64;
    let channels = arg(4, 4) as usize;
    let db = TestDatabase::migrated().await?;
    let store = db.store().clone();
    println!(
        "database {}: {sensors} sensors, {days} day(s), one scan every {interval}s, {channels} channel(s)",
        db.name()
    );

    let probe = store.tree().ensure_local_probe("Local").await?;
    let devices = sensors.div_ceil(10);
    let groups = devices.div_ceil(10);
    sqlx::query(
        "INSERT INTO groups (id, probe_id, name, settings)
         SELECT gen_random_uuid(), $1, 'group ' || g, '{}' FROM generate_series(1, $2) g",
    )
    .bind(probe.id.0)
    .bind(groups as i32)
    .execute(store.pool())
    .await?;
    sqlx::query(
        "INSERT INTO devices (id, probe_id, group_id, name, address, settings)
         SELECT gen_random_uuid(), g.probe_id, g.id, g.name || ' dev ' || d,
                '10.0.0.0'::inet + (row_number() OVER ())::int, '{}'
         FROM groups g, generate_series(1, 10) d LIMIT $1",
    )
    .bind(devices as i64)
    .execute(store.pool())
    .await?;
    let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
        "INSERT INTO sensors (id, device_id, kind, name, params, settings)
         SELECT gen_random_uuid(), d.id, 'snmp_interface', 'if ' || s, '{}', '{}'
         FROM devices d, generate_series(1, 10) s LIMIT $1 RETURNING id",
    )
    .bind(sensors as i64)
    .fetch_all(store.pool())
    .await?;
    let ids: Vec<SensorId> = ids.into_iter().map(SensorId::from).collect();

    let keys: Vec<ChannelKey> = (0..channels)
        .map(|c| ChannelKey::new(format!("ch{c}")))
        .collect();
    let end = Utc
        .with_ymd_and_hms(2026, 11, 27, 0, 0, 0)
        .single()
        .ok_or("time")?;
    let start = end - Duration::days(days);
    let m = store.metrics();
    m.set_retention_days(days as u32 + 30);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let make = |id: SensorId, ts, rng: &mut Rng| Scan {
        sensor_id: id,
        ts,
        outcome: ScanOutcome::Ok,
        health: Some(Health::Up),
        duration_ms: (rng.unit() * 50.0) as u32,
        channels: keys
            .iter()
            .map(|k| ChannelValue {
                key: k.clone(),
                value: Some((rng.unit() * 1e9).floor()),
            })
            .collect(),
    };

    // History, stored live: each batch is stored just after its newest scan.
    let per_sensor = days * 86_400 / interval;
    let mut batch = Vec::with_capacity(5000);
    let t = Instant::now();
    let mut total = 0u64;
    for step in 0..per_sensor {
        for (i, id) in ids.iter().enumerate() {
            let ts = start
                + Duration::seconds(step * interval)
                + Duration::milliseconds((i as i64 * 997) % (interval * 1000));
            batch.push(make(*id, ts, &mut rng));
            if batch.len() == 5000 {
                let now = batch.iter().map(|s| s.ts).max().unwrap_or(end);
                total += m.insert(now, &batch).await?.inserted;
                batch.clear();
            }
        }
    }
    if !batch.is_empty() {
        let now = batch.iter().map(|s| s.ts).max().unwrap_or(end);
        total += m.insert(now, &batch).await?.inserted;
    }
    println!("loaded {total} scans in {:.1} s", t.elapsed().as_secs_f64());
    sqlx::query("VACUUM ANALYZE scans")
        .execute(store.pool())
        .await?;
    let marks: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty")
        .fetch_one(store.pool())
        .await?;
    println!("late marks after a live load: {marks}");

    let cfg = RollupConfig::default();
    // First catch-up: everything stored so far, as on a database that M1 left behind.
    let now = end + Duration::minutes(20);
    let t = Instant::now();
    let mut chunks = 0;
    let mut rows = 0;
    loop {
        let r = m.run_rollups(now, cfg, 96).await?;
        chunks += r.chunks_5m + r.chunks_1h;
        rows += r.rows_written;
        if !r.behind {
            break;
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "catch-up over {total} scans: {secs:.1} s, {rows} rows written, {chunks} windows, {:.0} scans/s of raw",
        total as f64 / secs
    );
    sqlx::query("VACUUM ANALYZE rollup_5m")
        .execute(store.pool())
        .await?;
    sqlx::query("VACUUM ANALYZE rollup_1h")
        .execute(store.pool())
        .await?;
    for u in m.rollup_usage().await? {
        println!(
            "{}: {} partitions, {} rows, {:.1} MB, {:.1} bytes per bucket (heap and index)",
            u.level.as_str(),
            u.partitions,
            u.rows,
            u.bytes as f64 / 1e6,
            u.bytes as f64 / u.rows.max(1) as f64
        );
    }
    let usage = m.disk_usage(end, days as u32 + 1).await?;
    println!(
        "raw: {:.1} MB, {:.1} bytes per scan",
        usage.scan_bytes as f64 / 1e6,
        usage.bytes_per_scan.unwrap_or(0.0)
    );

    // Steady state: 15 minutes of new scans, then one pass. A longer run would repeat this.
    let mut batch = Vec::new();
    let steady_start = end;
    for step in 0..(15 * 60 / interval) {
        for (i, id) in ids.iter().enumerate() {
            let ts = steady_start
                + Duration::seconds(step * interval)
                + Duration::milliseconds((i as i64 * 997) % (interval * 1000));
            batch.push(make(*id, ts, &mut rng));
            if batch.len() == 5000 {
                let now = batch.iter().map(|s| s.ts).max().unwrap_or(end);
                m.insert(now, &batch).await?;
                batch.clear();
            }
        }
    }
    if !batch.is_empty() {
        let now = batch.iter().map(|s| s.ts).max().unwrap_or(end);
        m.insert(now, &batch).await?;
    }
    let mut steady = Vec::new();
    for pass in 1..=4 {
        // Each pass sees 15 more minutes of the clock; the scans were stored above.
        let t = Instant::now();
        let r = m
            .run_rollups(end + Duration::minutes(20 + 15 * pass), cfg, 96)
            .await?;
        steady.push((t.elapsed().as_secs_f64() * 1000.0, r.rows_written));
    }
    println!(
        "steady-state passes (15 min of the clock each; the first folds the 15 minutes of new scans): {}",
        steady
            .iter()
            .map(|(ms, rows)| format!("{ms:.0} ms/{rows} rows"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Late data: a probe replays 24 hours for 100 sensors.
    let replay_ids = &ids[..ids.len().min(100)];
    let mut late = Vec::new();
    for step in 0..(86_400 / interval.max(30)) {
        for id in replay_ids {
            late.push(make(
                *id,
                start + Duration::seconds(step * interval.max(30) + 7),
                &mut rng,
            ));
        }
    }
    let t = Instant::now();
    let mut stored = 0;
    for chunk in late.chunks(5000) {
        stored += m.insert(end + Duration::hours(1), chunk).await?.inserted;
    }
    let ins = t.elapsed().as_secs_f64();
    let marks: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty")
        .fetch_one(store.pool())
        .await?;
    let t = Instant::now();
    let r = m.run_rollups(end + Duration::hours(2), cfg, 1000).await?;
    println!(
        "late replay: {stored} scans of {} sensors inserted in {ins:.1} s ({marks} buckets marked); recomputed {} buckets in {:.1} s, {} rows written",
        replay_ids.len(),
        r.late_buckets,
        t.elapsed().as_secs_f64(),
        r.rows_written
    );

    // Reading.
    let mut sample = Vec::new();
    for _ in 0..200 {
        sample.push(ids[(rng.unit() * ids.len() as f64) as usize % ids.len()]);
    }
    for (label, span, level) in [
        ("series 24h raw", Duration::days(1), Some(Level::Raw)),
        ("series 24h from 5m", Duration::days(1), Some(Level::Min5)),
        ("series 24h from 1h", Duration::days(1), Some(Level::Hour1)),
    ] {
        if span > Duration::days(days) + Duration::hours(1) {
            continue;
        }
        let mut times = Vec::new();
        for id in &sample {
            let t = Instant::now();
            m.series(&SeriesQuery {
                sensor: *id,
                from: end - span,
                to: end,
                max_points: 300,
                level,
                channels: None,
            })
            .await?;
            times.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{label}, 300 points, {channels} channels: p50 {:.2} ms, p95 {:.2} ms",
            pct(&times, 0.5),
            pct(&times, 0.95)
        );
    }
    let mut times = Vec::new();
    for id in &sample {
        let t = Instant::now();
        m.availability(*id, end - Duration::days(1), end).await?;
        times.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "availability over 24 h: p50 {:.2} ms, p95 {:.2} ms",
        pct(&times, 0.5),
        pct(&times, 0.95)
    );
    db.drop_database().await?;
    Ok(())
}
