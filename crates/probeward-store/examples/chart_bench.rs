//! Chart and ingest benchmark through the real `PgMetricsStore`, run by hand:
//!
//! ```text
//! cargo run --release -p probeward-store --features testkit --example chart_bench -- \
//!     [sensors=1000] [days=1] [interval_secs=60] [channels=4]
//! ```
//!
//! It creates a throw-away database on `PROBEWARD_TEST_DATABASE_URL` (see the testkit), loads
//! synthetic scans in daily partitions, and prints insert throughput, bytes per scan, chart
//! query latency and full-tree load time. The database is dropped at the end.

use chrono::{Duration, TimeZone, Utc};
use probeward_model::{ChannelKey, ChannelValue, Health, SensorId};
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

/// Small deterministic generator, so runs are comparable.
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
    let sensors = arg(1, 1000) as usize;
    let days = arg(2, 1) as i64;
    let interval = arg(3, 60) as i64;
    let channels = arg(4, 4) as usize;
    let db = TestDatabase::migrated().await?;
    let store = db.store().clone();
    println!(
        "database {}: {sensors} sensors, {days} day(s), one scan every {interval}s, {channels} channel(s)",
        db.name()
    );

    // A tree: groups of 10 devices with 10 sensors each.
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
    sqlx::query("ANALYZE").execute(store.pool()).await?;
    let mut tree_times = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let tree = store.tree().load().await?;
        tree_times.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(tree.sensors.len(), sensors);
    }
    tree_times.sort_by(f64::total_cmp);
    println!(
        "tree load ({sensors} sensors): median {:.1} ms",
        tree_times[2]
    );

    let keys: Vec<ChannelKey> = (0..channels)
        .map(|c| ChannelKey::new(format!("ch{c}")))
        .collect();
    let end = Utc
        .with_ymd_and_hms(2026, 11, 27, 0, 0, 0)
        .single()
        .ok_or("time")?;
    let start = end - Duration::days(days);
    let m = store.metrics();
    m.set_retention_days(days as u32 + 2);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let per_sensor = days * 86_400 / interval;
    let mut batch = Vec::with_capacity(5000);
    let mut total = 0u64;
    let t = Instant::now();
    for step in 0..per_sensor {
        let ts = start + Duration::seconds(step * interval);
        for (i, id) in ids.iter().enumerate() {
            // Stagger sensors across the interval, as the scheduler does.
            let ts = ts + Duration::milliseconds((i as i64 * 997) % (interval * 1000));
            batch.push(Scan {
                sensor_id: *id,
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
            });
            if batch.len() == 5000 {
                total += m.insert(end, &batch).await?.inserted;
                batch.clear();
            }
        }
    }
    if !batch.is_empty() {
        total += m.insert(end, &batch).await?.inserted;
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "insert: {total} scans in {secs:.1}s = {:.0} scans/s (batches of 5000)",
        total as f64 / secs
    );

    sqlx::query("VACUUM ANALYZE scans")
        .execute(store.pool())
        .await?;
    let usage = m.disk_usage(end, days as u32 + 1).await?;
    let rows: i64 = usage.partitions.iter().map(|p| p.rows).sum();
    println!(
        "disk: {} partitions, {:.1} MB of scans, {:.1} bytes/scan (heap + indexes)",
        usage.partitions.len(),
        usage.scan_bytes as f64 / 1e6,
        usage.scan_bytes as f64 / rows.max(1) as f64
    );

    let q = |label: &str, f: Vec<f64>| {
        let mut f = f;
        f.sort_by(f64::total_cmp);
        println!(
            "{label}: p50 {:.2} ms, p95 {:.2} ms",
            pct(&f, 0.5),
            pct(&f, 0.95)
        );
    };
    let pick = |r: &mut Rng| ids[(r.unit() * ids.len() as f64) as usize % ids.len()];
    for (label, span) in [
        ("chart 24h", Duration::days(1)),
        ("chart 7d", Duration::days(7)),
        ("chart 30d", Duration::days(30)),
    ] {
        if span > Duration::days(days) {
            continue;
        }
        let mut times = Vec::new();
        for _ in 0..200 {
            let id = pick(&mut rng);
            let t = Instant::now();
            let ds = m.downsampled(id, end - span, end, 300, None).await?;
            times.push(t.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(ds.channels.len(), channels);
        }
        q(&format!("{label}, 300 points, {channels} channels"), times);
    }
    let mut raw = Vec::new();
    let mut latest = Vec::new();
    for _ in 0..200 {
        let id = pick(&mut rng);
        let t = Instant::now();
        m.raw(id, end - Duration::hours(1), end, None).await?;
        raw.push(t.elapsed().as_secs_f64() * 1000.0);
        let t = Instant::now();
        m.latest(id, 10).await?;
        latest.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    q("raw 1h", raw);
    q("latest 10", latest);

    let t = Instant::now();
    let report = m.expire(end + Duration::days(days), 1).await?;
    println!(
        "expire: dropped {} partitions in {:.0} ms",
        report.dropped.len(),
        t.elapsed().as_secs_f64() * 1000.0
    );
    db.drop_database().await?;
    Ok(())
}
