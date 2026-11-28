//! Compares candidate physical layouts for scan rows. Run by hand, not part of the test suite:
//!
//! ```text
//! cargo run --release -p probeward-store --example scan_layout_bench -- [sensors] [hours]
//! ```
//!
//! For every layout and channel mix it fills one table that stands in for one day partition,
//! then reports bytes per scan (heap and index), insert throughput, and the latency of the
//! single-sensor 24-hour chart query (raw and downsampled). The database it creates is dropped
//! at the end. Connects to `PROBEWARD_BENCH_DATABASE_URL`, or the development server.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool};
use std::str::FromStr;
use std::time::{Duration, Instant};
use uuid::Uuid;

const DEFAULT_URL: &str = "postgres://probeward:probeward@127.0.0.1:54329/probeward";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Layout {
    /// `vals jsonb` object keyed by channel key.
    Jsonb,
    /// `keys text[]` and `vals float8[]` side by side in every row.
    KeyArrays,
    /// `channel_set integer` pointing at a deduplicated key list, plus `vals float8[]`.
    DictF8,
    /// As `DictF8` with `real[]` values.
    DictF4,
}

impl Layout {
    fn name(self) -> &'static str {
        match self {
            Layout::Jsonb => "jsonb",
            Layout::KeyArrays => "key_arrays",
            Layout::DictF8 => "dict_float8",
            Layout::DictF4 => "dict_real",
        }
    }
    fn values_ddl(self) -> &'static str {
        match self {
            Layout::Jsonb => "vals jsonb NOT NULL",
            Layout::KeyArrays => "keys text[] NOT NULL, vals float8[] NOT NULL",
            Layout::DictF8 => "channel_set integer NOT NULL, vals float8[] NOT NULL",
            Layout::DictF4 => "channel_set integer NOT NULL, vals real[] NOT NULL",
        }
    }
}

/// Small deterministic generator so runs are comparable and no extra dependency is needed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Channel keys and a value generator per mix. Values mimic what sensors produce: round-trip
/// times and rates are full-precision doubles, percentages and counts are short.
fn channel_keys(mix: usize) -> Vec<String> {
    match mix {
        1 => vec!["rtt_ms".into()],
        4 => vec![
            "in_bps".into(),
            "out_bps".into(),
            "in_errors".into(),
            "out_errors".into(),
        ],
        _ => vec![
            "in_bps".into(),
            "out_bps".into(),
            "in_errors".into(),
            "out_errors".into(),
            "in_discards".into(),
            "out_discards".into(),
            "utilisation_pct".into(),
            "oper_status".into(),
        ],
    }
}

fn value(rng: &mut Rng, idx: usize) -> f64 {
    match idx {
        0 | 1 => rng.unit() * 1.0e9,
        2..=5 => (rng.unit() * 10.0).floor(),
        6 => (rng.unit() * 10000.0).round() / 100.0,
        _ => 1.0,
    }
}

struct Row {
    sensor: Uuid,
    ts: chrono::DateTime<chrono::Utc>,
    vals: Vec<f64>,
}

async fn insert_batch(
    pool: &PgPool,
    table: &str,
    layout: Layout,
    keys: &[String],
    rows: &[Row],
) -> sqlx::Result<()> {
    let sensors: Vec<Uuid> = rows.iter().map(|r| r.sensor).collect();
    let ts: Vec<_> = rows.iter().map(|r| r.ts).collect();
    let outcome: Vec<i16> = vec![0; rows.len()];
    let health: Vec<i16> = vec![0; rows.len()];
    let dur: Vec<i32> = rows
        .iter()
        .map(|r| (r.vals[0] as i32).rem_euclid(900) + 1)
        .collect();
    match layout {
        Layout::Jsonb => {
            let vals: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    let mut m = serde_json::Map::new();
                    for (k, v) in keys.iter().zip(&r.vals) {
                        m.insert(k.clone(), serde_json::json!(v));
                    }
                    serde_json::Value::Object(m)
                })
                .collect();
            sqlx::query(&format!(
                "INSERT INTO {table} (sensor_id, ts, outcome, health, duration_ms, vals)
                 SELECT * FROM UNNEST($1::uuid[], $2::timestamptz[], $3::int2[], $4::int2[],
                                      $5::int4[], $6::jsonb[])
                 ON CONFLICT DO NOTHING"
            ))
            .bind(&sensors)
            .bind(&ts)
            .bind(&outcome)
            .bind(&health)
            .bind(&dur)
            .bind(&vals)
            .execute(pool)
            .await?;
        }
        Layout::KeyArrays | Layout::DictF8 | Layout::DictF4 => {
            let mut flat = Vec::with_capacity(rows.len() * keys.len());
            let mut offs = Vec::with_capacity(rows.len());
            let mut lens = Vec::with_capacity(rows.len());
            for r in rows {
                offs.push(flat.len() as i32);
                lens.push(r.vals.len() as i32);
                flat.extend_from_slice(&r.vals);
            }
            let (cols, extra, cast) = match layout {
                Layout::KeyArrays => ("keys, vals", "$9::text[]", "float8[]"),
                Layout::DictF8 => ("channel_set, vals", "1", "float8[]"),
                _ => ("channel_set, vals", "1", "real[]"),
            };
            let q = format!(
                "INSERT INTO {table} (sensor_id, ts, outcome, health, duration_ms, {cols})
                 SELECT u.s, u.t, u.o, u.h, u.d, {extra},
                        (($6::float8[])[u.off + 1 : u.off + u.len])::{cast}
                 FROM UNNEST($1::uuid[], $2::timestamptz[], $3::int2[], $4::int2[], $5::int4[],
                             $7::int4[], $8::int4[]) AS u(s, t, o, h, d, off, len)
                 ON CONFLICT DO NOTHING"
            );
            let mut query = sqlx::query(&q)
                .bind(&sensors)
                .bind(&ts)
                .bind(&outcome)
                .bind(&health)
                .bind(&dur)
                .bind(&flat)
                .bind(&offs)
                .bind(&lens);
            if layout == Layout::KeyArrays {
                query = query.bind(keys);
            }
            query.execute(pool).await?;
        }
    }
    Ok(())
}

fn chart_queries(layout: Layout, table: &str) -> (String, String) {
    let raw = format!(
        "SELECT ts, {} FROM {table} WHERE sensor_id = $1 AND ts >= $2 AND ts < $3 ORDER BY ts",
        match layout {
            Layout::Jsonb => "vals",
            Layout::KeyArrays => "keys, vals",
            _ => "channel_set, vals",
        }
    );
    let unnest = match layout {
        Layout::Jsonb => "CROSS JOIN LATERAL jsonb_each(s.vals) AS u(key, jv)",
        Layout::KeyArrays => "CROSS JOIN LATERAL unnest(s.keys, s.vals) AS u(key, v)",
        _ => {
            "JOIN channel_sets cs ON cs.id = s.channel_set
             CROSS JOIN LATERAL unnest(cs.keys, s.vals::float8[]) AS u(key, v)"
        }
    };
    let v = if layout == Layout::Jsonb {
        "u.jv::float8"
    } else {
        "u.v"
    };
    let down = format!(
        "SELECT floor(extract(epoch FROM s.ts) / $4)::bigint AS bucket, u.key,
                min({v}), avg({v}), max({v}), count({v})
         FROM {table} s {unnest}
         WHERE s.sensor_id = $1 AND s.ts >= $2 AND s.ts < $3
         GROUP BY 1, 2 ORDER BY 1, 2"
    );
    (raw, down)
}

fn pct(sorted: &[Duration], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i].as_secs_f64() * 1000.0
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let sensors: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let hours: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(24);
    let batch: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let url = std::env::var("PROBEWARD_BENCH_DATABASE_URL").unwrap_or_else(|_| DEFAULT_URL.into());

    let admin_opts = PgConnectOptions::from_str(&url)?;
    let mut admin = PgConnection::connect_with(&admin_opts).await?;
    let db = format!("pwbench_layout_{}", Uuid::now_v7().simple());
    sqlx::query(&format!("CREATE DATABASE {db}"))
        .execute(&mut admin)
        .await?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(admin_opts.clone().database(&db).disable_statement_logging())
        .await?;

    let result = run(&pool, sensors, hours, batch).await;
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {db} WITH (FORCE)"))
        .execute(&mut admin)
        .await?;
    result
}

async fn run(
    pool: &PgPool,
    sensors: usize,
    hours: usize,
    batch: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    sqlx::query("CREATE TABLE channel_sets (id integer PRIMARY KEY, keys text[] NOT NULL)")
        .execute(pool)
        .await?;
    let sensor_ids: Vec<Uuid> = (0..sensors).map(|_| Uuid::now_v7()).collect();
    let start = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")?.to_utc();
    let scans = sensors * hours * 60;
    println!(
        "sensors={sensors} hours={hours} scans/table={scans} insert batch={batch}\n\
         layout       ch  heap_B/scan  idx_B/scan  total_B/scan  brin_kB  insert_rows/s  \
         raw_p50_ms raw_p95_ms down_p50_ms down_p95_ms"
    );
    for mix in [1usize, 4, 8] {
        let keys = channel_keys(mix);
        sqlx::query(
            "INSERT INTO channel_sets VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET keys = $1",
        )
        .bind(&keys)
        .execute(pool)
        .await?;
        for layout in [
            Layout::Jsonb,
            Layout::KeyArrays,
            Layout::DictF8,
            Layout::DictF4,
        ] {
            let table = format!("scans_{}_{mix}", layout.name());
            sqlx::query(&format!(
                "CREATE TABLE {table} (sensor_id uuid NOT NULL, ts timestamptz NOT NULL,
                 outcome int2 NOT NULL, health int2, duration_ms int4 NOT NULL, {},
                 PRIMARY KEY (sensor_id, ts))",
                layout.values_ddl()
            ))
            .execute(pool)
            .await?;
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
            let mut pending = Vec::with_capacity(batch);
            let mut insert_time = Duration::ZERO;
            for minute in 0..hours * 60 {
                let ts = start + chrono::Duration::minutes(minute as i64);
                for s in &sensor_ids {
                    let vals = (0..mix).map(|i| value(&mut rng, i)).collect();
                    pending.push(Row {
                        sensor: *s,
                        ts,
                        vals,
                    });
                    if pending.len() == batch {
                        let t = Instant::now();
                        insert_batch(pool, &table, layout, &keys, &pending).await?;
                        insert_time += t.elapsed();
                        pending.clear();
                    }
                }
            }
            if !pending.is_empty() {
                let t = Instant::now();
                insert_batch(pool, &table, layout, &keys, &pending).await?;
                insert_time += t.elapsed();
            }
            sqlx::query(&format!("VACUUM ANALYZE {table}"))
                .execute(pool)
                .await?;
            let (heap, idx): (i64, i64) =
                sqlx::query_as("SELECT pg_table_size($1::regclass), pg_indexes_size($1::regclass)")
                    .bind(&table)
                    .fetch_one(pool)
                    .await?;
            sqlx::query(&format!(
                "CREATE INDEX {table}_brin ON {table} USING brin (ts)"
            ))
            .execute(pool)
            .await?;
            let brin: i64 = sqlx::query_scalar("SELECT pg_relation_size($1::regclass)")
                .bind(format!("{table}_brin"))
                .fetch_one(pool)
                .await?;
            sqlx::query(&format!("DROP INDEX {table}_brin"))
                .execute(pool)
                .await?;

            let (raw_q, down_q) = chart_queries(layout, &table);
            let to = start + chrono::Duration::hours(hours as i64);
            let from = to - chrono::Duration::hours(24);
            let mut raw_t = Vec::new();
            let mut down_t = Vec::new();
            for i in 0..200 {
                let s = sensor_ids[(i * 7919) % sensors];
                let t = Instant::now();
                let n = sqlx::query(&raw_q)
                    .bind(s)
                    .bind(from)
                    .bind(to)
                    .fetch_all(pool)
                    .await?
                    .len();
                raw_t.push(t.elapsed());
                assert!(n > 0);
                let t = Instant::now();
                sqlx::query(&down_q)
                    .bind(s)
                    .bind(from)
                    .bind(to)
                    .bind(24.0 * 3600.0 / 300.0)
                    .fetch_all(pool)
                    .await?;
                down_t.push(t.elapsed());
            }
            raw_t.sort();
            down_t.sort();
            let n = scans as f64;
            println!(
                "{:<12} {:>2} {:>12.1} {:>11.1} {:>13.1} {:>8} {:>14.0} {:>10.2} {:>10.2} {:>11.2} {:>11.2}",
                layout.name(),
                mix,
                heap as f64 / n,
                idx as f64 / n,
                (heap + idx) as f64 / n,
                brin / 1024,
                n / insert_time.as_secs_f64(),
                pct(&raw_t, 0.5),
                pct(&raw_t, 0.95),
                pct(&down_t, 0.5),
                pct(&down_t, 0.95),
            );
            sqlx::query(&format!("DROP TABLE {table}"))
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}
