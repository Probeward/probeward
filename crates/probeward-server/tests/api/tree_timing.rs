//! `GET /api/v1/tree` stays fast at the M1 scale target: 10,000 sensors on 1,000 devices in
//! 50 groups, every sensor with a status row.

use crate::common::{App, R};
use crate::expect;
use axum::http::StatusCode;
use std::time::{Duration, Instant};

/// Generous for a debug build on a shared machine; the release figure is far lower and is
/// printed for the record.
const BUDGET: Duration = Duration::from_secs(5);

#[tokio::test]
async fn the_tree_of_ten_thousand_sensors_loads_quickly() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let pool = app.db.pool();
    // Bulk SQL: building this through the API would take minutes and test nothing new.
    sqlx::query(
        "INSERT INTO groups (id, probe_id, name, position)
         SELECT uuidv7(), p.id, 'Group ' || g, g FROM probes p, generate_series(1, 50) g",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO devices (id, probe_id, group_id, name, address, position)
         SELECT uuidv7(), g.probe_id, g.id, 'device-' || g.position || '-' || d,
                ('10.' || g.position || '.0.' || d)::inet, d
         FROM groups g, generate_series(1, 20) d",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO sensors (id, device_id, kind, name, params, position)
         SELECT uuidv7(), d.id,
                (ARRAY['ping', 'tcp_port', 'http_status', 'snmp_cpu', 'snmp_uptime'])[1 + s % 5],
                'Sensor ' || s, '{}', s
         FROM devices d, generate_series(1, 10) s",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO sensor_status (sensor_id, health, freshness, last_poll_at, updated_at,
                                    last_values)
         SELECT id, 'up', 'fresh', now(), now(), '[{\"key\": \"rtt\", \"value\": 1.5}]' FROM sensors",
    )
    .execute(pool)
    .await?;
    sqlx::query("ANALYZE").execute(pool).await?;

    // One warm-up, then the best of five.
    let r = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(r.json["sensors"].as_array().map(Vec::len), Some(10_000));
    assert_eq!(r.json["devices"].as_array().map(Vec::len), Some(1_000));
    assert_eq!(r.json["groups"].as_array().map(Vec::len), Some(50));
    let mut times = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let r = c.get("/api/v1/tree").await;
        times.push(t.elapsed());
        assert_eq!(r.status, StatusCode::OK);
    }
    times.sort();
    let bytes = r.text.len();
    println!(
        "GET /api/v1/tree, 10k sensors: best {:?}, median {:?}, {} KiB",
        times[0],
        times[2],
        bytes / 1024
    );
    assert!(times[2] < BUDGET, "median {:?} over budget", times[2]);
    Ok(())
}
