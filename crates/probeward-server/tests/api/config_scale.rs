//! A large installation exports, plans and applies in reasonable time and the plan of its own
//! export is empty.

use crate::common::{App, R};
use crate::config_files::{apply_of, export_all, plan_of};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::import::Options;
use std::time::Instant;

#[tokio::test]
async fn ten_thousand_sensors() -> R {
    let app = App::new().await;
    let pool = app.db.pool();
    sqlx::query(
        "INSERT INTO groups (id, probe_id, name)
         SELECT gen_random_uuid(), p.id, 'Group ' || lpad(g::text, 3, '0')
         FROM probes p, generate_series(1, 100) g WHERE p.is_local",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO devices (id, probe_id, group_id, name, address)
         SELECT gen_random_uuid(), g.probe_id, g.id, 'host-' || n, ('10.1.' || (n / 250) || '.' || (n % 250 + 1))::inet
         FROM (SELECT *, row_number() OVER (ORDER BY name) AS rn FROM groups) g,
              generate_series(1, 20) n",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO sensors (id, device_id, kind, name, params, settings)
         SELECT gen_random_uuid(), d.id, k.kind, k.name, k.params, '{\"interval_secs\": 120}'
         FROM devices d,
              (VALUES ('ping', 'Ping', '{}'::jsonb), ('tcp_port', 'SSH', '{\"port\": 22}'),
                      ('tcp_port', 'HTTPS', '{\"port\": 443}'), ('snmp_cpu', 'CPU', '{}'),
                      ('snmp_uptime', 'Uptime', '{}')) AS k(kind, name, params)",
    )
    .execute(pool)
    .await?;
    let sensors: i64 = sqlx::query_scalar("SELECT count(*) FROM sensors")
        .fetch_one(pool)
        .await?;
    assert_eq!(sensors, 10_000);

    let t = Instant::now();
    let files = export_all(&app, Layout::Directory).await;
    let export = t.elapsed();
    assert!(files.len() > 2_000);
    let t = Instant::now();
    let plan = plan_of(&app, &files, &Options::default()).await;
    let planning = t.elapsed();
    assert!(
        plan.items.is_empty(),
        "{:?}",
        plan.items.iter().take(3).collect::<Vec<_>>()
    );

    // Into an empty installation.
    let b = App::new().await;
    let t = Instant::now();
    let plan = plan_of(&b, &files, &Options::default()).await;
    assert!(plan.applicable);
    let planning_empty = t.elapsed();
    let t = Instant::now();
    match apply_of(&b, &files, &Options::default(), &plan.plan_id).await {
        probeward_server::configfiles::service::ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    let applying = t.elapsed();
    println!(
        "export {export:?}, plan of own export {planning:?}, plan into empty {planning_empty:?}, apply {applying:?}"
    );
    assert!(export.as_secs() < 30 && planning.as_secs() < 60 && applying.as_secs() < 120);
    assert_eq!(export_all(&b, Layout::Directory).await, files);
    Ok(())
}
