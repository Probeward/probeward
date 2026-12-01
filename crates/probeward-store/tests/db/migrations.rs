use crate::R;
use probeward_store::Store;
use probeward_store::migrate::{
    MIGRATOR, RELEASED_SCHEMA_VERSIONS, applied_version, latest_version, migrate_to, versions,
};
use probeward_store::testkit::TestDatabase;

#[tokio::test]
async fn migrations_apply_to_an_empty_database_and_are_idempotent() -> R {
    let db = TestDatabase::empty().await?;
    assert_eq!(applied_version(db.pool()).await?, None);
    db.store().migrate().await?;
    assert_eq!(applied_version(db.pool()).await?, latest_version());
    // A second start applies nothing and does not fail.
    let store = Store::connect_and_migrate(&db.url()).await?;
    assert_eq!(applied_version(store.pool()).await?, latest_version());
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await?;
    for t in [
        "audit_log",
        "channel_sets",
        "config_revision",
        "credentials",
        "dependencies",
        "devices",
        "discovery_jobs",
        "discovery_results",
        "engine_snapshot",
        "groups",
        "incidents",
        "login_throttle",
        "notification_deliveries",
        "notification_destinations",
        "notification_events",
        "probes",
        "scans",
        "sensor_status",
        "sensors",
        "sessions",
        "settings",
        "timeline",
        "topology_scans",
        "user_recovery_codes",
        "users",
        "vault_keys",
    ] {
        assert!(tables.iter().any(|x| x == t), "missing table {t}");
    }
    store.pool().close().await;
    db.drop_database().await?;
    Ok(())
}

#[tokio::test]
async fn concurrent_starts_migrate_once() -> R {
    let db = TestDatabase::empty().await?;
    let url = db.url();
    let (a, b) = tokio::join!(
        Store::connect_and_migrate(&url),
        Store::connect_and_migrate(&url)
    );
    a?;
    b?;
    assert_eq!(applied_version(db.pool()).await?, latest_version());
    Ok(())
}

#[tokio::test]
async fn migrations_are_forward_only_and_ordered() -> R {
    let v = versions();
    assert!(!v.is_empty());
    assert!(
        v.windows(2).all(|w| w[0] < w[1]),
        "versions must increase: {v:?}"
    );
    for m in MIGRATOR.iter() {
        assert!(
            !m.migration_type.is_down_migration(),
            "migration {} is a down migration; migrations are forward-only",
            m.version
        );
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".down.sql"), "{name}: no down migrations");
    }
    // Released versions must still exist, so their upgrade tests keep running.
    for (release, version) in RELEASED_SCHEMA_VERSIONS {
        assert!(
            v.contains(version),
            "release {release} migration {version} is missing"
        );
    }
    Ok(())
}

/// The upgrade harness: bring a database to a released schema, then run the current
/// migrations over it. With no releases yet this exercises the harness at every version.
#[tokio::test]
async fn upgrade_from_every_earlier_version() -> R {
    let mut targets: Vec<i64> = RELEASED_SCHEMA_VERSIONS.iter().map(|(_, v)| *v).collect();
    targets.extend(versions());
    targets.sort_unstable();
    targets.dedup();
    for version in targets {
        let db = TestDatabase::empty().await?;
        migrate_to(db.pool(), version).await?;
        assert_eq!(applied_version(db.pool()).await?, Some(version));
        // Data written by the older schema: the local probe exists in every version.
        sqlx::query(
            "INSERT INTO probes (id, name, is_local) VALUES (gen_random_uuid(), 'old', true)",
        )
        .execute(db.pool())
        .await?;
        db.store().migrate().await?;
        assert_eq!(applied_version(db.pool()).await?, latest_version());
        let probe = db.store().tree().local_probe().await?;
        assert_eq!(probe.map(|p| p.name).as_deref(), Some("old"));
        db.drop_database().await?;
    }
    Ok(())
}

/// What an M1 installation holds, written with plain SQL at schema 2 the way that build wrote it:
/// the tree, sensors with history, a credential under the vault key, an incident with its
/// notification, a user with a session, and settings. The current migrations run over it and
/// every row must still be there with the same values.
#[tokio::test]
async fn upgrade_from_m1_keeps_a_representative_installation() -> R {
    let m1 = RELEASED_SCHEMA_VERSIONS
        .iter()
        .find(|(name, _)| *name == "M1")
        .map(|(_, v)| *v)
        .ok_or("M1 is not listed as a released schema")?;
    let db = TestDatabase::empty().await?;
    migrate_to(db.pool(), m1).await?;
    let pool = db.pool();

    let m1_data = r#"
        INSERT INTO vault_keys (key_id, check_value, active, created_at)
            VALUES ('m1key', '\x0102'::bytea, true, '2026-11-27T10:00:00Z');
        INSERT INTO credentials (id, name, kind, key_id, wrapped_key, ciphertext, created_at, updated_at)
            VALUES ('00000000-0000-0000-0000-0000000000c1', 'Core SNMP', 'snmp_v2c', 'm1key',
                    '\x0a0b'::bytea, '\x0c0d'::bytea, '2026-11-27T10:01:00Z', '2026-11-27T10:01:00Z');
        INSERT INTO users (id, username, password_hash, role)
            VALUES ('00000000-0000-0000-0000-0000000000a1', 'admin', 'hash', 'admin');
        INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at, second_factor_passed)
            VALUES ('\xaa'::bytea, '00000000-0000-0000-0000-0000000000a1',
                    '2026-11-27T10:02:00Z', '2026-12-27T10:02:00Z', '2026-11-27T10:02:00Z', true);
        INSERT INTO probes (id, name, is_local)
            VALUES ('00000000-0000-0000-0000-0000000000b1', 'Local probe', true);
        INSERT INTO groups (id, probe_id, name)
            VALUES ('00000000-0000-0000-0000-0000000000d1', '00000000-0000-0000-0000-0000000000b1', 'Servers');
        INSERT INTO devices (id, probe_id, group_id, name, address)
            VALUES ('00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-0000000000b1',
                    '00000000-0000-0000-0000-0000000000d1', 'web-1', '192.0.2.10');
        INSERT INTO sensors (id, device_id, kind, name, params)
            VALUES ('00000000-0000-0000-0000-0000000000f1', '00000000-0000-0000-0000-0000000000e1',
                    'ping', 'Ping', '{}'),
                   ('00000000-0000-0000-0000-0000000000f2', '00000000-0000-0000-0000-0000000000e1',
                    'tcp_port', 'HTTPS', '{"port": 443}');
        INSERT INTO dependencies (id, dependent_sensor_id, health_check_sensor_id)
            VALUES ('00000000-0000-0000-0000-000000000a11', '00000000-0000-0000-0000-0000000000f2',
                    '00000000-0000-0000-0000-0000000000f1');
        INSERT INTO notification_destinations (id, name, kind, config, credential_id)
            VALUES ('00000000-0000-0000-0000-000000000b11', 'Ops webhook', 'webhook', '{}',
                    '00000000-0000-0000-0000-0000000000c1');
        INSERT INTO incidents (id, sensor_id, device_id, probe_id, severity, summary, opened_at)
            VALUES ('00000000-0000-0000-0000-000000000c11', '00000000-0000-0000-0000-0000000000f1',
                    '00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-0000000000b1',
                    'down', 'no answer', '2026-11-27T11:00:00Z');
        INSERT INTO notification_events (id, event_type, incident_id, payload, created_at)
            VALUES ('00000000-0000-0000-0000-000000000d11', 'incident_opened',
                    '00000000-0000-0000-0000-000000000c11', '{"k": 1}', '2026-11-27T11:00:01Z');
        INSERT INTO notification_deliveries (event_id, destination_id, status, attempts, created_at)
            VALUES ('00000000-0000-0000-0000-000000000d11', '00000000-0000-0000-0000-000000000b11',
                    'delivered', 1, '2026-11-27T11:00:02Z');
        INSERT INTO timeline (at, kind, sensor_id, summary)
            VALUES ('2026-11-27T11:00:00Z', 'state_change', '00000000-0000-0000-0000-0000000000f1', 'down');
        INSERT INTO audit_log (at, actor_name, action, object_type)
            VALUES ('2026-11-27T10:03:00Z', 'admin', 'sensor.create', 'sensor');
        INSERT INTO settings (key, value) VALUES ('raw_retention_days', '14');
        INSERT INTO channel_sets (keys) VALUES ('{rtt_avg_ms,loss_pct}');
        CREATE TABLE scans_p20261127 PARTITION OF scans
            FOR VALUES FROM ('2026-11-27T00:00:00Z') TO ('2026-11-28T00:00:00Z');
        INSERT INTO scans (sensor_id, ts, outcome, health, duration_ms, channel_set, vals)
            VALUES ('00000000-0000-0000-0000-0000000000f1', '2026-11-27T10:59:00Z', 0, 0, 12, 1, '{1.5,0}'),
                   ('00000000-0000-0000-0000-0000000000f1', '2026-11-27T11:00:00Z', 1, NULL, 10000, 1, '{}');
    "#;
    sqlx::raw_sql(m1_data).execute(pool).await?;
    assert_eq!(applied_version(pool).await?, Some(m1));

    db.store().migrate().await?;
    assert_eq!(applied_version(pool).await?, latest_version());

    for (table, expected) in [
        ("vault_keys", 1),
        ("credentials", 1),
        ("users", 1),
        ("sessions", 1),
        ("groups", 1),
        ("devices", 1),
        ("sensors", 2),
        ("dependencies", 1),
        ("notification_destinations", 1),
        ("incidents", 1),
        ("notification_events", 1),
        ("notification_deliveries", 1),
        ("timeline", 1),
        ("audit_log", 1),
        ("scans", 2),
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(pool)
            .await?;
        assert_eq!(n, expected, "rows in {table} after the upgrade");
    }
    // Values, not only counts.
    for check in [
        r#"SELECT count(*) FROM credentials WHERE name = 'Core SNMP' AND ciphertext = '\x0c0d'::bytea AND key_id = 'm1key'"#,
        r#"SELECT count(*) FROM sensors WHERE kind = 'tcp_port' AND params = '{"port": 443}'::jsonb"#,
        "SELECT count(*) FROM incidents WHERE severity = 'down' AND closed_at IS NULL AND summary = 'no answer'",
        "SELECT count(*) FROM scans WHERE vals = '{1.5,0}' AND outcome = 0 AND health = 0",
        "SELECT count(*) FROM settings WHERE key = 'raw_retention_days' AND value = '14'::jsonb",
        "SELECT count(*) FROM notification_deliveries WHERE status = 'delivered' AND attempts = 1",
        "SELECT count(*) FROM users WHERE username = 'admin' AND role = 'admin'",
    ] {
        let n: i64 = sqlx::query_scalar(check).fetch_one(pool).await?;
        assert_eq!(n, 1, "{check}");
    }
    let probe = db.store().tree().local_probe().await?;
    assert_eq!(probe.map(|p| p.name).as_deref(), Some("Local probe"));
    db.drop_database().await?;
    Ok(())
}
