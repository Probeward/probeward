//! Backup and restore with the stock PostgreSQL tools, run inside the database container
//! (`docker exec`), since the host need not have them. The container is
//! `PROBEWARD_TEST_PG_CONTAINER`, defaulting to the development compose service.

use crate::metrics::scan;
use crate::{R, db, secs, small_tree, t0};
use probeward_model::{Credential, Health};
use probeward_store::metrics::MetricsStore;
use probeward_store::testkit::TestDatabase;
use probeward_store::vault::{MasterKey, VaultError};
use probeward_store::{Error, NodeRef};
use std::io::Write;
use std::process::{Command, Stdio};

fn container() -> String {
    std::env::var("PROBEWARD_TEST_PG_CONTAINER")
        .unwrap_or_else(|_| "probeward-dev-postgres-1".into())
}

fn pg_user() -> String {
    std::env::var("PROBEWARD_TEST_PG_USER").unwrap_or_else(|_| "probeward".into())
}

fn dump(db: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let out = Command::new("docker")
        .args([
            "exec",
            &container(),
            "pg_dump",
            "-U",
            &pg_user(),
            "-Fc",
            "--no-owner",
            db,
        ])
        .output()
        .map_err(|e| format!("cannot run docker (needed for the backup test): {e}"))?;
    if !out.status.success() {
        return Err(format!("pg_dump failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(out.stdout)
}

fn restore(db: &str, archive: &[u8]) -> R {
    let mut child = Command::new("docker")
        .args([
            "exec",
            "-i",
            &container(),
            "pg_restore",
            "-U",
            &pg_user(),
            "--no-owner",
            "--exit-on-error",
            "-d",
            db,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(archive)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(format!(
            "pg_restore failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

#[tokio::test]
async fn dump_and_restore_keeps_tree_history_and_credentials() -> R {
    let source = db().await;
    let store = source.store();
    let s = small_tree(store).await;
    let dir = tempfile::tempdir()?;
    let key_path = dir.path().join("vault.key");
    let vault = store.open_vault(&key_path, t0()).await?;
    let creds = [
        Credential::SnmpV2c {
            community: "restore-me".into(),
        },
        Credential::SshPassword {
            username: "u".into(),
            password: "p@ss".into(),
        },
        Credential::Secret {
            value: "https://hooks.example/x".into(),
        },
    ];
    let mut ids = Vec::new();
    for (i, c) in creds.iter().enumerate() {
        ids.push(vault.create(&format!("c{i}"), c, t0()).await?.id);
    }
    let m = store.metrics();
    let scans: Vec<_> = (0..48)
        .map(|i| scan(s.ping, t0() - secs(3600 * i), &[("rtt_ms", i as f64)]))
        .collect();
    m.insert(t0(), &scans).await?;
    store
        .incidents()
        .open(&crate::incident(s.ping, t0()))
        .await?;
    let tree_before = store.tree().load().await?;
    let raw_before = m
        .raw(s.ping, t0() - secs(3 * 86400), t0() + secs(1), None)
        .await?;
    drop(vault);

    let archive = dump(source.name())?;
    assert!(archive.len() > 1000);
    let target = TestDatabase::empty().await?;
    restore(target.name(), &archive)?;
    let restored = target.store();
    // Opening runs migrations, as a server start would; nothing is pending.
    restored.migrate().await?;

    let key_copy = dir.path().join("vault-copy.key");
    std::fs::copy(&key_path, &key_copy)?;
    std::fs::set_permissions(
        &key_copy,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;
    let vault = restored.open_vault(&key_copy, t0()).await?;
    for (id, c) in ids.iter().zip(&creds) {
        assert_eq!(&vault.reveal(*id).await?, c);
    }
    let tree_after = restored.tree().load().await?;
    assert_eq!(tree_after, tree_before);
    let path = restored
        .tree()
        .path_to_root(NodeRef::Sensor(s.http))
        .await?;
    assert_eq!(path.len(), 4);
    let m2 = restored.metrics();
    let raw_after = m2
        .raw(s.ping, t0() - secs(3 * 86400), t0() + secs(1), None)
        .await?;
    assert_eq!(raw_after, raw_before);
    assert_eq!(raw_after.len(), 48);
    assert!(raw_after.iter().all(|r| r.health == Some(Health::Up)));
    // The restored database keeps working: partitions, retention and inserts.
    m2.insert(t0(), &[scan(s.ping, t0() + secs(60), &[("rtt_ms", 1.0)])])
        .await?;
    assert_eq!(m2.expire(t0(), 1).await?.dropped.len(), 1);
    assert_eq!(
        restored
            .incidents()
            .list_open(probeward_store::Scope::All, None, 10)
            .await?
            .items
            .len(),
        1
    );

    // A different key file is refused loudly.
    let other = dir.path().join("other.key");
    MasterKey::generate().write_new(&other)?;
    match restored.open_vault(&other, t0()).await {
        Err(Error::Vault(VaultError::WrongKey { .. })) => {}
        other => panic!("expected WrongKey, got {other:?}"),
    }
    target.drop_database().await?;
    source.drop_database().await?;
    Ok(())
}
