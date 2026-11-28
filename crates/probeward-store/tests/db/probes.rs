use crate::{R, db, secs, t0};
use probeward_store::vault::{MasterKey, ProbeCa};
use probeward_store::{Error, IssuedCert, NewDevice, ParentRef, ProbeStatus};
use zeroize::Zeroizing;

fn cert(fp: &str) -> IssuedCert {
    IssuedCert {
        fingerprint: fp.into(),
        serial: "01ab".into(),
        not_after: t0() + secs(86_400 * 3650),
    }
}

#[tokio::test]
async fn a_pairing_token_works_once_and_only_before_it_expires() -> R {
    let db = db().await;
    let store = db.store();
    let p = store.probes().create("Branch office", t0()).await?;
    assert!(!p.is_local);
    let probes = store.probes();
    let row = probes.get(p.id).await?.expect("remote row");
    assert!(row.auto_update);
    assert!(row.paired_at.is_none());

    probes
        .issue_token(p.id, b"hash-1", t0(), t0() + secs(3600), None)
        .await?;
    // A second token replaces the first while it is unused.
    probes
        .issue_token(p.id, b"hash-2", t0(), t0() + secs(3600), None)
        .await?;
    assert_eq!(probes.token_probe(b"hash-1", t0()).await?, None);
    assert_eq!(probes.token_probe(b"hash-2", t0()).await?, Some(p.id));
    assert_eq!(
        probes.token_probe(b"hash-2", t0() + secs(3601)).await?,
        None,
        "expired"
    );
    let late = probes
        .pair(b"hash-2", p.id, &cert("aa"), t0() + secs(3601))
        .await;
    assert!(matches!(late, Err(Error::Invalid(_))), "{late:?}");

    probes.pair(b"hash-2", p.id, &cert("aa"), t0()).await?;
    let again = probes.pair(b"hash-2", p.id, &cert("bb"), t0()).await;
    assert!(
        matches!(again, Err(Error::Invalid(_))),
        "single use: {again:?}"
    );
    let row = probes.get(p.id).await?.expect("row");
    assert_eq!(row.cert_fingerprint.as_deref(), Some("aa"));
    assert_eq!(row.paired_at, Some(t0()));
    assert_eq!(probes.trusted().await?, vec![(p.id, "aa".to_owned())]);
    // Only the hash was stored.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM probe_pairing_tokens")
        .fetch_all(db.pool())
        .await?;
    assert_eq!(stored, vec![b"hash-2".to_vec()]);
    Ok(())
}

#[tokio::test]
async fn revocation_removes_trust_and_pairing_again_restores_it() -> R {
    let db = db().await;
    let store = db.store();
    let p = store.probes().create("Branch", t0()).await?;
    let probes = store.probes();
    probes
        .issue_token(p.id, b"t1", t0(), t0() + secs(600), None)
        .await?;
    probes.pair(b"t1", p.id, &cert("aa"), t0()).await?;
    probes.revoke(p.id, None, t0() + secs(10)).await?;
    assert!(probes.trusted().await?.is_empty());
    let row = probes.get(p.id).await?.expect("row");
    assert_eq!(row.revoked_at, Some(t0() + secs(10)));
    assert!(row.status.refusal.is_some());
    assert!(matches!(
        probes.revoke(p.id, None, t0()).await,
        Err(Error::Conflict(_))
    ));

    probes
        .issue_token(p.id, b"t2", t0() + secs(20), t0() + secs(600), None)
        .await?;
    probes
        .pair(b"t2", p.id, &cert("cc"), t0() + secs(30))
        .await?;
    assert_eq!(probes.trusted().await?, vec![(p.id, "cc".to_owned())]);
    assert!(probes.get(p.id).await?.expect("row").revoked_at.is_none());
    Ok(())
}

#[tokio::test]
async fn the_local_probe_has_no_pairing_and_cannot_be_deleted() -> R {
    let db = db().await;
    let store = db.store();
    let local = store.tree().ensure_local_probe("Local probe").await?;
    let probes = store.probes();
    assert!(probes.get(local.id).await?.is_none());
    assert!(matches!(
        probes.issue_token(local.id, b"x", t0(), t0(), None).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        probes.delete(local.id).await,
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_probe_with_devices_is_not_deleted_until_they_are_moved() -> R {
    let db = db().await;
    let store = db.store();
    let local = store.tree().ensure_local_probe("Local probe").await?;
    let p = store.probes().create("Branch", t0()).await?;
    let d = store
        .tree()
        .create_device(&NewDevice::new(
            ParentRef::Probe(p.id),
            "router",
            "192.0.2.1".parse()?,
        ))
        .await?;
    let r = store.probes().delete(p.id).await;
    assert!(matches!(r, Err(Error::Conflict(_))), "{r:?}");
    let d = store.tree().device(d.id).await?;
    store
        .tree()
        .move_device(d.id, d.version, ParentRef::Probe(local.id))
        .await?;
    store.probes().delete(p.id).await?;
    assert!(store.probes().get(p.id).await?.is_none());
    assert_eq!(store.tree().device(d.id).await?.probe_id, local.id);
    Ok(())
}

#[tokio::test]
async fn status_round_trips_without_bumping_the_configuration_revision() -> R {
    let db = db().await;
    let store = db.store();
    let p = store.probes().create("Branch", t0()).await?;
    let rev = store.tree().revision().await?;
    let s = ProbeStatus {
        connected: true,
        connected_since: Some(t0()),
        last_seen: Some(t0() + secs(5)),
        probe_version: Some("0.1.0".into()),
        protocol_version: Some(1),
        target: Some("x86_64-unknown-linux-musl".into()),
        clock_offset_ms: Some(-250),
        buffered_samples: 3,
        lost_samples: 7,
        lost_from: Some(t0() - secs(100)),
        lost_until: Some(t0() - secs(40)),
        ..ProbeStatus::default()
    };
    store.probes().save_status(p.id, &s, t0() + secs(5)).await?;
    assert_eq!(store.probes().get(p.id).await?.expect("row").status, s);
    assert_eq!(store.tree().revision().await?, rev);
    Ok(())
}

#[tokio::test]
async fn the_probe_ca_key_is_sealed_by_the_vault_and_survives_key_rotation() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.key");
    let mut vault = db.store().open_vault(&path, t0()).await?;
    let made = vault
        .probe_ca(t0(), || {
            Ok(ProbeCa {
                cert_der: b"certificate".to_vec(),
                key_der: Zeroizing::new(b"PRIVATE-CA-KEY-0042".to_vec()),
            })
        })
        .await?;
    assert_eq!(made.cert_der, b"certificate");
    // Second call loads, never makes a new one.
    let again = vault
        .probe_ca(t0(), || Err("must not be called".into()))
        .await?;
    assert_eq!(&*again.key_der, b"PRIVATE-CA-KEY-0042");
    let raw: Vec<u8> = sqlx::query_scalar("SELECT ciphertext FROM probe_ca")
        .fetch_one(db.pool())
        .await?;
    assert!(
        !raw.windows(b"PRIVATE-CA-KEY".len())
            .any(|w| w == b"PRIVATE-CA-KEY"),
        "stored in the clear"
    );
    assert!(!format!("{again:?}").contains("PRIVATE"));

    let new_path = dir.path().join("new.key");
    let key = MasterKey::generate();
    key.write_new(&new_path)?;
    let report = vault.rotate_master_key(key, t0()).await?;
    assert_eq!(report.probe_ca_rewrapped, 1);
    let reopened = db.store().open_vault(&new_path, t0()).await?;
    let ca = reopened
        .probe_ca(t0(), || Err("must not be called".into()))
        .await?;
    assert_eq!(&*ca.key_der, b"PRIVATE-CA-KEY-0042");
    Ok(())
}
