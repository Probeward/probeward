use crate::{R, db, secs, small_tree, t0};
use probeward_model::{ChannelKey, ChannelValue, Freshness, Health, SensorId};
use probeward_store::{Error, SensorStatus};

#[tokio::test]
async fn snapshot_save_is_compare_and_swap() -> R {
    let db = db().await;
    let snaps = db.store().engine_snapshots();
    assert!(snaps.load().await?.is_none());
    let r1 = snaps.save(b"state-1", 1, 7, t0(), Some(None)).await?;
    assert_eq!(r1, 1);
    // A second writer that thinks there is no snapshot yet loses.
    assert!(matches!(
        snaps.save(b"x", 1, 7, t0(), Some(None)).await,
        Err(Error::Conflict(_))
    ));
    let r2 = snaps
        .save(b"state-2", 1, 8, t0() + secs(5), Some(Some(r1)))
        .await?;
    assert_eq!(r2, 2);
    assert!(matches!(
        snaps.save(b"x", 1, 8, t0(), Some(Some(r1))).await,
        Err(Error::Conflict(_))
    ));
    let s = snaps.load().await?.ok_or("snapshot")?;
    assert_eq!(
        (s.revision, s.config_revision, s.data.as_slice()),
        (2, 8, &b"state-2"[..])
    );
    // Unconditional save.
    assert_eq!(snaps.save(b"state-3", 2, 9, t0(), None).await?, 3);
    Ok(())
}

#[tokio::test]
async fn sensor_status_batch_upsert() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let st = store.sensor_statuses();
    let mut a = SensorStatus::unknown(s.ping, "starting", t0());
    let b = SensorStatus::unknown(s.http, "starting", t0());
    let gone = SensorStatus::unknown(SensorId::new(), "deleted meanwhile", t0());
    assert_eq!(st.upsert(&[a.clone(), b.clone(), gone]).await?, 2);
    assert_eq!(st.get(s.ping).await?, Some(a.clone()));

    a.health = Some(Health::Down);
    a.freshness = Freshness::Fresh;
    a.freshness_reason = None;
    a.consecutive_failures = 3;
    a.last_values = vec![ChannelValue {
        key: ChannelKey::new("rtt_ms"),
        value: None,
    }];
    a.last_poll_at = Some(t0() + secs(30));
    a.missed_intervals = 2;
    a.updated_at = t0() + secs(30);
    assert_eq!(st.upsert(std::slice::from_ref(&a)).await?, 1);
    assert_eq!(st.get(s.ping).await?, Some(a));
    assert_eq!(st.for_device(s.device).await?.len(), 2);
    assert_eq!(st.all().await?.len(), 2);
    // Deleting the sensor removes its status.
    store
        .tree()
        .delete(probeward_store::NodeRef::Sensor(s.http), 1)
        .await?;
    assert!(st.get(s.http).await?.is_none());
    Ok(())
}
