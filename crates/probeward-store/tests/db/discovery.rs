use crate::{R, db, secs, small_tree, t0};
use probeward_store::{DiscoveryJobId, DiscoveryStatus, Error, NewDiscoveryJob};

#[tokio::test]
async fn discovery_job_lifecycle_and_results() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let disc = store.discovery();
    let job = disc
        .create_job(&NewDiscoveryJob {
            id: DiscoveryJobId::new(),
            probe_id: s.probe,
            target_group_id: Some(s.group),
            ranges: vec!["192.0.2.0/29".into()],
            credential_ids: vec![],
            created_by: None,
            created_at: t0(),
        })
        .await?;
    assert_eq!(job.status, DiscoveryStatus::Queued);
    disc.start(job.id, t0() + secs(1), 6).await?;
    assert!(matches!(
        disc.start(job.id, t0(), 6).await,
        Err(Error::Conflict(_))
    ));
    for i in 1..=6u8 {
        let addr = std::net::IpAddr::from([192, 0, 2, i]);
        let responded = i % 2 == 0;
        disc.record_result(
            job.id,
            addr,
            responded,
            &serde_json::json!({"sys_descr": format!("host {i}")}),
            &serde_json::json!({"sensors": ["ping"]}),
            t0() + secs(2),
        )
        .await?;
    }
    // Re-recording an address replaces it.
    disc.record_result(
        job.id,
        "192.0.2.1".parse()?,
        true,
        &serde_json::json!({}),
        &serde_json::json!({}),
        t0() + secs(3),
    )
    .await?;
    disc.progress(job.id, 6, 4).await?;
    let responded = disc.results(job.id, true).await?;
    assert_eq!(responded.len(), 4);
    assert_eq!(responded[0].address.to_string(), "192.0.2.1");
    assert_eq!(disc.results(job.id, false).await?.len(), 6);

    disc.mark_applied(
        job.id,
        "192.0.2.2".parse()?,
        &serde_json::json!({"sensors": ["ping"]}),
        Some(s.device),
        1,
        3,
        t0() + secs(4),
    )
    .await?;
    let missing = disc
        .mark_applied(
            job.id,
            "192.0.2.200".parse()?,
            &serde_json::json!({}),
            None,
            1,
            1,
            t0(),
        )
        .await;
    assert!(matches!(missing, Err(Error::NotFound { .. })));
    disc.finish(job.id, t0() + secs(5), DiscoveryStatus::Finished, None)
        .await?;
    assert!(matches!(
        disc.finish(job.id, t0(), DiscoveryStatus::Cancelled, None)
            .await,
        Err(Error::Conflict(_))
    ));
    let j = disc.job(job.id).await?;
    assert_eq!(j.status, DiscoveryStatus::Finished);
    assert_eq!((j.devices_created, j.sensors_created), (1, 3));
    assert_eq!((j.addresses_scanned, j.addresses_responded), (6, 4));
    assert_eq!(disc.recent_jobs(5).await?.len(), 1);
    Ok(())
}
