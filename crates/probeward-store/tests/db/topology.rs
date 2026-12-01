use crate::{R, Small, db, secs, small_tree, t0};
use probeward_store::{
    Error, KEEP_PER_SCOPE, NewTopologyScan, NodeRef, TopologyScanId, TopologyStatus,
};
use serde_json::json;

fn new_scan(s: &Small, n: i64) -> NewTopologyScan {
    NewTopologyScan {
        id: TopologyScanId::new(),
        probe_id: s.probe,
        group_id: Some(s.group),
        root_device_id: None,
        created_by: None,
        created_at: t0() + secs(n),
    }
}

#[tokio::test]
async fn a_scan_runs_through_its_states_and_keeps_its_result() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let repo = store.topology_scans();
    let scan = repo.create(&new_scan(&s, 0)).await?;
    assert_eq!(scan.status, TopologyStatus::Queued);
    assert!(scan.result.is_none());
    repo.start(scan.id, t0() + secs(1), 3).await?;
    assert!(matches!(
        repo.start(scan.id, t0() + secs(1), 3).await,
        Err(Error::Conflict(_))
    ));
    repo.progress(scan.id, 2).await?;
    let result = json!({"proposals": [], "not_read": []});
    repo.finish(
        scan.id,
        t0() + secs(2),
        TopologyStatus::Finished,
        None,
        Some(&result),
    )
    .await?;
    let done = repo.get(scan.id).await?;
    assert_eq!(done.status, TopologyStatus::Finished);
    assert_eq!((done.devices_total, done.devices_read), (3, 2));
    assert_eq!(done.result, Some(result));
    assert!(matches!(
        repo.finish(scan.id, t0(), TopologyStatus::Failed, Some("late"), None)
            .await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        repo.finish(scan.id, t0(), TopologyStatus::Running, None, None)
            .await,
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[tokio::test]
async fn only_the_latest_scans_of_a_scope_are_kept() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let repo = store.topology_scans();
    let mut last = None;
    for n in 0..(KEEP_PER_SCOPE + 3) {
        let scan = repo.create(&new_scan(&s, n)).await?;
        repo.finish(
            scan.id,
            t0() + secs(n),
            TopologyStatus::Finished,
            None,
            Some(&json!({})),
        )
        .await?;
        last = Some(scan.id);
    }
    // A scan of the whole probe is another scope and is untouched.
    let other = repo
        .create(&NewTopologyScan {
            group_id: None,
            ..new_scan(&s, 100)
        })
        .await?;
    repo.finish(
        other.id,
        t0() + secs(100),
        TopologyStatus::Failed,
        Some("x"),
        None,
    )
    .await?;
    let kept = repo.for_scope(s.probe, Some(s.group), 50).await?;
    assert_eq!(kept.len() as i64, KEEP_PER_SCOPE);
    assert_eq!(Some(kept[0].id), last);
    assert_eq!(repo.for_scope(s.probe, None, 50).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_running_scan_is_never_pruned_and_deleting_the_group_removes_its_scans() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let repo = store.topology_scans();
    let running = repo.create(&new_scan(&s, 0)).await?;
    repo.start(running.id, t0(), 1).await?;
    for n in 1..=(KEEP_PER_SCOPE + 2) {
        let scan = repo.create(&new_scan(&s, n)).await?;
        repo.finish(
            scan.id,
            t0() + secs(n),
            TopologyStatus::Finished,
            None,
            Some(&json!({})),
        )
        .await?;
    }
    assert_eq!(repo.get(running.id).await?.status, TopologyStatus::Running);
    assert_eq!(repo.active_count().await?, 1);
    let version = store.tree().group(s.group).await?.version;
    store
        .tree()
        .delete(NodeRef::Group(s.group), version)
        .await?;
    assert!(repo.for_scope(s.probe, Some(s.group), 50).await?.is_empty());
    Ok(())
}
