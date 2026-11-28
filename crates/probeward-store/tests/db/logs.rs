use crate::{R, db, secs, small_tree, t0};
use probeward_store::{
    Actor, AuditQuery, NewAuditEntry, NewTimelineEntry, Scope, TimelineKind, TimelineQuery,
};

#[tokio::test]
async fn timeline_pages_by_keyset_across_equal_timestamps() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let mut entries = Vec::new();
    for i in 0..50 {
        // Five entries share every timestamp.
        let mut e = NewTimelineEntry::new(
            t0() + secs(i / 5),
            TimelineKind::StateChange,
            format!("e{i}"),
        );
        e.sensor_id = Some(if i % 2 == 0 { s.ping } else { s.http });
        entries.push(e);
    }
    let mut ctl = NewTimelineEntry::new(t0(), TimelineKind::ControlAction, "paused");
    ctl.actor = Actor::System;
    ctl.sensor_id = Some(s.ping);
    entries.push(ctl);
    let ids = store.timeline().append(&entries).await?;
    assert_eq!(ids.len(), 51);

    let mut q = TimelineQuery::new(Scope::Group(s.group), 8);
    q.kinds = Some(vec![TimelineKind::StateChange]);
    let mut seen = Vec::new();
    loop {
        let page = store.timeline().query(&q).await?;
        seen.extend(page.items.iter().map(|e| (e.at, e.id)));
        assert!(
            page.items.iter().all(|e| e.device_id == Some(s.device)),
            "device filled from sensor"
        );
        match page.next {
            Some(c) => q.after = Some(c),
            None => break,
        }
    }
    assert_eq!(seen.len(), 50);
    let mut sorted = seen.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, sorted);
    let ping_only = store
        .timeline()
        .query(&TimelineQuery::new(Scope::Sensor(s.ping), 100))
        .await?;
    assert_eq!(ping_only.items.len(), 26);
    let mut ranged = TimelineQuery::new(Scope::All, 100);
    ranged.from = Some(t0() + secs(2));
    ranged.to = Some(t0() + secs(4));
    assert_eq!(store.timeline().query(&ranged).await?.items.len(), 10);

    // Bounded retention, and history cannot be edited.
    assert_eq!(store.timeline().prune_before(t0() + secs(5)).await?, 26);
    let edit = sqlx::query("UPDATE timeline SET summary = 'x'")
        .execute(store.pool())
        .await;
    assert!(edit.is_err(), "timeline must be append-only");
    Ok(())
}

#[tokio::test]
async fn audit_log_is_append_only_and_pages() -> R {
    let db = db().await;
    let store = db.store();
    let user = probeward_model::UserId::new();
    for i in 0..30 {
        store
            .audit()
            .append(&NewAuditEntry {
                at: t0() + secs(i / 4),
                actor: if i % 3 == 0 {
                    Actor::System
                } else {
                    Actor::User {
                        id: user,
                        name: "alice".into(),
                    }
                },
                action: "update".into(),
                object_type: "sensor".into(),
                object_id: Some(format!("s{}", i % 2)),
                before: Some(serde_json::json!({"n": i})),
                after: Some(serde_json::json!({"n": i + 1})),
                source_ip: Some("198.51.100.7".parse()?),
            })
            .await?;
    }
    // Written inside a caller's transaction, it commits or rolls back with the change.
    let mut tx = store.pool().begin().await?;
    probeward_store::append_audit_with(
        &mut *tx,
        &NewAuditEntry {
            at: t0(),
            actor: Actor::System,
            action: "delete".into(),
            object_type: "group".into(),
            object_id: None,
            before: None,
            after: None,
            source_ip: None,
        },
    )
    .await?;
    tx.rollback().await?;

    let mut q = AuditQuery {
        limit: 7,
        ..AuditQuery::default()
    };
    let mut seen = Vec::new();
    loop {
        let page = store.audit().query(&q).await?;
        seen.extend(page.items.iter().map(|e| (e.at, e.id)));
        match page.next {
            Some(c) => q.after = Some(c),
            None => break,
        }
    }
    assert_eq!(seen.len(), 30);
    let mut sorted = seen.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, sorted);
    let by_user = store
        .audit()
        .query(&AuditQuery {
            actor: Some(user),
            limit: 100,
            ..AuditQuery::default()
        })
        .await?;
    assert_eq!(by_user.items.len(), 20);
    let by_object = store
        .audit()
        .query(&AuditQuery {
            object: Some(("sensor".into(), Some("s1".into()))),
            limit: 100,
            ..AuditQuery::default()
        })
        .await?;
    assert_eq!(by_object.items.len(), 15);
    // Rows cannot be edited. Deleting is left possible on purpose: it is how retention prunes.
    assert!(
        sqlx::query("UPDATE audit_log SET action = 'x'")
            .execute(store.pool())
            .await
            .is_err()
    );
    assert_eq!(store.audit().prune_before(t0() + secs(2)).await?, 8);
    Ok(())
}
