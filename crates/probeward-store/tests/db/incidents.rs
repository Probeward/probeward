use crate::{R, db, incident, secs, small_tree, t0};
use probeward_model::UserId;
use probeward_store::{
    Error, IncidentSubject, NewDevice, NewSensor, NewUser, ParentRef, Role, Scope,
};

#[tokio::test]
async fn one_open_incident_per_sensor_with_ack_and_close() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let inc = store.incidents();
    let a = inc.open(&incident(s.ping, t0())).await?;
    assert_eq!(a.device_id, Some(s.device));
    assert_eq!(a.probe_id, s.probe);
    let dup = inc.open(&incident(s.ping, t0() + secs(5))).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");
    assert_eq!(
        inc.open_for(IncidentSubject::Sensor(s.ping))
            .await?
            .map(|i| i.id),
        Some(a.id)
    );

    let user = store
        .users()
        .create(&NewUser {
            id: UserId::new(),
            username: "op".into(),
            display_name: None,
            password_hash: "x".into(),
            role: Some(Role::Operator),
        })
        .await?;
    let acked = inc
        .acknowledge(a.id, user.id, Some("looking"), t0() + secs(10))
        .await?;
    assert_eq!(acked.acknowledged_by, Some(user.id));
    // No display name: the username stands in.
    assert_eq!(acked.acknowledged_by_name.as_deref(), Some("op"));
    assert_eq!(
        inc.get(a.id).await?.acknowledged_by_name.as_deref(),
        Some("op")
    );
    assert_eq!(acked.ack_note.as_deref(), Some("looking"));
    let upd = inc
        .update_facts(
            a.id,
            "warning",
            "Ping slow",
            &serde_json::json!({"rtt_ms": 900}),
        )
        .await?;
    assert_eq!(upd.severity, "warning");
    let closed = inc.close(a.id, t0() + secs(20)).await?;
    assert!(!closed.is_open());
    assert!(matches!(
        inc.close(a.id, t0() + secs(30)).await,
        Err(Error::Conflict(_))
    ));
    // After closing, a new one may open.
    inc.open(&incident(s.ping, t0() + secs(40))).await?;
    assert_eq!(inc.history_for_sensor(s.ping, 10).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn alarm_lists_page_by_keyset_and_filter_by_subtree() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let tree = store.tree();
    let other = tree
        .create_device(&NewDevice::new(
            ParentRef::Probe(s.probe),
            "edge",
            "192.0.2.1".parse()?,
        ))
        .await?;
    let mut in_group = Vec::new();
    let mut outside = Vec::new();
    // 25 sensors in the group's device, 5 outside; several opened at the same instant.
    for i in 0..30 {
        let dev = if i < 25 { s.device } else { other.id };
        let sensor = tree
            .create_sensor(&NewSensor::new(dev, "ping", format!("p{i}")))
            .await?;
        let at = t0() + secs(i / 3);
        let id = store.incidents().open(&incident(sensor.id, at)).await?.id;
        if i < 25 {
            in_group.push(id)
        } else {
            outside.push(id)
        }
    }
    let inc = store.incidents();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = inc.list_open(Scope::Group(s.group), after, 7).await?;
        assert!(page.items.len() <= 7);
        seen.extend(page.items.iter().map(|i| (i.opened_at, i.id)));
        match page.next {
            Some(c) => after = Some(c),
            None => break,
        }
    }
    assert_eq!(seen.len(), 25);
    let mut sorted = seen.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, sorted, "newest first, without gaps or repeats");
    let all = inc.list_open(Scope::All, None, 100).await?;
    assert_eq!(all.items.len(), 30);
    assert_eq!(
        inc.list_open(Scope::Device(other.id), None, 100)
            .await?
            .items
            .len(),
        5
    );
    assert_eq!(
        inc.list_open(Scope::Probe(s.probe), None, 100)
            .await?
            .items
            .len(),
        30
    );

    // Recently closed, most recent first.
    for (n, id) in in_group.iter().take(12).enumerate() {
        inc.close(*id, t0() + secs(100 + n as i64)).await?;
    }
    let p1 = inc.list_closed(Scope::Group(s.group), None, 10).await?;
    assert_eq!(p1.items.len(), 10);
    assert_eq!(p1.items[0].id, in_group[11]);
    let p2 = inc.list_closed(Scope::Group(s.group), p1.next, 10).await?;
    assert_eq!(p2.items.len(), 2);
    assert!(p2.next.is_none());
    assert_eq!(
        inc.list_open(Scope::Group(s.group), None, 100)
            .await?
            .items
            .len(),
        13
    );
    let _ = outside;
    Ok(())
}
