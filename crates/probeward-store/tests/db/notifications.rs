use crate::{R, db, incident, secs, small_tree, t0};
use probeward_model::{DestinationId, EventId};
use probeward_store::{DeliveryStatus, DestinationKind, NewDestination, NewEvent, Store};
use std::collections::HashSet;
use std::time::Duration;

async fn destination(store: &Store, name: &str) -> DestinationId {
    store
        .destinations()
        .create(&NewDestination {
            id: DestinationId::new(),
            name: name.into(),
            kind: DestinationKind::Webhook,
            config: serde_json::json!({}),
            credential_id: None,
            enabled: true,
        })
        .await
        .expect("destination")
        .id
}

#[tokio::test]
async fn concurrent_claimers_never_take_the_same_delivery() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let inc = store.incidents().open(&incident(s.ping, t0())).await?;
    let dests = [destination(store, "a").await, destination(store, "b").await];
    for i in 0..100 {
        store
            .notifications()
            .enqueue(&NewEvent {
                id: EventId::new(),
                event_type: "incident_opened".into(),
                incident_id: Some(inc.id),
                payload: serde_json::json!({"n": i}),
                created_at: t0() + secs(i),
                destinations: dests.to_vec(),
            })
            .await?;
    }
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let pool = db.new_pool(2).await?;
        tasks.push(tokio::spawn(async move {
            let store = Store::from_pool(pool);
            let mut got = Vec::new();
            loop {
                let batch = store
                    .notifications()
                    .claim_due(t0() + secs(1000), 7, Duration::from_secs(60))
                    .await?;
                if batch.is_empty() {
                    break;
                }
                got.extend(
                    batch
                        .into_iter()
                        .map(|c| (c.event_id, c.destination_id, c.attempt)),
                );
            }
            Ok::<_, probeward_store::Error>(got)
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await??);
    }
    assert_eq!(all.len(), 200);
    let unique: HashSet<_> = all.iter().map(|(e, d, _)| (*e, *d)).collect();
    assert_eq!(unique.len(), 200, "a delivery was claimed twice");
    assert!(all.iter().all(|(_, _, a)| *a == 1));
    // Leased rows are not due again until the lease runs out.
    let n = store.notifications();
    assert!(
        n.claim_due(t0() + secs(1000), 10, Duration::from_secs(60))
            .await?
            .is_empty()
    );
    let again = n
        .claim_due(t0() + secs(1061), 500, Duration::from_secs(60))
        .await?;
    assert_eq!(again.len(), 200);
    assert!(again.iter().all(|c| c.attempt == 2));
    Ok(())
}

#[tokio::test]
async fn failures_retry_then_exhaust_and_show_in_history() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let inc = store.incidents().open(&incident(s.ping, t0())).await?;
    let ok = destination(store, "ok").await;
    let flaky = destination(store, "flaky").await;
    let ev = EventId::new();
    let n = store.notifications();
    n.enqueue(&NewEvent {
        id: ev,
        event_type: "incident_opened".into(),
        incident_id: Some(inc.id),
        payload: serde_json::json!({}),
        created_at: t0(),
        destinations: vec![ok, flaky],
    })
    .await?;
    let lease = Duration::from_secs(30);
    let claimed = n.claim_due(t0(), 10, lease).await?;
    assert_eq!(claimed.len(), 2);
    n.record_delivered(ev, ok, t0() + secs(1)).await?;
    n.record_failure(ev, flaky, t0() + secs(1), "HTTP 502", Some(t0() + secs(60)))
        .await?;
    assert_eq!(n.needing_attention(10).await?.len(), 1);
    assert!(n.claim_due(t0() + secs(59), 10, lease).await?.is_empty());
    let retry = n.claim_due(t0() + secs(60), 10, lease).await?;
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].attempt, 2);
    n.record_failure(ev, flaky, t0() + secs(61), "HTTP 502 again", None)
        .await?;
    assert!(
        n.claim_due(t0() + secs(10_000), 10, lease)
            .await?
            .is_empty()
    );

    let attention = n.needing_attention(10).await?;
    assert_eq!(attention.len(), 1);
    assert_eq!(attention[0].status, DeliveryStatus::Exhausted);
    assert_eq!(attention[0].destination_name, "flaky");
    assert_eq!(attention[0].last_error.as_deref(), Some("HTTP 502 again"));
    let history = n.for_incident(inc.id).await?;
    assert_eq!(history.len(), 2);
    let delivered = history
        .iter()
        .find(|d| d.destination_id == ok)
        .ok_or("ok")?;
    assert_eq!(delivered.status, DeliveryStatus::Delivered);
    assert_eq!(delivered.attempts, 1);
    assert_eq!(n.for_event(ev).await?.len(), 2);
    assert_eq!(n.event(ev).await?.incident_id, Some(inc.id));
    assert_eq!(n.prune_before(t0() + secs(1)).await?, 1);
    assert!(n.for_incident(inc.id).await?.is_empty());
    Ok(())
}

async fn destination_of(
    store: &Store,
    name: &str,
    kind: DestinationKind,
    config: serde_json::Value,
) -> DestinationId {
    store
        .destinations()
        .create(&NewDestination {
            id: DestinationId::new(),
            name: name.into(),
            kind,
            config,
            credential_id: None,
            enabled: true,
        })
        .await
        .expect("destination")
        .id
}

async fn email(store: &Store, name: &str) -> DestinationId {
    destination_of(
        store,
        name,
        DestinationKind::Email,
        serde_json::json!({"to": ["a@b.example"]}),
    )
    .await
}

async fn enqueue_n(
    store: &Store,
    dest: DestinationId,
    n: i64,
    at: probeward_model::Timestamp,
) -> Vec<EventId> {
    let mut ids = Vec::new();
    for i in 0..n {
        let id = EventId::new();
        store
            .notifications()
            .enqueue(&NewEvent {
                id,
                event_type: "opened".into(),
                incident_id: None,
                payload: serde_json::json!({"n": i}),
                created_at: at,
                destinations: vec![dest],
            })
            .await
            .expect("enqueue");
        ids.push(id);
    }
    ids
}

const WAIT: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn a_burst_is_held_for_the_gather_time_then_claimed_as_one_group() -> R {
    let db = db().await;
    let store = db.store();
    let n = store.notifications();
    let mail = email(store, "mail").await;
    let hook = destination(store, "hook").await;
    let mail_events = enqueue_n(store, mail, 8, t0()).await;
    let hook_events = enqueue_n(store, hook, 8, t0()).await;

    // Within the gather time only the webhook deliveries are due, one by one.
    let early = n.claim_batch(t0() + secs(4), 50, LEASE, Some(WAIT)).await?;
    assert_eq!(early.len(), 8);
    assert!(
        early
            .iter()
            .all(|c| c.destination_id == hook && c.group.is_none())
    );
    // The next look at the queue is when the gather time ends.
    assert_eq!(n.next_due_with(Some(WAIT)).await?, Some(t0() + secs(5)));

    let claimed = n.claim_batch(t0() + secs(5), 50, LEASE, Some(WAIT)).await?;
    assert_eq!(claimed.len(), 8, "one group of eight");
    let group = claimed[0].group.expect("grouped");
    assert_eq!(group.size, 8);
    assert!(
        claimed
            .iter()
            .all(|c| c.group == Some(group) && c.attempt == 1)
    );
    let mut got: Vec<EventId> = claimed.iter().map(|c| c.event_id).collect();
    got.sort_by_key(|e| e.0);
    let mut want = mail_events.clone();
    want.sort_by_key(|e| e.0);
    assert_eq!(got, want);
    // Every event keeps its own delivery row, and each says it was grouped.
    for e in &mail_events {
        assert_eq!(n.delivery(*e, mail).await?.group, Some(group));
    }
    for e in &hook_events {
        assert_eq!(n.delivery(*e, hook).await?.group, None);
    }
    Ok(())
}

#[tokio::test]
async fn a_few_deliveries_stay_single_and_zero_never_groups() -> R {
    let db = db().await;
    let store = db.store();
    let n = store.notifications();
    let few = destination_of(
        store,
        "few",
        DestinationKind::Telegram,
        serde_json::json!({"chat_id": "1"}),
    )
    .await;
    let never = destination_of(
        store,
        "never",
        DestinationKind::Discord,
        serde_json::json!({"group_above": 0}),
    )
    .await;
    let three = destination_of(
        store,
        "three",
        DestinationKind::Email,
        serde_json::json!({"to": ["a@b.example"], "group_above": 3}),
    )
    .await;
    enqueue_n(store, few, 5, t0()).await;
    enqueue_n(store, never, 20, t0()).await;
    enqueue_n(store, three, 4, t0()).await;
    let claimed = n
        .claim_batch(t0() + secs(5), 100, LEASE, Some(WAIT))
        .await?;
    let of = |d: DestinationId| {
        claimed
            .iter()
            .filter(|c| c.destination_id == d)
            .collect::<Vec<_>>()
    };
    // Five is not more than the default of five, and 0 never groups.
    assert_eq!(of(few).len(), 5);
    assert!(of(few).iter().all(|c| c.group.is_none()));
    assert_eq!(of(never).len(), 20);
    assert!(of(never).iter().all(|c| c.group.is_none()));
    // Four is more than three.
    assert_eq!(of(three).len(), 4);
    assert!(
        of(three)
            .iter()
            .all(|c| c.group.is_some_and(|g| g.size == 4))
    );
    Ok(())
}

#[tokio::test]
async fn a_group_is_retried_whole_and_an_expired_lease_returns_the_whole_group() -> R {
    let db = db().await;
    let store = db.store();
    let n = store.notifications();
    let mail = email(store, "mail").await;
    let events = enqueue_n(store, mail, 7, t0()).await;
    let first = n.claim_batch(t0() + secs(5), 10, LEASE, Some(WAIT)).await?;
    assert_eq!(first.len(), 7);
    let group = first[0].group.expect("grouped");
    // A worker that dies: after the lease the same seven come back as one, attempt 2.
    assert!(
        n.claim_batch(t0() + secs(64), 10, LEASE, Some(WAIT))
            .await?
            .is_empty()
    );
    let again = n
        .claim_batch(t0() + secs(65), 10, LEASE, Some(WAIT))
        .await?;
    assert_eq!(again.len(), 7);
    assert!(
        again
            .iter()
            .all(|c| c.group == Some(group) && c.attempt == 2)
    );
    // The first worker's late result is discarded; the new owner's counts.
    assert_eq!(n.record_group_delivered(&first, t0() + secs(66)).await?, 0);
    assert_eq!(
        n.record_group_failure(&again, t0() + secs(66), "HTTP 503", Some(t0() + secs(100)))
            .await?,
        7
    );
    for e in &events {
        let d = n.delivery(*e, mail).await?;
        assert_eq!(d.status, DeliveryStatus::Retrying);
        assert_eq!(d.last_error.as_deref(), Some("HTTP 503"));
        assert_eq!(d.group, Some(group));
    }
    // A new delivery that arrives meanwhile does not join the group.
    enqueue_n(store, mail, 1, t0() + secs(70)).await;
    let alone = n
        .claim_batch(t0() + secs(99), 10, LEASE, Some(WAIT))
        .await?;
    assert_eq!(
        alone.len(),
        1,
        "only the new delivery is due, and by itself"
    );
    assert!(alone[0].group.is_none());
    let retry = n
        .claim_batch(t0() + secs(100), 10, LEASE, Some(WAIT))
        .await?;
    assert_eq!(retry.len(), 7);
    assert!(
        retry
            .iter()
            .all(|c| c.group == Some(group) && c.attempt == 3)
    );
    assert_eq!(n.record_group_delivered(&retry, t0() + secs(101)).await?, 7);
    for e in &events {
        assert_eq!(
            n.delivery(*e, mail).await?.status,
            DeliveryStatus::Delivered
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_long_backlog_is_cut_into_bounded_groups_and_the_limit_counts_sends() -> R {
    let db = db().await;
    let store = db.store();
    let n = store.notifications();
    let mail = email(store, "mail").await;
    enqueue_n(store, mail, 502, t0()).await;
    let claimed = n.claim_batch(t0() + secs(5), 5, LEASE, Some(WAIT)).await?;
    let mut groups: Vec<(uuid::Uuid, u32)> = claimed
        .iter()
        .filter_map(|c| c.group.map(|g| (g.id, g.size)))
        .collect();
    groups.sort();
    groups.dedup();
    // 500 in one group; the two left over are not more than the default of five, so each goes
    // alone.
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].1, 500);
    assert_eq!(claimed.len(), 502);
    assert_eq!(claimed.iter().filter(|c| c.group.is_none()).count(), 2);
    Ok(())
}
