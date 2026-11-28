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
