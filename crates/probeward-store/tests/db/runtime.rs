//! Repository code added for the runtime: lease-checked delivery results, poll state, discovery
//! job options.

use crate::{R, db, secs, small_tree, t0};
use probeward_model::{DestinationId, EventId};
use probeward_store::{
    DeliveryStatus, DestinationKind, DiscoveryJobId, DiscoveryStatus, NewDestination,
    NewDiscoveryJob, NewEvent, Store,
};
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
async fn a_worker_whose_lease_ran_out_cannot_overwrite_the_new_owner() -> R {
    let db = db().await;
    let store = db.store();
    let d = destination(store, "hook").await;
    let n = store.notifications();
    let event = EventId::new();
    n.enqueue(&NewEvent {
        id: event,
        event_type: "test".into(),
        incident_id: None,
        payload: serde_json::json!({}),
        created_at: t0(),
        destinations: vec![d],
    })
    .await?;
    let lease = Duration::from_secs(60);
    let first = n.claim_due(t0(), 10, lease).await?.remove(0);
    // The first worker stalls past its lease; a second one takes the delivery over.
    let second = n.claim_due(t0() + secs(61), 10, lease).await?.remove(0);
    assert_eq!(second.attempt, 2);
    assert!(
        !n.record_claim_delivered(&first, t0() + secs(62)).await?,
        "the stale claim must not count"
    );
    assert!(
        n.record_claim_failure(
            &second,
            t0() + secs(63),
            "connection refused",
            Some(t0() + secs(120))
        )
        .await?
    );
    let row = n.delivery(event, d).await?;
    assert_eq!(row.status, DeliveryStatus::Retrying);
    assert_eq!(row.attempts, 2);
    // Recording the same claim twice does nothing the second time.
    let third = n.claim_due(t0() + secs(120), 10, lease).await?.remove(0);
    assert!(n.record_claim_delivered(&third, t0() + secs(121)).await?);
    assert!(!n.record_claim_delivered(&third, t0() + secs(122)).await?);
    assert_eq!(
        n.delivery(event, d).await?.status,
        DeliveryStatus::Delivered
    );
    assert_eq!(n.next_due().await?, None);
    Ok(())
}

#[tokio::test]
async fn overdue_counts_deliveries_nobody_picked_up() -> R {
    let db = db().await;
    let store = db.store();
    let d = destination(store, "hook").await;
    let n = store.notifications();
    n.enqueue(&NewEvent {
        id: EventId::new(),
        event_type: "opened".into(),
        incident_id: None,
        payload: serde_json::json!({}),
        created_at: t0(),
        destinations: vec![d],
    })
    .await?;
    assert_eq!(n.next_due().await?, Some(t0()));
    let grace = Duration::from_secs(120);
    assert_eq!(n.overdue(t0() + secs(60), grace).await?, 0);
    assert_eq!(n.overdue(t0() + secs(121), grace).await?, 1);
    Ok(())
}

#[tokio::test]
async fn sent_events_are_stored_with_their_final_state() -> R {
    let db = db().await;
    let store = db.store();
    let ok = destination(store, "ok").await;
    let bad = destination(store, "bad").await;
    let event = EventId::new();
    store
        .notifications()
        .record_sent(
            &NewEvent {
                id: event,
                event_type: "test".into(),
                incident_id: None,
                payload: serde_json::json!({"schema_version": 1}),
                created_at: t0(),
                destinations: vec![ok, bad],
            },
            t0(),
            &[(bad, "HTTP 500".into())],
        )
        .await?;
    let n = store.notifications();
    assert_eq!(
        n.delivery(event, ok).await?.status,
        DeliveryStatus::Delivered
    );
    let failed = n.delivery(event, bad).await?;
    assert_eq!(failed.status, DeliveryStatus::Exhausted);
    assert_eq!(failed.last_error.as_deref(), Some("HTTP 500"));
    assert!(
        n.claim_due(t0() + secs(10), 10, Duration::from_secs(5))
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn poll_state_round_trips_and_follows_its_sensor() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let states = store.sensor_poll_states();
    let gone = probeward_model::SensorId::new();
    let n = states
        .put(
            &[
                (
                    s.ping,
                    Some(serde_json::json!({"host_key": "ssh-ed25519 AAAA"})),
                ),
                (s.http, Some(serde_json::json!({"in": 1}))),
                (gone, Some(serde_json::json!({}))),
            ],
            t0(),
        )
        .await?;
    assert_eq!(n, 2, "a missing sensor is skipped");
    assert_eq!(
        states.get(s.ping).await?,
        Some(serde_json::json!({"host_key": "ssh-ed25519 AAAA"}))
    );
    states
        .put(
            &[(s.http, None), (s.ping, Some(serde_json::json!({"v": 2})))],
            t0(),
        )
        .await?;
    let all = states.all().await?;
    assert_eq!(all, vec![(s.ping, serde_json::json!({"v": 2}))]);
    assert!(states.clear(s.ping).await?);
    assert!(!states.clear(s.ping).await?);
    states
        .put(&[(s.http, Some(serde_json::json!({"in": 1})))], t0())
        .await?;
    store
        .tree()
        .delete(
            probeward_store::NodeRef::Sensor(s.http),
            store.tree().sensor(s.http).await?.version,
        )
        .await?;
    assert!(states.all().await?.is_empty(), "state goes with its sensor");
    Ok(())
}

#[tokio::test]
async fn discovery_jobs_keep_their_destination_and_options() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let d = destination(store, "ops").await;
    let disc = store.discovery();
    let job = disc
        .create_job_with(
            &NewDiscoveryJob {
                id: DiscoveryJobId::new(),
                probe_id: s.probe,
                target_group_id: Some(s.group),
                ranges: vec!["127.0.0.1".into()],
                credential_ids: vec![],
                created_by: None,
                created_at: t0(),
            },
            Some(d),
            &serde_json::json!({"snmp_port": 1161}),
        )
        .await?;
    assert_eq!(job.notify_destination_id, Some(d));
    assert_eq!(job.options["snmp_port"], 1161);
    let queued = disc.jobs_with_status(DiscoveryStatus::Queued).await?;
    assert_eq!(queued.len(), 1);
    disc.start(job.id, t0(), 1).await?;
    disc.finish(job.id, t0() + secs(5), DiscoveryStatus::Finished, None)
        .await?;
    assert_eq!(disc.prune_ended_before(t0()).await?, 0);
    assert_eq!(disc.prune_ended_before(t0() + secs(6)).await?, 1);
    Ok(())
}
