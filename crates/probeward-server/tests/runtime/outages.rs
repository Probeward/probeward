//! A notification receiver that is down, and a database that goes away.

use crate::harness::{Answer, Behave, Rt};
use axum::http::StatusCode;
use probeward_model::FailureKind;
use probeward_server::notify::worker::DeliveryConfig;
use serde_json::json;
use std::time::Duration;

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

#[tokio::test]
async fn a_receiver_that_is_down_is_retried_with_one_event_id_and_stays_visible_when_exhausted() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/SECRET-down").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    let other = t.sensor(&d, "ping", "Ping", json!({})).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.transport.answer(
        "ops",
        Answer::Fail {
            permanent: false,
            retry_after: None,
        },
    );
    t.start_with(|mut o| {
        o.delivery = DeliveryConfig {
            max_attempts: 3,
            base_backoff: Duration::from_secs(10),
            idle_poll: Duration::from_secs(5),
            ..DeliveryConfig::default()
        };
        o
    })
    .await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the first attempt", || async { !tr.sent().is_empty() })
        .await;
    // Back-off: 10 s then 20 s, each within ±20 %.
    t.advance(60).await;
    t.until("three attempts", || async { tr.sent().len() >= 3 })
        .await;
    t.advance(120).await;
    let sent = tr.sent();
    assert_eq!(sent.len(), 3, "bounded attempts: {sent:?}");
    assert!(sent.iter().all(|x| x.event_id == sent[0].event_id));
    assert_eq!(
        sent.iter().map(|x| x.attempt).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    // Exhausted, and visible as such.
    let r = t.admin.get("/api/v1/deliveries/attention").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let items = r.json.as_array().cloned().unwrap_or_default();
    assert_eq!(items.len(), 1, "{}", r.text);
    assert_eq!(items[0]["status"], "exhausted");
    assert_eq!(items[0]["attempts"], 3);
    assert_eq!(items[0]["event_id"], sent[0].event_id.as_str());
    assert!(!r.text.contains("SECRET-down"));
    let h = t.runtime().control().health();
    assert_eq!(h.delivery.as_ref().map(|d| d.exhausted), Some(1));

    // Delivery trouble is not sensor trouble.
    assert_eq!(t.status(&other).await["freshness"], "fresh");
    assert_eq!(t.status(&s).await["freshness"], "collection_failure");
    assert_eq!(t.open_incidents().await.len(), 1);
    let tl = t.timeline().await;
    let deliveries: Vec<_> = tl.iter().filter(|e| e["kind"] == "delivery").collect();
    assert!(deliveries.len() >= 3, "each status change: {deliveries:?}");
    assert!(!format!("{tl:?}").contains("SECRET-down"));

    // The receiver comes back: the recovery still goes out.
    t.transport.answer("ops", Answer::Ok);
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(1.0));
    t.advance(70).await;
    t.until("the recovery", || async {
        !tr.of_type("recovered").is_empty()
    })
    .await;
    t.finish().await;
}

#[tokio::test]
async fn a_permanent_refusal_is_not_retried() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/SECRET-gone").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.transport.answer(
        "ops",
        Answer::Fail {
            permanent: true,
            retry_after: None,
        },
    );
    t.start().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the attempt", || async { !tr.sent().is_empty() })
        .await;
    t.advance(600).await;
    assert_eq!(tr.sent().len(), 1);
    let r = t.admin.get("/api/v1/deliveries/attention").await;
    assert_eq!(r.json[0]["status"], "exhausted", "{}", r.text);
    t.finish().await;
}

/// Turn the scratch database away: existing sessions are cut and new ones refused.
pub async fn database_down(t: &Rt, down: bool) {
    let admin = sqlx::PgPool::connect(&probeward_store::testkit::server_url())
        .await
        .expect("admin connection");
    let name = t.app.db.name().to_owned();
    sqlx::query(&format!(
        "ALTER DATABASE \"{name}\" WITH ALLOW_CONNECTIONS {}",
        if down { "false" } else { "true" }
    ))
    .execute(&admin)
    .await
    .expect("alter database");
    if down {
        sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1")
            .bind(&name)
            .execute(&admin)
            .await
            .expect("terminate");
    }
    admin.close().await;
}

#[tokio::test]
async fn a_database_outage_loses_no_incident_or_notification() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/SECRET-db").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.start().await;
    t.advance(70).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");

    database_down(&t, true).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    let polls = t.script.polls_of("192.0.2.10", "tcp_port");
    // The loop keeps polling and deciding; the writes wait. No sync here: the journal is
    // retrying and a barrier would wait for the database.
    for _ in 0..150 {
        t.app.clock.advance(chrono::TimeDelta::seconds(1));
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        t.script.polls_of("192.0.2.10", "tcp_port") >= polls + 2,
        "the loop does not stall while the database is away"
    );
    let h = t.runtime().control().health();
    let e = h.engine.expect("engine health");
    assert!(e.loop_alive);
    assert!(
        e.journal_pending > 0 || e.last_write_error.is_some(),
        "{e:?}"
    );
    assert!(t.transport.sent().is_empty(), "nothing can be stored yet");

    database_down(&t, false).await;
    let tr = t.transport.clone();
    t.until("the page after the outage", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    t.advance(30).await;
    let open = t.open_incidents().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(tr.of_type("opened").len(), 1);
    let e = t.runtime().control().health().engine.expect("engine");
    assert_eq!(e.journal_skipped, 0, "{e:?}");
    assert!(e.last_write_error.is_none(), "{e:?}");

    t.script.set("192.0.2.10", "tcp_port", Behave::Up(1.0));
    t.advance(70).await;
    t.until("the recovery", || async {
        tr.of_type("recovered").len() == 1
    })
    .await;
    assert!(t.open_incidents().await.is_empty());
    t.finish().await;
}

/// Our own database going away is not the targets going away: credentialed sensors keep
/// polling with the credential they have, and no incident is raised for them.
#[tokio::test]
async fn credentialed_sensors_keep_polling_through_a_long_database_outage() {
    let mut t = Rt::new().await;
    let g = t.group("Linux").await;
    let hook = t.webhook("ops", "https://hooks.example/SECRET-vault").await;
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "probe login", "credential": {"kind": "ssh_password", "username": "probe", "password": "PW-SECRET-77"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let cred = r.json["id"].as_str().expect("id").to_owned();
    t.settings(
        "group",
        &g,
        json!({"ssh_credential": cred, "interval_secs": 10, "notify": [{"destination": hook}]}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db1", "192.0.2.30")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.script.set("192.0.2.30", "ssh_load", Behave::Up(0.4));
    t.start().await;
    t.advance(45).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");

    let mut events = t.app.state.events.subscribe();
    database_down(&t, true).await;
    let polls = t.script.polls_of("192.0.2.30", "ssh_load");
    // Five times the credential cache's lifetime on the injected clock. No sync: the journal
    // waits for the database.
    t.advance_unsynced(300).await;
    let during = t.script.polls_of("192.0.2.30", "ssh_load") - polls;
    assert!(during >= 20, "polls went on during the outage: {during}");
    let kinds = t.script.credentials_seen();
    assert!(
        kinds[kinds.len() - during..]
            .iter()
            .all(|k| k.as_deref() == Some("ssh_password")),
        "every poll during the outage got the credential: {kinds:?}"
    );
    // Status events are published on change only: a failure would show here.
    while let Ok(ev) = events.try_recv() {
        let v = serde_json::to_value(&ev).expect("event");
        assert!(
            !v.to_string().contains("collection_failure"),
            "a sensor failed because our database was away: {v}"
        );
    }

    database_down(&t, false).await;
    t.advance(20).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "fresh", "{st}");
    assert_eq!(st["consecutive_failures"], 0, "{st}");
    assert!(t.open_incidents().await.is_empty());
    assert!(t.transport.sent().is_empty(), "{:?}", t.transport.sent());
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sensor_status WHERE freshness = 'collection_failure'",
    )
    .fetch_one(t.app.state.store.pool())
    .await
    .expect("count");
    assert_eq!(failed, 0);

    // The vault answers again, so an edit made now reaches the sensor within the cache's
    // lifetime (plus one poll interval).
    let r = t
        .admin
        .patch(
            &format!("/api/v1/credentials/{cred}"),
            json!({"credential": {"kind": "secret", "value": "TOKEN-SECRET-78"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(72).await;
    let st = t.status(&s).await;
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.contains("is a secret credential")),
        "{st}"
    );
    t.finish().await;
}
