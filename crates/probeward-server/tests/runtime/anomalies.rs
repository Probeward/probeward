//! An anomaly is shown and never paged: with a destination that opts in to warnings, a channel
//! far outside its usual range sends nothing, opens no incident and writes no delivery, while
//! the API, the sensor's status and the timeline show it.

use crate::harness::{Behave, Rt};
use probeward_engine::Input;
use probeward_model::{BandState, BaselineMode, ChannelKey, SensorId};
use serde_json::{Value, json};

async fn feed_band(t: &Rt, sensor: &str) {
    let id: uuid::Uuid = sensor.parse().expect("sensor id");
    t.runtime()
        .feed(Input::Bands {
            slot_start: t.app.clock.now(),
            bands: vec![(
                SensorId(id),
                ChannelKey::new("response_time"),
                BandState::Band {
                    mode: BaselineMode::Weekly,
                    lower: 0.0,
                    usual: 0.5,
                    upper: 1.0,
                },
            )],
        })
        .await
        .expect("bands accepted");
}

async fn anomalies(t: &mut Rt) -> Vec<Value> {
    let r = t.admin.get("/api/v1/anomalies").await;
    assert!(r.status.is_success(), "{}", r.text);
    r.json["devices"].as_array().cloned().unwrap_or_default()
}

use probeward_server::clock::Clock;

#[tokio::test]
async fn an_anomaly_is_shown_but_never_pages_even_a_destination_that_wants_warnings() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-1")
        .await;
    t.settings(
        "group",
        &g,
        json!({"notify": [{"destination": hook, "on_warning": true}]}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    let v = t.version("sensor", &s).await;
    let r = t
        .admin
        .patch(
            &format!("/api/v1/sensors/{s}"),
            json!({"version": v, "channel_anomaly": {"response_time":
                {"direction": "both", "persist_n": 3, "persist_m": 5}}}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(0.5));
    t.start().await;
    t.caught_up().await;
    feed_band(&t, &s).await;

    // In range: nothing.
    t.advance(130).await;
    assert!(anomalies(&mut t).await.is_empty());

    // Far above the band for several polls.
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(40.0));
    t.advance(250).await;
    let devices = anomalies(&mut t).await;
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert_eq!(devices[0]["device_name"], "web1");
    let a = &devices[0]["anomalies"][0];
    assert_eq!(a["sensor_id"], s.as_str());
    assert_eq!(a["channel"], "response_time");
    assert_eq!(a["breach"], "above");
    assert_eq!(a["value"], 40.0);
    assert_eq!(a["upper"], 1.0);

    // The sensor stays up and carries the anomaly in its status.
    let status = t.status(&s).await;
    assert_eq!(status["health"], "up", "{status}");
    assert_eq!(
        status["anomalies"][0]["channel"], "response_time",
        "{status}"
    );
    assert_eq!(status["anomalies"][0]["breach"], "above");
    let tree = t.admin.get("/api/v1/tree").await;
    let in_tree = tree.json["sensors"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == s.as_str()))
        .map(|x| x["status"]["anomalies"].clone())
        .unwrap_or(Value::Null);
    assert_eq!(in_tree[0]["channel"], "response_time", "{tree:?}");

    // The timeline says so, with the value and band.
    let line = t
        .timeline()
        .await
        .into_iter()
        .find(|e| e["kind"] == "anomaly")
        .expect("an anomaly entry");
    let text = line["summary"].as_str().unwrap_or_default().to_owned();
    assert!(text.contains("above its usual range"), "{text}");
    assert!(text.contains("40"), "{text}");

    // Back in range: it ends.
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(0.5));
    t.advance(400).await;
    assert!(anomalies(&mut t).await.is_empty());
    assert!(
        t.status(&s).await["anomalies"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    // Nothing was sent, opened or recorded for delivery, through the whole of it.
    t.settle().await;
    assert!(t.transport.sent().is_empty(), "{:?}", t.transport.sent());
    assert!(t.open_incidents().await.is_empty());
    let deliveries: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_deliveries")
        .fetch_one(t.app.db.pool())
        .await
        .expect("count");
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_events")
        .fetch_one(t.app.db.pool())
        .await
        .expect("count");
    let incidents: i64 = sqlx::query_scalar("SELECT count(*) FROM incidents")
        .fetch_one(t.app.db.pool())
        .await
        .expect("count");
    assert_eq!((deliveries, events, incidents), (0, 0, 0));
    t.finish().await;
}
