//! Settling: the setting flows from a group through inheritance to the engine.

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use probeward_model::FailureKind;
use serde_json::json;

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

#[tokio::test]
async fn the_settling_time_of_a_group_holds_a_page_after_the_master_check_recovers() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-1")
        .await;
    t.settings(
        "group",
        &g,
        json!({"notify": [{"destination": hook}], "settle_secs": 600}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let http = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    let ping = t.sensor(&d, "ping", "Ping", json!({})).await;
    let version = t.version("device", &d).await;
    let r = t
        .admin
        .put(
            &format!("/api/v1/devices/{d}/master-check"),
            json!({"version": version, "sensor_id": ping}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // The device inherits the setting and says where it comes from.
    let eff = t.admin.get(&format!("/api/v1/devices/{d}")).await;
    assert_eq!(eff.status, StatusCode::OK, "{}", eff.text);
    assert_eq!(
        eff.json["effective"]["settle_secs"]["value"], 600,
        "{}",
        eff.text
    );

    // Both answer first: a master check that never answered would not explain the service.
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(3.0));
    t.script.set("192.0.2.10", "ping", Behave::Up(1.0));
    t.start().await;
    t.advance(130).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.script.set(
        "192.0.2.10",
        "ping",
        Behave::Fail(FailureKind::Timeout, "no reply"),
    );
    t.advance(200).await;
    let tr = t.transport.clone();
    t.until("the master's page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;

    // The master check recovers; the service stays down. Nothing more pages while it settles.
    t.script.set("192.0.2.10", "ping", Behave::Up(1.0));
    t.advance(130).await;
    t.until("the master's recovery", || async {
        tr.of_type("recovered").len() == 1
    })
    .await;
    t.advance(300).await;
    assert_eq!(tr.of_type("opened").len(), 1, "still settling");
    let tl = t.timeline().await;
    assert!(
        tl.iter().any(|e| e["summary"]
            .as_str()
            .is_some_and(|s| s.contains("settling"))),
        "the timeline says why: {tl:?}"
    );

    // When settling is over the service pages, once.
    t.advance(400).await;
    t.until("the service's page", || async {
        tr.of_type("opened").len() == 2
    })
    .await;
    assert_eq!(
        tr.of_type("opened")[1].payload["sensor"]["id"],
        http.as_str()
    );
    t.advance(120).await;
    assert_eq!(tr.of_type("opened").len(), 2);
    t.finish().await;
}

#[tokio::test]
async fn a_settling_time_outside_the_range_is_refused() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let v = t.version("group", &g).await;
    let r = t
        .admin
        .patch(
            &format!("/api/v1/nodes/group/{g}/settings"),
            json!({"version": v, "settings": {"settle_secs": 3601}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    t.finish().await;
}
