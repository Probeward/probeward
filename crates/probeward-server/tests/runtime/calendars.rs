//! Schedules and maintenance windows in the running system: the engine sees API changes,
//! transitions happen on the injected clock, and a restart keeps a window in force.

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use chrono::{TimeDelta, TimeZone, Utc};
use probeward_model::FailureKind;
use probeward_server::notify::payload::{MaintenanceInfo, OutsideScheduleInfo};
use serde_json::{Value, json};

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

/// Wednesday 2 December 2026, 09:00 UTC.
fn start_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 2, 9, 0, 0).unwrap()
}

/// Move the clock to [`start_time`] and log in again, since the setup session started at the
/// real time.
async fn at_start(t: &mut Rt) {
    t.app.clock.set(start_time());
    let mut c = t.app.client();
    let r = c
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": crate::common::ADMIN_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.admin = c;
}

/// A group paging `ops`, with web1 and a failing HTTP check on it.
async fn failing_web1(t: &mut Rt) -> (String, String, String) {
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-2")
        .await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    (g, d, s)
}

async fn window(t: &mut Rt, device: &str, minutes: i64) -> Value {
    let now = t.app.state.now();
    let r = t
        .admin
        .post(
            "/api/v1/maintenance-windows",
            json!({
                "name": "Firmware upgrade",
                "reason": "Vendor advisory",
                "node": {"type": "device", "id": device},
                "timing": {"type": "once", "start": now, "end": now + TimeDelta::minutes(minutes)}
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json
}

fn timeline_has(items: &[Value], kind: &str) -> bool {
    items.iter().any(|i| i["detail"]["type"] == kind)
}

#[tokio::test]
async fn a_window_keeps_a_failing_sensor_quiet_until_it_is_ended_early() {
    let mut t = Rt::new().await;
    at_start(&mut t).await;
    let (_, d, s) = failing_web1(&mut t).await;
    let w = window(&mut t, &d, 30).await;
    t.start().await;
    t.caught_up().await;

    t.advance(200).await;
    assert!(t.open_incidents().await.is_empty());
    assert!(t.transport.sent().is_empty());
    let polls = t.script.polls_of("192.0.2.10", "tcp_port");
    assert!(polls >= 3, "polling continues during the window: {polls}");
    let st = t.status(&s).await;
    assert_eq!(st["maintenance"]["name"], "Firmware upgrade", "{st}");
    assert_eq!(st["maintenance"]["stop_polling"], false, "{st}");
    let tl = t.timeline().await;
    assert!(timeline_has(&tl, "maintenance_started"), "{tl:?}");

    // Ending it early is instant: the engine reloads, polls, and pages after its own count.
    let wid = w["id"].as_str().unwrap_or_default().to_owned();
    let cur = t
        .admin
        .get(&format!("/api/v1/maintenance-windows/{wid}"))
        .await;
    let r = t
        .admin
        .post(
            &format!("/api/v1/maintenance-windows/{wid}/end"),
            json!({"version": cur.json["version"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.caught_up().await;
    t.advance(5).await;
    let st = t.status(&s).await;
    assert_eq!(st["maintenance"], Value::Null, "{st}");
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("one opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    t.advance(30).await;
    assert_eq!(t.transport.of_type("opened").len(), 1, "never a burst");
    let tl = t.timeline().await;
    assert!(timeline_has(&tl, "maintenance_ended"), "{tl:?}");
    t.finish().await;
}

#[tokio::test]
async fn a_restart_mid_window_neither_pages_nor_loses_the_window() {
    let mut t = Rt::new().await;
    at_start(&mut t).await;
    let (_, d, s) = failing_web1(&mut t).await;
    window(&mut t, &d, 10).await;
    t.start().await;
    t.caught_up().await;
    t.advance(150).await;
    assert!(t.transport.sent().is_empty());

    t.stop().await;
    t.advance(20).await;
    t.start().await;
    t.caught_up().await;
    t.advance(150).await;
    assert!(t.transport.sent().is_empty(), "{:?}", t.transport.sent());
    assert!(t.open_incidents().await.is_empty());
    let st = t.status(&s).await;
    assert_eq!(st["maintenance"]["name"], "Firmware upgrade", "{st}");

    // After the window the failure pages once.
    t.advance(420).await;
    let tr = t.transport.clone();
    t.until("one opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    assert_eq!(t.open_incidents().await.len(), 1);
    t.finish().await;
}

#[tokio::test]
async fn outside_its_monitoring_schedule_a_sensor_is_not_polled() {
    let mut t = Rt::new().await;
    at_start(&mut t).await;
    let (g, _, s) = failing_web1(&mut t).await;
    // Open from 09:10 UTC on Wednesdays only.
    let r = t
        .admin
        .post(
            "/api/v1/schedules",
            json!({"name": "Late morning", "spec": {"time_zone": "UTC", "ranges": [{"days": ["wed"], "start": "09:10", "end": "18:00"}]}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let sid = r.json["id"].clone();
    t.settings(
        "group",
        &g,
        json!({"monitoring_schedule": {"schedule": sid}}),
    )
    .await;
    t.start().await;
    t.caught_up().await;
    t.advance(300).await;
    assert_eq!(t.script.polls_of("192.0.2.10", "tcp_port"), 0);
    let st = t.status(&s).await;
    assert_eq!(st["outside_schedule"]["name"], "Late morning", "{st}");
    assert_eq!(
        st["outside_schedule"]["until"], "2026-12-02T09:10:00Z",
        "{st}"
    );
    assert!(t.transport.sent().is_empty());

    // At 09:10 it polls straight away, then pages after its failure count.
    t.advance(310).await;
    assert!(t.script.polls_of("192.0.2.10", "tcp_port") >= 1);
    let st = t.status(&s).await;
    assert_eq!(st["outside_schedule"], Value::Null, "{st}");
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("one opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    t.finish().await;
}

#[tokio::test]
async fn a_closed_notification_schedule_delays_the_page_until_it_opens() {
    let mut t = Rt::new().await;
    at_start(&mut t).await;
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-3")
        .await;
    let r = t
        .admin
        .post(
            "/api/v1/schedules",
            json!({"name": "On call", "spec": {"time_zone": "UTC", "ranges": [{"days": ["wed"], "start": "09:10", "end": "18:00"}]}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let sid = r.json["id"].clone();
    t.settings(
        "group",
        &g,
        json!({"notify": [{"destination": hook, "schedule": sid}]}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.start().await;
    t.caught_up().await;

    // The incident opens; the destination is not told yet.
    t.advance(200).await;
    assert_eq!(t.open_incidents().await.len(), 1);
    assert!(t.transport.sent().is_empty());
    let tl = t.timeline().await;
    assert!(timeline_has(&tl, "notification_held"), "{tl:?}");

    // At 09:10 it is told once, marked delayed.
    t.advance(420).await;
    let tr = t.transport.clone();
    t.until("the delayed page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let page = &t.transport.of_type("opened")[0];
    assert_eq!(page.payload["delayed"], true, "{}", page.payload);
    assert!(
        page.payload["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("(delayed, open for"),
        "{}",
        page.payload["summary"]
    );
    assert_schema_valid(&page.payload);
    // The handling objects a sensor in a window or outside its schedule carries, as the
    // payload builder serialises them, are accepted by the published schema too.
    let mut quiet = page.payload.clone();
    quiet["status"]["handling"]["maintenance"] = serde_json::to_value(MaintenanceInfo {
        window_id: uuid::Uuid::from_u128(1),
        name: "Firmware".into(),
        until: start_time(),
        stop_polling: true,
    })
    .unwrap();
    quiet["status"]["handling"]["outside_schedule"] = serde_json::to_value(OutsideScheduleInfo {
        schedule_id: uuid::Uuid::from_u128(2),
        name: "Office hours".into(),
        until: None,
    })
    .unwrap();
    assert_schema_valid(&quiet);
    t.finish().await;
}

/// Panic with every violation if `payload` does not match `docs/webhook-payload.schema.json`.
fn assert_schema_valid(payload: &Value) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/webhook-payload.schema.json"
    );
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let v = jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();
    let errors: Vec<String> = v
        .iter_errors(payload)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}\n{payload:#}");
}
