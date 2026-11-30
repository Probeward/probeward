//! Receiver sensors (SNMP traps, syslog): what a match does to a sensor, and the messages kept
//! for its page. The receiver itself is tested in `probeward-sensors`; here the sensor reports
//! what a real one would (a count, a state of its own, the matches as events) and the whole
//! pipeline from the poll to the page, the API and retention is real.

use crate::harness::{Behave, Rt};
use chrono::TimeDelta;
use probeward_model::Health;
use probeward_server::runtime::housekeeping;
use serde_json::json;

const MATCHES: Behave = Behave::Receiver {
    matched: 2.0,
    events: &[
        (
            "0000000000000001-1",
            "auth.err sshd: Failed password for admin",
        ),
        (
            "0000000000000001-2",
            "auth.err sshd: Failed password for guest",
        ),
    ],
    verdict: Some(Health::Down),
};

const QUIET: Behave = Behave::Receiver {
    matched: 0.0,
    events: &[],
    verdict: None,
};

#[tokio::test]
async fn a_match_that_sets_the_state_pages_once_and_the_sensor_recovers_when_nothing_matches() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-1")
        .await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t
        .sensor(&d, "syslog", "Syslog", json!({"state_on_match": "down"}))
        .await;
    t.script.set("192.0.2.10", "syslog", MATCHES);
    t.start().await;

    // Two failing polls in a row, with the default failure count of two: one page.
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let open = t.open_incidents().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].severity, "down");
    let status = t.status(&s).await;
    assert_eq!(status["health"], "down", "{status}");
    assert_eq!(
        status["freshness"], "fresh",
        "a match is a reading, not a failure"
    );

    // Every poll reported the same two messages again; each is stored once, newest first.
    let polls = t.script.polls_of("192.0.2.10", "syslog");
    assert!(polls >= 2, "{polls}");
    let events = t.admin.get(&format!("/api/v1/sensors/{s}/events")).await;
    let list = events.json.as_array().cloned().unwrap_or_default();
    assert_eq!(list.len(), 2, "{}", events.text);
    assert_eq!(
        list[0]["summary"],
        "auth.err sshd: Failed password for guest"
    );
    assert_eq!(list[1]["detail"]["key"], "0000000000000001-1");
    assert!(list[0]["at"].is_string());

    // The window passes with nothing new: the sensor is up again and pages once to say so.
    t.script.set("192.0.2.10", "syslog", QUIET);
    t.advance(65).await;
    t.until("the recovery page", || async {
        tr.of_type("recovered").len() == 1
    })
    .await;
    assert!(t.open_incidents().await.is_empty());
    t.advance(300).await;
    assert_eq!(tr.of_type("opened").len(), 1);
    assert_eq!(tr.of_type("recovered").len(), 1);
    assert_eq!(t.status(&s).await["health"], "up");

    // The messages stay for the page, and go with the timeline's retention.
    let after = t
        .admin
        .get(&format!("/api/v1/sensors/{s}/events?n=1"))
        .await;
    assert_eq!(
        after.json.as_array().map(Vec::len),
        Some(1),
        "{}",
        after.text
    );
    let first_id = after.json[0]["id"].as_i64().expect("an id");
    let older = t
        .admin
        .get(&format!("/api/v1/sensors/{s}/events?before={first_id}"))
        .await;
    assert_eq!(
        older.json.as_array().map(Vec::len),
        Some(1),
        "{}",
        older.text
    );
    let state = t.app.state.clone();
    let days = state
        .store
        .settings()
        .timeline_retention_days()
        .await
        .expect("retention");
    let rep =
        housekeeping::run_once(&state, state.now() + TimeDelta::days(i64::from(days) + 1)).await;
    assert_eq!(rep.sensor_events_pruned, 2, "{rep:?}");
    // The administrator's session has expired by then, so look in the store.
    let id = probeward_model::SensorId(s.parse().expect("a sensor id"));
    assert_eq!(
        state.store.sensor_events().count(id).await.expect("count"),
        0
    );
    t.finish().await;
}

#[tokio::test]
async fn a_sensor_that_only_counts_never_pages_however_many_match() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/hook-2").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "snmp_trap", "Traps", json!({})).await;
    t.script.set(
        "192.0.2.10",
        "snmp_trap",
        Behave::Receiver {
            matched: 500.0,
            events: &[("0000000000000002-1", "linkDown trap (v2c) from 192.0.2.10")],
            verdict: None,
        },
    );
    t.start().await;
    t.advance(300).await;
    // The template's default limit makes a match a warning, which is visible and pages nobody.
    let status = t.status(&s).await;
    assert_eq!(status["health"], "warning", "{status}");
    assert!(t.open_incidents().await.is_empty());
    assert!(t.transport.of_type("opened").is_empty());
    t.finish().await;
}
