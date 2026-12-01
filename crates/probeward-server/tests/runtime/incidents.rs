//! Incidents and pages: open, recover, suppression, restart, simulation.

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use probeward_model::FailureKind;
use serde_json::json;

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

/// A group paging `ops`, with web1 (192.0.2.10) and an HTTP check on it.
async fn web1(t: &mut Rt) -> (String, String, String) {
    let g = t.group("Servers").await;
    let hook = t
        .webhook("ops", "https://hooks.example/hook-SECRET-1")
        .await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    (g, d, s)
}

#[tokio::test]
async fn fails_twice_then_recovers_with_one_page_each_way() {
    let mut t = Rt::new().await;
    let (_, _, s) = web1(&mut t).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.start().await;

    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let open = t.open_incidents().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].severity, "down");
    let page = &tr.of_type("opened")[0];
    assert_eq!(page.destination, "ops");
    assert_eq!(page.payload["schema_version"], 1);
    assert_eq!(page.payload["sensor"]["id"], s.as_str());
    assert!(
        page.payload["summary"]
            .as_str()
            .unwrap_or_default()
            .starts_with("DOWN web1 / HTTP"),
        "{}",
        page.payload["summary"]
    );
    // A failed poll is a collection failure; the reason is visible on the sensor.
    let status = t.status(&s).await;
    assert_eq!(status["freshness"], "collection_failure", "{status}");
    assert_eq!(status["message"], "connection refused", "{status}");
    // Every poll so far failed; how many fit in 130 s depends on the sensor's hashed offset.
    let polls = t.script.polls_of("192.0.2.10", "tcp_port");
    assert!(polls >= 2, "{polls}");
    assert_eq!(status["consecutive_failures"], polls, "{status}");
    assert!(status["open_incident_id"].is_string(), "{status}");

    t.script.set("192.0.2.10", "tcp_port", Behave::Up(3.0));
    t.advance(65).await;
    t.until("the recovery page", || async {
        tr.of_type("recovered").len() == 1
    })
    .await;
    assert!(t.open_incidents().await.is_empty());
    let rec = &tr.of_type("recovered")[0];
    assert_eq!(
        rec.payload["incident"]["id"],
        page.payload["incident"]["id"]
    );

    // Quiet afterwards: no repeats, no second page.
    t.advance(300).await;
    assert_eq!(tr.of_type("opened").len(), 1);
    assert_eq!(tr.of_type("recovered").len(), 1);
    assert_eq!(t.status(&s).await["health"], "up");
    let tl = t.timeline().await;
    assert!(
        tl.iter().any(|e| e["kind"] == "delivery"),
        "delivery results are on the timeline"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_failing_master_check_pages_once_and_suppresses_its_siblings() {
    let mut t = Rt::new().await;
    let (_, d, http) = web1(&mut t).await;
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
    // The master answers first: a master check that never answered would not explain its
    // siblings.
    t.start().await;
    t.advance(70).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.script.set(
        "192.0.2.10",
        "ping",
        Behave::Fail(FailureKind::Timeout, "no reply"),
    );
    t.advance(200).await;
    let tr = t.transport.clone();
    t.until("the master's page", || async {
        !tr.of_type("opened").is_empty()
    })
    .await;
    t.advance(120).await;
    let pages = tr.of_type("opened");
    assert_eq!(pages.len(), 1, "{pages:?}");
    assert_eq!(pages[0].payload["sensor"]["id"], ping.as_str());
    let suppressed = &pages[0].payload["suppressed"];
    assert!(
        suppressed
            .as_array()
            .is_some_and(|a| a.iter().any(|s| s["sensor"]["id"] == http.as_str()
                && s["by_sensor_id"] == ping.as_str()
                && s["reason"] == "master check Ping on web1 is failing")),
        "the page lists the suppressed sibling: {suppressed}"
    );
    let st = t.status(&http).await;
    assert_eq!(st["suppressed"], true, "{st}");
    assert_eq!(t.open_incidents().await.len(), 1);
    let tl = t.timeline().await;
    assert!(
        tl.iter().any(|e| e["kind"] == "suppression"
            && e["summary"]
                .as_str()
                .is_some_and(|s| s.contains("suppressed by Ping on web1"))),
        "the suppression and its reason are on the timeline"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_restart_mid_incident_does_not_page_again_and_keeps_the_acknowledgement() {
    let mut t = Rt::new().await;
    let (_, _, s) = web1(&mut t).await;
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.start().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let r = t
        .admin
        .post(
            &format!("/api/v1/sensors/{s}/acknowledge"),
            json!({"note": "on it"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.settle().await;
    let before = t.open_incidents().await;
    assert_eq!(before.len(), 1);
    assert!(before[0].acknowledged_by.is_some(), "{:?}", before[0]);
    // The API names who acknowledged, not only their id.
    let detail = t
        .admin
        .get(&format!("/api/v1/incidents/{}", before[0].id))
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let inc = &detail.json["incident"];
    assert_eq!(inc["acknowledged_by_name"], "admin", "{inc}");
    assert_eq!(inc["ack_note"], "on it");
    // The incident's own timeline: its opening page and the acknowledgement, nothing else's.
    let tl = t
        .admin
        .get(&format!("/api/v1/timeline?incident_id={}", before[0].id))
        .await;
    assert_eq!(tl.status, StatusCode::OK, "{}", tl.text);
    let items = tl.json["items"].as_array().cloned().unwrap_or_default();
    assert!(
        items
            .iter()
            .all(|e| e["incident_id"] == before[0].id.to_string()),
        "{}",
        tl.text
    );
    assert!(
        items
            .iter()
            .any(|e| e["kind"] == "control_action" && e["actor"]["name"] == "admin"),
        "{}",
        tl.text
    );
    assert!(items.iter().any(|e| e["kind"] == "delivery"), "{}", tl.text);

    t.stop().await;
    t.advance(30).await;
    t.start().await;
    // Hours later, still failing: no new page, no repeat (acknowledged).
    t.advance(400).await;
    t.app.clock.advance(chrono::TimeDelta::hours(3));
    t.advance(130).await;
    assert_eq!(tr.of_type("opened").len(), 1, "{:?}", tr.sent());
    assert!(tr.of_type("repeated").is_empty(), "{:?}", tr.sent());
    let after = t.open_incidents().await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, before[0].id);
    assert!(after[0].acknowledged_by.is_some());
    assert_eq!(t.status(&s).await["acknowledged"], true);

    // And the recovery still goes out exactly once.
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(2.0));
    t.advance(70).await;
    t.until("the recovery", || async {
        tr.of_type("recovered").len() == 1
    })
    .await;
    t.finish().await;
}

#[tokio::test]
async fn a_simulated_error_is_marked_simulated_end_to_end() {
    let mut t = Rt::new().await;
    let (_, _, s) = web1(&mut t).await;
    t.start().await;
    t.advance(70).await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(5).await;
    let tr = t.transport.clone();
    t.until("the simulated page", || async { !tr.sent().is_empty() })
        .await;
    let sent = tr.sent();
    assert!(sent.iter().all(|x| x.event_type == "simulated"), "{sent:?}");
    let p = &sent[0].payload;
    assert_eq!(p["simulated"], true);
    assert!(
        p["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("SIMULATED")),
        "{p}"
    );
    let open = t.open_incidents().await;
    assert_eq!(open.len(), 1);
    assert!(open[0].simulated);
    assert!(
        open[0].summary.starts_with("SIMULATED"),
        "{}",
        open[0].summary
    );
    assert_eq!(t.status(&s).await["simulated"], true);
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/clear-simulation"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(70).await;
    t.until("the simulated recovery", || async { tr.sent().len() >= 2 })
        .await;
    assert!(tr.sent().iter().all(|x| x.event_type == "simulated"));
    assert!(tr.of_type("opened").is_empty() && tr.of_type("recovered").is_empty());
    let tl = t.timeline().await;
    assert!(
        tl.iter().any(|e| e["kind"] == "simulation"
            && e["summary"]
                .as_str()
                .is_some_and(|s| s.contains("SIMULATED error started on HTTP on web1 by admin"))),
        "{tl:?}"
    );
    t.finish().await;
}

#[tokio::test]
async fn scan_now_and_acknowledge_work_and_are_refused_when_they_cannot() {
    let mut t = Rt::new().await;
    let (_, _, s) = web1(&mut t).await;
    t.start().await;
    t.advance(70).await;
    let before = t.script.polls_of("192.0.2.10", "tcp_port");
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/scan-now"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let script = t.script.clone();
    t.until("the scan-now poll", || async {
        script.polls_of("192.0.2.10", "tcp_port") > before
    })
    .await;
    // Nothing open: acknowledging is refused.
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/acknowledge"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.code(), "no_open_incident");
    // Paused: scan-now is refused.
    let version = t.version("sensor", &s).await;
    let r = t
        .admin
        .post(
            &format!("/api/v1/nodes/sensor/{s}/pause"),
            json!({"version": version, "reason": "maintenance"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let shared = t.runtime().shared();
    t.until("the pause reaching the engine", || async {
        let r = t
            .app
            .state
            .control
            .scan_now(probeward_model::SensorId(s.parse().expect("id")), None)
            .await;
        matches!(r, Err(probeward_server::control::ControlError::Rejected(_)))
    })
    .await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/scan-now"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.code(), "paused");
    assert!(shared.loop_health.dto().loop_alive);
    // Unknown sensors are refused as such.
    let r = t
        .app
        .state
        .control
        .scan_now(probeward_model::SensorId::new(), None)
        .await;
    assert!(matches!(
        r,
        Err(probeward_server::control::ControlError::Rejected(
            probeward_engine::Rejection::UnknownSensor
        ))
    ));
    t.finish().await;
}

#[tokio::test]
async fn status_events_follow_the_failure_count_and_stay_quiet_while_nothing_moves() {
    let mut t = Rt::new().await;
    let (_, _, s) = web1(&mut t).await;
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(3.0));
    t.start().await;
    t.advance(65).await;
    let mut events = t.app.state.events.subscribe();
    let sid = s.clone();
    let mut ours = move || {
        let mut out = Vec::new();
        while let Ok(ev) = events.try_recv() {
            let v = serde_json::to_value(&ev).expect("event");
            if v["type"] == "sensor_status_changed" && v["sensor_id"] == sid.as_str() {
                out.push(v["status"].clone());
            }
        }
        out
    };

    // Steady good polls, whose readings and times move on every time, are not news.
    t.advance(300).await;
    assert_eq!(ours(), Vec::<serde_json::Value>::new());

    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.advance(130).await;
    let seen = ours();
    assert!(
        seen.iter()
            .any(|st| st["consecutive_failures"] == 1 && st["open_incident_id"].is_null()),
        "the first failure is pushed: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|st| st["consecutive_failures"] == 2 && st["open_incident_id"].is_string()),
        "the second failure, which opens the incident, is pushed too: {seen:?}"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_page_names_a_parameter_declared_channel_and_labels_its_state_untouched_by_markup() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/hook-1").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    // The scripted sensor reports `response_time`; the parameters give it a hostile name, a
    // unit and a label for the value 1.
    let s = t
        .sensor(
            &d,
            "rest_json",
            "Service state",
            json!({"path": "/state", "channels": [{
                "key": "response_time", "path": "/s",
                "name": "<b>State</b> **of** [x](http://evil.example) @everyone",
                "unit": "bytes",
                "value_map": [{"from": "running", "to": 1}]}]}),
        )
        .await;
    let v = t.version("sensor", &s).await;
    let r = t
        .admin
        .patch(
            &format!("/api/v1/sensors/{s}"),
            json!({"version": v, "channel_limits": {"response_time": {"error_max": 0.5}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.script.set("192.0.2.10", "rest_json", Behave::Up(1.0));
    t.start().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let page = &tr.of_type("opened")[0];
    let trigger = &page.payload["trigger"];
    assert_eq!(trigger["type"], "limit", "{trigger}");
    assert_eq!(
        trigger["channel"]["name"],
        "<b>State</b> **of** [x](http://evil.example) @everyone"
    );
    assert_eq!(trigger["channel"]["unit"], "B");
    assert_eq!(trigger["value_label"], "running");
    let last = &page.payload["last_good"]["channels"][0];
    assert_eq!(
        (last["unit"].as_str(), last["label"].as_str()),
        (Some("B"), Some("running"))
    );
    let summary = page.payload["summary"].as_str().unwrap_or_default();
    assert!(
        summary.contains("running") && !summary.contains("1 B"),
        "{summary}"
    );
    // The incident's stored summary says the same.
    let open = t.open_incidents().await;
    assert!(open[0].summary.contains("running"), "{}", open[0].summary);
    t.finish().await;
}

/// An HTTPS check reports its certificate's days on `cert_days_remaining`, which carries the
/// certificate limits of the template (error below 7 days): a certificate about to expire makes
/// the check Down and pages with that channel as the trigger. A plain HTTP check of the same
/// kind reports no such channel and stays up.
#[tokio::test]
async fn a_certificate_about_to_expire_on_an_https_check_pages_through_its_default_limit() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/hook-1").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let web1 = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let web2 = t
        .device(json!({"type": "group", "id": g}), "web2", "192.0.2.11")
        .await;
    let https = t
        .sensor(
            &web1,
            "http_status",
            "HTTPS",
            json!({"scheme": "https", "port": 443}),
        )
        .await;
    let plain = t
        .sensor(
            &web2,
            "http_status",
            "HTTP",
            json!({"scheme": "http", "port": 80}),
        )
        .await;
    t.script.set(
        "192.0.2.10",
        "http_status",
        Behave::Channels(
            &[
                ("status_code", 200.0),
                ("response_ms", 40.0),
                ("cert_days_remaining", 3.5),
                ("chain_days_remaining", 3.5),
            ],
            "HTTP 200 in 40 ms; certificate for CN=web1 valid for another 3.5 days",
        ),
    );
    t.script.set(
        "192.0.2.11",
        "http_status",
        Behave::Channels(
            &[("status_code", 200.0), ("response_ms", 40.0)],
            "HTTP 200 in 40 ms",
        ),
    );
    t.start().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        tr.of_type("opened").len() == 1
    })
    .await;
    let page = &tr.of_type("opened")[0];
    assert_eq!(page.payload["sensor"]["id"], https.as_str());
    let trigger = &page.payload["trigger"];
    assert_eq!(trigger["type"], "limit", "{trigger}");
    assert_eq!(
        trigger["channel"]["key"], "cert_days_remaining",
        "{trigger}"
    );
    assert_eq!(
        trigger["channel"]["name"], "Days until the certificate expires",
        "{trigger}"
    );
    assert_eq!(trigger["channel"]["unit"], "days", "{trigger}");
    assert_eq!(trigger["bound"], "error_min", "{trigger}");
    assert_eq!(trigger["limit"], 7.0, "{trigger}");
    assert_eq!(trigger["health"], "down", "{trigger}");
    let status = t.status(&https).await;
    assert_eq!(status["health"], "down", "{status}");
    assert_eq!(
        status["message"], "HTTP 200 in 40 ms; certificate for CN=web1 valid for another 3.5 days",
        "{status}"
    );
    let status = t.status(&plain).await;
    assert_eq!(status["health"], "up", "{status}");
    t.advance(300).await;
    assert_eq!(tr.of_type("opened").len(), 1, "the plain check never pages");
    t.finish().await;
}
