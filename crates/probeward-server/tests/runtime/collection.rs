//! Credentials and live configuration changes.

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use probeward_model::FailureKind;
use serde_json::json;

async fn ssh_password(t: &mut Rt, name: &str, password: &str) -> String {
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": name, "credential": {"kind": "ssh_password", "username": "probe", "password": password}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

#[tokio::test]
async fn a_credential_that_stops_working_is_a_visible_collection_failure() {
    let mut t = Rt::new().await;
    let g = t.group("Linux").await;
    let cred = ssh_password(&mut t, "probe login", "PW-SECRET-4411").await;
    t.settings("group", &g, json!({"ssh_credential": cred}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db1", "192.0.2.20")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.script.set("192.0.2.20", "ssh_load", Behave::Up(0.4));
    t.start().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    // The inherited credential reaches the sensor.
    assert!(
        t.script
            .credentials_seen()
            .iter()
            .any(|c| c.as_deref() == Some("ssh_password"))
    );

    t.script.set(
        "192.0.2.20",
        "ssh_load",
        Behave::Fail(FailureKind::AuthFailed, "authentication failed for probe"),
    );
    t.advance(130).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    assert_eq!(st["message"], "authentication failed for probe", "{st}");
    // The last good reading stays, with its age; nothing is reclassified.
    assert!(st["last_good_at"].is_string(), "{st}");
    assert_eq!(st["health"], "up", "{st}");
    let detail = t.admin.get(&format!("/api/v1/sensors/{s}")).await;
    assert_eq!(detail.json["sensor"]["kind"], "ssh_load", "{}", detail.text);
    let dev = t.admin.get(&format!("/api/v1/devices/{d}")).await;
    assert!(!dev.text.contains("PW-SECRET-4411"));
    assert!(!detail.text.contains("PW-SECRET-4411"));
    let tl = t.timeline().await;
    assert!(!format!("{tl:?}").contains("PW-SECRET-4411"));
    t.finish().await;
}

#[tokio::test]
async fn a_credential_refused_for_the_address_is_a_configuration_failure_that_names_it() {
    let mut t = Rt::new().await;
    let g = t.group("Linux").await;
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "branch login", "allowed_ranges": ["192.0.2.0/28"],
                   "credential": {"kind": "ssh_password", "username": "probe", "password": "PW-SECRET-8123"}}), // gitleaks:allow (test marker, not a secret)
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let cred = r.json["id"].as_str().expect("id").to_owned();
    t.settings("group", &g, json!({"ssh_credential": cred}))
        .await;
    // Outside 192.0.2.0/28; a root administrator may put it there, the runtime still refuses.
    let d = t
        .device(json!({"type": "group", "id": g}), "db3", "192.0.2.40")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.script.set("192.0.2.40", "ssh_load", Behave::Up(0.4));
    t.start().await;
    t.advance(65).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    let msg = st["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("SSH credential \"branch login\"")
            && msg.contains("192.0.2.40 is outside its allowed address ranges"),
        "{st}"
    );
    assert!(!st.to_string().contains("PW-SECRET-8123"));
    // Not polled, and the credential reached no sensor.
    assert_eq!(t.script.polls_of("192.0.2.40", "ssh_load"), 0);
    assert!(t.script.credentials_seen().iter().all(Option::is_none));

    // An administrator widens the ranges: the same sensor polls with it.
    let r = t
        .admin
        .patch(
            &format!("/api/v1/credentials/{cred}"),
            json!({"allowed_ranges": ["192.0.2.0/24"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.caught_up().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    assert!(t.script.polls_of("192.0.2.40", "ssh_load") >= 1);
    t.finish().await;
}

#[tokio::test]
async fn a_missing_or_wrong_kind_credential_is_a_configuration_failure() {
    let mut t = Rt::new().await;
    let g = t.group("Linux").await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db2", "192.0.2.21")
        .await;
    let s = t
        .sensor(&d, "ssh_disk", "Root", json!({"mount": "/"}))
        .await;
    t.start().await;
    t.advance(65).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("no SSH credential is set")),
        "{st}"
    );
    assert_eq!(t.script.polls_of("192.0.2.21", "ssh_disk"), 0);

    // The API refuses a secret as an SSH login, but a credential can be edited into another
    // kind afterwards; the runtime must then refuse to hand it to the sensor.
    let cred = ssh_password(&mut t, "login", "PW-SECRET-5").await;
    t.settings("device", &d, json!({"ssh_credential": cred}))
        .await;
    t.caught_up().await;
    t.advance(65).await;
    let polled = t.script.polls_of("192.0.2.21", "ssh_disk");
    assert!(polled >= 1);
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    let r = t
        .admin
        .patch(
            &format!("/api/v1/credentials/{cred}"),
            json!({"credential": {"kind": "secret", "value": "TOKEN-SECRET-9"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // The vault cache lets an edit through within a minute.
    t.advance(130).await;
    let st = t.status(&s).await;
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.contains("is a secret credential")),
        "{st}"
    );
    assert!(!st.to_string().contains("TOKEN-SECRET-9"));
    assert!(!st.to_string().contains("PW-SECRET-5"));
    let after = t.script.polls_of("192.0.2.21", "ssh_disk");
    t.advance(65).await;
    assert_eq!(t.script.polls_of("192.0.2.21", "ssh_disk"), after);
    t.finish().await;
}

#[tokio::test]
async fn a_windows_sensor_gets_the_inherited_windows_credential_and_no_other() {
    let mut t = Rt::new().await;
    let g = t.group("Windows").await;
    let ssh = ssh_password(&mut t, "linux login", "PW-SECRET-61").await;
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "windows login", "credential": {"kind": "windows",
                   "username": "monitor", "password": "PW-SECRET-62", "domain": "EXAMPLE"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let win = r.json["id"].as_str().expect("id").to_owned();
    // An SSH login is no Windows credential, and the API says so.
    let version = t.version("group", &g).await;
    let refused = t
        .admin
        .patch(
            &format!("/api/v1/nodes/group/{g}/settings"),
            json!({"version": version, "settings": {"windows_credential": ssh}}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
    assert!(
        refused.text.contains("settings.windows_credential"),
        "{}",
        refused.text
    );

    t.settings("group", &g, json!({"ssh_credential": ssh}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "win1", "192.0.2.30")
        .await;
    let s = t.sensor(&d, "win_cpu", "CPU", json!({})).await;
    t.script.set("192.0.2.30", "win_cpu", Behave::Up(12.0));
    t.start().await;
    t.advance(65).await;
    // The SSH credential above is not handed to a Windows sensor.
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("no Windows credential is set")),
        "{st}"
    );
    assert_eq!(t.script.polls_of("192.0.2.30", "win_cpu"), 0);

    t.settings("group", &g, json!({"windows_credential": win}))
        .await;
    t.caught_up().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    assert!(
        t.script
            .credentials_seen()
            .iter()
            .any(|c| c.as_deref() == Some("windows"))
    );
    let eff = t.admin.get(&format!("/api/v1/devices/{d}")).await;
    assert!(eff.text.contains("windows_credential"), "{}", eff.text);
    assert!(!eff.text.contains("PW-SECRET-62"));
    t.finish().await;
}

#[tokio::test]
async fn a_radius_sensor_gets_the_inherited_radius_credential_and_no_other() {
    let mut t = Rt::new().await;
    let g = t.group("Directory").await;
    let ssh = ssh_password(&mut t, "linux login", "PW-SECRET-71").await;
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "radius login", "credential": {"kind": "radius",
                   "shared_secret": "SHARED-SECRET-72", "username": "alice",
                   "password": "PW-SECRET-73"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(!r.text.contains("SHARED-SECRET-72") && !r.text.contains("PW-SECRET-73"));
    let radius = r.json["id"].as_str().expect("id").to_owned();
    // An SSH login is no RADIUS credential, and the API says so.
    let version = t.version("group", &g).await;
    let refused = t
        .admin
        .patch(
            &format!("/api/v1/nodes/group/{g}/settings"),
            json!({"version": version, "settings": {"radius_credential": ssh}}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
    assert!(
        refused.text.contains("settings.radius_credential"),
        "{}",
        refused.text
    );

    t.settings("group", &g, json!({"ssh_credential": ssh}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "aaa1", "192.0.2.31")
        .await;
    let s = t.sensor(&d, "radius", "RADIUS", json!({})).await;
    t.script.set("192.0.2.31", "radius", Behave::Up(12.0));
    t.start().await;
    t.advance(65).await;
    // The SSH credential above is not handed to a RADIUS sensor.
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("no RADIUS credential is set")),
        "{st}"
    );
    assert_eq!(t.script.polls_of("192.0.2.31", "radius"), 0);

    t.settings("group", &g, json!({"radius_credential": radius}))
        .await;
    t.caught_up().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    assert!(
        t.script
            .credentials_seen()
            .iter()
            .any(|c| c.as_deref() == Some("radius"))
    );
    let eff = t.admin.get(&format!("/api/v1/devices/{d}")).await;
    assert!(eff.text.contains("radius_credential"), "{}", eff.text);
    assert!(!eff.text.contains("SHARED-SECRET-72") && !eff.text.contains("PW-SECRET-73"));
    t.finish().await;
}

#[tokio::test]
async fn live_configuration_changes_take_effect() {
    let mut t = Rt::new().await;
    let g = t.group("Edge").await;
    let d = t
        .device(json!({"type": "group", "id": g}), "edge1", "192.0.2.30")
        .await;
    let a = t
        .sensor(&d, "tcp_port", "SSH port", json!({"port": 22}))
        .await;
    t.start().await;
    // New sensors get their first poll within 30 seconds: a catch-up poll when the regular slot
    // is further away than that. Looking one second later could also see that regular slot.
    t.advance(30).await;
    assert_eq!(t.script.polls_of("192.0.2.30", "tcp_port"), 1);

    // Added while running.
    let b = t.sensor(&d, "ping", "Ping", json!({})).await;
    t.caught_up().await;
    t.advance(30).await;
    assert_eq!(t.script.polls_of("192.0.2.30", "ping"), 1);

    // A shorter interval.
    t.settings("sensor", &a, json!({"interval_secs": 30})).await;
    t.caught_up().await;
    let before = t.script.polls_of("192.0.2.30", "tcp_port");
    t.advance(125).await;
    let n = t.script.polls_of("192.0.2.30", "tcp_port") - before;
    assert!((4..=5).contains(&n), "{n} polls in 125 s at 30 s");

    // Removed while running: no more polls.
    let version = t.version("sensor", &b).await;
    let r = t
        .admin
        .delete(&format!("/api/v1/nodes/sensor/{b}?version={version}"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.caught_up().await;
    let pings = t.script.polls_of("192.0.2.30", "ping");
    t.advance(130).await;
    assert_eq!(t.script.polls_of("192.0.2.30", "ping"), pings);

    // A timed pause stops polling and ends on its own.
    let version = t.version("sensor", &a).await;
    let r = t
        .admin
        .post(
            &format!("/api/v1/nodes/sensor/{a}/pause"),
            json!({"version": version, "duration_minutes": 2, "reason": "patching"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.caught_up().await;
    let polls = t.script.polls_of("192.0.2.30", "tcp_port");
    t.advance(100).await;
    assert_eq!(t.script.polls_of("192.0.2.30", "tcp_port"), polls);
    assert_eq!(t.status(&a).await["paused"], true);
    t.advance(60).await;
    let tr = t.script.clone();
    t.until("polling after the pause", || async {
        tr.polls_of("192.0.2.30", "tcp_port") > polls
    })
    .await;
    t.settle().await;
    assert_eq!(t.status(&a).await["paused"], false);
    t.finish().await;
}

#[tokio::test]
async fn a_dependency_added_while_running_suppresses_the_dependent() {
    let mut t = Rt::new().await;
    let g = t.group("Site").await;
    let hook = t.webhook("ops", "https://hooks.example/SECRET-dep").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let router = t
        .device(json!({"type": "group", "id": g}), "router", "192.0.2.1")
        .await;
    let uplink = t.sensor(&router, "ping", "Uplink", json!({})).await;
    let app = t
        .device(json!({"type": "group", "id": g}), "app1", "192.0.2.40")
        .await;
    let http = t
        .sensor(&app, "tcp_port", "HTTP", json!({"port": 80}))
        .await;
    t.start().await;
    // The uplink answers at least once first: a check that never answered would not explain
    // the failure behind it.
    t.advance(70).await;
    let r = t
        .admin
        .post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "device", "id": app}, "health_check": uplink}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    t.caught_up().await;

    t.script.set(
        "192.0.2.1",
        "ping",
        Behave::Fail(FailureKind::Timeout, "no reply"),
    );
    t.script.set(
        "192.0.2.40",
        "tcp_port",
        Behave::Fail(FailureKind::Timeout, "timed out"),
    );
    t.advance(200).await;
    let tr = t.transport.clone();
    t.until("the uplink page", || async {
        !tr.of_type("opened").is_empty()
    })
    .await;
    t.advance(60).await;
    let pages = tr.of_type("opened");
    assert_eq!(pages.len(), 1, "{pages:?}");
    assert_eq!(pages[0].payload["sensor"]["id"], uplink.as_str());
    let st = t.status(&http).await;
    assert_eq!(st["suppressed"], true, "{st}");
    t.finish().await;
}

#[tokio::test]
async fn the_api_shows_a_change_before_the_status_row_is_written() {
    // A client that reloads between the event and the next status write must not see the
    // older stored row, or it would keep showing it until the next change.
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "ping", "Ping", json!({})).await;
    t.script.set("192.0.2.10", "ping", Behave::Up(1.0));
    t.start_with(|mut o| {
        o.writer.flush_every = std::time::Duration::from_secs(3600);
        o
    })
    .await;
    t.advance(65).await;
    let sensor = probeward_model::SensorId(s.parse().expect("id"));
    let stored = t
        .app
        .state
        .store
        .sensor_statuses()
        .get(sensor)
        .await
        .expect("read");
    assert!(
        stored.as_ref().is_none_or(|r| r.health.is_none()),
        "the writer has not run again yet: {stored:?}"
    );
    assert_eq!(t.status(&s).await["health"], "up");
    let tree = t.admin.get("/api/v1/tree").await;
    let row = tree.json["sensors"]
        .as_array()
        .expect("sensors")
        .iter()
        .find(|x| x["id"] == s.as_str())
        .cloned()
        .expect("sensor in tree");
    assert_eq!(row["status"]["health"], "up", "{row}");
    t.finish().await;
}
