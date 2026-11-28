//! Nothing secret is exported. Every secret-bearing field in this test holds a marker, the
//! paths that touch them run with export pointed at the capturing collector and the log filter
//! at `trace`, and the test fails if a marker is in anything the collector received.

use crate::collector::{Collector, Mode};
use crate::harness::{Behave, Rt};
use crate::support::{Session, serial};
use axum::http::{Method, StatusCode};
use probeward_model::FailureKind;
use serde_json::json;

const MARKER: &str = "ZQXTELEMARKER";
const HEADER_MARKER: &str = "ZQXOTLPHEADER";

#[tokio::test]
async fn markers_planted_in_every_secret_field_never_reach_the_collector() {
    let _serial = serial().await;
    let collector = Collector::start(Mode::Ok).await;
    let endpoint = collector.endpoint();
    let headers =
        format!("authorization=Bearer {HEADER_MARKER}-token,x-scope={HEADER_MARKER}-scope");
    let session = Session::start(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_EXPORTER_OTLP_HEADERS", headers.as_str()),
        ("OTEL_TRACES_SAMPLER", "always_on"),
        ("OTEL_BSP_SCHEDULE_DELAY", "50"),
        ("OTEL_METRIC_EXPORT_INTERVAL", "200"),
    ])
    .expect("telemetry starts");
    // The headers reach the collector, as they are meant to.
    let mut t = Rt::new().await;

    let inputs = [
        json!({"kind": "snmp_v2c", "community": format!("{MARKER}-community")}),
        json!({"kind": "snmp_v3", "username": "monitor", "level": "auth_priv",
               "auth_protocol": "sha256", "auth_password": format!("{MARKER}-auth"),
               "priv_protocol": "aes128", "priv_password": format!("{MARKER}-priv")}),
        json!({"kind": "ssh_password", "username": "root", "password": format!("{MARKER}-ssh")}),
        json!({"kind": "smtp", "username": "mailer", "password": format!("{MARKER}-smtp")}),
        json!({"kind": "windows", "username": "monitor", "password": format!("{MARKER}-windows"),
               "domain": "EXAMPLE", "auth": "ntlm"}),
    ];
    let mut ids = Vec::new();
    for (i, cred) in inputs.iter().enumerate() {
        let r = t
            .admin
            .post(
                "/api/v1/credentials",
                json!({"name": format!("cred {i}"), "credential": cred}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        ids.push(r.json["id"].as_str().expect("id").to_owned());
    }
    let bad = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "x", "credential": {"kind": "secret", "value": format!("{MARKER}-bad"), "more": 1}}),
        )
        .await;
    assert!(bad.status.is_client_error(), "{}", bad.text);

    // Sensors that use credentials, a webhook whose URL is the secret, a push sensor whose
    // token is in the path, a heartbeat URL and an SMTP login.
    let g = t.group("Servers").await;
    let hook = t
        .webhook(
            "ops",
            &format!("https://hooks.example/{MARKER}-hook?key={MARKER}-key"),
        )
        .await;
    t.settings(
        "group",
        &g,
        json!({"notify": [{"destination": hook}], "snmp_credential": ids[1],
               "ssh_credential": ids[2], "windows_credential": ids[4]}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let ping = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.script.set(
        "192.0.2.10",
        "tcp_port",
        Behave::Fail(FailureKind::Unreachable, "refused by the target"),
    );
    let push = t
        .sensor(
            &d,
            "http_push",
            "Job",
            json!({"grace_secs": 20, "stale_is_failure": true}),
        )
        .await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{push}/push-token"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let push_token = r.json["token"].as_str().expect("token").to_owned();
    let r = t
        .admin
        .patch(
            "/api/v1/settings",
            json!({"smtp": {"host": "mail.example.org", "port": 587, "tls": "start_tls",
                            "from": "pw@example.org", "credential_id": ids[3]},
                   "heartbeat": {"url": format!("https://hb.example.org/ping/{MARKER}-beat"),
                                 "interval_secs": 60}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = t
        .admin
        .post("/api/v1/probes", json!({"name": "Branch"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let pairing = r.json["pairing_token"]
        .as_str()
        .expect("pairing")
        .to_owned();
    let probe_id = r.json["probe"]["id"].as_str().expect("probe id").to_owned();

    t.start().await;
    t.caught_up().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        !tr.of_type("opened").is_empty()
    })
    .await;

    // Requests that carry secrets in the path, the query, a header and a body.
    let r = t
        .admin
        .post(
            &format!("/api/v1/push/{push_token}?secret={MARKER}-q"),
            json!({"status": "ok", "message": format!("{MARKER}-body"), "values": {"rows": 3}}),
        )
        .await;
    assert!(
        r.status.is_success() || r.status.is_client_error(),
        "{}",
        r.text
    );
    let r = t
        .admin
        .request_with_header(
            Method::GET,
            &format!("/api/v1/tree?token={MARKER}-t"),
            None,
            Some(("authorization", &format!("Bearer pwt_{MARKER}-api"))),
        )
        .await;
    assert!(r.status.is_client_error() || r.status.is_success());
    let mut anon = t.app.client();
    let r = anon
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": format!("{MARKER}-guess")}),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);
    let r = t
        .admin
        .post(
            &format!("/api/v1/probes/{probe_id}/pairing-token"),
            json!({"x": format!("{MARKER}-x")}),
        )
        .await;
    assert!(r.status.is_client_error() || r.status.is_success());
    for p in [
        "/api/v1/credentials",
        "/api/v1/destinations",
        "/api/v1/settings",
        "/api/v1/audit?limit=100",
        "/api/v1/timeline?limit=100",
        "/api/v1/system/status",
    ] {
        let r = t.admin.get(p).await;
        assert!(r.status.is_success(), "{p}: {}", r.text);
    }
    t.advance(70).await;
    let _ = (ping, d);

    // Wait for polls, requests, a delivery and the metrics to have gone out.
    assert!(
        collector
            .wait_for(15, |c| {
                let spans = c.spans();
                spans.iter().any(|s| s.name == "poll")
                    && spans.iter().any(|s| s.name == "notification.deliver")
                    && spans
                        .iter()
                        .any(|s| s.name.starts_with("POST /api/v1/credentials"))
                    && !c.logs().is_empty()
                    && !c.latest_metrics().is_empty()
            })
            .await,
        "not everything was exported in time"
    );
    t.finish().await;
    session.finish().await;

    let all = collector.everything_exported();
    assert!(
        all.len() > 2_000,
        "too little was exported to mean anything: {}",
        all.len()
    );
    for secret in [
        MARKER,
        HEADER_MARKER,
        crate::common::ADMIN_PASSWORD,
        push_token.as_str(),
        pairing.as_str(),
    ] {
        assert!(!all.contains(secret), "{secret} was exported");
    }
    // The collector did get the authorisation header: it is for it.
    assert!(collector.requests().iter().all(|r| {
        r.headers
            .iter()
            .any(|(k, v)| k == "authorization" && v.contains(HEADER_MARKER))
    }));
    // And every log record the exporter produced about itself stayed out of the logs.
    assert!(
        !all.contains("telemetry export"),
        "the exporter exported its own events"
    );
}

/// The scan above is only worth something if it can fail: a marker that is logged on purpose
/// does arrive, so a marker that arrived would be found.
#[tokio::test]
async fn the_leak_scan_finds_a_marker_that_is_logged_on_purpose() {
    let _serial = serial().await;
    let collector = Collector::start(Mode::Ok).await;
    let endpoint = collector.endpoint();
    let session = Session::start(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_TRACES_SAMPLER", "always_on"),
        ("OTEL_BSP_SCHEDULE_DELAY", "50"),
    ])
    .expect("telemetry starts");
    let in_field = format!("{MARKER}-in-a-field");
    tracing::info!(note = %in_field, "{MARKER}-in-a-message");
    let in_span = format!("{MARKER}-in-a-span");
    drop(probeward_server::otel_span!(
        "canary",
        probeward.canary = %in_span
    ));
    session.finish().await;
    let all = collector.everything_exported();
    for place in ["-in-a-message", "-in-a-field", "-in-a-span"] {
        assert!(
            all.contains(&format!("{MARKER}{place}")),
            "{place} was not exported"
        );
    }
}
