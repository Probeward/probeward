//! Telemetry is off unless an endpoint is configured: nothing is created, nothing runs and no
//! connection is made, however much else the process does.

use crate::harness::Rt;
use crate::support::{install, serial};
use axum::http::StatusCode;
use probeward_server::telemetry::config::{Role, TelemetryConfig};
use probeward_server::telemetry::{self, Telemetry};
use std::time::Duration;

#[tokio::test]
async fn without_an_endpoint_nothing_is_created_nothing_runs_and_no_socket_is_opened() {
    let _serial = serial().await;
    install();
    // Somebody's collector, listening, that must never hear from us.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let url = format!("http://{addr}");

    // Three ways of not exporting: nothing set, settings without an endpoint, and an endpoint
    // switched off by the standard variable.
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![],
        vec![
            ("OTEL_SERVICE_NAME", "x"),
            ("OTEL_TRACES_SAMPLER", "always_on"),
        ],
        vec![
            ("OTEL_EXPORTER_OTLP_ENDPOINT", url.as_str()),
            ("OTEL_SDK_DISABLED", "true"),
        ],
    ];
    let tasks_before = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    for pairs in &cases {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let config = TelemetryConfig::parse(Role::Core, &|k| m.get(k).cloned()).expect("valid");
        assert!(config.is_none());
        // No layer, no handle: there is nothing to start and nothing to stop.
        let none: Option<(telemetry::TelemetryLayer, Telemetry)> = telemetry::init(config);
        assert!(none.is_none());
    }
    assert!(!telemetry::active());
    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        tasks_before,
        "no exporter task exists"
    );

    // Run the whole product for a while: runtime, requests, polls, deliveries.
    let mut t = Rt::new().await;
    t.start().await;
    for _ in 0..20 {
        let r = t.admin.get("/api/v1/system/status").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json["telemetry"]["enabled"], false, "{}", r.text);
        assert_eq!(r.json["telemetry"]["state"], "off", "{}", r.text);
        assert!(r.json["telemetry"]["endpoint"].is_null());
    }
    t.advance(70).await;
    telemetry::poll_finished("ping", "ok", 0.01);
    telemetry::http_request("GET", Some("/x"), 200, 0.01);
    t.finish().await;

    // The listener never saw a connection.
    let heard = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
    assert!(heard.is_err(), "something connected to the collector");
}
