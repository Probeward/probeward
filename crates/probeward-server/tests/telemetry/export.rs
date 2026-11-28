//! What is exported, against a capturing collector in this process: the spans, the metrics, the
//! logs and the resource, and that they carry the structure an operator needs.

use crate::collector::{Collector, Mode, attr};
use crate::harness::{Behave, Rt};
use crate::support::{Session, serial};
use axum::http::{Method, StatusCode};
use probeward_model::FailureKind;
use probeward_server::telemetry::proto::{Metric, metric};
use probeward_server::telemetry::sources::CoreSource;
use probeward_server::telemetry::{self, layer::hex};
use serde_json::json;
use std::sync::Arc;

pub const FAST: [(&str, &str); 4] = [
    ("OTEL_TRACES_SAMPLER", "always_on"),
    ("OTEL_BSP_SCHEDULE_DELAY", "50"),
    ("OTEL_METRIC_EXPORT_INTERVAL", "200"),
    ("OTEL_EXPORTER_OTLP_TIMEOUT", "2000"),
];

fn env<'a>(endpoint: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut v = vec![("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)];
    v.extend(FAST);
    v.extend_from_slice(extra);
    v
}

fn names(ms: &[Metric]) -> Vec<&str> {
    ms.iter().map(|m| m.name.as_str()).collect()
}

fn all_attribute_text(ms: &[Metric]) -> String {
    let mut out = String::new();
    let kvs = |a: &[probeward_server::telemetry::proto::KeyValue], out: &mut String| {
        for kv in a {
            out.push_str(&format!("{kv:?}\n"));
        }
    };
    for m in ms {
        match &m.data {
            Some(metric::Data::Gauge(g)) => g
                .data_points
                .iter()
                .for_each(|p| kvs(&p.attributes, &mut out)),
            Some(metric::Data::Sum(s)) => s
                .data_points
                .iter()
                .for_each(|p| kvs(&p.attributes, &mut out)),
            Some(metric::Data::Histogram(h)) => {
                h.data_points
                    .iter()
                    .for_each(|p| kvs(&p.attributes, &mut out));
            }
            None => {}
        }
    }
    out
}

#[tokio::test]
async fn polls_requests_deliveries_and_snapshots_are_exported_and_linked() {
    let _serial = serial().await;
    let collector = Collector::start(Mode::Ok).await;
    let endpoint = collector.endpoint();
    let session = Session::start(&env(
        &endpoint,
        &[
            ("OTEL_SERVICE_NAME", "probeward-test"),
            ("OTEL_RESOURCE_ATTRIBUTES", "site=lab"),
        ],
    ))
    .expect("telemetry starts");

    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let hook = t.webhook("ops", "https://hooks.example/hook-path").await;
    t.settings("group", &g, json!({"notify": [{"destination": hook}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "tcp_port", "HTTP", json!({"port": 80})).await;
    t.script.set(
        "192.0.2.10",
        "tcp_port",
        Behave::Fail(FailureKind::Unreachable, "connection refused"),
    );
    t.start().await;
    telemetry::add_source(Arc::new(CoreSource {
        state: t.app.state.clone(),
    }));
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("the opening page", || async {
        !tr.of_type("opened").is_empty()
    })
    .await;

    // A caller's trace continues through the API.
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = "00f067aa0ba902b7";
    let r = t
        .admin
        .request_with_header(
            Method::GET,
            "/api/v1/system/status?token=QUERYSECRET",
            None,
            Some(("traceparent", &format!("00-{trace}-{parent}-01"))),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        r.json["telemetry"]["enabled"], true,
        "{}",
        r.json["telemetry"]
    );
    assert_eq!(
        r.json["telemetry"]["endpoint"],
        collector.addr.to_string().as_str()
    );
    let status_text = r.json["telemetry"].to_string();
    assert!(!status_text.contains("headers"), "{status_text}");

    // A log record that happens inside a span is correlated with it.
    {
        let span = probeward_server::otel_span!("test.inside");
        let _in = span.enter();
        tracing::warn!(marker = "inside-a-span", "something worth a log record");
    }

    assert!(
        collector
            .wait_for(15, |c| {
                let spans = c.spans();
                let has = |n: &str| spans.iter().any(|s| s.name == n);
                has("poll")
                    && has("notification.deliver")
                    && has("engine.snapshot.save")
                    && has("test.inside")
                    && spans
                        .iter()
                        .any(|s| s.name.starts_with("GET /api/v1/system/status"))
                    && names(&c.latest_metrics()).contains(&"probeward.notifications.attempts")
                    && all_attribute_text(&c.latest_metrics()).contains("/api/v1/system/status")
                    && !c.logs().is_empty()
            })
            .await,
        "spans {:?}, metrics {:?}",
        collector
            .spans()
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>(),
        names(&collector.latest_metrics())
    );

    let spans = collector.spans();
    // The caller's trace id and span id are the request span's trace and parent.
    let http = spans
        .iter()
        .find(|s| s.name == "GET /api/v1/system/status")
        .expect("request span");
    assert_eq!(hex(&http.trace_id), trace);
    assert_eq!(hex(&http.parent_span_id), parent);
    assert_eq!(
        attr(&http.attributes, "http.route"),
        Some("/api/v1/system/status")
    );
    assert_eq!(
        http.kind,
        probeward_server::telemetry::proto::span_kind::SERVER
    );
    let rendered = format!("{http:?}");
    assert!(!rendered.contains("QUERYSECRET"), "{rendered}");

    let poll = spans.iter().find(|s| s.name == "poll").expect("poll span");
    assert_eq!(
        attr(&poll.attributes, "probeward.sensor.kind"),
        Some("tcp_port")
    );
    assert_eq!(
        attr(&poll.attributes, "probeward.poll.outcome"),
        Some("unreachable")
    );
    assert_eq!(
        attr(&poll.attributes, "probeward.sensor.id"),
        Some(s.as_str())
    );
    assert_eq!(
        attr(&poll.attributes, "probeward.device.id"),
        Some(d.as_str())
    );
    assert_eq!(poll.status.as_ref().map(|s| s.code), Some(2));
    assert!(poll.end_time_unix_nano >= poll.start_time_unix_nano);
    // No message of the failure, which can quote the target.
    assert!(!format!("{poll:?}").contains("connection refused"));

    let deliver = spans
        .iter()
        .find(|s| s.name == "notification.deliver")
        .expect("delivery span");
    assert_eq!(
        attr(&deliver.attributes, "probeward.channel.kind"),
        Some("webhook")
    );
    assert_eq!(
        attr(&deliver.attributes, "probeward.delivery.outcome"),
        Some("delivered")
    );
    assert!(attr(&deliver.attributes, "probeward.incident.id").is_some());
    assert!(!format!("{deliver:?}").contains("hooks.example"));

    // The log record is correlated with the span it happened in.
    let inside = spans
        .iter()
        .find(|s| s.name == "test.inside")
        .expect("inside");
    let rec = collector
        .logs()
        .into_iter()
        .find(|l| attr(&l.attributes, "marker") == Some("inside-a-span"))
        .expect("the log record");
    assert_eq!(rec.trace_id, inside.trace_id);
    assert_eq!(rec.span_id, inside.span_id);
    assert_eq!(rec.severity_text, "WARN");
    assert!(attr(&rec.attributes, "code.namespace").is_some_and(|n| n.ends_with("export")));

    // Resource.
    let res = collector.resources();
    let a = &res[0].attributes;
    assert_eq!(attr(a, "service.name"), Some("probeward-test"));
    assert_eq!(attr(a, "site"), Some("lab"));
    assert_eq!(attr(a, "service.version"), Some(probeward_server::VERSION));
    assert_eq!(attr(a, "probeward.role"), Some("core"));
    assert!(attr(a, "service.instance.id").is_some());

    // Metrics: the documented names, and nothing that grows with the estate as an attribute.
    let ms = collector.latest_metrics();
    for want in [
        "probeward.polls.finished",
        "probeward.poll.duration",
        "probeward.engine.loop.lag",
        "probeward.engine.loop.iteration.duration",
        "probeward.polls.started",
        "probeward.samples.written",
        "probeward.journal.pending",
        "probeward.sensors",
        "probeward.incidents.open",
        "probeward.notifications.attempts",
        "probeward.notification.attempt.duration",
        "db.client.connection.count",
        "http.server.request.duration",
        "probeward.probes.connected",
        "probeward.build.info",
        "probeward.telemetry.dropped",
    ] {
        assert!(
            names(&ms).contains(&want),
            "{want} missing from {:?}",
            names(&ms)
        );
    }
    #[cfg(target_os = "linux")]
    for want in ["process.cpu.time", "process.memory.usage"] {
        assert!(names(&ms).contains(&want), "{want} missing");
    }
    let attrs = all_attribute_text(&ms);
    for forbidden in [
        s.as_str(),
        d.as_str(),
        "192.0.2.10",
        "web1",
        "hooks.example",
        "QUERYSECRET",
    ] {
        assert!(
            !attrs.contains(forbidden),
            "{forbidden} is a metric attribute: {attrs}"
        );
    }
    assert!(
        attrs.contains("tcp_port") && attrs.contains("/api/v1/system/status"),
        "{attrs}"
    );
    let open = ms
        .iter()
        .find(|m| m.name == "probeward.incidents.open")
        .expect("open");
    let Some(metric::Data::Gauge(g)) = &open.data else {
        panic!("a gauge");
    };
    assert_eq!(
        g.data_points[0].value,
        Some(probeward_server::telemetry::proto::number_data_point::Value::AsInt(1))
    );

    // And the page says so.
    let st = telemetry::status();
    assert_eq!(st.state, "ok", "{st:?}");
    assert_eq!(st.signals, vec!["traces", "metrics", "logs"]);
    assert_eq!(st.dropped, 0);

    t.finish().await;
    session.finish().await;
}

#[tokio::test]
async fn a_route_is_recorded_as_its_template_never_its_path() {
    let _serial = serial().await;
    let collector = Collector::start(Mode::Ok).await;
    let endpoint = collector.endpoint();
    let session = Session::start(&env(&endpoint, &[])).expect("telemetry starts");
    let mut t = Rt::new().await;
    t.start().await;
    let r = t
        .admin
        .post(
            "/api/v1/push/pwp_PUSHTOKENMARKER123",
            json!({"status": "ok"}),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);
    let r = t.admin.get("/api/v1/no-such-thing?a=PATHSECRET").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(
        collector
            .wait_for(10, |c| {
                c.spans()
                    .iter()
                    .any(|s| s.name == "POST /api/v1/push/{token}")
            })
            .await,
        "{:?}",
        collector
            .spans()
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>()
    );
    // Flush what is queued.
    t.finish().await;
    session.finish().await;
    let all = collector.everything_exported();
    assert!(
        !all.contains("PUSHTOKENMARKER"),
        "the push token was exported"
    );
    assert!(!all.contains("PATHSECRET"), "a query was exported");
    let push = collector
        .spans()
        .into_iter()
        .find(|s| s.name == "POST /api/v1/push/{token}")
        .expect("push span");
    assert_eq!(
        attr(&push.attributes, "http.route"),
        Some("/api/v1/push/{token}")
    );
}

#[tokio::test]
async fn the_default_sampler_keeps_few_root_traces_and_follows_a_callers_decision() {
    let _serial = serial().await;
    let collector = Collector::start(Mode::Ok).await;
    let endpoint = collector.endpoint();
    // No sampler named: parent-based, one in a hundred.
    let session = Session::start(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_BSP_SCHEDULE_DELAY", "50"),
        ("PROBEWARD_OTEL_SIGNALS", "traces"),
    ])
    .expect("telemetry starts");
    let mut t = Rt::new().await;
    t.start().await;
    for _ in 0..400 {
        let r = t.admin.get("/healthz").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    // A caller that sampled, and one that did not.
    let yes = "00-11111111111111111111111111111111-2222222222222222-01";
    let no = "00-33333333333333333333333333333333-4444444444444444-00";
    for tp in [yes, no] {
        t.admin
            .request_with_header(Method::GET, "/healthz", None, Some(("traceparent", tp)))
            .await;
    }
    t.finish().await;
    session.finish().await;
    let spans = collector.spans();
    let roots = spans.iter().filter(|s| s.parent_span_id.is_empty()).count();
    assert!(roots <= 25, "400 requests at 1% gave {roots} root spans");
    assert!(
        spans
            .iter()
            .any(|s| hex(&s.trace_id) == "11111111111111111111111111111111"),
        "a sampled caller's trace is kept"
    );
    assert!(
        !spans
            .iter()
            .any(|s| hex(&s.trace_id) == "33333333333333333333333333333333"),
        "an unsampled caller's trace is not"
    );
    assert!(collector.logs().is_empty() && collector.latest_metrics().is_empty());
}
