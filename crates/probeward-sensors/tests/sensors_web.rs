//! DNS, HTTP content, Prometheus and REST sensors against scripted clients.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::dns::{DnsAnswer, DnsRecord, Rcode};
use probeward_sensors::proto::web::WebResponse;
use probeward_sensors::testing::{FakeDns, FakeWeb, Fakes, web_response};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn secret(v: &str) -> Credential {
    Credential::Secret { value: v.into() }
}

async fn run(
    kind: &str,
    params: Value,
    f: &Fakes,
    cred: Option<Credential>,
    secs: i64,
    prev: Option<Value>,
) -> probeward_sensors::PollOutput {
    build(kind, params).poll(&f.ctx(cred, at(secs)), prev).await
}

// ------------------------------------------------------------------------------- DNS

fn dns_answer(rcode: Rcode, records: &[(&str, &str)]) -> Result<DnsAnswer, ProtoError> {
    Ok(DnsAnswer {
        rcode,
        records: records
            .iter()
            .map(|(t, d)| DnsRecord {
                rtype: (*t).into(),
                ttl: 300,
                data: (*d).into(),
            })
            .collect(),
        elapsed: Duration::from_millis(7),
    })
}

fn dns_host(name: &str, rtype: &str, a: Result<DnsAnswer, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.dns =
        Arc::new(FakeDns::new(vec!["192.0.2.53:53".parse().expect("addr")]).answer(name, rtype, a));
    f
}

#[tokio::test]
async fn dns_answers_count_and_expected_values() {
    let f = dns_host(
        "www.example.org",
        "A",
        dns_answer(Rcode::NoError, &[("A", "192.0.2.7"), ("A", "192.0.2.8")]),
    );
    let ok = run(
        "dns",
        json!({"name": "www.example.org", "expected": ["192.0.2.8"]}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(value(&ok, "answer_count"), 2.0);
    assert_eq!(value(&ok, "response_ms"), 7.0);
    assert_eq!(verdict(&ok), None);
    assert_channels_declared("dns", &ok);
    // The system resolver is asked when none is given.
    assert_eq!(f.dns.queries()[0].server.to_string(), "192.0.2.53:53");

    let missing = run(
        "dns",
        json!({"name": "www.example.org", "expected": ["192.0.2.99"]}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&missing), Some(Health::Down));
    assert!(
        message(&missing).contains("192.0.2.99"),
        "{}",
        message(&missing)
    );
}

#[tokio::test]
async fn dns_tells_nxdomain_nodata_servfail_refused_and_silence_apart() {
    let name = "www.example.org";
    let p = json!({"name": name});

    let nx = run(
        "dns",
        p.clone(),
        &dns_host(name, "A", dns_answer(Rcode::NxDomain, &[])),
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&nx), Some(Health::Down));
    assert!(message(&nx).starts_with("NXDOMAIN"), "{}", message(&nx));
    assert_eq!(value(&nx, "answer_count"), 0.0);

    let nodata = run(
        "dns",
        p.clone(),
        &dns_host(name, "A", dns_answer(Rcode::NoError, &[])),
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&nodata), Some(Health::Down));
    assert!(
        message(&nodata).contains("no A records"),
        "{}",
        message(&nodata)
    );

    let serv = run(
        "dns",
        p.clone(),
        &dns_host(name, "A", dns_answer(Rcode::ServFail, &[])),
        None,
        0,
        None,
    )
    .await;
    let (k, m) = failure(&serv);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.starts_with("SERVFAIL"), "{m}");

    let refused = run(
        "dns",
        p.clone(),
        &dns_host(name, "A", dns_answer(Rcode::Refused, &[])),
        None,
        0,
        None,
    )
    .await;
    assert!(failure(&refused).1.starts_with("REFUSED"));

    let silent = run(
        "dns",
        p.clone(),
        &dns_host(name, "A", Err(ProtoError::timeout("no answer"))),
        None,
        0,
        None,
    )
    .await;
    assert_eq!(failure(&silent).0, FailureKind::Timeout);
}

#[tokio::test]
async fn dns_resolver_choice_and_validation() {
    let name = "example.org";
    let f = dns_host(
        name,
        "MX",
        dns_answer(Rcode::NoError, &[("MX", "10 mail.example.org")]),
    );
    let out = run(
        "dns",
        json!({"name": name, "record_type": "MX", "resolver": "198.51.100.1", "port": 5353, "expected": ["10 Mail.Example.Org."]}),
        &f, None, 0, None,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(f.dns.queries()[0].server.to_string(), "198.51.100.1:5353");
    // The device itself can be the resolver.
    let _ = run(
        "dns",
        json!({"name": name, "record_type": "MX", "query_target": true}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(f.dns.queries()[1].server.to_string(), "192.0.2.10:53");

    let none = Fakes::new();
    let out = run("dns", json!({"name": name}), &none, None, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Config);

    let r = probeward_sensors::Registry::new();
    for bad in [
        json!({"name": ""}),
        json!({"name": "a..b"}),
        json!({"name": "x.org", "port": 0}),
        json!({"name": "x.org", "resolver": "192.0.2.1", "query_target": true}),
        json!({"name": "x.org", "record_type": "SOA"}),
        json!({"name": "x.org", "expected": [""]}),
    ] {
        assert!(r.validate("dns", &bad).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------- HTTP content

fn web_host(url: &str, resp: Result<WebResponse, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(url, resp));
    f
}

const URL: &str = "https://192.0.2.10:443/health";

#[tokio::test]
async fn http_content_checks_status_text_and_regex() {
    let body = "{\"status\": \"ok\", \"version\": \"3.14.1\"}";
    let f = web_host(URL, Ok(web_response(200, body)));
    let p = json!({"path": "/health", "must_contain": "\"status\": \"ok\"", "must_not_contain": "error", "must_match": "version\": \"3\\.\\d+", "must_not_match": "(?i)degraded"});
    let out = run("http_content", p, &f, None, 0, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "content_match"), 1.0);
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(value(&out, "body_bytes"), body.len() as f64);
    assert_channels_declared("http_content", &out);

    for (p, needle) in [
        (
            json!({"path": "/health", "must_contain": "healthy"}),
            "does not contain \"healthy\"",
        ),
        (
            json!({"path": "/health", "must_not_contain": "ok"}),
            "contains \"ok\", which it must not",
        ),
        (
            json!({"path": "/health", "must_match": "^nope"}),
            "does not match /^nope/",
        ),
        (
            json!({"path": "/health", "must_not_match": "version"}),
            "matches /version/",
        ),
    ] {
        let out = run("http_content", p, &f, None, 0, None).await;
        assert_eq!(verdict(&out), Some(Health::Down));
        assert_eq!(value(&out, "content_match"), 0.0);
        assert!(message(&out).contains(needle), "{}", message(&out));
    }
}

#[tokio::test]
async fn http_content_bad_status_and_no_content_channel_without_a_check() {
    let f = web_host(URL, Ok(web_response(503, "down")));
    let out = run(
        "http_content",
        json!({"path": "/health"}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("HTTP 503 is not in the expected set"));
    assert!(!channels(&out).contains_key("content_match"));
    let ok = run(
        "http_content",
        json!({"path": "/health", "expected_status": ["503"]}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&ok), None);
}

#[tokio::test]
async fn http_content_search_is_capped_and_says_so() {
    let big = format!("{}needle", "x".repeat(5000));
    let f = web_host(URL, Ok(web_response(200, &big)));
    let out = run(
        "http_content",
        json!({"path": "/health", "must_contain": "needle", "max_body_bytes": 1024}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("only the first 1024 bytes"),
        "{}",
        message(&out)
    );
    let req = &f.web.requests()[0];
    assert_eq!(req.max_body, 1024);
}

#[tokio::test]
async fn http_content_sends_headers_and_the_secret_but_never_shows_it() {
    let f = web_host(URL, Ok(web_response(200, "fine")));
    let p = json!({"path": "/health", "headers": [{"name": "Accept", "value": "text/html"}], "auth": {"type": "bearer"}, "must_contain": "fine"});
    let out = run(
        "http_content",
        p.clone(),
        &f,
        Some(secret("s3cr3t-token")),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None);
    let req = &f.web.requests()[0];
    assert!(req.headers.contains(&("Accept".into(), "text/html".into())));
    assert!(
        req.headers
            .contains(&("Authorization".into(), "Bearer s3cr3t-token".into()))
    );
    assert!(!format!("{out:?}").contains("s3cr3t-token"));
    assert!(!format!("{req:?}").contains("s3cr3t-token"));

    // A header-style secret.
    let p = json!({"path": "/health", "auth": {"type": "header", "name": "X-Custom-Auth", "prefix": "Key "}});
    let _ = run("http_content", p, &f, Some(secret("abc")), 0, None).await;
    assert!(
        f.web.requests()[1]
            .headers
            .contains(&("X-Custom-Auth".into(), "Key abc".into()))
    );

    // Auth asked for and no secret, or the wrong kind of credential: a configuration failure.
    let none = run(
        "http_content",
        json!({"path": "/health", "auth": {"type": "bearer"}}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(failure(&none).0, FailureKind::Config);
    let wrong = run(
        "http_content",
        json!({"path": "/health", "auth": {"type": "bearer"}}),
        &f,
        Some(common_ssh()),
        0,
        None,
    )
    .await;
    assert_eq!(failure(&wrong).0, FailureKind::Config);
}

fn common_ssh() -> Credential {
    probeward_sensors::testing::ssh_password()
}

#[tokio::test]
async fn http_content_does_not_send_the_secret_to_another_host_after_a_redirect() {
    let mut redirect = web_response(302, "");
    redirect.headers = vec![("location".into(), "https://elsewhere.example/next".into())];
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(URL, Ok(redirect)).route(
        "https://elsewhere.example/next",
        Ok(web_response(200, "ok")),
    ));
    let p = json!({"path": "/health", "auth": {"type": "bearer"}});
    let out = run("http_content", p, &f, Some(secret("tok")), 0, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let seen = f.web.requests();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].headers.iter().any(|(k, _)| k == "Authorization"));
    assert!(seen[1].headers.iter().all(|(k, _)| k != "Authorization"));
    assert_eq!(seen[1].connect_addr, None);
}

#[tokio::test]
async fn http_content_validation_refuses_credentials_in_clear_and_bad_patterns() {
    let r = probeward_sensors::Registry::new();
    for bad in [
        json!({"headers": [{"name": "Authorization", "value": "Bearer x"}]}),
        json!({"headers": [{"name": "X-Api-Key", "value": "x"}]}),
        json!({"headers": [{"name": "Host", "value": "evil"}]}),
        json!({"method": "HEAD", "must_contain": "x"}),
        json!({"must_match": "("}),
        json!({"must_contain": ""}),
        json!({"path": "no-slash"}),
        json!({"max_body_bytes": 0}),
        json!({"json_body": "{}"}),
        json!({"method": "POST", "json_body": "not json"}),
        json!({"auth": {"type": "header", "name": "bad name"}}),
    ] {
        assert!(r.validate("http_content", &bad).is_err(), "{bad}");
    }
    r.validate(
        "http_content",
        &json!({"method": "POST", "json_body": "{\"a\":1}", "must_contain": "x"}),
    )
    .expect("valid");
}

#[tokio::test]
async fn http_content_connection_failures_are_collection_failures() {
    let f = web_host(
        URL,
        Err(ProtoError::unreachable(
            "cannot connect: connection refused",
        )),
    );
    let out = run(
        "http_content",
        json!({"path": "/health"}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

// ---------------------------------------------------------------------- Prometheus

const METRICS: &str = r#"# HELP node_load1 1m load average.
# TYPE node_load1 gauge
node_load1 0.52
# TYPE node_filesystem_avail_bytes gauge
node_filesystem_avail_bytes{device="/dev/sda1",mountpoint="/"} 1.5e+10
node_filesystem_avail_bytes{device="/dev/sdb1",mountpoint="/data"} 2.0e+11
# TYPE http_requests_total counter
http_requests_total{code="200"} 1000
http_requests_total{code="500"} 5
"#;

const MURL: &str = "http://192.0.2.10:9100/metrics";

fn exporter(body: &str) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().ok(MURL, body));
    f
}

fn prom(select: Value) -> Value {
    json!({"port": 9100, "select": select})
}

#[tokio::test]
async fn prometheus_selects_series_by_name_and_labels() {
    let f = exporter(METRICS);
    let p = prom(json!([
        {"key": "load", "metric": "node_load1"},
        {"key": "root_free", "metric": "node_filesystem_avail_bytes", "labels": [{"label": "mountpoint", "op": "eq", "value": "/"}]},
        {"key": "data_free_mb", "metric": "node_filesystem_avail_bytes", "labels": [{"label": "device", "op": "re", "value": "/dev/sdb.*"}], "scale": 0.000001},
        {"key": "all_free", "metric": "node_filesystem_avail_bytes", "aggregate": "sum"},
        {"key": "fs_count", "metric": "node_filesystem_avail_bytes", "aggregate": "count"},
        {"key": "not_root", "metric": "node_filesystem_avail_bytes", "labels": [{"label": "mountpoint", "op": "ne", "value": "/"}]},
        {"key": "errors", "metric": "http_requests_total", "labels": [{"label": "code", "op": "nre", "value": "2.."}]},
    ]));
    let out = run("prometheus", p, &f, None, 0, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "load"), 0.52);
    assert_eq!(value(&out, "root_free"), 1.5e10);
    assert!((value(&out, "data_free_mb") - 200_000.0).abs() < 1e-6);
    assert_eq!(value(&out, "all_free"), 2.15e11);
    assert_eq!(value(&out, "fs_count"), 2.0);
    assert_eq!(value(&out, "not_root"), 2.0e11);
    assert_eq!(value(&out, "errors"), 5.0);
    assert_eq!(value(&out, "series_total"), 5.0);
    // The two reserved channels are declared; the selected ones are the operator's.
    for key in ["scrape_ms", "series_total"] {
        assert!(channels(&out).contains_key(key));
    }
}

#[tokio::test]
async fn prometheus_an_ambiguous_or_missing_series_is_down_not_silently_wrong() {
    let f = exporter(METRICS);
    let p = prom(json!([{"key": "free", "metric": "node_filesystem_avail_bytes"}]));
    let out = run("prometheus", p, &f, None, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("2 series match"),
        "{}",
        message(&out)
    );
    assert!(is_unknown(&out, "free"));

    let p = prom(
        json!([{"key": "x", "metric": "no_such_metric"}, {"key": "y", "metric": "node_load1"}]),
    );
    let out = run("prometheus", p, &f, None, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("no series matches no_such_metric"));
    assert_eq!(value(&out, "y"), 0.52);

    let p = prom(json!([{"key": "x", "metric": "no_such_metric", "required": false}]));
    assert_eq!(
        verdict(&run("prometheus", p, &f, None, 0, None).await),
        None
    );
}

#[tokio::test]
async fn prometheus_counters_become_rates_and_a_reset_is_unknown() {
    let p = prom(
        json!([{"key": "req_rate", "metric": "http_requests_total", "labels": [{"label": "code", "op": "eq", "value": "200"}], "rate": true}]),
    );
    let f = exporter("http_requests_total{code=\"200\"} 1000\n");
    let first = run("prometheus", p.clone(), &f, None, 0, None).await;
    assert!(is_unknown(&first, "req_rate"));
    let f = exporter("http_requests_total{code=\"200\"} 1600\n");
    let second = run("prometheus", p.clone(), &f, None, 60, first.state.clone()).await;
    assert_eq!(value(&second, "req_rate"), 10.0);
    let f = exporter("http_requests_total{code=\"200\"} 5\n");
    let reset = run("prometheus", p.clone(), &f, None, 120, second.state.clone()).await;
    assert!(is_unknown(&reset, "req_rate"));
    // The reset sample becomes the new baseline.
    let f = exporter("http_requests_total{code=\"200\"} 65\n");
    let after = run("prometheus", p, &f, None, 180, reset.state.clone()).await;
    assert_eq!(value(&after, "req_rate"), 1.0);
}

#[tokio::test]
async fn prometheus_failures_and_caps() {
    let p = prom(json!([{"key": "load", "metric": "node_load1"}]));
    // Not Prometheus text.
    let out = run(
        "prometheus",
        p.clone(),
        &exporter("<html>hello</html>\n"),
        None,
        0,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
    // Body over the cap.
    let big = format!("{}\n", "node_load1 1\n".repeat(200));
    let mut params = p.clone();
    params["max_body_bytes"] = json!(1024);
    let out = run("prometheus", params, &exporter(&big), None, 0, None).await;
    assert!(
        failure(&out).1.contains("larger than 1024 bytes"),
        "{}",
        failure(&out).1
    );
    // Series cap.
    let many = "m 1\n".repeat(probeward_sensors::sensors::prometheus::MAX_SERIES + 1);
    let mut params = p.clone();
    params["max_body_bytes"] = json!(16 * 1024 * 1024);
    let out = run("prometheus", params, &exporter(&many), None, 0, None).await;
    assert!(failure(&out).1.contains("series"), "{}", failure(&out).1);
    // Refused token.
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(MURL, Ok(web_response(401, "no"))));
    let mut params = p.clone();
    params["auth"] = json!({"type": "bearer"});
    let out = run("prometheus", params, &f, Some(secret("t")), 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
    // Bearer token reaches the request.
    let f = exporter(METRICS);
    let mut params = p;
    params["auth"] = json!({"type": "bearer"});
    let _ = run("prometheus", params, &f, Some(secret("tok123")), 0, None).await;
    assert!(
        f.web.requests()[0]
            .headers
            .contains(&("Authorization".into(), "Bearer tok123".into()))
    );
}

#[test]
fn prometheus_validation() {
    let r = probeward_sensors::Registry::new();
    let one = |v: Value| json!({"select": [v]});
    for bad in [
        json!({"select": []}),
        one(json!({"key": "Bad Key", "metric": "m"})),
        one(json!({"key": "scrape_ms", "metric": "m"})),
        one(json!({"key": "a", "metric": "1bad"})),
        one(json!({"key": "a", "metric": "m", "scale": 0})),
        one(
            json!({"key": "a", "metric": "m", "labels": [{"label": "l", "op": "re", "value": "("}]}),
        ),
        one(json!({"key": "a", "metric": "m", "rate": true, "aggregate": "count"})),
        json!({"select": [{"key": "a", "metric": "m"}, {"key": "a", "metric": "n"}]}),
        json!({"select": [{"key": "a", "metric": "m"}], "unknown": 1}),
    ] {
        assert!(r.validate("prometheus", &bad).is_err(), "{bad}");
    }
    r.validate("prometheus", &one(json!({"key": "a", "metric": "m"})))
        .expect("valid");
}

// ------------------------------------------------------------------------ REST JSON

const RURL: &str = "https://192.0.2.10:443/api/status";

fn rest_host(body: &str) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().ok(RURL, body));
    f
}

const DOC: &str = r#"{"status":"running","queue":{"depth":12,"workers":[3,4]},"healthy":true,"version":"2.1","a.b":7}"#;

#[tokio::test]
async fn rest_json_maps_paths_value_maps_and_expected_values() {
    let f = rest_host(DOC);
    let p = json!({"path": "/api/status", "channels": [
        {"key": "depth", "path": "queue.depth"},
        {"key": "workers_1", "path": "/queue/workers/1", "scale": 10},
        {"key": "state", "path": "status", "value_map": [{"from": "running", "to": 1}, {"from": "stopped", "to": 0}], "expected": "running"},
        {"key": "healthy", "path": "healthy", "expected": true},
        {"key": "dotted", "path": "/a.b"},
        {"key": "version", "path": "version"},
    ]});
    let out = run("rest_json", p, &f, None, 0, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "depth"), 12.0);
    assert_eq!(value(&out, "workers_1"), 40.0);
    assert_eq!(value(&out, "state"), 1.0);
    assert_eq!(value(&out, "healthy"), 1.0);
    assert_eq!(value(&out, "dotted"), 7.0);
    assert_eq!(value(&out, "version"), 2.1);
    assert!(channels(&out).contains_key("response_ms"));
}

#[tokio::test]
async fn rest_json_unexpected_missing_and_unmapped_values_are_down() {
    let f = rest_host(DOC);
    let out = run("rest_json", json!({"path": "/api/status", "channels": [{"key": "s", "path": "status", "expected": "stopped"}]}), &f, None, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("running") && message(&out).contains("stopped"));

    let out = run(
        "rest_json",
        json!({"path": "/api/status", "channels": [{"key": "m", "path": "nope.here"}]}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "m"));
    let opt = run("rest_json", json!({"path": "/api/status", "channels": [{"key": "m", "path": "nope.here", "required": false}]}), &f, None, 0, None).await;
    assert_eq!(verdict(&opt), None);

    let out = run(
        "rest_json",
        json!({"path": "/api/status", "channels": [{"key": "s", "path": "status"}]}),
        &f,
        None,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("not a number"), "{}", message(&out));
}

#[tokio::test]
async fn rest_json_failures() {
    let p = json!({"path": "/api/status", "auth": {"type": "basic"}, "channels": [{"key": "d", "path": "queue.depth"}]});
    let out = run(
        "rest_json",
        p.clone(),
        &rest_host("not json"),
        Some(secret("u:p")),
        0,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(RURL, Ok(web_response(403, "no"))));
    let out = run("rest_json", p.clone(), &f, Some(secret("u:p")), 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(RURL, Ok(web_response(500, "oops"))));
    assert_eq!(
        failure(&run("rest_json", p.clone(), &f, Some(secret("u:p")), 0, None).await).0,
        FailureKind::Protocol
    );
    // Basic authentication needs user:password.
    let out = run(
        "rest_json",
        p.clone(),
        &rest_host(DOC),
        Some(secret("nopassword")),
        0,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    // And sends the encoded login, not the plain one.
    let f = rest_host(DOC);
    let _ = run("rest_json", p, &f, Some(secret("user:pass")), 0, None).await;
    assert!(
        f.web.requests()[0]
            .headers
            .contains(&("Authorization".into(), "Basic dXNlcjpwYXNz".into()))
    );
}

#[test]
fn rest_json_validation() {
    let r = probeward_sensors::Registry::new();
    let one = |v: Value| json!({"path": "/x", "channels": [v]});
    for bad in [
        json!({"path": "/x", "channels": []}),
        one(json!({"key": "A", "path": "a"})),
        one(json!({"key": "response_ms", "path": "a"})),
        one(json!({"key": "a", "path": "a..b"})),
        one(json!({"key": "a", "path": "a", "scale": 0})),
        one(json!({"key": "a", "path": "a", "expected": [1]})),
        one(json!({"key": "a", "path": "a", "value_map": [{"from": null, "to": 1}]})),
        json!({"path": "/x", "channels": [{"key": "a", "path": "a"}, {"key": "a", "path": "b"}]}),
    ] {
        assert!(r.validate("rest_json", &bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------------------------- Host names

/// A host name that is not a plain DNS name could aim the URL, and with it the credential, at
/// somewhere other than the stored address that the reach rules check. A device saved before
/// host names were checked fails its poll as misconfigured and nothing is sent.
#[tokio::test]
async fn web_sensors_send_nothing_when_the_host_name_could_name_another_address() {
    let sensors = [
        (
            "http_content",
            json!({"path": "/health", "auth": {"type": "bearer"}}),
        ),
        (
            "prometheus",
            json!({"port": 9100, "select": [{"key": "load", "metric": "node_load1"}], "auth": {"type": "bearer"}}),
        ),
        (
            "rest_json",
            json!({"path": "/api/status", "channels": [{"key": "s", "path": "status"}], "auth": {"type": "bearer"}}),
        ),
        ("redfish", json!({})),
        ("proxmox_node", json!({"node": "pve"})),
        ("http_status", json!({"path": "/health"})),
    ];
    for hostname in [
        "203.0.113.66",
        "x@203.0.113.66",
        "user:pw@203.0.113.66",
        "3405803842",
        "0xcb007142",
        "[2001:db8::66]",
        "attacker.example:8443",
        "attacker.example/x#",
        "attacker.example\\x",
    ] {
        for (kind, p) in &sensors {
            let f = Fakes::new();
            let secret = match *kind {
                "proxmox_node" => secret("root@pam!probeward=00000000-0000-0000-0000-000000000000"),
                "redfish" => secret("admin:pw"),
                _ => secret("tok"),
            };
            let mut ctx = f.ctx(Some(secret), at(0));
            ctx.target.hostname = Some(hostname.into());
            let out = build(kind, p.clone()).poll(&ctx, None).await;
            let (k, m) = failure(&out);
            assert_eq!(k, FailureKind::Config, "{kind} {hostname}: {m}");
            assert!(m.contains("host name"), "{kind} {hostname}: {m}");
            assert!(
                !m.contains(hostname),
                "{kind}: the message repeats {hostname}"
            );
            assert!(
                f.web.requests().is_empty(),
                "{kind} {hostname} sent a request"
            );
            assert!(
                f.http.seen.lock().expect("lock").is_empty(),
                "{kind} {hostname} sent a request"
            );
        }
    }
}

#[tokio::test]
async fn a_plain_host_name_is_still_used_in_the_url_and_pinned_to_the_address() {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().ok("https://web1.example.org:443/health", "fine"));
    let mut ctx = f.ctx(Some(secret("tok")), at(0));
    ctx.target.hostname = Some("web1.example.org".into());
    let out = build(
        "http_content",
        json!({"path": "/health", "auth": {"type": "bearer"}}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(
        f.web.requests()[0].connect_addr,
        Some("192.0.2.10:443".parse().expect("addr"))
    );
}
