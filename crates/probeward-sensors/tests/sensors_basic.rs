//! Ping, TCP port, HTTP status and TLS certificate sensors against scripted protocol fakes.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::http::HttpResponse;
use probeward_sensors::testing::{FakeHttp, FakeIcmp, FakeTcp, FakeTls, Fakes, http_response};
use rcgen::{CertificateParams, Issuer, KeyPair, date_time_ymd};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

fn ms(n: u64) -> Option<Duration> {
    Some(Duration::from_millis(n))
}

// ---------------------------------------------------------------- ping

#[tokio::test]
async fn ping_reports_rtt_and_loss() {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![ms(10), ms(20), None, ms(30)])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "rtt_avg_ms"), 20.0);
    assert_eq!(value(&out, "rtt_min_ms"), 10.0);
    assert_eq!(value(&out, "rtt_max_ms"), 30.0);
    assert_eq!(value(&out, "loss_pct"), 25.0);
    // Between the replies that arrived: |20 - 10| and |30 - 20|, so a lost one is skipped.
    assert_eq!(value(&out, "jitter_ms"), 10.0);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("ping", &out);
}

#[tokio::test]
async fn ping_jitter_is_the_mean_difference_between_consecutive_round_trips() {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![ms(10), ms(30), ms(20), ms(50)])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    // (20 + 10 + 30) / 3
    assert_eq!(value(&out, "jitter_ms"), 20.0);
    // The same spread in a steady order has the same average and a different jitter.
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![ms(10), ms(20), ms(30), ms(50)])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "jitter_ms"), 40.0 / 3.0);
}

#[tokio::test]
async fn ping_with_one_reply_has_no_jitter_and_says_nothing_about_it() {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![None, ms(12), None, None])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "loss_pct"), 75.0);
    assert!(
        !channels(&out).contains_key("jitter_ms"),
        "a single round trip has no neighbour to differ from"
    );
}

#[tokio::test]
async fn ping_total_loss_is_a_failed_poll() {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![None, None, None, None])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Timeout);
    assert!(msg.contains("100% packet loss"), "{msg}");
}

#[tokio::test]
async fn ping_probe_errors_are_passed_on_and_empty_answers_do_not_panic() {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Err(ProtoError::unreachable(
        "network is unreachable",
    ))]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);

    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![])]));
    let out = build("ping", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
}

#[tokio::test]
async fn ping_never_waits_longer_than_the_poll_timeout() {
    let mut f = Fakes::new();
    let icmp = Arc::new(FakeIcmp::new([Ok(vec![ms(1)])]));
    f.icmp = icmp.clone();
    let mut ctx = f.ctx(None, t0());
    ctx.timeout = Duration::from_millis(1500);
    let _ = build(
        "ping",
        json!({"count": 4, "spacing_ms": 300, "reply_timeout_ms": 5000}),
    )
    .poll(&ctx, None)
    .await;
    let req = icmp.requests.lock().expect("lock")[0].clone();
    let worst = req.spacing * 3 + req.reply_timeout;
    assert!(
        worst < ctx.timeout,
        "send window plus reply wait is {worst:?}"
    );
}

#[tokio::test]
async fn a_hanging_client_is_cut_off_at_the_poll_timeout() {
    struct Hang;
    #[async_trait::async_trait]
    impl probeward_sensors::proto::icmp::IcmpClient for Hang {
        async fn ping(
            &self,
            _: &probeward_sensors::proto::icmp::PingRequest,
        ) -> Result<Vec<Option<Duration>>, ProtoError> {
            std::future::pending().await
        }
    }
    let f = Fakes::new();
    let hang: Arc<dyn probeward_sensors::proto::icmp::IcmpClient> = Arc::new(Hang);
    let mut ctx = f.ctx(None, t0());
    ctx.clients.icmp = hang;
    ctx.timeout = Duration::from_millis(200);
    let started = std::time::Instant::now();
    let prev = Some(json!({"keep": "me"}));
    let out = build("ping", json!({})).poll(&ctx, prev.clone()).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    assert_eq!(out.state, prev, "a failed poll keeps the previous state");
}

#[tokio::test]
async fn a_panicking_client_becomes_an_internal_failure() {
    struct Boom;
    #[async_trait::async_trait]
    impl probeward_sensors::proto::tcp::TcpClient for Boom {
        async fn connect(
            &self,
            _: std::net::SocketAddr,
            _: Duration,
            _: Option<probeward_sensors::proto::tcp::BannerRead>,
        ) -> Result<probeward_sensors::proto::tcp::TcpConnection, ProtoError> {
            panic!("boom");
        }
    }
    let f = Fakes::new();
    let mut ctx = f.ctx(None, t0());
    ctx.clients.tcp = Arc::new(Boom);
    let out = build("tcp_port", json!({"port": 22}))
        .poll(&ctx, None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Internal);
}

// ---------------------------------------------------------------- tcp_port

#[tokio::test]
async fn tcp_open_port_reports_connect_time() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(FakeTcp::default().open(
        22,
        Duration::from_millis(7),
        Some("SSH-2.0-OpenSSH_9.9"),
    ));
    let out = build("tcp_port", json!({"port": 22}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "connect_ms"), 7.0);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("tcp_port", &out);
}

#[tokio::test]
async fn tcp_refused_and_timeout_are_failed_polls() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(FakeTcp::default().fail(25, ProtoError::timeout("no answer")));
    let ctx = f.ctx(None, t0());
    // Port 99 is not scripted, so the fake refuses.
    let out = build("tcp_port", json!({"port": 99}))
        .poll(&ctx, None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Unreachable);
    assert!(msg.contains("refused"), "{msg}");
    let out = build("tcp_port", json!({"port": 25}))
        .poll(&ctx, None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
}

#[tokio::test]
async fn tcp_banner_check() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(
        FakeTcp::default()
            .open(
                22,
                Duration::from_millis(3),
                Some("SSH-2.0-OpenSSH_9.9\r\n"),
            )
            .open(25, Duration::from_millis(3), Some("554 go away"))
            .open(110, Duration::from_millis(3), None),
    );
    let ctx = f.ctx(None, t0());
    let ok = build("tcp_port", json!({"port": 22, "expect_banner": "SSH-2.0"}))
        .poll(&ctx, None)
        .await;
    assert_eq!(verdict(&ok), None);
    let wrong = build("tcp_port", json!({"port": 25, "expect_banner": "220"}))
        .poll(&ctx, None)
        .await;
    assert_eq!(verdict(&wrong), Some(Health::Down));
    assert!(
        message(&wrong).contains("554 go away"),
        "{}",
        message(&wrong)
    );
    let silent = build("tcp_port", json!({"port": 110, "expect_banner": "+OK"}))
        .poll(&ctx, None)
        .await;
    assert_eq!(verdict(&silent), Some(Health::Down));
    assert!(message(&silent).contains("no greeting"));
}

// ---------------------------------------------------------------- http_status

fn redirect(status: u16, to: &str) -> HttpResponse {
    HttpResponse {
        location: Some(to.to_owned()),
        ..http_response(status, 5)
    }
}

#[tokio::test]
async fn http_ok_default_expectations() {
    let mut f = Fakes::new();
    f.http =
        Arc::new(FakeHttp::default().route("http://192.0.2.10:80/", Ok(http_response(200, 42))));
    let out = build("http_status", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(value(&out, "response_ms"), 42.0);
    assert_eq!(verdict(&out), None);
    assert!(
        !channels(&out).contains_key("body_bytes"),
        "off unless asked for"
    );
    assert_channels_declared("http_status", &out);
}

#[tokio::test]
async fn http_unexpected_status_is_down_but_a_successful_poll() {
    let mut f = Fakes::new();
    f.http = Arc::new(
        FakeHttp::default()
            .route("http://192.0.2.10:80/", Ok(http_response(503, 9)))
            .route("http://192.0.2.10:80/missing", Ok(http_response(404, 9))),
    );
    let ctx = f.ctx(None, t0());
    let out = build("http_status", json!({})).poll(&ctx, None).await;
    assert_eq!(value(&out, "status_code"), 503.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("503") && message(&out).contains("200-399"),
        "{}",
        message(&out)
    );

    // The same status is fine when the operator expects it.
    let out = build(
        "http_status",
        json!({"path": "/missing", "expected_status": ["404"]}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(verdict(&out), None);
    let out = build(
        "http_status",
        json!({"path": "/missing", "expected_status": ["2xx", "4xx"]}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn http_connection_failure_is_a_failed_poll() {
    let mut f = Fakes::new();
    f.http = Arc::new(FakeHttp::default().route(
        "http://192.0.2.10:80/",
        Err(ProtoError::unreachable(
            "cannot connect: connection refused",
        )),
    ));
    let out = build("http_status", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

#[tokio::test]
async fn http_follows_a_bounded_number_of_redirects() {
    let mut f = Fakes::new();
    f.http = Arc::new(
        FakeHttp::default()
            .route("http://192.0.2.10:80/", Ok(redirect(301, "/a")))
            .route(
                "http://192.0.2.10/a",
                Ok(redirect(302, "http://192.0.2.10/b")),
            )
            .route("http://192.0.2.10/b", Ok(http_response(200, 7)))
            // A loop, for the limit.
            .route("http://192.0.2.10:80/loop", Ok(redirect(302, "/loop2")))
            .route("http://192.0.2.10/loop2", Ok(redirect(302, "/loop2"))),
    );
    let ctx = f.ctx(None, t0());
    let out = build("http_status", json!({})).poll(&ctx, None).await;
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(
        value(&out, "response_ms"),
        5.0 + 5.0 + 7.0,
        "time adds up over the hops"
    );
    assert_eq!(verdict(&out), None);

    // With the limit at zero the redirect is judged as it is (3xx is in the default set).
    let out = build("http_status", json!({"max_redirects": 0}))
        .poll(&ctx, None)
        .await;
    assert_eq!(value(&out, "status_code"), 301.0);

    // A redirect loop ends at the limit, as Down, not as a hang.
    let out = build(
        "http_status",
        json!({"path": "/loop", "max_redirects": 3, "expected_status": ["2xx"]}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("3 redirects"), "{}", message(&out));
    let hops = f
        .http
        .seen
        .lock()
        .expect("lock")
        .iter()
        .filter(|r| r.url.contains("loop"))
        .count();
    assert_eq!(hops, 4);
}

#[tokio::test]
async fn http_redirect_without_location_fails() {
    let mut f = Fakes::new();
    f.http =
        Arc::new(FakeHttp::default().route("http://192.0.2.10:80/", Ok(http_response(302, 1))));
    let out = build("http_status", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn http_tls_verification_default_and_opt_out_and_pinning() {
    let mut f = Fakes::new();
    f.http = Arc::new(
        FakeHttp::default()
            .route(
                "https://192.0.2.10:443/",
                Ok(redirect(302, "https://elsewhere.example/x")),
            )
            .route("https://elsewhere.example/x", Ok(http_response(200, 1))),
    );
    let ctx = f.ctx(None, t0());
    let _ = build("http_status", json!({"scheme": "https"}))
        .poll(&ctx, None)
        .await;
    let _ = build(
        "http_status",
        json!({"scheme": "https", "verify_tls": false}),
    )
    .poll(&ctx, None)
    .await;
    let seen = f.http.seen.lock().expect("lock").clone();
    assert!(seen[0].verify_tls, "verification is on by default");
    assert!(!seen[2].verify_tls, "the sensor can opt out");
    assert_eq!(
        seen[0].connect_addr,
        Some("192.0.2.10:443".parse().expect("addr"))
    );
    assert_eq!(
        seen[1].connect_addr, None,
        "a redirect to another host is resolved normally"
    );
}

#[tokio::test]
async fn http_uses_the_hostname_for_the_url_and_pins_the_address() {
    let mut f = Fakes::new();
    f.http = Arc::new(
        FakeHttp::default().route("http://shop.example:8080/health", Ok(http_response(200, 1))),
    );
    let mut ctx = f.ctx(None, t0());
    ctx.target.hostname = Some("shop.example".into());
    let out = build("http_status", json!({"port": 8080, "path": "/health"}))
        .poll(&ctx, None)
        .await;
    assert_eq!(value(&out, "status_code"), 200.0);
    let seen = f.http.seen.lock().expect("lock").clone();
    assert_eq!(
        seen[0].connect_addr,
        Some("192.0.2.10:8080".parse().expect("addr"))
    );
}

#[tokio::test]
async fn http_body_size_when_asked() {
    let mut f = Fakes::new();
    f.http = Arc::new(FakeHttp::default().route(
        "http://192.0.2.10:80/",
        Ok(HttpResponse {
            body_bytes: Some(1234),
            ..http_response(200, 3)
        }),
    ));
    let out = build("http_status", json!({"measure_body_size": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "body_bytes"), 1234.0);
    assert_channels_declared("http_status", &out);
    assert!(f.http.seen.lock().expect("lock")[0].count_body);
}

// ---------------------------------------------------------------- tls_cert

struct Pki {
    leaf: Vec<u8>,
    intermediate: Vec<u8>,
}

fn pki(leaf_from: (i32, u8, u8), leaf_to: (i32, u8, u8), inter_to: (i32, u8, u8)) -> Pki {
    let ca_key = KeyPair::generate().expect("key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(inter_to.0, inter_to.1, inter_to.2);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test Intermediate");
    let ca = ca_params.self_signed(&ca_key).expect("ca");

    let leaf_key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["www.example.test".to_owned()]).expect("params");
    p.not_before = date_time_ymd(leaf_from.0, leaf_from.1, leaf_from.2);
    p.not_after = date_time_ymd(leaf_to.0, leaf_to.1, leaf_to.2);
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "www.example.test");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = p.signed_by(&leaf_key, &issuer).expect("leaf");
    Pki {
        leaf: leaf.der().to_vec(),
        intermediate: ca.der().to_vec(),
    }
}

fn tls_fakes(chain: Vec<Vec<u8>>) -> Fakes {
    let mut f = Fakes::new();
    f.tls = Arc::new(FakeTls::chain(chain));
    f
}

// The fixed clock t0() is 2027-01-15 08:00 UTC.

#[tokio::test]
async fn tls_days_until_expiry_of_leaf_and_earliest_in_chain() {
    let p = pki((2026, 12, 1), (2027, 4, 15), (2027, 2, 14));
    let f = tls_fakes(vec![p.leaf, p.intermediate]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let leaf = value(&out, "days_remaining");
    let chain = value(&out, "chain_days_remaining");
    assert!((89.0..90.0).contains(&leaf), "{leaf}");
    assert!((29.0..30.0).contains(&chain), "{chain}");
    assert_eq!(verdict(&out), None);
    assert_channels_declared("tls_cert", &out);
}

#[tokio::test]
async fn tls_expired_certificate_is_a_successful_poll_with_a_negative_value() {
    let p = pki((2025, 1, 1), (2026, 12, 1), (2030, 1, 1));
    let f = tls_fakes(vec![p.leaf, p.intermediate]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let leaf = value(&out, "days_remaining");
    assert!((-46.0..-45.0).contains(&leaf), "{leaf}");
    assert!(value(&out, "chain_days_remaining") < 0.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("expired"), "{}", message(&out));
}

#[tokio::test]
async fn tls_not_yet_valid_certificate_is_negative_too() {
    let p = pki((2027, 2, 1), (2028, 2, 1), (2030, 1, 1));
    let f = tls_fakes(vec![p.leaf, p.intermediate]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let leaf = value(&out, "days_remaining");
    assert!((-17.0..-16.0).contains(&leaf), "{leaf}");
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("not valid"), "{}", message(&out));
}

#[tokio::test]
async fn tls_expired_intermediate_shows_in_the_chain_channel_only() {
    let p = pki((2026, 12, 1), (2027, 4, 15), (2027, 1, 1));
    let f = tls_fakes(vec![p.leaf, p.intermediate]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert!(value(&out, "days_remaining") > 80.0);
    assert!(value(&out, "chain_days_remaining") < 0.0);
    assert_eq!(verdict(&out), Some(Health::Down));
}

#[tokio::test]
async fn tls_handshake_failure_and_garbage_are_failed_polls() {
    let mut f = Fakes::new();
    f.tls = Arc::new(FakeTls::failing(ProtoError::protocol(
        "TLS handshake failed: unexpected message",
    )));
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);

    let f = tls_fakes(vec![b"this is not DER".to_vec()]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("could not be parsed"), "{msg}");

    let f = tls_fakes(vec![]);
    let out = build("tls_cert", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}
