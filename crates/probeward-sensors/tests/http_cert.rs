//! Certificate expiry on the HTTP sensors: `cert_days_remaining` and `chain_days_remaining` on
//! `http_status` and `http_content` over HTTPS, from scripted clients and from local HTTPS
//! servers with generated certificates and the real clients.

mod common;

use chrono::Utc;
use common::servers;
use common::*;
use probeward_model::{FailureKind, Health, PollTarget};
use probeward_sensors::proto::http::HttpResponse;
use probeward_sensors::proto::pin::fingerprint_of;
use probeward_sensors::proto::web::WebResponse;
use probeward_sensors::testing::{FakeHttp, FakeWeb, Fakes, http_response, web_response};
use probeward_sensors::{Clients, PollContext, PollOutput};
use rcgen::{CertificateParams, DnType, Issuer, KeyPair, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CERT: &str = "cert_days_remaining";
const CHAIN: &str = "chain_days_remaining";

struct Pki {
    leaf: Vec<u8>,
    leaf_key: Vec<u8>,
    intermediate: Vec<u8>,
}

/// A leaf for www.example.test, localhost and 127.0.0.1, signed by an intermediate that
/// expires on its own date.
fn pki(leaf_from: (i32, u8, u8), leaf_to: (i32, u8, u8), inter_to: (i32, u8, u8)) -> Pki {
    let ca_key = KeyPair::generate().expect("key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(inter_to.0, inter_to.1, inter_to.2);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test Intermediate");
    let ca = ca_params.self_signed(&ca_key).expect("ca");

    let leaf_key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec![
        "www.example.test".to_owned(),
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .expect("params");
    p.not_before = date_time_ymd(leaf_from.0, leaf_from.1, leaf_from.2);
    p.not_after = date_time_ymd(leaf_to.0, leaf_to.1, leaf_to.2);
    p.distinguished_name
        .push(DnType::CommonName, "www.example.test");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = p.signed_by(&leaf_key, &issuer).expect("leaf");
    Pki {
        leaf: leaf.der().to_vec(),
        leaf_key: leaf_key.serialize_der(),
        intermediate: ca.der().to_vec(),
    }
}

// ------------------------------------------------------------------- scripted clients
//
// The fixed clock t0() is 2027-01-15 08:00 UTC.

fn with_certs(chain: &[&Vec<u8>]) -> Vec<Vec<u8>> {
    chain.iter().map(|c| (*c).clone()).collect()
}

fn http_fakes(routes: Vec<(&str, HttpResponse)>) -> Fakes {
    let mut fake = FakeHttp::default();
    for (url, r) in routes {
        fake = fake.route(url, Ok(r));
    }
    let mut f = Fakes::new();
    f.http = Arc::new(fake);
    f
}

fn web_fakes(routes: Vec<(&str, WebResponse)>) -> Fakes {
    let mut fake = FakeWeb::default();
    for (url, r) in routes {
        fake = fake.route(url, Ok(r));
    }
    let mut f = Fakes::new();
    f.web = Arc::new(fake);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes) -> PollOutput {
    build(kind, params).poll(&f.ctx(None, t0()), None).await
}

#[tokio::test]
async fn https_reports_the_days_of_the_leaf_and_the_earliest_in_the_chain() {
    let p = pki((2026, 12, 1), (2027, 4, 15), (2027, 2, 14));
    let chain = with_certs(&[&p.leaf, &p.intermediate]);
    let f = http_fakes(vec![(
        "https://192.0.2.10:443/",
        HttpResponse {
            peer_certificates: chain.clone(),
            ..http_response(200, 12)
        },
    )]);
    let out = run("http_status", json!({"scheme": "https"}), &f).await;
    let (leaf, earliest) = (value(&out, CERT), value(&out, CHAIN));
    assert!((89.0..90.0).contains(&leaf), "{leaf}");
    assert!((29.0..30.0).contains(&earliest), "{earliest}");
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(verdict(&out), None);
    let m = message(&out);
    assert!(m.starts_with("HTTP 200 in 12 ms; certificate for"), "{m}");
    assert!(m.contains("valid for another 89.7 days"), "{m}");
    assert_channels_declared("http_status", &out);
    assert!(f.http.seen.lock().expect("lock")[0].read_certificates);

    let f = web_fakes(vec![(
        "https://192.0.2.10:443/",
        WebResponse {
            peer_certificates: chain,
            ..web_response(200, "hello")
        },
    )]);
    let out = run("http_content", json!({"must_contain": "hello"}), &f).await;
    assert!((89.0..90.0).contains(&value(&out, CERT)));
    assert!((29.0..30.0).contains(&value(&out, CHAIN)));
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("content as expected; certificate for"),
        "{}",
        message(&out)
    );
    assert_channels_declared("http_content", &out);
}

#[tokio::test]
async fn an_expired_certificate_is_down_with_the_certificate_wording() {
    let p = pki((2025, 1, 1), (2027, 1, 10), (2030, 1, 1));
    let chain = with_certs(&[&p.leaf, &p.intermediate]);
    let f = http_fakes(vec![(
        "https://192.0.2.10:443/",
        HttpResponse {
            peer_certificates: chain.clone(),
            ..http_response(200, 12)
        },
    )]);
    let out = run(
        "http_status",
        json!({"scheme": "https", "verify_tls": false}),
        &f,
    )
    .await;
    assert!(value(&out, CERT) < -5.0, "{}", value(&out, CERT));
    assert_eq!(
        value(&out, "status_code"),
        200.0,
        "the status is reported as before"
    );
    assert_eq!(verdict(&out), Some(Health::Down));
    let m = message(&out);
    assert!(
        m.contains("certificate for") && m.contains("expired 5.3 days ago"),
        "{m}"
    );

    // An unexpected status and an expired certificate: both are said.
    let f = http_fakes(vec![(
        "https://192.0.2.10:443/",
        HttpResponse {
            peer_certificates: chain.clone(),
            ..http_response(503, 12)
        },
    )]);
    let out = run("http_status", json!({"scheme": "https"}), &f).await;
    let m = message(&out);
    assert!(
        m.contains("HTTP 503 is not in the expected set") && m.contains("expired"),
        "{m}"
    );

    let f = web_fakes(vec![(
        "https://192.0.2.10:443/",
        WebResponse {
            peer_certificates: chain,
            ..web_response(200, "hello")
        },
    )]);
    let out = run("http_content", json!({"must_contain": "hello"}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("expired 5.3 days ago"),
        "{}",
        message(&out)
    );
    assert_eq!(value(&out, "content_match"), 1.0);
}

#[tokio::test]
async fn a_certificate_not_valid_yet_is_down_and_negative() {
    let p = pki((2027, 2, 1), (2028, 1, 1), (2030, 1, 1));
    let f = http_fakes(vec![(
        "https://192.0.2.10:443/",
        HttpResponse {
            peer_certificates: vec![p.leaf],
            ..http_response(200, 12)
        },
    )]);
    let out = run("http_status", json!({"scheme": "https"}), &f).await;
    assert!(value(&out, CERT) < -16.0, "{}", value(&out, CERT));
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("is not valid for another"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn plain_http_and_a_switched_off_check_report_no_certificate_channels() {
    let p = pki((2026, 12, 1), (2027, 4, 15), (2027, 2, 14));
    let f = http_fakes(vec![
        ("http://192.0.2.10:80/", http_response(200, 5)),
        (
            "https://192.0.2.10:443/",
            HttpResponse {
                peer_certificates: vec![p.leaf.clone()],
                ..http_response(200, 5)
            },
        ),
    ]);
    let out = run("http_status", json!({"scheme": "http"}), &f).await;
    let off = run(
        "http_status",
        json!({"scheme": "https", "check_certificate": false}),
        &f,
    )
    .await;
    for out in [&out, &off] {
        let ch = channels(out);
        assert!(
            !ch.contains_key(CERT) && !ch.contains_key(CHAIN),
            "absent, not unknown: {ch:?}"
        );
        assert_eq!(message(out), "HTTP 200 in 5 ms");
    }
    let seen = f.http.seen.lock().expect("lock").clone();
    assert!(seen.iter().all(|r| !r.read_certificates), "{seen:?}");

    let f = web_fakes(vec![
        ("http://192.0.2.10:80/", web_response(200, "hello")),
        ("https://192.0.2.10:443/", web_response(200, "hello")),
    ]);
    for params in [
        json!({"scheme": "http"}),
        json!({"scheme": "https", "check_certificate": false}),
    ] {
        let out = run("http_content", params, &f).await;
        let ch = channels(&out);
        assert!(!ch.contains_key(CERT) && !ch.contains_key(CHAIN), "{ch:?}");
    }
    let seen = f.web.requests();
    assert!(seen.iter().all(|r| !r.read_certificates), "{seen:?}");
}

/// The certificate reported is the one of the first connection, to the device; a redirect to
/// another host leads to a certificate that is not this device's.
#[tokio::test]
async fn after_a_redirect_the_certificate_of_the_first_connection_is_reported() {
    let device = pki((2026, 12, 1), (2027, 4, 15), (2030, 1, 1));
    let elsewhere = pki((2025, 1, 1), (2026, 1, 1), (2030, 1, 1));
    let f = http_fakes(vec![
        (
            "https://192.0.2.10:443/",
            HttpResponse {
                location: Some("https://sso.example/login".into()),
                peer_certificates: vec![device.leaf.clone()],
                ..http_response(302, 5)
            },
        ),
        (
            "https://sso.example/login",
            HttpResponse {
                peer_certificates: vec![elsewhere.leaf.clone()],
                ..http_response(200, 5)
            },
        ),
    ]);
    let out = run("http_status", json!({"scheme": "https"}), &f).await;
    assert!(
        (89.0..90.0).contains(&value(&out, CERT)),
        "{}",
        value(&out, CERT)
    );
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let asked: Vec<bool> = f
        .http
        .seen
        .lock()
        .expect("lock")
        .iter()
        .map(|r| r.read_certificates)
        .collect();
    assert_eq!(asked, [true, false]);

    let f = web_fakes(vec![
        (
            "https://192.0.2.10:443/",
            WebResponse {
                headers: vec![("location".into(), "https://sso.example/login".into())],
                peer_certificates: vec![device.leaf],
                ..web_response(302, "")
            },
        ),
        (
            "https://sso.example/login",
            WebResponse {
                peer_certificates: vec![elsewhere.leaf],
                ..web_response(200, "hello")
            },
        ),
    ]);
    let out = run("http_content", json!({}), &f).await;
    assert!((89.0..90.0).contains(&value(&out, CERT)));
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let asked: Vec<bool> = f
        .web
        .requests()
        .iter()
        .map(|r| r.read_certificates)
        .collect();
    assert_eq!(asked, [true, false]);
}

#[tokio::test]
async fn an_unreadable_certificate_leaves_the_channels_unknown_without_failing_the_check() {
    let f = http_fakes(vec![(
        "https://192.0.2.10:443/",
        HttpResponse {
            peer_certificates: vec![b"not a certificate".to_vec()],
            ..http_response(200, 5)
        },
    )]);
    let out = run("http_status", json!({"scheme": "https"}), &f).await;
    assert!(is_unknown(&out, CERT) && is_unknown(&out, CHAIN));
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("could not be parsed"),
        "{}",
        message(&out)
    );
}

#[test]
fn the_certificate_channels_carry_the_limits_of_tls_cert() {
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    let reference = t
        .channel("tls_cert", "chain_days_remaining")
        .expect("tls_cert")
        .clone();
    let leaf = t.channel("tls_cert", "days_remaining").expect("tls_cert");
    for kind in ["http_status", "http_content"] {
        let c = t.channel(kind, CERT).expect(kind);
        assert_eq!((&c.unit, &c.limits), (&leaf.unit, &leaf.limits), "{kind}");
        assert!(c.optional, "{kind}");
        let c = t.channel(kind, CHAIN).expect(kind);
        assert_eq!(
            (&c.unit, &c.limits),
            (&reference.unit, &reference.limits),
            "{kind}"
        );
        assert!(c.optional, "{kind}");
    }
}

// ------------------------------------------------------------------- real HTTPS servers

fn live_ctx() -> PollContext {
    PollContext {
        target: PollTarget {
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            hostname: None,
        },
        credential: None,
        timeout: Duration::from_secs(5),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value) -> PollOutput {
    build(kind, params).poll(&live_ctx(), None).await
}

fn both(port: u16, extra: Value) -> Vec<(&'static str, Value)> {
    let mut out = Vec::new();
    for (kind, mut p) in [
        (
            "http_status",
            json!({"scheme": "https", "port": port, "path": "/ok"}),
        ),
        (
            "http_content",
            json!({"scheme": "https", "port": port, "path": "/ok", "must_contain": "hello"}),
        ),
    ] {
        for (k, v) in extra.as_object().expect("object") {
            p[k] = v.clone();
        }
        out.push((kind, p));
    }
    out
}

#[tokio::test]
async fn a_live_untrusted_certificate_reports_its_days_with_verification_off() {
    let server = servers::start_https(2020, 2099).await;
    for (kind, p) in both(server.port, json!({"verify_tls": false})) {
        let out = poll(kind, p).await;
        assert_eq!(value(&out, "status_code"), 200.0, "{kind}");
        assert!(value(&out, CERT) > 365.0 * 50.0, "{kind}");
        assert_eq!(value(&out, CERT), value(&out, CHAIN), "{kind}");
        assert_eq!(verdict(&out), None, "{kind}: {}", message(&out));
        assert!(message(&out).contains("certificate for"), "{kind}");
        assert_channels_declared(kind, &out);
    }
}

#[tokio::test]
async fn a_live_expired_certificate_with_verification_off_is_negative_and_down() {
    let server = servers::start_https(2019, 2021).await;
    for (kind, p) in both(server.port, json!({"verify_tls": false})) {
        let out = poll(kind, p).await;
        assert_eq!(value(&out, "status_code"), 200.0, "{kind}");
        assert!(value(&out, CERT) < -300.0, "{kind}: {}", value(&out, CERT));
        assert_eq!(verdict(&out), Some(Health::Down), "{kind}");
        let m = message(&out);
        assert!(
            m.contains("certificate for") && m.contains("days ago"),
            "{kind}: {m}"
        );
    }
}

#[tokio::test]
async fn verification_still_refuses_an_untrusted_certificate() {
    let server = servers::start_https(2020, 2099).await;
    for (kind, p) in both(server.port, json!({})) {
        let (k, m) = failure(&poll(kind, p).await);
        assert_eq!(k, FailureKind::Protocol, "{kind}");
        assert!(m.contains("is not trusted"), "{kind}: {m}");
    }
    let expired = servers::start_https(2019, 2021).await;
    let (k, _) = failure(&poll("http_status", both(expired.port, json!({}))[0].1.clone()).await);
    assert_eq!(k, FailureKind::Protocol);
}

#[tokio::test]
async fn a_live_pinned_certificate_reports_its_days() {
    for (from, to) in [(2020, 2099), (2019, 2021)] {
        let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], from, to).await;
        for (kind, p) in both(
            server.port,
            json!({"tls_fingerprint": fingerprint_of(&der)}),
        ) {
            let out = poll(kind, p).await;
            assert_eq!(value(&out, "status_code"), 200.0, "{kind}");
            let days = value(&out, CERT);
            if to == 2099 {
                assert!(days > 365.0 * 50.0, "{kind}: {days}");
                assert_eq!(verdict(&out), None, "{kind}: {}", message(&out));
            } else {
                assert!(days < -300.0, "{kind}: {days}");
                assert_eq!(verdict(&out), Some(Health::Down), "{kind}");
            }
        }
    }
}

#[tokio::test]
async fn a_live_chain_reports_the_earliest_expiry() {
    let p = pki((2020, 1, 1), (2090, 1, 1), (2080, 1, 1));
    let server = servers::start_https_with(
        vec![
            CertificateDer::from(p.leaf.clone()),
            CertificateDer::from(p.intermediate.clone()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.leaf_key.clone())),
    )
    .await;
    for (kind, params) in both(server.port, json!({"verify_tls": false})) {
        let out = poll(kind, params).await;
        let (leaf, earliest) = (value(&out, CERT), value(&out, CHAIN));
        assert!(earliest < leaf - 365.0 * 9.0, "{kind}: {leaf} {earliest}");
    }
}

#[tokio::test]
async fn a_live_plain_http_check_has_no_certificate_channels() {
    let server = servers::start_http().await;
    for kind in ["http_status", "http_content"] {
        let out = poll(
            kind,
            json!({"scheme": "http", "port": server.port, "path": "/ok"}),
        )
        .await;
        assert_eq!(value(&out, "status_code"), 200.0, "{kind}");
        let ch = channels(&out);
        assert!(
            !ch.contains_key(CERT) && !ch.contains_key(CHAIN),
            "{kind}: {ch:?}"
        );
    }
}
