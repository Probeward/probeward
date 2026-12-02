//! Certificate pinning: `tls_fingerprint` on the web sensors, against local HTTPS servers with
//! generated certificates and the real clients.

mod common;

use chrono::Utc;
use common::servers;
use common::*;
use probeward_model::{FailureKind, PollTarget};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

fn ctx() -> PollContext {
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
    build(kind, params).poll(&ctx(), None).await
}

/// The sensors that take the pin and can read the test server's `/ok` page.
fn kinds(port: u16, extra: Value) -> Vec<(&'static str, Value)> {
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
async fn a_matching_pin_accepts_a_self_signed_certificate_in_any_spelling() {
    let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], 2020, 2099).await;
    let hex = fingerprint_of(&der);
    for spelling in [
        hex.clone(),
        hex.to_ascii_uppercase(),
        display_fingerprint(&hex),
        display_fingerprint(&hex).to_ascii_lowercase(),
    ] {
        for (kind, p) in kinds(server.port, json!({"tls_fingerprint": spelling})) {
            let out = poll(kind, p).await;
            assert_eq!(verdict(&out), None, "{kind} {spelling}: {}", message(&out));
        }
    }
}

#[tokio::test]
async fn without_a_pin_an_untrusted_certificate_is_refused_and_its_fingerprint_shown() {
    let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], 2020, 2099).await;
    let shown = display_fingerprint(&fingerprint_of(&der));
    for (kind, p) in kinds(server.port, json!({})) {
        let (k, m) = failure(&poll(kind, p).await);
        assert_eq!(k, FailureKind::Protocol, "{kind}");
        assert!(m.contains("is not trusted"), "{kind}: {m}");
        assert!(m.contains(&shown), "{kind}: {m}");
        assert!(m.contains("set tls_fingerprint"), "{kind}: {m}");
    }
}

#[tokio::test]
async fn a_different_certificate_is_refused_with_the_fingerprint_it_presented() {
    let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], 2020, 2099).await;
    let (_other, other_der) = servers::start_https_for(&["localhost"], 2020, 2099).await;
    let presented = display_fingerprint(&fingerprint_of(&der));
    let pinned = display_fingerprint(&fingerprint_of(&other_der));
    // `verify_tls: false` must not weaken a pin.
    for verify in [true, false] {
        for (kind, p) in kinds(
            server.port,
            json!({"tls_fingerprint": pinned, "verify_tls": verify}),
        ) {
            let out = poll(kind, p).await;
            let (k, m) = failure(&out);
            assert_eq!(k, FailureKind::Protocol, "{kind}");
            assert!(m.contains(&presented), "{kind}: {m}");
            assert!(
                m.contains(&format!("which is not the pinned {pinned}")),
                "{kind}: {m}"
            );
            assert!(m.contains("update tls_fingerprint"), "{kind}: {m}");
            // The handshake failed, so no request was made: there are no channel values.
            assert!(
                matches!(out.outcome, probeward_model::PollOutcome::Failed { .. }),
                "{kind}"
            );
        }
    }
}

#[tokio::test]
async fn a_pin_accepts_an_expired_certificate() {
    let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], 2019, 2021).await;
    // Without the pin the dates are the problem.
    let (_, m) = failure(&poll("http_status", kinds(server.port, json!({}))[0].1.clone()).await);
    assert!(m.contains("expired"), "{m}");
    // With the certificate check off, the pinned request is all there is, and it is healthy.
    for (kind, p) in kinds(
        server.port,
        json!({"tls_fingerprint": fingerprint_of(&der), "check_certificate": false}),
    ) {
        let out = poll(kind, p).await;
        assert_eq!(verdict(&out), None, "{kind}: {}", message(&out));
    }
    // With it on, the pin still accepts the connection and the request is answered, but the
    // expiry is reported rather than hidden.
    for (kind, p) in kinds(
        server.port,
        json!({"tls_fingerprint": fingerprint_of(&der)}),
    ) {
        let out = poll(kind, p).await;
        assert_eq!(value(&out, "status_code"), 200.0, "{kind}");
        assert!(value(&out, "cert_days_remaining") < 0.0, "{kind}");
        assert_eq!(verdict(&out), Some(probeward_model::Health::Down), "{kind}");
        assert!(
            message(&out).contains("expired"),
            "{kind}: {}",
            message(&out)
        );
    }
}

#[tokio::test]
async fn a_pin_accepts_a_certificate_for_another_name() {
    let (server, der) = servers::start_https_for(&["other.example"], 2020, 2099).await;
    for (kind, p) in kinds(
        server.port,
        json!({"tls_fingerprint": fingerprint_of(&der)}),
    ) {
        let out = poll(kind, p).await;
        assert_eq!(verdict(&out), None, "{kind}: {}", message(&out));
    }
}

#[tokio::test]
async fn the_json_sensors_and_proxmox_take_the_pin_too() {
    let (server, der) = servers::start_https_for(&["localhost", "127.0.0.1"], 2020, 2099).await;
    let pin = fingerprint_of(&der);
    // The test server answers `/ok` with text, so a JSON sensor gets as far as reading the body:
    // that it got there at all shows the handshake was accepted.
    let rest = poll(
        "rest_json",
        json!({"scheme": "https", "port": server.port, "path": "/ok", "tls_fingerprint": pin,
               "channels": [{"key": "x", "path": "/x"}]}),
    )
    .await;
    assert!(
        failure(&rest).1.contains("not valid JSON"),
        "{}",
        failure(&rest).1
    );
    let prom = poll(
        "prometheus",
        json!({"scheme": "https", "port": server.port, "path": "/ok", "tls_fingerprint": pin,
               "select": [{"key": "x", "metric": "x"}]}),
    )
    .await;
    assert!(!failure(&prom).1.contains("TLS"), "{}", failure(&prom).1);
    let mut c = ctx();
    c.credential = Some(probeward_model::Credential::Secret {
        value: "monitor@pve!t=00000000-0000-0000-0000-000000000000".into(),
    });
    let pve = build(
        "proxmox_node",
        json!({"node": "pve", "port": server.port, "tls_fingerprint": pin}),
    )
    .poll(&c, None)
    .await;
    let (_, m) = failure(&pve);
    assert!(!m.contains("TLS"), "{m}");
    let wrong = build(
        "proxmox_node",
        json!({"node": "pve", "port": server.port, "tls_fingerprint": "00".repeat(32)}),
    )
    .poll(&c, None)
    .await;
    let (_, m) = failure(&wrong);
    assert!(m.contains("which is not the pinned 00:00:00"), "{m}");
    assert!(!m.contains("00000000-0000"));

    // Veeam: the pinned certificate is accepted (the test server then answers the sign-in with
    // something that is not a token), another one is refused with the fingerprint it showed.
    let mut c = ctx();
    c.credential = Some(probeward_model::Credential::Login {
        username: "svc".into(),
        password: "correct horse".into(),
    });
    let veeam = build(
        "veeam_job",
        json!({"job": "Nightly DC", "port": server.port, "tls_fingerprint": pin}),
    )
    .poll(&c, None)
    .await;
    assert!(!failure(&veeam).1.contains("TLS"), "{}", failure(&veeam).1);
    let wrong = build(
        "veeam_job",
        json!({"job": "Nightly DC", "port": server.port, "tls_fingerprint": "00".repeat(32)}),
    )
    .poll(&c, None)
    .await;
    let (_, m) = failure(&wrong);
    assert!(m.contains("which is not the pinned 00:00:00"), "{m}");
    assert!(!m.contains("correct horse"));
}

#[test]
fn a_malformed_pin_is_refused_for_every_sensor_that_takes_one() {
    let r = Registry::new();
    for (kind, base) in [
        ("http_status", json!({})),
        ("http_content", json!({})),
        (
            "rest_json",
            json!({"path": "/", "channels": [{"key": "x", "path": "/x"}]}),
        ),
        (
            "prometheus",
            json!({"select": [{"key": "x", "metric": "x"}]}),
        ),
        ("redfish", json!({})),
        ("proxmox_node", json!({"node": "pve"})),
        ("veeam_job", json!({"job": "Nightly DC"})),
        ("proxmox_guest", json!({"vmid": 100})),
        (
            "proxmox_storage",
            json!({"node": "pve", "storage": "local"}),
        ),
    ] {
        let mut ok = base.clone();
        ok["tls_fingerprint"] = json!(display_fingerprint(&"ab".repeat(32)));
        assert!(r.validate(kind, &ok).is_ok(), "{kind}");
        for bad in ["", "abc", &"zz".repeat(32), &"ab".repeat(31)] {
            let mut p = base.clone();
            p["tls_fingerprint"] = json!(bad);
            let e = r.validate(kind, &p).expect_err(kind);
            assert!(
                format!("{e:?}").contains("tls_fingerprint"),
                "{kind}: {e:?}"
            );
        }
    }
}
