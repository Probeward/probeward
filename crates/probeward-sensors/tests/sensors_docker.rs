//! The `docker_container` sensor against recorded answers of a Docker Engine 26 daemon
//! (`fixtures/docker`), plus scripted failures and the parameter rules.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use probeward_sensors::{PollOutput, ProtoError, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const BASE: &str = "https://192.0.2.10:2376";
const PLAIN: &str = "http://192.0.2.10:2375";

/// A throwaway client certificate and its key, as the credential holds them.
fn tls_client(with_ca: bool) -> Credential {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["probeward-test".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    Credential::TlsClient {
        certificate: cert.pem(),
        private_key: key.serialize_pem(),
        ca_certificate: with_ca.then(|| cert.pem()),
    }
}

fn docker(web: FakeWeb) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

fn inspect(name: &str) -> String {
    fixture(&format!("docker/inspect-{name}.json"))
}

async fn run(p: Value, f: &Fakes, cred: Option<Credential>, prev: Option<Value>) -> PollOutput {
    build("docker_container", p)
        .poll(&f.ctx(cred, t0()), prev)
        .await
}

/// A container the recording took a second sample of: busy under a limit of half a core.
fn worker() -> FakeWeb {
    FakeWeb::default()
        .ok(
            &format!("{BASE}/containers/worker/json"),
            &inspect("worker"),
        )
        .ok(
            &format!("{BASE}/containers/worker/stats?stream=false"),
            &fixture("docker/stats-worker.json"),
        )
}

#[tokio::test]
async fn a_running_container_with_its_cpu_and_memory() {
    let f = docker(worker());
    let o = run(
        json!({"container": "worker"}),
        &f,
        Some(tls_client(true)),
        None,
    )
    .await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "state"), 2.0);
    assert_eq!(value(&o, "health"), 0.0);
    assert_eq!(value(&o, "restart_count"), 0.0);
    // The recording: 499941000 ns of 3930000000 on four cores.
    let cpu = value(&o, "cpu_pct");
    assert!((cpu - 50.9).abs() < 0.1, "{cpu}");
    // Usage 4505600 less the inactive file cache 53248, of a 64 MiB limit.
    assert_eq!(value(&o, "memory_bytes"), 4_452_352.0);
    assert!((value(&o, "memory_pct") - 6.634).abs() < 0.01);
    assert!(value(&o, "uptime_s") > 0.0);
    assert!(is_unknown(&o, "exit_code"));
    assert!(is_unknown(&o, "restarts_new"));
    assert!(message(&o).contains("worker") && message(&o).contains("is running"));
    assert_channels_declared("docker_container", &o);
    // The state to keep is the restart count and nothing about the credential.
    assert_eq!(o.state, Some(json!({"restart_count": 0})));
}

#[tokio::test]
async fn the_request_carries_the_client_certificate_and_the_authority() {
    let f = docker(worker());
    let _ = run(
        json!({"container": "worker"}),
        &f,
        Some(tls_client(true)),
        None,
    )
    .await;
    let seen = f.web.requests();
    assert_eq!(seen.len(), 2);
    for r in &seen {
        assert!(r.client_identity.is_some());
        assert_eq!(r.extra_roots.len(), 1);
        assert!(r.verify_tls);
        assert_eq!(
            r.connect_addr,
            Some("192.0.2.10:2376".parse().expect("addr"))
        );
        // Nothing of the certificate shows in the debug output.
        let shown = format!("{r:?}");
        assert!(
            !shown.contains("BEGIN") && shown.contains("client_identity: true"),
            "{shown}"
        );
    }
    // Without an authority in the credential the system store judges the server.
    let f = docker(worker());
    let _ = run(
        json!({"container": "worker"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert!(f.web.requests()[0].extra_roots.is_empty());
}

#[tokio::test]
async fn a_pin_replaces_the_chain_check() {
    let f = docker(worker());
    let pin = "00:".repeat(31) + "00";
    let _ = run(
        json!({"container": "worker", "tls_fingerprint": pin}),
        &f,
        Some(tls_client(true)),
        None,
    )
    .await;
    assert_eq!(f.web.requests()[0].tls_fingerprint, Some("0".repeat(64)));
}

#[tokio::test]
async fn a_healthy_container_and_an_unhealthy_one() {
    let f = docker(
        FakeWeb::default()
            .ok(&format!("{BASE}/containers/web/json"), &inspect("web"))
            .ok(
                &format!("{BASE}/containers/web/stats?stream=false"),
                &fixture("docker/stats-worker.json"),
            ),
    );
    let o = run(
        json!({"container": "web"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert_eq!((verdict(&o), value(&o, "health")), (None, 2.0));
    assert!(message(&o).contains("health healthy"));

    let f = docker(
        FakeWeb::default()
            .ok(&format!("{BASE}/containers/cache/json"), &inspect("cache"))
            .ok(
                &format!("{BASE}/containers/cache/stats?stream=false"),
                &fixture("docker/stats-worker.json"),
            ),
    );
    let o = run(
        json!({"container": "cache"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    // Running, but the health check fails: down, with the reason in the message.
    assert_eq!(
        (verdict(&o), value(&o, "health")),
        (Some(Health::Down), 3.0)
    );
    assert!(message(&o).contains("health unhealthy"), "{}", message(&o));
}

#[tokio::test]
async fn a_stopped_container_is_down_with_its_exit_code_and_no_stats_request() {
    let f =
        docker(FakeWeb::default().ok(&format!("{BASE}/containers/batch/json"), &inspect("batch")));
    let o = run(
        json!({"container": "batch"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "state"), 6.0);
    assert_eq!(value(&o, "exit_code"), 1.0);
    assert_eq!(value(&o, "restart_count"), 2.0);
    assert!(is_unknown(&o, "cpu_pct") && is_unknown(&o, "memory_bytes"));
    assert!(message(&o).contains("exit code 1"), "{}", message(&o));
    assert_eq!(f.web.requests().len(), 1);
}

#[tokio::test]
async fn a_missing_container_is_a_reading_and_not_a_failed_poll() {
    let f = docker(FakeWeb::default().route(
        &format!("{BASE}/containers/gone/json"),
        Ok(web_response(
            404,
            r#"{"message":"No such container: gone"}"#,
        )),
    ));
    let o = run(
        json!({"container": "gone"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "state"), 0.0);
    assert!(message(&o).contains("no container gone"));
}

#[tokio::test]
async fn restarts_since_the_previous_poll() {
    let f =
        docker(FakeWeb::default().ok(&format!("{BASE}/containers/batch/json"), &inspect("batch")));
    let p = json!({"container": "batch", "stats": false});
    let before = |n: u64| Some(json!({"restart_count": n}));
    let o = run(p.clone(), &f, Some(tls_client(false)), before(0)).await;
    assert_eq!(value(&o, "restarts_new"), 2.0);
    let o = run(p.clone(), &f, Some(tls_client(false)), before(2)).await;
    assert_eq!(value(&o, "restarts_new"), 0.0);
    // The container was created again: the count went back, so there is no figure.
    let o = run(p, &f, Some(tls_client(false)), before(9)).await;
    assert!(is_unknown(&o, "restarts_new"));
}

#[tokio::test]
async fn stats_can_be_left_out() {
    let f = docker(worker());
    let o = run(
        json!({"container": "worker", "stats": false}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert!(is_unknown(&o, "cpu_pct"));
    assert_eq!(f.web.requests().len(), 1);
}

#[tokio::test]
async fn without_a_client_certificate_nothing_is_sent() {
    let f = docker(worker());
    let (kind, msg) = failure(&run(json!({"container": "worker"}), &f, None, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(
        msg.contains("tls_client") && msg.contains("allow_insecure"),
        "{msg}"
    );
    let secret = Credential::Secret { value: "x".into() };
    let (kind, msg) = failure(&run(json!({"container": "worker"}), &f, Some(secret), None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("tls_client"), "{msg}");
    let broken = Credential::TlsClient {
        certificate: "not pem".into(),
        private_key: "not pem".into(),
        ca_certificate: None,
    };
    let (kind, msg) = failure(&run(json!({"container": "worker"}), &f, Some(broken), None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(!msg.contains("not pem"), "{msg}");
    assert!(f.web.requests().is_empty());
}

#[tokio::test]
async fn plain_http_only_with_allow_insecure_and_it_says_so() {
    let web = FakeWeb::default()
        .ok(
            &format!("{PLAIN}/containers/worker/json"),
            &inspect("worker"),
        )
        .ok(
            &format!("{PLAIN}/containers/worker/stats?stream=false"),
            &fixture("docker/stats-worker.json"),
        );
    let f = docker(web);
    // No credential is needed, and one that is assigned is not sent.
    let o = run(
        json!({"container": "worker", "allow_insecure": true}),
        &f,
        Some(tls_client(true)),
        None,
    )
    .await;
    assert_eq!(value(&o, "state"), 2.0);
    assert!(message(&o).contains("plain HTTP"), "{}", message(&o));
    for r in f.web.requests() {
        assert!(r.url.starts_with("http://") && r.client_identity.is_none());
    }
    // The default is TLS: a sensor that does not ask for plain HTTP never sends any.
    let f = docker(worker());
    let _ = run(
        json!({"container": "worker"}),
        &f,
        Some(tls_client(false)),
        None,
    )
    .await;
    assert!(
        f.web
            .requests()
            .iter()
            .all(|r| r.url.starts_with("https://"))
    );
}

#[tokio::test]
async fn refusals_and_wrong_ports_are_told_apart() {
    for (status, body, kind) in [
        (
            403,
            r#"{"message":"authorization denied by plugin"}"#,
            FailureKind::AuthFailed,
        ),
        (500, r#"{"message":"boom"}"#, FailureKind::Protocol),
        (200, "<html>not docker</html>", FailureKind::Protocol),
    ] {
        let f = docker(FakeWeb::default().route(
            &format!("{BASE}/containers/worker/json"),
            Ok(web_response(status, body)),
        ));
        let (k, msg) = failure(
            &run(
                json!({"container": "worker"}),
                &f,
                Some(tls_client(false)),
                None,
            )
            .await,
        );
        assert_eq!(k, kind, "{status}: {msg}");
    }
    let f = docker(FakeWeb::default().route(
        &format!("{BASE}/containers/worker/json"),
        Err(ProtoError::protocol(
            "TLS error: the server demands a client certificate",
        )),
    ));
    let (_, msg) = failure(
        &run(
            json!({"container": "worker"}),
            &f,
            Some(tls_client(false)),
            None,
        )
        .await,
    );
    assert!(msg.contains("client certificate"), "{msg}");
    // An answer that is JSON but not a container.
    let f = docker(FakeWeb::default().ok(
        &format!("{BASE}/containers/worker/json"),
        r#"{"message":"x"}"#,
    ));
    let (_, msg) = failure(
        &run(
            json!({"container": "worker"}),
            &f,
            Some(tls_client(false)),
            None,
        )
        .await,
    );
    assert!(msg.contains("Docker Engine API"), "{msg}");
}

#[test]
fn parameters_are_checked_when_the_sensor_is_saved() {
    let r = Registry::new();
    let check = |p: Value| r.validate("docker_container", &p);
    assert!(check(json!({"container": "web-1"})).is_ok());
    assert!(check(json!({"container": "web", "allow_insecure": true, "port": 2375})).is_ok());
    assert_eq!(
        r.required_credential("docker_container"),
        Some(probeward_sensors::CredentialRequirement::OptionalTlsClient)
    );
    for bad in ["", "a/b", "../x", "a b", "-x", "a?all=true"] {
        let e = check(json!({"container": bad})).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("container"), "{bad:?}");
    }
    assert_eq!(
        check(json!({"container": "a", "port": 0}))
            .unwrap_err()
            .field
            .as_deref(),
        Some("port")
    );
    assert_eq!(
        check(json!({"container": "a", "tls_fingerprint": "xyz"}))
            .unwrap_err()
            .field
            .as_deref(),
        Some("tls_fingerprint")
    );
    let pin = "ab".repeat(32);
    assert_eq!(
        check(json!({"container": "a", "allow_insecure": true, "tls_fingerprint": pin}))
            .unwrap_err()
            .field
            .as_deref(),
        Some("tls_fingerprint")
    );
    assert!(check(json!({"container": "a", "tls": false})).is_err());
}
