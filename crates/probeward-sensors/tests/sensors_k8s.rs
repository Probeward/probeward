//! The `k8s_cluster` sensor against recorded answers of a three-node k3s cluster
//! (`fixtures/kubernetes`), plus the variants written from them by hand and the refusals.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::testing::{FakeKube, Fakes, kube_response, kube_status, kubernetes};
use probeward_sensors::{CredentialRequirement, PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const NOT_RUNNING: &str =
    "limit=500&fieldSelector=status.phase%21%3DRunning%2Cstatus.phase%21%3DSucceeded";
const NODE_METRICS: &str = "/apis/metrics.k8s.io/v1beta1/nodes";

fn k8s(name: &str) -> String {
    fixture(&format!("kubernetes/{name}"))
}

/// The API server's certificate: valid until 2027-04-25, 99 and two thirds of a day after the
/// tests' clock zero.
fn serving_certificate() -> Vec<u8> {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params =
        rcgen::CertificateParams::new(vec!["k8s.example.org".to_owned()]).expect("params");
    params.not_before = rcgen::date_time_ymd(2026, 4, 25);
    params.not_after = rcgen::date_time_ymd(2027, 4, 25);
    params
        .self_signed(&key)
        .expect("certificate")
        .der()
        .to_vec()
}

/// The cluster as it was recorded: every node ready, one cordoned, the metrics API present, and
/// in namespace pwlab two pods that cannot pull their image, one that cannot be scheduled and
/// one that failed.
fn cluster() -> FakeKube {
    FakeKube::default()
        .certificates(vec![serving_certificate()])
        .ok("/readyz?verbose", &k8s("readyz.txt"))
        .ok("/version", &k8s("version.json"))
        .ok("/api/v1/nodes?limit=500", &k8s("nodes.json"))
        .ok(
            &format!("/api/v1/pods?{NOT_RUNNING}"),
            &k8s("pods-not-running.json"),
        )
        .ok(
            &format!("/api/v1/namespaces/pwlab/pods?{NOT_RUNNING}"),
            &k8s("pods-not-running-pwlab.json"),
        )
        .ok(NODE_METRICS, &k8s("node-metrics.json"))
}

fn fakes(kube: FakeKube) -> Fakes {
    let mut f = Fakes::new();
    f.kube = Arc::new(kube);
    f
}

/// The recorded cluster with one path answering something else.
fn changed(path: &str, status: u16, body: &str) -> Fakes {
    let f = fakes(cluster());
    f.kube.set(path, Ok(kube_response(status, body)));
    f
}

async fn run(p: Value, f: &Fakes, cred: Option<Credential>) -> PollOutput {
    build("k8s_cluster", p).poll(&f.ctx(cred, t0()), None).await
}

#[tokio::test]
async fn the_recorded_cluster_cluster_wide() {
    let f = fakes(cluster());
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "ready"), 1.0);
    assert_eq!(value(&o, "checks_failing"), 0.0);
    assert_eq!(value(&o, "minor_version"), 37.0);
    let days = value(&o, "cert_days_remaining");
    assert!((99.0..100.0).contains(&days), "{days}");
    assert_eq!(value(&o, "nodes_total"), 3.0);
    assert_eq!(value(&o, "nodes_not_ready"), 0.0);
    assert_eq!(value(&o, "nodes_cordoned"), 1.0);
    assert_eq!(value(&o, "pods_pending"), 3.0);
    assert_eq!(value(&o, "pods_failed"), 1.0);
    // 147598289 n of 6 cores; 1579452 Ki of 12049524 Ki.
    let cpu = value(&o, "cpu_used_pct");
    assert!((cpu - 2.46).abs() < 0.01, "{cpu}");
    let mem = value(&o, "mem_used_pct");
    assert!((mem - 13.108).abs() < 0.01, "{mem}");
    assert!(value(&o, "api_ms") > 0.0);
    let m = message(&o);
    assert!(
        m.starts_with("the API server (v1.37.3+k3s1) is ready; 3 nodes, all ready, 1 cordoned: k8s-w2; in all namespaces 3 pods pending: pwlab/pending-pod (Unschedulable), pwlab/web-stalled-7b88f764b9-8ncdb (ImagePullBackOff), pwlab/web-stalled-7b88f764b9-skqzn (ImagePullBackOff); 1 pod failed: pwlab/backup-fail-29943890-fsfmc"),
        "{m}"
    );
    assert_channels_declared("k8s_cluster", &o);
    assert_eq!(o.state, None);
}

#[tokio::test]
async fn one_namespace_counts_its_own_pods_only() {
    let f = fakes(cluster());
    let o = run(json!({"namespace": "pwlab"}), &f, Some(kubernetes())).await;
    assert_eq!(value(&o, "pods_pending"), 3.0);
    let m = message(&o);
    assert!(
        m.contains("in pwlab 3 pods pending: pending-pod (Unschedulable), web-stalled"),
        "{m}"
    );
    assert!(!m.contains("pwlab/"), "{m}");
    assert!(
        f.kube
            .paths()
            .contains(&format!("/api/v1/namespaces/pwlab/pods?{NOT_RUNNING}"))
    );
    assert!(
        !f.kube
            .paths()
            .contains(&format!("/api/v1/pods?{NOT_RUNNING}"))
    );
}

#[tokio::test]
async fn a_quiet_cluster_says_so() {
    let f = changed(
        &format!("/api/v1/pods?{NOT_RUNNING}"),
        200,
        &k8s("pods-not-running-none.json"),
    );
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert_eq!(value(&o, "pods_pending"), 0.0);
    assert_eq!(value(&o, "pods_failed"), 0.0);
    assert!(
        message(&o).contains("in all namespaces no pod pending or failed"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_failing_readyz_check_is_down_and_named() {
    let f = changed("/readyz?verbose", 500, &k8s("readyz-failing.txt"));
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "ready"), 0.0);
    assert_eq!(value(&o, "checks_failing"), 2.0);
    assert!(
        message(&o).starts_with(
            "the API server (v1.37.3+k3s1) is not ready, failing: etcd, etcd-readiness;"
        ),
        "{}",
        message(&o)
    );
    // The rest was still read.
    assert_eq!(value(&o, "nodes_total"), 3.0);
}

#[tokio::test]
async fn a_server_that_is_not_ready_and_cannot_answer_is_still_a_reading() {
    let kube = FakeKube::default()
        .status("/readyz?verbose", 500, &k8s("readyz-failing.txt"))
        .status(
            "/version",
            503,
            &kube_status(503, "ServiceUnavailable", "etcd is not available"),
        );
    let f = fakes(kube);
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "ready"), 0.0);
    assert!(is_unknown(&o, "nodes_not_ready"));
    assert!(is_unknown(&o, "pods_pending"));
    let m = message(&o);
    assert!(
        m.starts_with("the API server is not ready, failing: etcd, etcd-readiness; nodes and pods could not be read: the API server answered HTTP 503: etcd is not available"),
        "{m}"
    );
    assert_channels_declared("k8s_cluster", &o);
}

#[tokio::test]
async fn a_node_that_stopped_reporting_is_not_ready() {
    let f = changed(
        "/api/v1/nodes?limit=500",
        200,
        &k8s("nodes-one-not-ready.json"),
    );
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert_eq!(value(&o, "nodes_not_ready"), 1.0);
    assert_eq!(value(&o, "nodes_total"), 3.0);
    // The limit on the channel makes it a warning; the sensor itself gives no verdict.
    assert_eq!(verdict(&o), None);
    assert!(
        message(&o).contains("1 of 3 nodes not ready: k8s-w1, 1 cordoned: k8s-w2"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn without_the_metrics_api_cpu_and_memory_are_unknown() {
    let f = changed(NODE_METRICS, 404, &k8s("error-404-api.txt"));
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert!(is_unknown(&o, "cpu_used_pct"));
    assert!(is_unknown(&o, "mem_used_pct"));
    assert_eq!(verdict(&o), None);
    assert!(
        message(&o).ends_with("CPU and memory unknown: the cluster has no metrics API"),
        "{}",
        message(&o)
    );
    // A metrics API the account may not read is unknown too, and says why.
    let f = changed(NODE_METRICS, 403, &k8s("error-403.json"));
    let o = run(json!({}), &f, Some(kubernetes())).await;
    assert!(is_unknown(&o, "cpu_used_pct"));
    assert!(
        message(&o).contains(
            "CPU and memory unknown: the service account may not list nodes.metrics.k8s.io"
        ),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_refused_token_is_an_authentication_failure() {
    let f = changed("/version", 401, &k8s("error-401.json"));
    let o = run(json!({}), &f, Some(kubernetes())).await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("refused the token (HTTP 401)"), "{m}");
    assert!(!m.contains("test-service-account-token"), "{m}");
}

#[tokio::test]
async fn a_missing_permission_is_named() {
    let f = changed(
        &format!("/api/v1/namespaces/pwlab/pods?{NOT_RUNNING}"),
        403,
        &kube_status(
            403,
            "Forbidden",
            "pods is forbidden: User \"system:serviceaccount:probeward:probeward-reader\" cannot list resource \"pods\" in API group \"\" in the namespace \"pwlab\"",
        ),
    );
    let o = run(json!({"namespace": "pwlab"}), &f, Some(kubernetes())).await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with(
            "the service account may not list pods in namespace pwlab (HTTP 403); add that permission to its role: pods is forbidden"
        ),
        "{m}"
    );
    // The recorded refusal of something the read-only role does not give.
    let f = changed("/api/v1/nodes?limit=500", 403, &k8s("error-403.json"));
    let (_, m) = failure(&run(json!({}), &f, Some(kubernetes())).await);
    assert!(m.contains("may not list nodes (HTTP 403)"), "{m}");
    assert!(
        m.contains("system:serviceaccount:probeward:probeward-reader"),
        "{m}"
    );
}

#[tokio::test]
async fn a_refused_readyz_is_a_failure_too() {
    let kube = FakeKube::default().status("/readyz?verbose", 401, &k8s("error-401.json"));
    let f = fakes(kube);
    let (kind, m) = failure(&run(json!({}), &f, Some(kubernetes())).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("HTTP 401"), "{m}");
}

#[tokio::test]
async fn every_request_carries_the_token_and_the_authority() {
    let ca = rcgen::KeyPair::generate().expect("key");
    let ca_cert = rcgen::CertificateParams::new(vec!["k3s-server-ca".to_owned()])
        .expect("params")
        .self_signed(&ca)
        .expect("certificate");
    let cred = Credential::Kubernetes {
        token: "test-service-account-token".into(),
        ca_certificate: Some(ca_cert.pem()),
    };
    let f = fakes(cluster());
    let o = run(json!({"port": 6443}), &f, Some(cred)).await;
    assert_eq!(value(&o, "ready"), 1.0);
    let eps = f.kube.endpoints();
    assert_eq!(eps.len(), 5);
    for e in &eps {
        assert_eq!(e.token, "test-service-account-token");
        assert_eq!(e.roots, vec![ca_cert.der().to_vec()]);
        assert_eq!(e.port, 6443);
        assert!(e.verify_tls);
        assert!(!format!("{e:?}").contains("test-service-account-token"));
    }
    // Nothing of the token in what the poll reports.
    assert!(!format!("{:?}", o.outcome).contains("test-service-account-token"));
}

#[tokio::test]
async fn without_a_kubernetes_credential_nothing_is_sent() {
    let f = fakes(cluster());
    let (kind, m) = failure(&run(json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("needs a kubernetes credential"), "{m}");
    let other = Credential::Secret {
        value: "secret-value".into(),
    };
    let (kind, m) = failure(&run(json!({}), &f, Some(other)).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.ends_with("the one assigned is secret"), "{m}");
    assert!(f.kube.paths().is_empty());
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert_eq!(
        r.required_credential("k8s_cluster"),
        Some(CredentialRequirement::Kubernetes)
    );
    assert!(r.validate("k8s_cluster", &json!({})).is_ok());
    assert!(
        r.validate("k8s_cluster", &json!({"namespace": "pwlab", "port": 443}))
            .is_ok()
    );
    for (bad, field) in [
        (json!({"namespace": "../kube-system"}), "namespace"),
        (json!({"namespace": "Upper"}), "namespace"),
        (json!({"port": 0}), "port"),
        (json!({"tls_fingerprint": "abc"}), "tls_fingerprint"),
        (json!({"nope": 1}), "nope"),
    ] {
        let e = r.validate("k8s_cluster", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert_eq!(
        r.identity_key("k8s_cluster", &json!({"namespace": "pwlab"}))
            .expect("identity"),
        "k8s_cluster:pwlab"
    );
    assert_eq!(
        r.identity_key("k8s_cluster", &json!({})).expect("identity"),
        "k8s_cluster"
    );
}
