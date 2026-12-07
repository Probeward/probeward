//! The Kubernetes sensors against a real cluster. Set these to run them; without them each test
//! prints one line saying so and returns. The tests only read.
//!
//! - `PROBEWARD_TEST_K8S_URL`: the API server's URL with an IP address as host, for example
//!   `https://192.0.2.10:6443`;
//! - `PROBEWARD_TEST_K8S_TOKEN`: a token of a service account bound to the read-only role of
//!   `docs/sensors/kubernetes.md`;
//! - `PROBEWARD_TEST_K8S_CA`: the PEM of the cluster's certificate authority;
//! - `PROBEWARD_TEST_K8S_NAMESPACE`: a namespace with at least one pod that stays Pending;
//! - `PROBEWARD_TEST_K8S_NODE`: a node that is Ready and schedulable;
//! - `PROBEWARD_TEST_K8S_CORDONED_NODE`: a node that is Ready and cordoned.
//!
//! `docs/dev/live-tests.md` describes the lab these were written against.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, FailureKind, PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    addr: IpAddr,
    port: u16,
    token: String,
    ca: String,
    namespace: String,
    node: String,
    cordoned: String,
}

fn lab(test: &str) -> Option<Lab> {
    let vars = (
        var("PROBEWARD_TEST_K8S_URL"),
        var("PROBEWARD_TEST_K8S_TOKEN"),
        var("PROBEWARD_TEST_K8S_CA"),
        var("PROBEWARD_TEST_K8S_NAMESPACE"),
        var("PROBEWARD_TEST_K8S_NODE"),
        var("PROBEWARD_TEST_K8S_CORDONED_NODE"),
    );
    let (Some(url), Some(token), Some(ca), Some(namespace), Some(node), Some(cordoned)) = vars
    else {
        println!(
            "{test}: PROBEWARD_TEST_K8S_URL/TOKEN/CA/NAMESPACE/NODE/CORDONED_NODE not set, live Kubernetes test not run"
        );
        return None;
    };
    let url = url::Url::parse(&url).expect("PROBEWARD_TEST_K8S_URL must be a URL");
    let addr: IpAddr = url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse().ok())
        .expect("PROBEWARD_TEST_K8S_URL must have an IP address as host");
    Some(Lab {
        addr,
        port: url.port_or_known_default().expect("port"),
        token,
        ca,
        namespace,
        node,
        cordoned,
    })
}

impl Lab {
    fn ctx(&self, token: &str, ca: Option<String>) -> PollContext {
        PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Kubernetes {
                token: token.to_owned(),
                ca_certificate: ca,
            }),
            timeout: Duration::from_secs(20),
            now: Utc::now(),
            clients: Clients::system(),
        }
    }

    async fn cluster(&self, params: Value, token: &str, ca: Option<String>) -> PollOutput {
        let mut p = params;
        p["port"] = json!(self.port);
        build("k8s_cluster", p)
            .poll(&self.ctx(token, ca), None)
            .await
    }

    fn assert_no_token(&self, o: &PollOutput) {
        assert!(
            !format!("{:?}", o.outcome).contains(&self.token),
            "the token is in the poll's output"
        );
    }
}

#[tokio::test]
async fn k8s_cluster_wide() {
    let Some(lab) = lab("k8s_cluster_wide") else {
        return;
    };
    let o = lab
        .cluster(json!({}), &lab.token, Some(lab.ca.clone()))
        .await;
    lab.assert_no_token(&o);
    let m = message(&o);
    assert_eq!(value(&o, "ready"), 1.0, "{m}");
    assert_eq!(value(&o, "checks_failing"), 0.0, "{m}");
    assert!(value(&o, "minor_version") >= 20.0, "{m}");
    assert!(value(&o, "cert_days_remaining") > 0.0, "{m}");
    assert!(value(&o, "nodes_total") >= 2.0, "{m}");
    assert_eq!(value(&o, "nodes_not_ready"), 0.0, "{m}");
    assert!(value(&o, "nodes_cordoned") >= 1.0, "{m}");
    assert!(m.contains(&lab.cordoned), "{m}");
    assert!(value(&o, "pods_pending") >= 1.0, "{m}");
    assert!(value(&o, "api_ms") > 0.0, "{m}");
    // The metrics API is optional: a value when the cluster has it, unknown with a reason when not.
    if is_unknown(&o, "cpu_used_pct") {
        assert!(is_unknown(&o, "mem_used_pct"));
        assert!(m.contains("CPU and memory unknown"), "{m}");
    } else {
        let cpu = value(&o, "cpu_used_pct");
        let mem = value(&o, "mem_used_pct");
        assert!((0.0..=100.0).contains(&cpu) && cpu > 0.0, "{cpu}");
        assert!((0.0..=100.0).contains(&mem) && mem > 0.0, "{mem}");
    }
    assert_channels_declared("k8s_cluster", &o);
    println!("k8s_cluster_wide: {m}");
}

#[tokio::test]
async fn k8s_cluster_one_namespace() {
    let Some(lab) = lab("k8s_cluster_one_namespace") else {
        return;
    };
    let o = lab
        .cluster(
            json!({"namespace": lab.namespace}),
            &lab.token,
            Some(lab.ca.clone()),
        )
        .await;
    lab.assert_no_token(&o);
    let m = message(&o);
    assert!(value(&o, "pods_pending") >= 1.0, "{m}");
    assert!(m.contains(&format!("in {} ", lab.namespace)), "{m}");
    // Names are the pods' own, without the namespace in front.
    assert!(!m.contains(&format!("{}/", lab.namespace)), "{m}");
    // The node counts do not depend on the namespace.
    assert!(value(&o, "nodes_cordoned") >= 1.0, "{m}");
    assert!(!m.contains(&format!("not ready: {}", lab.node)), "{m}");
    println!("k8s_cluster_one_namespace: {m}");
}

#[tokio::test]
async fn k8s_cluster_wrong_token() {
    let Some(lab) = lab("k8s_cluster_wrong_token") else {
        return;
    };
    // The shape of a service account token, signed by nobody the server trusts.
    let wrong = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJub2JvZHkifQ.c2lnbmF0dXJl"; // gitleaks:allow
    let o = lab.cluster(json!({}), wrong, Some(lab.ca.clone())).await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::AuthFailed, "{m}");
    assert!(m.contains("HTTP 401"), "{m}");
    assert!(!m.contains(wrong), "{m}");
}

#[tokio::test]
async fn k8s_cluster_wrong_authority() {
    let Some(lab) = lab("k8s_cluster_wrong_authority") else {
        return;
    };
    let key = rcgen::KeyPair::generate().expect("key");
    let other = rcgen::CertificateParams::new(vec!["someone-else".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let o = lab.cluster(json!({}), &lab.token, Some(other.pem())).await;
    lab.assert_no_token(&o);
    match &o.outcome {
        PollOutcome::Failed { message, .. } => {
            assert!(message.to_lowercase().contains("certificate"), "{message}")
        }
        other => panic!("a server the authority did not sign was accepted: {other:?}"),
    }
}
