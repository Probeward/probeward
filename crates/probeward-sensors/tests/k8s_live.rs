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
use probeward_model::{Credential, FailureKind, Health, PollOutcome, PollTarget};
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

// ------------------------------------------------------------------- k8s_node, k8s_workload

async fn live_poll(lab: &Lab, kind: &str, params: Value) -> PollOutput {
    let mut p = params;
    p["port"] = json!(lab.port);
    let o = build(kind, p)
        .poll(&lab.ctx(&lab.token, Some(lab.ca.clone())), None)
        .await;
    lab.assert_no_token(&o);
    assert_channels_declared(kind, &o);
    o
}

#[tokio::test]
async fn k8s_node_ready_and_schedulable() {
    let Some(lab) = lab("k8s_node_ready_and_schedulable") else {
        return;
    };
    let o = live_poll(&lab, "k8s_node", json!({"node": lab.node})).await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "ready"), 1.0, "{m}");
    assert_eq!(value(&o, "cordoned"), 0.0, "{m}");
    for k in ["memory_pressure", "disk_pressure", "pid_pressure"] {
        assert_eq!(value(&o, k), 0.0, "{k}: {m}");
    }
    assert!(value(&o, "pods") >= 1.0, "{m}");
    assert!(value(&o, "pods_capacity") >= value(&o, "pods"), "{m}");
    if is_unknown(&o, "cpu_used_pct") {
        assert!(m.contains("CPU and memory unknown"), "{m}");
    } else {
        assert!(value(&o, "cpu_used_pct") > 0.0, "{m}");
        assert!(value(&o, "mem_used_pct") > 0.0, "{m}");
    }
    assert!(
        m.starts_with(&format!("{} is ready; schedulable;", lab.node)),
        "{m}"
    );
    println!("k8s_node_ready_and_schedulable: {m}");
}

#[tokio::test]
async fn k8s_node_cordoned() {
    let Some(lab) = lab("k8s_node_cordoned") else {
        return;
    };
    let o = live_poll(&lab, "k8s_node", json!({"node": lab.cordoned})).await;
    let m = message(&o);
    // Cordoned is the channel's warning limit, not the sensor's verdict.
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "ready"), 1.0, "{m}");
    assert_eq!(value(&o, "cordoned"), 1.0, "{m}");
    assert!(
        m.contains("cordoned: no new pods are scheduled on it"),
        "{m}"
    );
    println!("k8s_node_cordoned: {m}");
}

#[tokio::test]
async fn k8s_node_that_does_not_exist() {
    let Some(lab) = lab("k8s_node_that_does_not_exist") else {
        return;
    };
    let o = live_poll(&lab, "k8s_node", json!({"node": "no-such-node"})).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "ready"));
    assert!(
        message(&o).starts_with("there is no node no-such-node in the cluster"),
        "{}",
        message(&o)
    );
}

async fn live_workload(lab: &Lab, kind: &str, name: &str) -> PollOutput {
    live_poll(
        lab,
        "k8s_workload",
        json!({"namespace": lab.namespace, "kind": kind, "name": name}),
    )
    .await
}

#[tokio::test]
async fn k8s_workload_lab_scenarios() {
    let Some(lab) = lab("k8s_workload_lab_scenarios") else {
        return;
    };

    let o = live_workload(&lab, "deployment", "web-ok").await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 2.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 2.0, "{m}");
    assert_eq!(value(&o, "replicas_available"), 2.0, "{m}");
    assert_eq!(value(&o, "replicas_updated"), 2.0, "{m}");
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    println!("web-ok: {m}");

    let o = live_workload(&lab, "deployment", "web-stalled").await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "rollout"), 3.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 0.0, "{m}");
    assert!(m.contains("rollout stalled: "), "{m}");
    assert!(m.contains("ImagePullBackOff"), "{m}");
    println!("web-stalled: {m}");

    let o = live_workload(&lab, "deployment", "web-zero").await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 0.0, "{m}");
    assert_eq!(value(&o, "replicas_unready"), 0.0, "{m}");
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    assert!(m.contains("scaled to 0"), "{m}");
    println!("web-zero: {m}");

    let o = live_workload(&lab, "deployment", "crashy").await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "replicas_desired"), 1.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 0.0, "{m}");
    assert!(m.contains("not ready: crashy-"), "{m}");
    assert!(m.contains("restarts"), "{m}");
    println!("crashy: {m}");

    let o = live_workload(&lab, "statefulset", "db").await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 1.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 1.0, "{m}");
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    println!("db: {m}");

    let o = live_workload(&lab, "DaemonSet", "node-agent").await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 3.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 3.0, "{m}");
    assert_eq!(value(&o, "replicas_available"), 3.0, "{m}");
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    println!("node-agent: {m}");

    let o = live_workload(&lab, "statefulset", "no-such-statefulset").await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "replicas_desired"));
    println!("missing: {}", message(&o));
}
