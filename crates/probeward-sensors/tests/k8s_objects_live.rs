//! The `k8s_pod`, `k8s_pvc` and `k8s_cronjob` sensors against a real cluster. They read the
//! variables of `k8s_live.rs` (`PROBEWARD_TEST_K8S_URL`, `_TOKEN`, `_CA`, `_NAMESPACE`); without
//! them each test prints one line saying so and returns. The tests only read.
//!
//! The namespace must hold the workloads of the lab in `docs/dev/live-tests.md`, under the names
//! it gives them: deployments labelled `app=web-ok` (healthy), `app=crashy` (a crash loop),
//! `app=oomer` (killed for memory) and `app=web-stalled` (an image that does not exist), the claim
//! `data-db-0` bound to a local-path volume and mounted by a running pod, the claim
//! `orphan-claim` whose storage class does not exist, and the cron jobs `backup-ok` and
//! `backup-fail`, each run every five minutes.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, Health, PollTarget};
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
}

fn lab(test: &str) -> Option<Lab> {
    let (Some(url), Some(token), Some(ca), Some(namespace)) = (
        var("PROBEWARD_TEST_K8S_URL"),
        var("PROBEWARD_TEST_K8S_TOKEN"),
        var("PROBEWARD_TEST_K8S_CA"),
        var("PROBEWARD_TEST_K8S_NAMESPACE"),
    ) else {
        println!(
            "{test}: PROBEWARD_TEST_K8S_URL/TOKEN/CA/NAMESPACE not set, live Kubernetes test not run"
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
    })
}

impl Lab {
    async fn poll(&self, kind: &str, params: Value, previous: Option<Value>) -> PollOutput {
        let mut p = params;
        p["port"] = json!(self.port);
        p["namespace"] = json!(self.namespace);
        let ctx = PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Kubernetes {
                token: self.token.clone(),
                ca_certificate: Some(self.ca.clone()),
            }),
            timeout: Duration::from_secs(20),
            now: Utc::now(),
            clients: Clients::system(),
        };
        let o = build(kind, p).poll(&ctx, previous).await;
        assert!(
            !format!("{:?}", o.outcome).contains(&self.token),
            "the token is in the poll's output"
        );
        assert_channels_declared(kind, &o);
        o
    }
}

#[tokio::test]
async fn k8s_pod_healthy() {
    let Some(lab) = lab("k8s_pod_healthy") else {
        return;
    };
    let first = lab
        .poll("k8s_pod", json!({"selector": "app=web-ok"}), None)
        .await;
    let m = message(&first);
    assert_eq!(verdict(&first), None, "{m}");
    assert!(value(&first, "pods") >= 1.0, "{m}");
    assert_eq!(value(&first, "pods_not_ready"), 0.0, "{m}");
    assert_eq!(value(&first, "pods_ready"), value(&first, "pods"), "{m}");
    assert_eq!(value(&first, "problem"), 0.0, "{m}");
    assert!(is_unknown(&first, "restarts_new"), "{m}");
    // The lab has metrics-server; a cluster without it says so instead.
    if is_unknown(&first, "memory_bytes") {
        assert!(m.contains("CPU and memory unknown"), "{m}");
    } else {
        assert!(value(&first, "memory_bytes") > 0.0, "{m}");
    }
    let second = lab
        .poll(
            "k8s_pod",
            json!({"selector": "app=web-ok"}),
            first.state.clone(),
        )
        .await;
    assert_eq!(value(&second, "restarts_new"), 0.0, "{}", message(&second));
    println!("k8s_pod_healthy: {}", message(&second));
}

#[tokio::test]
async fn k8s_pod_crash_loop() {
    let Some(lab) = lab("k8s_pod_crash_loop") else {
        return;
    };
    let first = lab
        .poll("k8s_pod", json!({"selector": "app=crashy"}), None)
        .await;
    let m = message(&first);
    assert!(value(&first, "restarts") >= 1.0, "{m}");
    // The container ended with an error last.
    assert_eq!(value(&first, "last_termination"), 2.0, "{m}");
    assert!(m.contains(" Error, exit code 1"), "{m}");
    // Between two back-offs the container runs for a few seconds; otherwise it waits.
    let problem = value(&first, "problem");
    assert!(problem == 4.0 || problem == 0.0, "{m}");
    if problem == 4.0 {
        assert!(m.contains("CrashLoopBackOff"), "{m}");
        assert_eq!(verdict(&first), Some(Health::Down), "{m}");
    }
    let second = lab
        .poll(
            "k8s_pod",
            json!({"selector": "app=crashy"}),
            first.state.clone(),
        )
        .await;
    assert!(
        value(&second, "restarts_new") >= 0.0,
        "{}",
        message(&second)
    );
    println!("k8s_pod_crash_loop: {m}");
}

#[tokio::test]
async fn k8s_pod_out_of_memory() {
    let Some(lab) = lab("k8s_pod_out_of_memory") else {
        return;
    };
    let o = lab
        .poll("k8s_pod", json!({"selector": "app=oomer"}), None)
        .await;
    let m = message(&o);
    assert_eq!(value(&o, "last_termination"), 3.0, "{m}");
    assert!(
        m.contains("OOMKilled (out of memory), exit code 137"),
        "{m}"
    );
    assert!(value(&o, "restarts") >= 1.0, "{m}");
    println!("k8s_pod_out_of_memory: {m}");
}

#[tokio::test]
async fn k8s_pod_image_pull() {
    let Some(lab) = lab("k8s_pod_image_pull") else {
        return;
    };
    let o = lab
        .poll("k8s_pod", json!({"selector": "app=web-stalled"}), None)
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "problem"), 5.0, "{m}");
    assert!(value(&o, "pods_pending") >= 1.0, "{m}");
    assert_eq!(value(&o, "pods_ready"), 0.0, "{m}");
    assert!(
        m.contains("ImagePullBackOff") || m.contains("ErrImagePull"),
        "{m}"
    );
    println!("k8s_pod_image_pull: {m}");
}

#[tokio::test]
async fn k8s_pod_no_match() {
    let Some(lab) = lab("k8s_pod_no_match") else {
        return;
    };
    let o = lab
        .poll(
            "k8s_pod",
            json!({"selector": "app=probeward-no-such-app"}),
            None,
        )
        .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "pods"), 0.0);
    assert_eq!(
        message(&o),
        format!(
            "no pod in {} matches app=probeward-no-such-app",
            lab.namespace
        )
    );
    let allowed = lab
        .poll(
            "k8s_pod",
            json!({"selector": "app=probeward-no-such-app", "min_pods": 0}),
            None,
        )
        .await;
    assert_eq!(verdict(&allowed), None);
    println!("k8s_pod_no_match: {}", message(&o));
}

#[tokio::test]
async fn k8s_pvc_bound() {
    let Some(lab) = lab("k8s_pvc_bound") else {
        return;
    };
    let o = lab
        .poll("k8s_pvc", json!({"claim": "data-db-0"}), None)
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "phase"), 1.0, "{m}");
    assert_eq!(value(&o, "capacity_bytes"), 1_073_741_824.0, "{m}");
    assert_eq!(value(&o, "pods_mounting"), 1.0, "{m}");
    let used = value(&o, "used_bytes");
    let size = value(&o, "size_bytes");
    assert!(used > 0.0 && used < size, "{m}");
    let pct = value(&o, "used_pct");
    assert!(pct > 0.0 && pct < 100.0, "{m}");
    // local-path: the kubelet reports the node's disk, not the 1 GiB claim, and the message
    // says so.
    assert!(size > 1_073_741_824.0 * 1.5, "{m}");
    assert!(
        m.contains("the figures are those of the node's disk"),
        "{m}"
    );
    println!("k8s_pvc_bound: {m}");
}

#[tokio::test]
async fn k8s_pvc_pending() {
    let Some(lab) = lab("k8s_pvc_pending") else {
        return;
    };
    let o = lab
        .poll("k8s_pvc", json!({"claim": "orphan-claim"}), None)
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "phase"), 4.0, "{m}");
    assert!(m.contains("ProvisioningFailed"), "{m}");
    assert!(is_unknown(&o, "used_pct"), "{m}");
    let missing = lab
        .poll("k8s_pvc", json!({"claim": "probeward-no-such-claim"}), None)
        .await;
    assert_eq!(value(&missing, "phase"), 0.0);
    assert_eq!(verdict(&missing), Some(Health::Down));
    println!("k8s_pvc_pending: {m}");
}

#[tokio::test]
async fn k8s_cronjob_recent_success() {
    let Some(lab) = lab("k8s_cronjob_recent_success") else {
        return;
    };
    let o = lab
        .poll("k8s_cronjob", json!({"cronjob": "backup-ok"}), None)
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "last_run"), 1.0, "{m}");
    assert_eq!(value(&o, "suspended"), 0.0, "{m}");
    // It runs every five minutes; allow for a slow run and a late schedule.
    assert!(value(&o, "since_success_s") < 900.0, "{m}");
    assert!(value(&o, "since_schedule_s") < 600.0, "{m}");
    println!("k8s_cronjob_recent_success: {m}");
}

#[tokio::test]
async fn k8s_cronjob_last_run_failed() {
    let Some(lab) = lab("k8s_cronjob_last_run_failed") else {
        return;
    };
    let o = lab
        .poll("k8s_cronjob", json!({"cronjob": "backup-fail"}), None)
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "last_run"), 2.0, "{m}");
    assert!(m.contains("last run failed: backup-fail-"), "{m}");
    let missing = lab
        .poll(
            "k8s_cronjob",
            json!({"cronjob": "probeward-no-such-job"}),
            None,
        )
        .await;
    assert_eq!(value(&missing, "last_run"), 0.0);
    println!("k8s_cronjob_last_run_failed: {m}");
}
