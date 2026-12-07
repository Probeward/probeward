//! The `k8s_pvc` sensor against answers recorded from a three-node k3s cluster
//! (`fixtures/kubernetes`): a claim bound to a local-path volume and mounted by a stateful set's
//! pod, a claim whose storage class does not exist, and one that is not there.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::testing::{FakeKube, Fakes, kube_response, kube_status, kubernetes};
use probeward_sensors::{CredentialRequirement, PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const RUNNING: &str =
    "/api/v1/namespaces/pwlab/pods?limit=500&fieldSelector=status.phase%3DRunning";
const STATS: &str = "/api/v1/nodes/k8s-w2/proxy/stats/summary";
const ORPHAN_EVENTS: &str = "/api/v1/namespaces/pwlab/events?limit=500&fieldSelector=involvedObject.kind%3DPersistentVolumeClaim%2CinvolvedObject.name%3Dorphan-claim";

fn k8s(name: &str) -> String {
    fixture(&format!("kubernetes/{name}"))
}

fn claim_path(name: &str) -> String {
    format!("/api/v1/namespaces/pwlab/persistentvolumeclaims/{name}")
}

fn cluster() -> Fakes {
    let kube = FakeKube::default()
        .ok(&claim_path("data-db-0"), &k8s("pvc-data-db-0.json"))
        .ok(&claim_path("orphan-claim"), &k8s("pvc-orphan-claim.json"))
        .status(
            &claim_path("no-such-claim"),
            404,
            &k8s("error-404-pvc.json"),
        )
        .ok(ORPHAN_EVENTS, &k8s("events-pvc-orphan-claim.json"))
        .ok(RUNNING, &k8s("pods-running-pwlab.json"))
        .ok(STATS, &k8s("stats-summary-k8s-w2.json"));
    let mut f = Fakes::new();
    f.kube = Arc::new(kube);
    f
}

fn params(claim: &str) -> Value {
    json!({"namespace": "pwlab", "claim": claim})
}

async fn run(p: Value, f: &Fakes) -> PollOutput {
    build("k8s_pvc", p)
        .poll(&f.ctx(Some(kubernetes()), t0()), None)
        .await
}

#[tokio::test]
async fn a_bound_claim_on_local_path_reports_the_node_disk_and_says_so() {
    let f = cluster();
    let o = run(params("data-db-0"), &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "phase"), 1.0);
    assert_eq!(value(&o, "capacity_bytes"), 1_073_741_824.0);
    assert_eq!(value(&o, "pods_mounting"), 1.0);
    assert_eq!(value(&o, "size_bytes"), 20_922_114_048.0);
    assert_eq!(value(&o, "used_bytes"), 1_495_957_504.0);
    assert_eq!(value(&o, "free_bytes"), 18_524_958_720.0);
    // As df counts it: used of used plus available.
    let used = value(&o, "used_pct");
    assert!((used - 7.472).abs() < 0.001, "{used}");
    let inodes = value(&o, "inodes_used_pct");
    assert!((inodes - 2.25).abs() < 0.01, "{inodes}");
    assert_eq!(
        message(&o),
        "data-db-0 is bound, 1.0 GiB, class local-path; mounted by db-0 on k8s-w2: 1.4 GiB used of 19.5 GiB (7.5%); the kubelet measures the file system the volume is on, 19.5 GiB, not the 1.0 GiB of the claim: this storage does not hold a volume to its size (as local-path and hostPath do not), so the figures are those of the node's disk"
    );
    assert_channels_declared("k8s_pvc", &o);
    assert_eq!(
        f.kube.paths(),
        [
            claim_path("data-db-0"),
            RUNNING.to_owned(),
            STATS.to_owned()
        ]
    );
}

#[tokio::test]
async fn a_claim_whose_storage_class_does_not_exist_is_down_with_the_reason() {
    let f = cluster();
    let o = run(params("orphan-claim"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "phase"), 4.0);
    assert!(is_unknown(&o, "capacity_bytes"));
    assert_eq!(value(&o, "pods_mounting"), 0.0);
    assert!(is_unknown(&o, "used_pct"));
    assert_eq!(
        message(&o),
        "orphan-claim is pending, 1.0 GiB asked for, class does-not-exist-pw; ProvisioningFailed: storageclass.storage.k8s.io \"does-not-exist-pw\" not found"
    );
    assert_channels_declared("k8s_pvc", &o);
}

#[tokio::test]
async fn a_claim_that_waits_for_its_first_pod_is_fine() {
    let f = cluster();
    f.kube.set(
        ORPHAN_EVENTS,
        Ok(kube_response(
            200,
            &json!({"items": [{
                "type": "Normal", "reason": "WaitForFirstConsumer",
                "message": "waiting for first consumer to be created before binding",
                "lastTimestamp": "2026-12-07T09:24:53Z",
                "involvedObject": {"kind": "PersistentVolumeClaim", "name": "orphan-claim"}
            }]})
            .to_string(),
        )),
    );
    let o = run(params("orphan-claim"), &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "phase"), 2.0);
    assert!(
        message(&o).starts_with("orphan-claim is pending until a pod uses it"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_pending_claim_whose_events_cannot_be_read_is_a_warning() {
    let f = cluster();
    f.kube.set(
        ORPHAN_EVENTS,
        Ok(kube_response(
            403,
            &kube_status(403, "Forbidden", "events is forbidden"),
        )),
    );
    let o = run(params("orphan-claim"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert_eq!(value(&o, "phase"), 3.0);
    assert!(
        message(&o).contains("its events could not be read: the service account may not list events in namespace pwlab"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_claim_that_does_not_exist_is_down() {
    let f = cluster();
    let o = run(params("no-such-claim"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "phase"), 0.0);
    assert!(is_unknown(&o, "used_pct"));
    assert_eq!(
        message(&o),
        "there is no claim no-such-claim in namespace pwlab"
    );
    assert_channels_declared("k8s_pvc", &o);
}

#[tokio::test]
async fn without_a_running_pod_the_space_is_unknown() {
    let f = cluster();
    f.kube.set(
        RUNNING,
        Ok(kube_response(
            200,
            r#"{"kind":"PodList","metadata":{},"items":[]}"#,
        )),
    );
    let o = run(params("data-db-0"), &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "phase"), 1.0);
    assert_eq!(value(&o, "pods_mounting"), 0.0);
    assert!(is_unknown(&o, "used_bytes"));
    assert!(is_unknown(&o, "used_pct"));
    assert!(
        message(&o).ends_with("space unknown: no running pod mounts the claim"),
        "{}",
        message(&o)
    );
    assert!(!f.kube.paths().contains(&STATS.to_owned()));
}

#[tokio::test]
async fn a_kubelet_that_cannot_be_read_leaves_the_space_unknown() {
    let f = cluster();
    f.kube.set(
        STATS,
        Ok(kube_response(
            403,
            &kube_status(
                403,
                "Forbidden",
                "nodes \"k8s-w2\" is forbidden: User \"system:serviceaccount:probeward:probeward-reader\" cannot get resource \"nodes/proxy\"",
            ),
        )),
    );
    let o = run(params("data-db-0"), &f).await;
    assert_eq!(verdict(&o), None);
    assert!(is_unknown(&o, "used_pct"));
    assert!(
        message(&o).contains(
            "space unknown: the service account may not get nodes/proxy of k8s-w2 (HTTP 403)"
        ),
        "{}",
        message(&o)
    );

    // A kubelet that does not list the volume (a raw block volume, some drivers).
    f.kube
        .set(STATS, Ok(kube_response(200, r#"{"node":{},"pods":[]}"#)));
    let o = run(params("data-db-0"), &f).await;
    assert!(is_unknown(&o, "used_pct"));
    assert!(
        message(&o)
            .contains("space unknown: the kubelet on k8s-w2 does not report the volume of db-0"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn refusals_fail_the_poll_and_name_the_permission() {
    let f = cluster();
    f.kube.set(
        &claim_path("data-db-0"),
        Ok(kube_response(401, &k8s("error-401.json"))),
    );
    let (kind, m) = failure(&run(params("data-db-0"), &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("refused the token (HTTP 401)"), "{m}");

    let f = cluster();
    f.kube.set(
        &claim_path("data-db-0"),
        Ok(kube_response(
            403,
            &kube_status(
                403,
                "Forbidden",
                "persistentvolumeclaims \"data-db-0\" is forbidden",
            ),
        )),
    );
    let (kind, m) = failure(&run(params("data-db-0"), &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with("the service account may not get persistentvolumeclaims data-db-0 in namespace pwlab (HTTP 403)"),
        "{m}"
    );

    let f = cluster();
    f.kube.set(
        RUNNING,
        Ok(kube_response(
            403,
            &kube_status(403, "Forbidden", "pods is forbidden"),
        )),
    );
    let (kind, m) = failure(&run(params("data-db-0"), &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with("the service account may not list pods in namespace pwlab"),
        "{m}"
    );
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert_eq!(
        r.required_credential("k8s_pvc"),
        Some(CredentialRequirement::Kubernetes)
    );
    assert!(r.validate("k8s_pvc", &params("data-db-0")).is_ok());
    for (bad, field) in [
        (json!({"namespace": "pwlab", "claim": "../x"}), "claim"),
        (json!({"namespace": "pwlab", "claim": "Data"}), "claim"),
        (json!({"namespace": "pw/lab", "claim": "x"}), "namespace"),
        (
            json!({"namespace": "pwlab", "claim": "x", "port": 0}),
            "port",
        ),
    ] {
        let e = r.validate("k8s_pvc", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert!(
        r.validate("k8s_pvc", &json!({"namespace": "pwlab"}))
            .is_err()
    );
    assert_eq!(
        r.identity_key("k8s_pvc", &params("data-db-0"))
            .expect("identity"),
        "k8s_pvc:pwlab/data-db-0"
    );
}
