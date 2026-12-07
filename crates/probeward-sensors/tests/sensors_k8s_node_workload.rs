//! The `k8s_node` and `k8s_workload` sensors against recorded answers of a three-node k3s cluster
//! (`fixtures/kubernetes`). Where the lab could not be put in a state (a node that stopped
//! reporting, a rollout of a stateful set), a test changes single fields of a recording in code
//! and says so.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::testing::{FakeKube, Fakes, kube_response, kube_status, kubernetes};
use probeward_sensors::{PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const NODE: &str = "/api/v1/nodes/k8s-w1";
const CORDONED: &str = "/api/v1/nodes/k8s-w2";
const PODS_ON_NODE: &str = "/api/v1/pods?limit=500&fieldSelector=spec.nodeName%3Dk8s-w1%2Cstatus.phase%21%3DSucceeded%2Cstatus.phase%21%3DFailed";
const PODS_ON_CORDONED: &str = "/api/v1/pods?limit=500&fieldSelector=spec.nodeName%3Dk8s-w2%2Cstatus.phase%21%3DSucceeded%2Cstatus.phase%21%3DFailed";
const NODE_METRICS: &str = "/apis/metrics.k8s.io/v1beta1/nodes/k8s-w1";
const CORDONED_METRICS: &str = "/apis/metrics.k8s.io/v1beta1/nodes/k8s-w2";
const APPS: &str = "/apis/apps/v1/namespaces/pwlab";
const PODS: &str = "/api/v1/namespaces/pwlab/pods?limit=500&labelSelector=app%3D";

fn k8s(name: &str) -> String {
    fixture(&format!("kubernetes/{name}"))
}

/// A recording with some fields changed.
fn edited(name: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(&k8s(name)).expect("fixture");
    edit(&mut v);
    v.to_string()
}

fn fakes(kube: FakeKube) -> Fakes {
    let mut f = Fakes::new();
    f.kube = Arc::new(kube);
    f
}

/// The cluster as recorded: `k8s-w1` ready and schedulable, `k8s-w2` cordoned, the metrics API
/// present, and the test workloads of namespace pwlab.
fn cluster() -> FakeKube {
    FakeKube::default()
        .ok(NODE, &k8s("node.json"))
        .ok(CORDONED, &k8s("node-cordoned.json"))
        .ok(PODS_ON_NODE, &k8s("pods-on-node.json"))
        .ok(PODS_ON_CORDONED, &k8s("pods-on-cordoned-node.json"))
        .ok(NODE_METRICS, &k8s("node-metrics-node.json"))
        .status(
            "/api/v1/nodes/k8s-w9",
            404,
            &k8s("error-404-node.json").replace("no-such-node", "k8s-w9"),
        )
        .ok(
            &format!("{APPS}/deployments/web-ok"),
            &k8s("deployment-web-ok.json"),
        )
        .ok(
            &format!("{APPS}/deployments/web-stalled"),
            &k8s("deployment-web-stalled.json"),
        )
        .ok(
            &format!("{APPS}/deployments/web-zero"),
            &k8s("deployment-web-zero.json"),
        )
        .ok(
            &format!("{APPS}/deployments/crashy"),
            &k8s("deployment-crashy.json"),
        )
        .ok(
            &format!("{APPS}/statefulsets/db"),
            &k8s("statefulset-db.json"),
        )
        .ok(
            &format!("{APPS}/daemonsets/node-agent"),
            &k8s("daemonset-node-agent.json"),
        )
        .status(
            &format!("{APPS}/statefulsets/no-such-statefulset"),
            404,
            &k8s("error-404-statefulset.json"),
        )
        .ok(&format!("{PODS}web-stalled"), &k8s("pods-web-stalled.json"))
        .ok(&format!("{PODS}crashy"), &k8s("pods-crashy.json"))
}

async fn poll(kind: &str, p: Value, f: &Fakes, previous: Option<Value>) -> PollOutput {
    build(kind, p)
        .poll(&f.ctx(Some(kubernetes()), t0()), previous)
        .await
}

async fn node(name: &str, f: &Fakes) -> PollOutput {
    poll("k8s_node", json!({"node": name}), f, None).await
}

async fn workload(kind: &str, name: &str, f: &Fakes) -> PollOutput {
    poll(
        "k8s_workload",
        json!({"namespace": "pwlab", "kind": kind, "name": name}),
        f,
        None,
    )
    .await
}

// ---------------------------------------------------------------------------------- nodes

#[tokio::test]
async fn a_ready_schedulable_node() {
    let f = fakes(cluster());
    let o = node("k8s-w1", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "ready"), 1.0);
    assert_eq!(value(&o, "memory_pressure"), 0.0);
    assert_eq!(value(&o, "disk_pressure"), 0.0);
    assert_eq!(value(&o, "pid_pressure"), 0.0);
    assert_eq!(value(&o, "cordoned"), 0.0);
    // Five running pods and one that cannot pull its image all hold a place on the node.
    assert_eq!(value(&o, "pods"), 6.0);
    assert_eq!(value(&o, "pods_capacity"), 110.0);
    let pods = value(&o, "pods_used_pct");
    assert!((pods - 5.4545).abs() < 0.001, "{pods}");
    // 26059252n of 2 cores; 323152Ki of 4016504Ki.
    let cpu = value(&o, "cpu_used_pct");
    assert!((cpu - 1.3030).abs() < 0.001, "{cpu}");
    let mem = value(&o, "mem_used_pct");
    assert!((mem - 8.0456).abs() < 0.001, "{mem}");
    assert_eq!(
        message(&o),
        "k8s-w1 is ready; schedulable; 6 of 110 pods; CPU 1.3%, memory 8.0% of allocatable; kubelet v1.37.3+k3s1"
    );
    assert_channels_declared("k8s_node", &o);
    assert_eq!(f.kube.paths(), [NODE, PODS_ON_NODE, NODE_METRICS]);
}

#[tokio::test]
async fn a_cordoned_node_is_a_reading_the_limit_judges() {
    let f = fakes(cluster().status(
        CORDONED_METRICS,
        404,
        &kube_status(
            404,
            "NotFound",
            "nodemetrics.metrics.k8s.io \"k8s-w2\" not found",
        ),
    ));
    let o = node("k8s-w2", &f).await;
    // The sensor gives no verdict: the cordoned channel's warning limit does, and can be lifted.
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "ready"), 1.0);
    assert_eq!(value(&o, "cordoned"), 1.0);
    assert_eq!(value(&o, "pods"), 5.0);
    assert!(is_unknown(&o, "cpu_used_pct"));
    assert!(is_unknown(&o, "mem_used_pct"));
    let m = message(&o);
    assert!(
        m.starts_with("k8s-w2 is ready; cordoned: no new pods are scheduled on it; 5 of 110 pods; CPU and memory unknown: the metrics API has no sample of this node yet"),
        "{m}"
    );
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    let limits = &t.channel("k8s_node", "cordoned").expect("channel").limits;
    assert_eq!(limits.warn_max, Some(0.0));
    assert_eq!(limits.error_max, None);
}

#[tokio::test]
async fn without_the_metrics_api_cpu_and_memory_are_unknown() {
    let f = fakes(cluster());
    f.kube.set(
        NODE_METRICS,
        Ok(kube_response(404, &k8s("error-404-api.txt"))),
    );
    let o = node("k8s-w1", &f).await;
    assert_eq!(verdict(&o), None);
    assert!(is_unknown(&o, "cpu_used_pct"));
    assert!(is_unknown(&o, "mem_used_pct"));
    assert_eq!(value(&o, "pods"), 6.0);
    assert!(
        message(&o).contains("CPU and memory unknown: the cluster has no metrics API"),
        "{}",
        message(&o)
    );
    // Refused, it is unknown too and says which permission is missing.
    f.kube
        .set(NODE_METRICS, Ok(kube_response(403, &k8s("error-403.json"))));
    let o = node("k8s-w1", &f).await;
    assert!(is_unknown(&o, "cpu_used_pct"));
    assert!(
        message(&o).contains(
            "CPU and memory unknown: the service account may not get nodes.metrics.k8s.io k8s-w1"
        ),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_node_that_stopped_reporting_is_down() {
    // Written from the recording: the node controller's view of a kubelet that went silent.
    let silent = edited("node.json", |v| {
        for c in v["status"]["conditions"]
            .as_array_mut()
            .expect("conditions")
        {
            c["status"] = json!("Unknown");
            c["reason"] = json!("NodeStatusUnknown");
            c["message"] = json!("Kubelet stopped posting node status.");
        }
    });
    let f = fakes(cluster());
    f.kube.set(NODE, Ok(kube_response(200, &silent)));
    let o = node("k8s-w1", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "ready"), 0.0);
    assert!(is_unknown(&o, "memory_pressure"));
    assert!(is_unknown(&o, "disk_pressure"));
    assert!(is_unknown(&o, "pid_pressure"));
    assert!(
        message(&o).starts_with(
            "k8s-w1 is not ready: Kubelet stopped posting node status. (NodeStatusUnknown); schedulable;"
        ),
        "{}",
        message(&o)
    );
    assert_channels_declared("k8s_node", &o);
}

#[tokio::test]
async fn pressure_is_named() {
    let pressed = edited("node.json", |v| {
        for c in v["status"]["conditions"]
            .as_array_mut()
            .expect("conditions")
        {
            if c["type"] == "DiskPressure" {
                c["status"] = json!("True");
                c["reason"] = json!("KubeletHasDiskPressure");
            }
        }
        v["status"]["conditions"]
            .as_array_mut()
            .expect("conditions")
            .push(json!({"type": "KernelDeadlock", "status": "True"}));
    });
    let f = fakes(cluster());
    f.kube.set(NODE, Ok(kube_response(200, &pressed)));
    let o = node("k8s-w1", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "disk_pressure"), 1.0);
    assert_eq!(value(&o, "memory_pressure"), 0.0);
    assert!(
        message(&o).starts_with(
            "k8s-w1 is ready; under disk pressure; also reports KernelDeadlock; schedulable;"
        ),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_node_that_is_gone_is_down() {
    let f = fakes(cluster());
    let o = node("k8s-w9", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "ready"));
    assert!(is_unknown(&o, "pods"));
    assert_eq!(
        message(&o),
        "there is no node k8s-w9 in the cluster: it was removed, or the name is wrong"
    );
    assert_channels_declared("k8s_node", &o);
    // Nothing more is asked once the node is known to be missing.
    assert_eq!(f.kube.paths(), ["/api/v1/nodes/k8s-w9"]);
}

#[tokio::test]
async fn node_refusals_name_what_is_missing() {
    let f = fakes(cluster());
    f.kube
        .set(NODE, Ok(kube_response(401, &k8s("error-401.json"))));
    let (kind, m) = failure(&node("k8s-w1", &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("refused the token (HTTP 401)"), "{m}");
    assert!(!m.contains("test-service-account-token"), "{m}");

    let f = fakes(cluster());
    f.kube.set(
        PODS_ON_NODE,
        Ok(kube_response(
            403,
            &kube_status(
                403,
                "Forbidden",
                "pods is forbidden: User \"system:serviceaccount:probeward:probeward-reader\" cannot list resource \"pods\" in API group \"\" at the cluster scope",
            ),
        )),
    );
    let (kind, m) = failure(&node("k8s-w1", &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with("the service account may not list pods (HTTP 403)"),
        "{m}"
    );
}

// ------------------------------------------------------------------------------ workloads

#[tokio::test]
async fn a_healthy_deployment() {
    let f = fakes(cluster());
    let o = workload("deployment", "web-ok", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "replicas_desired"), 2.0);
    assert_eq!(value(&o, "replicas_ready"), 2.0);
    assert_eq!(value(&o, "replicas_available"), 2.0);
    assert_eq!(value(&o, "replicas_updated"), 2.0);
    assert_eq!(value(&o, "replicas_unready"), 0.0);
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(
        message(&o),
        "deployment web-ok: 2 of 2 ready, 2 available, 2 updated; rollout complete"
    );
    assert_channels_declared("k8s_workload", &o);
    // All ready: the pods are not read.
    assert_eq!(f.kube.paths(), [format!("{APPS}/deployments/web-ok")]);
    assert_eq!(o.state, None);
}

#[tokio::test]
async fn a_stalled_rollout_with_nothing_ready_is_down() {
    let f = fakes(cluster());
    let o = workload("Deployment", "web-stalled", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "replicas_desired"), 2.0);
    assert_eq!(value(&o, "replicas_ready"), 0.0);
    assert_eq!(value(&o, "replicas_updated"), 2.0);
    assert_eq!(value(&o, "replicas_unready"), 2.0);
    assert_eq!(value(&o, "rollout"), 3.0);
    assert_eq!(
        message(&o),
        "deployment web-stalled: none of 2 replicas ready, 0 available, 2 updated; rollout stalled: ReplicaSet \"web-stalled-7b88f764b9\" has timed out progressing.; not ready: web-stalled-7b88f764b9-8ncdb (ImagePullBackOff), web-stalled-7b88f764b9-skqzn (ImagePullBackOff)"
    );
}

#[tokio::test]
async fn a_stalled_rollout_with_old_replicas_serving_is_a_warning() {
    // Written from the recording: one replica of the old version still serves.
    let half = edited("deployment-web-stalled.json", |v| {
        v["status"]["readyReplicas"] = json!(1);
        v["status"]["availableReplicas"] = json!(1);
        v["status"]["updatedReplicas"] = json!(1);
        v["status"]["replicas"] = json!(2);
    });
    let f = fakes(cluster());
    f.kube.set(
        &format!("{APPS}/deployments/web-stalled"),
        Ok(kube_response(200, &half)),
    );
    let o = workload("deployment", "web-stalled", &f).await;
    // No verdict of the sensor's own: the rollout and replicas_unready limits make it a warning.
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "rollout"), 3.0);
    assert_eq!(value(&o, "replicas_unready"), 1.0);
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    let limits = &t
        .channel("k8s_workload", "rollout")
        .expect("channel")
        .limits;
    assert_eq!(limits.warn_max, Some(2.0));
    assert_eq!(limits.error_max, None);
}

#[tokio::test]
async fn a_deployment_scaled_to_zero_is_up() {
    let f = fakes(cluster());
    let o = workload("deployment", "web-zero", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "replicas_desired"), 0.0);
    assert_eq!(value(&o, "replicas_ready"), 0.0);
    assert_eq!(value(&o, "replicas_unready"), 0.0);
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(
        message(&o),
        "deployment web-zero is scaled to 0: nothing is meant to run; rollout complete"
    );
}

#[tokio::test]
async fn a_crash_loop_is_down_and_says_why() {
    let f = fakes(cluster());
    let o = workload("deployment", "crashy", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "replicas_desired"), 1.0);
    assert_eq!(value(&o, "replicas_ready"), 0.0);
    // The controller finished rolling the version out; that its pod crashes is readiness.
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(
        message(&o),
        "deployment crashy: none of 1 replica ready, 0 available, 1 updated; rollout complete; not ready: crashy-59d69d8d8f-2mc52 (Error, 14 restarts)"
    );
}

#[tokio::test]
async fn a_ready_statefulset_and_daemonset() {
    let f = fakes(cluster());
    let o = workload("statefulset", "db", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "replicas_desired"), 1.0);
    assert_eq!(value(&o, "replicas_ready"), 1.0);
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(
        message(&o),
        "statefulset db: 1 of 1 ready, 1 available, 1 updated; rollout complete"
    );
    assert_eq!(o.state, None);
    assert_channels_declared("k8s_workload", &o);

    let o = workload("DaemonSet", "node-agent", &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "replicas_desired"), 3.0);
    assert_eq!(value(&o, "replicas_ready"), 3.0);
    assert_eq!(value(&o, "replicas_available"), 3.0);
    assert_eq!(value(&o, "replicas_updated"), 3.0);
    assert_eq!(
        message(&o),
        "daemonset node-agent: 3 of 3 ready, 3 available, 3 updated; rollout complete"
    );
}

/// The stateful set as recorded, three replicas wanted and in the middle of an update that
/// replaced one: written from the recording, as the lab's set has one replica and no update.
fn sts_rolling(updated: i64, ready: i64) -> String {
    edited("statefulset-db.json", |v| {
        v["spec"]["replicas"] = json!(3);
        v["metadata"]["generation"] = json!(2);
        v["status"]["observedGeneration"] = json!(2);
        v["status"]["replicas"] = json!(3);
        v["status"]["readyReplicas"] = json!(ready);
        v["status"]["availableReplicas"] = json!(ready);
        v["status"]["currentReplicas"] = json!(3 - updated);
        v["status"]["updatedReplicas"] = json!(updated);
        v["status"]["updateRevision"] = json!("db-5f7c9d8b6");
    })
}

#[tokio::test]
async fn a_statefulset_rollout_that_stops_moving_is_stalled() {
    let path = format!("{APPS}/statefulsets/db");
    let f = fakes(cluster());
    let set = |body: &str| f.kube.set(&path, Ok(kube_response(200, body)));
    let p = json!({"namespace": "pwlab", "kind": "statefulset", "name": "db"});
    let sensor = build("k8s_workload", p);
    let ctx = |secs: i64| f.ctx(Some(kubernetes()), at(secs));
    f.kube.set(
        &format!("{PODS}db"),
        Ok(kube_response(200, r#"{"items":[]}"#)),
    );

    set(&sts_rolling(1, 2));
    let o = sensor.poll(&ctx(0), None).await;
    assert_eq!(value(&o, "rollout"), 2.0);
    assert_eq!(value(&o, "replicas_unready"), 1.0);
    assert!(
        message(&o).contains("; rolling out, 1 of 3 updated"),
        "{}",
        message(&o)
    );
    let state = o.state.clone();
    assert!(state.is_some());

    // Five minutes later nothing moved: still in progress, and the message says for how long.
    let o = sensor.poll(&ctx(300), state).await;
    assert_eq!(value(&o, "rollout"), 2.0);
    assert!(
        message(&o).contains("rolling out, 1 of 3 updated, no change for 5 min"),
        "{}",
        message(&o)
    );

    // Ten minutes without a change: stalled.
    let o = sensor.poll(&ctx(600), o.state).await;
    assert_eq!(value(&o, "rollout"), 3.0);
    assert_eq!(verdict(&o), None);
    assert!(
        message(&o).contains("rollout stalled: 1 of 3 updated and no change for 10 min"),
        "{}",
        message(&o)
    );

    // A second pod updated: the clock starts again.
    set(&sts_rolling(2, 2));
    let o = sensor.poll(&ctx(660), o.state).await;
    assert_eq!(value(&o, "rollout"), 2.0);
    assert!(
        message(&o).contains("rolling out, 2 of 3 updated;")
            || message(&o).ends_with("rolling out, 2 of 3 updated"),
        "{}",
        message(&o)
    );

    // Done: the revisions agree and the state is dropped.
    let done = edited("statefulset-db.json", |v| {
        v["spec"]["replicas"] = json!(3);
        v["status"]["replicas"] = json!(3);
        v["status"]["readyReplicas"] = json!(3);
        v["status"]["availableReplicas"] = json!(3);
        v["status"]["updatedReplicas"] = json!(3);
    });
    set(&done);
    let o = sensor.poll(&ctx(720), o.state).await;
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(o.state, None);
}

#[tokio::test]
async fn the_stall_deadline_is_a_parameter() {
    let f = fakes(cluster());
    f.kube.set(
        &format!("{APPS}/statefulsets/db"),
        Ok(kube_response(200, &sts_rolling(1, 3))),
    );
    let sensor = build(
        "k8s_workload",
        json!({"namespace": "pwlab", "kind": "statefulset", "name": "db", "progress_deadline_secs": 120}),
    );
    let o = sensor.poll(&f.ctx(Some(kubernetes()), at(0)), None).await;
    assert_eq!(value(&o, "rollout"), 2.0);
    let o = sensor
        .poll(&f.ctx(Some(kubernetes()), at(120)), o.state)
        .await;
    assert_eq!(value(&o, "rollout"), 3.0);
    // A state from another rollout, or from the future, does not count.
    let o = sensor
        .poll(
            &f.ctx(Some(kubernetes()), at(130)),
            Some(json!({"mark": "something else", "since": 0})),
        )
        .await;
    assert_eq!(value(&o, "rollout"), 2.0);
}

#[tokio::test]
async fn an_on_delete_daemonset_is_never_rolling_out() {
    let ds = edited("daemonset-node-agent.json", |v| {
        v["spec"]["updateStrategy"] = json!({"type": "OnDelete"});
        v["status"]["updatedNumberScheduled"] = json!(1);
    });
    let f = fakes(cluster());
    f.kube.set(
        &format!("{APPS}/daemonsets/node-agent"),
        Ok(kube_response(200, &ds)),
    );
    let o = workload("daemonset", "node-agent", &f).await;
    assert_eq!(value(&o, "rollout"), 0.0);
    assert_eq!(value(&o, "replicas_updated"), 1.0);
    assert_eq!(o.state, None);
    // With the usual strategy the same counts are a rollout under way.
    let ds = edited("daemonset-node-agent.json", |v| {
        v["status"]["updatedNumberScheduled"] = json!(1);
    });
    f.kube.set(
        &format!("{APPS}/daemonsets/node-agent"),
        Ok(kube_response(200, &ds)),
    );
    let o = workload("daemonset", "node-agent", &f).await;
    assert_eq!(value(&o, "rollout"), 2.0);
}

#[tokio::test]
async fn a_paused_or_unobserved_deployment() {
    let f = fakes(cluster());
    let path = format!("{APPS}/deployments/web-ok");
    let paused = edited("deployment-web-ok.json", |v| {
        v["spec"]["paused"] = json!(true)
    });
    f.kube.set(&path, Ok(kube_response(200, &paused)));
    let o = workload("deployment", "web-ok", &f).await;
    assert_eq!(value(&o, "rollout"), 1.0);
    assert!(message(&o).ends_with("; rollout paused"), "{}", message(&o));
    let newer = edited("deployment-web-ok.json", |v| {
        v["metadata"]["generation"] = json!(2)
    });
    f.kube.set(&path, Ok(kube_response(200, &newer)));
    let o = workload("deployment", "web-ok", &f).await;
    assert_eq!(value(&o, "rollout"), 2.0);
}

#[tokio::test]
async fn a_workload_that_is_gone_is_down() {
    let f = fakes(cluster());
    let o = workload("statefulset", "no-such-statefulset", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "replicas_desired"));
    assert!(is_unknown(&o, "rollout"));
    assert_eq!(
        message(&o),
        "there is no statefulset no-such-statefulset in namespace pwlab: it was deleted, or the name or the namespace is wrong"
    );
    assert_channels_declared("k8s_workload", &o);
}

#[tokio::test]
async fn pods_that_cannot_be_read_do_not_fail_the_poll() {
    let f = fakes(cluster());
    f.kube.set(
        &format!("{PODS}crashy"),
        Ok(kube_response(403, &k8s("error-403.json"))),
    );
    let o = workload("deployment", "crashy", &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(
        message(&o).ends_with(
            "; its pods could not be read: the service account may not list pods in namespace pwlab (HTTP 403); add that permission to its role: secrets is forbidden: User \"system:serviceaccount:probeward:probeward-reader\" cannot list resource \"secrets\" in API group \"\" at the cluster scope"
        ),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn workload_refusals_name_what_is_missing() {
    let f = fakes(cluster());
    f.kube.set(
        &format!("{APPS}/statefulsets/db"),
        Ok(kube_response(
            403,
            &kube_status(403, "Forbidden", "statefulsets.apps \"db\" is forbidden"),
        )),
    );
    let (kind, m) = failure(&workload("statefulset", "db", &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with(
            "the service account may not get statefulsets.apps db in namespace pwlab (HTTP 403)"
        ),
        "{m}"
    );
}

#[tokio::test]
async fn without_a_kubernetes_credential_nothing_is_sent() {
    let f = fakes(cluster());
    let o = build("k8s_node", json!({"node": "k8s-w1"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, _) = failure(&o);
    assert_eq!(kind, FailureKind::Config);
    let other = Credential::Secret {
        value: "secret-value".into(),
    };
    let o = build(
        "k8s_workload",
        json!({"namespace": "pwlab", "kind": "deployment", "name": "web-ok"}),
    )
    .poll(&f.ctx(Some(other), t0()), None)
    .await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::Config);
    assert!(!m.contains("secret-value"), "{m}");
    assert!(f.kube.paths().is_empty());
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert!(r.validate("k8s_node", &json!({"node": "k8s-w1"})).is_ok());
    for (bad, field) in [
        (json!({}), "node"),
        (json!({"node": "../x"}), "node"),
        (json!({"node": "K8S"}), "node"),
        (json!({"node": "a", "port": 0}), "port"),
    ] {
        let e = r.validate("k8s_node", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert_eq!(
        r.identity_key("k8s_node", &json!({"node": "k8s-w1"}))
            .expect("identity"),
        "k8s_node:k8s-w1"
    );

    let ok = |kind: &str| json!({"namespace": "pwlab", "kind": kind, "name": "db"});
    for kind in [
        "deployment",
        "statefulset",
        "daemonset",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
    ] {
        assert!(r.validate("k8s_workload", &ok(kind)).is_ok(), "{kind}");
    }
    for (bad, field) in [
        (
            json!({"namespace": "pwlab", "kind": "job", "name": "db"}),
            "kind",
        ),
        (json!({"namespace": "pwlab", "kind": "deployment"}), "name"),
        (
            json!({"namespace": "Bad", "kind": "deployment", "name": "db"}),
            "namespace",
        ),
        (
            json!({"namespace": "pwlab", "kind": "deployment", "name": "a/b"}),
            "name",
        ),
        (
            json!({"namespace": "pwlab", "kind": "statefulset", "name": "db", "progress_deadline_secs": 10}),
            "progress_deadline_secs",
        ),
    ] {
        let e = r.validate("k8s_workload", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert_eq!(
        r.identity_key("k8s_workload", &ok("StatefulSet"))
            .expect("identity"),
        "k8s_workload:pwlab/statefulset/db"
    );
}

#[tokio::test]
async fn a_container_killed_for_memory_is_named() {
    // The crash loop deployment's recording pointed at the lab's `oomer` pod, from the recording
    // of every pod in the namespace.
    let only_oomer = |v: &mut Value| {
        let items = v["items"].as_array_mut().expect("items");
        items.retain(|p| {
            p["metadata"]["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("oomer"))
        });
    };
    let oomer = edited("pods-pwlab.json", only_oomer);
    let f = fakes(cluster());
    f.kube
        .set(&format!("{PODS}crashy"), Ok(kube_response(200, &oomer)));
    let o = workload("deployment", "crashy", &f).await;
    assert!(
        message(&o).ends_with("; not ready: oomer-6f688db787-gtgpj (OOMKilled, 8 restarts)"),
        "{}",
        message(&o)
    );
    // Between two runs the container waits, and the reason it last ended is added.
    let waiting = edited("pods-pwlab.json", |v| {
        only_oomer(v);
        v["items"][0]["status"]["containerStatuses"][0]["state"] =
            json!({"waiting": {"reason": "CrashLoopBackOff"}});
    });
    f.kube
        .set(&format!("{PODS}crashy"), Ok(kube_response(200, &waiting)));
    let o = workload("deployment", "crashy", &f).await;
    assert!(
        message(&o).ends_with(
            "; not ready: oomer-6f688db787-gtgpj (CrashLoopBackOff, 8 restarts, last OOMKilled)"
        ),
        "{}",
        message(&o)
    );
}
