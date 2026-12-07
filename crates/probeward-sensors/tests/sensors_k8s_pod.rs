//! The `k8s_pod` sensor against answers recorded from a three-node k3s cluster
//! (`fixtures/kubernetes`): a healthy deployment, one in a crash loop, one killed for memory, one
//! that cannot pull its image, and a selector that matches nothing.

mod common;

use chrono::{TimeZone, Utc};
use common::*;
use probeward_model::{FailureKind, Health, Timestamp};
use probeward_sensors::testing::{FakeKube, Fakes, kube_response, kube_status, kubernetes};
use probeward_sensors::{CredentialRequirement, PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

fn k8s(name: &str) -> String {
    fixture(&format!("kubernetes/{name}"))
}

fn pods_path(app: &str) -> String {
    format!("/api/v1/namespaces/pwlab/pods?limit=500&labelSelector=app%3D{app}")
}

fn metrics_path(app: &str) -> String {
    format!("/apis/metrics.k8s.io/v1beta1/namespaces/pwlab/pods?labelSelector=app%3D{app}")
}

/// The recorded answers for the pods of `app=<app>` and their metrics.
fn cluster(app: &str) -> Fakes {
    let kube = FakeKube::default()
        .ok(&pods_path(app), &k8s(&format!("pods-app-{app}.json")))
        .ok(
            &metrics_path(app),
            &k8s(&format!("pod-metrics-app-{app}.json")),
        );
    let mut f = Fakes::new();
    f.kube = Arc::new(kube);
    f
}

/// A minute after the recording.
fn now() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 12, 7, 9, 26, 41)
        .single()
        .expect("time")
}

fn params(app: &str) -> Value {
    json!({"namespace": "pwlab", "selector": format!("app={app}")})
}

async fn run(p: Value, f: &Fakes, previous: Option<Value>) -> PollOutput {
    build("k8s_pod", p)
        .poll(&f.ctx(Some(kubernetes()), now()), previous)
        .await
}

/// The recorded pods with every restart count raised by `more`.
fn restarted(app: &str, more: u64) -> String {
    let mut v: Value = serde_json::from_str(&k8s(&format!("pods-app-{app}.json"))).expect("json");
    for p in v["items"].as_array_mut().expect("items") {
        for c in p["status"]["containerStatuses"]
            .as_array_mut()
            .expect("statuses")
        {
            let n = c["restartCount"].as_u64().expect("count");
            c["restartCount"] = json!(n + more);
        }
    }
    v.to_string()
}

#[tokio::test]
async fn a_healthy_deployment() {
    let f = cluster("web-ok");
    let o = run(params("web-ok"), &f, None).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "pods"), 2.0);
    assert_eq!(value(&o, "pods_ready"), 2.0);
    assert_eq!(value(&o, "pods_not_ready"), 0.0);
    assert_eq!(value(&o, "pods_running"), 2.0);
    assert_eq!(value(&o, "pods_pending"), 0.0);
    assert_eq!(value(&o, "pods_failed"), 0.0);
    assert_eq!(value(&o, "containers_ready"), 2.0);
    assert_eq!(value(&o, "containers_total"), 2.0);
    assert_eq!(value(&o, "restarts"), 0.0);
    // The first poll has nothing to compare with.
    assert!(is_unknown(&o, "restarts_new"));
    assert_eq!(value(&o, "problem"), 0.0);
    assert_eq!(value(&o, "last_termination"), 0.0);
    // 10405n + 37409n of a core; 3040Ki + 3020Ki.
    let cpu = value(&o, "cpu_pct");
    assert!((cpu - 0.0047814).abs() < 1e-9, "{cpu}");
    assert_eq!(value(&o, "memory_bytes"), 6_205_440.0);
    assert_eq!(
        message(&o),
        "2 pods match app=web-ok in pwlab: 2 of 2 ready; 0 restarts in all, counted from the next poll on; CPU 1m, memory 5.9 MiB"
    );
    assert_channels_declared("k8s_pod", &o);
    assert_eq!(
        f.kube.paths(),
        [pods_path("web-ok"), metrics_path("web-ok")]
    );

    // The next poll compares with the counts this one kept.
    let again = run(params("web-ok"), &f, o.state.clone()).await;
    assert_eq!(value(&again, "restarts_new"), 0.0);
    assert!(
        message(&again).contains("no restarts since the last poll (0 in all)"),
        "{}",
        message(&again)
    );
}

#[tokio::test]
async fn a_crash_loop_restarts_and_says_why() {
    let f = cluster("crashy");
    let first = run(params("crashy"), &f, None).await;
    assert_eq!(verdict(&first), Some(Health::Down));
    assert_eq!(value(&first, "pods"), 1.0);
    assert_eq!(value(&first, "pods_ready"), 0.0);
    assert_eq!(value(&first, "pods_not_ready"), 1.0);
    // A crash loop is Running as far as the phase goes.
    assert_eq!(value(&first, "pods_running"), 1.0);
    assert_eq!(value(&first, "containers_ready"), 0.0);
    assert_eq!(value(&first, "restarts"), 14.0);
    assert_eq!(value(&first, "problem"), 4.0);
    assert_eq!(value(&first, "last_termination"), 2.0);
    // The metrics API answers, but has no figures for a container that does not stay up.
    assert!(is_unknown(&first, "cpu_pct"));
    assert!(is_unknown(&first, "memory_bytes"));
    assert_eq!(
        message(&first),
        "1 pod matches app=crashy in pwlab: 0 of 1 ready; not ready: crashy-59d69d8d8f-2mc52 (Running, 0 of 1 container ready, CrashLoopBackOff, 14 restarts); 14 restarts in all, counted from the next poll on; last termination: crashy-59d69d8d8f-2mc52/crashy Error, exit code 1, 4 min ago; CPU and memory unknown: the metrics API has no figures for these pods (a container must have run for a while to be measured)"
    );
    assert_channels_declared("k8s_pod", &first);

    // Two more restarts by the next poll.
    f.kube.set(
        &pods_path("crashy"),
        Ok(kube_response(200, &restarted("crashy", 2))),
    );
    let second = run(params("crashy"), &f, first.state.clone()).await;
    assert_eq!(value(&second, "restarts_new"), 2.0);
    assert_eq!(value(&second, "restarts"), 16.0);
    assert!(
        message(&second).contains("2 restarts since the last poll (16 in all)"),
        "{}",
        message(&second)
    );
}

#[tokio::test]
async fn a_replaced_pod_adds_no_restarts() {
    let f = cluster("crashy");
    // The previous poll saw another pod of the deployment, since deleted.
    let previous = json!({"restarts": {"00000000-0000-4000-8000-0000000000ff": 3}});
    let o = run(params("crashy"), &f, Some(previous)).await;
    assert_eq!(value(&o, "restarts_new"), 0.0);
    assert_eq!(value(&o, "restarts"), 14.0);
    // The state now keeps the pod that is there.
    let kept = o.state.expect("state");
    assert_eq!(
        kept["restarts"],
        json!({"00000000-0000-4000-8000-000000000016": 14})
    );
}

#[tokio::test]
async fn out_of_memory_is_the_last_termination() {
    let f = cluster("oomer");
    let o = run(params("oomer"), &f, None).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "last_termination"), 3.0);
    assert_eq!(value(&o, "problem"), 4.0);
    let m = message(&o);
    assert!(
        m.contains(
            "last termination: oomer-6f688db787-gtgpj/oomer OOMKilled (out of memory), exit code 137, 5 min ago"
        ),
        "{m}"
    );
}

#[tokio::test]
async fn an_image_that_cannot_be_pulled() {
    let f = cluster("web-stalled");
    let o = run(params("web-stalled"), &f, None).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "pods"), 2.0);
    assert_eq!(value(&o, "pods_pending"), 2.0);
    assert_eq!(value(&o, "pods_running"), 0.0);
    assert_eq!(value(&o, "problem"), 5.0);
    assert_eq!(value(&o, "last_termination"), 0.0);
    let m = message(&o);
    assert!(
        m.starts_with("2 pods match app=web-stalled in pwlab: 0 of 2 ready; not ready: web-stalled-7b88f764b9-8ncdb (Pending, 0 of 1 container ready, ImagePullBackOff, Back-off pulling image \"nginx:does-not-exist-pw\""),
        "{m}"
    );
    // The second pod waits for the same image; its message is not repeated.
    assert!(
        m.contains("; web-stalled-7b88f764b9-skqzn (Pending, 0 of 1 container ready, ImagePullBackOff); 0 restarts in all"),
        "{m}"
    );
    assert_eq!(m.matches("Back-off pulling image").count(), 1, "{m}");
}

#[tokio::test]
async fn a_selector_that_matches_nothing_is_down() {
    let f = cluster("no-such-app");
    let o = run(params("no-such-app"), &f, None).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "pods"), 0.0);
    assert_eq!(message(&o), "no pod in pwlab matches app=no-such-app");
    // With no pod there is nothing to ask the metrics API about.
    assert_eq!(f.kube.paths(), [pods_path("no-such-app")]);
    assert!(is_unknown(&o, "cpu_pct"));
    assert_channels_declared("k8s_pod", &o);

    // Allowed when the workload may be scaled to zero.
    let o = run(
        json!({"namespace": "pwlab", "selector": "app=no-such-app", "min_pods": 0}),
        &f,
        None,
    )
    .await;
    assert_eq!(verdict(&o), None);
    assert!(message(&o).ends_with("which is allowed (min_pods is 0)"));
}

#[tokio::test]
async fn fewer_pods_than_expected_is_down() {
    let f = cluster("web-ok");
    let o = run(
        json!({"namespace": "pwlab", "selector": "app=web-ok", "min_pods": 3}),
        &f,
        None,
    )
    .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(
        message(&o).starts_with(
            "2 pods match app=web-ok in pwlab, fewer than the 3 expected: 2 of 2 ready"
        ),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn without_the_metrics_api_cpu_and_memory_are_unknown() {
    let f = cluster("web-ok");
    f.kube.set(
        &metrics_path("web-ok"),
        Ok(kube_response(404, &k8s("error-404-api.txt"))),
    );
    let o = run(params("web-ok"), &f, None).await;
    assert_eq!(verdict(&o), None);
    assert!(is_unknown(&o, "cpu_pct"));
    assert!(is_unknown(&o, "memory_bytes"));
    assert!(
        message(&o).ends_with("CPU and memory unknown: the cluster has no metrics API"),
        "{}",
        message(&o)
    );
    f.kube.set(
        &metrics_path("web-ok"),
        Ok(kube_response(403, &k8s("error-403.json"))),
    );
    let o = run(params("web-ok"), &f, None).await;
    assert!(is_unknown(&o, "cpu_pct"));
    assert!(
        message(&o).contains("CPU and memory unknown: the service account may not list pods.metrics.k8s.io in namespace pwlab"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn refusals_are_authentication_failures_that_name_the_permission() {
    let f = cluster("web-ok");
    f.kube.set(
        &pods_path("web-ok"),
        Ok(kube_response(401, &k8s("error-401.json"))),
    );
    let (kind, m) = failure(&run(params("web-ok"), &f, None).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("refused the token (HTTP 401)"), "{m}");
    assert!(!m.contains("test-service-account-token"), "{m}");

    f.kube.set(
        &pods_path("web-ok"),
        Ok(kube_response(
            403,
            &kube_status(
                403,
                "Forbidden",
                "pods is forbidden: User \"system:serviceaccount:probeward:probeward-reader\" cannot list resource \"pods\" in API group \"\" in the namespace \"pwlab\"",
            ),
        )),
    );
    let (kind, m) = failure(&run(params("web-ok"), &f, None).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with("the service account may not list pods in namespace pwlab (HTTP 403)"),
        "{m}"
    );
}

#[tokio::test]
async fn a_selector_the_server_cannot_parse_fails_with_its_words() {
    let f = cluster("web-ok");
    let path = "/api/v1/namespaces/pwlab/pods?limit=500&labelSelector=app%20in%20%28web";
    f.kube.set(
        path,
        Ok(kube_response(
            400,
            &kube_status(
                400,
                "BadRequest",
                "unable to parse requirement: found '', expected: ',' or ')'",
            ),
        )),
    );
    let o = run(
        json!({"namespace": "pwlab", "selector": "app in (web"}),
        &f,
        None,
    )
    .await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(m.contains("HTTP 400: unable to parse requirement"), "{m}");
}

#[tokio::test]
async fn without_a_kubernetes_credential_nothing_is_sent() {
    let f = cluster("web-ok");
    let o = build("k8s_pod", params("web-ok"))
        .poll(&f.ctx(None, now()), None)
        .await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("needs a kubernetes credential"), "{m}");
    assert!(f.kube.paths().is_empty());
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert_eq!(
        r.required_credential("k8s_pod"),
        Some(CredentialRequirement::Kubernetes)
    );
    assert!(
        r.validate(
            "k8s_pod",
            &json!({"namespace": "pwlab", "selector": "app=web"})
        )
        .is_ok()
    );
    assert!(
        r.validate(
            "k8s_pod",
            &json!({"namespace": "pwlab", "selector": "tier in (a,b),!canary", "min_pods": 0, "port": 443})
        )
        .is_ok()
    );
    for (bad, field) in [
        (json!({"namespace": "pwlab", "selector": ""}), "selector"),
        (
            json!({"namespace": "pwlab", "selector": "a=b&c=d"}),
            "selector",
        ),
        (json!({"namespace": "../x", "selector": "a=b"}), "namespace"),
        (
            json!({"namespace": "pwlab", "selector": "a=b", "port": 0}),
            "port",
        ),
        (
            json!({"namespace": "pwlab", "selector": "a=b", "nope": 1}),
            "nope",
        ),
    ] {
        let e = r.validate("k8s_pod", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert!(r.validate("k8s_pod", &json!({"selector": "a=b"})).is_err());
    assert_eq!(
        r.identity_key(
            "k8s_pod",
            &json!({"namespace": "pwlab", "selector": " app=web "})
        )
        .expect("identity"),
        "k8s_pod:pwlab:app=web"
    );
}
