//! The `k8s_cronjob` sensor against answers recorded from a three-node k3s cluster
//! (`fixtures/kubernetes`): a cron job that succeeds every five minutes, one that always fails,
//! and one that is not there.

mod common;

use chrono::{TimeZone, Utc};
use common::*;
use probeward_model::{FailureKind, Health, Timestamp};
use probeward_sensors::testing::{FakeKube, Fakes, kube_response, kube_status, kubernetes};
use probeward_sensors::{CredentialRequirement, PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const JOBS: &str = "/apis/batch/v1/namespaces/pwlab/jobs?limit=500";

fn k8s(name: &str) -> String {
    fixture(&format!("kubernetes/{name}"))
}

fn cron_path(name: &str) -> String {
    format!("/apis/batch/v1/namespaces/pwlab/cronjobs/{name}")
}

fn cluster() -> Fakes {
    let kube = FakeKube::default()
        .ok(&cron_path("backup-ok"), &k8s("cronjob-backup-ok.json"))
        .ok(&cron_path("backup-fail"), &k8s("cronjob-backup-fail.json"))
        .status(
            &cron_path("no-such-cronjob"),
            404,
            &k8s("error-404-cronjob.json"),
        )
        .ok(JOBS, &k8s("cronjob-jobs-pwlab.json"));
    let mut f = Fakes::new();
    f.kube = Arc::new(kube);
    f
}

/// 101 seconds after the runs of 09:25 were scheduled.
fn now() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 12, 7, 9, 26, 41)
        .single()
        .expect("time")
}

fn params(name: &str) -> Value {
    json!({"namespace": "pwlab", "cronjob": name})
}

async fn run(p: Value, f: &Fakes) -> PollOutput {
    build("k8s_cronjob", p)
        .poll(&f.ctx(Some(kubernetes()), now()), None)
        .await
}

#[tokio::test]
async fn a_cron_job_that_succeeds() {
    let f = cluster();
    let o = run(params("backup-ok"), &f).await;
    assert_eq!(verdict(&o), None);
    assert_eq!(value(&o, "last_run"), 1.0);
    assert_eq!(value(&o, "since_success_s"), 98.0);
    assert_eq!(value(&o, "since_schedule_s"), 101.0);
    assert_eq!(value(&o, "suspended"), 0.0);
    assert_eq!(value(&o, "active"), 0.0);
    assert_eq!(value(&o, "last_duration_s"), 3.0);
    assert_eq!(
        message(&o),
        "backup-ok (*/5 * * * *); last run succeeded 2 min ago (backup-ok-29943925, took 3 s); last scheduled 2 min ago"
    );
    assert_channels_declared("k8s_cronjob", &o);
    assert_eq!(f.kube.paths(), [cron_path("backup-ok"), JOBS.to_owned()]);
}

#[tokio::test]
async fn a_cron_job_whose_last_run_failed_is_down() {
    let f = cluster();
    let o = run(params("backup-fail"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "last_run"), 2.0);
    // Never succeeded: counted from when it was created, 08:34:44.
    assert_eq!(value(&o, "since_success_s"), 3117.0);
    assert_eq!(value(&o, "since_schedule_s"), 101.0);
    assert_eq!(value(&o, "active"), 0.0);
    let m = message(&o);
    assert!(
        m.starts_with("backup-fail (*/5 * * * *); last run failed: backup-fail-29943925, BackoffLimitExceeded: Job has reached the specified backoff limit, 2 min ago; never succeeded since it was created 52 min ago"),
        "{m}"
    );
    assert_channels_declared("k8s_cronjob", &o);
}

#[tokio::test]
async fn a_suspended_cron_job_is_a_warning() {
    let f = cluster();
    let mut c: Value = serde_json::from_str(&k8s("cronjob-backup-ok.json")).expect("json");
    c["spec"]["suspend"] = json!(true);
    f.kube.set(
        &cron_path("backup-ok"),
        Ok(kube_response(200, &c.to_string())),
    );
    let o = run(params("backup-ok"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert_eq!(value(&o, "suspended"), 1.0);
    assert_eq!(value(&o, "last_run"), 1.0);
    assert!(
        message(&o).starts_with("backup-ok (*/5 * * * *) is suspended; last run succeeded"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_run_under_way_is_counted() {
    let f = cluster();
    let mut jobs: Value = serde_json::from_str(&k8s("cronjob-jobs-pwlab.json")).expect("json");
    let mut running = jobs["items"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|j| j["metadata"]["name"] == "backup-ok-29943925")
                .cloned()
        })
        .expect("job");
    running["metadata"]["name"] = json!("backup-ok-29943930");
    running["status"] = json!({"active": 1, "startTime": "2026-12-07T09:30:00Z"});
    jobs["items"].as_array_mut().expect("items").push(running);
    f.kube.set(JOBS, Ok(kube_response(200, &jobs.to_string())));
    let o = run(params("backup-ok"), &f).await;
    assert_eq!(value(&o, "active"), 1.0);
    assert_eq!(value(&o, "last_run"), 1.0);
    assert!(
        message(&o).contains("1 job running: backup-ok-29943930"),
        "{}",
        message(&o)
    );
}

#[tokio::test]
async fn a_cron_job_that_does_not_exist_is_down() {
    let f = cluster();
    let o = run(params("no-such-cronjob"), &f).await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(value(&o, "last_run"), 0.0);
    assert!(is_unknown(&o, "since_success_s"));
    assert_eq!(
        message(&o),
        "there is no cron job no-such-cronjob in namespace pwlab"
    );
    assert_channels_declared("k8s_cronjob", &o);
    assert!(!f.kube.paths().contains(&JOBS.to_owned()));
}

#[tokio::test]
async fn refusals_fail_the_poll_and_name_the_permission() {
    let f = cluster();
    f.kube.set(
        &cron_path("backup-ok"),
        Ok(kube_response(401, &k8s("error-401.json"))),
    );
    let (kind, m) = failure(&run(params("backup-ok"), &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(m.contains("refused the token (HTTP 401)"), "{m}");

    let f = cluster();
    f.kube.set(
        JOBS,
        Ok(kube_response(
            403,
            &kube_status(403, "Forbidden", "jobs.batch is forbidden"),
        )),
    );
    let (kind, m) = failure(&run(params("backup-ok"), &f).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        m.starts_with("the service account may not list jobs.batch in namespace pwlab (HTTP 403)"),
        "{m}"
    );
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert_eq!(
        r.required_credential("k8s_cronjob"),
        Some(CredentialRequirement::Kubernetes)
    );
    assert!(r.validate("k8s_cronjob", &params("backup-ok")).is_ok());
    for (bad, field) in [
        (json!({"namespace": "pwlab", "cronjob": "a.b"}), "cronjob"),
        (json!({"namespace": "pwlab", "cronjob": "x/y"}), "cronjob"),
        (json!({"namespace": "", "cronjob": "x"}), "namespace"),
        (
            json!({"namespace": "pwlab", "cronjob": "x", "tls_fingerprint": "zz"}),
            "tls_fingerprint",
        ),
    ] {
        let e = r.validate("k8s_cronjob", &bad).expect_err("refused");
        assert_eq!(e.field.as_deref(), Some(field), "{bad}: {e}");
    }
    assert_eq!(
        r.identity_key("k8s_cronjob", &params("backup-ok"))
            .expect("identity"),
        "k8s_cronjob:pwlab/backup-ok"
    );
}
