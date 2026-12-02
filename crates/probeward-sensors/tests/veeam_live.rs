//! The `veeam_job` sensor against a real Veeam Backup & Replication server.
//!
//! Set these to run it; without them each test prints one line saying so and returns. The
//! address and credentials of a test lab never go into the repository.
//!
//! - `PROBEWARD_TEST_VEEAM_HOST`: the address of the server;
//! - `PROBEWARD_TEST_VEEAM_USER` and `PROBEWARD_TEST_VEEAM_PASSWORD`: an account that may read
//!   jobs and sessions (Veeam Backup Viewer is enough);
//! - `PROBEWARD_TEST_VEEAM_JOB`: the name of a job that has run at least once;
//! - optionally `PROBEWARD_TEST_VEEAM_FINGERPRINT`: the SHA-256 fingerprint of the server's
//!   certificate. Without it the certificate is not checked, as the default one is self-signed.
//!
//! Nothing here changes the server: every request is a read apart from the sign-in and sign-out.
//!
//! `PROBEWARD_TEST_VEEAM_RECORD_PATH` (an API path with its query, such as
//! `/api/v1/jobs/states`) makes `record_raw` print the answer of the server, which is how the
//! fixtures in `fixtures/veeam` are made before scrubbing.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, FailureKind, PollOutcome, PollTarget};
use probeward_sensors::proto::web::{WebBody, WebMethod, WebRequest};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Veeam {
    addr: IpAddr,
    user: String,
    password: String,
    job: String,
    fingerprint: Option<String>,
}

fn veeam(test: &str) -> Option<Veeam> {
    let (Some(host), Some(user), Some(password), Some(job)) = (
        var("PROBEWARD_TEST_VEEAM_HOST"),
        var("PROBEWARD_TEST_VEEAM_USER"),
        var("PROBEWARD_TEST_VEEAM_PASSWORD"),
        var("PROBEWARD_TEST_VEEAM_JOB"),
    ) else {
        println!(
            "{test}: PROBEWARD_TEST_VEEAM_HOST/USER/PASSWORD/JOB not set, live Veeam test not run"
        );
        return None;
    };
    Some(Veeam {
        addr: host
            .parse()
            .expect("PROBEWARD_TEST_VEEAM_HOST must be an IP address"),
        user,
        password,
        job,
        fingerprint: var("PROBEWARD_TEST_VEEAM_FINGERPRINT"),
    })
}

impl Veeam {
    fn ctx(&self, password: &str) -> PollContext {
        PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Login {
                username: self.user.clone(),
                password: password.into(),
            }),
            timeout: Duration::from_secs(20),
            now: Utc::now(),
            clients: Clients::system(),
        }
    }

    async fn poll(&self, params: Value, password: &str) -> PollOutput {
        let mut p = params;
        match &self.fingerprint {
            Some(f) => p["tls_fingerprint"] = json!(f),
            None => p["verify_tls"] = json!(false),
        }
        build("veeam_job", p).poll(&self.ctx(password), None).await
    }
}

#[tokio::test]
async fn the_job_is_read_from_the_real_server() {
    let Some(v) = veeam("the_job_is_read_from_the_real_server") else {
        return;
    };
    let out = v.poll(json!({"job": v.job}), &v.password).await;
    println!("{}", message(&out));
    assert!(
        matches!(out.outcome, PollOutcome::Ok { .. }),
        "{}",
        message(&out)
    );
    assert_channels_declared("veeam_job", &out);
    assert!(value(&out, "api_ms") > 0.0);
    assert!(value(&out, "failed_runs") >= 0.0);
    assert!(
        !is_unknown(&out, "last_run_age_h"),
        "the job must have run at least once: {}",
        message(&out)
    );
    assert!(value(&out, "last_run_age_h") >= 0.0);
    assert!(
        message(&out).contains(&v.job),
        "the message names the job: {}",
        message(&out)
    );
}

#[tokio::test]
async fn the_name_is_matched_without_regard_to_case() {
    let Some(v) = veeam("the_name_is_matched_without_regard_to_case") else {
        return;
    };
    let out = v
        .poll(json!({"job": v.job.to_uppercase()}), &v.password)
        .await;
    assert!(
        matches!(out.outcome, PollOutcome::Ok { .. }),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_wrong_password_is_an_authentication_failure_that_does_not_repeat_it() {
    let Some(v) = veeam("a_wrong_password_is_an_authentication_failure_that_does_not_repeat_it")
    else {
        return;
    };
    let wrong = "not-the-password-0123";
    let (kind, m) = failure(&v.poll(json!({"job": v.job}), wrong).await);
    println!("{m}");
    assert_eq!(kind, FailureKind::AuthFailed, "{m}");
    assert!(!m.contains(wrong) && !m.contains(&v.password));
}

#[tokio::test]
async fn an_unknown_job_is_a_clear_failure() {
    let Some(v) = veeam("an_unknown_job_is_a_clear_failure") else {
        return;
    };
    let (kind, m) = failure(
        &v.poll(json!({"job": "no such job 0123456789"}), &v.password)
            .await,
    );
    println!("{m}");
    assert_eq!(kind, FailureKind::Protocol);
    assert!(m.contains("no job named"), "{m}");
}

#[tokio::test]
async fn an_api_version_the_server_does_not_know_is_a_clear_failure() {
    let Some(v) = veeam("an_api_version_the_server_does_not_know_is_a_clear_failure") else {
        return;
    };
    let out = v
        .poll(
            json!({"job": v.job, "api_version": "9.9-rev9"}),
            &v.password,
        )
        .await;
    println!("{}", message_of(&out));
    assert!(
        matches!(out.outcome, PollOutcome::Failed { .. }),
        "{}",
        message_of(&out)
    );
}

fn message_of(out: &PollOutput) -> String {
    match &out.outcome {
        PollOutcome::Failed { message, .. } => message.to_string(),
        _ => message(out),
    }
}

/// Prints what the server answers to one request, for making fixtures. Scrub the output before
/// it goes anywhere near the repository.
#[tokio::test]
async fn record_raw() {
    let Some(v) = veeam("record_raw") else {
        return;
    };
    let Some(path) = var("PROBEWARD_TEST_VEEAM_RECORD_PATH") else {
        println!("record_raw: PROBEWARD_TEST_VEEAM_RECORD_PATH not set, nothing recorded");
        return;
    };
    let web = Clients::system().web;
    let request = |method: WebMethod, path: &str| {
        let mut r = WebRequest::get(
            format!("https://{}:9419{path}", v.addr),
            Duration::from_secs(20),
            8 << 20,
        );
        r.method = method;
        r.verify_tls = false;
        r.tls_fingerprint = v
            .fingerprint
            .as_deref()
            .and_then(|f| probeward_sensors::proto::pin::normalise_fingerprint(f).ok());
        r.headers = vec![
            ("x-api-version".into(), "1.3-rev1".into()),
            ("Accept".into(), "application/json".into()),
        ];
        r
    };
    let mut login = request(WebMethod::Post, "/api/oauth2/token");
    login.body = Some(WebBody {
        content_type: "application/x-www-form-urlencoded".into(),
        data: format!(
            "grant_type=password&username={}&password={}",
            v.user, v.password
        )
        .into_bytes(),
    });
    let resp = web.request(&login).await.expect("sign-in");
    assert_eq!(resp.status, 200, "sign-in");
    let doc: Value = serde_json::from_slice(&resp.body).expect("sign-in answer is JSON");
    let token = doc["access_token"].as_str().expect("access_token");
    let mut get = request(WebMethod::Get, &path);
    get.headers
        .push(("Authorization".into(), format!("Bearer {token}")));
    let resp = web.request(&get).await.expect("request");
    println!(
        "HTTP {}\n{}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let mut out = request(WebMethod::Post, "/api/oauth2/logout");
    out.headers
        .push(("Authorization".into(), format!("Bearer {token}")));
    let _ = web.request(&out).await;
}
