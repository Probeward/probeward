//! `veeam_job`, against scripted answers of the Veeam Backup & Replication REST API.
//!
//! The answers in `fixtures/veeam` follow the documented shape of the API; see the README there
//! for what has and has not been checked against a real server. The recording moment, `t0()`,
//! is 2027-01-15T08:00:00Z.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::proto::web::{WebMethod, WebRequest};
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use serde_json::{Value, json};
use std::sync::Arc;

const PASSWORD: &str = "correct horse battery staple";
const TOKEN: &str = "00000000-scrubbed-access-token";

const TOKEN_URL: &str = "https://192.0.2.10:9419/api/oauth2/token";
const LOGOUT_URL: &str = "https://192.0.2.10:9419/api/oauth2/logout";
const STATES_URL: &str =
    "https://192.0.2.10:9419/api/v1/jobs/states?nameFilter=Nightly%20DC&limit=200";
/// The window is the default 48 hours before the recording moment.
const SESSIONS_URL: &str = "https://192.0.2.10:9419/api/v1/sessions?jobIdFilter=00000000-0000-4000-8000-000000000001&createdAfterFilter=2027-01-13T08%3A00%3A00Z&orderColumn=CreationTime&orderAsc=false&limit=200";

fn login() -> Credential {
    Credential::Login {
        username: "svc-probeward".into(),
        password: PASSWORD.into(),
    }
}

fn answers(states: &str, sessions: &str) -> FakeWeb {
    FakeWeb::default()
        .ok(TOKEN_URL, &fixture("veeam/token.json"))
        .ok(STATES_URL, &fixture(&format!("veeam/{states}.json")))
        .ok(SESSIONS_URL, &fixture(&format!("veeam/{sessions}.json")))
        .ok(LOGOUT_URL, "")
}

fn fakes(web: FakeWeb) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

async fn poll(params: Value, f: &Fakes, cred: Option<Credential>) -> probeward_sensors::PollOutput {
    build("veeam_job", params)
        .poll(&f.ctx(cred, t0()), None)
        .await
}

fn nightly() -> Value {
    json!({"job": "Nightly DC"})
}

async fn read(states: &str, sessions: &str) -> probeward_sensors::PollOutput {
    let out = poll(nightly(), &fakes(answers(states, sessions)), Some(login())).await;
    assert!(!message_or_failure(&out).contains(PASSWORD));
    out
}

fn message_or_failure(out: &probeward_sensors::PollOutput) -> String {
    match &out.outcome {
        probeward_model::PollOutcome::Failed { message, .. } => message.to_string(),
        _ => message(out),
    }
}

#[tokio::test]
async fn a_successful_run_reports_its_age_and_duration() {
    let out = read("states-success", "sessions-success").await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!((value(&out, "last_run_age_h") - 11_160.0 / 3600.0).abs() < 1e-9);
    assert_eq!(value(&out, "failed_runs"), 0.0);
    assert_eq!(value(&out, "last_duration_s"), 240.0);
    assert_eq!(value(&out, "running"), 0.0);
    assert!(value(&out, "api_ms") > 0.0);
    assert_eq!(
        message(&out),
        "last run of \"Nightly DC\" succeeded 3.1 h ago, took 4 min; no failed run in 48 h"
    );
    assert_channels_declared("veeam_job", &out);
}

#[tokio::test]
async fn the_name_is_matched_whole_and_without_regard_to_case() {
    // The server's filter also returns "Nightly DC Archive"; only the exact name counts, and the
    // name as the server spells it is the one in the message.
    let web = FakeWeb::default()
        .ok(TOKEN_URL, &fixture("veeam/token.json"))
        .ok(
            "https://192.0.2.10:9419/api/v1/jobs/states?nameFilter=nightly%20dc&limit=200",
            &fixture("veeam/states-success.json"),
        )
        .ok(SESSIONS_URL, &fixture("veeam/sessions-success.json"))
        .ok(LOGOUT_URL, "");
    let out = poll(json!({"job": "nightly dc"}), &fakes(web), Some(login())).await;
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!(
        message(&out).starts_with("last run of \"Nightly DC\" succeeded"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn failed_runs_in_the_window_are_counted_but_cancelled_ones_are_not() {
    let out = read("states-success", "sessions-recovered").await;
    assert_eq!(value(&out, "failed_runs"), 1.0);
    // The newest run is what the last-run figures describe, not the failures before it.
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!(
        message(&out).ends_with("; 1 failed run(s) in 48 h"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_warning_is_reported_with_its_reason() {
    let out = read("states-warning", "sessions-warning").await;
    assert_eq!(value(&out, "last_result"), 2.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(
        message(&out),
        "last run of \"Nightly DC\" finished with a warning 3.1 h ago, took 4 min \
         (Application-aware processing skipped for one machine); no failed run in 48 h"
    );
}

#[tokio::test]
async fn a_failed_run_is_reported_with_its_reason() {
    let out = read("states-failed", "sessions-failed").await;
    assert_eq!(value(&out, "last_result"), 0.0);
    assert_eq!(value(&out, "failed_runs"), 1.0);
    assert_eq!(value(&out, "last_duration_s"), 120.0);
    assert_eq!(
        message(&out),
        "last run of \"Nightly DC\" failed 3.1 h ago, took 2 min \
         (Processing of one machine failed: the host did not answer); 1 failed run(s) in 48 h"
    );
}

#[tokio::test]
async fn a_job_that_never_ran_is_a_warning_with_nothing_to_measure() {
    let out = read("states-never", "sessions-empty").await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(is_unknown(&out, "last_result"));
    assert!(is_unknown(&out, "last_run_age_h"));
    assert!(is_unknown(&out, "last_duration_s"));
    assert_eq!(value(&out, "failed_runs"), 0.0);
    assert_eq!(
        message(&out),
        "\"Nightly DC\" has never run; no failed run in 48 h"
    );
}

#[tokio::test]
async fn a_disabled_job_is_a_warning_that_still_shows_its_last_run() {
    let out = read("states-disabled", "sessions-success").await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(
        message(&out).starts_with("\"Nightly DC\" is disabled; last run succeeded"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_run_in_progress_is_flagged_and_does_not_hide_the_last_finished_one() {
    let out = read("states-running", "sessions-running").await;
    assert_eq!(value(&out, "running"), 1.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "last_result"), 1.0);
    assert_eq!(value(&out, "last_duration_s"), 240.0);
    assert_eq!(
        message(&out),
        "\"Nightly DC\" is running; last run succeeded 3.1 h ago, took 4 min; no failed run in 48 h"
    );
}

#[tokio::test]
async fn a_last_run_before_the_window_is_aged_from_the_job_state() {
    let out = read("states-old", "sessions-empty").await;
    assert_eq!(value(&out, "last_result"), 1.0);
    // 2027-01-10T04:50:00Z to the recording moment.
    assert!((value(&out, "last_run_age_h") - (5.0 * 24.0 + 3.0 + 10.0 / 60.0)).abs() < 1e-9);
    assert!(is_unknown(&out, "last_duration_s"));
    assert!(
        message(&out).starts_with("last run of \"Nightly DC\" succeeded 5.1 days ago; "),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn the_requests_carry_the_version_the_form_and_the_bearer_token_and_the_session_is_closed() {
    let f = fakes(answers("states-success", "sessions-success"));
    let _ = poll(nightly(), &f, Some(login())).await;
    let seen: Vec<WebRequest> = f.web.requests();
    let urls: Vec<&str> = seen.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls, [TOKEN_URL, STATES_URL, SESSIONS_URL, LOGOUT_URL]);
    assert!(seen.iter().all(|r| {
        r.headers
            .iter()
            .any(|(k, v)| k == "x-api-version" && v == "1.3-rev1")
    }));
    assert_eq!(seen[0].method, WebMethod::Post);
    let body = seen[0].body.as_ref().expect("form body");
    assert_eq!(body.content_type, "application/x-www-form-urlencoded");
    assert_eq!(
        String::from_utf8_lossy(&body.data),
        "grant_type=password&username=svc-probeward&password=correct%20horse%20battery%20staple"
    );
    let bearer = format!("Bearer {TOKEN}");
    assert!(seen[0].headers.iter().all(|(k, _)| k != "Authorization"));
    for r in &seen[1..] {
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "Authorization" && *v == bearer),
            "{}",
            r.url
        );
    }
    assert_eq!(seen[3].method, WebMethod::Post);
}

#[tokio::test]
async fn special_characters_of_the_login_are_encoded_in_the_form() {
    let f = fakes(answers("states-success", "sessions-success"));
    let cred = Credential::Login {
        username: "CORP\\svc backup".into(),
        password: "p&ss=w+rd%".into(),
    };
    let _ = poll(nightly(), &f, Some(cred)).await;
    let body = f.web.requests()[0].body.clone().expect("form body");
    assert_eq!(
        String::from_utf8_lossy(&body.data),
        "grant_type=password&username=CORP%5Csvc%20backup&password=p%26ss%3Dw%2Brd%25"
    );
}

#[tokio::test]
async fn the_api_version_and_the_certificate_rules_are_passed_on() {
    let pin = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
    let f = fakes(answers("states-success", "sessions-success"));
    let out = poll(
        json!({"job": "Nightly DC", "api_version": "1.2-rev0", "verify_tls": false, "tls_fingerprint": pin}),
        &f,
        Some(login()),
    )
    .await;
    assert_eq!(verdict(&out), None);
    for r in f.web.requests() {
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "x-api-version" && v == "1.2-rev0")
        );
        assert!(!r.verify_tls);
        assert_eq!(
            r.tls_fingerprint.as_deref(),
            Some(&*pin.replace(':', "").to_lowercase())
        );
    }
    // Without them the defaults are the strict ones.
    let f = fakes(answers("states-success", "sessions-success"));
    let _ = poll(nightly(), &f, Some(login())).await;
    assert!(
        f.web
            .requests()
            .iter()
            .all(|r| r.verify_tls && r.tls_fingerprint.is_none())
    );
}

// ------------------------------------------------------------------------------ failures

#[tokio::test]
async fn an_unknown_job_is_named_with_the_similar_ones() {
    let f = fakes(answers("states-other-only", "sessions-empty"));
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no job named \"Nightly DC\""), "{m}");
    assert!(m.contains("\"Nightly DC Archive\""), "{m}");
    // The session is closed even when the poll fails.
    assert_eq!(
        f.web.requests().last().map(|r| r.url.as_str()),
        Some(LOGOUT_URL)
    );
}

#[tokio::test]
async fn two_jobs_of_one_name_are_refused() {
    let f = fakes(answers("states-ambiguous", "sessions-empty"));
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("2 jobs are named"), "{m}");
}

#[tokio::test]
async fn wrong_credentials_are_an_authentication_failure_that_never_repeats_them() {
    for (status, body) in [
        (401, String::new()),
        (400, fixture("veeam/error-bad-grant.json")),
    ] {
        let f = fakes(FakeWeb::default().route(TOKEN_URL, Ok(web_response(status, &body))));
        let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
        assert_eq!(k, FailureKind::AuthFailed, "{status}");
        assert!(m.contains("user name or password"), "{m}");
        assert!(!m.contains(PASSWORD) && !m.contains("svc-probeward"), "{m}");
        // No session was opened, so none is closed.
        assert_eq!(f.web.requests().len(), 1);
    }
}

#[tokio::test]
async fn an_error_text_that_repeats_the_login_is_not_passed_on() {
    let body = r#"{"message":"user svc-probeward is locked out"}"#;
    let f = fakes(FakeWeb::default().route(TOKEN_URL, Ok(web_response(400, body))));
    let (_, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert!(!m.contains("svc-probeward"), "{m}");
}

#[tokio::test]
async fn an_api_version_the_server_refuses_says_so() {
    let f = fakes(FakeWeb::default().route(
        TOKEN_URL,
        Ok(web_response(400, &fixture("veeam/error-api-version.json"))),
    ));
    let (k, m) = failure(
        &poll(
            json!({"job": "Nightly DC", "api_version": "9.9"}),
            &f,
            Some(login()),
        )
        .await,
    );
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("HTTP 400"), "{m}");
    assert!(
        m.contains("The specified API version is not supported."),
        "{m}"
    );
    assert!(m.contains("api_version") && m.contains("\"9.9\""), "{m}");
}

#[tokio::test]
async fn an_account_without_a_role_that_reads_jobs_is_told_which_role() {
    let f = fakes(
        FakeWeb::default()
            .ok(TOKEN_URL, &fixture("veeam/token.json"))
            .route(
                STATES_URL,
                Ok(web_response(403, &fixture("veeam/error-no-privilege.json"))),
            )
            .ok(LOGOUT_URL, ""),
    );
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Veeam Backup Viewer"), "{m}");
    assert_eq!(
        f.web.requests().last().map(|r| r.url.as_str()),
        Some(LOGOUT_URL)
    );
}

#[tokio::test]
async fn a_failed_sign_out_does_not_spoil_the_poll() {
    let f = fakes(
        FakeWeb::default()
            .ok(TOKEN_URL, &fixture("veeam/token.json"))
            .ok(STATES_URL, &fixture("veeam/states-success.json"))
            .ok(SESSIONS_URL, &fixture("veeam/sessions-success.json"))
            .route(LOGOUT_URL, Ok(web_response(500, ""))),
    );
    let out = poll(nightly(), &f, Some(login())).await;
    assert_eq!(value(&out, "last_result"), 1.0);
}

#[tokio::test]
async fn an_answer_that_is_not_json_is_a_protocol_failure() {
    let f = fakes(
        FakeWeb::default()
            .ok(TOKEN_URL, &fixture("veeam/token.json"))
            .ok(STATES_URL, "<html>proxy</html>")
            .ok(LOGOUT_URL, ""),
    );
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("not JSON"), "{m}");
}

#[tokio::test]
async fn the_credential_must_be_a_login() {
    let f = fakes(answers("states-success", "sessions-success"));
    let (k, m) = failure(&poll(nightly(), &f, None).await);
    assert_eq!(k, FailureKind::Config);
    assert!(m.contains("login credential"), "{m}");
    let secret = Credential::Secret {
        value: "token".into(),
    };
    let (k, _) = failure(&poll(nightly(), &f, Some(secret)).await);
    assert_eq!(k, FailureKind::Config);
    // Nothing was sent.
    assert!(f.web.requests().is_empty());
}

#[test]
fn parameters_are_validated_with_clear_messages() {
    let r = probeward_sensors::Registry::new();
    let msg = |p: Value| {
        r.validate("veeam_job", &p)
            .expect_err("refused")
            .to_string()
    };
    assert!(r.validate("veeam_job", &nightly()).is_ok());
    assert!(msg(json!({})).contains("job"));
    assert!(msg(json!({"job": "  "})).contains("job"));
    assert!(msg(json!({"job": "a\nb"})).contains("job"));
    assert!(msg(json!({"job": "x", "lookback_hours": 0})).contains("lookback_hours"));
    assert!(msg(json!({"job": "x", "lookback_hours": 721})).contains("lookback_hours"));
    assert!(msg(json!({"job": "x", "port": 0})).contains("port"));
    assert!(msg(json!({"job": "x", "api_version": ""})).contains("api_version"));
    assert!(msg(json!({"job": "x", "api_version": "1.3\r\nX: y"})).contains("api_version"));
    assert!(msg(json!({"job": "x", "tls_fingerprint": "abc"})).contains("tls_fingerprint"));
    assert!(msg(json!({"job": "x", "bogus": 1})).contains("bogus"));
    let key = |p: Value| r.identity_key("veeam_job", &p).expect("key");
    assert_eq!(
        key(nightly()),
        key(json!({"job": "nightly dc", "lookback_hours": 24}))
    );
    assert_ne!(key(nightly()), key(json!({"job": "Weekly File"})));
}
