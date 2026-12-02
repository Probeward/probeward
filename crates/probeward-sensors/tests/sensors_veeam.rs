//! `veeam_job`, against scripted answers of the Veeam Backup & Replication REST API.
//!
//! The job states, job and session answers in `fixtures/veeam` are recordings of a Veeam 13.2
//! server with two file backup jobs, one that succeeds and one that fails; see the README there.
//! Cases the recordings do not hold (a warning, a job that never ran, an ambiguous name) are
//! made by changing a field of a recording, and the test says which.

mod common;

use chrono::{TimeZone, Utc};
use common::*;
use probeward_model::{Credential, FailureKind, Health, Timestamp};
use probeward_sensors::proto::web::{WebMethod, WebRequest};
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use serde_json::{Value, json};
use std::sync::Arc;

const PASSWORD: &str = "correct horse battery staple";
const TOKEN: &str = "00000000-scrubbed-access-token";

const BASE: &str = "https://192.0.2.10:9419";
const TOKEN_URL: &str = "https://192.0.2.10:9419/api/oauth2/token";
const LOGOUT_URL: &str = "https://192.0.2.10:9419/api/oauth2/logout";
const LICENSE_URL: &str = "https://192.0.2.10:9419/api/v1/license";
const ALL_STATES_URL: &str = "https://192.0.2.10:9419/api/v1/jobs/states?limit=200";

const GOOD: &str = "Nightly file share";
const GOOD_ID: &str = "c09c73e3-fef1-4e1c-9df1-ee9c794d284f";
const BAD: &str = "Archive share";
const BAD_ID: &str = "a39e7fdf-6f74-4ba5-87e2-b4fac26936a5";

/// The recorded times are of 2 December 2026 (the offset is +01:00, so UTC is an hour earlier).
fn day2(h: u32, m: u32, s: u32) -> Timestamp {
    Utc.with_ymd_and_hms(2026, 12, 2, h, m, s)
        .single()
        .expect("valid time")
}

/// Three hours after the good job's last run ended.
fn good_now() -> Timestamp {
    day2(15, 10, 38)
}

fn states_url(name: &str) -> String {
    format!(
        "{BASE}/api/v1/jobs/states?nameFilter={}&limit=200",
        name.replace(' ', "%20")
    )
}

fn job_url(id: &str) -> String {
    format!("{BASE}/api/v1/jobs/{id}")
}

/// The session query for the default 48 hour window before `now`.
fn sessions_url(id: &str, now: Timestamp) -> String {
    let since = (now - chrono::Duration::hours(48))
        .format("%Y-%m-%dT%H%%3A%M%%3A%SZ")
        .to_string();
    format!(
        "{BASE}/api/v1/sessions?jobIdFilter={id}&createdAfterFilter={since}&orderColumn=CreationTime&orderAsc=false&limit=200"
    )
}

fn doc(name: &str) -> Value {
    serde_json::from_str(&fixture(&format!("veeam/{name}.json"))).expect("fixture is JSON")
}

/// What the server's name filter would return from a recording that lists both jobs.
fn only(states: &str, name: &str) -> Value {
    let mut d = doc(states);
    d["data"]
        .as_array_mut()
        .expect("data")
        .retain(|j| j["name"] == name);
    d
}

fn login() -> Credential {
    Credential::Login {
        username: "svc-probeward".into(),
        password: PASSWORD.into(),
    }
}

fn fakes(web: FakeWeb) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

fn ok(web: FakeWeb, url: &str, body: &Value) -> FakeWeb {
    web.ok(url, &body.to_string())
}

/// A server with one job. `detail` is the answer to `GET /api/v1/jobs/{id}`; without it that
/// request is not answered.
fn server(
    name: &str,
    id: &str,
    states: &Value,
    detail: Option<&Value>,
    sessions: &Value,
    now: Timestamp,
) -> FakeWeb {
    let web = FakeWeb::default().ok(TOKEN_URL, &fixture("veeam/token.json"));
    let web = ok(web, &states_url(name), states);
    let web = match detail {
        Some(d) => ok(web, &job_url(id), d),
        None => web,
    };
    let web = ok(web, &sessions_url(id, now), sessions);
    web.ok(LOGOUT_URL, &fixture("veeam/logout.json"))
}

/// The good job after its first run, as recorded.
fn good_web() -> FakeWeb {
    server(
        GOOD,
        GOOD_ID,
        &doc("states-filter"),
        Some(&doc("job-enabled")),
        &doc("sessions-good"),
        good_now(),
    )
}

async fn poll_at(
    params: Value,
    f: &Fakes,
    cred: Option<Credential>,
    now: Timestamp,
) -> probeward_sensors::PollOutput {
    build("veeam_job", params)
        .poll(&f.ctx(cred, now), None)
        .await
}

async fn poll(params: Value, f: &Fakes, cred: Option<Credential>) -> probeward_sensors::PollOutput {
    poll_at(params, f, cred, good_now()).await
}

fn no_sessions() -> Value {
    json!({"data": [], "pagination": {"total": 0, "count": 0, "skip": 0, "limit": 200}})
}

fn nightly() -> Value {
    json!({"job": GOOD})
}

/// Poll `job` on a server with this scenario at `now`, checking the password never leaks.
async fn run(
    name: &str,
    id: &str,
    states: &Value,
    detail: Option<&Value>,
    sessions: &Value,
    now: Timestamp,
) -> probeward_sensors::PollOutput {
    let f = fakes(server(name, id, states, detail, sessions, now));
    let out = poll_at(json!({"job": name}), &f, Some(login()), now).await;
    assert!(!message(&out).contains(PASSWORD));
    out
}

#[tokio::test]
async fn a_successful_run_reports_its_age_and_duration() {
    let f = fakes(good_web());
    let out = poll(nightly(), &f, Some(login())).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "last_result"), 1.0);
    // The run ended at 12:04:37.8 UTC; the age is from its end, not from `lastRun`, its start.
    assert!((value(&out, "last_run_age_h") - 11_160.203_161 / 3600.0).abs() < 1e-6);
    assert!((value(&out, "last_duration_s") - 46.393_788).abs() < 0.001);
    assert_eq!(value(&out, "failed_runs"), 0.0);
    assert_eq!(value(&out, "running"), 0.0);
    assert!(value(&out, "api_ms") > 0.0);
    assert_eq!(
        message(&out),
        "last run of \"Nightly file share\" succeeded 3.1 h ago, took 46 s; no failed run in 48 h"
    );
    assert_channels_declared("veeam_job", &out);
    let urls: Vec<String> = f.web.requests().into_iter().map(|r| r.url).collect();
    assert_eq!(
        urls,
        [
            TOKEN_URL.to_owned(),
            states_url(GOOD),
            job_url(GOOD_ID),
            sessions_url(GOOD_ID, good_now()),
            LOGOUT_URL.to_owned()
        ]
    );
}

#[tokio::test]
async fn the_name_is_matched_without_regard_to_case_and_shown_as_the_server_spells_it() {
    let upper = GOOD.to_uppercase();
    let web = server(
        &upper,
        GOOD_ID,
        &doc("states-filter"),
        Some(&doc("job-enabled")),
        &doc("sessions-good"),
        good_now(),
    );
    let out = poll(json!({"job": upper}), &fakes(web), Some(login())).await;
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!(
        message(&out).starts_with("last run of \"Nightly file share\" succeeded"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_failed_run_is_reported_with_veeams_own_reason() {
    let now = day2(12, 17, 37);
    let out = run(
        BAD,
        BAD_ID,
        &only("states-all", BAD),
        None,
        &doc("sessions-bad"),
        now,
    )
    .await;
    assert_eq!(value(&out, "last_result"), 0.0);
    assert_eq!(value(&out, "failed_runs"), 2.0);
    assert!((value(&out, "last_duration_s") - 58.920_0).abs() < 0.001);
    assert_eq!(verdict(&out), None);
    assert_eq!(
        message(&out),
        "last run of \"Archive share\" failed 0.2 h ago, took 59 s: Processing \
         \\\\backup.example.invalid\\Projects Error: Agent: Failed to process method \
         {NasMaster.CreateBackupProcessor}: The network name cannot be found. \
         (2 failed run(s) in 48 h)"
    );
}

#[tokio::test]
async fn a_long_reason_is_cut_to_one_line_of_at_most_200_characters() {
    let mut sessions = doc("sessions-bad");
    sessions["data"][0]["result"]["message"] = json!(format!("line one\r\n{}", "x".repeat(400)));
    let out = run(
        BAD,
        BAD_ID,
        &only("states-all", BAD),
        None,
        &sessions,
        day2(12, 17, 37),
    )
    .await;
    let m = message(&out);
    let reason = m.split_once(": ").expect("reason").1;
    let reason = reason.rsplit_once(" (").expect("tail").0;
    assert!(reason.starts_with("line one xxx"), "{reason}");
    assert_eq!(reason.chars().count(), 200);
    assert!(!m.contains('\n') && !m.contains('\r'));
}

#[tokio::test]
async fn runs_a_person_cancelled_are_not_failures() {
    let mut sessions = doc("sessions-bad");
    sessions["data"][1]["result"]["isCanceled"] = json!(true);
    let out = run(
        BAD,
        BAD_ID,
        &only("states-all", BAD),
        None,
        &sessions,
        day2(12, 17, 37),
    )
    .await;
    assert_eq!(value(&out, "failed_runs"), 1.0);
}

#[tokio::test]
async fn a_warning_is_reported_with_its_reason() {
    // A recording with the newest run's result changed to a warning.
    let mut states = doc("states-filter");
    states["data"][0]["lastResult"] = json!("Warning");
    let mut sessions = doc("sessions-good");
    sessions["data"][0]["result"] =
        json!({"result": "Warning", "message": "One file was locked", "isCanceled": false});
    let out = run(
        GOOD,
        GOOD_ID,
        &states,
        Some(&doc("job-enabled")),
        &sessions,
        good_now(),
    )
    .await;
    assert_eq!(value(&out, "last_result"), 2.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(
        message(&out),
        "last run of \"Nightly file share\" finished with a warning 3.1 h ago, took 46 s: \
         One file was locked (no failed run in 48 h)"
    );
}

#[tokio::test]
async fn a_run_that_is_starting_is_running_and_does_not_hide_the_last_finished_one() {
    // `lastResult` is "None" and `lastRun` is the new run's start, while the status is Inactive.
    let now = day2(12, 6, 30);
    let out = run(
        GOOD,
        GOOD_ID,
        &only("states-running", GOOD),
        Some(&doc("job-enabled")),
        &doc("sessions-good-running"),
        now,
    )
    .await;
    assert_eq!(value(&out, "running"), 1.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!((value(&out, "last_duration_s") - 46.393_788).abs() < 0.001);
    // The age is from the end of the finished run (12:04:37.8), not the start of the new one.
    assert!((value(&out, "last_run_age_h") - 112.203_161 / 3600.0).abs() < 1e-6);
    assert_eq!(
        message(&out),
        "\"Nightly file share\" is running; last run succeeded 0.0 h ago, took 46 s; \
         no failed run in 48 h"
    );
}

#[tokio::test]
async fn a_run_that_is_working_is_running_too() {
    let now = day2(12, 6, 40);
    let out = run(
        GOOD,
        GOOD_ID,
        &only("states-running2", GOOD),
        Some(&doc("job-enabled")),
        &doc("sessions-good-running2"),
        now,
    )
    .await;
    assert_eq!(value(&out, "running"), 1.0);
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!(message(&out).starts_with("\"Nightly file share\" is running; last run succeeded"));
}

#[tokio::test]
async fn a_first_run_in_progress_is_not_a_job_that_never_ran() {
    // Only the new run exists: it has not finished, and `lastResult` is "None".
    let mut sessions = doc("sessions-good-running");
    sessions["data"].as_array_mut().expect("data").truncate(1);
    let mut states = only("states-running", GOOD);
    states["data"][0]["status"] = json!("Running");
    let out = run(
        GOOD,
        GOOD_ID,
        &states,
        Some(&doc("job-enabled")),
        &sessions,
        day2(12, 6, 30),
    )
    .await;
    assert_eq!(value(&out, "running"), 1.0);
    assert_eq!(verdict(&out), None);
    assert!(is_unknown(&out, "last_result"));
    assert!(is_unknown(&out, "last_run_age_h"));
    assert!(is_unknown(&out, "last_duration_s"));
    assert_eq!(
        message(&out),
        "\"Nightly file share\" is running; no run has finished yet; no failed run in 48 h"
    );
}

#[tokio::test]
async fn after_the_run_the_new_end_and_duration_are_read() {
    let out = run(
        GOOD,
        GOOD_ID,
        &only("states-after", GOOD),
        Some(&doc("job-enabled")),
        &doc("sessions-good-after"),
        day2(15, 6, 57),
    )
    .await;
    assert_eq!(value(&out, "running"), 0.0);
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!((value(&out, "last_duration_s") - 43.621_437).abs() < 0.001);
    assert!(
        message(&out)
            .starts_with("last run of \"Nightly file share\" succeeded 3.0 h ago, took 44 s"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_disabled_job_is_a_warning_read_from_the_job_itself() {
    // Its status is "Stopped" like any job's; `isDisabled` of the job is what says it.
    let now = day2(12, 17, 37);
    let out = run(
        BAD,
        BAD_ID,
        &only("states-disabled", BAD),
        Some(&doc("job-disabled")),
        &doc("sessions-bad"),
        now,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(
        message(&out).starts_with("\"Archive share\" is disabled; last run failed 0.2 h ago"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn when_the_job_cannot_be_read_the_schedule_text_decides_whether_it_is_disabled() {
    let now = day2(12, 17, 37);
    // No answer for the job: "<Disabled>" in the states stands.
    let out = run(
        BAD,
        BAD_ID,
        &only("states-disabled", BAD),
        None,
        &doc("sessions-bad"),
        now,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    // The job's own answer wins over the schedule text.
    let mut enabled = doc("job-disabled");
    enabled["isDisabled"] = json!(false);
    let out = run(
        BAD,
        BAD_ID,
        &only("states-disabled", BAD),
        Some(&enabled),
        &doc("sessions-bad"),
        now,
    )
    .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn a_job_that_never_ran_is_a_warning_with_nothing_to_measure() {
    // A recording with the run's traces removed.
    let mut states = doc("states-filter");
    states["data"][0]["lastResult"] = json!("None");
    states["data"][0]
        .as_object_mut()
        .expect("job")
        .remove("lastRun");
    let out = run(
        GOOD,
        GOOD_ID,
        &states,
        Some(&doc("job-enabled")),
        &no_sessions(),
        good_now(),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(is_unknown(&out, "last_result"));
    assert!(is_unknown(&out, "last_run_age_h"));
    assert!(is_unknown(&out, "last_duration_s"));
    assert_eq!(value(&out, "running"), 0.0);
    assert_eq!(
        message(&out),
        "\"Nightly file share\" has never run; no failed run in 48 h"
    );
}

#[tokio::test]
async fn a_last_run_before_the_window_is_aged_from_the_job_state() {
    // Three days on, with no session in the window: `lastRun` (a start) and the state's
    // duration are all there is.
    let now = day2(12, 3, 51) + chrono::Duration::days(3);
    let out = run(
        GOOD,
        GOOD_ID,
        &doc("states-filter"),
        Some(&doc("job-enabled")),
        &no_sessions(),
        now,
    )
    .await;
    assert_eq!(value(&out, "last_result"), 1.0);
    assert!((value(&out, "last_run_age_h") - (72.0 - 0.403_051 / 3600.0)).abs() < 1e-3);
    assert_eq!(value(&out, "last_duration_s"), 46.0);
    assert!(
        message(&out)
            .starts_with("last run of \"Nightly file share\" succeeded 3.0 days ago, took 46 s; "),
        "{}",
        message(&out)
    );
}

// ------------------------------------------------------------------------ not found, errors

#[tokio::test]
async fn an_unknown_job_is_named_with_the_jobs_the_server_lists() {
    // The filter matches whole names, so a part of a name finds nothing.
    let web = FakeWeb::default()
        .ok(TOKEN_URL, &fixture("veeam/token.json"))
        .ok(
            &states_url("Nightly"),
            &fixture("veeam/states-filter-part.json"),
        )
        .ok(ALL_STATES_URL, &fixture("veeam/states-all.json"))
        .ok(LOGOUT_URL, "{}");
    let f = fakes(web);
    let (k, m) = failure(&poll(json!({"job": "Nightly"}), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no job named \"Nightly\""), "{m}");
    assert!(
        m.contains("\"Archive share\", \"Nightly file share\""),
        "{m}"
    );
    // The session is closed even when the poll fails.
    assert_eq!(
        f.web.requests().last().map(|r| r.url.as_str()),
        Some(LOGOUT_URL)
    );
}

#[tokio::test]
async fn an_unknown_job_is_still_clear_when_the_list_cannot_be_read() {
    let web = FakeWeb::default()
        .ok(TOKEN_URL, &fixture("veeam/token.json"))
        .ok(
            &states_url("Nightly"),
            &fixture("veeam/states-filter-part.json"),
        )
        .ok(LOGOUT_URL, "{}");
    let (k, m) = failure(&poll(json!({"job": "Nightly"}), &fakes(web), Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no job named \"Nightly\""), "{m}");
    assert!(m.contains("cannot see it"), "{m}");
}

#[tokio::test]
async fn two_jobs_of_one_name_are_refused() {
    // Not seen on a server, which may forbid it: a recording with the job listed twice.
    let mut states = doc("states-filter");
    let twin = states["data"][0].clone();
    states["data"].as_array_mut().expect("data").push(twin);
    let web = ok(
        FakeWeb::default().ok(TOKEN_URL, &fixture("veeam/token.json")),
        &states_url(GOOD),
        &states,
    )
    .ok(LOGOUT_URL, "{}");
    let (k, m) = failure(&poll(nightly(), &fakes(web), Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("2 jobs are named"), "{m}");
}

#[tokio::test]
async fn a_session_query_the_server_refuses_shows_its_reason() {
    let web = ok(
        FakeWeb::default().ok(TOKEN_URL, &fixture("veeam/token.json")),
        &states_url(GOOD),
        &doc("states-filter"),
    )
    .route(
        &sessions_url(GOOD_ID, good_now()),
        Ok(web_response(400, &fixture("veeam/sessions-badorder.json"))),
    )
    .ok(LOGOUT_URL, "{}");
    let (k, m) = failure(&poll(nightly(), &fakes(web), Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("HTTP 400"), "{m}");
    assert!(
        m.contains("Requested value 'Nonsense' was not found."),
        "{m}"
    );
}

#[tokio::test]
async fn the_requests_carry_the_version_the_form_and_the_bearer_token_and_the_session_is_closed() {
    let f = fakes(good_web());
    let _ = poll(nightly(), &f, Some(login())).await;
    let seen: Vec<WebRequest> = f.web.requests();
    let urls: Vec<&str> = seen.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls.len(), 5);
    assert_eq!(urls[1], states_url(GOOD));
    assert_eq!(urls[4], LOGOUT_URL);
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
    assert_eq!(seen[4].method, WebMethod::Post);
}

#[tokio::test]
async fn special_characters_of_the_login_are_encoded_in_the_form() {
    let f = fakes(good_web());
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
    let f = fakes(good_web());
    let out = poll(
        json!({"job": GOOD, "api_version": "1.2-rev0", "verify_tls": false, "tls_fingerprint": pin}),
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
    let f = fakes(good_web());
    let _ = poll(nightly(), &f, Some(login())).await;
    assert!(
        f.web
            .requests()
            .iter()
            .all(|r| r.verify_tls && r.tls_fingerprint.is_none())
    );
}

// ------------------------------------------------------------------------------ failures

fn refused_sign_in(body: &str, status: u16) -> Fakes {
    fakes(FakeWeb::default().route(TOKEN_URL, Ok(web_response(status, body))))
}

#[tokio::test]
async fn wrong_credentials_are_an_authentication_failure_that_warns_of_the_lockout() {
    let f = refused_sign_in(&fixture("veeam/error-bad-credentials.json"), 401);
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(
        m.contains("The provided user credentials are invalid."),
        "{m}"
    );
    assert!(m.contains("counts towards Veeam's lockout"), "{m}");
    assert!(m.contains("15 minutes"), "{m}");
    assert!(!m.contains(PASSWORD) && !m.contains("svc-probeward"), "{m}");
    // No session was opened, so none is closed.
    assert_eq!(f.web.requests().len(), 1);
    // An answer with no text still says what happened.
    let (k, m) = failure(&poll(nightly(), &refused_sign_in("", 401), Some(login())).await);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("refused the sign-in"), "{m}");
}

#[tokio::test]
async fn a_locked_out_account_says_how_long_it_stays_locked() {
    let f = refused_sign_in(&fixture("veeam/error-locked-out.json"), 401);
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(
        m.contains("Too many attempts. Try again in 14 minutes."),
        "{m}"
    );
    assert!(m.contains("counts towards Veeam's lockout"), "{m}");
}

#[tokio::test]
async fn an_error_text_that_repeats_the_login_is_not_passed_on() {
    let body = r#"{"errorCode":"AccessDenied","message":"user svc-probeward is locked out"}"#;
    for status in [400, 401] {
        let (_, m) = failure(&poll(nightly(), &refused_sign_in(body, status), Some(login())).await);
        assert!(!m.contains("svc-probeward"), "{status}: {m}");
    }
}

#[tokio::test]
async fn an_api_version_the_server_does_not_support_says_so() {
    let f = refused_sign_in(&fixture("veeam/error-api-version.json"), 400);
    let (k, m) = failure(
        &poll(
            json!({"job": GOOD, "api_version": "9.9-rev9"}),
            &f,
            Some(login()),
        )
        .await,
    );
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("does not support the api_version \"9.9-rev9\""),
        "{m}"
    );
    assert!(
        m.contains("does not support the API version '9.9-rev9'"),
        "{m}"
    );
    assert!(m.contains("set api_version"), "{m}");
}

fn licence_refused(with_license_call: bool) -> Fakes {
    let mut web = FakeWeb::default()
        .ok(TOKEN_URL, &fixture("veeam/token.json"))
        .route(
            &states_url(GOOD),
            Ok(web_response(400, &fixture("veeam/error-license.json"))),
        )
        .ok(LOGOUT_URL, &fixture("veeam/logout.json"));
    if with_license_call {
        web = web.ok(LICENSE_URL, &fixture("veeam/license-community.json"));
    }
    fakes(web)
}

#[tokio::test]
async fn a_licence_that_does_not_allow_the_read_names_the_edition() {
    let f = licence_refused(true);
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("does not allow reading jobs and sessions"),
        "{m}"
    );
    assert!(m.contains("this server runs the Community edition"), "{m}");
    assert!(m.contains("licensed or evaluation edition"), "{m}");
    let urls: Vec<String> = f.web.requests().into_iter().map(|r| r.url).collect();
    assert_eq!(
        urls,
        [
            TOKEN_URL.to_owned(),
            states_url(GOOD),
            LICENSE_URL.to_owned(),
            LOGOUT_URL.to_owned()
        ]
    );
}

#[tokio::test]
async fn a_licence_refusal_is_still_clear_when_the_edition_cannot_be_read() {
    let f = licence_refused(false);
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("does not allow reading jobs and sessions"),
        "{m}"
    );
    assert!(!m.contains("edition)"), "{m}");
    assert_eq!(
        f.web.requests().last().map(|r| r.url.as_str()),
        Some(LOGOUT_URL)
    );
}

#[tokio::test]
async fn a_refused_session_is_an_authentication_failure_whatever_the_error_code_type() {
    // After a sign-out the code is a number, and without a token it is a word.
    for body in [
        "veeam/error-token-after-logout.json",
        "veeam/error-no-token.json",
    ] {
        let f = fakes(
            FakeWeb::default()
                .ok(TOKEN_URL, &fixture("veeam/token.json"))
                .route(&states_url(GOOD), Ok(web_response(401, &fixture(body))))
                .ok(LOGOUT_URL, "{}"),
        );
        let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
        assert_eq!(k, FailureKind::AuthFailed, "{body}");
        assert!(m.contains("refused the session"), "{m}");
    }
}

#[tokio::test]
async fn a_logout_answer_of_empty_braces_is_fine() {
    let f = fakes(
        FakeWeb::default()
            .ok(TOKEN_URL, &fixture("veeam/token.json"))
            .ok(&states_url(GOOD), &fixture("veeam/states-filter.json"))
            .ok(
                &sessions_url(GOOD_ID, good_now()),
                &fixture("veeam/sessions-good.json"),
            )
            .ok(LOGOUT_URL, &fixture("veeam/logout.json")),
    );
    let out = poll(nightly(), &f, Some(login())).await;
    assert_eq!(value(&out, "last_result"), 1.0);
}

#[tokio::test]
async fn an_account_without_a_role_that_reads_jobs_is_told_which_role() {
    let f = fakes(
        FakeWeb::default()
            .ok(TOKEN_URL, &fixture("veeam/token.json"))
            .route(
                &states_url(GOOD),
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
            .ok(&states_url(GOOD), &fixture("veeam/states-filter.json"))
            .ok(
                &sessions_url(GOOD_ID, good_now()),
                &fixture("veeam/sessions-good.json"),
            )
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
            .ok(&states_url(GOOD), "<html>proxy</html>")
            .ok(LOGOUT_URL, ""),
    );
    let (k, m) = failure(&poll(nightly(), &f, Some(login())).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("not JSON"), "{m}");
}

#[tokio::test]
async fn the_credential_must_be_a_login() {
    let f = fakes(good_web());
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
        key(json!({"job": "NIGHTLY FILE SHARE", "lookback_hours": 24}))
    );
    assert_ne!(key(nightly()), key(json!({"job": "Weekly File"})));
}
