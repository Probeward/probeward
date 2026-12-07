//! The Microsoft Teams destination against a local receiver standing in for the workflow
//! webhook: one card per notification, one card for a burst, a retry that waits as long as the
//! receiver asks, retries that run out, and the workflow URL never leaving the vault.

use crate::channels::Receiver;
use crate::harness::{Behave, Rt};
use crate::logs;
use axum::http::StatusCode;
use probeward_model::FailureKind;
use probeward_server::notify::transport::Channels;
use probeward_server::notify::worker::DeliveryConfig;
use probeward_server::runtime::RuntimeOptions;
use probeward_store::DeliveryStatus;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");
const FLOW: &str = "TM-SECRET-FLOW";
const SIG: &str = "TM-SECRET-SIG";
const MARKERS: [&str; 2] = [FLOW, SIG];

/// What a workflow URL looks like: the flow id in the path, the signature in the query. The host
/// is replaced by the receiver's.
fn workflow_url() -> String {
    format!(
        "https://flows.example/workflows/{FLOW}/triggers/manual/paths/invoke\
         ?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig={SIG}"
    )
}

const WORKFLOW_PATH: &str = "/workflows/TM-SECRET-FLOW/triggers/manual/paths/invoke";

/// Runtime options: the real channels with Teams sent to `rx`, a burst awaited for `wait`
/// seconds, `attempts` attempts and a retry after about five seconds.
fn options(
    rx: &Receiver,
    wait: u64,
    attempts: u32,
) -> impl FnOnce(RuntimeOptions) -> RuntimeOptions {
    let base = rx.base.clone();
    move |mut o| {
        o.delivery = DeliveryConfig {
            group_wait: Duration::from_secs(wait),
            max_attempts: attempts,
            base_backoff: Duration::from_secs(5),
            idle_poll: Duration::from_secs(2),
            ..DeliveryConfig::default()
        };
        o.transport = Some(Arc::new(
            Channels::new().expect("channels").with_teams_base(base),
        ));
        o
    }
}

async fn teams_destination(t: &mut Rt) -> String {
    let cred = t.secret("teams workflow", &workflow_url()).await;
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "channel", "kind": "teams", "credential_id": cred}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_no_markers("the create response", &r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

/// `n` devices web0, web1, ... each with an HTTP sensor polled every 5 seconds that opens an
/// incident on its first failure and never repeats, in one group paging `dest`.
async fn sensors(t: &mut Rt, dest: &str, n: usize, failing: bool) -> Vec<String> {
    let g = t.group("Servers").await;
    t.settings(
        "group",
        &g,
        json!({"interval_secs": 5, "failure_count": 1, "repeat_interval_secs": 0,
               "notify": [{"destination": dest}]}),
    )
    .await;
    let mut out = Vec::new();
    for i in 0..n {
        let addr = format!("192.0.2.{}", 10 + i);
        let d = t
            .device(json!({"type": "group", "id": g}), &format!("web{i}"), &addr)
            .await;
        out.push(
            t.sensor(&d, "http_status", "HTTP", json!({"path": "/"}))
                .await,
        );
        t.script.set(
            &addr,
            "http_status",
            if failing { REFUSED } else { Behave::Up(5.0) },
        );
    }
    out
}

/// Every delivery of every open incident.
async fn deliveries(t: &Rt) -> Vec<probeward_store::Delivery> {
    let mut out = Vec::new();
    for i in t.open_incidents().await {
        out.extend(
            t.app
                .state
                .store
                .notifications()
                .for_incident(i.id)
                .await
                .expect("deliveries"),
        );
    }
    out
}

async fn until_queued(t: &Rt, rows: i64) {
    for _ in 0..400 {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_deliveries")
            .fetch_one(t.app.state.store.pool())
            .await
            .expect("count");
        if n >= rows {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the {rows} deliveries were never stored");
}

async fn until_status(t: &Rt, count: usize, want: DeliveryStatus) {
    for _ in 0..400 {
        let d = deliveries(t).await;
        if d.len() == count && d.iter().all(|d| d.status == want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "the deliveries never became {want:?}: {:?}",
        deliveries(t).await
    );
}

fn assert_no_markers(what: &str, text: &str) {
    for m in MARKERS {
        assert!(!text.contains(m), "{what} contains {m}: {text}");
    }
}

/// Everything a Probeward user or operator can see about deliveries, and the logs.
async fn assert_nothing_leaked(t: &mut Rt, rx: &Receiver) {
    for req in rx.seen() {
        assert_no_markers("a card", &String::from_utf8_lossy(&req.body));
    }
    let tl = t.timeline().await;
    assert_no_markers("the timeline", &format!("{tl:?}"));
    for path in [
        "/api/v1/deliveries/attention",
        "/api/v1/destinations",
        "/api/v1/audit?limit=500",
        "/api/v1/incidents?limit=100",
    ] {
        let r = t.admin.get(path).await;
        assert_no_markers(path, &r.text);
    }
    for d in deliveries(t).await {
        assert_no_markers("a delivery row", &format!("{d:?}"));
    }
    assert_no_markers("the logs", &logs());
}

fn card(body: &Value) -> &Value {
    &body["attachments"][0]["content"]
}

/// Every string in the card, one per line.
fn texts(v: &Value) -> String {
    fn walk(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(o) => o.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = String::new();
    walk(v, &mut out);
    out
}

#[tokio::test]
async fn one_notification_is_one_adaptive_card_with_a_button_to_the_incident() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = teams_destination(&mut t).await;
    let s = sensors(&mut t, &dest, 1, true).await.remove(0);
    t.start_with(options(&rx, 0, 8)).await;
    t.advance(10).await;
    let rx2 = rx.clone();
    t.until("the opening card", || async { !rx2.seen().is_empty() })
        .await;
    let req = &rx.seen()[0];
    assert_eq!(req.path, WORKFLOW_PATH);
    assert_eq!(req.header("content-type"), "application/json");
    let body = req.json();
    assert_eq!(body["type"], "message");
    assert_eq!(
        body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    let c = card(&body);
    assert_eq!(c["type"], "AdaptiveCard");
    let summary = c["body"][0]["text"].as_str().expect("summary");
    assert!(
        summary.starts_with("DOWN web0 / HTTP") && summary.contains("connection refused"),
        "{summary}"
    );
    assert_eq!(c["body"][0]["color"], "Attention");
    let facts = c["body"][1]["facts"].as_array().expect("facts");
    let fact = |name: &str| {
        facts
            .iter()
            .find(|f| f["title"] == name)
            .and_then(|f| f["value"].as_str())
            .unwrap_or_else(|| panic!("no {name} fact: {facts:?}"))
            .to_owned()
    };
    assert_eq!(fact("Device"), "web0 (192.0.2.10)");
    assert_eq!(fact("Sensor"), "HTTP (http\\_status)");
    assert!(fact("Collection failure (unreachable)").contains("connection refused"));
    let incident = t.open_incidents().await.remove(0);
    let action = &c["actions"][0];
    assert_eq!(action["type"], "Action.OpenUrl");
    assert_eq!(action["title"], "Open incident");
    assert!(
        action["url"]
            .as_str()
            .is_some_and(|u| u.ends_with(&format!("/incidents/{}", incident.id))),
        "{action}"
    );
    until_status(&t, 1, DeliveryStatus::Delivered).await;

    // The recovery is green and says how long it lasted.
    t.script.set("192.0.2.10", "http_status", Behave::Up(3.0));
    t.advance(10).await;
    t.until("the recovery card", || async { rx2.seen().len() >= 2 })
        .await;
    let rec = rx.seen()[1].json();
    let head = &card(&rec)["body"][0];
    assert_eq!(head["color"], "Good");
    assert!(
        head["text"]
            .as_str()
            .is_some_and(|s| s.starts_with("RECOVERED web0 / HTTP")),
        "{head}"
    );

    // A simulated error says so before anything else and is not coloured as an outage.
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(5).await;
    t.until("the simulated card", || async { rx2.seen().len() >= 3 })
        .await;
    let sim = rx.seen()[2].json();
    let c = card(&sim);
    assert!(
        c["body"][0]["items"][0]["text"]
            .as_str()
            .is_some_and(|s| s.starts_with("SIMULATED")),
        "{sim}"
    );
    assert!(
        c["body"][1]["text"]
            .as_str()
            .is_some_and(|s| s.starts_with("SIMULATED")),
        "{sim}"
    );
    assert_eq!(c["body"][1]["color"], "Default");

    // A test notification goes the same way.
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let test = rx.seen().last().cloned().expect("the test card").json();
    assert!(
        card(&test)["body"][0]["items"][0]["text"]
            .as_str()
            .is_some_and(|s| s.starts_with("TEST NOTIFICATION")),
        "{test}"
    );
    assert_nothing_leaked(&mut t, &rx).await;
    t.finish().await;
}

#[tokio::test]
async fn a_burst_is_one_card_within_the_size_limit_with_the_rest_counted() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = teams_destination(&mut t).await;
    sensors(&mut t, &dest, 55, true).await;
    t.start_with(options(&rx, 20, 8)).await;
    t.advance(8).await;
    until_queued(&t, 55).await;
    t.advance(40).await;
    let rx2 = rx.clone();
    t.until("the card", || async { !rx2.seen().is_empty() })
        .await;
    until_status(&t, 55, DeliveryStatus::Delivered).await;
    t.advance(30).await;
    let seen = rx.seen();
    assert_eq!(seen.len(), 1, "one card for the burst: {}", seen.len());
    assert_eq!(seen[0].path, WORKFLOW_PATH);
    assert!(seen[0].body.len() <= 28_000, "{} bytes", seen[0].body.len());
    let all = texts(card(&seen[0].json()));
    assert!(all.contains("55 notifications: 55 opened"), "{all}");
    assert!(all.contains("Opened, Down (55)"), "{all}");
    // Fifty lines, each with its incident link, and the five left out counted.
    assert_eq!(all.matches("/incidents/").count(), 50, "{all}");
    assert!(all.contains("and 5 more"), "{all}");
    let rows = deliveries(&t).await;
    assert_eq!(rows.len(), 55);
    assert!(rows.iter().all(|d| d.group.is_some_and(|g| g.size == 55)));
    assert_nothing_leaked(&mut t, &rx).await;
    t.finish().await;
}

#[tokio::test]
async fn a_rate_limited_card_waits_as_long_as_the_receiver_asks_and_is_sent_again() {
    let rx = Receiver::start().await;
    // The refusal quotes the address it was called on.
    rx.answer(
        429,
        &[("retry-after", "40")],
        &format!(
            r#"{{"error":{{"code":"WorkflowTriggerIsThrottled","message":"Too many requests to /workflows/{FLOW}?sig={SIG}"}}}}"#
        ),
    );
    let mut t = Rt::new().await;
    let dest = teams_destination(&mut t).await;
    sensors(&mut t, &dest, 1, true).await;
    t.start_with(options(&rx, 0, 8)).await;
    t.advance(10).await;
    let rx2 = rx.clone();
    t.until("the first attempt", || async { !rx2.seen().is_empty() })
        .await;
    until_status(&t, 1, DeliveryStatus::Retrying).await;
    let d = deliveries(&t).await.remove(0);
    let error = d.last_error.clone().unwrap_or_default();
    assert!(
        error.starts_with("HTTP 429: Too many requests"),
        "the workflow's own words: {error}"
    );
    assert_no_markers("the stored error", &error);
    let wait = d.next_attempt_at.expect("next") - d.last_attempt_at.expect("last");
    assert_eq!(wait.num_seconds(), 40, "Retry-After, not the back-off");
    t.advance(30).await;
    assert_eq!(rx.seen().len(), 1, "not before the receiver's time");
    t.advance(15).await;
    t.until("the retry", || async { rx2.seen().len() >= 2 })
        .await;
    until_status(&t, 1, DeliveryStatus::Delivered).await;
    let seen = rx.seen();
    assert_eq!(seen[0].body, seen[1].body, "a retry sends the same card");
    assert_eq!(deliveries(&t).await[0].attempts, 2);
    assert_nothing_leaked(&mut t, &rx).await;
    t.finish().await;
}

#[tokio::test]
async fn a_card_that_keeps_failing_is_exhausted_and_stays_visible() {
    let rx = Receiver::start().await;
    for _ in 0..3 {
        rx.answer(
            502,
            &[],
            &format!("bad gateway for {WORKFLOW_PATH}?sig={SIG}"),
        );
    }
    let mut t = Rt::new().await;
    let dest = teams_destination(&mut t).await;
    sensors(&mut t, &dest, 1, true).await;
    t.start_with(options(&rx, 0, 3)).await;
    t.advance(10).await;
    for _ in 0..40 {
        if rx.seen().len() >= 3 {
            break;
        }
        t.advance(2).await;
    }
    until_status(&t, 1, DeliveryStatus::Exhausted).await;
    assert_eq!(rx.seen().len(), 3);
    let d = deliveries(&t).await.remove(0);
    assert_eq!(d.attempts, 3);
    let error = d.last_error.clone().unwrap_or_default();
    assert!(error.starts_with("HTTP 502: bad gateway for"), "{error}");
    assert_no_markers("the stored error", &error);
    let r = t.admin.get("/api/v1/deliveries/attention").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let list = r.json.as_array().cloned().unwrap_or_default();
    assert_eq!(list.len(), 1, "{}", r.text);
    assert_eq!(list[0]["status"], "exhausted");
    assert_eq!(list[0]["destination_name"], "channel", "{}", r.text);
    // A refusal that retrying cannot mend is reported at once by the test button.
    rx.answer(
        400,
        &[],
        &format!(r#"{{"error":{{"code":"InvalidRequestContent","message":"no flow {FLOW}"}}}}"#),
    );
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("HTTP 400: no flow"), "{}", r.text);
    assert_no_markers("the API error", &r.text);
    assert_nothing_leaked(&mut t, &rx).await;
    t.finish().await;
}
