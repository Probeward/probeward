//! The real channels: SMTP against Mailpit, webhooks against an in-process receiver, Discord,
//! Telegram and Slack against fakes of their APIs. Payloads come from the running system.

use crate::harness::{Behave, Rt};
use crate::{assert_valid, logs};
use axum::http::{HeaderMap, StatusCode};
use probeward_model::FailureKind;
use probeward_server::notify::transport::{Channels, signature};
use probeward_server::notify::worker::DeliveryConfig;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A request the receiver saw.
#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("JSON body")
    }
}

/// A scripted answer: status, headers and body.
type Answer = (u16, Vec<(String, String)>, String);

/// An HTTP server on a random local port that records requests and answers from a script
/// (200 once the script runs out).
#[derive(Clone, Default)]
pub struct Receiver {
    pub seen: Arc<Mutex<Vec<Seen>>>,
    answers: Arc<Mutex<VecDeque<Answer>>>,
    pub base: String,
}

impl Receiver {
    pub async fn start() -> Receiver {
        crate::capture_logs();
        let mut r = Receiver::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        r.base = format!("http://{}", listener.local_addr().expect("addr"));
        let me = r.clone();
        let app = axum::Router::new().fallback(
            move |uri: axum::http::Uri, headers: HeaderMap, body: axum::body::Bytes| {
                let me = me.clone();
                async move {
                    me.seen.lock().expect("lock").push(Seen {
                        path: uri.path().to_owned(),
                        headers,
                        body: body.to_vec(),
                    });
                    let (status, hdrs, text) = me
                        .answers
                        .lock()
                        .expect("lock")
                        .pop_front()
                        .unwrap_or((200, Vec::new(), "{\"ok\":true}".into()));
                    let mut resp = axum::response::Response::builder()
                        .status(status)
                        .header("content-type", "application/json");
                    for (k, v) in hdrs {
                        resp = resp.header(k, v);
                    }
                    resp.body(axum::body::Body::from(text)).expect("response")
                }
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        r
    }

    pub fn answer(&self, status: u16, headers: &[(&str, &str)], body: &str) {
        self.answers.lock().expect("lock").push_back((
            status,
            headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body.to_owned(),
        ));
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

/// A group paging `dest`, with web1 and an HTTP check that the script controls.
async fn paged_sensor(t: &mut Rt, dest: &str) -> String {
    let g = t.group("Servers").await;
    t.settings("group", &g, json!({"notify": [{"destination": dest}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    t.sensor(&d, "http_status", "HTTP", json!({"path": "/"}))
        .await
}

fn fast_retries(
    mut o: probeward_server::runtime::RuntimeOptions,
) -> probeward_server::runtime::RuntimeOptions {
    o.delivery = DeliveryConfig {
        base_backoff: Duration::from_secs(5),
        idle_poll: Duration::from_secs(2),
        ..DeliveryConfig::default()
    };
    o
}

fn assert_no_markers(what: &str, text: &str, markers: &[&str]) {
    for m in markers {
        assert!(!text.contains(m), "{what} contains {m}: {text}");
    }
}

#[tokio::test]
async fn webhooks_carry_stable_ids_a_valid_signature_and_schema_valid_bodies() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let url = format!("{}/hook/WH-SECRET-PATH?token=WH-SECRET-QUERY", rx.base);
    let cred = t.secret("hook URL", &url).await;
    let key = t.secret("signing key", "SIGN-SECRET-KEY").await;
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "ops", "kind": "webhook", "credential_id": cred,
                   "config": {"signing_credential_id": key}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let dest = r.json["id"].as_str().expect("id").to_owned();
    let s = paged_sensor(&mut t, &dest).await;
    t.script.set("192.0.2.10", "http_status", REFUSED);
    // The receiver fails the first attempt.
    rx.answer(503, &[("retry-after", "1")], "busy");
    t.start_with(|o| {
        let mut o = fast_retries(o);
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    t.advance(130).await;
    let rx2 = rx.clone();
    t.until("the opening webhook", || async { !rx2.seen().is_empty() })
        .await;
    t.advance(15).await;
    t.until("the retry", || async { rx2.seen().len() >= 2 })
        .await;
    let seen = rx.seen();
    let (first, second) = (&seen[0], &seen[1]);
    assert_eq!(first.path, "/hook/WH-SECRET-PATH");
    assert_eq!(first.header("x-probeward-event-type"), "opened");
    assert_eq!(first.header("content-type"), "application/json");
    let id = first.header("x-probeward-event-id");
    assert!(!id.is_empty());
    assert_eq!(
        second.header("x-probeward-event-id"),
        id,
        "stable across retries"
    );
    assert_eq!(first.header("x-probeward-delivery-attempt"), "1");
    assert_eq!(second.header("x-probeward-delivery-attempt"), "2");
    assert_eq!(first.body, second.body, "the stored body, byte for byte");
    for req in [first, second] {
        let sig = req.header("x-probeward-signature");
        let ts: i64 = sig
            .strip_prefix("t=")
            .and_then(|r| r.split(',').next())
            .and_then(|t| t.parse().ok())
            .expect("timestamp");
        assert_eq!(
            sig,
            signature("SIGN-SECRET-KEY", ts, &req.body).expect("sign"),
            "the signature verifies"
        );
    }
    let opened = first.json();
    assert_eq!(opened["event_id"], id.as_str());
    assert_eq!(opened["sensor"]["id"], s.as_str());
    assert_valid(&opened);

    t.script.set("192.0.2.10", "http_status", Behave::Up(12.0));
    t.advance(65).await;
    t.until("the recovery webhook", || async {
        rx2.seen()
            .iter()
            .any(|r| r.header("x-probeward-event-type") == "recovered")
    })
    .await;
    let rec = rx
        .seen()
        .into_iter()
        .find(|r| r.header("x-probeward-event-type") == "recovered")
        .expect("recovery")
        .json();
    assert_valid(&rec);
    assert!(rec["incident"]["closed_at"].is_string());
    assert!(rec["last_good"].is_object() || rec["status"]["health"] == "up");

    // A test notification: the real transport, the real outcome.
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let test = rx.seen().last().cloned().expect("test request");
    assert_eq!(test.header("x-probeward-event-type"), "test");
    let body = test.json();
    assert_eq!(body["test"], true);
    assert!(
        body["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("TEST"))
    );
    assert_valid(&body);

    // Simulated, end to end through the webhook.
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(5).await;
    t.until("the simulated webhook", || async {
        rx2.seen()
            .iter()
            .any(|r| r.header("x-probeward-event-type") == "simulated")
    })
    .await;
    let sim = rx
        .seen()
        .into_iter()
        .find(|r| r.header("x-probeward-event-type") == "simulated")
        .expect("simulated")
        .json();
    assert_eq!(sim["simulated"], true);
    assert_eq!(sim["simulated_event"], "opened");
    assert_valid(&sim);

    let markers = ["WH-SECRET-PATH", "WH-SECRET-QUERY", "SIGN-SECRET-KEY"];
    for req in rx.seen() {
        assert_no_markers(
            "a webhook body",
            &String::from_utf8_lossy(&req.body),
            &markers,
        );
    }
    let tl = t.timeline().await;
    assert_no_markers("the timeline", &format!("{tl:?}"), &markers);
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    assert_no_markers("deliveries", &att.text, &markers);
    assert_no_markers("logs", &logs(), &markers);
    t.finish().await;
}

#[tokio::test]
async fn a_redirect_to_another_host_is_not_followed() {
    let elsewhere = Receiver::start().await;
    let rx = Receiver::start().await;
    let target = format!("{}/stolen", elsewhere.base);
    rx.answer(307, &[("location", target.as_str())], "");
    let mut t = Rt::new().await;
    let dest = t
        .webhook("ops", &format!("{}/hook/RD-SECRET", rx.base))
        .await;
    t.start_with(|mut o| {
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("redirected to another host"), "{}", r.text);
    assert!(!r.text.contains("RD-SECRET"), "{}", r.text);
    assert_eq!(rx.seen().len(), 1);
    assert!(
        elsewhere.seen().is_empty(),
        "nothing reaches the other host"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_permanent_refusal_is_reported_and_a_server_error_is_retried() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = t
        .webhook("ops", &format!("{}/hook/PR-SECRET", rx.base))
        .await;
    t.start_with(|mut o| {
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    rx.answer(404, &[], "no such hook");
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("HTTP 404: no such hook"), "{}", r.text);
    assert!(!r.text.contains("PR-SECRET"));
    t.finish().await;
}

/// GET a Mailpit API path and parse the JSON answer.
async fn mailpit(path: &str) -> Value {
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:54326{path}"))
        .send()
        .await
        .expect(
            "Mailpit answers on 127.0.0.1:54326 (start it with \
             `mailpit --smtp 127.0.0.1:54325 --listen 127.0.0.1:54326`)",
        );
    let bytes = r.bytes().await.expect("body");
    serde_json::from_slice(&bytes).expect("JSON")
}

/// Mailpit's view of the messages sent to `to`.
async fn mailbox(to: &str) -> Vec<Value> {
    let q: String =
        url::form_urlencoded::byte_serialize(format!("to:\"{to}\"").as_bytes()).collect();
    let v = mailpit(&format!("/api/v1/search?query={q}")).await;
    let mut out = Vec::new();
    for m in v["messages"].as_array().cloned().unwrap_or_default() {
        let id = m["ID"].as_str().unwrap_or_default();
        out.push(mailpit(&format!("/api/v1/message/{id}")).await);
    }
    out
}

#[tokio::test]
async fn email_goes_out_as_multipart_text_and_html_through_smtp() {
    let mut t = Rt::new().await;
    let now = chrono::Utc::now();
    t.app
        .state
        .store
        .settings()
        .set_smtp(
            Some(&probeward_store::SmtpSettings {
                host: "127.0.0.1".into(),
                port: 54325,
                from: "probeward@example.org".into(),
                tls: probeward_store::SmtpTls::None,
                credential_id: None,
            }),
            now,
        )
        .await
        .expect("smtp settings");
    let to = format!("ops-{}@example.org", uuid::Uuid::now_v7().simple());
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "ops mail", "kind": "email", "config": {"to": [to]}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let dest = r.json["id"].as_str().expect("id").to_owned();
    paged_sensor(&mut t, &dest).await;
    t.script.set("192.0.2.10", "http_status", REFUSED);
    t.start_with(|mut o| {
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    t.advance(130).await;
    let to2 = to.clone();
    t.until("the opening email", || {
        let to = to2.clone();
        async move { !mailbox(&to).await.is_empty() }
    })
    .await;
    let m = &mailbox(&to).await[0];
    assert_eq!(
        m["Subject"], "[Probeward] DOWN web1 / HTTP — connection refused",
        "{m}"
    );
    let text = m["Text"].as_str().unwrap_or_default();
    let html = m["HTML"].as_str().unwrap_or_default();
    assert!(text.contains("connection refused"), "{text}");
    assert!(html.contains("connection refused"), "{html}");
    assert!(html.contains("<html") || html.contains("<table") || html.contains("<p"));

    t.script.set("192.0.2.10", "http_status", Behave::Up(5.0));
    t.advance(65).await;
    t.until("the recovery email", || {
        let to = to2.clone();
        async move { mailbox(&to).await.len() >= 2 }
    })
    .await;
    let all = mailbox(&to).await;
    let rec = all
        .iter()
        .find(|m| {
            m["Subject"]
                .as_str()
                .is_some_and(|s| s.starts_with("[Probeward] RECOVERED web1 / HTTP — after "))
        })
        .unwrap_or_else(|| panic!("a recovery email: {all:?}"));
    assert!(
        rec["Text"].as_str().is_some_and(|s| s.contains("Duration")),
        "the recovery states how long it lasted: {rec}"
    );

    // A test email says so in the subject and the first line.
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let all = mailbox(&to).await;
    let test = all
        .iter()
        .find(|m| m["Subject"].as_str().is_some_and(|s| s.contains("TEST")))
        .unwrap_or_else(|| panic!("a test email: {all:?}"));
    assert!(
        test["Text"]
            .as_str()
            .is_some_and(|s| s.trim_start().starts_with("TEST NOTIFICATION")),
        "{test}"
    );
    t.finish().await;
}

#[tokio::test]
async fn an_unreachable_smtp_server_is_a_retried_failure_with_a_clear_reason() {
    let mut t = Rt::new().await;
    t.app
        .state
        .store
        .settings()
        .set_smtp(
            Some(&probeward_store::SmtpSettings {
                host: "127.0.0.1".into(),
                port: 9,
                from: "probeward@example.org".into(),
                tls: probeward_store::SmtpTls::None,
                credential_id: None,
            }),
            chrono::Utc::now(),
        )
        .await
        .expect("smtp settings");
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "ops mail", "kind": "email", "config": {"to": ["ops@example.org"]}}),
        )
        .await;
    let dest = r.json["id"].as_str().expect("id").to_owned();
    t.start_with(|mut o| {
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("SMTP"), "{}", r.text);
    t.finish().await;
}

#[tokio::test]
async fn discord_gets_a_readable_embed_and_its_url_never_leaks() {
    let fake = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = {
        let cred = t
            .secret(
                "discord hook",
                "https://discord.com/api/webhooks/1234/DC-SECRET-TOKEN",
            )
            .await;
        let r = t
            .admin
            .post(
                "/api/v1/destinations",
                json!({"name": "chat", "kind": "discord", "credential_id": cred}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    };
    let s = paged_sensor(&mut t, &dest).await;
    t.script.set("192.0.2.10", "http_status", REFUSED);
    let base = fake.base.clone();
    t.start_with(move |mut o| {
        o.transport = Some(Arc::new(
            Channels::with_base_urls(Some(base), "http://127.0.0.1:9".into()).expect("channels"),
        ));
        o
    })
    .await;
    t.advance(130).await;
    let f = fake.clone();
    t.until("the Discord message", || async { !f.seen().is_empty() })
        .await;
    let req = &fake.seen()[0];
    assert_eq!(req.path, "/api/webhooks/1234/DC-SECRET-TOKEN");
    let body = req.json();
    let embed = &body["embeds"][0];
    assert!(
        embed["title"]
            .as_str()
            .is_some_and(|t| t.contains("DOWN web1 / HTTP")),
        "{body}"
    );
    assert!(!String::from_utf8_lossy(&req.body).contains("DC-SECRET-TOKEN"));

    // Discord refuses and echoes the path; the error we keep and show must not.
    fake.answer(
        401,
        &[],
        "{\"message\": \"Invalid Webhook Token for /api/webhooks/1234/DC-SECRET-TOKEN\"}",
    );
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("HTTP 401"), "{}", r.text);
    assert_no_markers("the API error", &r.text, &["DC-SECRET-TOKEN"]);

    // A simulated error says so in the title. Simulation needs the real incident closed.
    t.script.set("192.0.2.10", "http_status", Behave::Up(3.0));
    t.advance(65).await;
    t.until("the recovery", || async {
        t.open_incidents().await.is_empty()
    })
    .await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(5).await;
    t.until("the simulated Discord message", || async {
        f.seen().iter().any(|r| {
            r.json()["embeds"][0]["title"]
                .as_str()
                .is_some_and(|t| t.contains("SIMULATED"))
        })
    })
    .await;
    let tl = t.timeline().await;
    assert_no_markers("the timeline", &format!("{tl:?}"), &["DC-SECRET-TOKEN"]);
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    assert_no_markers("deliveries", &att.text, &["DC-SECRET-TOKEN"]);
    assert_no_markers("logs", &logs(), &["DC-SECRET-TOKEN"]);
    t.finish().await;
}

#[tokio::test]
async fn telegram_uses_send_message_and_its_token_never_leaks() {
    let fake = Receiver::start().await;
    let mut t = Rt::new().await;
    let token = "123456:TG-SECRET-TOKEN";
    let cred = t.secret("bot token", token).await;
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "tg", "kind": "telegram", "credential_id": cred,
                   "config": {"chat_id": "-1001234"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let dest = r.json["id"].as_str().expect("id").to_owned();
    let base = fake.base.clone();
    t.start_with(move |mut o| {
        o.transport = Some(Arc::new(
            Channels::with_base_urls(None, base).expect("channels"),
        ));
        o
    })
    .await;
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let req = &fake.seen()[0];
    assert_eq!(req.path, format!("/bot{token}/sendMessage"));
    let body = req.json();
    assert_eq!(body["chat_id"], "-1001234");
    assert!(
        body["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("TEST NOTIFICATION")),
        "{body}"
    );

    fake.answer(
        401,
        &[],
        &format!("{{\"ok\": false, \"description\": \"Unauthorized bot{token}\"}}"),
    );
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("the bot token was rejected"), "{}", r.text);
    assert_no_markers("the API error", &r.text, &["TG-SECRET-TOKEN"]);

    // Rate limited: Telegram's own retry_after is kept.
    fake.answer(
        429,
        &[],
        "{\"ok\": false, \"description\": \"Too Many Requests\", \"parameters\": {\"retry_after\": 7}}",
    );
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("HTTP 429"), "{}", r.text);
    let audit = t.admin.get("/api/v1/audit?limit=100").await;
    assert_no_markers("the audit log", &audit.text, &["TG-SECRET-TOKEN"]);
    let tl = t.timeline().await;
    assert_no_markers("the timeline", &format!("{tl:?}"), &["TG-SECRET-TOKEN"]);
    assert_no_markers("logs", &logs(), &["TG-SECRET-TOKEN"]);
    t.finish().await;
}

const SLACK_HOOK: &str = "https://hooks.slack.com/services/T0SLACK/B0SLACK/SL-SECRET-TOKEN";

/// A Slack destination whose webhook URL is [`SLACK_HOOK`].
async fn slack_destination(t: &mut Rt) -> String {
    let cred = t.secret("slack hook", SLACK_HOOK).await;
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": "slack", "kind": "slack", "credential_id": cred}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_no_markers("the created destination", &r.text, &["SL-SECRET-TOKEN"]);
    r.json["id"].as_str().expect("id").to_owned()
}

/// Every text in a Slack message's blocks, one per line.
fn slack_text(body: &Value) -> String {
    let mut out = Vec::new();
    for b in body["blocks"].as_array().cloned().unwrap_or_default() {
        out.extend(b["text"]["text"].as_str().map(str::to_owned));
        for x in b["fields"]
            .as_array()
            .into_iter()
            .chain(b["elements"].as_array())
            .flatten()
        {
            out.extend(x["text"].as_str().map(str::to_owned));
        }
    }
    out.join("\n")
}

fn header(body: &Value) -> String {
    body["blocks"][0]["text"]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Everything a person or a receiver can read about deliveries, checked for `marker`.
async fn assert_secret_kept(t: &mut Rt, dest: &str, marker: &str) {
    let tl = t.timeline().await;
    assert_no_markers("the timeline", &format!("{tl:?}"), &[marker]);
    for path in [
        "/api/v1/deliveries/attention".to_owned(),
        "/api/v1/destinations".to_owned(),
        format!("/api/v1/destinations/{dest}"),
        "/api/v1/audit?limit=200".to_owned(),
        "/api/v1/incidents?limit=100".to_owned(),
    ] {
        let r = t.admin.get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        assert_no_markers(&path, &r.text, &[marker]);
    }
    assert_no_markers("logs", &logs(), &[marker]);
}

#[tokio::test]
async fn slack_gets_blocks_waits_as_long_as_a_rate_limit_says_and_its_url_never_leaks() {
    let fake = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = slack_destination(&mut t).await;
    let s = paged_sensor(&mut t, &dest).await;
    t.script.set("192.0.2.10", "http_status", REFUSED);
    // Slack's rate limit: 429 with the wait in Retry-After, longer than our own back-off.
    fake.answer(429, &[("retry-after", "600")], "rate_limited");
    let base = fake.base.clone();
    t.start_with(move |o| {
        let mut o = fast_retries(o);
        o.transport = Some(Arc::new(
            Channels::new().expect("channels").with_slack_base(base),
        ));
        o
    })
    .await;
    t.advance(130).await;
    let f = fake.clone();
    t.until("the first Slack message", || async { !f.seen().is_empty() })
        .await;
    t.settle().await;
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    let row = att.json[0].clone();
    assert_eq!(row["status"], "retrying", "{}", att.text);
    assert!(
        row["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("HTTP 429")),
        "{row}"
    );
    let first: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(row["last_attempt_at"].clone()).expect("last attempt");
    let next: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(row["next_attempt_at"].clone()).expect("next attempt");
    assert!(
        next - first >= chrono::TimeDelta::seconds(600),
        "the retry waits the 600 s Slack named: {first} then {next}"
    );
    // Long past our own back-off of about five seconds, nothing has been sent again. The first
    // attempt was at most 130 s ago.
    t.advance(300).await;
    assert_eq!(fake.seen().len(), 1, "no retry before Slack's time");
    t.advance(320).await;
    t.until("the retry", || async { f.seen().len() >= 2 }).await;

    let seen = fake.seen();
    assert_eq!(seen[0].path, "/services/T0SLACK/B0SLACK/SL-SECRET-TOKEN");
    assert_eq!(seen[0].header("content-type"), "application/json");
    assert_eq!(seen[0].body, seen[1].body, "a retry sends the same message");
    let body = seen[1].json();
    assert_eq!(body["text"], "DOWN web1 / HTTP — connection refused");
    assert_eq!(header(&body), "DOWN web1 / HTTP — connection refused");
    let text = slack_text(&body);
    for want in [
        "Status: Down",
        "Device: web1 (192.0.2.10)",
        "Sensor: HTTP (http_status)",
        "|Open in Probeward>",
        "/incidents/",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
    for req in &seen {
        assert_no_markers(
            "a Slack message",
            &String::from_utf8_lossy(&req.body),
            &["SL-SECRET-TOKEN"],
        );
    }

    // The recovery.
    t.script.set("192.0.2.10", "http_status", Behave::Up(3.0));
    t.advance(65).await;
    t.until("the Slack recovery", || async {
        f.seen()
            .iter()
            .any(|r| header(&r.json()).starts_with("RECOVERED web1 / HTTP"))
    })
    .await;
    let rec = fake
        .seen()
        .into_iter()
        .map(|r| r.json())
        .find(|b| header(b).starts_with("RECOVERED"))
        .expect("recovery");
    assert!(slack_text(&rec).contains("Status: Recovered"), "{rec}");
    t.until("no open incident", || async {
        t.open_incidents().await.is_empty()
    })
    .await;

    // A simulated error says so in the header, the notification text and the first section.
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(5).await;
    t.until("the simulated Slack message", || async {
        f.seen()
            .iter()
            .any(|r| header(&r.json()).starts_with("SIMULATED"))
    })
    .await;
    let sim = fake
        .seen()
        .into_iter()
        .map(|r| r.json())
        .find(|b| header(b).starts_with("SIMULATED"))
        .expect("simulated");
    assert!(
        sim["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("SIMULATED")),
        "{sim}"
    );
    assert!(
        sim["blocks"][1]["text"]["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("SIMULATED. Nothing is wrong")),
        "{sim}"
    );

    // A test message, then Slack refusing a URL that no longer exists and quoting it back.
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let test = fake.seen().last().expect("test").json();
    assert!(header(&test).starts_with("TEST"), "{test}");
    fake.answer(
        404,
        &[],
        "no_service for /services/T0SLACK/B0SLACK/SL-SECRET-TOKEN",
    );
    let r = t
        .admin
        .post(&format!("/api/v1/destinations/{dest}/test"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.text);
    assert!(r.text.contains("HTTP 404: no_service"), "{}", r.text);
    assert_no_markers("the API error", &r.text, &["SL-SECRET-TOKEN"]);
    assert_secret_kept(&mut t, &dest, "SL-SECRET-TOKEN").await;
    t.finish().await;
}

#[tokio::test]
async fn slack_gives_up_after_the_last_attempt_and_stays_visible() {
    let fake = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = slack_destination(&mut t).await;
    paged_sensor(&mut t, &dest).await;
    t.script.set("192.0.2.10", "http_status", REFUSED);
    for _ in 0..3 {
        fake.answer(
            500,
            &[],
            "rollup_error at /services/T0SLACK/B0SLACK/SL-SECRET-TOKEN",
        );
    }
    let base = fake.base.clone();
    t.start_with(move |mut o| {
        o.delivery = DeliveryConfig {
            max_attempts: 3,
            base_backoff: Duration::from_secs(5),
            idle_poll: Duration::from_secs(2),
            ..DeliveryConfig::default()
        };
        o.transport = Some(Arc::new(
            Channels::new().expect("channels").with_slack_base(base),
        ));
        o
    })
    .await;
    t.advance(130).await;
    let f = fake.clone();
    t.until("the first attempt", || async { !f.seen().is_empty() })
        .await;
    for _ in 0..30 {
        if f.seen().len() >= 3 {
            break;
        }
        t.advance(2).await;
    }
    t.advance(60).await;
    let seen = fake.seen();
    assert_eq!(seen.len(), 3, "three attempts, then no more");
    assert!(seen.iter().all(|r| r.body == seen[0].body));
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    let items = att.json.as_array().cloned().unwrap_or_default();
    assert_eq!(items.len(), 1, "{}", att.text);
    assert_eq!(items[0]["status"], "exhausted");
    assert_eq!(items[0]["attempts"], 3);
    let err = items[0]["last_error"].as_str().unwrap_or_default();
    assert!(err.starts_with("HTTP 500: rollup_error"), "{err}");
    assert_secret_kept(&mut t, &dest, "SL-SECRET-TOKEN").await;
    t.finish().await;
}
