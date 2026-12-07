//! A burst of notifications for an email, Telegram, Discord, Slack or Teams destination goes out
//! as one message: the real server and runtime on PostgreSQL, a fake transport where only the
//! shape of what is sent matters, and the real channels against Mailpit and in-process fakes where the
//! text itself does.
//!
//! The sensors poll every 5 seconds and fail at once, so a burst is written within about five
//! seconds of the manual clock; the destinations wait 20 seconds for it.

use crate::channels::Receiver;
use crate::harness::{Answer, Behave, Rt};
use crate::logs;
use axum::http::StatusCode;
use probeward_model::FailureKind;
use probeward_server::notify::transport::Channels;
use probeward_server::notify::worker::DeliveryConfig;
use probeward_server::runtime::RuntimeOptions;
use probeward_store::{DeliveryStatus, Scope};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

/// Runtime options: the burst is awaited for `wait` seconds, a delivery gets `attempts`
/// attempts and retries after about five seconds.
fn waiting(wait: u64, attempts: u32) -> impl FnOnce(RuntimeOptions) -> RuntimeOptions {
    move |mut o| {
        o.delivery = DeliveryConfig {
            group_wait: Duration::from_secs(wait),
            max_attempts: attempts,
            base_backoff: Duration::from_secs(5),
            idle_poll: Duration::from_secs(2),
            ..DeliveryConfig::default()
        };
        o
    }
}

async fn email(t: &mut Rt, name: &str, extra: Value) -> String {
    let mut config = json!({"to": ["ops@example.org"]});
    if let (Some(c), Some(e)) = (config.as_object_mut(), extra.as_object()) {
        c.extend(e.clone());
    }
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": name, "kind": "email", "config": config}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

/// A destination of `kind` whose secret is `secret`.
async fn chat(t: &mut Rt, name: &str, kind: &str, secret: &str, config: Value) -> String {
    let cred = t.secret(&format!("{name} secret"), secret).await;
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            json!({"name": name, "kind": kind, "credential_id": cred, "config": config}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

/// `n` devices web0, web1, ... each with an HTTP sensor, in one group whose rule names
/// `rules`. Sensors poll every 5 seconds, open an incident on the first failure and never
/// repeat. With `failing` they all fail the moment the runtime starts. Returns the sensor ids.
async fn burst(t: &mut Rt, rules: Value, n: usize, failing: bool) -> Vec<String> {
    let g = t.group("Servers").await;
    t.settings(
        "group",
        &g,
        json!({"interval_secs": 5, "failure_count": 1, "repeat_interval_secs": 0, "notify": rules}),
    )
    .await;
    let mut sensors = Vec::new();
    for i in 0..n {
        let addr = format!("192.0.2.{}", 10 + i);
        let d = t
            .device(json!({"type": "group", "id": g}), &format!("web{i}"), &addr)
            .await;
        sensors.push(
            t.sensor(&d, "http_status", "HTTP", json!({"path": "/"}))
                .await,
        );
        t.script.set(
            &addr,
            "http_status",
            if failing { REFUSED } else { Behave::Up(5.0) },
        );
    }
    sensors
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

fn sent_to(t: &Rt, destination: &str) -> Vec<crate::harness::Sent> {
    t.transport
        .sent()
        .into_iter()
        .filter(|s| s.destination == destination)
        .collect()
}

/// Until `rows` deliveries are stored, whatever the manual clock says: the journal writes in
/// real time, so a burst that the engine made at one instant can be only half stored when the
/// clock has already moved past the gather time.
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

/// Let the sensors fail (a few seconds of the manual clock, well inside the gather time) and
/// wait until all `rows` deliveries are stored.
async fn gather(t: &Rt, rows: i64) {
    t.advance(8).await;
    until_queued(t, rows).await;
}

async fn until_sent(t: &Rt, n: usize) {
    let transport = t.transport.clone();
    t.until(&format!("{n} messages sent"), move || {
        let transport = transport.clone();
        async move { transport.sent().len() >= n }
    })
    .await;
}

/// Until every delivery of the open incidents has left the queue.
async fn until_settled(t: &Rt, count: usize) {
    for _ in 0..400 {
        let d = deliveries(t).await;
        if d.len() == count
            && d.iter().all(|d| {
                matches!(
                    d.status,
                    DeliveryStatus::Delivered | DeliveryStatus::Exhausted
                )
            })
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the deliveries never settled: {:?}", deliveries(t).await);
}

#[tokio::test]
async fn eight_incidents_become_one_email_and_a_webhook_in_the_same_rule_still_gets_eight() {
    let mut t = Rt::new().await;
    let mail = email(&mut t, "ops mail", json!({})).await;
    let hook = t.webhook("hook", "https://hooks.example/SECRET-g").await;
    burst(
        &mut t,
        json!([{"destination": mail}, {"destination": hook}]),
        8,
        true,
    )
    .await;
    t.start_with(waiting(20, 8)).await;
    gather(&t, 16).await;
    t.advance(40).await;
    until_sent(&t, 9).await;
    until_settled(&t, 16).await;

    let hooks = sent_to(&t, "hook");
    assert_eq!(hooks.len(), 8, "a webhook is never grouped");
    assert!(hooks.iter().all(|s| s.group.is_empty()));
    let mails = sent_to(&t, "ops mail");
    assert_eq!(mails.len(), 1, "{mails:?}");
    let member: BTreeSet<&String> = mails[0].group.iter().collect();
    let events: BTreeSet<&String> = hooks.iter().map(|s| &s.event_id).collect();
    assert_eq!(member, events, "the one email stands for the eight events");
    assert_eq!(mails[0].group.len(), 8);

    // Every event has its own delivery row; each email row says it was sent in a group, all
    // with the same group, and the webhook rows say nothing of the kind.
    let rows = deliveries(&t).await;
    assert_eq!(rows.len(), 16);
    let mail_rows: Vec<_> = rows
        .iter()
        .filter(|d| d.destination_name == "ops mail")
        .collect();
    assert_eq!(mail_rows.len(), 8);
    let group = mail_rows[0].group.expect("grouped");
    assert_eq!(group.size, 8);
    assert!(mail_rows.iter().all(|d| d.group == Some(group)));
    assert!(
        mail_rows
            .iter()
            .all(|d| d.status == DeliveryStatus::Delivered)
    );
    assert!(
        rows.iter()
            .filter(|d| d.destination_name == "hook")
            .all(|d| d.group.is_none() && d.status == DeliveryStatus::Delivered)
    );

    // The incident page says why there was no message of its own, and the timeline of each
    // incident has its own entry.
    let incident = t.open_incidents().await.remove(0);
    let r = t
        .admin
        .get(&format!("/api/v1/incidents/{}", incident.id))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let shown = r.json["deliveries"].as_array().cloned().unwrap_or_default();
    let mail_row = shown
        .iter()
        .find(|d| d["destination_name"] == "ops mail")
        .expect("the email delivery");
    assert_eq!(mail_row["group_size"], 8);
    assert_eq!(mail_row["group_id"], group.id.to_string());
    let hook_row = shown
        .iter()
        .find(|d| d["destination_name"] == "hook")
        .expect("the webhook delivery");
    assert!(hook_row["group_size"].is_null() && hook_row["group_id"].is_null());
    let timeline = t.timeline().await;
    let entries = timeline
        .iter()
        .filter(|e| {
            e["summary"]
                .as_str()
                .is_some_and(|s| s.contains("delivered to ops mail (sent in a group of 8)"))
        })
        .count();
    assert_eq!(entries, 8, "one timeline entry per incident: {timeline:?}");
    t.finish().await;
}

#[tokio::test]
async fn a_few_incidents_stay_separate_emails() {
    let mut t = Rt::new().await;
    let mail = email(&mut t, "ops mail", json!({})).await;
    burst(&mut t, json!([{"destination": mail}]), 3, true).await;
    t.start_with(waiting(20, 8)).await;
    gather(&t, 3).await;
    t.advance(40).await;
    until_sent(&t, 3).await;
    until_settled(&t, 3).await;
    let sent = t.transport.sent();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert!(sent.iter().all(|s| s.group.is_empty()));
    assert!(deliveries(&t).await.iter().all(|d| d.group.is_none()));
    t.finish().await;
}

#[tokio::test]
async fn group_above_decides_and_zero_never_groups() {
    let mut t = Rt::new().await;
    let never = email(&mut t, "never", json!({"group_above": 0})).await;
    let two = email(&mut t, "two", json!({"group_above": 2})).await;
    let eight = email(&mut t, "eight", json!({"group_above": 8})).await;
    burst(
        &mut t,
        json!([{"destination": never}, {"destination": two}, {"destination": eight}]),
        8,
        true,
    )
    .await;
    t.start_with(waiting(20, 8)).await;
    gather(&t, 24).await;
    t.advance(40).await;
    // 8 + 1 + 8 messages.
    until_sent(&t, 17).await;
    until_settled(&t, 24).await;
    assert_eq!(sent_to(&t, "never").len(), 8, "0 never groups");
    assert!(sent_to(&t, "never").iter().all(|s| s.group.is_empty()));
    let two_sent = sent_to(&t, "two");
    assert_eq!(two_sent.len(), 1, "eight is more than two");
    assert_eq!(two_sent[0].group.len(), 8);
    assert_eq!(
        sent_to(&t, "eight").len(),
        8,
        "eight is not more than eight"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_grouped_send_that_fails_is_retried_as_a_group_and_stays_visible_when_exhausted() {
    let mut t = Rt::new().await;
    let mail = email(&mut t, "ops mail", json!({})).await;
    burst(&mut t, json!([{"destination": mail}]), 8, true).await;
    t.transport.answer(
        "ops mail",
        Answer::Fail {
            permanent: false,
            retry_after: None,
        },
    );
    t.start_with(waiting(20, 3)).await;
    gather(&t, 8).await;
    t.advance(40).await;
    until_sent(&t, 1).await;
    for _ in 0..40 {
        if t.transport.sent().len() >= 3 {
            break;
        }
        t.advance(2).await;
    }
    until_settled(&t, 8).await;
    let sent = t.transport.sent();
    assert_eq!(sent.len(), 3, "three attempts, each one message: {sent:?}");
    assert_eq!(
        sent.iter().map(|s| s.attempt).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert!(
        sent.iter()
            .all(|s| s.group == sent[0].group && s.group.len() == 8),
        "a retry sends the same group"
    );
    // Every event records the outcome of the one message.
    let rows = deliveries(&t).await;
    assert_eq!(rows.len(), 8);
    for d in &rows {
        assert_eq!(d.status, DeliveryStatus::Exhausted);
        assert_eq!(d.attempts, 3);
        assert_eq!(d.last_error.as_deref(), Some("the receiver answered 503"));
        assert_eq!(d.group.map(|g| g.size), Some(8));
    }
    let r = t.admin.get("/api/v1/deliveries/attention").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let list = r.json.as_array().cloned().unwrap_or_default();
    assert_eq!(list.len(), 8, "{}", r.text);
    assert!(
        list.iter()
            .all(|d| d["status"] == "exhausted" && d["group_size"] == 8)
    );
    t.finish().await;
}

#[tokio::test]
async fn a_restart_while_the_burst_is_gathered_sends_one_message() {
    let mut t = Rt::new().await;
    let mail = email(&mut t, "ops mail", json!({})).await;
    burst(&mut t, json!([{"destination": mail}]), 8, true).await;
    // A gather time so long that nothing is sent before the stop.
    t.start_with(waiting(60, 8)).await;
    gather(&t, 8).await;
    let queued = deliveries(&t).await;
    assert_eq!(queued.len(), 8);
    assert!(
        queued
            .iter()
            .all(|d| d.status == DeliveryStatus::Pending && d.group.is_none())
    );
    assert!(t.transport.sent().is_empty());
    t.stop().await;

    t.start_with(waiting(0, 8)).await;
    t.advance(3).await;
    until_sent(&t, 1).await;
    until_settled(&t, 8).await;
    // Later, with another restart in between, nothing is sent again.
    t.advance(30).await;
    t.stop().await;
    t.start_with(waiting(0, 8)).await;
    t.advance(300).await;
    let sent = t.transport.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].group.len(), 8);
    assert_eq!(
        sent[0].group.iter().collect::<BTreeSet<_>>().len(),
        8,
        "every event once"
    );
    assert!(
        deliveries(&t)
            .await
            .iter()
            .all(|d| d.status == DeliveryStatus::Delivered)
    );
    t.finish().await;
}

#[tokio::test]
async fn a_group_claimed_by_a_worker_that_died_is_taken_over_whole_and_sent_once() {
    let mut t = Rt::new().await;
    let mail = email(&mut t, "ops mail", json!({})).await;
    burst(&mut t, json!([{"destination": mail}]), 8, true).await;
    t.start_with(waiting(60, 8)).await;
    gather(&t, 8).await;
    t.stop().await;
    // A worker takes the group and dies before it sends or records anything.
    let claimed = t
        .app
        .state
        .store
        .notifications()
        .claim_batch(
            t.app.state.clock.now(),
            10,
            Duration::from_secs(120),
            Some(Duration::ZERO),
        )
        .await
        .expect("claim");
    assert_eq!(claimed.len(), 8);
    assert!(claimed.iter().all(|c| c.group.is_some() && c.attempt == 1));

    t.start_with(waiting(0, 8)).await;
    t.advance(60).await;
    assert!(t.transport.sent().is_empty(), "the lease is still held");
    t.advance(70).await;
    until_sent(&t, 1).await;
    until_settled(&t, 8).await;
    t.advance(300).await;
    let sent = t.transport.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].attempt, 2);
    let want: BTreeSet<String> = claimed.iter().map(|c| c.event_id.to_string()).collect();
    assert_eq!(sent[0].group.iter().cloned().collect::<BTreeSet<_>>(), want);
    let rows = deliveries(&t).await;
    assert!(
        rows.iter()
            .all(|d| d.status == DeliveryStatus::Delivered && d.attempts == 2)
    );
    t.finish().await;
}

#[tokio::test]
async fn the_setting_is_validated_and_kept() {
    let mut t = Rt::new().await;
    let post = |config: Value, kind: &'static str| json!({"name": format!("d{}", uuid::Uuid::now_v7().simple()), "kind": kind, "config": config});
    for bad in [json!(101), json!(-1), json!("5"), json!(2.5), json!(true)] {
        let r = t
            .admin
            .post(
                "/api/v1/destinations",
                post(
                    json!({"to": ["ops@example.org"], "group_above": bad}),
                    "email",
                ),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text);
        assert!(r.text.contains("config.group_above"), "{}", r.text);
    }
    // A webhook has no such setting.
    let cred = t.secret("hook", "https://hooks.example/x").await;
    let mut body = post(json!({"group_above": 3}), "webhook");
    body["credential_id"] = json!(cred);
    let r = t.admin.post("/api/v1/destinations", body).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.text.contains("config.group_above"), "{}", r.text);
    for ok in [0, 1, 100] {
        let r = t
            .admin
            .post(
                "/api/v1/destinations",
                post(
                    json!({"to": ["ops@example.org"], "group_above": ok}),
                    "email",
                ),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{ok}: {}", r.text);
        assert_eq!(r.json["config"]["group_above"], ok);
    }
    // Edited later, and left out meaning the default.
    let r = t
        .admin
        .post(
            "/api/v1/destinations",
            post(json!({"to": ["ops@example.org"]}), "email"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(r.json["config"].get("group_above").is_none());
    let id = r.json["id"].as_str().expect("id").to_owned();
    let r = t
        .admin
        .patch(
            &format!("/api/v1/destinations/{id}"),
            json!({"version": r.json["version"], "config": {"to": ["ops@example.org"], "group_above": 12}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["config"]["group_above"], 12);
    t.finish().await;
}

/// A burst of simulated errors is a burst the instant it is made: every sensor at once.
async fn simulate_all(t: &mut Rt, sensors: &[String]) {
    for s in sensors {
        let r = t
            .admin
            .post(&format!("/api/v1/sensors/{s}/simulate-error"), json!({}))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
}

#[tokio::test]
async fn telegram_gets_one_message_that_is_marked_simulated_and_the_token_never_leaks() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = chat(
        &mut t,
        "chat",
        "telegram",
        "123456:TG-GROUP-SECRET",
        json!({"chat_id": "-100200"}),
    )
    .await;
    let sensors = burst(&mut t, json!([{"destination": dest}]), 8, false).await;
    // The first answer is an error that quotes the token back.
    rx.answer(
        500,
        &[],
        r#"{"ok":false,"description":"upstream failed for 123456:TG-GROUP-SECRET"}"#,
    );
    t.start_with(|o| {
        let mut o = waiting(5, 8)(o);
        o.transport = Some(Arc::new(
            Channels::with_base_urls(None, rx.base.clone()).expect("channels"),
        ));
        o
    })
    .await;
    t.advance(3).await;
    simulate_all(&mut t, &sensors).await;
    until_queued(&t, 8).await;
    t.advance(10).await;
    let rx2 = rx.clone();
    t.until("the first attempt", || async { !rx2.seen().is_empty() })
        .await;
    // The failure is on every event of the group, without the token.
    let d = deliveries(&t).await;
    assert_eq!(d.len(), 8);
    assert!(d.iter().all(|d| d.status == DeliveryStatus::Retrying));
    assert!(d.iter().all(|d| {
        d.last_error
            .as_deref()
            .is_some_and(|e| e.contains("500") && !e.contains("TG-GROUP-SECRET"))
    }));
    t.advance(20).await;
    t.until("the retry", || async { rx2.seen().len() >= 2 })
        .await;
    until_settled(&t, 8).await;
    t.advance(120).await;
    let seen = rx.seen();
    assert_eq!(seen.len(), 2, "one message, sent twice: {}", seen.len());
    for req in &seen {
        assert_eq!(req.path, "/bot123456:TG-GROUP-SECRET/sendMessage");
    }
    assert_eq!(seen[0].body, seen[1].body, "a retry sends the same message");
    let body = seen[1].json();
    assert_eq!(body["chat_id"], "-100200");
    let text = body["text"].as_str().expect("text");
    assert!(text.chars().count() <= 4096, "{}", text.chars().count());
    assert!(text.starts_with("SIMULATED."), "{text}");
    assert!(
        text.contains("SIMULATED: 8 notifications: 8 opened"),
        "{text}"
    );
    assert_eq!(text.matches("SIMULATED web").count(), 8, "{text}");
    for i in 0..8 {
        assert!(text.contains(&format!("web{i} / HTTP (Servers)")), "{text}");
    }
    assert!(
        text.contains("/incidents/"),
        "a link to each incident: {text}"
    );
    let markers = ["TG-GROUP-SECRET"];
    let tl = t.timeline().await;
    assert!(!format!("{tl:?}").contains(markers[0]));
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    assert!(!att.text.contains(markers[0]));
    assert!(!logs().contains(markers[0]));
    t.finish().await;
}

#[tokio::test]
async fn discord_gets_one_message_within_its_limit_with_the_rest_counted() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = chat(
        &mut t,
        "chat",
        "discord",
        "http://discord.invalid/api/webhooks/9/DC-GROUP-SECRET",
        json!({}),
    )
    .await;
    let sensors = burst(&mut t, json!([{"destination": dest}]), 30, false).await;
    t.start_with(|o| {
        let mut o = waiting(5, 8)(o);
        o.transport = Some(Arc::new(
            Channels::with_base_urls(Some(rx.base.clone()), "http://127.0.0.1:1".into())
                .expect("channels"),
        ));
        o
    })
    .await;
    t.advance(3).await;
    simulate_all(&mut t, &sensors).await;
    until_queued(&t, 30).await;
    t.advance(10).await;
    let rx2 = rx.clone();
    t.until("the message", || async { !rx2.seen().is_empty() })
        .await;
    until_settled(&t, 30).await;
    t.advance(60).await;
    let seen = rx.seen();
    assert_eq!(seen.len(), 1, "{}", seen.len());
    assert_eq!(seen[0].path, "/api/webhooks/9/DC-GROUP-SECRET");
    let body = seen[0].json();
    let content = body["content"].as_str().expect("content");
    assert!(
        content.chars().count() <= 2000,
        "{}",
        content.chars().count()
    );
    let shown = content.matches("\n- ").count();
    assert!(shown > 5 && shown < 30, "{shown}: {content}");
    assert!(
        content.ends_with(&format!("and {} more", 30 - shown)),
        "{content}"
    );
    assert!(content.contains("30 notifications"), "{content}");
    assert!(content.starts_with("SIMULATED"), "{content}");
    assert_eq!(body["allowed_mentions"]["parse"], json!([]));
    // All thirty rows say they were sent in the one message, shown or not.
    let rows = deliveries(&t).await;
    assert_eq!(rows.len(), 30);
    assert!(rows.iter().all(|d| d.group.is_some_and(|g| g.size == 30)));
    assert!(!logs().contains("DC-GROUP-SECRET"));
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
    serde_json::from_slice(&r.bytes().await.expect("body")).expect("JSON")
}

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
async fn one_email_through_smtp_lists_every_incident() {
    let mut t = Rt::new().await;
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
            chrono::Utc::now(),
        )
        .await
        .expect("smtp settings");
    let to = format!("ops-{}@example.org", uuid::Uuid::now_v7().simple());
    let dest = email(
        &mut t,
        "ops mail",
        json!({"to": [to.clone()], "subject_prefix": "[ops]"}),
    )
    .await;
    burst(&mut t, json!([{"destination": dest}]), 8, true).await;
    t.start_with(|o| {
        let mut o = waiting(20, 8)(o);
        o.transport = Some(Arc::new(Channels::new().expect("channels")));
        o
    })
    .await;
    gather(&t, 8).await;
    t.advance(40).await;
    let to2 = to.clone();
    t.until("the email", || {
        let to = to2.clone();
        async move { !mailbox(&to).await.is_empty() }
    })
    .await;
    t.advance(60).await;
    let all = mailbox(&to).await;
    assert_eq!(all.len(), 1, "one email for eight incidents: {all:?}");
    let m = &all[0];
    assert_eq!(
        m["Subject"], "[ops] [Probeward] 8 notifications: 8 opened",
        "{m}"
    );
    let text = m["Text"].as_str().unwrap_or_default();
    let html = m["HTML"].as_str().unwrap_or_default();
    assert!(text.contains("Opened, Down (8)"), "{text}");
    for i in 0..8 {
        assert!(text.contains(&format!("web{i} / HTTP (Servers)")), "{text}");
        assert!(html.contains(&format!("web{i} / HTTP")), "{html}");
    }
    assert_eq!(text.matches("/incidents/").count(), 8, "{text}");
    assert_eq!(
        t.app
            .state
            .store
            .incidents()
            .list_open(Scope::All, None, 100)
            .await
            .expect("incidents")
            .items
            .len(),
        8
    );
    t.finish().await;
}

#[tokio::test]
async fn slack_gets_one_message_in_blocks_that_links_every_incident() {
    let rx = Receiver::start().await;
    let mut t = Rt::new().await;
    let dest = chat(
        &mut t,
        "chat",
        "slack",
        "https://hooks.slack.com/services/T9/B9/SL-GROUP-SECRET",
        json!({}),
    )
    .await;
    let sensors = burst(&mut t, json!([{"destination": dest}]), 12, false).await;
    // The first answer is a rate limit; the group is retried whole after the time it names.
    rx.answer(429, &[("retry-after", "30")], "rate_limited");
    t.start_with(|o| {
        let mut o = waiting(5, 8)(o);
        o.transport = Some(Arc::new(
            Channels::new()
                .expect("channels")
                .with_slack_base(rx.base.clone()),
        ));
        o
    })
    .await;
    t.advance(3).await;
    simulate_all(&mut t, &sensors).await;
    until_queued(&t, 12).await;
    t.advance(10).await;
    let rx2 = rx.clone();
    t.until("the first attempt", || async { !rx2.seen().is_empty() })
        .await;
    t.advance(40).await;
    t.until("the retry", || async { rx2.seen().len() >= 2 })
        .await;
    until_settled(&t, 12).await;
    t.advance(60).await;
    let seen = rx.seen();
    assert_eq!(seen.len(), 2, "one message, sent twice: {}", seen.len());
    assert_eq!(seen[0].path, "/services/T9/B9/SL-GROUP-SECRET");
    assert_eq!(seen[0].body, seen[1].body, "a retry sends the same message");
    let body = seen[1].json();
    assert_eq!(body["text"], "SIMULATED: 12 notifications: 12 opened");
    let blocks = body["blocks"].as_array().expect("blocks");
    assert!(blocks.len() <= 50);
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(
        blocks[0]["text"]["text"],
        "SIMULATED: 12 notifications: 12 opened"
    );
    assert!(
        blocks[1]["text"]["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("SIMULATED. Nothing is wrong")),
        "{body}"
    );
    let lines: String = blocks
        .iter()
        .filter(|b| b["text"]["type"] == "mrkdwn")
        .filter_map(|b| b["text"]["text"].as_str())
        .inspect(|t| assert!(t.chars().count() <= 3000))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(lines.starts_with("*Opened, Down (12)*"), "{lines}");
    assert_eq!(lines.matches("|SIMULATED web").count(), 12, "{lines}");
    for i in 0..12 {
        assert!(
            lines.contains(&format!("|SIMULATED web{i} / HTTP (Servers)>")),
            "{lines}"
        );
    }
    assert_eq!(lines.matches("• <http").count(), 12, "{lines}");
    assert!(lines.contains("/incidents/"), "{lines}");
    let rows = deliveries(&t).await;
    assert_eq!(rows.len(), 12);
    assert!(
        rows.iter()
            .all(|d| d.status == DeliveryStatus::Delivered && d.attempts == 2)
    );
    assert!(rows.iter().all(|d| d.group.is_some_and(|g| g.size == 12)));
    let tl = t.timeline().await;
    assert!(!format!("{tl:?}").contains("SL-GROUP-SECRET"));
    let att = t.admin.get("/api/v1/deliveries/attention").await;
    assert!(!att.text.contains("SL-GROUP-SECRET"));
    assert!(!logs().contains("SL-GROUP-SECRET"));
    t.finish().await;
}
