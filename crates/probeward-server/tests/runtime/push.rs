//! Push sensors through the real runtime: the public endpoint, the engine, samples, incidents
//! and notifications, on a manual clock.

use crate::harness::Rt;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt;

pub(crate) struct Raw {
    pub(crate) status: StatusCode,
    pub(crate) headers: axum::http::HeaderMap,
    pub(crate) text: String,
    pub(crate) json: Value,
}

/// A request with nothing but a URL: no cookie, no CSRF header, no login.
async fn send(
    t: &Rt,
    method: Method,
    uri: &str,
    body: Option<(&str, Vec<u8>)>,
    from: [u8; 4],
) -> Raw {
    let mut b = Request::builder().method(method).uri(uri);
    let body = match body {
        Some((ct, bytes)) => {
            b = b.header(header::CONTENT_TYPE, ct);
            Body::from(bytes)
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((from, 50000))));
    let resp = t.app.router.clone().oneshot(req).await.expect("infallible");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    Raw {
        status,
        headers,
        text: String::from_utf8_lossy(&bytes).into_owned(),
        json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

pub(crate) async fn post_json(t: &Rt, token: &str, body: Value) -> Raw {
    send(
        t,
        Method::POST,
        &format!("/api/v1/push/{token}"),
        Some(("application/json", serde_json::to_vec(&body).expect("json"))),
        [198, 51, 100, 7],
    )
    .await
}

struct Job {
    sensor: String,
    token: String,
}

/// A device with a push sensor expected every minute, 20 s grace, failing after two silent
/// intervals, paging a webhook.
async fn job(t: &mut Rt, stale_is_failure: bool) -> Job {
    let g = t.group("Batch").await;
    let hook = t.webhook("pager", "https://hooks.example/pager").await;
    t.settings(
        "group",
        &g,
        json!({"interval_secs": 60, "failure_count": 2, "repeat_interval_secs": 0,
               "notify": [{"destination": hook}]}),
    )
    .await;
    let d = t
        .device(
            json!({"type": "group", "id": g}),
            "batch host",
            "192.0.2.50",
        )
        .await;
    let sensor = t
        .sensor(
            &d,
            "http_push",
            "Nightly export",
            json!({"grace_secs": 20, "stale_is_failure": stale_is_failure}),
        )
        .await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{sensor}/push-token"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let token = r.json["token"].as_str().expect("token").to_owned();
    assert!(token.starts_with("pwp_"));
    assert!(
        r.json["url"].as_str().is_some_and(|u| u.ends_with(&token)),
        "{}",
        r.text
    );
    Job { sensor, token }
}

#[tokio::test]
async fn a_reporting_job_is_fresh_and_a_silent_one_pages_and_recovers() {
    let mut t = Rt::new().await;
    let j = job(&mut t, true).await;
    t.start().await;
    t.caught_up().await;
    t.advance(2).await;

    // Never reported: nothing to say yet, and nobody is paged.
    let st = t.status(&j.sensor).await;
    assert_eq!(st["freshness"], "unknown", "{st}");

    let r = post_json(
        &t,
        &j.token,
        json!({"status": "ok", "message": "exported 120 rows", "values": {"rows": 120, "duration_s": 3.5}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["accepted"], true);
    t.settle().await;
    let st = t.status(&j.sensor).await;
    assert_eq!(st["freshness"], "fresh", "{st}");
    assert_eq!(st["health"], "up");
    assert_eq!(st["message"], "exported 120 rows");
    let values: Vec<String> = st["last_values"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v["key"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(values, ["duration_s", "rows"], "{st}");
    // The report was stored as a scan with its values, under stable keys. Samples go through
    // their own writer, which `settle` does not wait for.
    let pool = t.app.db.pool().clone();
    t.until("the report to be stored as a scan", || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM scans")
            .fetch_one(&pool)
            .await
            .is_ok_and(|n| n > 0)
    })
    .await;
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT s.outcome::text, cs.keys FROM scans s JOIN channel_sets cs ON cs.id = s.channel_set",
    )
    .fetch_all(t.app.db.pool())
    .await
    .expect("scans");
    assert_eq!(
        rows,
        [(
            "0".to_owned(),
            vec!["duration_s".to_owned(), "rows".to_owned()]
        )]
    );
    // A channel the sender made up can be given limits by key.
    let detail = t.admin.get(&format!("/api/v1/sensors/{}", j.sensor)).await;
    let keys: Vec<&str> = detail.json["channels"]
        .as_array()
        .map(|a| a.iter().filter_map(|c| c["key"].as_str()).collect())
        .unwrap_or_default();
    assert!(keys.contains(&"rows"), "{}", detail.text);

    // The job reports every minute for ten minutes, then stops.
    for _ in 0..10 {
        t.advance(60).await;
        let r = post_json(&t, &j.token, json!({"values": {"rows": 100}})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    t.settle().await;
    assert!(t.open_incidents().await.is_empty());
    assert_eq!(t.status(&j.sensor).await["freshness"], "fresh");
    t.advance(60 + 20 + 5).await;
    // One silent interval is a visible failed poll, not yet an incident.
    assert_eq!(t.status(&j.sensor).await["freshness"], "collection_failure");
    assert!(t.open_incidents().await.is_empty());
    t.advance(60).await;
    t.until("an incident for the silent job", || async {
        !t.open_incidents().await.is_empty()
    })
    .await;
    t.settle().await;
    assert_eq!(
        t.transport.of_type("opened").len(),
        1,
        "{:?}",
        t.transport.sent()
    );

    // It reports again: recovered, exactly one page.
    let r = post_json(&t, &j.token, json!({"values": {"rows": 100}})).await;
    assert_eq!(r.status, StatusCode::OK);
    t.settle().await;
    t.until("the incident closes", || async {
        t.open_incidents().await.is_empty()
    })
    .await;
    t.settle().await;
    assert_eq!(t.transport.of_type("recovered").len(), 1);
    // Samples of the silent intervals are failed polls in the history.
    let failed: i64 = sqlx::query_scalar("SELECT count(*) FROM scans WHERE outcome <> 0")
        .fetch_one(t.app.db.pool())
        .await
        .expect("count");
    assert!(failed >= 2, "{failed}");
    t.finish().await;
}

#[tokio::test]
async fn every_accepted_form_ends_in_the_same_result() {
    let mut t = Rt::new().await;
    let j = job(&mut t, false).await;
    t.start().await;
    t.caught_up().await;
    let own = post_json(
        &t,
        &j.token,
        json!({"status": "warning", "message": "slow", "values": {"rows": 7}}),
    )
    .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.text);
    t.advance(1).await;
    let st = t.status(&j.sensor).await;
    assert_eq!(st["health"], "warning", "{st}");

    // The incumbent's custom sensor result format, posted unchanged.
    let doc = json!({"result_root": {"result": [
        {"channel": "Rows exported", "value": 42, "unit": "Count", "limitmaxerror": 100},
        {"channel": "Duration", "value": "3.5", "float": 1}], "text": "from an old script"}});
    let r = post_json(&t, &j.token, doc).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(1).await;
    let st = t.status(&j.sensor).await;
    assert_eq!(st["health"], "up", "{st}");
    assert_eq!(st["message"], "from an old script");
    let keys: Vec<String> = st["last_values"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v["key"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(keys, ["duration", "rows_exported"]);

    // The simplest cron job: a GET with query parameters.
    let r = send(
        &t,
        Method::GET,
        &format!(
            "/api/v1/push/{}?status=down&message=backup%20failed&rows=0",
            j.token
        ),
        None,
        [198, 51, 100, 7],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(1).await;
    let st = t.status(&j.sensor).await;
    assert_eq!(st["health"], "down", "{st}");
    assert_eq!(st["message"], "backup failed");

    // Mistakes are 400 with the field named and never quote the input.
    for body in [
        json!({"status": "fine"}),
        json!({"values": {"rows": "MARKER-input"}}),
        json!({"nonsense": 1}),
    ] {
        let r = post_json(&t, &j.token, body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
        assert!(!r.text.contains("MARKER-input"));
    }
    let r = send(
        &t,
        Method::POST,
        &format!("/api/v1/push/{}", j.token),
        Some(("application/json", b"{not json".to_vec())),
        [198, 51, 100, 7],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    t.finish().await;
}

/// `(key, name, unit)` of every channel in the sensor detail.
async fn channels_of(t: &mut Rt, sensor: &str) -> Vec<(String, String, String)> {
    let r = t.admin.get(&format!("/api/v1/sensors/{sensor}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.json["channels"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
                    (s("key"), s("name"), s("unit"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn row(key: &str, name: &str, unit: &str) -> (String, String, String) {
    (key.to_owned(), name.to_owned(), unit.to_owned())
}

#[tokio::test]
async fn names_and_units_a_sender_gives_its_values_show_on_the_sensor_and_the_latest_wins() {
    let mut t = Rt::new().await;
    let j = job(&mut t, false).await;
    t.start().await;
    t.caught_up().await;

    let r = post_json(
        &t,
        &j.token,
        json!({"values": {"rows": 120,
            "took": {"value": 3.5, "name": "Export time", "unit": "seconds"}}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(1).await;
    let got = channels_of(&mut t, &j.sensor).await;
    assert!(got.contains(&row("took", "Export time", "s")), "{got:?}");
    // A value that says nothing about itself is still listed, by its key.
    assert!(got.contains(&row("rows", "rows", "")), "{got:?}");
    let names = t.admin.get("/api/v1/channel-names").await;
    assert_eq!(names.status, StatusCode::OK, "{}", names.text);
    assert_eq!(
        names.json[0]["channels"],
        json!([{"key": "took", "name": "Export time", "unit": "s", "value_map": []}])
    );

    // The same key described differently later: the newest report is what is shown, and the
    // values stored under the key are untouched.
    t.advance(5).await;
    let doc = json!({"root": {"result": [
        {"channel": "took", "value": 4, "unit": "TimeResponse"}], "text": "done"}});
    let r = post_json(&t, &j.token, doc).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(1).await;
    let got = channels_of(&mut t, &j.sensor).await;
    assert!(got.contains(&row("took", "took", "ms")), "{got:?}");
    t.finish().await;
}

#[tokio::test]
async fn an_unknown_token_is_a_plain_404_and_guessing_is_throttled() {
    let mut t = Rt::new().await;
    let j = job(&mut t, false).await;
    t.start().await;
    t.caught_up().await;
    let nowhere = send(&t, Method::GET, "/api/v1/nowhere", None, [203, 0, 113, 1]).await;
    let unknown = format!("/api/v1/push/pwp_{}", "a".repeat(43));
    let guess = send(
        &t,
        Method::POST,
        &unknown,
        Some(("application/json", b"{}".to_vec())),
        [203, 0, 113, 1],
    )
    .await;
    let malformed = send(
        &t,
        Method::POST,
        "/api/v1/push/short",
        Some(("application/json", b"{}".to_vec())),
        [203, 0, 113, 1],
    )
    .await;
    for r in [&guess, &malformed] {
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        // The same answer as for a path that does not exist: nothing says a token was close.
        assert_eq!(r.json, nowhere.json, "{}", r.text);
    }

    // A rotated token is as unknown as one that never existed.
    let old = j.token.clone();
    let rotated = t
        .admin
        .post(
            &format!("/api/v1/sensors/{}/push-token", j.sensor),
            json!({}),
        )
        .await;
    assert_eq!(rotated.json["rotated"], true);
    let new = rotated.json["token"].as_str().expect("token").to_owned();
    assert_ne!(old, new);
    let r = post_json(&t, &old, json!({})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json, nowhere.json);
    assert_eq!(post_json(&t, &new, json!({})).await.status, StatusCode::OK);

    // Twenty wrong guesses from one address, then it must wait, valid token or not.
    for _ in 0..20 {
        let r = send(
            &t,
            Method::POST,
            &unknown,
            Some(("application/json", b"{}".to_vec())),
            [192, 0, 2, 66],
        )
        .await;
        assert!(matches!(
            r.status,
            StatusCode::NOT_FOUND | StatusCode::TOO_MANY_REQUESTS
        ));
    }
    let r = send(
        &t,
        Method::POST,
        &format!("/api/v1/push/{new}"),
        Some(("application/json", b"{}".to_vec())),
        [192, 0, 2, 66],
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    assert!(r.headers.get(header::RETRY_AFTER).is_some());
    // Others are not affected.
    assert_eq!(post_json(&t, &new, json!({})).await.status, StatusCode::OK);
    t.finish().await;
}

#[tokio::test]
async fn bodies_and_rates_are_limited() {
    let mut t = Rt::new().await;
    let j = job(&mut t, false).await;
    t.start().await;
    t.caught_up().await;
    let big = serde_json::to_vec(&json!({"message": "x".repeat(20_000)})).expect("json");
    let r = send(
        &t,
        Method::POST,
        &format!("/api/v1/push/{}", j.token),
        Some(("application/json", big)),
        [198, 51, 100, 7],
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text);
    let long_message = post_json(&t, &j.token, json!({"message": "y".repeat(1500)})).await;
    assert_eq!(long_message.status, StatusCode::BAD_REQUEST);

    // A burst, then the steady rate: some of a hundred quick reports are refused.
    let mut refused = 0;
    let mut retry = None;
    for _ in 0..100 {
        let r = post_json(&t, &j.token, json!({"values": {"n": 1}})).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
            retry = r.headers.get(header::RETRY_AFTER).cloned();
            assert_eq!(r.json["error"]["code"], "rate_limited");
        } else {
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        }
    }
    assert!(refused >= 60, "refused {refused}");
    assert!(retry.is_some());
    // The limit is per token: another sensor is not held back.
    let other = job_on_same_group(&mut t).await;
    assert_eq!(
        post_json(&t, &other, json!({})).await.status,
        StatusCode::OK
    );
    t.finish().await;
}

async fn job_on_same_group(t: &mut Rt) -> String {
    let g = t.group("Other batch").await;
    let d = t
        .device(
            json!({"type": "group", "id": g}),
            "other host",
            "192.0.2.51",
        )
        .await;
    let s = t.sensor(&d, "http_push", "Other job", json!({})).await;
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{s}/push-token"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // The engine learns the new sensor on its next configuration poll.
    t.caught_up().await;
    r.json["token"].as_str().expect("token").to_owned()
}

#[tokio::test]
async fn a_paused_sensor_takes_reports_as_history_only_and_scan_now_is_refused() {
    let mut t = Rt::new().await;
    let j = job(&mut t, true).await;
    t.start().await;
    t.caught_up().await;
    assert_eq!(
        post_json(&t, &j.token, json!({})).await.status,
        StatusCode::OK
    );
    t.settle().await;
    // Nothing is polled, so scan now has nothing to do.
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{}/scan-now", j.sensor), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.code(), "not_pollable");

    let version = t.version("sensor", &j.sensor).await;
    let r = t
        .admin
        .post(
            &format!("/api/v1/nodes/sensor/{}/pause", j.sensor),
            json!({"version": version, "reason": "maintenance"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.caught_up().await;
    t.advance(2).await;
    let before = t.status(&j.sensor).await;
    assert_eq!(before["paused"], true, "{before}");
    let r = post_json(&t, &j.token, json!({"status": "down"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    t.advance(200).await;
    let after = t.status(&j.sensor).await;
    assert_eq!(
        after["health"], before["health"],
        "a report while paused changes no state"
    );
    assert!(
        t.open_incidents().await.is_empty(),
        "silence or failure while paused pages nobody"
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM scans WHERE health = 2")
        .fetch_one(t.app.db.pool())
        .await
        .expect("count");
    assert_eq!(stored, 1, "the report is kept as history");
    t.finish().await;
}

/// The pattern of `leaks.rs`: the token is shown once, and then it is nowhere.
#[tokio::test]
async fn an_ingest_token_appears_nowhere_after_it_was_issued() {
    let logs = crate::leaks::capture();
    let mut t = Rt::new().await;
    let mut events = t.app.state.events.subscribe();
    let j = job(&mut t, true).await;
    t.start().await;
    t.caught_up().await;
    let mut seen: Vec<(String, String)> = Vec::new();
    for body in [
        json!({"values": {"rows": 1}}),
        json!({"status": "bad"}),
        json!({"x": 1}),
    ] {
        let r = post_json(&t, &j.token, body).await;
        seen.push(("push response".into(), r.text));
    }
    let r = send(
        &t,
        Method::GET,
        &format!("/api/v1/push/{}?rows=1", j.token),
        None,
        [198, 51, 100, 7],
    )
    .await;
    seen.push(("push GET".into(), r.text));
    let r = send(
        &t,
        Method::GET,
        &format!("/api/v1/push/{}0", j.token),
        None,
        [198, 51, 100, 8],
    )
    .await;
    seen.push(("near miss".into(), r.text));
    t.advance(130).await;
    for p in [
        format!("/api/v1/sensors/{}", j.sensor),
        format!("/api/v1/sensors/{}/push-token", j.sensor),
        format!("/api/v1/sensors/{}/scans/latest", j.sensor),
        "/api/v1/tree".to_owned(),
        "/api/v1/audit?limit=500".to_owned(),
        "/api/v1/timeline?limit=500".to_owned(),
        "/api/v1/settings".to_owned(),
        "/api/v1/system/status".to_owned(),
        "/api/v1/openapi.json".to_owned(),
    ] {
        let r = t.admin.get(&p).await;
        assert!(r.status.is_success(), "{p}: {}", r.text);
        seen.push((p, r.text));
    }
    let rotated = t
        .admin
        .post(
            &format!("/api/v1/sensors/{}/push-token", j.sensor),
            json!({}),
        )
        .await;
    let new = rotated.json["token"].as_str().expect("token").to_owned();
    let random = &j.token["pwp_".len()..];
    for (what, text) in &seen {
        assert!(
            !text.contains(&j.token),
            "{what} contains the token: {text}"
        );
        assert!(
            !text.contains(random),
            "{what} contains the token's random part"
        );
        assert!(!text.contains(&new), "{what} contains the rotated token");
    }
    for table in [
        "audit_log",
        "timeline",
        "settings",
        "sensors",
        "push_tokens",
        "scans",
        "login_throttle",
    ] {
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT row_to_json(t)::text FROM {table} t"))
                .fetch_all(t.app.db.pool())
                .await
                .expect("rows");
        for row in rows {
            assert!(
                !row.contains(random) && !row.contains(&new[4..]),
                "{table} holds a token: {row}"
            );
        }
    }
    while let Ok(e) = events.try_recv() {
        let s = serde_json::to_string(&e).expect("json");
        assert!(!s.contains(random) && !s.contains(&new[4..]));
    }
    let hashed: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM push_tokens")
        .fetch_one(t.app.db.pool())
        .await
        .expect("hash");
    assert_eq!(hashed.len(), 32);
    let log = logs.text();
    assert!(log.contains("request"), "no log output was captured");
    assert!(!log.contains(random), "the logs contain the token");
    assert!(
        !log.contains(&new[4..]),
        "the logs contain the rotated token"
    );
    // Issuing and rotating are audited, without the token.
    let actions = t.app.audit_actions().await;
    assert!(
        actions.contains(&"sensor.push_token_issue".to_owned()),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"sensor.push_token_rotate".to_owned()),
        "{actions:?}"
    );
    t.finish().await;
}
