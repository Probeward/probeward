//! The HTTP transaction and full page load sensors against scripted web servers.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::web::{WebMethod, WebRequest, WebResponse};
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use probeward_sensors::{PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const SITE: &str = "http://192.0.2.10:8080";
const PASSWORD: &str = "pw-MARKER-9f3";
const CODE: &str = "code-MARKER-77";
const TOKEN: &str = "token-MARKER-55";
const AUTH_URL: &str = "http://192.0.2.10:8080/auth?client_id=web&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%2Fcb";
const POST_URL: &str =
    "http://192.0.2.10:8080/login-actions/authenticate?session_code=abc&tab_id=T1";

fn login() -> Credential {
    Credential::Login {
        username: "ann".into(),
        password: PASSWORD.into(),
    }
}

fn answer(status: u16, body: &str, headers: &[(&str, &str)], ms: u64) -> WebResponse {
    let mut r = web_response(status, body);
    r.elapsed = Duration::from_millis(ms);
    r.headers = headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    r
}

fn host(web: FakeWeb) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes, cred: Option<Credential>) -> PollOutput {
    build(kind, params).poll(&f.ctx(cred, at(0)), None).await
}

fn header<'a>(req: &'a WebRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn body_of(req: &WebRequest) -> String {
    req.body
        .as_ref()
        .map(|b| String::from_utf8_lossy(&b.data).into_owned())
        .unwrap_or_default()
}

// ------------------------------------------------------------------------- the sign-in flow

const LOGIN_PAGE: &str = r#"<html><body><form id="kc-form-login" action="http://192.0.2.10:8080/login-actions/authenticate?session_code=abc&amp;tab_id=T1" method="post">
<input type="hidden" name="credentialId"><input type="text" name="username" id="username">
<input type="password" name="password" id="password"></form></body></html>"#;

/// The steps of an authorisation code flow, as a person would write them.
fn flow_params() -> Value {
    json!({
        "scheme": "http", "port": 8080,
        "steps": [
            {"name": "Authorisation page",
             "path": "/auth?client_id=web&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%2Fcb"},
            {"name": "Sign in",
             "submit_form": {"fields": [
                 {"name": "username", "value": "{{username}}"},
                 {"name": "password", "value": "{{password}}"}]},
             "expected_status": ["302"], "max_redirects": 0,
             "extract": [{"name": "code", "from": "location_query", "key": "code"}]},
            {"name": "Exchange code", "method": "POST", "path": "/token",
             "form": [{"name": "grant_type", "value": "authorization_code"},
                      {"name": "code", "value": "{{code}}"}],
             "extract": [{"name": "access_token", "from": "json", "key": "access_token"}]},
            {"name": "User info", "path": "/userinfo", "bearer": "access_token",
             "must_contain": "ann"}
        ]
    })
}

fn flow_web() -> FakeWeb {
    FakeWeb::default()
        .route(
            AUTH_URL,
            Ok(answer(
                200,
                LOGIN_PAGE,
                &[("set-cookie", "AUTH_SESSION=sess-1; Path=/; HttpOnly")],
                100,
            )),
        )
        .route(
            POST_URL,
            Ok(answer(
                302,
                "",
                &[(
                    "location",
                    &format!("http://localhost/cb?state=s&code={CODE}"),
                )],
                150,
            )),
        )
        .route(
            &format!("{SITE}/token"),
            Ok(answer(
                200,
                &format!(r#"{{"access_token":"{TOKEN}","token_type":"Bearer"}}"#),
                &[],
                80,
            )),
        )
        .route(
            &format!("{SITE}/userinfo"),
            Ok(answer(200, r#"{"preferred_username":"ann"}"#, &[], 30)),
        )
}

#[tokio::test]
async fn an_authorisation_code_flow_signs_in_and_times_every_step() {
    let f = host(flow_web());
    let out = run("http_transaction", flow_params(), &f, Some(login())).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "failed_step"), 0.0);
    assert_eq!(value(&out, "step_1_ms"), 100.0);
    assert_eq!(value(&out, "step_2_ms"), 150.0);
    assert_eq!(value(&out, "step_3_ms"), 80.0);
    assert_eq!(value(&out, "step_4_ms"), 30.0);
    assert_eq!(value(&out, "total_ms"), 360.0);
    assert!(message(&out).contains("4 steps in 360 ms; slowest Sign in at 150 ms"));

    let seen = f.web.requests();
    assert_eq!(seen.len(), 4);
    // The cookie of the first answer goes back with the form, and the form's own fields and the
    // credential are in the post.
    assert_eq!(header(&seen[1], "cookie"), Some("AUTH_SESSION=sess-1"));
    assert_eq!(seen[1].method, WebMethod::Post);
    let post = body_of(&seen[1]);
    assert!(
        post.contains("credentialId=&username=ann&password=pw-MARKER-9f3"),
        "{post}"
    );
    // The code from the redirect, the token from the answer.
    assert!(body_of(&seen[2]).contains(&format!("code={CODE}")));
    assert_eq!(
        header(&seen[3], "authorization"),
        Some(&*format!("Bearer {TOKEN}"))
    );
    // The connection goes to the device's address.
    assert!(
        seen.iter()
            .all(|r| r.connect_addr.is_some_and(|a| a.port() == 8080))
    );
    // Nothing secret is in what the sensor says.
    let everything = format!("{out:?}");
    for secret in [PASSWORD, CODE, TOKEN] {
        assert!(!everything.contains(secret), "{secret} leaked");
    }
}

#[tokio::test]
async fn a_wrong_password_names_the_step_and_nothing_secret() {
    // Keycloak-like servers answer a wrong password with the login page again.
    let web = FakeWeb::default()
        .route(AUTH_URL, Ok(answer(200, LOGIN_PAGE, &[], 100)))
        .route(
            POST_URL,
            Ok(answer(200, "<p>Invalid username or password.</p>", &[], 90)),
        );
    let f = host(web);
    let out = run("http_transaction", flow_params(), &f, Some(login())).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "failed_step"), 2.0);
    assert_eq!(value(&out, "step_2_ms"), 90.0);
    assert!(is_unknown(&out, "step_3_ms") && is_unknown(&out, "step_4_ms"));
    let m = message(&out);
    assert!(
        m.contains("step 2 (Sign in) failed: HTTP 200 is not in the expected set [302]"),
        "{m}"
    );
    assert!(
        m.contains("account or its password may have been refused"),
        "{m}"
    );
    assert!(!m.contains(PASSWORD));
    // The run stopped there.
    assert_eq!(f.web.requests().len(), 2);
}

#[tokio::test]
async fn content_checks_can_say_why_a_sign_in_failed() {
    let mut params = flow_params();
    params["steps"][1]["expected_status"] = json!(["200-399"]);
    params["steps"][1]["must_not_contain"] = json!("Invalid username or password");
    let web = FakeWeb::default()
        .route(AUTH_URL, Ok(answer(200, LOGIN_PAGE, &[], 100)))
        .route(
            POST_URL,
            Ok(answer(200, "<p>Invalid username or password.</p>", &[], 90)),
        );
    let out = run("http_transaction", params, &host(web), Some(login())).await;
    assert!(
        message(&out)
            .contains("the body contains \"Invalid username or password\", which it must not"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_step_that_needs_the_login_fails_clearly_without_one() {
    let f = host(flow_web());
    let out = run("http_transaction", flow_params(), &f, None).await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("login credential"), "{m}");
    assert!(f.web.requests().is_empty());
    let other = run(
        "http_transaction",
        flow_params(),
        &f,
        Some(Credential::Secret { value: "x".into() }),
    )
    .await;
    assert_eq!(failure(&other).0, FailureKind::Config);
}

#[tokio::test]
async fn a_form_that_posts_to_another_host_is_not_submitted() {
    let page = r#"<form action="http://evil.example.org/steal" method="post"><input type="password" name="password"></form>"#;
    let web = FakeWeb::default().route(&format!("{SITE}/a"), Ok(answer(200, page, &[], 10)));
    let f = host(web);
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/a"},
        {"submit_form": {"fields": [{"name": "password", "value": "{{password}}"}]}}]});
    let out = run("http_transaction", params, &f, Some(login())).await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        m.starts_with("step 2: the form posts to another host (http://evil.example.org)"),
        "{m}"
    );
    assert_eq!(f.web.requests().len(), 1);
}

// ------------------------------------------------------------------- redirects and cookies

#[tokio::test]
async fn redirects_on_the_same_host_are_followed_and_keep_the_cookies() {
    let web = FakeWeb::default()
        .route(
            &format!("{SITE}/go"),
            Ok(answer(
                302,
                "",
                &[("location", "/landing"), ("set-cookie", "a=1; Path=/")],
                10,
            )),
        )
        .route(
            &format!("{SITE}/landing"),
            Ok(answer(200, "welcome", &[("set-cookie", "b=2")], 20)),
        )
        .route(&format!("{SITE}/next"), Ok(answer(200, "next", &[], 5)));
    let f = host(web);
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/go", "must_contain": "welcome"}, {"path": "/next"}]});
    let out = run("http_transaction", params, &f, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "step_1_ms"), 30.0, "both requests count");
    let seen = f.web.requests();
    assert_eq!(header(&seen[1], "cookie"), Some("a=1"));
    assert_eq!(header(&seen[2], "cookie"), Some("a=1; b=2"));
}

#[tokio::test]
async fn a_redirect_to_another_host_is_reported_and_not_followed() {
    let web = FakeWeb::default().route(
        &format!("{SITE}/go"),
        Ok(answer(
            302,
            "",
            &[("location", "https://login.example.org/x?code=SECRETCODE")],
            10,
        )),
    );
    let f = host(web);
    let params = json!({"scheme": "http", "port": 8080, "steps": [{"path": "/go"}]});
    let out = run("http_transaction", params, &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    let m = message(&out);
    assert!(
        m.contains("it redirects to https://login.example.org, another host"),
        "{m}"
    );
    assert!(!m.contains("SECRETCODE"));
    assert_eq!(f.web.requests().len(), 1);
}

// -------------------------------------------------------------------------- extraction

#[tokio::test]
async fn values_come_from_headers_bodies_regexes_and_inputs() {
    let web = FakeWeb::default()
        .route(
            &format!("{SITE}/one"),
            Ok(answer(
                200,
                r#"<meta name="csrf" content="m-1"><input name="_t" value="t&amp;1"> build 42"#,
                &[("x-request-id", "rid-9")],
                1,
            )),
        )
        .route(
            &format!("{SITE}/two/rid-9/42/m-1/t&1"),
            Ok(answer(200, "done", &[], 1)),
        );
    let f = host(web);
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/one", "extract": [
            {"name": "rid", "from": "header", "key": "X-Request-Id"},
            {"name": "build", "from": "body_regex", "key": "build (\\d+)"},
            {"name": "n", "from": "json", "key": "/v/n", "required": false},
            {"name": "csrf", "from": "html_input", "key": "csrf"},
            {"name": "tok", "from": "html_input", "key": "_t"},
            {"name": "absent", "from": "header", "key": "x-nothing", "required": false}]},
        {"path": "/two/{{rid}}/{{build}}/{{csrf}}/{{tok|raw}}"}]});
    let out = run("http_transaction", params, &f, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(f.web.requests().len(), 2);
    assert_eq!(
        f.web.requests()[1].url,
        format!("{SITE}/two/rid-9/42/m-1/t&1")
    );
}

#[tokio::test]
async fn a_variable_in_a_path_is_encoded_unless_it_asks_not_to_be() {
    let web = FakeWeb::default()
        .route(
            &format!("{SITE}/one"),
            Ok(answer(200, "", &[("x-thing", "a b/c&d")], 1)),
        )
        .route(
            &format!("{SITE}/two?q=a%20b%2Fc%26d"),
            Ok(answer(200, "done", &[], 1)),
        );
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/one", "extract": [{"name": "thing", "from": "header", "key": "x-thing"}]},
        {"path": "/two?q={{thing}}"}]});
    let out = run("http_transaction", params, &host(web), None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
}

#[tokio::test]
async fn a_value_that_is_not_there_names_what_was_looked_for() {
    let web = FakeWeb::default().route(&format!("{SITE}/one"), Ok(answer(200, "hello", &[], 1)));
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/one", "extract": [{"name": "code", "from": "location_query", "key": "code"}]},
        {"path": "/two"}]});
    let out = run("http_transaction", params, &host(web), None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("cannot set `code`: no `code` parameter in the Location header"),
        "{}",
        message(&out)
    );
    assert_eq!(value(&out, "failed_step"), 1.0);
}

#[tokio::test]
async fn a_json_login_body_escapes_the_credential() {
    let web = FakeWeb::default().route(
        &format!("{SITE}/login"),
        Ok(answer(200, r#"{"ok":true}"#, &[], 1)),
    );
    let f = host(web);
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"method": "POST", "path": "/login",
         "json_body": "{\"user\": \"{{username}}\", \"pass\": \"{{password}}\"}"}]});
    let cred = Credential::Login {
        username: "ann".into(),
        password: "a\"b\\c".into(),
    };
    let out = run("http_transaction", params, &f, Some(cred)).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let sent = body_of(&f.web.requests()[0]);
    let doc: Value = serde_json::from_str(&sent).expect("json");
    assert_eq!(doc["pass"], "a\"b\\c");
    assert_eq!(
        f.web.requests()[0]
            .body
            .as_ref()
            .map(|b| b.content_type.as_str()),
        Some("application/json")
    );
}

#[tokio::test]
async fn basic_auth_uses_the_login_credential() {
    let web = FakeWeb::default().route(&format!("{SITE}/x"), Ok(answer(200, "ok", &[], 1)));
    let f = host(web);
    let params =
        json!({"scheme": "http", "port": 8080, "steps": [{"path": "/x", "basic_auth": true}]});
    let cred = Credential::Login {
        username: "user".into(),
        password: "pass".into(),
    };
    let out = run("http_transaction", params, &f, Some(cred)).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(
        header(&f.web.requests()[0], "authorization"),
        Some("Basic dXNlcjpwYXNz")
    );
}

#[tokio::test]
async fn a_transport_failure_names_the_step() {
    let web = FakeWeb::default()
        .route(&format!("{SITE}/a"), Ok(answer(200, "ok", &[], 1)))
        .route(
            &format!("{SITE}/b"),
            Err(ProtoError::unreachable("cannot connect: refused")),
        );
    let params = json!({"scheme": "http", "port": 8080, "steps": [
        {"path": "/a"}, {"name": "Checkout", "path": "/b"}]});
    let out = run("http_transaction", params, &host(web), None).await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Unreachable);
    assert_eq!(m, "step 2 (Checkout): cannot connect: refused");
}

#[test]
fn only_the_transaction_is_for_administrators() {
    let r = Registry::new();
    assert!(r.requires_admin("http_transaction"));
    assert!(!r.requires_admin("http_page_load"));
}

#[test]
fn declared_channels_name_the_steps() {
    let r = Registry::new();
    let d = r.declared_channels("http_transaction", &flow_params());
    let keys: Vec<&str> = d.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "failed_step",
            "step_1_ms",
            "step_2_ms",
            "step_3_ms",
            "step_4_ms"
        ]
    );
    assert_eq!(d[2].name, "Sign in time");
    let labels: Vec<(i64, &str)> = d[0]
        .labels
        .iter()
        .map(|l| (l.value, l.label.as_str()))
        .collect();
    assert_eq!(labels[0], (0, "No step failed"));
    assert_eq!(labels[2], (2, "Sign in"));
}

#[test]
fn the_transaction_parameters_are_checked() {
    let r = Registry::new();
    let step = |s: Value| json!({"steps": [s]});
    let bad: Vec<(Value, &str)> = vec![
        (json!({"steps": []}), "steps"),
        (step(json!({})), "needs a `path` or a `submit_form`"),
        (step(json!({"path": "/a", "submit_form": {}})), "not both"),
        (step(json!({"submit_form": {}})), "no earlier page"),
        (step(json!({"path": "a"})), "must start with"),
        (
            step(json!({"path": "//evil.example/x"})),
            "stay on the device",
        ),
        (
            step(json!({"path": "/a?x={{later}}"})),
            "used before any step sets it",
        ),
        (
            step(json!({"path": "/a?x={{password}}"})),
            "only go in a form field",
        ),
        (
            step(
                json!({"path": "/a", "headers": [{"name": "Authorization", "value": "Bearer abc"}]}),
            ),
            "looks like a credential",
        ),
        (
            step(json!({"path": "/a", "headers": [{"name": "Cookie", "value": "x"}]})),
            "set by Probeward",
        ),
        (
            step(json!({"path": "/a", "form": [{"name": "a", "value": "b"}]})),
            "needs `POST`",
        ),
        (
            step(json!({"path": "/a", "method": "POST", "json_body": "{nope"})),
            "not valid JSON",
        ),
        (
            step(json!({"path": "/a", "bearer": "tok"})),
            "no earlier step sets",
        ),
        (
            step(json!({"path": "/a", "expected_status": ["99"]})),
            "not a status code",
        ),
        (
            step(json!({"path": "/a", "must_match": "("})),
            "regular expression",
        ),
        (
            step(json!({"path": "/a", "extract": [{"name": "Bad", "from": "header", "key": "x"}]})),
            "not a usable variable name",
        ),
        (
            step(
                json!({"path": "/a", "extract": [{"name": "password", "from": "header", "key": "x"}]}),
            ),
            "not a usable variable name",
        ),
        (
            step(
                json!({"path": "/a", "extract": [{"name": "c", "from": "body_regex", "key": "a(b)", "group": 2}]}),
            ),
            "capture group",
        ),
        (
            step(json!({"path": "/a", "extract": [{"name": "c", "from": "json", "key": "a..b"}]})),
            "path of `c`",
        ),
        (
            step(json!({"path": "/a", "max_redirects": 11})),
            "at most 10",
        ),
        (
            json!({"steps": [{"path": "/a"}], "max_body_bytes": 10}),
            "max_body_bytes",
        ),
        (json!({"steps": [{"path": "/a", "typo": 1}]}), "typo"),
    ];
    for (p, needle) in bad {
        let e = r
            .validate("http_transaction", &p)
            .expect_err(&p.to_string());
        assert!(e.to_string().contains(needle), "{p}: {e}");
    }
    let many: Vec<Value> = (0..21).map(|_| json!({"path": "/a"})).collect();
    assert!(
        r.validate("http_transaction", &json!({"steps": many}))
            .is_err()
    );
    r.validate("http_transaction", &flow_params())
        .expect("the flow is valid");
}

// ------------------------------------------------------------------------ page load

const PAGE: &str = r#"<!doctype html><html><head>
<link rel="stylesheet" href="assets/style.css"><script src="/assets/app.js" defer></script>
<script src="https://cdn.example.net/lib.js"></script></head><body>
<img src="assets/logo.png"><img src="assets/missing.png"><img src="assets/logo.png">
<iframe src="/slow/1"></iframe></body></html>"#;

fn sized(status: u16, bytes: usize, ms: u64) -> WebResponse {
    let mut r = answer(status, "", &[], ms);
    r.body_len = bytes as u64;
    r
}

fn page_web() -> FakeWeb {
    page_web_with(Ok(sized(200, 30_000, 40)))
}

fn page_web_with(app_js: Result<WebResponse, ProtoError>) -> FakeWeb {
    FakeWeb::default()
        .route(&format!("{SITE}/site/"), Ok(answer(200, PAGE, &[], 50)))
        .route(
            &format!("{SITE}/site/assets/style.css"),
            Ok(sized(200, 2_000, 20)),
        )
        .route(&format!("{SITE}/assets/app.js"), app_js)
        .route(
            &format!("{SITE}/site/assets/logo.png"),
            Ok(sized(200, 8_000, 15)),
        )
        .route(
            &format!("{SITE}/site/assets/missing.png"),
            Ok(sized(404, 100, 10)),
        )
        .route(&format!("{SITE}/slow/1"), Ok(sized(200, 300, 1_000)))
}

fn page_params() -> Value {
    json!({"scheme": "http", "port": 8080, "path": "/site/"})
}

#[tokio::test]
async fn a_page_load_counts_assets_bytes_and_failures() {
    let f = host(page_web());
    let out = run("http_page_load", page_params(), &f, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "page_ms"), 50.0);
    assert_eq!(value(&out, "asset_count"), 5.0);
    assert_eq!(value(&out, "failed_assets"), 1.0);
    assert_eq!(value(&out, "skipped_assets"), 0.0);
    assert_eq!(value(&out, "slowest_asset_ms"), 1_000.0);
    assert_eq!(
        value(&out, "total_bytes"),
        (PAGE.len() + 2_000 + 30_000 + 8_000 + 100 + 300) as f64
    );
    assert!(value(&out, "load_ms") >= 50.0);
    assert_channels_declared("http_page_load", &out);
    let m = message(&out);
    assert!(m.contains("page and 5 assets"), "{m}");
    assert!(m.contains("slowest frame /slow/1 at 1000 ms"), "{m}");
    assert!(
        m.contains("1 failed (image /site/assets/missing.png: HTTP 404)"),
        "{m}"
    );
    assert!(m.contains("1 on other hosts not fetched"), "{m}");
    // Each asset once, and the other host never asked.
    let seen = f.web.requests();
    assert_eq!(seen.len(), 6);
    assert!(seen.iter().all(|r| !r.url.contains("cdn.example.net")));
    assert!(seen[1..].iter().all(|r| r.max_body == 0));
}

#[tokio::test]
async fn limits_on_assets_and_bytes_leave_the_rest_unfetched() {
    let mut p = page_params();
    p["max_assets"] = json!(2);
    let out = run("http_page_load", p, &host(page_web()), None).await;
    assert_eq!(value(&out, "asset_count"), 2.0);
    assert_eq!(value(&out, "skipped_assets"), 3.0);
    assert!(message(&out).contains("3 not fetched because of the asset or byte limit"));

    // Once the bytes so far pass the limit, no further asset is started.
    let mut p = page_params();
    p["max_total_bytes"] = json!(1_048_576);
    p["max_concurrency"] = json!(1);
    let big = FakeWeb::default()
        .route(&format!("{SITE}/site/"), Ok(answer(200, PAGE, &[], 5)))
        .route(
            &format!("{SITE}/site/assets/style.css"),
            Ok(sized(200, 2_000_000, 5)),
        )
        .route(&format!("{SITE}/assets/app.js"), Ok(sized(200, 10, 5)));
    let out = run("http_page_load", p, &host(big), None).await;
    assert_eq!(value(&out, "asset_count"), 1.0, "{}", message(&out));
    assert_eq!(value(&out, "skipped_assets"), 4.0);
}

#[tokio::test]
async fn external_assets_are_fetched_only_when_asked() {
    let web = page_web().route("https://cdn.example.net/lib.js", Ok(sized(200, 1_000, 25)));
    let f = host(web);
    let mut p = page_params();
    p["include_external"] = json!(true);
    let out = run("http_page_load", p, &f, None).await;
    assert_eq!(value(&out, "asset_count"), 6.0);
    let cdn = f
        .web
        .requests()
        .into_iter()
        .find(|r| r.url.contains("cdn.example.net"))
        .expect("asked");
    // Another host is resolved by name, never pinned to the device, and always verified.
    assert!(cdn.connect_addr.is_none() && cdn.verify_tls && cdn.tls_fingerprint.is_none());
}

#[tokio::test]
async fn a_bad_page_is_down_and_an_unreachable_one_fails() {
    let web = FakeWeb::default().route(&format!("{SITE}/site/"), Ok(answer(500, "oops", &[], 7)));
    let out = run("http_page_load", page_params(), &host(web), None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("the page answered HTTP 500"));
    assert!(is_unknown(&out, "asset_count"));
    let web = FakeWeb::default().route(
        &format!("{SITE}/site/"),
        Err(ProtoError::unreachable("cannot connect: refused")),
    );
    let out = run("http_page_load", page_params(), &host(web), None).await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

#[tokio::test]
async fn an_asset_that_cannot_be_reached_is_counted_not_fatal() {
    let web = page_web_with(Err(ProtoError::timeout("timed out")));
    let out = run("http_page_load", page_params(), &host(web), None).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "failed_assets"), 2.0);
    assert!(
        message(&out).contains("script /assets/app.js: timed out"),
        "{}",
        message(&out)
    );
}

#[test]
fn the_page_load_parameters_are_checked() {
    let r = Registry::new();
    for (p, needle) in [
        (json!({"path": "x"}), "must start with"),
        (json!({"max_assets": 0}), "max_assets"),
        (json!({"max_assets": 201}), "max_assets"),
        (json!({"max_concurrency": 17}), "max_concurrency"),
        (json!({"max_total_bytes": 10}), "max_total_bytes"),
        (json!({"max_page_bytes": 10}), "max_page_bytes"),
        (json!({"expected_status": []}), "expected_status"),
        (json!({"max_redirects": 11}), "max_redirects"),
        (
            json!({"headers": [{"name": "X-Api-Key", "value": "k"}]}),
            "looks like a credential",
        ),
        (json!({"unknown": 1}), "unknown"),
    ] {
        let e = r.validate("http_page_load", &p).expect_err(&p.to_string());
        assert!(e.to_string().contains(needle), "{p}: {e}");
    }
    r.validate("http_page_load", &json!({}))
        .expect("defaults are valid");
}
