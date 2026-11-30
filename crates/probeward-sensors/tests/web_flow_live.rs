//! The HTTP transaction and full page load sensors against real web servers.
//!
//! Each group runs only when its variables are set, and says so when they are not.
//!
//! Page load: `PROBEWARD_TEST_WEB_HOST` (the address of the machine), `PROBEWARD_TEST_WEB_NAME`
//! (the host name of the HTTPS site on it, which is its certificate's name), and
//! `PROBEWARD_TEST_WEB_PIN` (the SHA-256 fingerprint of that certificate, so the lab authority
//! need not be trusted). The site serves a page at `/` with a stylesheet, a script and two images
//! under `assets/` and an iframe of `/slow/1`, an asset that takes one second.
//!
//! Sign-in flow: `PROBEWARD_TEST_WEB_HOST`, `PROBEWARD_TEST_WEB_USER` and
//! `PROBEWARD_TEST_WEB_PASSWORD`, an account in a Keycloak realm named by
//! `PROBEWARD_TEST_WEB_REALM` with a public client named by `PROBEWARD_TEST_WEB_CLIENT` that
//! allows the redirect address `http://localhost/cb`. Keycloak's port is
//! `PROBEWARD_TEST_WEB_KEYCLOAK_PORT` (default 8080).
//!
//! Cookies and carried values: `PROBEWARD_TEST_WEB_HOST` with an httpbin on
//! `PROBEWARD_TEST_WEB_HTTPBIN_PORT` (default 8081).

use chrono::Utc;
use probeward_model::{Credential, FailureKind, Health, PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn host() -> Option<IpAddr> {
    var("PROBEWARD_TEST_WEB_HOST").and_then(|h| h.parse().ok())
}

async fn poll(
    kind: &str,
    params: Value,
    hostname: Option<String>,
    credential: Option<Credential>,
    address: IpAddr,
) -> PollOutput {
    let sensor = Registry::new()
        .build(kind, &params)
        .unwrap_or_else(|e| panic!("{e}"));
    let ctx = PollContext {
        target: PollTarget { address, hostname },
        credential,
        timeout: Duration::from_secs(20),
        now: Utc::now(),
        clients: Clients::system(),
    };
    sensor.poll(&ctx, None).await
}

fn channel(out: &PollOutput, key: &str) -> Option<f64> {
    match &out.outcome {
        PollOutcome::Ok { channels, .. } => channels
            .iter()
            .find(|c| c.key.as_str() == key)
            .and_then(|c| c.value),
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

fn message(out: &PollOutput) -> String {
    match &out.outcome {
        PollOutcome::Ok { message, .. } => message.clone().unwrap_or_default(),
        PollOutcome::Failed { message, .. } => message.clone(),
    }
}

fn verdict(out: &PollOutput) -> Option<Health> {
    match &out.outcome {
        PollOutcome::Ok { verdict, .. } => *verdict,
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

#[tokio::test]
async fn a_real_page_loads_with_its_assets_and_the_slow_frame_is_the_slowest() {
    let (Some(address), Some(name), Some(pin)) = (
        host(),
        var("PROBEWARD_TEST_WEB_NAME"),
        var("PROBEWARD_TEST_WEB_PIN"),
    ) else {
        eprintln!("skipped: PROBEWARD_TEST_WEB_HOST, _NAME and _PIN are not set");
        return;
    };
    let out = poll(
        "http_page_load",
        json!({"scheme": "https", "path": "/", "tls_fingerprint": pin}),
        Some(name.clone()),
        None,
        address,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(channel(&out, "asset_count"), Some(5.0), "{}", message(&out));
    assert_eq!(channel(&out, "failed_assets"), Some(0.0));
    assert_eq!(channel(&out, "skipped_assets"), Some(0.0));
    let slowest = channel(&out, "slowest_asset_ms").expect("slowest");
    assert!((900.0..5000.0).contains(&slowest), "{slowest}");
    assert!(channel(&out, "total_bytes").expect("bytes") > 1000.0);
    // The assets are fetched together, so the whole load is not the sum of its parts.
    let load = channel(&out, "load_ms").expect("load");
    assert!(load >= slowest && load < slowest + 2000.0, "{load}");
    assert!(
        message(&out).contains("slowest frame /slow/1"),
        "{}",
        message(&out)
    );
    assert!(!message(&out).contains(&name), "{}", message(&out));

    // One at a time it takes at least the slow asset plus the others.
    let one = poll(
        "http_page_load",
        json!({"scheme": "https", "path": "/", "tls_fingerprint": pin, "max_concurrency": 1, "max_assets": 3}),
        Some(name.clone()),
        None,
        address,
    )
    .await;
    assert_eq!(channel(&one, "asset_count"), Some(3.0));
    assert_eq!(channel(&one, "skipped_assets"), Some(2.0));

    // A wrong pin is refused, with the fingerprint it saw.
    let wrong = poll(
        "http_page_load",
        json!({"scheme": "https", "tls_fingerprint": "00".repeat(32)}),
        Some(name),
        None,
        address,
    )
    .await;
    assert!(
        matches!(wrong.outcome, PollOutcome::Failed { .. }),
        "{wrong:?}"
    );
}

/// The authorisation code flow of a Keycloak realm, step by step.
fn keycloak_flow(realm: &str, client: &str, port: u16, password_field: &str) -> Value {
    let base = format!("/realms/{realm}/protocol/openid-connect");
    json!({
        "scheme": "http", "port": port,
        "steps": [
            {"name": "Authorisation page",
             "path": format!("{base}/auth?client_id={client}&response_type=code&scope=openid&redirect_uri=http%3A%2F%2Flocalhost%2Fcb&state=probeward"),
             "must_contain": "kc-form-login"},
            {"name": "Sign in",
             "submit_form": {"fields": [
                 {"name": "username", "value": "{{username}}"},
                 {"name": password_field, "value": "{{password}}"}]},
             "expected_status": ["302"], "max_redirects": 0,
             "must_not_contain": "Invalid username or password",
             "extract": [{"name": "code", "from": "location_query", "key": "code"}]},
            {"name": "Exchange the code", "method": "POST", "path": format!("{base}/token"),
             "form": [{"name": "grant_type", "value": "authorization_code"},
                      {"name": "client_id", "value": client},
                      {"name": "code", "value": "{{code}}"},
                      {"name": "redirect_uri", "value": "http://localhost/cb"}],
             "extract": [{"name": "access_token", "from": "json", "key": "access_token"}]},
            {"name": "User info", "path": format!("{base}/userinfo"), "bearer": "access_token",
             "must_contain": "preferred_username"}
        ]
    })
}

#[tokio::test]
async fn the_authorisation_code_flow_signs_in_and_a_wrong_password_fails_at_the_form() {
    let (Some(address), Some(user), Some(password), Some(realm), Some(client)) = (
        host(),
        var("PROBEWARD_TEST_WEB_USER"),
        var("PROBEWARD_TEST_WEB_PASSWORD"),
        var("PROBEWARD_TEST_WEB_REALM"),
        var("PROBEWARD_TEST_WEB_CLIENT"),
    ) else {
        eprintln!(
            "skipped: PROBEWARD_TEST_WEB_HOST, _USER, _PASSWORD, _REALM and _CLIENT are not set"
        );
        return;
    };
    let port = var("PROBEWARD_TEST_WEB_KEYCLOAK_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let params = keycloak_flow(&realm, &client, port, "password");
    let good = Credential::Login {
        username: user.clone(),
        password: password.clone(),
    };
    let out = poll(
        "http_transaction",
        params.clone(),
        None,
        Some(good),
        address,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(channel(&out, "failed_step"), Some(0.0));
    for i in 1..=4 {
        assert!(channel(&out, &format!("step_{i}_ms")).is_some(), "step {i}");
    }
    assert!(channel(&out, "total_ms").expect("total") > 0.0);
    assert!(!message(&out).contains(&password));

    let bad = Credential::Login {
        username: user,
        password: format!("{password}-wrong"),
    };
    let out = poll("http_transaction", params, None, Some(bad), address).await;
    assert_eq!(verdict(&out), Some(Health::Down), "{}", message(&out));
    assert_eq!(channel(&out, "failed_step"), Some(2.0));
    assert!(channel(&out, "step_3_ms").is_none());
    let m = message(&out);
    assert!(m.starts_with("step 2 (Sign in) failed:"), "{m}");
    assert!(m.contains("may have been refused"), "{m}");
    assert!(!m.contains(&password), "{m}");
}

#[tokio::test]
async fn cookies_and_values_are_carried_between_real_requests() {
    let Some(address) = host() else {
        eprintln!("skipped: PROBEWARD_TEST_WEB_HOST is not set");
        return;
    };
    let port = var("PROBEWARD_TEST_WEB_HTTPBIN_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8081);
    let params = json!({"scheme": "http", "port": port, "steps": [
        // The server sets a cookie and redirects to a page that echoes the cookies it got.
        {"name": "Set a cookie", "path": "/cookies/set?probeward=jar-1",
         "must_contain": "jar-1"},
        {"name": "Get an identifier", "path": "/uuid",
         "extract": [{"name": "id", "from": "json", "key": "uuid"}]},
        {"name": "Use it as a token", "path": "/bearer", "bearer": "id",
         "must_contain": "\"authenticated\": true"},
        {"name": "The cookie is still there", "path": "/cookies", "must_contain": "jar-1"},
        {"name": "A wrong status", "path": "/status/418", "expected_status": ["418"]}]});
    let out = poll("http_transaction", params, None, None, address).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(channel(&out, "failed_step"), Some(0.0));
    assert!(message(&out).contains("5 steps in"), "{}", message(&out));

    // A step that does not get what it expects stops the run and names itself.
    let failing = json!({"scheme": "http", "port": port, "steps": [
        {"path": "/uuid"}, {"name": "Broken", "path": "/status/500"}, {"path": "/uuid"}]});
    let out = poll("http_transaction", failing, None, None, address).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(channel(&out, "failed_step"), Some(2.0));
    assert!(
        message(&out).starts_with("step 2 (Broken) failed: HTTP 500"),
        "{}",
        message(&out)
    );
    assert!(channel(&out, "step_3_ms").is_none());

    // A closed port is a failed poll that names the step.
    let closed = json!({"scheme": "http", "port": 1, "steps": [{"name": "First", "path": "/"}]});
    let out = poll("http_transaction", closed, None, None, address).await;
    match &out.outcome {
        PollOutcome::Failed { kind, message } => {
            assert_eq!(*kind, FailureKind::Unreachable);
            assert!(message.starts_with("step 1 (First): "), "{message}");
        }
        other => panic!("{other:?}"),
    }
}
