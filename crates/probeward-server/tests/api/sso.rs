//! Single sign-on against a scripted provider: the whole code flow through the real routes,
//! with the provider's HTTP answers produced in the test. The same flow against a real
//! provider in a container is in `tests/live` (`oidc_keycloak`).

use crate::common::{ADMIN_PASSWORD, App, Client, R, Resp, USER_PASSWORD};
use crate::expect;
use async_trait::async_trait;
use axum::http::{Method, StatusCode, header};
use probeward_server::auth::jose::testing::TestKey;
use probeward_server::auth::oidc::{OidcClient, OidcError, OidcHttp, pkce_challenge};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

const ISSUER: &str = "https://idp.example.test/realms/ops";
const CLIENT_ID: &str = "probeward";
/// A made-up value for the scripted provider; it protects nothing.
const CLIENT_SECRET: &str = "scripted-provider-client-secret";

struct Code {
    claims: Value,
    challenge: String,
}

/// The provider: discovery, a key set that can rotate, and a token endpoint that checks the
/// client's credentials and PKCE before answering with an ID token for a code.
struct FakeIdp {
    published: Mutex<Vec<Arc<TestKey>>>,
    signer: Mutex<Arc<TestKey>>,
    codes: Mutex<HashMap<String, Code>>,
    down: AtomicBool,
}

impl FakeIdp {
    fn new() -> Arc<FakeIdp> {
        let k = Arc::new(TestKey::es256("k1").expect("key"));
        Arc::new(FakeIdp {
            published: Mutex::new(vec![k.clone()]),
            signer: Mutex::new(k),
            codes: Mutex::new(HashMap::new()),
            down: AtomicBool::new(false),
        })
    }

    fn signer(&self) -> Arc<TestKey> {
        self.signer.lock().map(|k| k.clone()).expect("lock")
    }

    /// Start signing with a new key and publish only that one.
    fn rotate(&self, kid: &str) {
        let k = Arc::new(TestKey::ed25519(kid).expect("key"));
        *self.published.lock().expect("lock") = vec![k.clone()];
        *self.signer.lock().expect("lock") = k;
    }
}

#[async_trait]
impl OidcHttp for FakeIdp {
    async fn get_json(&self, url: &Url) -> Result<Value, OidcError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(OidcError::Unavailable("connection refused".into()));
        }
        match url.path() {
            "/realms/ops/.well-known/openid-configuration" => Ok(json!({
                "issuer": ISSUER,
                "authorization_endpoint": format!("{ISSUER}/auth"),
                "token_endpoint": format!("{ISSUER}/token"),
                "jwks_uri": format!("{ISSUER}/certs"),
            })),
            "/realms/ops/certs" => {
                let keys: Vec<Value> = self
                    .published
                    .lock()
                    .expect("lock")
                    .iter()
                    .map(|k| k.jwk_json())
                    .collect();
                Ok(json!({ "keys": keys }))
            }
            other => Err(OidcError::Invalid(format!("unexpected request to {other}"))),
        }
    }

    async fn post_form(
        &self,
        url: &Url,
        form: &[(&str, &str)],
        basic: (&str, &str),
    ) -> Result<(u16, Value), OidcError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(OidcError::Unavailable("connection refused".into()));
        }
        assert_eq!(url.path(), "/realms/ops/token");
        let get = |k: &str| form.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
        if basic != (CLIENT_ID, CLIENT_SECRET) {
            return Ok((401, json!({"error": "invalid_client"})));
        }
        assert_eq!(get("grant_type"), Some("authorization_code"));
        assert_eq!(
            get("redirect_uri"),
            Some("http://localhost:8080/api/v1/auth/oidc/callback")
        );
        let code = get("code").unwrap_or_default();
        // A code is used once.
        let Some(c) = self.codes.lock().expect("lock").remove(code) else {
            return Ok((400, json!({"error": "invalid_grant"})));
        };
        if pkce_challenge(get("code_verifier").unwrap_or_default()) != c.challenge {
            return Ok((400, json!({"error": "invalid_grant"})));
        }
        let token = self.signer().sign(&c.claims);
        Ok((200, json!({"id_token": token, "token_type": "Bearer"})))
    }
}

async fn app_with(idp: &Arc<FakeIdp>) -> App {
    let http: Arc<dyn OidcHttp> = idp.clone();
    App::with(move |s| {
        s.with_oidc(OidcClient::new(http, false).with_jwks_refetch_min(Duration::ZERO))
    })
    .await
}

async fn configure(admin: &mut Client, extra: Value) -> Resp {
    let mut body = json!({
        "enabled": true,
        "display_name": "Company login",
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scopes": ["openid", "profile", "groups"],
        "groups_claim": "groups",
        "jit_provisioning": true,
    });
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    admin.put("/api/v1/settings/oidc", body).await
}

/// What the browser carries from `start` to the provider and back.
struct Started {
    state: String,
    nonce: String,
    challenge: String,
    binding: String,
}

fn location(r: &Resp) -> String {
    r.headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn start(c: &mut Client) -> Result<Started, String> {
    let r = c.get("/api/v1/auth/oidc/start?next=/devices").await;
    if r.status != StatusCode::SEE_OTHER {
        return Err(format!("start: {} {}", r.status, r.text));
    }
    let to = location(&r);
    let url = Url::parse(&to).map_err(|_| format!("start went to {to}"))?;
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let binding = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("probeward_oidc="))
        .and_then(|v| v.split(';').next())
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        q.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(q.get("client_id").map(String::as_str), Some(CLIENT_ID));
    Ok(Started {
        state: q.get("state").cloned().unwrap_or_default(),
        nonce: q.get("nonce").cloned().unwrap_or_default(),
        challenge: q.get("code_challenge").cloned().unwrap_or_default(),
        binding,
    })
}

fn claims(app: &App, sub: &str, nonce: &str, groups: &[&str]) -> Value {
    let now = app.state.now().timestamp();
    json!({
        "iss": ISSUER, "sub": sub, "aud": CLIENT_ID, "nonce": nonce,
        "iat": now, "exp": now + 300,
        "preferred_username": format!("{sub}-name"), "name": "Signed In",
        "groups": groups,
    })
}

async fn callback(c: &mut Client, s: &Started, code: &str, binding: Option<&str>) -> Resp {
    let path = format!("/api/v1/auth/oidc/callback?code={code}&state={}", s.state);
    let cookie = binding.map(|b| format!("probeward_oidc={b}"));
    c.request_with_header(
        Method::GET,
        &path,
        None,
        cookie.as_deref().map(|v| ("cookie", v)),
    )
    .await
}

/// A full login whose ID token carries `claims` (made from the nonce the server chose).
async fn login(
    app: &App,
    idp: &FakeIdp,
    make: impl FnOnce(&str) -> Value,
) -> Result<(Client, Resp), String> {
    let mut c = app.client();
    let s = start(&mut c).await?;
    let code = format!("code-{}", s.state.len() + s.nonce.len() + s.challenge.len());
    let code = format!("{code}-{}", &s.state[..8]);
    idp.codes.lock().expect("lock").insert(
        code.clone(),
        Code {
            claims: make(&s.nonce),
            challenge: s.challenge.clone(),
        },
    );
    let r = callback(&mut c, &s, &code, Some(&s.binding)).await;
    Ok((c, r))
}

fn refused_with(r: &Resp, code: &str) {
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(location(r), format!("/login?oidc_error={code}"));
}

async fn failures(app: &App) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT after->>'reason' FROM audit_log WHERE action = 'auth.oidc_login_failed' ORDER BY id",
    )
    .fetch_all(app.db.pool())
    .await
    .unwrap_or_default()
}

#[tokio::test]
async fn provisioned_at_first_login_with_grants_from_groups_each_time() -> R {
    let idp = FakeIdp::new();
    let app = app_with(&idp).await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let g = expect!(
        admin
            .post("/api/v1/groups", json!({"parent": probe, "name": "Ops"}))
            .await,
        StatusCode::CREATED
    );
    let gid = g.json["id"].as_str().unwrap_or_default().to_owned();
    let r = configure(
        &mut admin,
        json!({"group_mappings": [{"group": "ops", "node_kind": "group", "node_id": gid, "role": "operator"}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["client_secret_set"], true);
    assert!(!r.text.contains(CLIENT_SECRET));
    let shown = expect!(admin.get("/api/v1/settings/oidc").await, StatusCode::OK);
    assert!(!shown.text.contains(CLIENT_SECRET));
    assert_eq!(
        shown.json["redirect_uri"],
        "http://localhost:8080/api/v1/auth/oidc/callback"
    );
    let providers = expect!(
        app.client().get("/api/v1/auth/providers").await,
        StatusCode::OK
    );
    assert_eq!(providers.json["oidc"]["display_name"], "Company login");

    // First login: a user is made, with the group's grant and no password.
    let (mut c, r) = login(&app, &idp, |n| claims(&app, "alice-sub", n, &["ops"])).await?;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(location(&r), "/devices");
    let me = expect!(c.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(me.json["authenticated"], true);
    assert_eq!(me.json["user"]["username"], "alice-sub-name");
    assert_eq!(me.json["user"]["has_password"], false);
    assert_eq!(me.json["user"]["role"], Value::Null);
    let uid = me.json["user"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    expect!(
        c.get(&format!("/api/v1/groups/{gid}")).await,
        StatusCode::OK
    );
    let grants = expect!(
        admin.get(&format!("/api/v1/users/{uid}/grants")).await,
        StatusCode::OK
    );
    assert!(grants.text.contains("\"ops\""), "{}", grants.text);

    // Next login without the group: the grant goes; the user stays.
    let (mut c, r) = login(&app, &idp, |n| claims(&app, "alice-sub", n, &[])).await?;
    assert_eq!(location(&r), "/devices");
    let me = expect!(c.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(me.json["user"]["id"], uid.as_str());
    expect!(
        c.get(&format!("/api/v1/groups/{gid}")).await,
        StatusCode::NOT_FOUND
    );
    // And back with it.
    let (mut c, _) = login(&app, &idp, |n| claims(&app, "alice-sub", n, &["ops"])).await?;
    expect!(
        c.get(&format!("/api/v1/groups/{gid}")).await,
        StatusCode::OK
    );

    let actions = app.audit_actions().await;
    for a in [
        "oidc.configure",
        "user.provision",
        "auth.oidc_login",
        "grant.oidc_add",
        "grant.oidc_remove",
    ] {
        assert!(actions.iter().any(|x| x == a), "no {a} in {actions:?}");
    }
    // The client secret and the tokens are nowhere in the audit log.
    let log: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(before::text, '') || coalesce(after::text, '') FROM audit_log",
    )
    .fetch_all(app.db.pool())
    .await?;
    assert!(
        log.iter()
            .all(|l| !l.contains(CLIENT_SECRET) && !l.contains("eyJ"))
    );
    Ok(())
}

#[tokio::test]
async fn without_provisioning_only_linked_users_get_in() -> R {
    let idp = FakeIdp::new();
    let app = app_with(&idp).await;
    let mut admin = app.admin().await;
    let r = configure(&mut admin, json!({"jit_provisioning": false})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let (_, r) = login(&app, &idp, |n| claims(&app, "bob-sub", n, &[])).await?;
    refused_with(&r, "not_provisioned");
    assert_eq!(failures(&app).await, vec!["not_provisioned"]);

    // An administrator links an existing local user to the subject.
    let u = expect!(
        admin
            .post(
                "/api/v1/users",
                json!({"username": "bob", "password": USER_PASSWORD, "role": "viewer"})
            )
            .await,
        StatusCode::CREATED
    );
    let uid = u.json["id"].as_str().unwrap_or_default().to_owned();
    let r = admin
        .patch(
            &format!("/api/v1/users/{uid}"),
            json!({"version": u.json["version"], "sso_subject": "bob-sub"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["sso_subject"], "bob-sub");
    let (mut c, r) = login(&app, &idp, |n| claims(&app, "bob-sub", n, &[])).await?;
    assert_eq!(location(&r), "/devices");
    let me = expect!(c.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(me.json["user"]["username"], "bob");
    // Logging out ends the session here only; the provider's session is the provider's.
    expect!(
        c.post("/api/v1/auth/logout", json!({})).await,
        StatusCode::OK
    );
    let me = expect!(c.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(me.json["authenticated"], false);

    // A disabled user is refused even with a good token.
    let cur = admin.get(&format!("/api/v1/users/{uid}")).await;
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{uid}"),
                json!({"version": cur.json["version"], "disabled": true})
            )
            .await,
        StatusCode::OK
    );
    let (_, r) = login(&app, &idp, |n| claims(&app, "bob-sub", n, &[])).await?;
    refused_with(&r, "user_disabled");
    Ok(())
}

#[tokio::test]
async fn bad_tokens_and_replays_are_refused_with_a_reason() -> R {
    let idp = FakeIdp::new();
    let app = app_with(&idp).await;
    let mut admin = app.admin().await;
    expect!(configure(&mut admin, json!({})).await, StatusCode::OK);

    let (_, r) = login(&app, &idp, |n| {
        let mut c = claims(&app, "eve", n, &[]);
        c["aud"] = json!("someone-else");
        c
    })
    .await?;
    refused_with(&r, "wrong_audience");

    let (_, r) = login(&app, &idp, |n| {
        let mut c = claims(&app, "eve", n, &[]);
        let past = app.state.now().timestamp() - 3600;
        c["iat"] = json!(past - 300);
        c["exp"] = json!(past);
        c
    })
    .await?;
    refused_with(&r, "token_expired");

    let (_, r) = login(&app, &idp, |_| claims(&app, "eve", "not-the-nonce", &[])).await?;
    refused_with(&r, "nonce_mismatch");

    let (_, r) = login(&app, &idp, |n| {
        let mut c = claims(&app, "eve", n, &[]);
        c["iss"] = json!("https://evil.example.test");
        c
    })
    .await?;
    refused_with(&r, "wrong_issuer");

    // Signed by a key the provider never published, under the published key's id.
    let real = idp.signer();
    *idp.signer.lock().expect("lock") = Arc::new(TestKey::es256(&real.kid)?);
    let (_, r) = login(&app, &idp, |n| claims(&app, "eve", n, &[])).await?;
    refused_with(&r, "bad_signature");
    *idp.signer.lock().expect("lock") = real;

    // A state works only in the browser that started the login (and once: see
    // `a_callback_from_another_browser_cannot_cancel_the_sign_in`), and only if it was started.
    let mut c = app.client();
    let s = start(&mut c).await?;
    let r = callback(&mut app.client(), &s, "replay", None).await;
    refused_with(&r, "browser_mismatch");
    let never = Started {
        state: "a-state-nobody-started".into(),
        nonce: String::new(),
        challenge: String::new(),
        binding: String::new(),
    };
    let r = callback(&mut c, &never, "replay", Some(&s.binding)).await;
    refused_with(&r, "state_unknown");

    // An attempt left too long expires.
    let mut c = app.client();
    let s = start(&mut c).await?;
    app.clock.advance(chrono::TimeDelta::minutes(11));
    let r = callback(&mut c, &s, "whatever", Some(&s.binding)).await;
    refused_with(&r, "login_expired");

    let reasons = failures(&app).await;
    for want in [
        "wrong_audience",
        "token_expired",
        "nonce_mismatch",
        "wrong_issuer",
        "bad_signature",
        "browser_mismatch",
        "state_unknown",
        "login_expired",
    ] {
        assert!(
            reasons.iter().any(|r| r == want),
            "{want} not audited: {reasons:?}"
        );
    }
    // No refused attempt made a user.
    let users = expect!(admin.get("/api/v1/users").await, StatusCode::OK);
    assert_eq!(
        users.json.as_array().map(Vec::len),
        Some(1),
        "{}",
        users.text
    );
    Ok(())
}

#[tokio::test]
async fn a_callback_from_another_browser_cannot_cancel_the_sign_in() -> R {
    let idp = FakeIdp::new();
    let app = app_with(&idp).await;
    let mut admin = app.admin().await;
    expect!(configure(&mut admin, json!({})).await, StatusCode::OK);

    let mut browser = app.client();
    let s = start(&mut browser).await?;
    idp.codes.lock().expect("lock").insert(
        "the-code".into(),
        Code {
            claims: claims(&app, "nora", &s.nonce, &[]),
            challenge: s.challenge.clone(),
        },
    );
    // Someone who learned or guessed the callback address: without the browser's binding, and
    // with a made-up one. Both are refused, and neither uses up the user's sign-in.
    let r = callback(&mut app.client(), &s, "the-code", None).await;
    refused_with(&r, "browser_mismatch");
    let r = callback(&mut app.client(), &s, "the-code", Some("made-up-binding")).await;
    refused_with(&r, "browser_mismatch");
    let users = expect!(admin.get("/api/v1/users").await, StatusCode::OK);
    assert_eq!(
        users.json.as_array().map(Vec::len),
        Some(1),
        "{}",
        users.text
    );

    // The browser that started it still signs in, to the page it came from.
    let r = callback(&mut browser, &s, "the-code", Some(&s.binding)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(location(&r), "/devices");
    let me = expect!(browser.get("/api/v1/auth/session").await, StatusCode::OK);
    assert!(me.text.contains("nora-name"), "{}", me.text);

    // Once.
    let r = callback(&mut browser, &s, "the-code", Some(&s.binding)).await;
    refused_with(&r, "state_unknown");
    Ok(())
}

#[tokio::test]
async fn rotated_keys_are_fetched_and_a_dead_provider_leaves_break_glass() -> R {
    let idp = FakeIdp::new();
    let app = app_with(&idp).await;
    let mut admin = app.admin().await;
    expect!(configure(&mut admin, json!({})).await, StatusCode::OK);
    let (_, r) = login(&app, &idp, |n| claims(&app, "carol", n, &[])).await?;
    assert_eq!(location(&r), "/devices");

    // The provider rotates its keys between two logins: the new key is fetched by its id.
    idp.rotate("k2");
    let (_, r) = login(&app, &idp, |n| claims(&app, "carol", n, &[])).await?;
    assert_eq!(location(&r), "/devices", "{}", r.text);

    // Single sign-on becomes required; the admin is the break-glass account.
    let me = expect!(admin.get("/api/v1/auth/session").await, StatusCode::OK);
    let aid = me.json["user"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let u = admin.get(&format!("/api/v1/users/{aid}")).await;
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{aid}"),
                json!({"version": u.json["version"], "break_glass": true})
            )
            .await,
        StatusCode::OK
    );
    expect!(
        configure(&mut admin, json!({"require_oidc": true})).await,
        StatusCode::OK
    );

    // The provider goes down: single sign-on says so, the break-glass password still works.
    idp.down.store(true, Ordering::SeqCst);
    app.state.oidc.forget();
    let r = app.client().get("/api/v1/auth/oidc/start").await;
    refused_with(&r, "provider_unavailable");
    let mut bg = app.client();
    let r = bg
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let providers = expect!(
        app.client().get("/api/v1/auth/providers").await,
        StatusCode::OK
    );
    assert_eq!(providers.json["password_for_everyone"], false);
    Ok(())
}
