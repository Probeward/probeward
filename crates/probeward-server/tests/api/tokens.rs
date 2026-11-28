//! Personal API tokens: creation, the role cap, bearer authentication without CSRF or cookies,
//! revocation, expiry, a disabled owner, throttling and the audit trail. And that a token
//! appears nowhere after it was shown.

use crate::common::{ADMIN_PASSWORD, App, Client, R, fixture};
use crate::expect;
use crate::leaks::capture;
use axum::http::{StatusCode, header};
use chrono::{Duration, Utc};
use probeward_server::runtime::housekeeping;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

async fn make_token(c: &mut Client, name: &str, role: &str) -> (String, String) {
    let r = expect!(
        c.post("/api/v1/tokens", json!({"name": name, "role": role}))
            .await,
        StatusCode::CREATED
    );
    (
        r.json["secret"].as_str().unwrap_or_default().to_owned(),
        r.json["id"].as_str().unwrap_or_default().to_owned(),
    )
}

fn bearer(app: &App, secret: &str) -> Client {
    let mut c = app.client();
    c.bearer = Some(secret.to_owned());
    // A token request carries no CSRF header; the server must not need one.
    c.csrf = false;
    c
}

#[tokio::test]
async fn a_token_is_shown_once_and_stored_only_as_a_hash() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let r = expect!(
        admin
            .post(
                "/api/v1/tokens",
                json!({"name": "backup check", "role": "operator"})
            )
            .await,
        StatusCode::CREATED
    );
    let secret = r.json["secret"].as_str().unwrap_or_default().to_owned();
    assert!(secret.starts_with("pwt_") && secret.len() == 47, "{secret}");
    assert_eq!(r.json["status"], "active");
    assert_eq!(r.json["role"], "operator");
    assert!(
        secret.contains(
            r.json["hint"]
                .as_str()
                .unwrap_or("?")
                .trim_start_matches("pwt_")
                .trim_end_matches('…')
        )
    );

    // The list never has it again, nor a way to get it.
    let list = expect!(admin.get("/api/v1/tokens").await, StatusCode::OK);
    assert_eq!(list.json.as_array().map(Vec::len), Some(1));
    assert!(!list.text.contains(&secret));
    assert!(list.json[0].get("secret").is_none());
    let id = r.json["id"].as_str().unwrap_or_default();
    assert!(
        !admin
            .get(&format!("/api/v1/tokens/{id}"))
            .await
            .status
            .is_success()
    );

    // The database holds the SHA-256 and nothing else of it.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
        .fetch_one(app.db.pool())
        .await?;
    assert_eq!(stored, Sha256::digest(secret.as_bytes()).to_vec());
    let rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(t)::text FROM api_tokens t")
        .fetch_all(app.db.pool())
        .await?;
    assert!(rows.iter().all(|r| !r.contains(&secret)));
    Ok(())
}

#[tokio::test]
async fn a_token_works_without_csrf_header_or_cookie_and_cookie_sessions_still_need_csrf() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let (secret, _) = make_token(&mut admin, "ci", "operator").await;
    let mut t = bearer(&app, &secret);

    // A read, and a change, with nothing but the header.
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);
    let made = t
        .post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "From a script"}),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    assert!(
        made.headers.get(header::SET_COOKIE).is_none(),
        "a token request must not get a session cookie"
    );
    assert!(t.cookie.is_none());

    // The same change from a cookie session without the header is refused, as before.
    admin.csrf = false;
    let refused = admin
        .post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "No header"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "csrf_header_missing");

    // A token beats a cookie, and its role is the token's.
    let (viewer_secret, _) = {
        admin.csrf = true;
        make_token(&mut admin, "read only", "viewer").await
    };
    let mut both = bearer(&app, &viewer_secret);
    both.cookie = admin.cookie.clone();
    let r = both
        .post("/api/v1/groups", json!({"parent": probe, "name": "Sneaky"}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.code(), "forbidden");
    Ok(())
}

#[tokio::test]
async fn a_token_can_never_exceed_its_owners_role() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut viewer = app.user(&mut admin, "vera", "viewer").await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;

    let r = viewer
        .post("/api/v1/tokens", json!({"name": "up", "role": "operator"}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert_eq!(r.json["error"]["fields"][0]["field"], "role");
    let r = operator
        .post("/api/v1/tokens", json!({"name": "up", "role": "admin"}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // At or below is fine.
    make_token(&mut operator, "same", "operator").await;
    make_token(&mut operator, "lower", "viewer").await;
    make_token(&mut viewer, "own", "viewer").await;

    // An owner who is demoted later takes their tokens down with them.
    let (secret, _) = make_token(&mut operator, "demoted soon", "operator").await;
    let mut t = bearer(&app, &secret);
    let probe = app.local_probe().await;
    expect!(
        t.post("/api/v1/groups", json!({"parent": probe, "name": "ok"}))
            .await,
        StatusCode::CREATED
    );
    let users = admin.get("/api/v1/users").await;
    let olga = users
        .json
        .as_array()
        .and_then(|a| a.iter().find(|u| u["username"] == "olga"))
        .cloned()
        .unwrap_or_default();
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{}", olga["id"].as_str().unwrap_or_default()),
                json!({"version": olga["version"], "role": "viewer"})
            )
            .await,
        StatusCode::OK
    );
    let r = t
        .post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "now refused"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_disabled_or_deleted_owners_tokens_stop_at_once() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut olga = app.user(&mut admin, "olga", "operator").await;
    let (secret, _) = make_token(&mut olga, "script", "operator").await;
    let mut t = bearer(&app, &secret);
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);

    let users = admin.get("/api/v1/users").await;
    let u = users
        .json
        .as_array()
        .and_then(|a| a.iter().find(|u| u["username"] == "olga"))
        .cloned()
        .unwrap_or_default();
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{}", u["id"].as_str().unwrap_or_default()),
                json!({"version": u["version"], "disabled": true})
            )
            .await,
        StatusCode::OK
    );
    let r = t.get("/api/v1/tree").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert_eq!(r.code(), "invalid_token");
    // Enabled again: the token never stopped existing, so it works again.
    let users = admin.get("/api/v1/users").await;
    let u = users
        .json
        .as_array()
        .and_then(|a| a.iter().find(|u| u["username"] == "olga"))
        .cloned()
        .unwrap_or_default();
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{}", u["id"].as_str().unwrap_or_default()),
                json!({"version": u["version"], "disabled": false})
            )
            .await,
        StatusCode::OK
    );
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);

    // A deleted user takes the tokens with them.
    let id = probeward_model::UserId(u["id"].as_str().unwrap_or_default().parse()?);
    app.state.store.users().delete(id).await?;
    assert_eq!(t.get("/api/v1/tree").await.status, StatusCode::UNAUTHORIZED);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens")
        .fetch_one(app.db.pool())
        .await?;
    assert_eq!(left, 0);
    Ok(())
}

#[tokio::test]
async fn revoking_is_immediate_and_limited_to_the_owner_and_administrators() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut olga = app.user(&mut admin, "olga", "operator").await;
    let mut vera = app.user(&mut admin, "vera", "viewer").await;
    let (secret, id) = make_token(&mut olga, "olga's", "operator").await;
    let mut t = bearer(&app, &secret);
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);

    // Another ordinary user sees nothing of it and cannot revoke it.
    assert_eq!(vera.get("/api/v1/tokens").await.json, json!([]));
    let r = vera.delete(&format!("/api/v1/tokens/{id}")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        vera.get("/api/v1/tokens?all=true").await.status,
        StatusCode::FORBIDDEN
    );
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);

    // An administrator sees everyone's and revokes one.
    let all = expect!(admin.get("/api/v1/tokens?all=true").await, StatusCode::OK);
    assert_eq!(all.json[0]["owner"], "olga");
    let r = expect!(
        admin.delete(&format!("/api/v1/tokens/{id}")).await,
        StatusCode::OK
    );
    assert_eq!(r.json["status"], "revoked");
    let r = t.get("/api/v1/tree").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text.contains("revoked"));
    // Revoking again is harmless.
    expect!(
        olga.delete(&format!("/api/v1/tokens/{id}")).await,
        StatusCode::OK
    );
    let actions = app.audit_actions().await;
    assert_eq!(
        actions.iter().filter(|a| *a == "token.revoke").count(),
        1,
        "{actions:?}"
    );
    Ok(())
}

#[tokio::test]
async fn expiry_stops_the_token_and_is_audited_once() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let soon = Utc::now() + Duration::hours(2);
    let r = expect!(
        admin
            .post(
                "/api/v1/tokens",
                json!({"name": "short", "role": "viewer", "expires_at": soon})
            )
            .await,
        StatusCode::CREATED
    );
    let secret = r.json["secret"].as_str().unwrap_or_default().to_owned();
    let r = admin
        .post(
            "/api/v1/tokens",
            json!({"name": "past", "role": "viewer", "expires_at": Utc::now() - Duration::hours(1)}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let mut t = bearer(&app, &secret);
    expect!(t.get("/api/v1/tree").await, StatusCode::OK);

    app.clock.advance(Duration::hours(3) + Duration::days(0));
    // The clock of the fixture started at the real time, so the token expired in its own time.
    let r = t.get("/api/v1/tree").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert!(r.text.contains("expired"));
    let _ = t.get("/api/v1/tree").await;
    // A second token that nobody used: the housekeeping sweep records its expiry.
    let r = expect!(
        admin
            .post(
                "/api/v1/tokens",
                json!({"name": "unused", "role": "viewer", "expires_at": app.state.now() + Duration::hours(1)})
            )
            .await,
        StatusCode::CREATED
    );
    let _ = r;
    app.clock.advance(Duration::hours(2));
    let report = housekeeping::run_once(&app.state, app.state.now()).await;
    assert_eq!(report.tokens_expired, 1, "{report:?}");
    let report = housekeeping::run_once(&app.state, app.state.now()).await;
    assert_eq!(report.tokens_expired, 0);
    let actions = app.audit_actions().await;
    assert_eq!(
        actions.iter().filter(|a| *a == "token.expire").count(),
        2,
        "{actions:?}"
    );
    let list = admin.get("/api/v1/tokens").await;
    assert!(
        list.json
            .as_array()
            .is_some_and(|a| a.iter().all(|t| t["status"] == "expired"))
    );
    Ok(())
}

#[tokio::test]
async fn failed_token_attempts_are_throttled_per_address_and_login_is_not() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let (good, _) = make_token(&mut admin, "ok", "viewer").await;
    let mut bad = bearer(&app, "pwt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    for i in 0..10 {
        let r = bad.get("/api/v1/tree").await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "attempt {i}: {}",
            r.text
        );
    }
    // The eleventh attempt is refused without being looked at, and so is a good token from the
    // same address while it waits.
    let r = bad.get("/api/v1/tree").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    assert!(r.headers.get(header::RETRY_AFTER).is_some());
    let mut ok = bearer(&app, &good);
    assert_eq!(
        ok.get("/api/v1/tree").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another address is unaffected, and so is a password login from the same one.
    ok.peer = std::net::SocketAddr::from(([203, 0, 113, 9], 40000));
    expect!(ok.get("/api/v1/tree").await, StatusCode::OK);
    let mut login = app.client();
    expect!(
        login
            .post(
                "/api/v1/auth/login",
                json!({"username": "admin", "password": ADMIN_PASSWORD})
            )
            .await,
        StatusCode::OK
    );
    // The wait ends.
    app.clock.advance(Duration::seconds(2));
    let mut again = bearer(&app, &good);
    expect!(again.get("/api/v1/tree").await, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_token_cannot_manage_tokens_passwords_or_sessions() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let (secret, _) = make_token(&mut admin, "all powerful", "admin").await;
    let mut t = bearer(&app, &secret);
    for (method, path) in [
        ("POST", "/api/v1/tokens"),
        ("POST", "/api/v1/auth/password"),
        ("POST", "/api/v1/auth/logout-others"),
        ("POST", "/api/v1/auth/totp/enrol"),
        ("GET", "/api/v1/events"),
    ] {
        let r = match method {
            "GET" => t.get(path).await,
            _ => t.post(path, json!({"name": "x", "role": "viewer"})).await,
        };
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            r.text
        );
        assert_eq!(r.code(), "token_not_allowed", "{path}");
    }
    // Reading who it is works.
    let r = expect!(t.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(r.json["authenticated"], true);
    // Administration that is not about accounts works for an admin token.
    expect!(t.get("/api/v1/audit").await, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn changes_made_with_a_token_are_audited_with_the_token_and_its_owner() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut olga = app.user(&mut admin, "olga", "operator").await;
    let (secret, id) = make_token(&mut olga, "deploy script", "operator").await;
    let mut t = bearer(&app, &secret);
    let probe = app.local_probe().await;
    expect!(
        t.post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "Made by script"})
        )
        .await,
        StatusCode::CREATED
    );
    let audit = expect!(admin.get("/api/v1/audit?limit=100").await, StatusCode::OK);
    let entries = audit.json["items"].as_array().cloned().unwrap_or_default();
    let created = entries
        .iter()
        .find(|e| e["action"] == "group.create")
        .cloned()
        .unwrap_or_default();
    let name = created["actor"]["name"].as_str().unwrap_or_default();
    assert!(name.contains("olga"), "{name}");
    assert!(name.contains("deploy script"), "{name}");
    assert!(name.contains(&id), "{name}");
    assert_eq!(
        created["actor"]["user_id"],
        entries
            .iter()
            .find(|e| e["action"] == "token.create")
            .map(|e| e["actor"]["user_id"].clone())
            .unwrap_or(Value::Null),
        "the actor is the owner"
    );
    assert!(entries.iter().any(|e| e["action"] == "token.create"));
    let _ = secret;
    Ok(())
}

/// The pattern of `leaks.rs`: after the secret was shown once, search everywhere.
#[tokio::test]
async fn a_token_appears_nowhere_after_it_was_shown() -> R {
    let logs = capture();
    let app = App::new().await;
    let mut events = app.state.events.subscribe();
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut seen: Vec<(String, String)> = Vec::new();

    let (secret, id) = make_token(&mut admin, "leak check", "admin").await;
    let mut t = bearer(&app, &secret);
    // Use it every way: reads, changes, refusals, failures.
    for p in [
        "/api/v1/tree",
        "/api/v1/tokens",
        "/api/v1/tokens?all=true",
        "/api/v1/audit?limit=500",
        "/api/v1/timeline?limit=500",
        "/api/v1/system/status",
        "/api/v1/settings",
        "/api/v1/openapi.json",
    ] {
        let r = t.get(p).await;
        assert!(r.status.is_success(), "{p}: {}", r.text);
        seen.push((p.to_owned(), r.text));
    }
    let r = t
        .patch(
            &format!("/api/v1/sensors/{}", f.ping),
            json!({"name": "Renamed by a token", "version": 1}),
        )
        .await;
    seen.push(("sensor update".to_owned(), r.text));
    let r = t
        .post("/api/v1/tokens", json!({"name": "x", "role": "viewer"}))
        .await;
    seen.push(("refused token creation".to_owned(), r.text));
    let r = t
        .post("/api/v1/groups", json!({"parent": null, "name": 1}))
        .await;
    seen.push(("bad body".to_owned(), r.text));
    // A wrong token that shares a prefix with the real one.
    let mut wrong = bearer(&app, &format!("{}x", &secret[..secret.len() - 1]));
    let r = wrong.get("/api/v1/tree").await;
    seen.push(("wrong token".to_owned(), r.text));
    let r = admin.delete(&format!("/api/v1/tokens/{id}")).await;
    seen.push(("revoke".to_owned(), r.text));
    let r = t.get("/api/v1/tree").await;
    seen.push(("revoked token".to_owned(), r.text));
    let r = admin.get("/api/v1/audit?limit=500").await;
    seen.push(("audit after".to_owned(), r.text));

    for (what, text) in &seen {
        assert!(!text.contains(&secret), "{what} contains the token: {text}");
        let random = &secret["pwt_".len()..];
        assert!(
            !text.contains(random),
            "{what} contains the token's random part"
        );
    }
    for table in [
        "audit_log",
        "timeline",
        "settings",
        "sessions",
        "login_throttle",
        "users",
        "api_tokens",
    ] {
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT row_to_json(t)::text FROM {table} t"))
                .fetch_all(app.db.pool())
                .await?;
        for row in rows {
            assert!(!row.contains(&secret), "{table} contains the token: {row}");
        }
    }
    while let Ok(e) = events.try_recv() {
        assert!(!serde_json::to_string(&e)?.contains(&secret));
    }
    let log = logs.text();
    assert!(log.contains("request"), "no log output was captured");
    assert!(!log.contains(&secret), "the logs contain the token");
    assert!(
        !log.contains(&secret["pwt_".len()..]),
        "the logs contain the token's random part"
    );
    Ok(())
}
