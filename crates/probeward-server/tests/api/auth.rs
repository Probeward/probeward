use crate::common::{ADMIN_PASSWORD, App, R, USER_PASSWORD};
use crate::expect;
use axum::http::{Method, StatusCode, header};
use chrono::TimeDelta;
use probeward_server::auth::totp;
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn setup_runs_once_and_logs_the_admin_in() -> R {
    let app = App::new().await;
    let mut c = app.client();
    let r = expect!(c.get("/api/v1/setup").await, StatusCode::OK);
    assert_eq!(r.json["needed"], true);

    // Weak passwords are refused with the field named.
    let r = expect!(
        c.post(
            "/api/v1/setup",
            json!({"username": "admin", "password": "short"})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "password");

    let r = expect!(
        c.post(
            "/api/v1/setup",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(r.json["user"]["role"], "admin");
    let cookie = r
        .headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    assert!(cookie.contains("Path=/"), "{cookie}");
    let r = expect!(c.get("/api/v1/auth/session").await, StatusCode::OK);
    assert_eq!(r.json["authenticated"], true);

    let mut other = app.client();
    let r = expect!(
        other
            .post(
                "/api/v1/setup",
                json!({"username": "mallory", "password": "a different long one"})
            )
            .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "setup_done");
    let r = expect!(c.get("/api/v1/setup").await, StatusCode::OK);
    assert_eq!(r.json["needed"], false);
    assert!(
        app.audit_actions()
            .await
            .contains(&"setup.complete".to_owned())
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_setup_creates_exactly_one_admin() -> R {
    let app = App::new().await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let mut c = app.client();
        tasks.push(tokio::spawn(async move {
            c.post(
                "/api/v1/setup",
                json!({"username": format!("admin{i}"), "password": ADMIN_PASSWORD}),
            )
            .await
            .status
        }));
    }
    let mut created = 0;
    for t in tasks {
        let s = t.await?;
        if s == StatusCode::CREATED {
            created += 1;
        } else {
            assert_eq!(s, StatusCode::CONFLICT);
        }
    }
    assert_eq!(created, 1);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(app.db.pool())
        .await?;
    assert_eq!(n, 1);
    Ok(())
}

#[tokio::test]
async fn login_failures_are_audited_and_throttled_per_user() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    expect!(
        admin.post("/api/v1/auth/logout", json!({})).await,
        StatusCode::OK
    );
    let mut c = app.client();
    for _ in 0..5 {
        let r = expect!(
            c.post(
                "/api/v1/auth/login",
                json!({"username": "admin", "password": "wrong password here"})
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(r.code(), "invalid_credentials");
    }
    // Unknown users answer the same way.
    let r = expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": "nobody", "password": "wrong password here"})
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(r.code(), "invalid_credentials");
    // The sixth failure for the same user starts the delay; even the right password waits.
    let r = c
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": "wrong password here"}),
        )
        .await;
    assert!(
        r.status == StatusCode::UNAUTHORIZED || r.status == StatusCode::TOO_MANY_REQUESTS,
        "{}",
        r.text
    );
    let r = expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(r.headers.contains_key(header::RETRY_AFTER));
    assert!(r.json["error"]["retry_after_secs"].as_u64().unwrap_or(0) > 0);

    app.clock.advance(TimeDelta::hours(2));
    expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let actions = app.audit_actions().await;
    assert!(actions.iter().filter(|a| *a == "auth.login_failed").count() >= 6);
    assert!(actions.contains(&"auth.login_throttled".to_owned()));
    assert!(actions.contains(&"auth.login".to_owned()));
    Ok(())
}

#[tokio::test]
async fn sessions_slide_expire_and_end_on_logout() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let idle = app.state.config.session_idle;
    // Activity within the idle window keeps the session alive.
    for _ in 0..3 {
        app.clock.advance(idle - TimeDelta::minutes(1));
        expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    }
    app.clock.advance(idle + TimeDelta::minutes(1));
    let r = expect!(c.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "unauthenticated");

    // The absolute limit holds however busy the session is.
    let mut c = app.client();
    expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let max = app.state.config.session_max;
    let step = idle - TimeDelta::minutes(1);
    let mut elapsed = TimeDelta::zero();
    while elapsed + step < max {
        app.clock.advance(step);
        elapsed += step;
        expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    }
    app.clock.advance(step);
    expect!(c.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);

    let mut c = app.client();
    expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let token = c.cookie.clone();
    expect!(
        c.post("/api/v1/auth/logout", json!({})).await,
        StatusCode::OK
    );
    assert!(c.cookie.is_none());
    // The old token is dead on the server too, not just forgotten by the client.
    c.cookie = token;
    expect!(c.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn csrf_header_is_required_on_changes() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    c.csrf = false;
    let probe = app.local_probe().await;
    let r = expect!(
        c.post("/api/v1/groups", json!({"parent": probe, "name": "x"}))
            .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(r.code(), "csrf_header_missing");
    // Reads do not need it.
    expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn roles_are_enforced_and_the_last_admin_is_protected() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut viewer = app.user(&mut admin, "vera", "viewer").await;
    let mut operator = app.user(&mut admin, "otto", "operator").await;
    let probe = app.local_probe().await;

    expect!(viewer.get("/api/v1/tree").await, StatusCode::OK);
    let r = expect!(
        viewer
            .post("/api/v1/groups", json!({"parent": probe, "name": "x"}))
            .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(r.code(), "forbidden");
    expect!(
        operator
            .post("/api/v1/groups", json!({"parent": probe, "name": "x"}))
            .await,
        StatusCode::CREATED
    );
    expect!(operator.get("/api/v1/users").await, StatusCode::FORBIDDEN);
    expect!(operator.get("/api/v1/audit").await, StatusCode::FORBIDDEN);
    expect!(admin.get("/api/v1/audit").await, StatusCode::OK);
    expect!(
        app.client().get("/api/v1/tree").await,
        StatusCode::UNAUTHORIZED
    );

    // The only admin cannot demote or disable themselves.
    let me = expect!(admin.get("/api/v1/auth/session").await, StatusCode::OK);
    let id = me.json["user"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let version = me.json["user"]["version"].as_i64().unwrap_or_default();
    let r = expect!(
        admin
            .patch(
                &format!("/api/v1/users/{id}"),
                json!({"version": version, "role": "viewer"})
            )
            .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "last_admin");
    let r = expect!(
        admin
            .patch(
                &format!("/api/v1/users/{id}"),
                json!({"version": version, "disabled": true})
            )
            .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "last_admin");

    // Disabling a user ends their sessions at once.
    let users = expect!(admin.get("/api/v1/users").await, StatusCode::OK);
    let vera = users
        .json
        .as_array()
        .and_then(|a| a.iter().find(|u| u["username"] == "vera"))
        .cloned()
        .unwrap_or_default();
    expect!(
        admin
            .patch(
                &format!("/api/v1/users/{}", vera["id"].as_str().unwrap_or_default()),
                json!({"version": vera["version"], "disabled": true})
            )
            .await,
        StatusCode::OK
    );
    expect!(viewer.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn changing_the_password_ends_other_sessions() -> R {
    let app = App::new().await;
    let mut a = app.admin().await;
    let mut b = app.client();
    expect!(
        b.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let r = expect!(
        a.post(
            "/api/v1/auth/password",
            json!({"current_password": "not it at all", "new_password": USER_PASSWORD})
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(r.code(), "wrong_password");
    expect!(
        a.post(
            "/api/v1/auth/password",
            json!({"current_password": ADMIN_PASSWORD, "new_password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    expect!(a.get("/api/v1/tree").await, StatusCode::OK);
    expect!(b.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn totp_login_with_codes_and_single_use_recovery_codes() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let r = expect!(
        c.post(
            "/api/v1/auth/totp/enrol",
            json!({"password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let secret = r.json["secret"].as_str().unwrap_or_default().to_owned();
    assert!(
        r.json["provisioning_uri"]
            .as_str()
            .unwrap_or_default()
            .starts_with("otpauth://totp/")
    );
    let code = totp::current_code(&secret, app.state.now()).unwrap_or_default();
    let r = expect!(
        c.post("/api/v1/auth/totp/confirm", json!({"code": code}))
            .await,
        StatusCode::OK
    );
    let codes: Vec<String> = r.json["recovery_codes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(codes.len(), 10);

    // A password alone now yields a pending session that can do nothing but the second factor.
    let mut d = app.client();
    let r = expect!(
        d.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["authenticated"], false);
    assert_eq!(r.json["second_factor_required"], true);
    expect!(d.get("/api/v1/tree").await, StatusCode::UNAUTHORIZED);
    let r = expect!(
        d.post(
            "/api/v1/auth/login/second-factor",
            json!({"code": "000000"})
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(r.code(), "invalid_code");
    // The code used for confirmation cannot be replayed in the same time step.
    app.clock.advance(TimeDelta::seconds(30));
    let code = totp::current_code(&secret, app.state.now()).unwrap_or_default();
    expect!(
        d.post("/api/v1/auth/login/second-factor", json!({"code": code}))
            .await,
        StatusCode::OK
    );
    expect!(d.get("/api/v1/tree").await, StatusCode::OK);

    // A recovery code works once.
    for (i, expected) in [StatusCode::OK, StatusCode::UNAUTHORIZED]
        .into_iter()
        .enumerate()
    {
        let mut e = app.client();
        expect!(
            e.post(
                "/api/v1/auth/login",
                json!({"username": "admin", "password": ADMIN_PASSWORD})
            )
            .await,
            StatusCode::OK
        );
        let r = e
            .post(
                "/api/v1/auth/login/second-factor",
                json!({"recovery_code": codes[0].to_uppercase()}),
            )
            .await;
        assert_eq!(r.status, expected, "attempt {i}: {}", r.text);
    }
    Ok(())
}

#[tokio::test]
async fn forwarded_for_is_trusted_only_from_configured_proxies() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let probe = app.local_probe().await;
    // From the loopback proxy: the forwarded address is recorded.
    let r = c
        .request_with_header(
            Method::POST,
            "/api/v1/groups",
            Some(json!({"parent": probe, "name": "via proxy"})),
            Some(("x-forwarded-for", "203.0.113.7")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    // From an untrusted peer the header is ignored.
    c.peer = SocketAddr::from(([198, 51, 100, 2], 5000));
    let r = c
        .request_with_header(
            Method::POST,
            "/api/v1/groups",
            Some(json!({"parent": app.local_probe().await, "name": "direct"})),
            Some(("x-forwarded-for", "203.0.113.8")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ips: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT host(source_ip) FROM audit_log WHERE action = 'group.create' ORDER BY id",
    )
    .fetch_all(app.db.pool())
    .await?;
    assert_eq!(
        ips,
        vec![
            Some("203.0.113.7".to_owned()),
            Some("198.51.100.2".to_owned())
        ]
    );
    Ok(())
}

#[tokio::test]
async fn security_headers_are_on_every_response() -> R {
    let app = App::new().await;
    let mut c = app.client();
    for path in [
        "/api/v1/setup",
        "/api/v1/nope",
        "/",
        "/healthz",
        "/api/docs",
    ] {
        let r = c.get(path).await;
        let csp = r
            .headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'"), "{path}: {csp}");
        assert!(csp.contains("default-src 'self'"), "{path}: {csp}");
        assert_eq!(
            r.headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .map(|v| v.as_bytes()),
            Some(&b"nosniff"[..]),
            "{path}"
        );
        assert_eq!(
            r.headers.get(header::REFERRER_POLICY).map(|v| v.as_bytes()),
            Some(&b"no-referrer"[..]),
            "{path}"
        );
    }
    Ok(())
}
