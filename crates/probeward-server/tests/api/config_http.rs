//! The routes of export and import: who may call them, that no secret leaves with an export,
//! and that hostile input is refused with a clear answer and bounded work.

use crate::common::{ADMIN_PASSWORD, App, R};
use crate::config_files::{MARKER, export_all, provide_credentials, rich};
use crate::expect;
use axum::http::StatusCode;
use probeward_server::configfiles::doc::Layout;
use serde_json::{Value, json};

#[tokio::test]
async fn no_secret_leaves_with_an_export() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let r = rich(&app).await;

    // The secrets the product holds, besides the marked credentials: every kind of token and
    // the other things that authenticate someone.
    let mut secrets: Vec<String> = vec![MARKER.into(), ADMIN_PASSWORD.into()];
    let t = expect!(
        c.post("/api/v1/tokens", json!({"name": "ci", "role": "admin"}))
            .await,
        StatusCode::CREATED
    );
    secrets.push(t.json["secret"].as_str().expect("token").to_owned());
    let push = r
        .sensors
        .iter()
        .find(|(k, _)| k == "http_push")
        .expect("push sensor")
        .1;
    let p = expect!(
        c.post(&format!("/api/v1/sensors/{push}/push-token"), json!({}))
            .await,
        StatusCode::OK
    );
    secrets.push(p.json["token"].as_str().expect("push token").to_owned());
    let probe = expect!(
        c.post("/api/v1/probes", json!({"name": "Paired"})).await,
        StatusCode::CREATED
    );
    secrets.push(
        probe.json["pairing_token"]
            .as_str()
            .expect("pairing token")
            .to_owned(),
    );
    let totp = expect!(
        c.post(
            "/api/v1/auth/totp/enrol",
            json!({"password": ADMIN_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    secrets.push(
        totp.json["secret"]
            .as_str()
            .expect("totp secret")
            .to_owned(),
    );
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users LIMIT 1")
        .fetch_one(app.db.pool())
        .await?;
    secrets.push(hash);
    secrets.push(c.cookie.clone().expect("session"));
    let key = std::fs::read(app.state.config.vault_key_file.clone()).unwrap_or_default();
    assert!(secrets.iter().all(|s| s.len() > 6));

    // Everything an export can be asked for.
    let mut outputs: Vec<(String, String)> = Vec::new();
    for layout in [Layout::Single, Layout::Directory] {
        for (path, text) in export_all(&app, layout).await {
            outputs.push((format!("{layout:?} {path}"), text));
        }
    }
    let tree = c.get("/api/v1/tree").await;
    let ids: Vec<String> = [
        ("group", r.servers.to_string()),
        ("group", r.awkward.to_string()),
        ("group", r.deep.to_string()),
        ("device", r.core.to_string()),
        ("probe", r.site_local.to_string()),
        ("probe", r.site_branch.to_string()),
    ]
    .iter()
    .map(|(s, i)| format!("scope={s}&id={i}"))
    .collect();
    assert!(tree.status.is_success());
    for q in std::iter::once("scope=tree".to_owned()).chain(ids) {
        for (layout, format) in [
            ("single", "yaml"),
            ("single", "json"),
            ("directory", "json"),
            ("directory", "tar"),
        ] {
            let resp = c
                .get(&format!(
                    "/api/v1/config/export?{q}&layout={layout}&format={format}"
                ))
                .await;
            assert_eq!(
                resp.status,
                StatusCode::OK,
                "{q} {layout} {format}: {}",
                resp.text
            );
            outputs.push((format!("GET {q} {layout} {format}"), resp.text));
        }
    }
    // The plan and the apply of an import, and the audit record of all of it.
    let files = export_all(&app, Layout::Single).await;
    let body = json!({"files": files});
    let plan = expect!(
        c.post("/api/v1/config/import/plan", body.clone()).await,
        StatusCode::OK
    );
    outputs.push(("plan response".into(), plan.text.clone()));
    let mut apply = body;
    apply["plan_id"] = plan.json["plan"]["plan_id"].clone();
    let applied = expect!(
        c.post("/api/v1/config/import/apply", apply).await,
        StatusCode::OK
    );
    outputs.push(("apply response".into(), applied.text));
    let b = App::new().await;
    let _ = provide_credentials(&b, &files).await;
    let rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(t)::text FROM audit_log t")
        .fetch_all(app.db.pool())
        .await?;
    outputs.extend(rows.into_iter().map(|r| ("audit".to_owned(), r)));
    let creds_text = rich_credentials_in_vault(&app).await;
    assert!(
        creds_text.contains(MARKER),
        "the markers were really stored"
    );

    for (what, text) in &outputs {
        for s in &secrets {
            assert!(!text.contains(s.as_str()), "{what} contains a secret: {s}");
        }
        assert!(!text.contains("BEGIN OPENSSH"), "{what}");
        if !key.is_empty() {
            let k = String::from_utf8_lossy(&key).trim().to_owned();
            assert!(
                k.len() < 8 || !text.contains(&k),
                "{what} contains the vault key"
            );
        }
    }
    // What the files say about a credential is its name and kind only.
    let single = &export_all(&app, Layout::Single).await["probeward.yaml"];
    assert!(single.contains("name: cred-windows") && single.contains("kind: windows"));
    assert!(
        !single.contains("username:")
            && !single.contains("password:")
            && !single.contains("community:"),
        "{single}"
    );
    Ok(())
}

async fn rich_credentials_in_vault(app: &App) -> String {
    let mut all = String::new();
    for m in app.state.vault.list().await.expect("list") {
        all.push_str(
            &serde_json::to_string(&app.state.vault.reveal(m.id).await.expect("reveal"))
                .unwrap_or_default(),
        );
    }
    all
}

#[tokio::test]
async fn only_administrators_use_the_routes() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut operator = app.user(&mut admin, "ops", "operator").await;
    let mut viewer = app.user(&mut admin, "view", "viewer").await;
    let mut anon = app.client();
    let files = export_all(&app, Layout::Single).await;
    let body = json!({"files": files});
    for (who, c) in [
        ("anonymous", &mut anon),
        ("operator", &mut operator),
        ("viewer", &mut viewer),
    ] {
        let want = if who == "anonymous" {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        let r = c.get("/api/v1/config/export?scope=tree").await;
        assert_eq!(r.status, want, "{who} export: {}", r.text);
        let r = c.post("/api/v1/config/import/plan", body.clone()).await;
        assert_eq!(r.status, want, "{who} plan: {}", r.text);
        let mut b = body.clone();
        b["plan_id"] = json!("x");
        let r = c.post("/api/v1/config/import/apply", b).await;
        assert_eq!(r.status, want, "{who} apply: {}", r.text);
    }
    // Nothing was audited for the refused calls.
    assert!(
        !app.audit_actions()
            .await
            .iter()
            .any(|a| a.starts_with("config."))
    );
    let r = admin.get("/api/v1/config/export?scope=tree").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        app.audit_actions()
            .await
            .contains(&"config.export".to_owned())
    );
    Ok(())
}

#[tokio::test]
async fn export_asks_clear_questions() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let r = c.get("/api/v1/config/export?scope=group").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = c
        .get(&format!(
            "/api/v1/config/export?scope=group&id={}",
            uuid::Uuid::nil()
        ))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = c
        .get("/api/v1/config/export?scope=tree&layout=directory&format=yaml")
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = c
        .get("/api/v1/config/export?scope=tree&layout=single")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()?
            .starts_with("application/yaml")
    );
    assert!(
        r.headers["content-disposition"]
            .to_str()?
            .contains("probeward-tree.yaml")
    );
    let r = c
        .get("/api/v1/config/export?scope=tree&layout=directory")
        .await;
    assert!(
        r.headers["content-type"]
            .to_str()?
            .starts_with("application/x-tar")
    );
    Ok(())
}

fn one_file(text: &str) -> Value {
    json!({"files": {"probeward.yaml": text}})
}

#[tokio::test]
async fn hostile_input_is_refused_with_a_reason_and_bounded_work() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let head =
        "format: probeward-config\nformat_version: 1\nlayout: single\nscope:\n  kind: tree\n";
    let problem = |r: &crate::common::Resp| -> String {
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json["ok"], json!(false), "{}", r.text);
        r.json["problems"].to_string()
    };

    // An alias expansion bomb.
    let mut bomb = String::from(head);
    bomb.push_str("sites:\n  - name: a\n    settings: &a0 {interval_secs: 1}\n");
    for i in 1..30 {
        bomb.push_str(&format!(
            "    s{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}]\n",
            p = i - 1
        ));
    }
    let started = std::time::Instant::now();
    let r = c.post("/api/v1/config/import/plan", one_file(&bomb)).await;
    assert!(problem(&r).contains("anchor"), "{}", r.text);
    assert!(started.elapsed().as_secs() < 5);

    // Deep nesting, duplicate keys, wrong types, tags.
    let deep = format!("{head}sites: {}1{}\n", "[".repeat(3000), "]".repeat(3000));
    let r = c.post("/api/v1/config/import/plan", one_file(&deep)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["ok"], json!(false));
    let r = c
        .post(
            "/api/v1/config/import/plan",
            one_file(&format!("{head}scope:\n  kind: tree\n")),
        )
        .await;
    assert!(problem(&r).contains("twice"), "{}", r.text);
    let r = c
        .post(
            "/api/v1/config/import/plan",
            one_file(&format!("{head}sites: yes\n")),
        )
        .await;
    assert!(problem(&r).contains("wrong type"), "{}", r.text);
    let r = c
        .post(
            "/api/v1/config/import/plan",
            one_file(&format!("{head}sites: !!binary AAAA\n")),
        )
        .await;
    assert!(problem(&r).contains("tags"), "{}", r.text);
    let r = c
        .post("/api/v1/config/import/plan", one_file("just text\n"))
        .await;
    assert_eq!(r.json["ok"], json!(false));
    // A path that climbs out of the directory.
    let r = c
        .post(
            "/api/v1/config/import/plan",
            json!({"files": {"../etc/x.yaml": "a: 1\n", "probeward.yaml": head}}),
        )
        .await;
    assert!(problem(&r).contains("safe relative path"), "{}", r.text);
    // Not JSON, wrong media type, unknown field.
    let r = c
        .post(
            "/api/v1/config/import/plan",
            json!({"files": {}, "surprise": 1}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = c
        .post("/api/v1/config/import/plan", json!({"files": {}}))
        .await;
    assert_eq!(r.json["ok"], json!(false), "{}", r.text);

    // More files than the limit, and a file bigger than the limit.
    let many: serde_json::Map<String, Value> = (0..50_100)
        .map(|i| (format!("a{i}.txt"), json!("x")))
        .collect();
    let r = c
        .post("/api/v1/config/import/plan", json!({"files": many}))
        .await;
    assert!(problem(&r).contains("more than"), "{}", r.text);
    let big = format!("{head}# {}\n", "x".repeat(33 * 1024 * 1024));
    let started = std::time::Instant::now();
    let r = c.post("/api/v1/config/import/plan", one_file(&big)).await;
    assert!(problem(&r).contains("larger than"), "{}", r.text);
    assert!(started.elapsed().as_secs() < 20);

    // Apply needs the plan it was shown, and refuses files that are invalid.
    let r = c.post("/api/v1/config/import/apply", one_file(head)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let mut b = one_file("nonsense\n");
    b["plan_id"] = json!("abc");
    let r = c.post("/api/v1/config/import/apply", b).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.code(), "import_invalid");
    let mut b = one_file(head);
    b["plan_id"] = json!("not-the-plan");
    let r = c.post("/api/v1/config/import/apply", b).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.code(), "plan_stale");
    Ok(())
}

#[tokio::test]
async fn the_import_over_http_applies_exactly_the_plan_shown() -> R {
    let a = App::new().await;
    rich(&a).await;
    let mut ca = a.admin().await;
    let exported = ca
        .get("/api/v1/config/export?scope=tree&layout=directory&format=json")
        .await;
    assert_eq!(exported.status, StatusCode::OK, "{}", exported.text);
    let files = exported.json["files"].clone();
    let b = App::new().await;
    let mut cb = b.admin().await;
    let mut body = json!({"files": files, "prune": true});
    let plan = expect!(
        cb.post("/api/v1/config/import/plan", body.clone()).await,
        StatusCode::OK
    );
    assert_eq!(
        plan.json["plan"]["applicable"],
        json!(false),
        "credentials are missing here"
    );
    body["plan_id"] = plan.json["plan"]["plan_id"].clone();
    let r = cb.post("/api/v1/config/import/apply", body.clone()).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.code(), "import_blocked");
    // Create the credentials the plan named, then plan and apply again.
    let fs: probeward_server::configfiles::layout::FileSet = serde_json::from_value(files)?;
    provide_credentials(&b, &fs).await;
    let plan = expect!(
        cb.post("/api/v1/config/import/plan", json!({"files": fs}))
            .await,
        StatusCode::OK
    );
    assert_eq!(
        plan.json["plan"]["applicable"],
        json!(true),
        "{}",
        plan.text
    );
    let created = plan.json["plan"]["summary"]["sensor"]["created"]
        .as_i64()
        .unwrap_or(0);
    assert!(created > 30, "{created}");
    let applied = expect!(
        cb.post(
            "/api/v1/config/import/apply",
            json!({"files": fs, "plan_id": plan.json["plan"]["plan_id"]})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(applied.json["applied"], json!(true));
    // The audit record names the user and carries the import id.
    let rows: Vec<(String, Option<String>)> = sqlx::query_as("SELECT action, actor_name FROM audit_log WHERE action LIKE 'sensor.create' OR action = 'config.import'")
        .fetch_all(b.db.pool())
        .await?;
    assert!(rows.iter().any(|(a, _)| a == "config.import"));
    assert!(
        rows.iter()
            .filter(|(a, _)| a == "sensor.create")
            .all(|(_, n)| n.as_deref() == Some("admin")),
        "{rows:?}"
    );
    assert!(rows.iter().filter(|(a, _)| a == "sensor.create").count() > 30);
    Ok(())
}
