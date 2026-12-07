//! Secrets never leave the vault while the runtime runs: not in notification payloads, the
//! email, Discord, Telegram, Slack and Teams renderings, the timeline, live events, API
//! responses, any database row (the snapshot included) or log lines. Every credential kind holds a marker.

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use probeward_model::FailureKind;
use probeward_server::notify::payload::Payload;
use probeward_server::notify::render;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};
use tracing_subscriber::fmt::MakeWriter;

const MARKER: &str = "RTLEAKMARKERQZ";

#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

static LOGS: OnceLock<Captured> = OnceLock::new();

/// Capture every log line of every test in this binary, once. Global: callsites cache their
/// interest, and every runtime test's lines are searched.
pub fn capture() -> Captured {
    LOGS.get_or_init(|| {
        let logs = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        logs
    })
    .clone()
}

impl Captured {
    pub fn text(&self) -> String {
        self.0
            .lock()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }
}

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut b) = self.0.lock() {
            b.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn clean(what: &str, text: &str) {
    assert!(!text.contains(MARKER), "{what} contains a secret: {text}");
}

async fn credential(t: &mut Rt, name: &str, c: Value) -> String {
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": name, "credential": c}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    clean("the create response", &r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

#[tokio::test]
async fn no_secret_reaches_payloads_renderings_timeline_events_rows_or_logs() {
    let logs = capture();

    let mut t = Rt::new().await;
    let m = MARKER;
    let v2 = credential(
        &mut t,
        "v2",
        json!({"kind": "snmp_v2c", "community": format!("c-{m}")}),
    )
    .await;
    let v3 = credential(
        &mut t,
        "v3",
        json!({"kind": "snmp_v3", "username": "probe", "level": "auth_priv",
               "auth_protocol": "sha256", "auth_password": format!("a-{m}"),
               "priv_protocol": "aes128", "priv_password": format!("p-{m}")}),
    )
    .await;
    let sshpw = credential(
        &mut t,
        "ssh pw",
        json!({"kind": "ssh_password", "username": "probe", "password": format!("pw-{m}")}),
    )
    .await;
    let sshkey = credential(
        &mut t,
        "ssh key",
        json!({"kind": "ssh_key", "username": "probe",
               "private_key": format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{m}\n-----END OPENSSH PRIVATE KEY-----\n"),
               "passphrase": format!("pp-{m}")}),
    )
    .await;
    let smtp = credential(
        &mut t,
        "smtp",
        json!({"kind": "smtp", "username": "mailer", "password": format!("smtp-{m}")}),
    )
    .await;
    let hook = credential(
        &mut t,
        "hook",
        json!({"kind": "secret", "value": format!("https://hooks.example/{m}/x?token={m}")}),
    )
    .await;
    let sign = credential(
        &mut t,
        "sign",
        json!({"kind": "secret", "value": format!("k-{m}")}),
    )
    .await;
    let discord = credential(
        &mut t,
        "discord",
        json!({"kind": "secret", "value": format!("https://discord.com/api/webhooks/1/{m}")}),
    )
    .await;
    let slack = credential(
        &mut t,
        "slack",
        json!({"kind": "secret", "value": format!("https://hooks.slack.com/services/T1/B1/{m}")}),
    )
    .await;
    let teams = credential(
        &mut t,
        "teams",
        json!({"kind": "secret", "value": format!(
            "https://flows.example/workflows/{m}/triggers/manual/paths/invoke?api-version=2016-06-01&sig={m}"
        )}),
    )
    .await;
    let tg = credential(
        &mut t,
        "tg",
        json!({"kind": "secret", "value": format!("1:{m}")}),
    )
    .await;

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
                credential_id: Some(probeward_model::CredentialId(smtp.parse().expect("id"))),
            }),
            chrono::Utc::now(),
        )
        .await
        .expect("smtp");
    let mut dests = Vec::new();
    for (name, kind, cred, config) in [
        (
            "hook",
            "webhook",
            Some(&hook),
            json!({"signing_credential_id": sign}),
        ),
        ("chat", "discord", Some(&discord), json!({})),
        ("tg", "telegram", Some(&tg), json!({"chat_id": "42"})),
        ("slack", "slack", Some(&slack), json!({})),
        ("channel", "teams", Some(&teams), json!({})),
        ("mail", "email", None, json!({"to": ["ops@example.org"]})),
    ] {
        let r = t
            .admin
            .post(
                "/api/v1/destinations",
                json!({"name": name, "kind": kind, "credential_id": cred, "config": config}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        clean("a destination", &r.text);
        dests.push(r.json["id"].as_str().expect("id").to_owned());
    }
    let notify: Vec<Value> = dests.iter().map(|d| json!({"destination": d})).collect();
    let g = t.group("Core").await;
    t.settings(
        "group",
        &g,
        json!({"notify": notify, "snmp_credential": v3, "ssh_credential": sshkey}),
    )
    .await;
    let sw = t
        .device(json!({"type": "group", "id": g}), "switch1", "192.0.2.50")
        .await;
    t.settings("device", &sw, json!({"snmp_credential": v2}))
        .await;
    let cpu = t.sensor(&sw, "snmp_cpu", "CPU", json!({})).await;
    let srv = t
        .device(json!({"type": "group", "id": g}), "srv1", "192.0.2.51")
        .await;
    t.settings("device", &srv, json!({"ssh_credential": sshpw}))
        .await;
    let load = t.sensor(&srv, "ssh_load", "Load", json!({})).await;
    let disk = t.sensor(&srv, "ssh_disk", "Disk", json!({})).await;

    t.script.set(
        "192.0.2.50",
        "snmp_cpu",
        Behave::Fail(FailureKind::AuthFailed, "authentication failed"),
    );
    t.script.set(
        "192.0.2.51",
        "ssh_load",
        Behave::Fail(FailureKind::AuthFailed, "permission denied"),
    );
    let mut events = t.app.state.events.subscribe();
    t.start().await;
    t.advance(130).await;
    let tr = t.transport.clone();
    t.until("both pages", || async { tr.of_type("opened").len() >= 12 })
        .await;
    // The credentials did reach the sensors: the test is not vacuous.
    let kinds = t.script.credentials_seen();
    assert!(
        kinds.iter().any(|k| k.as_deref() == Some("snmp_v2c")),
        "{kinds:?}"
    );
    assert!(
        kinds.iter().any(|k| k.as_deref() == Some("ssh_password")),
        "{kinds:?}"
    );

    // Acknowledge, simulate, test: every kind of notification and timeline entry.
    let r = t
        .admin
        .post(
            &format!("/api/v1/sensors/{cpu}/acknowledge"),
            json!({"note": "looking"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = t
        .admin
        .post(&format!("/api/v1/sensors/{disk}/simulate-error"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    for d in &dests {
        let r = t
            .admin
            .post(&format!("/api/v1/destinations/{d}/test"), json!({}))
            .await;
        clean("a test notification result", &r.text);
    }
    t.script.set("192.0.2.51", "ssh_load", Behave::Up(0.2));
    t.advance(70).await;
    t.settle().await;

    // Payloads and every rendering of them.
    let sent = tr.sent();
    assert!(sent.iter().any(|s| s.event_type == "recovered"), "{sent:?}");
    assert!(sent.iter().any(|s| s.event_type == "simulated"), "{sent:?}");
    assert!(sent.iter().any(|s| s.event_type == "test"), "{sent:?}");
    for s in &sent {
        clean("a payload", &s.payload.to_string());
        let p: Payload = serde_json::from_value(s.payload.clone()).expect("payload");
        clean("an email subject", &render::email_subject(&p));
        clean("an email body", &render::email_text(&p));
        clean("an email body", &render::email_html(&p));
        clean("a Discord message", &render::discord(&p).to_string());
        clean("a Telegram message", &render::telegram(&p));
        clean("a Teams card", &render::teams::single(&p).to_string());
        clean("a Slack message", &render::slack(&p).to_string());
    }
    let all: Vec<Payload> = sent
        .iter()
        .map(|s| serde_json::from_value(s.payload.clone()).expect("payload"))
        .collect();
    clean(
        "a grouped Slack message",
        &render::group::slack(&all).to_string(),
    );
    clean(
        "a grouped Teams card",
        &render::teams::grouped(&all).to_string(),
    );
    // The transport did get the secrets it needs: again, not vacuous.
    assert!(
        sent.iter()
            .any(|s| s.secret.as_deref().is_some_and(|x| x.contains(MARKER)))
    );

    // Live events.
    let mut n = 0;
    while let Ok(ev) = events.try_recv() {
        clean("a live event", &serde_json::to_string(&ev).expect("event"));
        n += 1;
    }
    assert!(n > 10, "{n} events");

    // API responses.
    let mut paths = vec![
        "/api/v1/tree".to_owned(),
        "/api/v1/credentials".to_owned(),
        "/api/v1/destinations".to_owned(),
        "/api/v1/settings".to_owned(),
        "/api/v1/system/status".to_owned(),
        "/api/v1/incidents?limit=100".to_owned(),
        "/api/v1/timeline?limit=500".to_owned(),
        "/api/v1/audit?limit=500".to_owned(),
        "/api/v1/deliveries/attention".to_owned(),
        format!("/api/v1/groups/{g}"),
        format!("/api/v1/devices/{sw}"),
        format!("/api/v1/devices/{srv}"),
    ];
    for s in [&cpu, &load, &disk] {
        paths.push(format!("/api/v1/sensors/{s}"));
    }
    for c in [
        &v2, &v3, &sshpw, &sshkey, &smtp, &hook, &sign, &discord, &tg, &slack, &teams,
    ] {
        paths.push(format!("/api/v1/credentials/{c}"));
    }
    for d in &dests {
        paths.push(format!("/api/v1/destinations/{d}"));
    }
    let incidents = t.admin.get("/api/v1/incidents?limit=100").await;
    for i in incidents.json["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        paths.push(format!(
            "/api/v1/incidents/{}",
            i["id"].as_str().unwrap_or_default()
        ));
    }
    for p in &paths {
        let r = t.admin.get(p).await;
        assert_eq!(r.status, StatusCode::OK, "{p}: {}", r.text);
        clean(p, &r.text);
    }

    // Every database row, the vault included (it holds ciphertext), and the raw snapshot.
    let pool = t.app.state.store.pool().clone();
    let tables: Vec<(String,)> = sqlx::query_as(
        "SELECT quote_ident(table_name) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&pool)
    .await
    .expect("tables");
    assert!(tables.len() > 10);
    for (table,) in tables {
        let rows: Vec<(String,)> = sqlx::query_as(&format!("SELECT t::text FROM {table} t"))
            .fetch_all(&pool)
            .await
            .expect("rows");
        for (row,) in rows {
            clean(&format!("a row of {table}"), &row);
        }
    }
    let snapshot = t
        .app
        .state
        .store
        .engine_snapshots()
        .load()
        .await
        .expect("snapshot")
        .expect("a snapshot was saved");
    clean(
        "the engine snapshot",
        &String::from_utf8_lossy(&snapshot.data),
    );

    t.finish().await;
    clean(
        "the logs",
        &String::from_utf8_lossy(&logs.0.lock().expect("logs")),
    );
}
