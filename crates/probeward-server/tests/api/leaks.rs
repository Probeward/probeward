//! Secret values never leave the vault: not in responses, error bodies, audit records, the
//! timeline, events or log lines. Every secret in this test contains a marker string, and the
//! test searches everything it can see for it.

use crate::common::{ADMIN_PASSWORD, App, R, fixture};
use crate::expect;
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use tracing_subscriber::fmt::MakeWriter;

const MARKER: &str = "ZQXMARKER";

#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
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

static LOGS: OnceLock<Captured> = OnceLock::new();

/// Capture every log line of every test in this binary, once. The subscriber is global rather
/// than thread-scoped: callsites cache their interest, and other tests in this binary may have
/// registered them first. It also means every test's logs are searched.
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

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

fn assert_clean(what: &str, text: &str) {
    assert!(!text.contains(MARKER), "{what} contains a secret: {text}");
    assert!(
        !text.contains(ADMIN_PASSWORD),
        "{what} contains a password: {text}"
    );
}

#[tokio::test]
async fn secrets_appear_nowhere_outside_the_vault() -> R {
    let logs = capture();

    let app = App::new().await;
    let mut events = app.state.events.subscribe();
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let mut seen = Vec::new();

    let inputs = [
        json!({"kind": "snmp_v2c", "community": format!("{MARKER}-community")}),
        json!({"kind": "snmp_v3", "username": "monitor", "level": "auth_priv",
               "auth_protocol": "sha256", "auth_password": format!("{MARKER}-auth"),
               "priv_protocol": "aes128", "priv_password": format!("{MARKER}-priv")}),
        json!({"kind": "ssh_password", "username": "root", "password": format!("{MARKER}-ssh")}),
        json!({"kind": "ssh_key", "username": "root",
               "private_key": format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{MARKER}\n-----END OPENSSH PRIVATE KEY-----\n"),
               "passphrase": format!("{MARKER}-phrase")}),
        json!({"kind": "smtp", "username": "mailer", "password": format!("{MARKER}-smtp")}),
        json!({"kind": "secret", "value": format!("https://hooks.example/{MARKER}")}),
        json!({"kind": "windows", "username": "monitor", "password": format!("{MARKER}-windows"),
               "domain": "EXAMPLE", "auth": "ntlm"}),
        json!({"kind": "radius", "shared_secret": format!("{MARKER}-radius-secret"),
               "username": "alice", "password": format!("{MARKER}-radius")}),
        json!({"kind": "vsphere", "username": "monitor", "password": format!("{MARKER}-vsphere")}),
        json!({"kind": "login", "username": "monitor", "password": format!("{MARKER}-login")}),
        json!({"kind": "tls_client",
               "certificate": "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n",
               "private_key": format!("-----BEGIN PRIVATE KEY-----\n{MARKER}-tls\n-----END PRIVATE KEY-----\n"),
               "ca_certificate": "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n"}),
        json!({"kind": "aws", "access_key_id": format!("{MARKER}-awskey"),
               "secret_access_key": format!("{MARKER}-awssecret"),
               "session_token": format!("{MARKER}-awstoken")}),
        json!({"kind": "kubernetes", "token": format!("{MARKER}-k8stoken"),
               "ca_certificate": "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n"}),
    ];
    let mut ids = Vec::new();
    for (i, cred) in inputs.iter().enumerate() {
        let r = expect!(
            c.post(
                "/api/v1/credentials",
                json!({"name": format!("cred {i}"), "credential": cred})
            )
            .await,
            StatusCode::CREATED
        );
        ids.push(id(&r.json));
        seen.push(("create credential".to_owned(), r.text));
    }
    // Replace a value, and send malformed and refused bodies that carry secrets.
    let r = c
        .patch(
            &format!("/api/v1/credentials/{}", ids[0]),
            json!({"credential": {"kind": "snmp_v2c", "community": format!("{MARKER}-new")}}),
        )
        .await;
    seen.push(("update credential".to_owned(), r.text));
    for bad in [
        json!({"name": "dup", "credential": {"kind": "secret", "value": format!("{MARKER}-1")}, "extra": 1}),
        json!({"name": 7, "credential": {"kind": "secret", "value": format!("{MARKER}-2")}}),
        json!({"name": "cred 0", "credential": {"kind": "secret", "value": format!("{MARKER}-3")}}),
        json!({"name": "x", "credential": {"kind": "secret", "value": format!("{MARKER}-4"), "more": 1}}),
        json!({"name": "x", "credential": {"kind": "snmp_v2c", "community": [format!("{MARKER}-5")]}}),
        json!({"name": "x", "credential": {"kind": "windows", "username": "monitor",
               "password": format!("{MARKER}-6"), "auth": "kerberos"}}),
    ] {
        let r = c.post("/api/v1/credentials", bad).await;
        assert!(r.status.is_client_error(), "{}", r.text);
        seen.push(("refused credential".to_owned(), r.text));
    }

    // Use the credentials everywhere they can be referenced.
    let g = c.get(&format!("/api/v1/groups/{}", f.group)).await;
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"],
                   "settings": {"snmp_credential": ids[1], "ssh_credential": ids[3],
                                "windows_credential": ids[6],
                                "radius_credential": ids[7],
                                "vsphere_credential": ids[8],
                                "login_credential": ids[9],
                                "tls_client_credential": ids[10],
                                "aws_credential": ids[11],
                                "kubernetes_credential": ids[12]}})
        )
        .await,
        StatusCode::OK
    );
    seen.push(("settings".to_owned(), r.text));
    let d = expect!(
        c.post(
            "/api/v1/destinations",
            json!({"name": "hook", "kind": "webhook", "credential_id": ids[5]})
        )
        .await,
        StatusCode::CREATED
    );
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"smtp": {"host": "mail.example.org", "port": 587, "tls": "start_tls",
                            "from": "pw@example.org", "credential_id": ids[4]}})
        )
        .await,
        StatusCode::OK
    );
    seen.push(("global settings".to_owned(), r.text));
    let r = c.delete(&format!("/api/v1/credentials/{}", ids[4])).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    seen.push(("delete in use".to_owned(), r.text));
    let r = c
        .post(
            "/api/v1/auth/password",
            json!({"current_password": "wrong", "new_password": ADMIN_PASSWORD}),
        )
        .await;
    seen.push(("password change".to_owned(), r.text));
    let mut other = app.client();
    let r = other
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": format!("{MARKER}-guess")}),
        )
        .await;
    seen.push(("failed login".to_owned(), r.text));

    // Read everything back.
    let mut paths = vec![
        "/api/v1/tree".to_owned(),
        "/api/v1/credentials".to_owned(),
        "/api/v1/destinations".to_owned(),
        format!("/api/v1/destinations/{}", id(&d.json)),
        "/api/v1/settings".to_owned(),
        "/api/v1/audit?limit=500".to_owned(),
        "/api/v1/timeline?limit=500".to_owned(),
        "/api/v1/system/status".to_owned(),
        format!("/api/v1/groups/{}", f.group),
        format!("/api/v1/devices/{}", f.device),
        format!("/api/v1/sensors/{}", f.ping),
        "/api/v1/openapi.json".to_owned(),
    ];
    for i in &ids {
        paths.push(format!("/api/v1/credentials/{i}"));
        paths.push(format!("/api/v1/credentials/{i}/usage"));
    }
    for p in &paths {
        let r = c.get(p).await;
        assert!(r.status.is_success(), "{p}: {}", r.text);
        seen.push((p.clone(), r.text));
    }
    for (what, text) in &seen {
        assert_clean(what, text);
    }

    // The database outside the vault's ciphertext.
    for table in [
        "audit_log",
        "timeline",
        "settings",
        "notification_destinations",
        "groups",
        "sessions",
        "login_throttle",
        "users",
    ] {
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT row_to_json(t)::text FROM {table} t"))
                .fetch_all(app.db.pool())
                .await?;
        for row in rows {
            assert_clean(table, &row);
        }
    }
    let creds: Vec<String> = sqlx::query_scalar("SELECT row_to_json(t)::text FROM credentials t")
        .fetch_all(app.db.pool())
        .await?;
    assert_eq!(creds.len(), inputs.len());
    for row in creds {
        assert!(!row.contains(MARKER), "credential stored in clear: {row}");
    }

    while let Ok(e) = events.try_recv() {
        assert_clean("event", &serde_json::to_string(&e)?);
    }
    let log = logs.text();
    assert!(log.contains("request"), "no log output was captured");
    assert_clean("logs", &log);

    // The vault itself still has the values: the markers were really stored.
    let cred = app
        .state
        .vault
        .reveal(probeward_model::CredentialId(ids[0].parse()?))
        .await?;
    let shown = serde_json::to_string(&cred)?;
    assert!(shown.contains(&format!("{MARKER}-new")));
    Ok(())
}
