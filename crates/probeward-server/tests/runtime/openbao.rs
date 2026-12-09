//! Credentials kept in a real OpenBao: the development server of `just dev-up`
//! (`PROBEWARD_TEST_OPENBAO_ADDR` and its root token in `PROBEWARD_TEST_OPENBAO_TOKEN`). Each test
//! gets a KV version 2 mount and an AppRole mount of its own, removed at the end, as each gets a
//! database of its own. Without the variables the tests say so and pass, like the other live
//! tests; `just test` and CI always set them.
//!
//! The TLS certificate login needs an OpenBao with TLS, which the shared development server is
//! not: `tls` starts one in its own container when `PROBEWARD_TEST_OPENBAO_TLS=1`
//! (`just openbao-tls-test`).

use crate::harness::{Behave, Rt};
use axum::http::StatusCode;
use probeward_server::extstore::{Resolver, resolver_from};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinHandle};

/// One test's part of the development OpenBao.
pub struct Bao {
    pub addr: String,
    root: String,
    http: reqwest::Client,
    /// The KV version 2 mount of this test.
    pub mount: String,
    /// The AppRole auth mount of this test.
    pub approle: String,
    pub dir: tempfile::TempDir,
}

impl Bao {
    /// `None`, after saying so, when no development OpenBao is configured.
    pub async fn new() -> Option<Bao> {
        let (Ok(addr), Ok(root)) = (
            std::env::var("PROBEWARD_TEST_OPENBAO_ADDR"),
            std::env::var("PROBEWARD_TEST_OPENBAO_TOKEN"),
        ) else {
            eprintln!(
                "skipped: PROBEWARD_TEST_OPENBAO_ADDR and _TOKEN are not set (just dev-up, just test)"
            );
            return None;
        };
        Some(Self::at(addr, root, None).await)
    }

    pub async fn at(addr: String, root: String, ca: Option<&Path>) -> Bao {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder().no_proxy();
        if let Some(ca) = ca {
            let pem = std::fs::read(ca).expect("ca");
            b = b.tls_certs_only([reqwest::Certificate::from_pem(&pem).expect("pem")]);
        }
        let suffix = uuid::Uuid::now_v7().simple().to_string();
        let suffix = &suffix[suffix.len() - 12..];
        let bao = Bao {
            addr,
            root,
            http: b.build().expect("client"),
            mount: format!("kv-{suffix}"),
            approle: format!("approle-{suffix}"),
            dir: tempfile::tempdir().expect("dir"),
        };
        bao.ok(
            "POST",
            &format!("sys/mounts/{}", bao.mount),
            json!({"type": "kv", "options": {"version": "2"}}),
        )
        .await;
        bao.ok(
            "POST",
            &format!("sys/auth/{}", bao.approle),
            json!({"type": "approle"}),
        )
        .await;
        // A new KV version 2 mount takes a moment to be writable.
        for _ in 0..50 {
            let (status, _) = bao
                .call("GET", &format!("{}/config", bao.mount), None)
                .await;
            if status == 200 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        bao
    }

    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).expect("method");
        let mut r = self
            .http
            .request(m, format!("{}/v1/{path}", self.addr.trim_end_matches('/')))
            .header("X-Vault-Token", &self.root);
        if let Some(b) = body {
            r = r
                .header("Content-Type", "application/json")
                .body(b.to_string());
        }
        let resp = r.send().await.expect("openbao answers");
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    pub async fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (status, v) = self.call(method, path, Some(body)).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path}: HTTP {status} {v}"
        );
        v
    }

    /// Write a new version of the secret at `path` below this test's mount.
    pub async fn put(&self, path: &str, data: Value) {
        self.ok(
            "POST",
            &format!("{}/data/{path}", self.mount),
            json!({ "data": data }),
        )
        .await;
    }

    /// Soft-delete the latest version, as an operator removing it would.
    pub async fn delete(&self, path: &str) {
        let (status, v) = self
            .call("DELETE", &format!("{}/data/{path}", self.mount), None)
            .await;
        assert!((200..300).contains(&status), "{status} {v}");
    }

    /// An AppRole that may read only `paths` below this test's mount. Returns the role id and
    /// a file holding the secret id, private to its owner.
    pub async fn role(&self, name: &str, paths: &[&str]) -> (String, PathBuf) {
        let policy: String = paths
            .iter()
            .map(|p| {
                format!(
                    "path \"{}/data/{p}\" {{ capabilities = [\"read\"] }}\n",
                    self.mount
                )
            })
            .collect();
        let pname = format!("{}-{name}", self.mount);
        self.ok(
            "PUT",
            &format!("sys/policies/acl/{pname}"),
            json!({ "policy": policy }),
        )
        .await;
        self.ok(
            "POST",
            &format!("auth/{}/role/{name}", self.approle),
            json!({"token_policies": [pname], "token_ttl": "1h", "token_max_ttl": "4h"}),
        )
        .await;
        let role = self
            .ok(
                "GET",
                &format!("auth/{}/role/{name}/role-id", self.approle),
                Value::Null,
            )
            .await;
        let role_id = role["data"]["role_id"]
            .as_str()
            .expect("role id")
            .to_owned();
        let sid = self
            .ok(
                "POST",
                &format!("auth/{}/role/{name}/secret-id", self.approle),
                json!({}),
            )
            .await;
        let secret_id = sid["data"]["secret_id"].as_str().expect("secret id");
        let file = self.dir.path().join(format!("{name}.secret-id"));
        write_private(&file, secret_id);
        (role_id, file)
    }

    /// The settings a core or probe would have to log in as `role` at `addr`.
    pub fn settings(
        &self,
        addr: &str,
        role: &(String, PathBuf),
        refresh: u64,
        lifetime: u64,
    ) -> HashMap<String, String> {
        [
            ("PROBEWARD_OPENBAO_ADDR", addr.to_owned()),
            ("PROBEWARD_OPENBAO_AUTH_MOUNT", self.approle.clone()),
            ("PROBEWARD_OPENBAO_ROLE_ID", role.0.clone()),
            (
                "PROBEWARD_OPENBAO_SECRET_ID_FILE",
                role.1.display().to_string(),
            ),
            ("PROBEWARD_OPENBAO_REFRESH_SECS", refresh.to_string()),
            ("PROBEWARD_OPENBAO_LIFETIME_SECS", lifetime.to_string()),
            ("PROBEWARD_OPENBAO_TIMEOUT_SECS", "2".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    pub fn resolver(&self, settings: &HashMap<String, String>) -> Resolver {
        resolver_from(&|k| settings.get(k).cloned(), None).expect("resolver")
    }

    /// The reference body of an SSH password credential at `path`.
    pub fn reference(&self, path: &str) -> Value {
        json!({
            "kind": "ssh_password", "store": "openbao", "mount": self.mount, "path": path,
            "fields": {"username": "username", "password": "password"}
        })
    }

    pub async fn finish(self) {
        self.call("DELETE", &format!("sys/mounts/{}", self.mount), None)
            .await;
        self.call("DELETE", &format!("sys/auth/{}", self.approle), None)
            .await;
    }
}

pub fn write_private(path: &Path, text: &str) {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    // Windows has no mode bits; the probe checks its state directory's permissions instead.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).expect("create");
    f.write_all(text.as_bytes()).expect("write");
}

/// A TCP forwarder to the store whose connections can be cut, as an outage of the store would.
pub struct Cut {
    pub addr: SocketAddr,
    down: Arc<AtomicBool>,
    conns: Arc<std::sync::Mutex<Vec<AbortHandle>>>,
    task: JoinHandle<()>,
}

impl Cut {
    pub async fn to(target: &str) -> Cut {
        let target: SocketAddr = url::Url::parse(target)
            .expect("url")
            .socket_addrs(|| None)
            .expect("addr")[0];
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let down = Arc::new(AtomicBool::new(false));
        let conns: Arc<std::sync::Mutex<Vec<AbortHandle>>> = Arc::default();
        let (d, c) = (down.clone(), conns.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = l.accept().await {
                if d.load(Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                let h = tokio::spawn(async move {
                    if let Ok(mut out) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                    }
                });
                c.lock().expect("lock").push(h.abort_handle());
            }
        });
        Cut {
            addr,
            down,
            conns,
            task,
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn cut(&self) {
        self.down.store(true, Ordering::SeqCst);
        for h in self.conns.lock().expect("lock").drain(..) {
            h.abort();
        }
    }

    pub fn restore(&self) {
        self.down.store(false, Ordering::SeqCst);
    }
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.cut();
        self.task.abort();
    }
}

/// Every row of every table, as text, does not contain `needle`.
pub async fn nowhere_in_the_database(pool: &sqlx::PgPool, needle: &str) {
    let tables: Vec<(String,)> = sqlx::query_as(
        "SELECT quote_ident(table_name) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    assert!(tables.len() > 10);
    for (table,) in tables {
        let rows: Vec<(String,)> = sqlx::query_as(&format!("SELECT t::text FROM {table} t"))
            .fetch_all(pool)
            .await
            .expect("rows");
        for (row,) in rows {
            assert!(
                !row.contains(needle),
                "a row of {table} holds the value: {row}"
            );
        }
    }
}

async fn create_reference(t: &mut Rt, name: &str, reference: Value) -> String {
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": name, "reference": reference}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.json["source"], "openbao", "{}", r.text);
    r.json["id"].as_str().expect("id").to_owned()
}

/// A sensor on the local probe polls with a credential read from OpenBao, a rotation in the store
/// is used at the next refresh without anything changing in Probeward, and the values reach no
/// row, export, API answer or log line.
#[tokio::test]
async fn a_local_sensor_polls_with_a_credential_from_openbao_and_follows_a_rotation() {
    let Some(bao) = Bao::new().await else { return };
    let logs = crate::leaks::capture();
    bao.put(
        "linux",
        json!({"username": "monitor", "password": "BaoPassOne-7781"}),
    )
    .await;
    let role = bao.role("core", &["linux"]).await;
    let settings = bao.settings(&bao.addr, &role, 30, 300);
    let mut t = Rt::new().await;
    t.with_secrets(bao.resolver(&settings));
    let cred = create_reference(&mut t, "linux from bao", bao.reference("linux")).await;
    let g = t.group("Linux").await;
    t.settings("group", &g, json!({"ssh_credential": cred}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db1", "192.0.2.61")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.script.set("192.0.2.61", "ssh_load", Behave::Up(0.3));
    t.start().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    assert_eq!(
        t.script.secrets_seen().last().cloned().flatten().as_deref(),
        Some("BaoPassOne-7781")
    );

    // The credential's page shows the reference and when it was read, never the value.
    let r = t.admin.get(&format!("/api/v1/credentials/{cred}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["reference"]["path"], "linux");
    assert!(r.json["resolved_at"].is_string(), "{}", r.text);
    assert!(!r.text.contains("BaoPassOne"));

    // Rotated in the store: the next refresh uses the new value.
    bao.put(
        "linux",
        json!({"username": "monitor", "password": "BaoPassTwo-9902"}),
    )
    .await;
    t.advance(95).await;
    assert_eq!(
        t.script.secrets_seen().last().cloned().flatten().as_deref(),
        Some("BaoPassTwo-9902")
    );
    assert_eq!(t.status(&s).await["freshness"], "fresh");

    // The export carries the reference and nothing read through it.
    let r = t
        .admin
        .get("/api/v1/config/export?scope=tree&layout=single&format=yaml")
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    assert!(
        r.text.contains("external_store") && r.text.contains(&bao.mount),
        "{}",
        r.text
    );
    for v in ["BaoPassOne", "BaoPassTwo"] {
        assert!(!r.text.contains(v), "the export holds {v}");
        nowhere_in_the_database(t.app.db.pool(), v).await;
        assert!(!logs.text().contains(v), "a log line holds {v}");
    }
    t.finish().await;
    bao.finish().await;
}

/// The store stops answering, and later the secret is deleted: the last value is used for its
/// lifetime, then the sensor is `Unknown` with the reason, pages nobody and keeps its health,
/// and polls as before once the store answers again.
#[tokio::test]
async fn an_unreachable_store_or_a_deleted_secret_is_shown_and_pages_nobody() {
    let Some(bao) = Bao::new().await else { return };
    bao.put(
        "db",
        json!({"username": "monitor", "password": "BaoOutage-1"}),
    )
    .await;
    let role = bao.role("core", &["db"]).await;
    let cut = Cut::to(&bao.addr).await;
    let settings = bao.settings(&cut.url(), &role, 30, 120);
    let mut t = Rt::new().await;
    t.with_secrets(bao.resolver(&settings));
    let hook = t.webhook("ops", "https://hooks.example/bao").await;
    let cred = create_reference(&mut t, "db from bao", bao.reference("db")).await;
    let g = t.group("Databases").await;
    t.settings(
        "group",
        &g,
        json!({"ssh_credential": cred, "notify": [{"destination": hook}], "failure_count": 2}),
    )
    .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db2", "192.0.2.62")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.script.set("192.0.2.62", "ssh_load", Behave::Up(0.3));
    t.start().await;
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");

    // The store goes away. Within the lifetime polls go on with the value read last.
    cut.cut();
    t.advance(60).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    // Past it, the sensor is unknown and says why; health stays, no incident, no page.
    t.advance(240).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "unknown", "{st}");
    assert_eq!(st["health"], "up", "{st}");
    let msg = st["message"].as_str().unwrap_or_default().to_owned();
    assert!(
        msg.contains("external store") && msg.contains(&bao.mount),
        "{st}"
    );
    assert!(t.open_incidents().await.is_empty());
    assert!(t.transport.sent().is_empty(), "nothing is paged");

    // It answers again: the sensor is polled with the credential at the next poll.
    cut.restore();
    t.advance(65).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");

    // The secret is deleted in the store: the same, without the store being down.
    bao.delete("db").await;
    t.advance(60).await;
    assert_eq!(t.status(&s).await["freshness"], "fresh");
    t.advance(240).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "unknown", "{st}");
    assert!(
        st["message"]
            .as_str()
            .unwrap_or_default()
            .contains("deleted"),
        "{st}"
    );
    assert!(t.open_incidents().await.is_empty());
    assert!(t.transport.sent().is_empty(), "nothing is paged");
    t.finish().await;
    bao.finish().await;
}

/// References are checked before they are saved; a reference the core cannot read is saved all
/// the same (a remote probe may be the one allowed to read it), and fails at poll time.
#[tokio::test]
async fn references_are_checked_and_switch_with_values() {
    let mut t = Rt::new().await;
    let bad = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "bad", "reference": {
                "kind": "ssh_password", "store": "openbao", "mount": "secret",
                "path": "../sys/raw", "fields": {"password": "pw"},
                "settings": {"username": "root"}}}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.text);
    for f in ["reference.path", "reference.settings.username"] {
        assert!(bad.text.contains(f), "{f}: {}", bad.text);
    }
    let both = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "both", "credential": {"kind": "secret", "value": "x"},
                   "reference": {"kind": "secret", "store": "openbao", "mount": "secret",
                                 "path": "x", "fields": {"value": "v"}}}),
        )
        .await;
    assert_eq!(both.status, StatusCode::BAD_REQUEST, "{}", both.text);
    let none = t
        .admin
        .post("/api/v1/credentials", json!({"name": "none"}))
        .await;
    assert_eq!(none.status, StatusCode::BAD_REQUEST, "{}", none.text);

    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "webhook", "credential": {"kind": "secret", "value": "HeldValue-1"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["id"].as_str().expect("id").to_owned();
    let r = t
        .admin
        .patch(
            &format!("/api/v1/credentials/{id}"),
            json!({"reference": {"kind": "secret", "store": "openbao", "mount": "secret",
                                 "path": "hooks/ops", "fields": {"value": "url"}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["source"], "openbao");
    nowhere_in_the_database(t.app.db.pool(), "HeldValue-1").await;
    let audit = t.admin.get("/api/v1/audit?limit=10").await;
    assert!(audit.text.contains("hooks/ops"), "{}", audit.text);

    // No store is configured here: a sensor with a reference is unknown, says what to set, and
    // pages nobody.
    let r = t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "ssh from bao", "reference": {
                "kind": "ssh_password", "store": "openbao", "mount": "secret", "path": "linux",
                "fields": {"username": "u", "password": "p"}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ssh = r.json["id"].as_str().expect("id").to_owned();
    let g = t.group("Linux").await;
    t.settings("group", &g, json!({"ssh_credential": ssh}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "db9", "192.0.2.63")
        .await;
    let s = t.sensor(&d, "ssh_load", "Load", json!({})).await;
    t.start().await;
    t.advance(200).await;
    let st = t.status(&s).await;
    assert_eq!(st["freshness"], "unknown", "{st}");
    assert!(
        st["message"]
            .as_str()
            .unwrap_or_default()
            .contains("PROBEWARD_OPENBAO_ADDR"),
        "{st}"
    );
    assert_eq!(t.script.polls_of("192.0.2.63", "ssh_load"), 0);
    assert!(t.open_incidents().await.is_empty());
    t.finish().await;
}

/// TLS certificate login, against an OpenBao with TLS started for the test.
mod tls {
    use super::*;
    use probeward_model::Timestamp;
    use probeward_server::extstore::SecretStore;
    use probeward_server::extstore::openbao::OpenBao;

    struct Container(String);

    impl Drop for Container {
        fn drop(&mut self) {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.0])
                .output();
        }
    }

    #[tokio::test]
    async fn a_client_certificate_logs_in_and_reads() {
        if std::env::var("PROBEWARD_TEST_OPENBAO_TLS").as_deref() != Ok("1") {
            eprintln!("skipped: set PROBEWARD_TEST_OPENBAO_TLS=1 (just openbao-tls-test)");
            return;
        }
        let dir = tempfile::tempdir().expect("dir");
        let certs = dir.path().join("certs");
        std::fs::create_dir(&certs).expect("certs");
        // The container's user writes the certificates into it.
        #[cfg(unix)]
        std::fs::set_permissions(&certs, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .expect("chmod");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        let name = format!("probeward-test-bao-tls-{port}");
        let out = std::process::Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &name,
                "-p",
                &format!("127.0.0.1:{port}:8200"),
                "-v",
                &format!("{}:/certs", certs.display()),
                "-e",
                "BAO_DEV_ROOT_TOKEN_ID=probeward-dev",
                "openbao/openbao:2.4.4",
                "server",
                "-dev",
                "-dev-tls",
                "-dev-tls-cert-dir=/certs",
            ])
            .output()
            .expect("docker");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _container = Container(name);
        let ca = certs.join("vault-ca.pem");
        let addr = format!("https://127.0.0.1:{port}");
        for _ in 0..100 {
            if ca.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let bao = Bao::at(addr.clone(), "probeward-dev".into(), Some(&ca)).await;
        bao.put("site-a", json!({"community": "TlsCommunity-5"}))
            .await;

        // A client certificate of its own, trusted by a cert role that may read one path.
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["probe-a".to_owned()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let cert_file = dir.path().join("client.pem");
        let key_file = dir.path().join("client.key");
        std::fs::write(&cert_file, cert.pem()).expect("cert");
        write_private(&key_file, &key.serialize_pem());
        bao.ok("POST", "sys/auth/cert", json!({"type": "cert"}))
            .await;
        bao.ok(
            "PUT",
            "sys/policies/acl/site-a",
            json!({"policy": format!("path \"{}/data/site-a\" {{ capabilities = [\"read\"] }}", bao.mount)}),
        )
        .await;
        bao.ok(
            "POST",
            "auth/cert/certs/probe-a",
            json!({"certificate": cert.pem(), "token_policies": ["site-a"], "token_ttl": "1h"}),
        )
        .await;

        let vars: HashMap<String, String> = [
            ("PROBEWARD_OPENBAO_ADDR", addr.clone()),
            ("PROBEWARD_OPENBAO_CA_FILE", ca.display().to_string()),
            ("PROBEWARD_OPENBAO_AUTH", "cert".into()),
            ("PROBEWARD_OPENBAO_CERT_ROLE", "probe-a".into()),
            (
                "PROBEWARD_OPENBAO_CLIENT_CERT_FILE",
                cert_file.display().to_string(),
            ),
            (
                "PROBEWARD_OPENBAO_CLIENT_KEY_FILE",
                key_file.display().to_string(),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        let cfg =
            probeward_server::extstore::OpenBaoConfig::from_lookup(&|k| vars.get(k).cloned(), None)
                .expect("config")
                .expect("on");
        let store = OpenBao::new(cfg.clone()).expect("client");
        let now: Timestamp = chrono::Utc::now();
        let s = store.read(&bao.mount, "site-a", now).await.expect("read");
        assert_eq!(s.data()["community"], "TlsCommunity-5");
        // Another path is refused by the policy, and says so without a value.
        bao.put("site-b", json!({"community": "TlsOther-6"})).await;
        let e = store.read(&bao.mount, "site-b", now).await.unwrap_err();
        assert!(
            matches!(e, probeward_server::extstore::StoreError::Denied(_)),
            "{e:?}"
        );
        assert!(!format!("{e}").contains("TlsOther"));
        // Two hours on, past the token's lease: it logs in again on its own.
        let later = now + chrono::TimeDelta::hours(2);
        assert!(store.read(&bao.mount, "site-a", later).await.is_ok());

        // Without the store's authority the certificate is not trusted, and nothing is sent.
        let mut no_ca = cfg;
        no_ca.ca_file = None;
        let e = OpenBao::new(no_ca)
            .expect("client")
            .read(&bao.mount, "site-a", now)
            .await
            .unwrap_err();
        assert!(
            matches!(e, probeward_server::extstore::StoreError::Unreachable(_)),
            "{e:?}"
        );
    }
}
