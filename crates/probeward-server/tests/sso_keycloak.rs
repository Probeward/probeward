//! Single sign-on against a real provider: Keycloak in a container, configured from
//! `tests/fixtures/keycloak/probeward-realm.json`, and the `probeward` binary on a scratch
//! database. The browser is played by an HTTP client that fills in Keycloak's login form.
//!
//! Needs Docker. Without it the test says so and passes without running; set
//! `PROBEWARD_REQUIRE_DOCKER_TESTS=1` to make a missing Docker a failure instead (CI does).
//! What a real provider cannot be made to do (a wrong audience, an expired or badly signed
//! token) is tested against a scripted provider in `tests/api/sso.rs`.

use probeward_server::auth::oidc::random_token;
use probeward_store::testkit::TestDatabase;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const IMAGE: &str = "quay.io/keycloak/keycloak:26.0.7";
const ADMIN_PASSWORD: &str = "correct horse battery staple";
const CALLBACK: &str = "/api/v1/auth/oidc/callback";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("a free port")
}

fn docker_usable() -> Result<(), String> {
    match Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("`docker version` exited with {s}")),
        Err(e) => Err(format!("cannot run docker: {e}")),
    }
}

/// reqwest is built without its JSON and form helpers; these do the same by hand.
trait Bodies {
    fn json_body(self, v: &Value) -> Self;
    fn form_body(self, form: &[(&str, &str)]) -> Self;
}

impl Bodies for reqwest::RequestBuilder {
    fn json_body(self, v: &Value) -> Self {
        self.header("content-type", "application/json")
            .body(serde_json::to_vec(v).unwrap_or_default())
    }
    fn form_body(self, form: &[(&str, &str)]) -> Self {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        self.header("content-type", "application/x-www-form-urlencoded")
            .body(body)
    }
}

async fn json_of(r: reqwest::Response) -> Value {
    let text = r.text().await.unwrap_or_default();
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

fn secret() -> String {
    random_token().expect("random")
}

// ------------------------------------------------------------------ Keycloak

/// The container; removed when dropped, also when the test fails.
struct Keycloak {
    name: String,
    base: String,
    admin_password: String,
    http: reqwest::Client,
}

impl Keycloak {
    async fn start(http: &reqwest::Client) -> Keycloak {
        let port = free_port();
        let name = format!("probeward-sso-test-{}-{port}", std::process::id());
        let realm = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/keycloak/probeward-realm.json"
        );
        let admin_password = secret();
        let base = format!("http://127.0.0.1:{port}");
        let out = Command::new("docker")
            .args(["run", "-d", "--rm", "--name", &name])
            .args(["-p", &format!("127.0.0.1:{port}:8080")])
            .args([
                "-v",
                &format!("{realm}:/opt/keycloak/data/import/probeward.json:ro"),
            ])
            .args(["-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin"])
            .args([
                "-e",
                &format!("KC_BOOTSTRAP_ADMIN_PASSWORD={admin_password}"),
            ])
            .arg(IMAGE)
            .args(["start-dev", "--import-realm", "--http-port=8080"])
            .arg(format!("--hostname={base}"))
            .output()
            .expect("docker run");
        assert!(
            out.status.success(),
            "docker run {IMAGE}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let kc = Keycloak {
            name,
            base,
            admin_password,
            http: http.clone(),
        };
        let deadline = Instant::now() + Duration::from_secs(180);
        let ready = format!(
            "{}/realms/probeward/.well-known/openid-configuration",
            kc.base
        );
        loop {
            if let Ok(r) = http.get(&ready).send().await
                && r.status().is_success()
            {
                return kc;
            }
            assert!(
                Instant::now() < deadline,
                "Keycloak not ready: {}",
                kc.logs()
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    fn issuer(&self) -> String {
        format!("{}/realms/probeward", self.base)
    }

    fn logs(&self) -> String {
        Command::new("docker")
            .args(["logs", "--tail", "40", &self.name])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    }

    fn stop(&self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    async fn admin_token(&self) -> String {
        let r = self
            .http
            .post(format!(
                "{}/realms/master/protocol/openid-connect/token",
                self.base
            ))
            .form_body(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "admin"),
                ("password", self.admin_password.as_str()),
            ])
            .send()
            .await
            .expect("admin token");
        let v = json_of(r).await;
        v["access_token"].as_str().expect("access_token").to_owned()
    }

    /// An admin REST call; returns the status and the JSON answer.
    async fn admin(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut b = self
            .http
            .request(
                method,
                format!("{}/admin/realms/probeward{path}", self.base),
            )
            .bearer_auth(self.admin_token().await);
        if let Some(v) = body {
            b = b.json_body(&v);
        }
        let r = b.send().await.expect("admin call");
        let status = r.status().as_u16();
        (status, json_of(r).await)
    }

    async fn client_secret(&self) -> String {
        let (_, clients) = self
            .admin(reqwest::Method::GET, "/clients?clientId=probeward", None)
            .await;
        let id = clients[0]["id"].as_str().expect("client id").to_owned();
        let (_, s) = self
            .admin(
                reqwest::Method::GET,
                &format!("/clients/{id}/client-secret"),
                None,
            )
            .await;
        s["value"].as_str().expect("secret").to_owned()
    }

    async fn group_id(&self, name: &str) -> String {
        let (_, gs) = self
            .admin(
                reqwest::Method::GET,
                &format!("/groups?search={name}"),
                None,
            )
            .await;
        gs.as_array()
            .and_then(|a| a.iter().find(|g| g["name"] == name))
            .and_then(|g| g["id"].as_str())
            .expect("group")
            .to_owned()
    }

    /// A user with a fresh random password; returns their id (the `sub` Keycloak issues).
    async fn add_user(&self, username: &str, password: &str, groups: &[&str]) -> String {
        let groups: Vec<String> = groups.iter().map(|g| format!("/{g}")).collect();
        let (status, _) = self
            .admin(
                reqwest::Method::POST,
                "/users",
                Some(json!({
                    "username": username, "enabled": true, "emailVerified": true,
                    "firstName": username, "lastName": "Test",
                    "email": format!("{username}@example.test"),
                    "credentials": [{"type": "password", "value": password, "temporary": false}],
                    "groups": groups,
                })),
            )
            .await;
        assert_eq!(status, 201, "create {username}");
        let (_, us) = self
            .admin(
                reqwest::Method::GET,
                &format!("/users?username={username}&exact=true"),
                None,
            )
            .await;
        us[0]["id"].as_str().expect("user id").to_owned()
    }

    async fn set_membership(&self, user: &str, group: &str, member: bool) {
        let g = self.group_id(group).await;
        let m = if member {
            reqwest::Method::PUT
        } else {
            reqwest::Method::DELETE
        };
        let (status, _) = self
            .admin(m, &format!("/users/{user}/groups/{g}"), None)
            .await;
        assert_eq!(status, 204, "group membership");
    }

    /// A new RSA signing key with a higher priority than the realm's own: tokens are signed
    /// with it from now on. Returns its key id.
    async fn rotate_keys(&self) -> String {
        let (status, _) = self
            .admin(
                reqwest::Method::POST,
                "/components",
                Some(json!({
                    "name": "rotated", "providerId": "rsa-generated",
                    "providerType": "org.keycloak.keys.KeyProvider", "parentId": "probeward",
                    "config": {"priority": ["500"], "enabled": ["true"], "active": ["true"],
                               "keySize": ["2048"], "algorithm": ["RS256"]},
                })),
            )
            .await;
        assert_eq!(status, 201, "new key");
        let (_, keys) = self.admin(reqwest::Method::GET, "/keys", None).await;
        keys["active"]["RS256"]
            .as_str()
            .expect("active RS256 key")
            .to_owned()
    }
}

impl Drop for Keycloak {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- Keycloak, last lines of its log:\n{}", self.logs());
        }
        self.stop();
    }
}

// ------------------------------------------------------------------ Probeward

struct Server {
    child: Option<Child>,
    base: String,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(db_url: &str, http: &reqwest::Client) -> Server {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = free_port();
        let log = dir.path().join("server.log");
        let out = std::fs::File::create(&log).expect("log file");
        let child = Command::new(env!("CARGO_BIN_EXE_probeward"))
            .arg("serve")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("PROBEWARD_DATABASE_URL", db_url)
            .env("PROBEWARD_LISTEN", format!("127.0.0.1:{port}"))
            .env("PROBEWARD_VAULT_KEY_FILE", dir.path().join("vault.key"))
            .env("PROBEWARD_PUBLIC_URL", format!("http://127.0.0.1:{port}"))
            .env("PROBEWARD_OIDC_ALLOW_HTTP_LOOPBACK", "true")
            .env("PROBEWARD_LOG", "info")
            .stdout(Stdio::from(out.try_clone().expect("log")))
            .stderr(Stdio::from(out))
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn probeward");
        let mut s = Server {
            child: Some(child),
            base: format!("http://127.0.0.1:{port}"),
            log,
            _dir: dir,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(c) = s.child.as_mut()
                && let Ok(Some(st)) = c.try_wait()
            {
                panic!("probeward exited with {st}: {}", s.log());
            }
            if let Ok(r) = http.get(format!("{}/readyz", s.base)).send().await
                && r.status().is_success()
            {
                return s;
            }
            assert!(Instant::now() < deadline, "not ready: {}", s.log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = self.log();
            let tail: Vec<&str> = log.lines().rev().take(40).collect();
            eprintln!("--- probeward, last lines of its log:");
            for l in tail.iter().rev() {
                eprintln!("{l}");
            }
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct Resp {
    status: u16,
    location: String,
    cookies: Vec<(String, String)>,
    json: Value,
    text: String,
}

async fn send(b: reqwest::RequestBuilder) -> Resp {
    let r = b.send().await.expect("request");
    let status = r.status().as_u16();
    let location = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let cookies = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.to_owned()))
        .collect();
    let text = r.text().await.unwrap_or_default();
    Resp {
        status,
        location,
        cookies,
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

/// A browser: one cookie jar per host, no automatic redirects.
struct Browser {
    http: reqwest::Client,
    jars: BTreeMap<String, BTreeMap<String, String>>,
}

impl Browser {
    fn new(http: &reqwest::Client) -> Browser {
        Browser {
            http: http.clone(),
            jars: BTreeMap::new(),
        }
    }

    fn host(url: &str) -> String {
        url::Url::parse(url)
            .map(|u| format!("{}:{}", u.host_str().unwrap_or(""), u.port().unwrap_or(0)))
            .unwrap_or_default()
    }

    fn cookie_header(&self, url: &str) -> String {
        self.jars
            .get(&Self::host(url))
            .map(|j| {
                j.iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default()
    }

    fn keep(&mut self, url: &str, r: &Resp) {
        let jar = self.jars.entry(Self::host(url)).or_default();
        for (k, v) in &r.cookies {
            jar.insert(k.clone(), v.clone());
        }
    }

    async fn get(&mut self, url: &str) -> Resp {
        let r = send(self.http.get(url).header("cookie", self.cookie_header(url))).await;
        self.keep(url, &r);
        r
    }

    async fn post_form(&mut self, url: &str, form: &[(&str, &str)]) -> Resp {
        let r = send(
            self.http
                .post(url)
                .header("cookie", self.cookie_header(url))
                .form_body(form),
        )
        .await;
        self.keep(url, &r);
        r
    }

    async fn api(&mut self, base: &str, method: reqwest::Method, path: &str, body: Value) -> Resp {
        let url = format!("{base}{path}");
        let mut b = self
            .http
            .request(method.clone(), &url)
            .header("cookie", self.cookie_header(&url));
        if method != reqwest::Method::GET {
            b = b.header("x-probeward-csrf", "1").json_body(&body);
        }
        let r = send(b).await;
        self.keep(&url, &r);
        r
    }
}

/// The form action of Keycloak's login page.
fn form_action(html: &str) -> String {
    let start = html.find("id=\"kc-form-login\"").expect("a login form");
    let rest = &html[start..];
    let a = rest.find("action=\"").expect("an action") + "action=\"".len();
    let end = rest[a..].find('"').expect("end of action");
    rest[a..a + end].replace("&amp;", "&")
}

/// What a login ended with, and the browser that made it.
struct Login {
    browser: Browser,
    result: Resp,
    callback: String,
}

/// Click the sign-in button, fill in the provider's form, come back.
async fn sign_in(server: &str, http: &reqwest::Client, user: &str, password: &str) -> Login {
    let mut b = Browser::new(http);
    let start = b
        .get(&format!("{server}/api/v1/auth/oidc/start?next=/devices"))
        .await;
    assert_eq!(start.status, 303, "start: {}", start.text);
    let page = b.get(&start.location).await;
    assert_eq!(page.status, 200, "login page: {}", page.text);
    let action = form_action(&page.text);
    let sent = b
        .post_form(
            &action,
            &[
                ("username", user),
                ("password", password),
                ("credentialId", ""),
            ],
        )
        .await;
    assert_eq!(sent.status, 302, "login form: {}", sent.text);
    assert!(
        sent.location.starts_with(&format!("{server}{CALLBACK}?")),
        "back to {}",
        sent.location
    );
    let callback = sent.location.clone();
    let result = b.get(&callback).await;
    assert_eq!(result.status, 303, "callback: {}", result.text);
    Login {
        browser: b,
        result,
        callback,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on_with_keycloak() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Err(why) = docker_usable() {
        if std::env::var("PROBEWARD_REQUIRE_DOCKER_TESTS").is_ok_and(|v| v == "1") {
            panic!("Docker is required (PROBEWARD_REQUIRE_DOCKER_TESTS=1): {why}");
        }
        eprintln!("SKIPPED single_sign_on_with_keycloak: Docker is not available ({why})");
        return;
    }
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .expect("client");
    let kc = Keycloak::start(&http).await;
    let db = TestDatabase::migrated().await.expect("database");
    let server = Server::start(&db.url(), &http).await;
    let base = server.base.clone();
    let get = reqwest::Method::GET;
    let post = reqwest::Method::POST;
    let put = reqwest::Method::PUT;
    let patch = reqwest::Method::PATCH;

    let mut admin = Browser::new(&http);
    let r = admin
        .api(
            &base,
            post.clone(),
            "/api/v1/setup",
            json!({"username": "admin", "password": ADMIN_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text);
    let probes = admin
        .api(&base, get.clone(), "/api/v1/probes", json!({}))
        .await;
    let probe = probes.json[0]["id"].as_str().expect("probe").to_owned();
    let g = admin
        .api(
            &base,
            post.clone(),
            "/api/v1/groups",
            json!({"parent": {"type": "probe", "id": probe}, "name": "Ops"}),
        )
        .await;
    assert_eq!(g.status, 201, "{}", g.text);
    let gid = g.json["id"].as_str().expect("group id").to_owned();

    let alice_pw = secret();
    let alice = kc.add_user("alice", &alice_pw, &["ops"]).await;
    let client_secret = kc.client_secret().await;
    let config = |jit: bool, require: bool| {
        json!({
            "enabled": true, "display_name": "Keycloak", "issuer": kc.issuer(),
            "client_id": "probeward", "scopes": ["profile", "email"],
            "groups_claim": "groups", "jit_provisioning": jit, "require_oidc": require,
            "group_mappings": [{"group": "ops", "node_kind": "group", "node_id": gid,
                                "role": "operator"}],
        })
    };
    let mut first = config(false, false);
    first["client_secret"] = json!(client_secret);
    let r = admin
        .api(&base, put.clone(), "/api/v1/settings/oidc", first)
        .await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert!(!r.text.contains(&client_secret));

    // Provisioning off: Keycloak signs alice in, Probeward does not know her.
    let l = sign_in(&base, &http, "alice", &alice_pw).await;
    assert_eq!(l.result.location, "/login?oidc_error=not_provisioned");

    // Provisioning on: she is created and gets the group's grant.
    let r = admin
        .api(
            &base,
            put.clone(),
            "/api/v1/settings/oidc",
            config(true, false),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text);
    let mut l = sign_in(&base, &http, "alice", &alice_pw).await;
    assert_eq!(l.result.location, "/devices");
    let me = l
        .browser
        .api(&base, get.clone(), "/api/v1/auth/session", json!({}))
        .await;
    assert_eq!(me.json["user"]["username"], "alice", "{}", me.text);
    let group = format!("/api/v1/groups/{gid}");
    let seen = l.browser.api(&base, get.clone(), &group, json!({})).await;
    assert_eq!(seen.status, 200, "{}", seen.text);

    // The same callback a second time: the state was used up.
    let again = l.browser.get(&l.callback).await;
    assert_eq!(again.location, "/login?oidc_error=state_unknown");

    // Out of the group at the provider: the grant goes at the next login.
    kc.set_membership(&alice, "ops", false).await;
    let mut l = sign_in(&base, &http, "alice", &alice_pw).await;
    assert_eq!(l.result.location, "/devices");
    let seen = l.browser.api(&base, get.clone(), &group, json!({})).await;
    assert_eq!(seen.status, 404, "{}", seen.text);
    kc.set_membership(&alice, "ops", true).await;

    // Keycloak rotates its signing key: the new key is fetched by its id.
    let fresh = kc.rotate_keys().await;
    // The server fetches an unknown key at most every ten seconds.
    tokio::time::sleep(Duration::from_secs(11)).await;
    let mut l = sign_in(&base, &http, "alice", &alice_pw).await;
    assert_eq!(l.result.location, "/devices", "after rotation to {fresh}");
    let seen = l.browser.api(&base, get.clone(), &group, json!({})).await;
    assert_eq!(seen.status, 200, "{}", seen.text);

    // Single sign-on required, with the administrator as break-glass account.
    let me = admin
        .api(&base, get.clone(), "/api/v1/auth/session", json!({}))
        .await;
    let aid = me.json["user"]["id"].as_str().expect("admin id").to_owned();
    let u = admin
        .api(
            &base,
            get.clone(),
            &format!("/api/v1/users/{aid}"),
            json!({}),
        )
        .await;
    let r = admin
        .api(
            &base,
            patch.clone(),
            &format!("/api/v1/users/{aid}"),
            json!({"version": u.json["version"], "break_glass": true}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text);
    let r = admin
        .api(
            &base,
            post.clone(),
            "/api/v1/users",
            json!({"username": "carol", "password": "another long passphrase 42", "role": "viewer"}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text);
    let r = admin
        .api(
            &base,
            put.clone(),
            "/api/v1/settings/oidc",
            config(true, true),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text);

    // A login is under way when the provider goes away.
    let mut b = Browser::new(&http);
    let start = b
        .get(&format!("{base}/api/v1/auth/oidc/start?next=/"))
        .await;
    assert_eq!(start.status, 303, "{}", start.text);
    let state = url::Url::parse(&start.location)
        .expect("url")
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state");
    kc.stop();
    let r = b
        .get(&format!("{base}{CALLBACK}?code=whatever&state={state}"))
        .await;
    assert_eq!(r.location, "/login?oidc_error=provider_unavailable");

    // The break-glass password still works; other passwords do not.
    let mut bg = Browser::new(&http);
    let r = bg
        .api(
            &base,
            post.clone(),
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text);
    let r = Browser::new(&http)
        .api(
            &base,
            post.clone(),
            "/api/v1/auth/login",
            json!({"username": "carol", "password": "another long passphrase 42"}),
        )
        .await;
    assert_eq!(r.status, 401, "{}", r.text);

    // Every login and refusal is in the audit record, and no secret is.
    let audit = bg
        .api(&base, get.clone(), "/api/v1/audit?limit=500", json!({}))
        .await;
    assert_eq!(audit.status, 200, "{}", audit.text);
    for action in [
        "auth.oidc_login",
        "auth.oidc_login_failed",
        "grant.oidc_add",
        "grant.oidc_remove",
    ] {
        assert!(
            audit.text.contains(action),
            "no {action} in the audit record"
        );
    }
    assert!(!audit.text.contains(&client_secret));
    assert!(!audit.text.contains(&alice_pw));
    assert!(!server.log().contains(&client_secret));
}
