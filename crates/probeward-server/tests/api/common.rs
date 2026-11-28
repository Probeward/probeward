//! Test harness: a migrated scratch database, the real router, a manual clock and a client
//! that keeps the session cookie and sends the CSRF header.

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::Utc;
use http_body_util::BodyExt;
use probeward_server::clock::ManualClock;
use probeward_server::config::{PasswordCost, ServerConfig};
use probeward_server::spa::NoAssets;
use probeward_server::{AppState, build_router};
use probeward_store::testkit::TestDatabase;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

pub type R = Result<(), Box<dyn std::error::Error + Send + Sync>>;

pub const ADMIN_PASSWORD: &str = "correct horse battery staple";
pub const USER_PASSWORD: &str = "another long passphrase 42";

pub struct App {
    pub db: TestDatabase,
    pub state: AppState,
    pub router: Router,
    pub clock: Arc<ManualClock>,
    _dir: tempfile::TempDir,
}

impl App {
    pub async fn new() -> App {
        Self::with(|s| s).await
    }

    /// Build the app, letting the caller swap seams on the state first.
    pub async fn with(f: impl FnOnce(AppState) -> AppState) -> App {
        let db = TestDatabase::migrated().await.expect("test database");
        let dir = tempfile::tempdir().expect("tempdir");
        let store = db.store().clone();
        let vault = store
            .open_vault(&dir.path().join("vault.key"), Utc::now())
            .await
            .expect("vault");
        store
            .tree()
            .ensure_local_probe("Local probe")
            .await
            .expect("local probe");
        let mut config = ServerConfig::with_database_url(db.url());
        config.password_cost = PasswordCost::for_tests();
        let clock = Arc::new(ManualClock::new(Utc::now()));
        let state = AppState::new(store, vault, config)
            .expect("state")
            .with_clock(clock.clone())
            .with_assets(Arc::new(NoAssets));
        let state = f(state);
        let router = build_router(state.clone());
        App {
            db,
            state,
            router,
            clock,
            _dir: dir,
        }
    }

    pub fn client(&self) -> Client {
        Client {
            router: self.router.clone(),
            cookie: None,
            bearer: None,
            peer: SocketAddr::from(([127, 0, 0, 1], 40000)),
            csrf: true,
        }
    }

    /// Run first-run setup and return the logged-in admin.
    pub async fn admin(&self) -> Client {
        let mut c = self.client();
        let r = c
            .post(
                "/api/v1/setup",
                json!({"username": "admin", "password": ADMIN_PASSWORD}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        c
    }

    /// Create a user with `role` (as `admin`) and return them logged in.
    pub async fn user(&self, admin: &mut Client, name: &str, role: &str) -> Client {
        let r = admin
            .post(
                "/api/v1/users",
                json!({"username": name, "password": USER_PASSWORD, "role": role}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let mut c = self.client();
        let r = c
            .post(
                "/api/v1/auth/login",
                json!({"username": name, "password": USER_PASSWORD}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        c
    }

    pub async fn local_probe(&self) -> Value {
        let p = self
            .state
            .store
            .tree()
            .local_probe()
            .await
            .expect("query")
            .expect("local probe");
        json!({"type": "probe", "id": p.id.0})
    }

    pub async fn audit_actions(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id")
            .fetch_all(self.db.pool())
            .await
            .expect("audit")
    }
}

pub struct Client {
    pub router: Router,
    pub cookie: Option<String>,
    /// Send `Authorization: Bearer` with this API token.
    pub bearer: Option<String>,
    pub peer: SocketAddr,
    /// Send the CSRF header on unsafe methods.
    pub csrf: bool,
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
    pub json: Value,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap_or_default()
    }
}

impl Client {
    pub async fn request(&mut self, method: Method, path: &str, body: Option<Value>) -> Resp {
        self.request_with_header(method, path, body, None).await
    }

    pub async fn request_with_header(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        extra: Option<(&str, &str)>,
    ) -> Resp {
        let mut b = Request::builder().method(method.clone()).uri(path);
        if let Some((k, v)) = extra {
            b = b.header(k, v);
        }
        if let Some(c) = &self.cookie {
            b = b.header(header::COOKIE, format!("probeward_session={c}"));
        }
        if let Some(t) = &self.bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let unsafe_method = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
        if unsafe_method && self.csrf {
            b = b.header("x-probeward-csrf", "1");
        }
        let req_body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).expect("json"))
            }
            None => Body::empty(),
        };
        let mut req = b.body(req_body).expect("request");
        req.extensions_mut().insert(ConnectInfo(self.peer));
        let resp = self.router.clone().oneshot(req).await.expect("infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        for v in headers.get_all(header::SET_COOKIE) {
            let s = v.to_str().unwrap_or_default();
            if let Some(rest) = s.strip_prefix("probeward_session=") {
                let value = rest.split(';').next().unwrap_or_default();
                if value.is_empty() || s.contains("Max-Age=0") {
                    self.cookie = None;
                } else {
                    self.cookie = Some(value.to_owned());
                }
            }
        }
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            text,
            json,
        }
    }

    /// A GET whose body is left unread, for streams.
    pub async fn raw_get(&self, path: &str) -> axum::response::Response {
        let mut b = Request::builder().method(Method::GET).uri(path);
        if let Some(c) = &self.cookie {
            b = b.header(header::COOKIE, format!("probeward_session={c}"));
        }
        let mut req = b.body(Body::empty()).expect("request");
        req.extensions_mut().insert(ConnectInfo(self.peer));
        self.router.clone().oneshot(req).await.expect("infallible")
    }

    pub async fn get(&mut self, path: &str) -> Resp {
        self.request(Method::GET, path, None).await
    }
    pub async fn post(&mut self, path: &str, body: Value) -> Resp {
        self.request(Method::POST, path, Some(body)).await
    }
    pub async fn patch(&mut self, path: &str, body: Value) -> Resp {
        self.request(Method::PATCH, path, Some(body)).await
    }
    pub async fn put(&mut self, path: &str, body: Value) -> Resp {
        self.request(Method::PUT, path, Some(body)).await
    }
    pub async fn delete(&mut self, path: &str) -> Resp {
        self.request(Method::DELETE, path, None).await
    }
}

/// Assert a status, printing the body on failure.
#[macro_export]
macro_rules! expect {
    ($resp:expr, $status:expr) => {{
        let r = $resp;
        assert_eq!(r.status, $status, "{} {}", r.status, r.text);
        r
    }};
}

/// A group, a device and two sensors under the local probe, created through the API.
pub struct Fixture {
    pub group: String,
    pub device: String,
    pub ping: String,
    pub port: String,
}

pub async fn fixture(app: &App, c: &mut Client) -> Fixture {
    let probe = app.local_probe().await;
    let g = expect!(
        c.post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "Servers"})
        )
        .await,
        StatusCode::CREATED
    );
    let group = g.json["id"].as_str().unwrap_or_default().to_owned();
    let d = expect!(
        c.post(
            "/api/v1/devices",
            json!({"parent": {"type": "group", "id": group}, "name": "web-1", "address": "192.0.2.10"}),
        )
        .await,
        StatusCode::CREATED
    );
    let device = d.json["id"].as_str().unwrap_or_default().to_owned();
    let s = expect!(
        c.post(
            "/api/v1/sensors",
            json!({"device_id": device, "kind": "ping", "name": "Ping"}),
        )
        .await,
        StatusCode::CREATED
    );
    let ping = s.json["id"].as_str().unwrap_or_default().to_owned();
    let s = expect!(
        c.post(
            "/api/v1/sensors",
            json!({"device_id": device, "kind": "tcp_port", "name": "SSH", "params": {"port": 22}}),
        )
        .await,
        StatusCode::CREATED
    );
    let port = s.json["id"].as_str().unwrap_or_default().to_owned();
    Fixture {
        group,
        device,
        ping,
        port,
    }
}
