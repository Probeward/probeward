//! The whole system, live: the `probeward` binary with its runtime on a random port and a
//! scratch database, real `snmpd` and `sshd`, an HTTP target and a webhook receiver, all
//! driven through the HTTP API only.
//!
//! A missing `snmpd` or `sshd` fails with what to install, unless
//! `PROBEWARD_SKIP_DAEMON_TESTS=1` is set.

#[allow(dead_code)]
#[path = "../../../probeward-sensors/tests/common/daemons.rs"]
mod daemons;

use daemons::{COMMUNITY, free_tcp_port, start_snmpd, start_sshd};
use probeward_store::testkit::TestDatabase;
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASSWORD: &str = "correct horse battery staple";

// ------------------------------------------------------------------ the server process

struct Server {
    child: Option<Child>,
    base: String,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(db_url: &str) -> Server {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = free_tcp_port();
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
        let http = reqwest::Client::new();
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

    /// SIGTERM, and the exit status: the graceful shutdown must finish by itself.
    async fn stop(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("running");
        let pid = child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.is_ok_and(|s| s.success()), "kill -TERM");
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return st;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "probeward did not stop within 20 s of SIGTERM: {}",
                    self.log()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = self.log();
            let tail: Vec<&str> = log.lines().rev().take(60).collect();
            let alive = self.child.as_mut().map(|c| c.try_wait());
            eprintln!("--- probeward ({alive:?}), last lines of its log:");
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

// ------------------------------------------------------------------ an API client

struct Api {
    base: String,
    http: reqwest::Client,
    cookie: Option<String>,
}

struct Resp {
    status: u16,
    json: Value,
    text: String,
}

impl Api {
    async fn call(&mut self, method: reqwest::Method, path: &str, body: Option<Value>) -> Resp {
        let mut b = self
            .http
            .request(method.clone(), format!("{}{path}", self.base));
        if let Some(c) = &self.cookie {
            b = b.header("cookie", format!("probeward_session={c}"));
        }
        if method != reqwest::Method::GET {
            b = b.header("x-probeward-csrf", "1");
        }
        if let Some(v) = body {
            b = b
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&v).expect("json"));
        }
        let r = b.send().await.expect("request");
        let status = r.status().as_u16();
        for v in r.headers().get_all("set-cookie") {
            if let Some(rest) = v
                .to_str()
                .unwrap_or_default()
                .strip_prefix("probeward_session=")
            {
                self.cookie = rest.split(';').next().map(str::to_owned);
            }
        }
        let bytes = r.bytes().await.expect("body");
        Resp {
            status,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
    async fn get(&mut self, p: &str) -> Resp {
        self.call(reqwest::Method::GET, p, None).await
    }
    async fn post(&mut self, p: &str, b: Value) -> Resp {
        self.call(reqwest::Method::POST, p, Some(b)).await
    }
    async fn patch(&mut self, p: &str, b: Value) -> Resp {
        self.call(reqwest::Method::PATCH, p, Some(b)).await
    }

    async fn created(&mut self, p: &str, b: Value) -> String {
        let r = self.post(p, b).await;
        assert_eq!(r.status, 201, "{p}: {}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    async fn settings(&mut self, kind: &str, id: &str, settings: Value) {
        let cur = self.get(&format!("/api/v1/{kind}s/{id}")).await;
        assert_eq!(cur.status, 200, "{}", cur.text);
        let version = cur
            .json
            .as_object()
            .and_then(|o| o.values().find(|x| x["version"].is_i64()))
            .map(|x| x["version"].clone())
            .expect("a version");
        let r = self
            .patch(
                &format!("/api/v1/nodes/{kind}/{id}/settings"),
                json!({"version": version, "settings": settings}),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.text);
    }

    async fn status(&mut self, sensor: &str) -> Value {
        let r = self.get(&format!("/api/v1/sensors/{sensor}")).await;
        assert_eq!(r.status, 200, "{}", r.text);
        r.json["status"].clone()
    }
}

// ------------------------------------------------------------------ the HTTP target

/// A web server that can be stopped (connections refused) and brought back on the same port.
struct Target {
    port: u16,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Target {
    async fn start(port: u16) -> Target {
        let mut tries = 0;
        let listener = loop {
            match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                Ok(l) => break l,
                // The old listener's port can take a moment to come free.
                Err(_) if tries < 50 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("cannot rebind the HTTP target on {port}: {e}"),
            }
        };
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "hello" }));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        Target {
            port,
            stop: Some(tx),
            task: Some(task),
        }
    }

    /// Stop accepting and close every connection, idle keep-alive ones included.
    async fn stop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(10), t).await;
        }
    }
}

// ------------------------------------------------------------------ the webhook receiver

#[derive(Clone, Debug)]
struct Hook {
    event_type: String,
    event_id: String,
    body: Value,
}

async fn receiver() -> (String, Arc<Mutex<Vec<Hook>>>) {
    let seen: Arc<Mutex<Vec<Hook>>> = Arc::default();
    let s = seen.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let s = s.clone();
                async move {
                    let h = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned()
                    };
                    if let Ok(mut v) = s.lock() {
                        v.push(Hook {
                            event_type: h("x-probeward-event-type"),
                            event_id: h("x-probeward-event-id"),
                            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                        });
                    }
                    "ok"
                }
            },
        ),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, seen)
}

fn hooks(seen: &Arc<Mutex<Vec<Hook>>>, event_type: &str, sensor: &str) -> Vec<Hook> {
    seen.lock()
        .map(|v| {
            v.iter()
                .filter(|h| h.event_type == event_type && h.body["sensor"]["id"] == sensor)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

async fn wait_for<F, Fut>(what: &str, secs: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match f().await {
            Ok(()) => return,
            Err(e) if Instant::now() > deadline => panic!("{what} within {secs} s: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
}

/// Wait until the agent reports CPU load. net-snmp computes it from samples, so a freshly
/// started agent has none for about a minute and discovery would rightly not propose it.
async fn cpu_ready(port: u16) {
    use probeward_model::Credential;
    use probeward_sensors::proto::snmp::{Oid, SnmpClient, SnmpValue, SystemSnmp};
    let cred = Credential::SnmpV2c {
        community: COMMUNITY.into(),
    };
    let addr = format!("127.0.0.1:{port}").parse().expect("addr");
    // ssCpuIdle.0
    let idle = Oid::new(&[1, 3, 6, 1, 4, 1, 2021, 11, 11, 0]);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Ok(s) = SystemSnmp
            .open(addr, &cred, Duration::from_millis(500))
            .await
            && let Ok(v) = s.get(std::slice::from_ref(&idle)).await
            && v.iter().any(|b| matches!(b.value, SnmpValue::Integer(_)))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "snmpd reported no CPU load within 120 s"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

// ------------------------------------------------------------------ the test

#[tokio::test(flavor = "multi_thread")]
async fn the_whole_system_monitors_pages_once_and_recovers_once() {
    let started = Instant::now();
    // The client is built with rustls and no provider of its own, as in the server.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let Some(snmpd) = start_snmpd().await else {
        return;
    };
    let Some(sshd) = start_sshd(None, None).await else {
        return;
    };
    let mut target = Target::start(0).await;
    let (hook_url, seen) = receiver().await;
    let db = TestDatabase::migrated().await.expect("database");
    let mut server = Server::start(&db.url()).await;
    let mut api = Api {
        base: server.base.clone(),
        http: reqwest::Client::new(),
        cookie: None,
    };

    // First-run setup.
    let r = api
        .post(
            "/api/v1/setup",
            json!({"username": "admin", "password": PASSWORD}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text);

    // Credentials and the webhook destination.
    let snmp = api
        .created(
            "/api/v1/credentials",
            json!({"name": "lab v2c", "credential": {"kind": "snmp_v2c", "community": COMMUNITY}}),
        )
        .await;
    let ssh = api
        .created(
            "/api/v1/credentials",
            json!({"name": "lab ssh", "credential": {"kind": "ssh_key", "username": sshd.user,
                   "private_key": sshd.good_key}}),
        )
        .await;
    let hook_secret = api
        .created(
            "/api/v1/credentials",
            json!({"name": "ops hook", "credential": {"kind": "secret", "value": hook_url}}),
        )
        .await;
    let dest = api
        .created(
            "/api/v1/destinations",
            json!({"name": "ops", "kind": "webhook", "credential_id": hook_secret}),
        )
        .await;

    // A group polled every 5 seconds, discovered into.
    let tree = api.get("/api/v1/tree").await;
    let probe = tree.json["probes"][0]["id"]
        .as_str()
        .expect("probe")
        .to_owned();
    let group = api
        .created(
            "/api/v1/groups",
            json!({"parent": {"type": "probe", "id": probe}, "name": "Lab"}),
        )
        .await;
    api.settings("group", &group, json!({"interval_secs": 5}))
        .await;

    cpu_ready(snmpd.port).await;
    let job = api
        .created(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["127.0.0.1/32"], "target_group_id": group,
                   "credential_ids": [snmp, ssh], "notify_destination_id": dest,
                   "options": {"snmp_port": snmpd.port, "ssh_port": sshd.port,
                               "tcp_ports": [target.port], "check_timeout_ms": 3000}}),
        )
        .await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let detail = loop {
        let r = api.get(&format!("/api/v1/discovery/jobs/{job}")).await;
        match r.json["job"]["status"].as_str() {
            Some("finished") => break r.json,
            Some("failed" | "cancelled") => panic!("discovery ended badly: {}", r.text),
            _ => assert!(
                Instant::now() < deadline,
                "discovery did not finish: {}",
                r.text
            ),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let proposal = &detail["results"][0]["proposal"];
    let proposed: Vec<&str> = proposal["sensors"]
        .as_array()
        .expect("sensors")
        .iter()
        .filter_map(|s| s["kind"].as_str())
        .collect();
    for k in [
        "ping",
        "snmp_uptime",
        "snmp_cpu",
        "snmp_memory",
        "snmp_interface",
    ] {
        assert!(proposed.contains(&k), "{k} not proposed: {proposal}");
    }
    assert_eq!(proposal["device"]["protocol"], "snmp", "{proposal}");
    let r = api
        .post(&format!("/api/v1/discovery/jobs/{job}/apply"), json!({}))
        .await;
    assert_eq!(r.status, 200, "{}", r.text);
    let applied = &r.json["applied"][0];
    assert_eq!(applied["credentials_set"], true, "{applied}");
    assert_eq!(applied["notify_rule_set"], true, "{applied}");
    let device = applied["device_id"].as_str().expect("device").to_owned();

    // The SSH, TCP and HTTP checks are added by hand: one primary template wins discovery,
    // and a random port matches no service template.
    let mut extra = Vec::new();
    for (kind, name, params) in [
        ("ssh_load", "Load", json!({"port": sshd.port})),
        (
            "ssh_disk",
            "Disk /",
            json!({"port": sshd.port, "mount": "/"}),
        ),
        (
            "http_status",
            "Web",
            json!({"scheme": "http", "port": target.port, "path": "/"}),
        ),
        ("tcp_port", "SSH port", json!({"port": sshd.port})),
    ] {
        extra.push(
            api.created(
                "/api/v1/sensors",
                json!({"device_id": device, "kind": kind, "name": name, "params": params}),
            )
            .await,
        );
    }
    api.settings("device", &device, json!({"ssh_credential": ssh}))
        .await;
    let web = extra[2].clone();

    // Every sensor is polled for real and comes up.
    let tree = api.get("/api/v1/tree").await;
    let sensors: Vec<(String, String)> = tree.json["sensors"]
        .as_array()
        .expect("sensors")
        .iter()
        .filter(|s| s["device_id"] == device.as_str())
        .map(|s| {
            (
                s["id"].as_str().unwrap_or_default().to_owned(),
                s["kind"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let kinds: Vec<&str> = sensors.iter().map(|(_, k)| k.as_str()).collect();
    for k in [
        "ping",
        "tcp_port",
        "http_status",
        "snmp_uptime",
        "snmp_cpu",
        "snmp_memory",
        "snmp_interface",
        "ssh_disk",
        "ssh_load",
    ] {
        assert!(kinds.contains(&k), "no {k} sensor: {kinds:?}");
    }
    // The processor and load sensors measure the machine running the tests, so a parallel
    // build drives them past their shipped limits and they page for real. This test is about
    // the web server's incident; the host's own load must not take part in it.
    for (id, kind) in &sensors {
        let channel = match kind.as_str() {
            "snmp_cpu" => "cpu_pct",
            "ssh_load" => "load_per_core",
            _ => continue,
        };
        let s = api.get(&format!("/api/v1/sensors/{id}")).await;
        assert_eq!(s.status, 200, "{}", s.text);
        let r = api
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": s.json["sensor"]["version"],
                       "channel_limits": {channel: {"warn_max": 1.0e9, "error_max": 1.0e9}}}),
            )
            .await;
        assert_eq!(r.status, 200, "{kind}: {}", r.text);
    }
    for (id, kind) in &sensors {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let st = api.status(id).await;
            if st["health"] == "up" && st["last_values"].as_array().is_some_and(|v| !v.is_empty()) {
                break;
            }
            assert!(Instant::now() < deadline, "{kind} is not up: {st}");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    // The series behind each sensor can be read back.
    tokio::time::sleep(Duration::from_secs(6)).await;
    for (id, kind) in &sensors {
        let r = api.get(&format!("/api/v1/sensors/{id}/series")).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let points: usize = r.json["channels"]
            .as_array()
            .map(|cs| {
                cs.iter()
                    .map(|c| c["points"].as_array().map(Vec::len).unwrap_or(0))
                    .sum()
            })
            .unwrap_or(0);
        assert!(points > 0, "{kind}: no points: {}", r.text);
    }
    assert!(
        seen.lock().map(|v| v.is_empty()).unwrap_or(false),
        "nothing pages while all is well: {:?}",
        seen.lock().map(|v| v.clone())
    );

    // The web server stops: exactly one opening page, for it alone.
    target.stop().await;
    wait_for("the opening page", 60, || {
        let seen = seen.clone();
        let web = web.clone();
        async move {
            match hooks(&seen, "opened", &web).len() {
                0 => Err("none yet".into()),
                _ => Ok(()),
            }
        }
    })
    .await;
    let opened = hooks(&seen, "opened", &web);
    // A refused connection is a failed poll: failing, with health left at the last value a
    // successful poll set, as the engine defines it.
    let b = &opened[0].body;
    assert_eq!(b["status"]["failing"], true, "{b:#}");
    assert_eq!(b["status"]["freshness"], "collection_failure", "{b:#}");
    assert_eq!(b["trigger"]["kind"], "unreachable", "{b:#}");
    assert!(
        b["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("DOWN ")),
        "{b:#}"
    );
    assert!(!opened[0].event_id.is_empty());
    let incident = opened[0].body["incident"]["id"].clone();
    // Several more failing polls change nothing.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        hooks(&seen, "opened", &web).len(),
        1,
        "{:?}",
        seen.lock().map(|v| v.clone())
    );

    // It comes back: exactly one recovery, for the same incident.
    target = Target::start(target.port).await;
    wait_for("the recovery page", 60, || {
        let seen = seen.clone();
        let web = web.clone();
        async move {
            match hooks(&seen, "recovered", &web).len() {
                0 => Err("none yet".into()),
                _ => Ok(()),
            }
        }
    })
    .await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    let recovered = hooks(&seen, "recovered", &web);
    assert_eq!(recovered.len(), 1, "{recovered:?}");
    assert_eq!(recovered[0].body["incident"]["id"], incident);
    assert_eq!(hooks(&seen, "opened", &web).len(), 1);
    // Nothing else paged.
    let all = seen.lock().map(|v| v.clone()).unwrap_or_default();
    assert_eq!(all.len(), 2, "{all:#?}");

    // The system reports itself healthy, and its incident is closed.
    let s = api.get("/api/v1/system/status").await;
    assert_eq!(s.status, 200, "{}", s.text);
    assert_eq!(s.json["runtime"]["healthy"], true, "{}", s.text);
    assert_eq!(s.json["open_incidents"], 0, "{}", s.text);

    // A graceful stop, with a live event stream open, and no secret in the server's log.
    let sse = api
        .http
        .get(format!("{}/api/v1/events", api.base))
        .header(
            "cookie",
            format!(
                "probeward_session={}",
                api.cookie.clone().unwrap_or_default()
            ),
        )
        .send()
        .await
        .expect("event stream");
    assert_eq!(sse.status().as_u16(), 200);
    let st = server.stop().await;
    drop(sse);
    assert!(st.success(), "exit {st}: {}", server.log());
    let log = server.log();
    assert!(log.contains("stopped"), "{log}");
    for secret in [COMMUNITY, hook_url.as_str()] {
        assert!(!log.contains(secret), "the log holds a secret");
    }
    for line in sshd.good_key.lines().filter(|l| l.len() > 20) {
        assert!(!log.contains(line), "the log holds the SSH key");
    }
    target.stop().await;
    db.drop_database().await.expect("drop database");
    eprintln!(
        "live end-to-end passed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
}
