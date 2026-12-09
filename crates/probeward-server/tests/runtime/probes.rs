//! Remote probes end to end in one process: the core's runtime with its probe listener, and a
//! probe agent talking to it over a real TLS socket (through a proxy the tests can cut). The
//! core and the probe share the manual clock, except where a test skews the probe's.

use crate::harness::{Behave, Rt, Script, ScriptedFactory};
use axum::http::StatusCode;
use chrono::TimeDelta;
use futures_util::{SinkExt, StreamExt};
use probeward_model::{ChannelValue, FailureKind, PollOutcome, SensorId, Timestamp};
use probeward_sensors::{Clients, Registry};
use probeward_server::clock::{Clock, ManualClock, Sleep};
use probeward_server::probe::agent::{self, AgentExit, AgentOptions};
use probeward_server::probe::protocol::{CoreMessage, ProbeMessage, RefusalCode, Sample};
use probeward_server::probe::state::StateDir;
use probeward_server::probe::tls::{core_server_name, session_client_config};
use probeward_server::runtime::poller::{RegistryFactory, SensorFactory};
use probeward_server::runtime::probes::ProbeOptions;
use probeward_store::metrics::{MetricsStore, ScanOutcome};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};
use tokio_tungstenite::tungstenite::Message;

const ADDR: &str = "192.0.2.50";
const B64: data_encoding::Encoding = data_encoding::BASE64;

/// A TCP forwarder between probe and core whose connections can be cut, as a network outage
/// would.
struct Proxy {
    addr: SocketAddr,
    down: Arc<AtomicBool>,
    stalled: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<TcpStream>>>,
    conns: Arc<Mutex<Vec<AbortHandle>>>,
    task: JoinHandle<()>,
}

impl Proxy {
    async fn start(target: SocketAddr) -> Proxy {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let down = Arc::new(AtomicBool::new(false));
        let stalled = Arc::new(AtomicBool::new(false));
        let held: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let conns: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let (d, s, hd, c) = (down.clone(), stalled.clone(), held.clone(), conns.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = l.accept().await {
                if s.load(Ordering::SeqCst) {
                    // Accepted and never answered, like a firewall that lets the SYN through
                    // and loses everything after it.
                    hd.lock().expect("lock").push(inbound);
                    continue;
                }
                if d.load(Ordering::SeqCst) {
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
        Proxy {
            addr,
            down,
            stalled,
            held,
            conns,
            task,
        }
    }

    /// Cut the open connections and leave new ones hanging without an answer.
    fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
        self.cut();
    }

    fn held(&self) -> usize {
        self.held.lock().expect("lock").len()
    }

    fn cut(&self) {
        self.down.store(true, Ordering::SeqCst);
        for h in self.conns.lock().expect("lock").drain(..) {
            h.abort();
        }
    }

    fn restore(&self) {
        self.down.store(false, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.cut();
        self.task.abort();
    }
}

/// A probe clock `skew` ahead of the core's.
struct Skewed {
    inner: Arc<ManualClock>,
    skew: TimeDelta,
}

impl Clock for Skewed {
    fn now(&self) -> Timestamp {
        self.inner.now() + self.skew
    }
    fn sleep_until(&self, deadline: Timestamp) -> Sleep {
        self.inner.sleep_until(deadline - self.skew)
    }
}

struct Agent {
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<AgentExit, String>>,
}

impl Agent {
    async fn stop(self) -> AgentExit {
        let _ = self.stop.send(true);
        self.task
            .await
            .expect("agent task")
            .expect("agent stops cleanly")
    }
}

struct Remote {
    t: Rt,
    probe: String,
    token: String,
    port: u16,
    proxy: Proxy,
    /// What the probe's sensors answer, and the polls they saw.
    script: Arc<Script>,
    dir: tempfile::TempDir,
    agent: Option<Agent>,
    device: String,
    sensor: String,
    core_protocol: (u32, u32),
    /// Where the core finds probe update files, if anywhere.
    binaries: Option<PathBuf>,
    /// The probe runs the real sensors instead of the scripted ones.
    real_sensors: bool,
    /// The probe host's own protocol clients, its script directory among them.
    clients: Clients,
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").port()
}

impl Remote {
    async fn new() -> Remote {
        Self::with_core_protocol((1, 1)).await
    }

    async fn with_core_protocol(core_protocol: (u32, u32)) -> Remote {
        let mut t = Rt::new().await;
        let hook = t.webhook("ops", "https://hooks.example/probe").await;
        let r = t
            .admin
            .post("/api/v1/probes", json!({"name": "Branch"}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let probe = r.json["probe"]["id"].as_str().expect("id").to_owned();
        let token = r.json["pairing_token"].as_str().expect("token").to_owned();
        assert!(token.starts_with("PWP1-"));
        t.settings(
            "probe",
            &probe,
            json!({"notify": [{"destination": hook}], "timeout_secs": 20}),
        )
        .await;
        let device = t
            .device(json!({"type": "probe", "id": probe}), "branch-router", ADDR)
            .await;
        let sensor = t.sensor(&device, "ping", "Ping", json!({})).await;
        let port = free_port();
        let mut me = Remote {
            proxy: Proxy::start(SocketAddr::from(([127, 0, 0, 1], port))).await,
            t,
            probe,
            token,
            port,
            script: Arc::new(Script::default()),
            dir: tempfile::tempdir().expect("dir"),
            agent: None,
            device,
            sensor,
            core_protocol,
            binaries: None,
            real_sensors: false,
            clients: Clients::system(),
        };
        me.start_core().await;
        me
    }

    fn probe_options(port: u16, protocol: (u32, u32)) -> ProbeOptions {
        ProbeOptions {
            listen: Some(SocketAddr::from(([127, 0, 0, 1], port))),
            grace: Duration::from_secs(120),
            ping_every: Duration::from_millis(500),
            idle_timeout: Duration::from_secs(10),
            status_every: Duration::from_millis(100),
            protocol,
            ..ProbeOptions::default()
        }
    }

    async fn start_core(&mut self) {
        let mut opts = Self::probe_options(self.port, self.core_protocol);
        opts.binaries_dir = self.binaries.clone();
        self.t
            .start_with(move |mut o| {
                o.probes = opts;
                o
            })
            .await;
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("probe-state")
    }

    fn agent_options(&self, token: Option<String>) -> AgentOptions {
        let mut o = AgentOptions::new(self.proxy.addr.to_string(), self.state_dir());
        o.pairing_token = token;
        o.exe = None;
        o.backoff_max = Duration::from_millis(200);
        o.refused_backoff = Duration::from_millis(300);
        o.status_every = Duration::from_millis(100);
        o.idle_timeout = Duration::from_secs(10);
        o.ack_timeout = Duration::from_secs(2);
        o
    }

    fn start_agent_with(&mut self, opts: AgentOptions, clock: Arc<dyn Clock>) {
        let factory: Arc<dyn SensorFactory> = if self.real_sensors {
            Arc::new(RegistryFactory::new(Arc::new(Registry::new())))
        } else {
            Arc::new(ScriptedFactory {
                script: self.script.clone(),
                real: RegistryFactory::new(Arc::new(Registry::new())),
            })
        };
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(agent::run(opts, clock, factory, self.clients.clone(), rx));
        self.agent = Some(Agent { stop, task });
    }

    fn start_agent(&mut self) {
        let token = Some(self.token.clone());
        let opts = self.agent_options(token);
        let clock = self.t.app.clock.clone();
        self.start_agent_with(opts, clock);
    }

    async fn stop_agent(&mut self) {
        if let Some(a) = self.agent.take() {
            assert_eq!(a.stop().await, AgentExit::Stopped);
        }
    }

    async fn info(&mut self) -> Value {
        let r = self.t.admin.get("/api/v1/probes").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.json
            .as_array()
            .and_then(|a| a.iter().find(|p| p["id"] == self.probe.as_str()))
            .cloned()
            .expect("probe listed")
    }

    async fn wait_for(&mut self, what: &str, f: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..600 {
            let i = self.info().await;
            if f(&i) {
                return i;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let i = self.info().await;
        panic!("timed out waiting for {what}: {i}");
    }

    async fn connected(&mut self) -> Value {
        self.wait_for("the probe to connect", |i| i["connection"] == "connected")
            .await
    }

    /// Wait until the probe has nothing left to replay and the core has written it all.
    async fn drained(&mut self) -> Value {
        self.wait_for("the probe buffer to drain", |i| {
            i["connection"] == "connected" && i["buffer"]["samples"] == 0
        })
        .await;
        self.t.settle().await;
        self.info().await
    }

    /// Move the shared clock in one-second steps, slowly enough for a poll to make the round
    /// trip to the probe within each step.
    async fn advance(&self, secs: i64) {
        for _ in 0..secs {
            self.t.app.clock.advance(TimeDelta::seconds(1));
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
        self.t.settle().await;
    }

    fn sensor_id(&self) -> SensorId {
        SensorId(self.sensor.parse().expect("uuid"))
    }

    async fn history(&self, from: Timestamp, to: Timestamp) -> Vec<(Timestamp, ScanOutcome)> {
        self.t
            .app
            .state
            .metrics
            .raw(self.sensor_id(), from, to, None)
            .await
            .expect("history")
            .into_iter()
            .map(|r| (r.ts, r.outcome))
            .collect()
    }

    async fn rows(&self) -> (i64, i64) {
        sqlx::query_as("SELECT count(*), count(DISTINCT ts) FROM scans WHERE sensor_id = $1")
            .bind(self.sensor_id().0)
            .fetch_one(self.t.app.db.pool())
            .await
            .expect("count")
    }

    fn probe_pages(&self, kind: &str) -> usize {
        self.t
            .transport
            .of_type(kind)
            .iter()
            .filter(|s| s.payload["sensor"].is_null())
            .count()
    }

    fn sensor_pages(&self) -> usize {
        self.t
            .transport
            .sent()
            .iter()
            .filter(|s| !s.payload["sensor"].is_null())
            .count()
    }

    async fn probe_incidents(&self) -> usize {
        self.t
            .open_incidents()
            .await
            .iter()
            .filter(|i| i.sensor_id.is_none())
            .count()
    }

    async fn finish(mut self) {
        if let Some(a) = self.agent.take() {
            let _ = a.stop.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(5), a.task).await;
        }
        self.t.finish().await;
    }
}

/// A probe connection made by hand from the probe's saved identity, to send exactly what a
/// test needs.
struct Raw {
    ws: tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl Raw {
    async fn connect(core: SocketAddr, state: &Path) -> Result<Raw, String> {
        let id = StateDir::open(state)?.identity()?.ok_or("not paired")?;
        let d = |s: &str| B64.decode(s.as_bytes()).map_err(|e| e.to_string());
        let config = session_client_config(
            &CertificateDer::from(d(&id.ca)?),
            CertificateDer::from(d(&id.certificate)?),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d(&id.key)?)),
        )?;
        let tcp = TcpStream::connect(core).await.map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(core_server_name()?, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (ws, _) = tokio_tungstenite::client_async("wss://probeward-core/probe/v1/session", tls)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Raw { ws })
    }

    async fn send(&mut self, m: &ProbeMessage) {
        let t = serde_json::to_string(m).expect("json");
        self.ws.send(Message::text(t)).await.expect("send");
    }

    async fn hello(&mut self, min: u32, max: u32) {
        self.send(&ProbeMessage::Hello {
            min_protocol: min,
            max_protocol: max,
            version: "0.0.9".into(),
            target: "x86_64-unknown-linux-musl".into(),
            buffer: Default::default(),
            now: chrono::Utc::now(),
            features: Vec::new(),
        })
        .await;
    }

    /// The next message from the core that `f` picks out.
    async fn next<T>(&mut self, mut f: impl FnMut(CoreMessage) -> Option<T>) -> Option<T> {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(10), self.ws.next())
                .await
                .ok()??;
            let Ok(Message::Text(t)) = m else {
                if m.is_err() {
                    return None;
                }
                continue;
            };
            if let Ok(cm) = serde_json::from_str::<CoreMessage>(&t)
                && let Some(x) = f(cm)
            {
                return Some(x);
            }
        }
    }
}

fn ok_outcome() -> PollOutcome {
    PollOutcome::Ok {
        channels: vec![ChannelValue::new("response_time", 1.0)],
        verdict: None,
        message: None,
        descriptors: Box::default(),
        events: Box::default(),
    }
}

fn sample(seq: u64, sensor: SensorId, started: Timestamp) -> Sample {
    Sample {
        seq,
        id: uuid::Uuid::now_v7(),
        sensor,
        poll: None,
        started,
        finished: started + TimeDelta::milliseconds(5),
        outcome: ok_outcome(),
    }
}

const DOWN: Behave = Behave::Fail(FailureKind::Unreachable, "no route to host");

#[tokio::test]
async fn a_lost_connection_opens_one_probe_incident_and_replays_the_outage_without_paging() {
    let mut r = Remote::new().await;
    r.start_agent();
    let info = r.connected().await;
    assert!(info["paired_at"].is_string());
    r.advance(300).await;
    let (n, _) = r.rows().await;
    assert!(n >= 4, "the probe polls: {n} rows");
    assert_eq!(r.t.status(&r.sensor).await["freshness"], "fresh");
    assert_eq!(
        r.t.script.polls_of(ADDR, "ping"),
        0,
        "never polled by the core"
    );

    // The network goes away. The target fails and recovers while the probe cannot report.
    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    r.script.set(ADDR, "ping", DOWN);
    r.advance(240).await;
    r.script.set(ADDR, "ping", Behave::Up(2.0));
    r.advance(360).await;
    let back_at = r.t.app.clock.now();

    assert_eq!(r.probe_incidents().await, 1, "one probe incident");
    assert_eq!(r.probe_pages("opened"), 1);
    let st = r.t.status(&r.sensor).await;
    assert_eq!(st["freshness"], "unknown", "{st}");
    assert_eq!(st["freshness_reason"], "the probe is not reporting");
    assert_ne!(st["health"], "down", "a lost probe is not a dead target");

    r.proxy.restore();
    r.connected().await;
    let info = r.drained().await;
    r.advance(130).await;

    assert_eq!(r.probe_incidents().await, 0, "the probe incident closed");
    assert_eq!(r.probe_pages("recovered"), 1);
    assert_eq!(r.sensor_pages(), 0, "an outage that recovered is not paged");
    let gap = r.history(cut_at, back_at).await;
    let failed = gap
        .iter()
        .filter(|(_, o)| matches!(o, ScanOutcome::Failed(_)))
        .count();
    assert!(gap.len() >= 9, "the outage is filled in: {gap:?}");
    assert!(failed >= 3, "including the failures: {gap:?}");
    assert!(gap.iter().all(|(ts, _)| *ts >= cut_at && *ts < back_at));
    let (n, distinct) = r.rows().await;
    assert_eq!(n, distinct, "no duplicate rows");
    assert!(
        info["buffer"]["replayed_samples"].as_i64().unwrap_or(0) >= 9,
        "{info}"
    );
    assert_eq!(r.t.status(&r.sensor).await["freshness"], "fresh");
    r.finish().await;
}

#[tokio::test]
async fn the_probe_polls_on_while_the_core_restarts_and_nothing_is_lost_or_paged() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    r.t.stop().await;
    let down_at = r.t.app.clock.now();
    r.advance(300).await;
    let up_at = r.t.app.clock.now();
    r.start_core().await;
    r.connected().await;
    r.drained().await;
    r.advance(60).await;

    let gap = r.history(down_at, up_at).await;
    assert!(
        gap.len() >= 4,
        "the probe's samples from the downtime: {gap:?}"
    );
    let (n, distinct) = r.rows().await;
    assert_eq!(n, distinct, "no duplicate rows");
    assert_eq!(r.probe_pages("opened"), 0, "back within the grace period");
    assert_eq!(r.probe_incidents().await, 0);
    assert_eq!(r.t.status(&r.sensor).await["freshness"], "fresh");
    r.finish().await;
}

#[tokio::test]
async fn a_probe_restarted_with_a_non_empty_buffer_replays_it() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.advance(300).await;
    r.stop_agent().await;
    let held =
        probeward_server::probe::buffer::Buffer::open(&r.state_dir().join("buffer"), 64 << 20)
            .expect("buffer")
            .report();
    assert!(held.samples >= 4, "{held:?}");

    // Restarted without a token: the saved identity is enough.
    r.proxy.restore();
    let opts = r.agent_options(None);
    let clock = r.t.app.clock.clone();
    r.start_agent_with(opts, clock);
    r.connected().await;
    r.drained().await;
    let gap = r.history(cut_at, r.t.app.clock.now()).await;
    assert!(gap.len() as u64 >= held.samples, "{gap:?} {held:?}");
    let (n, distinct) = r.rows().await;
    assert_eq!(n, distinct);
    r.finish().await;
}

/// A service stop must not wait out a connection attempt to a core that does not answer.
#[tokio::test]
async fn a_stop_does_not_wait_for_a_hanging_connection_attempt() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.proxy.stall();
    for _ in 0..400 {
        if r.proxy.held() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(r.proxy.held() > 0, "the probe never tried to reconnect");
    let started = std::time::Instant::now();
    r.stop_agent().await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "the stop took {took:?}");
    r.finish().await;
}

#[tokio::test]
async fn retransmitted_samples_are_stored_once() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(200).await;
    r.stop_agent().await;
    let (before, _) = r.rows().await;
    let stored = r
        .history(
            r.t.app.clock.now() - TimeDelta::hours(1),
            r.t.app.clock.now(),
        )
        .await;
    assert!(!stored.is_empty());

    let mut raw = Raw::connect(SocketAddr::from(([127, 0, 0, 1], r.port)), &r.state_dir())
        .await
        .expect("session");
    raw.hello(1, 1).await;
    assert!(
        raw.next(|m| matches!(m, CoreMessage::Welcome { .. }).then_some(()))
            .await
            .is_some()
    );
    let sensor = r.sensor_id();
    // Everything stored already, sent again (a probe that crashed before saving the acks).
    let again: Vec<Sample> = stored
        .iter()
        .enumerate()
        .map(|(i, (ts, _))| sample(1000 + i as u64, sensor, *ts))
        .collect();
    // And one new sample, sent twice.
    let new_ts = protocol_millis(r.t.app.clock.now() - TimeDelta::seconds(7));
    let mut batch = again.clone();
    batch.push(sample(2000, sensor, new_ts));
    batch.push(sample(2001, sensor, new_ts));
    raw.send(&ProbeMessage::Replay { samples: batch }).await;
    let acked = raw
        .next(|m| match m {
            CoreMessage::Ack { seqs } => Some(seqs),
            _ => None,
        })
        .await
        .expect("ack");
    assert!(
        acked.iter().any(|x| x.from <= 2001 && x.to >= 2001),
        "{acked:?}"
    );
    let (after, distinct) = r.rows().await;
    assert_eq!(after, before + 1, "only the new sample is stored");
    assert_eq!(after, distinct);
    r.t.settle().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let info = r.info().await;
    assert!(
        info["buffer"]["duplicate_samples"].as_i64().unwrap_or(0) >= stored.len() as i64,
        "{info}"
    );
    r.finish().await;
}

fn protocol_millis(t: Timestamp) -> Timestamp {
    probeward_server::probe::protocol::millis(t)
}

#[tokio::test]
async fn a_full_buffer_drops_the_oldest_samples_and_reports_the_loss() {
    let mut r = Remote::new().await;
    for k in 0..3 {
        r.t.sensor(&r.device.clone(), "ping", &format!("Ping {k}"), json!({}))
            .await;
    }
    r.t.settings("probe", &r.probe.clone(), json!({"interval_secs": 10}))
        .await;
    let mut opts = r.agent_options(Some(r.token.clone()));
    opts.buffer_cap_bytes = 64 << 10;
    let clock = r.t.app.clock.clone();
    r.start_agent_with(opts, clock);
    r.connected().await;
    r.advance(30).await;
    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.advance(900).await;
    let back_at = r.t.app.clock.now();
    r.proxy.restore();
    r.connected().await;
    let info = r.drained().await;

    let lost = info["buffer"]["lost_samples"].as_i64().unwrap_or(0);
    assert!(lost > 0, "{info}");
    let from: Timestamp =
        serde_json::from_value(info["buffer"]["lost_from"].clone()).expect("from");
    let until: Timestamp =
        serde_json::from_value(info["buffer"]["lost_until"].clone()).expect("until");
    assert!(from >= cut_at && until < back_at && from <= until, "{info}");
    // The oldest went; the newest made it.
    let gap = r.history(cut_at, back_at).await;
    assert!(!gap.is_empty());
    assert!(
        gap.iter().all(|(ts, _)| *ts > until),
        "{gap:?} lost until {until}"
    );
    let (n, distinct) = r.rows().await;
    assert_eq!(n, distinct);
    r.finish().await;
}

#[tokio::test]
async fn a_revoked_probe_is_refused_at_once_and_reported_lost_without_the_grace_period() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    let p = r.probe.clone();
    let rv =
        r.t.admin
            .post(&format!("/api/v1/probes/{p}/revoke"), json!({}))
            .await;
    assert_eq!(rv.status, StatusCode::OK, "{}", rv.text);
    assert_eq!(rv.json["connection"], "revoked");
    let hub = r.t.runtime().probe_hub();
    let pid = probeward_model::ProbeId(p.parse().expect("uuid"));
    r.t.until("the session to drop", || {
        let hub = hub.clone();
        async move { !hub.connected(pid) }
    })
    .await;
    r.t.settle().await;
    // No clock movement: revocation does not wait for the grace period.
    assert_eq!(r.probe_incidents().await, 1);
    let st = r.t.status(&r.sensor).await;
    assert_eq!(st["freshness_reason"], "the probe is not reporting");

    // Its certificate no longer gets a session, and the agent does not get back in.
    let e = Raw::connect(SocketAddr::from(([127, 0, 0, 1], r.port)), &r.state_dir()).await;
    let refused = match e {
        Err(_) => true,
        Ok(mut raw) => {
            raw.hello(1, 1).await;
            raw.next(|m| matches!(m, CoreMessage::Welcome { .. }).then_some(()))
                .await
                .is_none()
        }
    };
    assert!(refused, "a revoked certificate is refused");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!hub.connected(pid));
    assert_eq!(r.info().await["connection"], "revoked");
    let audit = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM audit_log WHERE action = 'probe.revoke' AND object_id = $1",
    )
    .bind(&p)
    .fetch_one(r.t.app.db.pool())
    .await
    .expect("audit");
    assert_eq!(audit, 1);
    r.finish().await;
}

#[tokio::test]
async fn an_older_compatible_probe_works_and_an_incompatible_one_is_refused_with_a_reason() {
    // The core speaks 1 and 2.
    let mut r = Remote::with_core_protocol((1, 2)).await;
    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    r.stop_agent().await;
    let core = SocketAddr::from(([127, 0, 0, 1], r.port));

    let mut old = Raw::connect(core, &r.state_dir()).await.expect("session");
    old.hello(1, 1).await;
    let v = old
        .next(|m| match m {
            CoreMessage::Welcome { protocol, .. } => Some(protocol),
            _ => None,
        })
        .await;
    assert_eq!(v, Some(1), "an older probe gets the version it speaks");
    drop(old);

    let mut new = Raw::connect(core, &r.state_dir()).await.expect("session");
    new.hello(3, 4).await;
    let refusal = new
        .next(|m| match m {
            CoreMessage::Refused { code, reason, .. } => Some((code, reason)),
            _ => None,
        })
        .await
        .expect("refused");
    assert_eq!(refusal.0, RefusalCode::IncompatibleVersion);
    assert!(
        refusal.1.contains("3 to 4") && refusal.1.contains("1 to 2"),
        "{}",
        refusal.1
    );
    let info = r
        .wait_for("the refusal to show", |i| i["connection"] == "refused")
        .await;
    assert!(
        info["refusal"]
            .as_str()
            .is_some_and(|s| s.contains("incompatible protocol")),
        "{info}"
    );
    r.t.settle().await;
    assert_eq!(
        r.probe_incidents().await,
        1,
        "a refused probe is a visible incident"
    );
    r.finish().await;
}

#[tokio::test]
async fn a_probe_with_a_skewed_clock_stamps_samples_in_core_time() {
    let mut r = Remote::new().await;
    let clock: Arc<dyn Clock> = Arc::new(Skewed {
        inner: r.t.app.clock.clone(),
        skew: TimeDelta::seconds(45),
    });
    let opts = r.agent_options(Some(r.token.clone()));
    r.start_agent_with(opts, clock);
    r.connected().await;
    let from = r.t.app.clock.now();
    r.advance(200).await;
    let to = r.t.app.clock.now();
    let all = r
        .history(from - TimeDelta::hours(1), to + TimeDelta::hours(1))
        .await;
    assert!(all.len() >= 3);
    assert!(
        all.iter().all(|(ts, _)| *ts >= from && *ts <= to),
        "stamped in core time, not 45 s ahead: {all:?} between {from} and {to}"
    );
    let info = r
        .wait_for("the offset to show", |i| {
            i["clock_offset_ms"]
                .as_i64()
                .is_some_and(|o| (o - 45_000).abs() < 2_000)
        })
        .await;
    assert_eq!(info["clock_skew_warning"], true);

    // A sample stamped well into the core's future is refused, not stored.
    r.stop_agent().await;
    let (before, _) = r.rows().await;
    let mut raw = Raw::connect(SocketAddr::from(([127, 0, 0, 1], r.port)), &r.state_dir())
        .await
        .expect("session");
    raw.hello(1, 1).await;
    raw.next(|m| matches!(m, CoreMessage::Welcome { .. }).then_some(()))
        .await
        .expect("welcome");
    let future = protocol_millis(r.t.app.clock.now() + TimeDelta::minutes(10));
    raw.send(&ProbeMessage::Replay {
        samples: vec![sample(5000, r.sensor_id(), future)],
    })
    .await;
    raw.next(|m| matches!(m, CoreMessage::Ack { .. }).then_some(()))
        .await
        .expect("acknowledged, so the probe forgets it");
    assert_eq!(r.rows().await.0, before);
    let info = r
        .wait_for("the rejection to show", |i| {
            i["buffer"]["rejected_samples"].as_i64().unwrap_or(0) >= 1
        })
        .await;
    assert!(info["buffer"]["rejected_samples"].as_i64().unwrap_or(0) >= 1);
    r.finish().await;
}

#[tokio::test]
async fn scan_now_config_changes_and_credentials_reach_a_remote_probe_at_once() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    let n = r.script.polls_of(ADDR, "ping");
    assert!(n >= 1);
    let s = r.sensor.clone();
    let x =
        r.t.admin
            .post(&format!("/api/v1/sensors/{s}/scan-now"), json!({}))
            .await;
    assert!(x.status.is_success(), "{}", x.text);
    let script = r.script.clone();
    r.t.until("the probe to poll without the clock moving", || {
        let script = script.clone();
        async move { script.polls_of(ADDR, "ping") > n }
    })
    .await;

    // A new sensor with an inherited SNMP credential: the assignment follows at once, with the
    // credential, which the probe keeps in memory only.
    let cred = r
        .t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "branch snmp", "credential": {"kind": "snmp_v2c", "community": "Br4nchC0mmunity"}}),
        )
        .await;
    assert_eq!(cred.status, StatusCode::CREATED, "{}", cred.text);
    let cred = cred.json["id"].as_str().expect("id").to_owned();
    let d = r.device.clone();
    r.t.settings("device", &d, json!({"snmp_credential": cred}))
        .await;
    let up = r.t.sensor(&d, "snmp_uptime", "Uptime", json!({})).await;
    r.t.caught_up().await;
    r.advance(70).await;
    let x =
        r.t.admin
            .post(&format!("/api/v1/sensors/{up}/scan-now"), json!({}))
            .await;
    assert!(x.status.is_success(), "{}", x.text);
    let script = r.script.clone();
    r.t.until("the probe to poll the new sensor", || {
        let script = script.clone();
        async move { script.polls_of(ADDR, "snmp_uptime") >= 1 }
    })
    .await;
    assert!(
        r.script
            .credentials_seen()
            .iter()
            .any(|k| k.as_deref() == Some("snmp_v2c"))
    );
    assert_eq!(r.t.script.polls_of(ADDR, "snmp_uptime"), 0);
    // Nothing about the credential is on the probe's disk.
    for f in walk(&r.state_dir()) {
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("Br4nchC0mmunity"),
            "{} holds the credential",
            f.display()
        );
    }
    r.finish().await;
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[tokio::test]
async fn a_failure_that_outlasts_the_outage_pages_after_its_own_count_of_live_polls() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    r.script.set(ADDR, "ping", DOWN);
    r.advance(300).await;
    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    assert_eq!(r.sensor_pages(), 0, "replayed failures alone do not page");
    // Still failing once the probe is back: the live polls count, and page.
    let tr = r.t.transport.clone();
    for _ in 0..12 {
        r.advance(60).await;
        if tr.sent().iter().any(|s| !s.payload["sensor"].is_null()) {
            break;
        }
    }
    let pages: Vec<_> = tr
        .of_type("opened")
        .into_iter()
        .filter(|s| !s.payload["sensor"].is_null())
        .collect();
    assert_eq!(pages.len(), 1, "{pages:?}");
    // Opened by the live failures after the reconnect, not by the replayed ones.
    let st = r.t.status(&r.sensor).await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    let since: Timestamp =
        serde_json::from_value(r.info().await["connected_since"].clone()).expect("since");
    let opened: Timestamp =
        serde_json::from_value(pages[0].payload["incident"]["opened_at"].clone()).expect("at");
    assert!(opened > since, "opened {opened}, reconnected {since}");
    r.finish().await;
}

// The stand-in binaries are shell scripts; the Windows update path is proven on a real machine.
#[cfg(unix)]
#[tokio::test]
async fn a_large_update_does_not_hold_up_polls_and_the_probe_restarts_into_it() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut r = Remote::new().await;
    // The "new binary": a script that answers `version` like probeward, padded to 48 MiB.
    let bin = r.dir.path().join("binaries");
    std::fs::create_dir_all(&bin).expect("dir");
    let mut f = std::fs::File::create(bin.join("probeward-new")).expect("file");
    writeln!(f, "#!/bin/sh\necho probeward 9.9.9\nexit 0").expect("write");
    let pad = vec![b'#'; 1 << 20];
    for _ in 0..48 {
        f.write_all(&pad).expect("pad");
    }
    drop(f);
    let manifest = json!({"version": "9.9.9", "files": {probeward_server::probe::protocol::this_target(): "probeward-new"}});
    std::fs::write(bin.join("manifest.json"), manifest.to_string()).expect("manifest");
    // The probe's own "binary", which the update replaces.
    let exe = r.dir.path().join("probe-exe");
    std::fs::write(&exe, "#!/bin/sh\necho probeward 0.0.1\n").expect("exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("mode");

    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    r.stop_agent().await;
    r.t.stop().await;
    r.binaries = Some(bin);
    r.start_core().await;
    let mut opts = r.agent_options(None);
    opts.exe = Some(exe.clone());
    let clock = r.t.app.clock.clone();
    r.start_agent_with(opts, clock);
    r.connected().await;

    // Scan now while the file streams: the poll goes ahead of the queued chunks. Measured
    // against the transfer itself, so a loaded machine slows both alike: a poll stuck behind
    // the chunks would wait for most of the transfer.
    let started = std::time::Instant::now();
    let s = r.sensor.clone();
    let mut waits = Vec::new();
    for _ in 0..5 {
        if r.agent.as_ref().is_none_or(|a| a.task.is_finished()) {
            break;
        }
        let before = r.script.polls_of(ADDR, "ping");
        let seen = r.t.status(&s).await["last_poll_at"].clone();
        let x =
            r.t.admin
                .post(&format!("/api/v1/sensors/{s}/scan-now"), json!({}))
                .await;
        assert!(x.status.is_success(), "{}", x.text);
        let asked = std::time::Instant::now();
        let mut ran = true;
        while r.script.polls_of(ADDR, "ping") == before {
            // Asked as the probe was installing and restarting: that poll is abandoned.
            if r.agent.as_ref().is_none_or(|a| a.task.is_finished()) {
                ran = false;
                break;
            }
            assert!(
                asked.elapsed() < Duration::from_secs(60),
                "the poll never ran"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if !ran {
            break;
        }
        waits.push(asked.elapsed());
        // Let the result reach the engine before the next scan-now: the engine drops a scan-now
        // for a sensor whose poll it still counts as running, and a fixed pause is not enough
        // on a loaded machine.
        // "Reached" means the status moved on and then stayed put together with the poll
        // count: a poll still on its way would move one of them.
        let applied = std::time::Instant::now();
        let mut last = (seen, before);
        let mut steady = 0;
        while steady < 5
            && r.agent.as_ref().is_some_and(|a| !a.task.is_finished())
            && applied.elapsed() < Duration::from_secs(20)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let now = (
                r.t.status(&s).await["last_poll_at"].clone(),
                r.script.polls_of(ADDR, "ping"),
            );
            steady = if now == last && now.1 > before {
                steady + 1
            } else {
                0
            };
            last = now;
        }
    }
    let agent = r.agent.take().expect("agent");
    let exit = tokio::time::timeout(Duration::from_secs(60), agent.task)
        .await
        .expect("the probe finishes the update")
        .expect("task")
        .expect("agent");
    let transfer = started.elapsed();
    assert!(
        waits.len() >= 2,
        "polls during the transfer: {waits:?} in {transfer:?}"
    );
    assert!(
        waits.iter().all(|w| *w * 4 < transfer),
        "a poll waited for the transfer: {waits:?} in {transfer:?}"
    );
    assert_eq!(
        exit,
        AgentExit::Updated {
            exe: exe.clone(),
            version: "9.9.9".into()
        }
    );
    let now = std::fs::read(&exe).expect("exe");
    assert!(String::from_utf8_lossy(&now[..64]).contains("9.9.9"));
    let previous = std::fs::read_to_string(exe.with_file_name("probe-exe.previous")).expect("kept");
    assert!(previous.contains("0.0.1"));
    assert_eq!(r.sensor_pages(), 0, "the update caused no sensor failure");
    r.finish().await;
}

/// A local HTTP exporter that answers only with the right bearer token, and counts requests.
async fn exporter(secret: &'static str) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    use axum::http::HeaderMap;
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = hits.clone();
    let app = axum::Router::new().route(
        "/metrics",
        axum::routing::get(move |headers: HeaderMap| {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                let want = format!("Bearer {secret}");
                if headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == want)
                {
                    (StatusCode::OK, "# TYPE node_load1 gauge\nnode_load1 0.5\n")
                } else {
                    (StatusCode::UNAUTHORIZED, "no")
                }
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    (port, hits)
}

async fn scan_now(r: &mut Remote, sensor: &str) {
    let x =
        r.t.admin
            .post(&format!("/api/v1/sensors/{sensor}/scan-now"), json!({}))
            .await;
    assert!(x.status.is_success(), "{}", x.text);
}

/// Wait until the sensor's status satisfies `f`, moving the clock a second at a time.
async fn status_until(
    r: &mut Remote,
    sensor: &str,
    what: &str,
    f: impl Fn(&Value) -> bool,
) -> Value {
    for _ in 0..200 {
        let st = r.t.status(sensor).await;
        if f(&st) {
            return st;
        }
        r.advance(1).await;
    }
    let st = r.t.status(sensor).await;
    panic!("timed out waiting for {what}: {st}");
}

/// A device set to native WMI has its Windows sensors polled through the probe's WMI client
/// with the probe's own service account; the WinRM client is never asked.
#[tokio::test]
async fn a_wmi_device_is_polled_through_the_probes_native_wmi_client() {
    use probeward_sensors::testing::{FakeWinrm, wmi};
    let mut r = Remote::new().await;
    r.real_sensors = true;
    let winrm = Arc::new(FakeWinrm::default());
    let native = Arc::new(FakeWinrm::default().on(
        "FROM Win32_OperatingSystem",
        vec![wmi(
            "Win32_OperatingSystem",
            &[
                ("LastBootUpTime", "20261128080000.000000+000"),
                ("LocalDateTime", "20261128090000.000000+000"),
            ],
        )],
    ));
    r.clients.winrm = winrm.clone();
    r.clients.wmi = native.clone();
    let cred =
        r.t.admin
            .post(
                "/api/v1/credentials",
                json!({"name": "probe account", "credential": {"kind": "windows",
                       "auth": "service_account"}}),
            )
            .await;
    assert_eq!(cred.status, StatusCode::CREATED, "{}", cred.text);
    let cred = cred.json["id"].as_str().expect("id").to_owned();
    let p = r.probe.clone();
    // The probe has not connected yet, so its platform is unknown and WMI is accepted.
    let d =
        r.t.admin
            .post(
                "/api/v1/devices",
                json!({"parent": {"type": "probe", "id": p}, "name": "win-host",
                       "address": "192.0.2.40", "windows_transport": "wmi"}),
            )
            .await;
    assert_eq!(d.status, StatusCode::CREATED, "{}", d.text);
    let d = d.json["id"].as_str().expect("id").to_owned();
    r.t.settings("device", &d, json!({"windows_credential": cred}))
        .await;
    let s = r.t.sensor(&d, "win_uptime", "Uptime", json!({})).await;
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    let st = status_until(&mut r, &s, "the uptime to be read over WMI", |st| {
        st["health"] == "up"
    })
    .await;
    assert!(
        st["last_values"].as_array().is_some_and(|v| v
            .iter()
            .any(|x| x["key"] == "uptime_s" && x["value"] == 3600.0)),
        "{st}"
    );
    assert!(
        native
            .queries()
            .iter()
            .any(|q| q.contains("Win32_OperatingSystem"))
    );
    assert!(winrm.queries().is_empty(), "{:?}", winrm.queries());
    r.finish().await;
}

#[tokio::test]
async fn a_sensor_with_an_inherited_secret_credential_works_on_a_remote_probe() {
    const SECRET: &str = "Pr0m-B3arer-T0ken";
    let mut r = Remote::new().await;
    r.real_sensors = true;
    let (port, hits) = exporter(SECRET).await;
    let cred = r
        .t
        .admin
        .post(
            "/api/v1/credentials",
            json!({"name": "exporter token", "credential": {"kind": "secret", "value": SECRET}}),
        )
        .await;
    assert_eq!(cred.status, StatusCode::CREATED, "{}", cred.text);
    let cred = cred.json["id"].as_str().expect("id").to_owned();
    // Set on the probe, inherited by the device and its sensor.
    let p = r.probe.clone();
    r.t.settings("probe", &p, json!({"secret_credential": cred}))
        .await;
    let d =
        r.t.device(json!({"type": "probe", "id": p}), "exporter", "127.0.0.1")
            .await;
    let s =
        r.t.sensor(
            &d,
            "prometheus",
            "Load",
            json!({"port": port, "auth": {"type": "bearer"},
                   "select": [{"key": "load", "metric": "node_load1"}]}),
        )
        .await;
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    let st = status_until(
        &mut r,
        &s,
        "the exporter to be read with the secret",
        |st| st["health"] == "up",
    )
    .await;
    assert!(
        st["last_values"]
            .as_array()
            .is_some_and(|v| v.iter().any(|x| x["key"] == "load" && x["value"] == 0.5)),
        "{st}"
    );
    assert!(hits.load(Ordering::SeqCst) >= 1);
    // The secret stays in the probe's memory only.
    for f in walk(&r.state_dir()) {
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(SECRET),
            "{} holds the secret",
            f.display()
        );
    }
    r.finish().await;
}

#[tokio::test]
async fn a_credential_refused_for_the_address_fails_the_same_way_on_a_remote_probe() {
    const SECRET: &str = "Pr0m-R3fused-T0ken";
    let mut r = Remote::new().await;
    r.real_sensors = true;
    let (port, hits) = exporter(SECRET).await;
    let cred =
        r.t.admin
            .post(
                "/api/v1/credentials",
                json!({"name": "exporter token", "allowed_ranges": ["192.0.2.0/24"],
                   "credential": {"kind": "secret", "value": SECRET}}),
            )
            .await;
    assert_eq!(cred.status, StatusCode::CREATED, "{}", cred.text);
    let cred = cred.json["id"].as_str().expect("id").to_owned();
    let p = r.probe.clone();
    r.t.settings("probe", &p, json!({"secret_credential": cred}))
        .await;
    let d =
        r.t.device(json!({"type": "probe", "id": p}), "exporter", "127.0.0.1")
            .await;
    let s =
        r.t.sensor(
            &d,
            "prometheus",
            "Load",
            json!({"port": port, "auth": {"type": "bearer"},
                   "select": [{"key": "load", "metric": "node_load1"}]}),
        )
        .await;
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    let st = status_until(&mut r, &s, "the refusal", |st| {
        st["freshness"] == "collection_failure"
    })
    .await;
    let msg = st["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("secret credential \"exporter token\"")
            && msg.contains("127.0.0.1 is outside its allowed address ranges"),
        "{st}"
    );
    // The probe neither polled the exporter nor received the secret.
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(!st.to_string().contains(SECRET));
    for f in walk(&r.state_dir()) {
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(SECRET),
            "{} holds the secret",
            f.display()
        );
    }

    // Once the address is allowed, the probe polls with the secret.
    let x =
        r.t.admin
            .patch(
                &format!("/api/v1/credentials/{cred}"),
                json!({"allowed_ranges": ["127.0.0.0/8"]}),
            )
            .await;
    assert_eq!(x.status, StatusCode::OK, "{}", x.text);
    r.t.caught_up().await;
    scan_now(&mut r, &s).await;
    status_until(&mut r, &s, "the exporter to be read", |st| {
        st["health"] == "up"
    })
    .await;
    assert!(hits.load(Ordering::SeqCst) >= 1);
    r.finish().await;
}

#[tokio::test]
async fn a_windows_sensor_gets_its_inherited_windows_credential_on_a_remote_probe() {
    const PASSWORD: &str = "W1n-Pr0be-Pa55";
    let mut r = Remote::new().await;
    let cred =
        r.t.admin
            .post(
                "/api/v1/credentials",
                json!({"name": "branch windows", "credential": {"kind": "windows",
                   "username": "monitor", "password": PASSWORD, "domain": "EXAMPLE"}}),
            )
            .await;
    assert_eq!(cred.status, StatusCode::CREATED, "{}", cred.text);
    let cred = cred.json["id"].as_str().expect("id").to_owned();
    // Set on the probe, inherited by the device and its sensor.
    let p = r.probe.clone();
    r.t.settings("probe", &p, json!({"windows_credential": cred}))
        .await;
    let d =
        r.t.device(json!({"type": "probe", "id": p}), "win-branch", BATCH_ADDR)
            .await;
    let s = r.t.sensor(&d, "win_cpu", "CPU", json!({})).await;
    r.script.set(BATCH_ADDR, "win_cpu", Behave::Up(12.0));
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    status_until(&mut r, &s, "the Windows sensor to report", |st| {
        st["health"] == "up"
    })
    .await;
    // The probe polled with the Windows credential, and the core did not poll at all.
    assert!(
        r.script
            .credentials_seen()
            .iter()
            .any(|k| k.as_deref() == Some("windows"))
    );
    assert!(r.script.polls_of(BATCH_ADDR, "win_cpu") >= 1);
    assert_eq!(r.t.script.polls_of(BATCH_ADDR, "win_cpu"), 0);
    for f in walk(&r.state_dir()) {
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PASSWORD),
            "{} holds the password",
            f.display()
        );
    }
    r.finish().await;
}

// A Windows probe has no script sensors; its refusal is tested in the sensors crate.
#[cfg(unix)]
#[tokio::test]
async fn script_and_plugin_sensors_run_from_the_probe_hosts_own_script_directory() {
    use probeward_sensors::proto::exec::SystemExec;
    use std::os::unix::fs::PermissionsExt;
    let mut r = Remote::new().await;
    r.real_sensors = true;
    // The probe host's directory; the core has none of these files.
    let scripts = tempfile::tempdir().expect("dir");
    let plugin = scripts.path().join("check_branch");
    std::fs::write(
        &plugin,
        "#!/bin/sh\necho 'OK - branch backup done | age=42'\nexit 0\n",
    )
    .expect("write");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    r.clients.exec = Arc::new(SystemExec::new(Some(scripts.path().to_path_buf())));
    let d = r.device.clone();
    let s =
        r.t.sensor(
            &d,
            "nagios_plugin",
            "Backup",
            json!({"file": "check_branch"}),
        )
        .await;
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    let st = status_until(&mut r, &s, "the plugin to run on the probe", |st| {
        st["health"] == "up"
    })
    .await;
    assert!(
        st["message"]
            .as_str()
            .is_some_and(|m| m.contains("branch backup done")),
        "{st}"
    );

    // The same probe without a script directory: the usual clear configuration failure.
    r.stop_agent().await;
    r.clients.exec = Arc::new(SystemExec::new(None));
    r.start_agent();
    r.connected().await;
    scan_now(&mut r, &s).await;
    let st = status_until(&mut r, &s, "the plugin to be refused on the probe", |st| {
        st["message"]
            .as_str()
            .is_some_and(|m| m.contains("PROBEWARD_SCRIPT_DIR"))
    })
    .await;
    assert_eq!(st["freshness"], "collection_failure", "{st}");
    r.finish().await;
}

// The plugin is a shell script.
#[cfg(unix)]
#[tokio::test]
async fn names_and_units_from_a_probes_plugin_reach_the_core_live_and_when_replayed() {
    use probeward_sensors::proto::exec::SystemExec;
    use std::os::unix::fs::PermissionsExt;
    let mut r = Remote::new().await;
    r.real_sensors = true;
    let scripts = tempfile::tempdir().expect("dir");
    let plugin = scripts.path().join("check_branch");
    std::fs::write(
        &plugin,
        "#!/bin/sh\necho 'OK - fine | age=42s lag=1500us queued=7'\nexit 0\n",
    )
    .expect("write");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    r.clients.exec = Arc::new(SystemExec::new(Some(scripts.path().to_path_buf())));
    let d = r.device.clone();
    let s =
        r.t.sensor(
            &d,
            "nagios_plugin",
            "Branch",
            json!({"file": "check_branch"}),
        )
        .await;
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    // Cut off before the first poll: whatever the probe learns reaches the core only when the
    // buffer is replayed.
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    r.advance(200).await;
    let before = channel_rows(&mut r, &s).await;
    assert!(!before.iter().any(|c| c.0 == "age"), "{before:?}");

    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    r.advance(1).await;
    let after = channel_rows(&mut r, &s).await;
    let want = |k: &str, n: &str, u: &str| (k.to_owned(), n.to_owned(), u.to_owned());
    assert!(after.contains(&want("age", "age", "s")), "{after:?}");
    // Microseconds are converted to milliseconds by the probe, with the value.
    assert!(after.contains(&want("lag", "lag", "ms")), "{after:?}");
    assert!(after.contains(&want("queued", "queued", "")), "{after:?}");
    r.finish().await;
}

#[cfg(unix)]
async fn channel_rows(r: &mut Remote, sensor: &str) -> Vec<(String, String, String)> {
    let x = r.t.admin.get(&format!("/api/v1/sensors/{sensor}")).await;
    assert!(x.status.is_success(), "{}", x.text);
    x.json["channels"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
                    (s("key"), s("name"), s("unit"))
                })
                .collect()
        })
        .unwrap_or_default()
}

const BATCH_ADDR: &str = "192.0.2.51";

async fn report_ok(t: &Rt, token: &str) {
    let x = crate::push::post_json(t, token, json!({"status": "ok"})).await;
    assert_eq!(x.status, StatusCode::OK, "{}", x.text);
    t.settle().await;
}

#[tokio::test]
async fn a_push_sensor_under_a_remote_probe_reports_to_the_core_whatever_the_probe_does() {
    let mut r = Remote::new().await;
    let p = r.probe.clone();
    let d =
        r.t.device(json!({"type": "probe", "id": p}), "batch host", BATCH_ADDR)
            .await;
    let job =
        r.t.sensor(
            &d,
            "http_push",
            "Nightly export",
            json!({"grace_secs": 20, "stale_is_failure": true}),
        )
        .await;
    let tok =
        r.t.admin
            .post(&format!("/api/v1/sensors/{job}/push-token"), json!({}))
            .await;
    assert_eq!(tok.status, StatusCode::OK, "{}", tok.text);
    let token = tok.json["token"].as_str().expect("token").to_owned();
    r.t.caught_up().await;
    r.start_agent();
    r.connected().await;
    r.advance(70).await;
    report_ok(&r.t, &token).await;
    assert_eq!(r.t.status(&job).await["freshness"], "fresh");

    // The probe is cut off: its polled sensor is not reporting, the push sensor carries on.
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    for _ in 0..5 {
        r.advance(60).await;
        report_ok(&r.t, &token).await;
    }
    assert_eq!(r.probe_incidents().await, 1);
    let ping = r.t.status(&r.sensor).await;
    assert_eq!(ping["freshness_reason"], "the probe is not reporting");
    let st = r.t.status(&job).await;
    assert_eq!(st["freshness"], "fresh", "{st}");
    assert!(st["freshness_reason"].is_null(), "{st}");
    assert_eq!(st["health"], "up", "{st}");

    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    r.advance(30).await;
    report_ok(&r.t, &token).await;
    // Never assigned to the probe: it polled nothing for it, even on its own while cut off,
    // so nothing of it was replayed.
    assert_eq!(r.script.polls_of(BATCH_ADDR, "http_push"), 0);
    let st = r.t.status(&job).await;
    assert_eq!(st["freshness"], "fresh", "{st}");
    assert_eq!(r.sensor_pages(), 0, "{:?}", r.t.transport.sent());
    let (rows, distinct): (i64, i64) =
        sqlx::query_as("SELECT count(*), count(DISTINCT ts) FROM scans WHERE sensor_id = $1")
            .bind(uuid::Uuid::parse_str(&job).expect("uuid"))
            .fetch_one(r.t.app.db.pool())
            .await
            .expect("count");
    assert_eq!((rows, distinct), (7, 7), "one row per report");
    r.finish().await;
}

/// Replayed scans are hours old, behind the rollup watermark. The insert marks their buckets
/// and the next rollup pass folds them in.
#[tokio::test]
async fn a_replayed_multi_hour_buffer_lands_in_the_rollups() {
    use probeward_store::metrics::rollup::{RollupConfig, RollupStore};
    let cfg = RollupConfig {
        retention_5m_days: 90,
        retention_1h_days: 730,
    };
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    // Three hours and twenty minutes, one poll interval per step.
    for _ in 0..200 {
        r.t.app.clock.advance(TimeDelta::seconds(60));
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    r.t.settle().await;
    let now = r.t.app.clock.now();
    // The rollup job runs while the probe is away: its watermark passes the outage.
    r.t.app
        .state
        .metrics
        .run_rollups(now, cfg, 10_000)
        .await
        .expect("rollups");

    r.proxy.restore();
    r.connected().await;
    let info = r.drained().await;
    assert!(
        info["buffer"]["replayed_samples"].as_i64().unwrap_or(0) >= 150,
        "{info}"
    );
    let sensor = r.sensor_id().0;
    let pool = r.t.app.db.pool().clone();
    let marked: i64 = sqlx::query_scalar("SELECT count(*) FROM rollup_dirty WHERE sensor_id = $1")
        .bind(sensor)
        .fetch_one(&pool)
        .await
        .expect("marks");
    assert!(marked >= 30, "late buckets marked: {marked}");
    let now = r.t.app.clock.now();
    let rep =
        r.t.app
            .state
            .metrics
            .run_rollups(now, cfg, 10_000)
            .await
            .expect("rollups");
    assert!(rep.late_buckets >= 30, "{rep:?}");
    assert!(!rep.behind, "{rep:?}");

    let floor = |t: Timestamp, secs: i64| {
        chrono::DateTime::from_timestamp(t.timestamp().div_euclid(secs) * secs, 0).expect("ts")
    };
    let raw = async |from: Timestamp, to: Timestamp| -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM scans WHERE sensor_id = $1 AND ts >= $2 AND ts < $3",
        )
        .bind(sensor)
        .bind(from)
        .bind(to)
        .fetch_one(&pool)
        .await
        .expect("raw")
    };
    let rolled = async |table: &str, from: Timestamp, to: Timestamp| -> i64 {
        sqlx::query_scalar(&format!(
            "SELECT coalesce(sum(polls), 0)::int8 FROM {table}
             WHERE sensor_id = $1 AND bucket >= $2 AND bucket < $3"
        ))
        .bind(sensor)
        .bind(from)
        .bind(to)
        .fetch_one(&pool)
        .await
        .expect("rollup")
    };
    let settled = now - TimeDelta::minutes(30);
    let (from5, to5) = (floor(cut_at, 300), floor(settled, 300));
    let in_raw = raw(from5, to5).await;
    assert!(in_raw >= 150, "the outage is in the raw history: {in_raw}");
    assert_eq!(rolled("rollup_5m", from5, to5).await, in_raw);
    let (from1, to1) = (floor(cut_at, 3600), floor(settled, 3600));
    assert!(to1 > from1);
    assert_eq!(rolled("rollup_1h", from1, to1).await, raw(from1, to1).await);
    r.finish().await;
}

#[tokio::test]
async fn a_window_on_the_probe_stops_its_own_polling_and_pages_only_if_it_is_still_away_after() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    let now = r.t.app.clock.now();
    let end = now + TimeDelta::minutes(10);
    let w =
        r.t.admin
            .post(
                "/api/v1/maintenance-windows",
                json!({
                    "name": "Branch power work",
                "reason": "Mains work at the branch",
                    "node": {"type": "probe", "id": r.probe},
                    "timing": {"type": "once", "start": now, "end": end},
                    "stop_polling": true
                }),
            )
            .await;
    assert_eq!(w.status, StatusCode::CREATED, "{}", w.text);
    // The new assignment, with the halted span, goes out on the configuration change.
    r.advance(3).await;

    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    // Well past the grace period, still inside the window: nothing opens or pages.
    r.advance(400).await;
    assert_eq!(
        r.probe_incidents().await,
        0,
        "no probe incident in the window"
    );
    assert!(r.t.transport.sent().is_empty(), "nothing is notified");

    // Still away when the window ends: one probe incident, opened then.
    let left = (end - r.t.app.clock.now()).num_seconds();
    r.advance(left + 60).await;
    assert_eq!(r.probe_incidents().await, 1);
    assert_eq!(r.probe_pages("opened"), 1);
    r.advance(120).await;
    let back_at = r.t.app.clock.now();

    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    r.advance(5).await;
    assert_eq!(r.probe_pages("opened"), 1, "once");
    assert_eq!(r.sensor_pages(), 0);
    let gap = r.history(cut_at, back_at).await;
    assert!(
        gap.iter().all(|(ts, _)| *ts >= end),
        "the probe polled nothing inside the window: {gap:?}"
    );
    assert!(
        !gap.is_empty(),
        "and polled on its own again after it: {gap:?}"
    );
    r.finish().await;
}

#[tokio::test]
async fn a_sensor_outside_its_monitoring_schedule_is_not_polled_by_its_probe_while_cut_off() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    // Closed for the whole of today and tomorrow.
    let today = r.t.app.clock.now().date_naive();
    let tomorrow = today.succ_opt().expect("date");
    let s = r
        .t
        .admin
        .post(
            "/api/v1/schedules",
            json!({"name": "Closed", "spec": {
                "time_zone": "UTC",
                "ranges": [{"days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "start": "00:00", "end": "24:00"}],
                "exceptions": [today.to_string(), tomorrow.to_string()]
            }}),
        )
        .await;
    assert_eq!(s.status, StatusCode::CREATED, "{}", s.text);
    let sid = s.json["id"].clone();
    r.t.settings(
        "sensor",
        &r.sensor,
        json!({"monitoring_schedule": {"schedule": sid}}),
    )
    .await;
    r.advance(3).await;
    let st = r.t.status(&r.sensor).await;
    assert_eq!(st["outside_schedule"]["name"], "Closed", "{st}");

    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    r.script.set(ADDR, "ping", DOWN);
    r.advance(400).await;
    let back_at = r.t.app.clock.now();
    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    r.advance(130).await;

    assert!(
        r.history(cut_at, back_at).await.is_empty(),
        "nothing polled while cut off"
    );
    assert_eq!(r.sensor_pages(), 0);
    let st = r.t.status(&r.sensor).await;
    assert_eq!(st["outside_schedule"]["name"], "Closed", "{st}");
    r.finish().await;
}

#[tokio::test]
async fn failures_the_probe_buffered_inside_a_window_are_replayed_as_history_and_page_nothing() {
    let mut r = Remote::new().await;
    r.start_agent();
    r.connected().await;
    r.advance(130).await;
    let now = r.t.app.clock.now();
    let end = now + TimeDelta::minutes(10);
    let w =
        r.t.admin
            .post(
                "/api/v1/maintenance-windows",
                json!({
                    "name": "Router firmware",
                    "reason": "Vendor advisory",
                    "node": {"type": "device", "id": r.device},
                    "timing": {"type": "once", "start": now, "end": end}
                }),
            )
            .await;
    assert_eq!(w.status, StatusCode::CREATED, "{}", w.text);
    r.advance(3).await;

    // Cut off inside the window; the router fails and comes back before the window ends.
    let cut_at = r.t.app.clock.now();
    r.proxy.cut();
    r.wait_for("the core to see the loss", |i| {
        i["connection"] == "disconnected"
    })
    .await;
    r.script.set(ADDR, "ping", DOWN);
    r.advance(240).await;
    r.script.set(ADDR, "ping", Behave::Up(2.0));
    r.advance(120).await;
    let back_at = r.t.app.clock.now();
    assert!(back_at < end);
    r.proxy.restore();
    r.connected().await;
    r.drained().await;
    // Replayed after the probe returned, and still nothing once the window is over.
    let left = (end - r.t.app.clock.now()).num_seconds();
    r.advance(left + 300).await;

    let gap = r.history(cut_at, back_at).await;
    assert!(
        gap.iter()
            .filter(|(_, o)| matches!(o, ScanOutcome::Failed(_)))
            .count()
            >= 3,
        "the failures are in the history: {gap:?}"
    );
    assert_eq!(r.sensor_pages(), 0, "nothing is paged after the fact");
    assert!(
        r.t.open_incidents()
            .await
            .iter()
            .all(|i| i.sensor_id.is_none()),
        "no sensor incident"
    );
    r.finish().await;
}

/// Put a credential read from OpenBao on the remote device, with an SSH sensor, and return
/// the credential's and the sensor's ids.
async fn bao_sensor(r: &mut Remote, bao: &crate::openbao::Bao, path: &str) -> (String, String) {
    let c =
        r.t.admin
            .post(
                "/api/v1/credentials",
                json!({"name": "branch ssh", "reference": bao.reference(path)}),
            )
            .await;
    assert_eq!(c.status, StatusCode::CREATED, "{}", c.text);
    let cred = c.json["id"].as_str().expect("id").to_owned();
    let d = r.device.clone();
    r.t.settings("device", &d, json!({"ssh_credential": cred}))
        .await;
    let s = r.t.sensor(&d, "ssh_load", "Load", json!({})).await;
    r.t.caught_up().await;
    (cred, s)
}

async fn poll_until_seen(r: &mut Remote, sensor: &str, value: &'static str) {
    for _ in 0..20 {
        let x =
            r.t.admin
                .post(&format!("/api/v1/sensors/{sensor}/scan-now"), json!({}))
                .await;
        assert!(x.status.is_success(), "{}", x.text);
        tokio::time::sleep(Duration::from_millis(300)).await;
        if r.script
            .secrets_seen()
            .last()
            .is_some_and(|v| v.as_deref() == Some(value))
        {
            return;
        }
        r.advance(10).await;
    }
    panic!(
        "the probe never polled with {value}: {:?}",
        r.script.secrets_seen().len()
    );
}

/// A remote probe with OpenBao settings of its own reads the credential itself: the core sends
/// it the reference only, cannot read the secret (its policy does not allow it), and never has
/// the value; the probe follows a rotation and keeps nothing on its disk.
#[tokio::test]
async fn a_remote_probe_reads_its_own_references_and_the_core_never_has_the_value() {
    let Some(bao) = crate::openbao::Bao::new().await else {
        return;
    };
    bao.put(
        "site-a",
        json!({"username": "mon", "password": "SiteAPass-1"}),
    )
    .await;
    let core_role = bao.role("core", &["somewhere-else"]).await;
    let probe_role = bao.role("probe-a", &["site-a"]).await;
    let mut r = Remote::new().await;
    r.t.stop().await;
    r.t.with_secrets(bao.resolver(&bao.settings(&bao.addr, &core_role, 30, 300)));
    r.start_core().await;
    let mut opts = r.agent_options(Some(r.token.clone()));
    opts.secrets = Arc::new(bao.resolver(&bao.settings(&bao.addr, &probe_role, 30, 300)));
    let clock = r.t.app.clock.clone();
    r.start_agent_with(opts, clock);
    r.connected().await;
    let (cred, sensor) = bao_sensor(&mut r, &bao, "site-a").await;
    r.advance(70).await;
    poll_until_seen(&mut r, &sensor, "SiteAPass-1").await;
    assert_eq!(r.t.status(&sensor).await["freshness"], "fresh");
    assert_eq!(
        r.t.script.polls_of(ADDR, "ssh_load"),
        0,
        "polled by the probe"
    );
    let c = r.t.admin.get(&format!("/api/v1/credentials/{cred}")).await;
    assert!(
        c.json["resolved_at"].is_null(),
        "the core never read it: {}",
        c.text
    );

    // Rotated in the store: the probe uses the new value after its refresh.
    bao.put(
        "site-a",
        json!({"username": "mon", "password": "SiteAPass-2"}),
    )
    .await;
    r.advance(40).await;
    poll_until_seen(&mut r, &sensor, "SiteAPass-2").await;

    for f in walk(&r.state_dir()) {
        let text = String::from_utf8_lossy(&std::fs::read(&f).unwrap_or_default()).into_owned();
        assert!(
            !text.contains("SiteAPass"),
            "{} holds the value",
            f.display()
        );
    }
    // The reference itself is on the disk, so a probe restarted without the core can poll.
    let saved = std::fs::read_to_string(r.state_dir().join("assignment.json")).expect("saved");
    assert!(saved.contains("site-a"), "{saved}");
    crate::openbao::nowhere_in_the_database(r.t.app.db.pool(), "SiteAPass").await;
    r.finish().await;
    bao.finish().await;
}

/// A probe without OpenBao settings, like one that predates them, is sent the value as before:
/// the core reads it with its own identity and ships it in the assignment.
#[tokio::test]
async fn a_probe_without_a_store_of_its_own_is_sent_the_value_by_the_core() {
    let Some(bao) = crate::openbao::Bao::new().await else {
        return;
    };
    bao.put(
        "site-b",
        json!({"username": "mon", "password": "SiteBPass-1"}),
    )
    .await;
    let core_role = bao.role("core", &["site-b"]).await;
    let mut r = Remote::new().await;
    r.t.stop().await;
    r.t.with_secrets(bao.resolver(&bao.settings(&bao.addr, &core_role, 30, 300)));
    r.start_core().await;
    r.start_agent();
    r.connected().await;
    let (cred, sensor) = bao_sensor(&mut r, &bao, "site-b").await;
    r.advance(70).await;
    poll_until_seen(&mut r, &sensor, "SiteBPass-1").await;
    let c = r.t.admin.get(&format!("/api/v1/credentials/{cred}")).await;
    assert!(c.json["resolved_at"].is_string(), "{}", c.text);
    for f in walk(&r.state_dir()) {
        let text = String::from_utf8_lossy(&std::fs::read(&f).unwrap_or_default()).into_owned();
        assert!(
            !text.contains("SiteBPass"),
            "{} holds the value",
            f.display()
        );
    }
    crate::openbao::nowhere_in_the_database(r.t.app.db.pool(), "SiteBPass").await;
    r.finish().await;
    bao.finish().await;
}
