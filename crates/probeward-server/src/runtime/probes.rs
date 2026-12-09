//! The core's side of remote probes: the probe listener, pairing, sessions, and the routing of
//! polls between the engine loop and the probes.
//!
//! The engine stays the single decider. While a probe has a session, every poll the engine
//! starts for one of its sensors is sent to it ([`ProbeHub::start`]) and the result comes back
//! through the engine loop as if a local poller had produced it. Without a session the engine's
//! polls are handed straight back ([`Input::PollAbandoned`]), and after a grace period (so a
//! brief network blip or a core restart is not an incident) the probe is reported lost
//! ([`Input::ProbeDisconnected`]): one probe incident, its sensors unknown, never down.
//! Revocation and an incompatible version skip the grace period.
//!
//! Every sample a probe sends is written to history by this module, and acknowledged to the
//! probe only after the write committed. History rows are keyed by sensor and poll start time,
//! which the probe fixes when it polls, so a retransmission is a duplicate the database skips.

use super::bundle::Bundle;
use super::engine_loop::{Command, Replayed};
use super::poller::{CredentialSlots, PollDone, SensorFactory, credential_choice, refusal};
use crate::events::ServerEvent;
use crate::probe::pki::{CoreCa, generate_ca};
use crate::probe::protocol::{
    AssignedCredential, AssignedReference, AssignedSensor, Assignment, BufferReport, CoreMessage,
    HaltSpan, PAIR_PATH, PairRequest, PairResponse, ProbeMessage, RefusalCode, SESSION_PATH,
    Sample, UpdateOffer, millis, negotiate, ranges,
};
use crate::probe::tls::{TrustList, server_config};
use crate::probe::update::{Available, HashCache, available};
use crate::state::AppState;
use chrono::TimeDelta;
use futures_util::{SinkExt, StreamExt};
use probeward_engine::calendar::halted_spans;
use probeward_engine::{Input, PollId, PollRequest, poll_offset_ms};
use probeward_model::{ProbeId, SensorId, Timestamp};
use probeward_store::metrics::{MetricsStore, Scan};
use probeward_store::vault::Stored;
use probeward_store::{Actor, NewAuditEntry, ProbeStatus};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const B64: data_encoding::Encoding = data_encoding::BASE64;

/// How the core runs remote probes. [`ProbeOptions::default`] is what `probeward serve` uses
/// unless the environment says otherwise.
#[derive(Clone, Debug)]
pub struct ProbeOptions {
    /// Where the probe listener listens. `None`: no listener, remote probes cannot connect.
    pub listen: Option<SocketAddr>,
    /// How long a paired probe may be without a session before it is reported lost.
    pub grace: Duration,
    /// Where self-update binaries and their `manifest.json` are.
    pub binaries_dir: Option<PathBuf>,
    pub ping_every: Duration,
    /// A session silent this long is dropped.
    pub idle_timeout: Duration,
    /// The protocol versions the core accepts, lowest and highest.
    pub protocol: (u32, u32),
    /// Probe status is written to the database at most this often.
    pub status_every: Duration,
    /// A sample stamped further than this into the core's future is refused (clock rule).
    pub future_tolerance: Duration,
    /// Concurrent polls a probe may run.
    pub concurrency: u32,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions {
            listen: None,
            grace: Duration::from_secs(60),
            binaries_dir: None,
            ping_every: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            protocol: (
                crate::probe::protocol::MIN_PROTOCOL_VERSION,
                crate::probe::protocol::PROTOCOL_VERSION,
            ),
            status_every: Duration::from_secs(10),
            future_tolerance: Duration::from_secs(60),
            concurrency: 64,
        }
    }
}

/// Update chunks queued per session ahead of the socket (64 KiB each).
const BULK_QUEUE: usize = 4;

fn env_secs(name: &str, lo: u64, hi: u64) -> Result<Option<Duration>, String> {
    match std::env::var(name) {
        Ok(v) => v
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| (lo..=hi).contains(n))
            .map(|n| Some(Duration::from_secs(n)))
            .ok_or_else(|| format!("{name} must be a whole number of seconds from {lo} to {hi}")),
        Err(_) => Ok(None),
    }
}

impl ProbeOptions {
    /// `PROBEWARD_PROBE_LISTEN`, `PROBEWARD_PROBE_GRACE_SECS`, `PROBEWARD_PROBE_BINARIES_DIR`.
    pub fn from_env() -> Result<Self, String> {
        let mut o = ProbeOptions::default();
        if let Ok(v) = std::env::var("PROBEWARD_PROBE_LISTEN") {
            let v = v.trim();
            if !v.is_empty() && v != "off" {
                o.listen = Some(v.parse().map_err(|_| {
                    format!("PROBEWARD_PROBE_LISTEN: {v:?} is not an address like 0.0.0.0:8443")
                })?);
            }
        }
        if let Some(g) = env_secs("PROBEWARD_PROBE_GRACE_SECS", 0, 3600)? {
            o.grace = g;
        }
        if let Ok(v) = std::env::var("PROBEWARD_PROBE_BINARIES_DIR")
            && !v.trim().is_empty()
        {
            o.binaries_dir = Some(PathBuf::from(v.trim()));
        }
        Ok(o)
    }
}

struct Session {
    id: u64,
    tx: mpsc::UnboundedSender<Message>,
    /// Polls sent and not answered yet.
    inflight: HashMap<SensorId, PollId>,
    /// Notified to end the session (revocation, replacement).
    close: Arc<Notify>,
    close_code: Arc<Mutex<Option<(RefusalCode, String)>>>,
    /// Hash of the last assignment sent.
    assignment: Option<Vec<u8>>,
    version: String,
    target: String,
    offered: Option<String>,
    /// The probe reads credentials kept in an external store itself.
    resolves_references: bool,
}

struct StatusEntry {
    status: ProbeStatus,
    dirty: bool,
}

/// Remote probes as the runtime sees them. One per runtime.
pub struct ProbeHub {
    state: AppState,
    opts: ProbeOptions,
    cmd: mpsc::Sender<Command>,
    bundle: watch::Receiver<Arc<Bundle>>,
    factory: Arc<dyn SensorFactory>,
    trust: Arc<TrustList>,
    hashes: Arc<HashCache>,
    sessions: Mutex<HashMap<ProbeId, Session>>,
    statuses: Mutex<HashMap<ProbeId, StatusEntry>>,
    grace: Mutex<HashMap<ProbeId, AbortHandle>>,
    next_session: AtomicU64,
    ca: Mutex<Option<Arc<CoreCa>>>,
    listening: Mutex<Option<SocketAddr>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// How far ahead a probe is told when its sensors are halted. A week covers any outage of the
/// link worth planning for; past it the probe polls as it would without a schedule.
const HALT_HORIZON_DAYS: i64 = 8;

/// Halted spans from the start of the core's UTC day, so they, and with them the assignment
/// hash, change once a day and on a configuration change rather than on every refresh.
fn halted_for_assignment(
    config: &probeward_engine::EngineConfig,
    now: Timestamp,
) -> std::collections::BTreeMap<SensorId, Vec<(Timestamp, Timestamp)>> {
    let day = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|d| d.and_utc())
        .unwrap_or(now);
    halted_spans(config, day, day + TimeDelta::days(HALT_HORIZON_DAYS))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn to_ws(m: &CoreMessage) -> Option<Message> {
    serde_json::to_string(m).ok().map(Message::text)
}

fn fp_bytes(hex: &str) -> Option<[u8; 32]> {
    data_encoding::HEXLOWER
        .decode(hex.as_bytes())
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
}

fn apply_buffer(s: &mut ProbeStatus, b: &BufferReport) {
    let i = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    s.buffered_samples = i(b.samples);
    s.buffered_bytes = i(b.bytes);
    s.buffer_cap_bytes = i(b.cap_bytes);
    s.lost_samples = i(b.lost);
    s.lost_from = b.lost_from;
    s.lost_until = b.lost_until;
}

impl ProbeHub {
    pub fn new(
        state: AppState,
        opts: ProbeOptions,
        cmd: mpsc::Sender<Command>,
        bundle: watch::Receiver<Arc<Bundle>>,
        factory: Arc<dyn SensorFactory>,
    ) -> Arc<ProbeHub> {
        Arc::new(ProbeHub {
            state,
            opts,
            cmd,
            bundle,
            factory,
            trust: Arc::new(TrustList::default()),
            hashes: Arc::new(HashCache::default()),
            sessions: Mutex::new(HashMap::new()),
            statuses: Mutex::new(HashMap::new()),
            grace: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            ca: Mutex::new(None),
            listening: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
        })
    }

    /// The address the probe listener is bound to, once it is.
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        *lock(&self.listening)
    }

    /// Whether `probe` is polled by a remote probe rather than by this process.
    pub fn is_remote(&self, probe: ProbeId) -> bool {
        !self.bundle.borrow().local_probes.contains(&probe)
    }

    /// Hand a poll to its probe. `false`: the probe has no session; the caller abandons it.
    pub fn start(&self, req: &PollRequest) -> bool {
        let mut sessions = lock(&self.sessions);
        let Some(s) = sessions.get_mut(&req.probe) else {
            return false;
        };
        let msg = CoreMessage::Poll {
            poll: req.poll,
            sensor: req.sensor,
            reason: req.reason,
            started: req.started,
            deadline: req.deadline,
        };
        let Some(m) = to_ws(&msg) else {
            return false;
        };
        if s.tx.send(m).is_err() {
            return false;
        }
        s.inflight.insert(req.sensor, req.poll);
        true
    }

    pub fn cancel(&self, sensor: SensorId, poll: PollId) {
        let mut sessions = lock(&self.sessions);
        for s in sessions.values_mut() {
            if s.inflight.get(&sensor) == Some(&poll) {
                s.inflight.remove(&sensor);
                if let Some(m) = to_ws(&CoreMessage::Cancel { sensor, poll }) {
                    let _ = s.tx.send(m);
                }
            }
        }
    }

    /// Whether `probe` has a session now.
    pub fn connected(&self, probe: ProbeId) -> bool {
        lock(&self.sessions).contains_key(&probe)
    }

    /// Load trust and start the listener and the background tasks.
    pub async fn start_tasks(self: &Arc<Self>, stop: watch::Receiver<bool>) -> Result<(), String> {
        let now = self.state.clock.now();
        let store = self.state.store.probes();
        let all = store
            .all()
            .await
            .map_err(|e| format!("cannot load remote probes: {e}"))?;
        let mut trusted = Vec::new();
        for p in &all {
            let mut st = p.status.clone();
            st.connected = false;
            st.connected_since = None;
            lock(&self.statuses).insert(
                p.probe_id,
                StatusEntry {
                    status: st,
                    dirty: true,
                },
            );
            if p.revoked_at.is_some() {
                // Revoked while the core was down, or before: lost at once.
                self.report_lost(p.probe_id).await;
            } else if p.paired_at.is_some() {
                if let Some(fp) = p.cert_fingerprint.as_deref().and_then(fp_bytes) {
                    trusted.push((fp, p.probe_id));
                }
                // Give the probe the grace period to come back after a core restart.
                self.start_grace(p.probe_id);
            }
        }
        self.trust.replace(trusted);
        let mut tasks = Vec::new();
        if let Some(addr) = self.opts.listen {
            let ca = self
                .state
                .vault
                .probe_ca(now, || generate_ca(now))
                .await
                .map_err(|e| format!("cannot load the probe CA: {e}"))?;
            let ca = Arc::new(CoreCa::load(&ca)?);
            *lock(&self.ca) = Some(ca.clone());
            let identity = ca.server_identity(now)?;
            let config = server_config(ca.cert_der(), identity, self.trust.clone())?;
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| format!("cannot listen for probes on {addr}: {e}"))?;
            let bound = listener.local_addr().map_err(|e| e.to_string())?;
            *lock(&self.listening) = Some(bound);
            tracing::info!(listen = %bound, "probe listener started");
            tasks.push(tokio::spawn(self.clone().accept_loop(
                listener,
                TlsAcceptor::from(config),
                stop.clone(),
            )));
        }
        tasks.push(tokio::spawn(self.clone().status_writer(stop.clone())));
        tasks.push(tokio::spawn(self.clone().watch_changes(stop)));
        lock(&self.tasks).extend(tasks);
        Ok(())
    }

    /// Write what is known about every probe now (shutdown).
    pub async fn flush(&self) {
        self.flush_status(None).await;
    }

    /// Stop the listener and every session.
    pub fn stop(&self) {
        for t in lock(&self.tasks).drain(..) {
            t.abort();
        }
        for (_, a) in lock(&self.grace).drain() {
            a.abort();
        }
        for s in lock(&self.sessions).values() {
            s.close.notify_one();
        }
    }

    // ----- engine ----------------------------------------------------------------------------

    async fn control(&self, input: Input) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd
            .send(Command::Control { input, reply: tx })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    async fn report_lost(&self, probe: ProbeId) {
        if self
            .bundle
            .borrow()
            .config
            .probes
            .iter()
            .any(|p| p.id == probe)
        {
            self.control(Input::ProbeDisconnected { probe }).await;
        }
    }

    fn start_grace(self: &Arc<Self>, probe: ProbeId) {
        let me = self.clone();
        let task = tokio::spawn(async move {
            let clock = me.state.clock.clone();
            let until =
                clock.now() + TimeDelta::from_std(me.opts.grace).unwrap_or(TimeDelta::seconds(60));
            clock.sleep_until(until).await;
            if !me.connected(probe) {
                tracing::warn!(%probe, "a remote probe has had no session for the grace period; reporting it lost");
                lock(&me.grace).remove(&probe);
                me.report_lost(probe).await;
            }
        });
        if let Some(old) = lock(&self.grace).insert(probe, task.abort_handle()) {
            old.abort();
        }
    }

    fn stop_grace(&self, probe: ProbeId) {
        if let Some(a) = lock(&self.grace).remove(&probe) {
            a.abort();
        }
    }

    // ----- status ----------------------------------------------------------------------------

    fn update_status(&self, probe: ProbeId, f: impl FnOnce(&mut ProbeStatus)) {
        let mut st = lock(&self.statuses);
        let e = st.entry(probe).or_insert_with(|| StatusEntry {
            status: ProbeStatus::default(),
            dirty: true,
        });
        f(&mut e.status);
        e.dirty = true;
    }

    async fn flush_status(&self, probe: Option<ProbeId>) {
        let dirty: Vec<(ProbeId, ProbeStatus)> = {
            let mut st = lock(&self.statuses);
            st.iter_mut()
                .filter(|(p, e)| e.dirty && probe.is_none_or(|x| x == **p))
                .map(|(p, e)| {
                    e.dirty = false;
                    (*p, e.status.clone())
                })
                .collect()
        };
        let now = self.state.clock.now();
        for (p, s) in dirty {
            match self.state.store.probes().save_status(p, &s, now).await {
                Ok(()) => self
                    .state
                    .events
                    .publish(ServerEvent::ProbeChanged { probe_id: p.0 }),
                Err(e) => {
                    tracing::debug!(error = %e, "cannot save probe status; will retry");
                    if let Some(e) = lock(&self.statuses).get_mut(&p) {
                        e.dirty = true;
                    }
                }
            }
        }
    }

    async fn status_writer(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(self.opts.status_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    self.flush_status(None).await;
                    return;
                }
                _ = tick.tick() => self.flush_status(None).await,
            }
        }
    }

    /// React to the API (revocation, deletion, auto-update) and to configuration changes
    /// (new assignments).
    async fn watch_changes(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut events = self.state.events.subscribe();
        let mut bundle = self.bundle.clone();
        // Credentials can change without a configuration revision; check now and then.
        let mut refresh = tokio::time::interval(Duration::from_secs(60));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                r = bundle.changed() => {
                    if r.is_err() {
                        return;
                    }
                    self.push_assignments().await;
                }
                _ = refresh.tick() => self.push_assignments().await,
                ev = events.recv() => match ev {
                    Ok(ServerEvent::ProbeChanged { probe_id }) => {
                        self.probe_changed(ProbeId(probe_id)).await;
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        self.reload_trust().await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                },
            }
        }
    }

    async fn reload_trust(&self) {
        let Ok(trusted) = self.state.store.probes().trusted().await else {
            return;
        };
        let list: Vec<([u8; 32], ProbeId)> = trusted
            .iter()
            .filter_map(|(p, f)| fp_bytes(f).map(|b| (b, *p)))
            .collect();
        let keep: HashSet<ProbeId> = list.iter().map(|(_, p)| *p).collect();
        self.trust.replace(list);
        let gone: Vec<ProbeId> = lock(&self.sessions)
            .keys()
            .filter(|p| !keep.contains(p))
            .copied()
            .collect();
        for p in gone {
            self.end_session(
                p,
                RefusalCode::Revoked,
                "the probe certificate was revoked".into(),
            );
        }
    }

    async fn probe_changed(self: &Arc<Self>, probe: ProbeId) {
        let Ok(row) = self.state.store.probes().get(probe).await else {
            return;
        };
        match row {
            Some(r) if r.revoked_at.is_some() => {
                self.trust.remove_probe(probe);
                self.stop_grace(probe);
                if self.end_session(
                    probe,
                    RefusalCode::Revoked,
                    "the probe certificate was revoked".into(),
                ) {
                    tracing::warn!(%probe, "probe revoked; its session was dropped");
                }
                self.update_status(probe, |s| {
                    s.connected = false;
                    s.connected_since = None;
                    s.refusal = Some("the probe certificate was revoked".into());
                });
                self.report_lost(probe).await;
            }
            Some(r) => {
                if let Some(fp) = r.cert_fingerprint.as_deref().and_then(fp_bytes) {
                    self.trust.insert(fp, probe);
                }
                if !r.auto_update
                    && let Some(s) = lock(&self.sessions).get_mut(&probe)
                {
                    s.offered = None;
                }
                if r.auto_update {
                    self.offer_update(probe, r.auto_update);
                }
            }
            None => {
                self.trust.remove_probe(probe);
                self.stop_grace(probe);
                self.end_session(probe, RefusalCode::Revoked, "the probe was deleted".into());
                lock(&self.statuses).remove(&probe);
            }
        }
    }

    /// Close a probe's session, if it has one, telling it why.
    fn end_session(&self, probe: ProbeId, code: RefusalCode, reason: String) -> bool {
        let sessions = lock(&self.sessions);
        match sessions.get(&probe) {
            Some(s) => {
                *lock(&s.close_code) = Some((code, reason));
                s.close.notify_one();
                true
            }
            None => false,
        }
    }

    // ----- assignments -----------------------------------------------------------------------

    async fn build_assignment(&self, probe: ProbeId) -> Assignment {
        let bundle = self.bundle.borrow().clone();
        let now = self.state.clock.now();
        let configs: HashMap<SensorId, &probeward_engine::SensorConfig> =
            bundle.config.sensors.iter().map(|s| (s.id, s)).collect();
        let mut halted = halted_for_assignment(&bundle.config, now);
        let mut sensors = Vec::new();
        let mut wanted = HashSet::new();
        for (id, spec) in &bundle.sensors {
            let Some(dev) = bundle.devices.get(&spec.device) else {
                continue;
            };
            if dev.probe != probe {
                continue;
            }
            // A push sensor's reports go to the core, never through a probe, and a derived
            // sensor is computed there from the other sensors' state.
            let Some(cfg) = configs
                .get(id)
                .filter(|c| c.push.is_none() && c.derived.is_none())
            else {
                continue;
            };
            // The core answers its polls with the refusal; the probe must not poll it on its own
            // while disconnected and report something else.
            let requirement = self.factory.requirement(&spec.kind);
            if refusal(requirement, spec, &bundle.credential_names).is_some() {
                continue;
            }
            let interval_ms = u64::try_from(cfg.interval.as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            let timeout_ms = u64::try_from(cfg.timeout.as_millis())
                .unwrap_or(u64::MAX)
                .min(interval_ms);
            let paused = cfg
                .pause
                .as_ref()
                .is_some_and(|p| p.until.is_none_or(|u| u > now));
            let choice = credential_choice(
                self.factory.requirement(&spec.kind),
                CredentialSlots {
                    snmp: spec.snmp_credential,
                    ssh: spec.ssh_credential,
                    windows: spec.windows_credential,
                    radius: spec.radius_credential,
                    vsphere: spec.vsphere_credential,
                    tls_client: spec.tls_client_credential,
                    aws: spec.aws_credential,
                    kubernetes: spec.kubernetes_credential,
                    secret: spec.secret_credential,
                    login: spec.login_credential,
                },
            );
            if let Some(c) = choice.want {
                wanted.insert(c);
            }
            sensors.push(AssignedSensor {
                id: *id,
                device: spec.device,
                kind: spec.kind.clone(),
                params: spec.params.clone(),
                address: spec.address,
                hostname: spec.hostname.clone(),
                interval_ms,
                timeout_ms,
                offset_ms: poll_offset_ms(*id, interval_ms),
                paused,
                snmp_credential: spec.snmp_credential,
                ssh_credential: spec.ssh_credential,
                windows_credential: spec.windows_credential,
                radius_credential: spec.radius_credential,
                vsphere_credential: spec.vsphere_credential,
                tls_client_credential: spec.tls_client_credential,
                aws_credential: spec.aws_credential,
                kubernetes_credential: spec.kubernetes_credential,
                secret_credential: spec.secret_credential,
                login_credential: spec.login_credential,
                windows_transport: spec.windows_transport,
                halted: halted
                    .remove(id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(from, until)| HaltSpan { from, until })
                    .collect(),
            });
        }
        sensors.sort_by_key(|s| s.id.0);
        let mut credentials = Vec::new();
        let mut references = Vec::new();
        let resolves = lock(&self.sessions)
            .get(&probe)
            .is_some_and(|s| s.resolves_references);
        let mut wanted: Vec<_> = wanted.into_iter().collect();
        wanted.sort_by_key(|c| c.0);
        for id in wanted {
            match self.state.vault.load(id).await {
                Ok(Stored::Held(credential)) => {
                    credentials.push(AssignedCredential { id, credential });
                }
                // The probe reads it with its own identity; the core never sees the value.
                Ok(Stored::Reference(reference)) if resolves => {
                    references.push(AssignedReference { id, reference });
                }
                // A probe without a store of its own, or one that predates references, is sent
                // the value as before, read by the core. The assignment is rebuilt every minute,
                // so a rotation reaches it that way.
                Ok(Stored::Reference(reference)) => {
                    match self.state.secrets.resolve(&reference, now).await {
                        Ok(r) => {
                            if !r.stale
                                && r.read_at == now
                                && let Err(e) = self.state.vault.mark_resolved(id, now).await
                            {
                                tracing::debug!(credential = %id, error = %e, "cannot note when a credential was read");
                            }
                            credentials.push(AssignedCredential {
                                id,
                                credential: r.credential,
                            });
                        }
                        Err(e) => {
                            tracing::warn!(credential = %id, probe = %probe, "cannot read a credential for a remote probe that does not read the external store itself: {e}");
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(credential = %id, error = %e, "cannot read a credential for a remote probe");
                }
            }
        }
        Assignment {
            revision: bundle.revision,
            sensors,
            concurrency: self.opts.concurrency,
            credentials,
            references,
        }
    }

    /// Send each connected probe its assignment if it changed.
    async fn push_assignments(&self) {
        let probes: Vec<ProbeId> = lock(&self.sessions).keys().copied().collect();
        for p in probes {
            self.push_assignment(p).await;
        }
    }

    async fn push_assignment(&self, probe: ProbeId) {
        let a = self.build_assignment(probe).await;
        let msg = CoreMessage::Assignment(a);
        let Ok(text) = serde_json::to_string(&msg) else {
            return;
        };
        let hash = Sha256::digest(text.as_bytes()).to_vec();
        let mut sessions = lock(&self.sessions);
        if let Some(s) = sessions.get_mut(&probe)
            && s.assignment.as_ref() != Some(&hash)
            && s.tx.send(Message::text(text)).is_ok()
        {
            s.assignment = Some(hash);
        }
    }

    // ----- updates ---------------------------------------------------------------------------

    /// The update for a probe running `version` on `target`, if any. Hashing a new file takes a
    /// while, so it runs on the blocking pool and never under a lock.
    async fn update_for(&self, version: &str, target: &str) -> Option<Available> {
        let dir = self.opts.binaries_dir.clone()?;
        let (version, target, cache) = (version.to_owned(), target.to_owned(), self.hashes.clone());
        let r = tokio::task::spawn_blocking(move || available(&dir, &target, &version, &cache))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
        match r {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the probe binaries directory");
                None
            }
        }
    }

    fn offer_update(self: &Arc<Self>, probe: ProbeId, auto_update: bool) {
        if !auto_update {
            return;
        }
        let Some((session, version, target)) = lock(&self.sessions)
            .get(&probe)
            .map(|s| (s.id, s.version.clone(), s.target.clone()))
        else {
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            let Some(a) = me.update_for(&version, &target).await else {
                return;
            };
            let mut sessions = lock(&me.sessions);
            let Some(s) = sessions.get_mut(&probe).filter(|s| s.id == session) else {
                return;
            };
            if s.offered.as_deref() == Some(a.offer.version.as_str()) {
                return;
            }
            if let Some(m) = to_ws(&CoreMessage::Update(a.offer.clone())) {
                let _ = s.tx.send(m);
                s.offered = Some(a.offer.version.clone());
            }
        });
    }

    /// Stream the update file to the probe, then `UpdateEnd`. `tx` is the session's bounded bulk
    /// queue, which its writer drains only when nothing else is waiting: a large file must not
    /// hold up polls behind it (they would time out) or sit in memory whole.
    fn send_update(&self, probe: ProbeId, tx: mpsc::Sender<Message>, a: Available) {
        self.update_status(probe, |s| {
            s.update_status = Some(format!("sending version {}", a.offer.version));
        });
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut f = match tokio::fs::File::open(&a.path).await {
                Ok(f) => f,
                Err(e) => {
                    tracing::warn!(error = %e, path = %a.path.display(), "cannot read the update file");
                    return;
                }
            };
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match f.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot read the update file");
                        return;
                    }
                }
            }
            if let Some(m) = to_ws(&CoreMessage::UpdateEnd {
                version: a.offer.version,
            }) {
                let _ = tx.send(m).await;
            }
        });
    }

    // ----- listener --------------------------------------------------------------------------

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        tls: TlsAcceptor,
        mut stop: watch::Receiver<bool>,
    ) {
        loop {
            let (tcp, peer) = tokio::select! {
                _ = stop.changed() => return,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(error = %e, "probe listener accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let _ = tcp.set_nodelay(true);
            let me = self.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let stream = match tokio::time::timeout(Duration::from_secs(10), tls.accept(tcp))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::info!(%peer, error = %e, "probe connection refused at the TLS handshake");
                        return;
                    }
                    Err(_) => return,
                };
                let probe = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|c| me.trust.probe_of(c));
                let path = Arc::new(Mutex::new(String::new()));
                let p2 = path.clone();
                // The callback's signature is the WebSocket library's, error type included.
                #[allow(clippy::result_large_err)]
                let cb = move |req: &Request, resp: Response| {
                    *lock(&p2) = req.uri().path().to_owned();
                    Ok(resp)
                };
                let ws = match tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio_tungstenite::accept_hdr_async(stream, cb),
                )
                .await
                {
                    Ok(Ok(ws)) => ws,
                    _ => return,
                };
                let path = lock(&path).clone();
                match (path.as_str(), probe) {
                    (PAIR_PATH, _) => me.serve_pair(ws, peer).await,
                    (SESSION_PATH, Some(p)) => me.serve_session(ws, p, peer).await,
                    (SESSION_PATH, None) => {
                        let mut ws = ws;
                        refuse(
                            &mut ws,
                            RefusalCode::Unknown,
                            "a session needs the probe's client certificate; pair the probe first",
                        )
                        .await;
                    }
                    _ => {
                        let mut ws = ws;
                        let _ = ws.close(None).await;
                    }
                }
            });
        }
    }

    async fn serve_pair<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut ws: WebSocketStream<S>,
        peer: SocketAddr,
    ) {
        let reply = self.pair(&mut ws, peer).await;
        let resp = match reply {
            Ok(r) => r,
            Err(reason) => {
                tracing::warn!(%peer, %reason, "probe pairing refused");
                PairResponse::Refused { reason }
            }
        };
        if let Ok(t) = serde_json::to_string(&resp) {
            let _ = ws.send(Message::text(t)).await;
        }
        let _ = ws.close(None).await;
    }

    async fn pair<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        ws: &mut WebSocketStream<S>,
        peer: SocketAddr,
    ) -> Result<PairResponse, String> {
        let msg = tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await
            .map_err(|_| "no pairing request".to_owned())?;
        let Some(Ok(Message::Text(t))) = msg else {
            return Err("no pairing request".into());
        };
        let req: PairRequest = serde_json::from_str(&t)
            .map_err(|_| "the pairing request is not readable".to_owned())?;
        let token = crate::probe::pki::PairingToken::parse(&req.token)?;
        let hash = token.hash();
        let now = self.state.clock.now();
        let store = self.state.store.probes();
        let probe = store
            .token_probe(&hash, now)
            .await
            .map_err(|e| format!("the core cannot check the token now: {e}"))?
            .ok_or_else(|| "the pairing token is unknown, expired or already used".to_owned())?;
        let ca = lock(&self.ca)
            .clone()
            .ok_or_else(|| "the probe CA is not loaded".to_owned())?;
        let csr = B64
            .decode(req.csr.as_bytes())
            .map_err(|_| "the certificate request is not valid base64".to_owned())?;
        let (cert, issued) = ca.sign_probe(&csr, probe, now)?;
        store
            .pair(&hash, probe, &issued, now)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(fp) = fp_bytes(&issued.fingerprint) {
            self.trust.insert(fp, probe);
        }
        let name = self
            .state
            .store
            .tree()
            .load()
            .await
            .ok()
            .and_then(|t| t.probes.into_iter().find(|p| p.id == probe))
            .map(|p| p.name)
            .unwrap_or_default();
        let entry = NewAuditEntry {
            at: now,
            actor: Actor::System,
            action: "probe.pair".into(),
            object_type: "probe".into(),
            object_id: Some(probe.0.to_string()),
            before: None,
            after: Some(serde_json::json!({
                "certificate_fingerprint": issued.fingerprint,
                "certificate_serial": issued.serial,
                "certificate_not_after": issued.not_after,
                "probe_version": req.version,
                "target": req.target,
            })),
            source_ip: Some(peer.ip()),
        };
        if let Err(e) = self.state.store.audit().append(&entry).await {
            tracing::error!(error = %e, "cannot audit a probe pairing");
        }
        self.update_status(probe, |s| {
            s.refusal = None;
            s.probe_version = Some(req.version.clone());
            s.target = Some(req.target.clone());
        });
        self.state
            .events
            .publish(ServerEvent::ProbeChanged { probe_id: probe.0 });
        tracing::info!(%probe, %peer, "probe paired");
        Ok(PairResponse::Paired {
            probe_id: probe.0,
            probe_name: name,
            certificate: B64.encode(&cert),
            ca: B64.encode(ca.cert_der()),
            now: self.state.clock.now(),
        })
    }

    async fn serve_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: Arc<Self>,
        ws: WebSocketStream<S>,
        probe: ProbeId,
        peer: SocketAddr,
    ) {
        let (mut sink, mut stream) = ws.split();
        // Hello first.
        let hello = tokio::time::timeout(Duration::from_secs(15), stream.next()).await;
        let Ok(Some(Ok(Message::Text(t)))) = hello else {
            return;
        };
        let Ok(ProbeMessage::Hello {
            min_protocol,
            max_protocol,
            version,
            target,
            buffer,
            now: probe_now,
            features,
        }) = serde_json::from_str::<ProbeMessage>(&t)
        else {
            let _ = send_refusal(&mut sink, RefusalCode::Protocol, "expected hello", None).await;
            return;
        };
        let row = match self.state.store.probes().get(probe).await {
            Ok(Some(r)) => r,
            _ => {
                let _ = send_refusal(&mut sink, RefusalCode::Unknown, "unknown probe", None).await;
                return;
            }
        };
        if row.revoked_at.is_some() {
            let _ = send_refusal(
                &mut sink,
                RefusalCode::Revoked,
                "the probe certificate was revoked",
                None,
            )
            .await;
            return;
        }
        let now = self.state.clock.now();
        let skew = (probe_now - now).num_milliseconds();
        let Some(protocol) = negotiate(self.opts.protocol, (min_protocol, max_protocol)) else {
            let reason = format!(
                "incompatible protocol: the probe (version {version}) speaks protocol {min_protocol} to {max_protocol}, the core {} to {}",
                self.opts.protocol.0, self.opts.protocol.1
            );
            tracing::error!(%probe, %peer, %reason, "probe refused");
            self.update_status(probe, |s| {
                s.connected = false;
                s.connected_since = None;
                s.refusal = Some(reason.clone());
                s.probe_version = Some(version.clone());
                s.target = Some(target.clone());
                s.last_seen = Some(now);
                apply_buffer(s, &buffer);
            });
            self.flush_status(Some(probe)).await;
            self.stop_grace(probe);
            self.report_lost(probe).await;
            let offer = if row.auto_update {
                self.update_for(&version, &target).await
            } else {
                None
            };
            let sent = send_refusal(
                &mut sink,
                RefusalCode::IncompatibleVersion,
                &reason,
                offer.as_ref().map(|a| a.offer.clone()),
            )
            .await;
            // An old probe may still update itself: serve the file, then close.
            if let (Some(a), true) = (offer, sent) {
                let wait = tokio::time::timeout(Duration::from_secs(30), stream.next()).await;
                if let Ok(Some(Ok(Message::Text(t)))) = wait
                    && let Ok(ProbeMessage::UpdateFetch { version: v }) =
                        serde_json::from_str::<ProbeMessage>(&t)
                    && v == a.offer.version
                {
                    let (tx, mut rx) = mpsc::channel(BULK_QUEUE);
                    self.send_update(probe, tx, a);
                    while let Some(m) = rx.recv().await {
                        if sink.send(m).await.is_err() {
                            break;
                        }
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(60), async {
                        while let Some(Ok(m)) = stream.next().await {
                            if let Message::Text(t) = m
                                && let Ok(ProbeMessage::UpdateResult {
                                    ok,
                                    message,
                                    version,
                                }) = serde_json::from_str::<ProbeMessage>(&t)
                            {
                                self.record_update(probe, &version, ok, &message);
                                break;
                            }
                        }
                    })
                    .await;
                }
            }
            let _ = sink.close().await;
            return;
        };

        // One session per probe: a new connection replaces an old one (the probe restarted
        // or its network changed before the old connection timed out).
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let close = Arc::new(Notify::new());
        let close_code = Arc::new(Mutex::new(None));
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let welcome = CoreMessage::Welcome {
            protocol,
            core_version: crate::VERSION.to_owned(),
            probe_id: probe.0,
            probe_name: String::new(),
            now: self.state.clock.now(),
        };
        if let Some(m) = to_ws(&welcome) {
            let _ = tx.send(m);
        }
        {
            let mut sessions = lock(&self.sessions);
            if let Some(old) = sessions.remove(&probe) {
                *lock(&old.close_code) = Some((
                    RefusalCode::Replaced,
                    "a newer session replaced this one".into(),
                ));
                old.close.notify_one();
                let abandoned: Vec<_> = old.inflight.into_iter().collect();
                if !abandoned.is_empty() {
                    let _ = self.cmd.try_send(Command::Abandon { polls: abandoned });
                }
            }
            sessions.insert(
                probe,
                Session {
                    id,
                    tx: tx.clone(),
                    inflight: HashMap::new(),
                    close: close.clone(),
                    close_code: close_code.clone(),
                    assignment: None,
                    version: version.clone(),
                    target: target.clone(),
                    offered: None,
                    resolves_references: features
                        .iter()
                        .any(|f| f == crate::probe::protocol::FEATURE_EXTERNAL_CREDENTIALS),
                },
            );
        }
        self.stop_grace(probe);
        self.push_assignment(probe).await;
        self.control(Input::ProbeConnected { probe }).await;
        self.update_status(probe, |s| {
            s.connected = true;
            s.connected_since = Some(now);
            s.last_seen = Some(now);
            s.probe_version = Some(version.clone());
            s.protocol_version = i32::try_from(protocol).ok();
            s.target = Some(target.clone());
            s.refusal = None;
            s.clock_offset_ms = Some(skew);
            apply_buffer(s, &buffer);
        });
        self.flush_status(Some(probe)).await;
        if skew.abs() > 2000 {
            tracing::warn!(%probe, skew_ms = skew, "the probe's clock differs from the core's; its samples are stamped in core time");
        }
        tracing::info!(%probe, %peer, %version, protocol, buffered = buffer.samples, "probe session established");
        self.offer_update(probe, row.auto_update);

        let (bulk_tx, mut bulk_rx) = mpsc::channel::<Message>(BULK_QUEUE);
        let writer = tokio::spawn(async move {
            loop {
                let m = tokio::select! {
                    biased;
                    m = rx.recv() => m,
                    Some(m) = bulk_rx.recv() => Some(m),
                };
                let Some(m) = m else { break };
                if sink.send(m).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });
        let mut ping = tokio::time::interval(self.opts.ping_every);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut nonce = 0u64;
        let reason = loop {
            let next = tokio::select! {
                () = close.notified() => break "closed by the core".to_owned(),
                _ = ping.tick() => {
                    nonce += 1;
                    if let Some(m) = to_ws(&CoreMessage::Ping { nonce, now: self.state.clock.now() }) {
                        let _ = tx.send(m);
                    }
                    continue;
                }
                m = tokio::time::timeout(self.opts.idle_timeout, stream.next()) => m,
            };
            let msg = match next {
                Err(_) => break "the probe went silent".to_owned(),
                Ok(None) => break "the probe closed the connection".to_owned(),
                Ok(Some(Err(e))) => break e.to_string(),
                Ok(Some(Ok(m))) => m,
            };
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break "the probe closed the session".to_owned(),
                _ => continue,
            };
            let now = self.state.clock.now();
            self.update_status(probe, |s| s.last_seen = Some(now));
            let m: ProbeMessage = match serde_json::from_str(&text) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(%probe, error = %e, "unreadable message from a probe; ignored");
                    continue;
                }
            };
            match m {
                ProbeMessage::Result { sample } => {
                    self.clone().on_result(probe, id, &tx, sample).await;
                }
                ProbeMessage::Replay { samples } => {
                    self.clone().on_replay(probe, &tx, samples).await;
                }
                ProbeMessage::Status {
                    buffer,
                    clock_offset_ms,
                    skipped_polls,
                } => self.update_status(probe, |s| {
                    apply_buffer(s, &buffer);
                    s.clock_offset_ms = Some(clock_offset_ms);
                    s.skipped_polls = i64::try_from(skipped_polls).unwrap_or(i64::MAX);
                }),
                ProbeMessage::Pong { .. } | ProbeMessage::Hello { .. } => {}
                ProbeMessage::UpdateFetch { version: v } => {
                    if let Some(a) = self.update_for(&version, &target).await
                        && a.offer.version == v
                    {
                        self.send_update(probe, bulk_tx.clone(), a);
                    }
                }
                ProbeMessage::UpdateResult {
                    version: v,
                    ok,
                    message,
                } => self.record_update(probe, &v, ok, &message),
            }
        };

        // Tell the probe why, if the core ended it.
        let code = lock(&close_code).take();
        if let Some((code, why)) = &code
            && let Some(m) = to_ws(&CoreMessage::Refused {
                code: *code,
                reason: why.clone(),
                update: None,
            })
        {
            let _ = tx.send(m);
        }
        let _ = tx.send(Message::Close(None));
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;

        let mine = {
            let mut sessions = lock(&self.sessions);
            if sessions.get(&probe).is_some_and(|s| s.id == id) {
                sessions.remove(&probe)
            } else {
                None
            }
        };
        let Some(session) = mine else {
            // Replaced by a newer session, which owns the probe's state now.
            return;
        };
        let abandoned: Vec<_> = session.inflight.into_iter().collect();
        if !abandoned.is_empty() {
            let _ = self.cmd.send(Command::Abandon { polls: abandoned }).await;
        }
        tracing::warn!(%probe, %reason, "probe session ended");
        self.update_status(probe, |s| {
            s.connected = false;
            s.connected_since = None;
        });
        self.flush_status(Some(probe)).await;
        match code {
            Some((RefusalCode::Revoked, _)) => self.report_lost(probe).await,
            _ => self.start_grace(probe),
        }
    }

    fn record_update(&self, probe: ProbeId, version: &str, ok: bool, message: &str) {
        if ok {
            tracing::info!(%probe, %version, "probe updated");
        } else {
            tracing::error!(%probe, %version, %message, "probe update failed; it keeps running its old version");
        }
        let text = if ok {
            format!("updated to {version}: {message}")
        } else {
            format!("update to {version} failed: {message}")
        };
        self.update_status(probe, |s| s.update_status = Some(text));
    }

    fn sample_ok(&self, s: &Sample, now: Timestamp) -> bool {
        let tol = TimeDelta::from_std(self.opts.future_tolerance).unwrap_or(TimeDelta::seconds(60));
        s.started <= now + tol
    }

    async fn on_result(
        self: Arc<Self>,
        probe: ProbeId,
        session: u64,
        tx: &mpsc::UnboundedSender<Message>,
        sample: Sample,
    ) {
        let now = self.state.clock.now();
        let Some(poll) = sample.poll else {
            // A result without a poll is a buffered one sent the wrong way: treat it as such.
            return self.on_replay(probe, tx, vec![sample]).await;
        };
        {
            let mut sessions = lock(&self.sessions);
            if let Some(s) = sessions.get_mut(&probe)
                && s.id == session
                && s.inflight.get(&sample.sensor) == Some(&poll)
            {
                s.inflight.remove(&sample.sensor);
            }
        }
        if !self.sample_ok(&sample, now) {
            self.reject(probe, tx, &[sample.seq]);
            return;
        }
        let started = millis(sample.started);
        let done = PollDone {
            sensor: sample.sensor,
            poll,
            started,
            finished: millis(sample.finished).min(now).max(started),
            outcome: sample.outcome,
        };
        let (rtx, rrx) = oneshot::channel();
        if self
            .cmd
            .send(Command::RemoteResult { done, reply: rtx })
            .await
            .is_err()
        {
            return;
        }
        let Ok(scans) = rrx.await else { return };
        self.store_and_ack(probe, tx.clone(), scans, vec![sample.seq], false, 0);
    }

    async fn on_replay(
        self: Arc<Self>,
        probe: ProbeId,
        tx: &mpsc::UnboundedSender<Message>,
        samples: Vec<Sample>,
    ) {
        let now = self.state.clock.now();
        let mut seqs = Vec::with_capacity(samples.len());
        let mut keep = Vec::with_capacity(samples.len());
        let mut rejected = 0u64;
        for s in samples {
            seqs.push(s.seq);
            if !self.sample_ok(&s, now) {
                rejected += 1;
                continue;
            }
            let started = millis(s.started);
            keep.push(Replayed {
                sensor: s.sensor,
                started,
                finished: millis(s.finished).max(started),
                outcome: s.outcome,
            });
        }
        let expected = keep.len() as u64;
        let (rtx, rrx) = oneshot::channel();
        if self
            .cmd
            .send(Command::Replay {
                samples: keep,
                reply: rtx,
            })
            .await
            .is_err()
        {
            return;
        }
        let Ok(scans) = rrx.await else { return };
        // Samples of sensors the core no longer has produce no row.
        rejected += expected.saturating_sub(scans.len() as u64);
        self.store_and_ack(probe, tx.clone(), scans, seqs, true, rejected);
    }

    fn reject(&self, probe: ProbeId, tx: &mpsc::UnboundedSender<Message>, seqs: &[u64]) {
        tracing::warn!(%probe, count = seqs.len(), "samples stamped too far in the future refused; check the probe's clock");
        self.update_status(probe, |s| s.rejected_samples += seqs.len() as i64);
        let mut v = seqs.to_vec();
        if let Some(m) = to_ws(&CoreMessage::Ack {
            seqs: ranges(&mut v),
        }) {
            let _ = tx.send(m);
        }
    }

    /// Write history, then acknowledge. A failed write is retried while the session lasts;
    /// if it ends first the probe still has the samples and sends them again.
    fn store_and_ack(
        self: Arc<Self>,
        probe: ProbeId,
        tx: mpsc::UnboundedSender<Message>,
        scans: Vec<Scan>,
        mut seqs: Vec<u64>,
        replay: bool,
        rejected: u64,
    ) {
        tokio::spawn(async move {
            let mut wait = Duration::from_millis(500);
            let report = loop {
                if scans.is_empty() {
                    break None;
                }
                let now = self.state.clock.now();
                match self.state.metrics.insert(now, &scans).await {
                    Ok(r) => break Some(r),
                    Err(e) => {
                        if tx.is_closed() {
                            return;
                        }
                        tracing::warn!(%probe, error = %e, "cannot store probe samples; retrying");
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(10));
                    }
                }
            };
            self.update_status(probe, |s| {
                if let Some(r) = &report {
                    if replay {
                        s.replayed_samples += r.inserted as i64;
                    }
                    s.duplicate_samples += r.duplicates as i64;
                    s.rejected_samples +=
                        (r.rejected_expired + r.rejected_future + r.rejected_invalid) as i64;
                }
                s.rejected_samples += rejected as i64;
            });
            if let Some(m) = to_ws(&CoreMessage::Ack {
                seqs: ranges(&mut seqs),
            }) {
                let _ = tx.send(m);
            }
        });
    }
}

async fn send_refusal<S>(
    sink: &mut S,
    code: RefusalCode,
    reason: &str,
    update: Option<UpdateOffer>,
) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    let Some(m) = to_ws(&CoreMessage::Refused {
        code,
        reason: reason.to_owned(),
        update,
    }) else {
        return false;
    };
    sink.send(m).await.is_ok()
}

async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    code: RefusalCode,
    reason: &str,
) {
    let _ = send_refusal(ws, code, reason, None).await;
    let _ = ws.close(None).await;
}
