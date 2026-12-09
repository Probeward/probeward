//! The remote probe process (`probeward probe`).
//!
//! While it has a session with the core, the probe polls exactly when the core's engine asks
//! (so Scan Now and every other control reach it at once) and sends each result back. Without a
//! session it keeps polling on its own, on the same grid the core uses (each sensor's fixed
//! offset plus multiples of its interval), and buffers the results on disk. Every result goes
//! into the buffer first and leaves it only when the core acknowledges it; on reconnect the
//! buffer is replayed oldest first.
//!
//! **Clock rule.** The core's clock is the reference. The probe estimates the offset between
//! the core's clock and its own from every message that carries the core's time (welcome,
//! pings) and stamps each sample in core time when it polls. A sample keeps that timestamp for
//! good, however often it is sent, which is what lets the core drop retransmissions. The offset
//! is saved, so a probe that restarts while the core is unreachable stamps with its last
//! estimate.

use super::buffer::Buffer;
use super::pki::probe_key_and_csr;
use super::protocol::{
    AssignedSensor, Assignment, BufferReport, CoreMessage, PAIR_PATH, PROTOCOL_VERSION,
    PairRequest, PairResponse, ProbeMessage, RefusalCode, SESSION_PATH, Sample, SeqRange,
    UpdateOffer, millis, this_target,
};
use super::state::{ClockState, Identity, StateDir, UpdateRecord, by_id};
use super::tls::{
    PinnedCaVerifier, core_server_name, pairing_client_config, session_client_config,
};
use super::update::{Download, newer};
use crate::clock::Clock;
use crate::runtime::poller::{
    CredentialSlots, SensorFactory, credential_choice, no_credential, wipe, wrong_credential,
};
use chrono::TimeDelta;
use futures_util::{SinkExt, StreamExt};
use probeward_engine::PollId;
use probeward_model::{
    Credential, CredentialId, CredentialReference, FailureKind, PollOutcome, PollTarget, SensorId,
    Timestamp,
};
use probeward_sensors::{Clients, PollContext, Sensor};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::AbortHandle;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

const B64: data_encoding::Encoding = data_encoding::BASE64;

/// How a probe runs. [`AgentOptions::new`] gives what `probeward probe` uses.
#[derive(Clone, Debug)]
pub struct AgentOptions {
    /// `host:port` of the core's probe listener (a `wss://` prefix is accepted).
    pub core: String,
    pub state_dir: PathBuf,
    /// Used only when the state directory holds no identity yet.
    pub pairing_token: Option<String>,
    /// The most the disk buffer may hold; it is sized for a day of the assigned load below that.
    pub buffer_cap_bytes: u64,
    pub version: String,
    /// The protocol versions this probe speaks, lowest and highest.
    pub protocol: (u32, u32),
    /// The binary to replace on self-update; `None` turns self-update off on this probe.
    pub exe: Option<PathBuf>,
    /// Longest wait between reconnection attempts.
    pub backoff_max: Duration,
    /// Wait after a refusal (revoked, incompatible version) before trying again.
    pub refused_backoff: Duration,
    pub status_every: Duration,
    /// A session that has been silent this long is given up.
    pub idle_timeout: Duration,
    /// A replay batch not acknowledged within this time is sent again.
    pub ack_timeout: Duration,
    /// Reads credentials kept in an external store with this probe's own identity. With no
    /// store configured the probe does not announce the feature, and the core sends values.
    pub secrets: Arc<crate::extstore::Resolver>,
}

impl AgentOptions {
    pub fn new(core: String, state_dir: PathBuf) -> Self {
        AgentOptions {
            core,
            state_dir,
            pairing_token: None,
            buffer_cap_bytes: 256 << 20,
            version: crate::VERSION.to_owned(),
            protocol: (super::protocol::MIN_PROTOCOL_VERSION, PROTOCOL_VERSION),
            exe: std::env::current_exe().ok(),
            backoff_max: Duration::from_secs(30),
            refused_backoff: Duration::from_secs(300),
            status_every: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            ack_timeout: Duration::from_secs(30),
            secrets: Arc::new(crate::extstore::Resolver::none()),
        }
    }
}

impl AgentOptions {
    /// `PROBEWARD_PROBE_CORE_URL` (required), `PROBEWARD_PROBE_STATE_DIR`,
    /// `PROBEWARD_PROBE_PAIRING_TOKEN`, `PROBEWARD_PROBE_BUFFER_MAX_MB`,
    /// `PROBEWARD_PROBE_AUTO_UPDATE`.
    pub fn from_env() -> Result<Self, String> {
        Self::from_settings(&super::conf::Settings::env_only())
    }

    /// The same settings from the environment and, on Windows, `probe.conf`.
    pub fn from_settings(settings: &super::conf::Settings) -> Result<Self, String> {
        let get = |k: &str| settings.get(k);
        let core = get("PROBEWARD_PROBE_CORE_URL").ok_or(
            "PROBEWARD_PROBE_CORE_URL is required: the core's probe listener, like core.example.org:8443",
        )?;
        let dir = get("PROBEWARD_PROBE_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(super::conf::default_state_dir);
        let mut o = AgentOptions::new(core, dir);
        o.pairing_token = get("PROBEWARD_PROBE_PAIRING_TOKEN");
        o.secrets = Arc::new(crate::extstore::resolver_from(&get, None)?);
        if let Some(v) = get("PROBEWARD_PROBE_BUFFER_MAX_MB") {
            let mb = v
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=1_048_576).contains(n))
                .ok_or("PROBEWARD_PROBE_BUFFER_MAX_MB must be a whole number from 1 to 1048576")?;
            o.buffer_cap_bytes = mb << 20;
        }
        match get("PROBEWARD_PROBE_AUTO_UPDATE").as_deref() {
            None | Some("true") => {}
            Some("false") => o.exe = None,
            Some(other) => {
                return Err(format!(
                    "PROBEWARD_PROBE_AUTO_UPDATE must be true or false, not {other:?}"
                ));
            }
        }
        Ok(o)
    }
}

/// Why [`run`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentExit {
    /// Asked to stop.
    Stopped,
    /// A new binary is in place at `exe`; the caller restarts into it.
    Updated { exe: PathBuf, version: String },
}

/// A credential held in memory only, wiped when dropped.
struct Held(Credential);

impl Drop for Held {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

struct Inner {
    sensors: HashMap<SensorId, AssignedSensor>,
    assignment_revision: i64,
    concurrency: u32,
    credentials: HashMap<CredentialId, Arc<Held>>,
    /// Credentials this probe reads from the external store itself.
    references: HashMap<CredentialId, Arc<CredentialReference>>,
    buffer: Buffer,
    offset_ms: i64,
    session: Option<mpsc::UnboundedSender<Message>>,
    running: HashMap<SensorId, (Option<PollId>, AbortHandle)>,
    states: HashMap<SensorId, Value>,
    states_dirty: bool,
    built: HashMap<(String, String), Arc<dyn Sensor>>,
    /// Sent live in this session and not acknowledged yet.
    live_inflight: HashSet<u64>,
    /// Sent in a replay batch and not acknowledged yet.
    replay_inflight: HashSet<u64>,
    skipped: u64,
    next_due: HashMap<SensorId, Timestamp>,
}

struct Shared {
    opts: AgentOptions,
    clock: Arc<dyn Clock>,
    factory: Arc<dyn SensorFactory>,
    clients: Clients,
    state: StateDir,
    inner: Mutex<Inner>,
    permits: Mutex<Arc<Semaphore>>,
    /// The scheduler's wake-up: the session or the assignment changed.
    wake: Notify,
    /// Something was acknowledged, or new samples need replaying.
    acked: Notify,
    /// Samples sent in replay batches since start, for the optional telemetry export.
    replayed: std::sync::atomic::AtomicU64,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn core_now(&self) -> Timestamp {
        let off = self.lock().offset_ms;
        self.clock.now() + TimeDelta::milliseconds(off)
    }

    fn to_local(&self, core: Timestamp) -> Timestamp {
        let off = self.lock().offset_ms;
        core - TimeDelta::milliseconds(off)
    }

    /// Learn the offset from a core timestamp just received.
    fn observe_core_time(&self, core: Timestamp) {
        let local = self.clock.now();
        let off = (core - local).num_milliseconds();
        let changed = {
            let mut g = self.lock();
            let changed = (g.offset_ms - off).abs() > 50;
            g.offset_ms = off;
            changed
        };
        if changed {
            if off.abs() > 2000 {
                tracing::warn!(
                    offset_ms = off,
                    "this probe's clock differs from the core's; samples are stamped in core time"
                );
            }
            if let Err(e) = self.state.save_clock(&ClockState { offset_ms: off }) {
                tracing::warn!(error = %e, "cannot save the clock offset");
            }
        }
    }

    fn send(&self, m: &ProbeMessage) -> bool {
        let Ok(text) = serde_json::to_string(m) else {
            return false;
        };
        match &self.lock().session {
            Some(tx) => tx.send(Message::text(text)).is_ok(),
            None => false,
        }
    }

    fn report(&self) -> (BufferReport, i64, u64) {
        let g = self.lock();
        (g.buffer.report(), -g.offset_ms, g.skipped)
    }

    fn install_assignment(&self, a: Assignment) {
        if let Err(e) = self.state.save_assignment(&a) {
            tracing::warn!(error = %e, "cannot save the assignment");
        }
        let per_day: u64 = a
            .sensors
            .iter()
            .map(|s| 86_400_000 / s.interval_ms.max(1000))
            .sum();
        let mut g = self.lock();
        g.sensors = by_id(&a);
        g.assignment_revision = a.revision;
        g.credentials = a
            .credentials
            .into_iter()
            .map(|c| (c.id, Arc::new(Held(c.credential))))
            .collect();
        g.references = a
            .references
            .into_iter()
            .map(|r| (r.id, Arc::new(r.reference)))
            .collect();
        g.built.clear();
        let keep: HashSet<SensorId> = g.sensors.keys().copied().collect();
        g.states.retain(|k, _| keep.contains(k));
        g.next_due.retain(|k, _| keep.contains(k));
        g.buffer.plan_for(per_day);
        if a.concurrency != g.concurrency {
            g.concurrency = a.concurrency;
            if let Ok(mut p) = self.permits.lock() {
                *p = Arc::new(Semaphore::new(a.concurrency.max(1) as usize));
            }
        }
        drop(g);
        self.wake.notify_waiters();
    }

    fn forget_credentials(&self) {
        self.lock().credentials.clear();
    }

    fn sensor_for(&self, s: &AssignedSensor) -> Result<Arc<dyn Sensor>, String> {
        let key = (s.kind.clone(), s.params.to_string());
        if let Some(b) = self.lock().built.get(&key) {
            return Ok(b.clone());
        }
        let b = self.factory.build(&s.kind, &s.params)?;
        self.lock().built.insert(key, b.clone());
        Ok(b)
    }

    /// [`Self::execute`] under a span and with its duration counted, when telemetry is on.
    async fn observed(
        &self,
        s: &AssignedSensor,
        deadline: Option<Timestamp>,
    ) -> Option<(Timestamp, Timestamp, PollOutcome)> {
        use tracing::Instrument;
        if !crate::telemetry::active() {
            return self.execute(s, deadline).await;
        }
        let span = crate::otel_span!(
            "poll",
            probeward.sensor.id = %s.id,
            probeward.sensor.kind = %s.kind,
            probeward.poll.outcome = tracing::field::Empty,
            otel.error = tracing::field::Empty,
        );
        let r = self.execute(s, deadline).instrument(span.clone()).await;
        if let Some((started, finished, outcome)) = &r {
            let label = crate::telemetry::outcome_label(outcome);
            span.record("probeward.poll.outcome", label);
            if !outcome.is_ok() {
                span.record("otel.error", label);
            }
            let took = (*finished - *started).to_std().unwrap_or_default();
            crate::telemetry::poll_finished(&s.kind, label, took.as_secs_f64());
        }
        r
    }

    /// Poll one sensor. `None` when it cannot be polled at all right now: it needs a
    /// credential and this probe restarted without the core, so it has none in memory.
    async fn execute(
        &self,
        s: &AssignedSensor,
        deadline: Option<Timestamp>,
    ) -> Option<(Timestamp, Timestamp, PollOutcome)> {
        let started = millis(self.core_now());
        let timeout_ms = s.timeout_ms.max(100) as i64;
        let deadline = deadline.unwrap_or(started + TimeDelta::milliseconds(timeout_ms));
        // Finish a little before the core's deadline so the result is there in time.
        let margin = TimeDelta::milliseconds((timeout_ms / 10).min(500));
        let local_deadline = self.to_local(deadline - margin);
        let done = |o: PollOutcome| Some((started, millis(self.core_now()), o));
        let sensor = match self.sensor_for(s) {
            Ok(x) => x,
            Err(m) => return done(PollOutcome::failed(FailureKind::Config, m)),
        };
        let choice = credential_choice(
            self.factory.requirement(&s.kind),
            CredentialSlots {
                snmp: s.snmp_credential,
                ssh: s.ssh_credential,
                windows: s.windows_credential,
                radius: s.radius_credential,
                vsphere: s.vsphere_credential,
                tls_client: s.tls_client_credential,
                aws: s.aws_credential,
                kubernetes: s.kubernetes_credential,
                secret: s.secret_credential,
                login: s.login_credential,
            },
        );
        let (want, kinds, label) = (choice.want, choice.kinds, choice.label);
        let mut credential = None;
        if choice.needed {
            let Some(id) = want else {
                return done(no_credential(label));
            };
            let (held, reference, connected) = {
                let g = self.lock();
                (
                    g.credentials.get(&id).cloned(),
                    g.references.get(&id).cloned(),
                    g.session.is_some(),
                )
            };
            let held = match (held, reference) {
                (Some(h), _) => Some(h),
                (None, Some(r)) => match self.opts.secrets.resolve(&r, self.clock.now()).await {
                    Ok(res) => Some(Arc::new(Held(res.credential))),
                    Err(e) => {
                        return done(PollOutcome::failed(
                            FailureKind::CredentialUnavailable,
                            format!("the credential cannot be read from its external store: {e}"),
                        ));
                    }
                },
                (None, None) => None,
            };
            let Some(held) = held else {
                if connected {
                    return done(PollOutcome::failed(
                        FailureKind::Internal,
                        "the core did not send this sensor's credential to the probe",
                    ));
                }
                return None;
            };
            if !kinds.contains(&held.0.kind()) {
                return done(wrong_credential(label, held.0.kind()));
            }
            credential = Some(held.0.clone());
        }
        let previous = self.lock().states.get(&s.id).cloned();
        let timeout = (deadline - margin - started)
            .to_std()
            .unwrap_or(Duration::ZERO)
            .max(Duration::from_millis(100));
        let mut ctx = PollContext {
            target: PollTarget {
                address: s.address,
                hostname: s.hostname.clone(),
            },
            credential,
            timeout,
            now: started,
            clients: self.clients.for_windows(s.windows_transport),
        };
        let out = tokio::select! {
            out = sensor.poll(&ctx, previous.clone()) => Some(out),
            () = self.clock.sleep_until(local_deadline) => None,
        };
        if let Some(c) = ctx.credential.as_mut() {
            wipe(c);
        }
        let outcome = match out {
            Some(out) => {
                if out.state != previous {
                    let mut g = self.lock();
                    match out.state {
                        Some(v) => g.states.insert(s.id, v),
                        None => g.states.remove(&s.id),
                    };
                    g.states_dirty = true;
                }
                out.outcome
            }
            None => PollOutcome::failed(
                FailureKind::Timeout,
                format!("no result within {} ms", timeout.as_millis()),
            ),
        };
        done(outcome)
    }

    /// Start a poll in the background: asked for by the core (`poll` set) or scheduled here.
    fn spawn_poll(
        self: &Arc<Self>,
        sensor: SensorId,
        poll: Option<PollId>,
        deadline: Option<Timestamp>,
    ) {
        let Some(spec) = self.lock().sensors.get(&sensor).cloned() else {
            if let Some(p) = poll {
                // The core asked for a sensor this probe was not given: answer, so the core's
                // engine is not left waiting for its deadline.
                let now = millis(self.core_now());
                self.record(
                    sensor,
                    Some(p),
                    now,
                    now,
                    PollOutcome::failed(
                        FailureKind::Config,
                        "the sensor is not in this probe's assignment yet",
                    ),
                );
            }
            return;
        };
        let me = self.clone();
        let permits = self
            .permits
            .lock()
            .map(|p| p.clone())
            .unwrap_or_else(|e| e.into_inner().clone());
        let mut g = self.lock();
        let handle = tokio::spawn(async move {
            let Ok(_permit) = permits.acquire_owned().await else {
                return;
            };
            let r = me.observed(&spec, deadline).await;
            let mut g = me.lock();
            if g.running.get(&sensor).is_some_and(|(p, _)| *p == poll) {
                g.running.remove(&sensor);
            }
            match r {
                Some((started, finished, outcome)) => {
                    drop(g);
                    me.record(sensor, poll, started, finished, outcome);
                }
                None => g.skipped += 1,
            }
        });
        if let Some((_, old)) = g.running.insert(sensor, (poll, handle.abort_handle())) {
            old.abort();
        }
    }

    /// Buffer a result, and send it at once if it answers a poll of this session.
    fn record(
        &self,
        sensor: SensorId,
        poll: Option<PollId>,
        started: Timestamp,
        finished: Timestamp,
        outcome: PollOutcome,
    ) {
        let sample = Sample {
            seq: 0,
            id: uuid::Uuid::now_v7(),
            sensor,
            poll,
            started,
            finished: finished.max(started),
            outcome,
        };
        let mut g = self.lock();
        let seq = match g.buffer.append(sample.clone()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "cannot write to the probe buffer; the sample is lost");
                return;
            }
        };
        let live = poll.is_some() && g.session.is_some();
        if live {
            g.live_inflight.insert(seq);
        }
        let tx = g.session.clone();
        drop(g);
        if live && let Some(tx) = tx {
            let msg = ProbeMessage::Result {
                sample: Sample { seq, ..sample },
            };
            if let Ok(t) = serde_json::to_string(&msg) {
                let _ = tx.send(Message::text(t));
            }
        } else {
            self.acked.notify_waiters();
        }
    }

    fn cancel(&self, sensor: SensorId, poll: PollId) {
        let mut g = self.lock();
        if g.running
            .get(&sensor)
            .is_some_and(|(p, _)| *p == Some(poll))
            && let Some((_, h)) = g.running.remove(&sensor)
        {
            h.abort();
        }
    }

    fn ack(&self, ranges: &[SeqRange]) {
        let mut g = self.lock();
        if let Err(e) = g.buffer.ack(ranges) {
            tracing::warn!(error = %e, "cannot update the probe buffer");
        }
        for r in ranges {
            for s in r.from..=r.to.min(r.from.saturating_add(1_000_000)) {
                g.live_inflight.remove(&s);
                g.replay_inflight.remove(&s);
            }
        }
        drop(g);
        self.acked.notify_waiters();
    }

    fn flush(&self) {
        let mut g = self.lock();
        g.buffer.sync_now();
        if g.states_dirty {
            g.states_dirty = false;
            let states = g.states.clone();
            drop(g);
            if let Err(e) = self.state.save_sensor_states(&states) {
                tracing::warn!(error = %e, "cannot save sensor state");
            }
        }
    }
}

/// The update is in place: record it for the next session and restart into it.
fn installed(s: &Shared, offer: UpdateOffer, exe: PathBuf) -> SessionEnd {
    let rec = UpdateRecord {
        from: s.opts.version.clone(),
        to: offer.version.clone(),
        ok: true,
        message: format!("updated from {} to {}", s.opts.version, offer.version),
        reported: false,
        starts: 0,
    };
    let _ = s.state.save_update_record(&rec);
    tracing::info!(to = %offer.version, "update installed; restarting into it");
    SessionEnd::Updated {
        exe,
        version: offer.version,
    }
}

/// Count a start of a freshly updated binary, and roll back to the previous one when it has
/// started too often without reaching the core. On Windows the service manager restarts a
/// crashed probe, so a new version that fails after its self-check would otherwise loop for
/// ever; the previous binary is the one that worked.
fn too_many_starts(opts: &AgentOptions, state: &StateDir) -> Option<AgentExit> {
    let exe = opts.exe.as_ref()?;
    let mut rec = state.update_record().ok()??;
    if rec.reported || !rec.ok || rec.to != opts.version {
        return None;
    }
    rec.starts += 1;
    if rec.starts <= super::update::MAX_STARTS_BEFORE_ROLLBACK {
        let _ = state.save_update_record(&rec);
        return None;
    }
    let previous = super::update::previous_path(exe);
    if !previous.exists() {
        let _ = state.save_update_record(&rec);
        return None;
    }
    tracing::error!(
        version = %rec.to,
        starts = rec.starts,
        "the updated binary has started {} times without reaching the core; putting {} back",
        rec.starts,
        rec.from
    );
    match super::update::roll_back(exe) {
        Ok(()) => {
            rec.ok = false;
            rec.message = format!(
                "version {} started {} times without reaching the core; rolled back to {}",
                rec.to, rec.starts, rec.from
            );
            let _ = state.save_update_record(&rec);
            Some(AgentExit::Updated {
                exe: exe.clone(),
                version: rec.from.clone(),
            })
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot roll back");
            let _ = state.save_update_record(&rec);
            None
        }
    }
}

/// Run the probe until `stop` turns true or a self-update is ready.
pub async fn run(
    opts: AgentOptions,
    clock: Arc<dyn Clock>,
    factory: Arc<dyn SensorFactory>,
    clients: Clients,
    mut stop: watch::Receiver<bool>,
) -> Result<AgentExit, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state = StateDir::open(&opts.state_dir)?;
    if let Some(exit) = too_many_starts(&opts, &state) {
        return Ok(exit);
    }
    let identity = match state.identity()? {
        Some(i) => {
            if opts.pairing_token.is_some() || state.pairing_token_file().exists() {
                tracing::info!(
                    probe = %i.probe_id,
                    "already paired; the pairing token is not needed (remove identity.json from the state directory to pair again)"
                );
            }
            i
        }
        None => {
            let from_file = state.pairing_token()?.map(|t| t.to_string());
            let Some(token) = opts.pairing_token.clone().or(from_file) else {
                return Err(format!(
                    "this probe is not paired yet: give it a pairing token from the core (state directory {})",
                    opts.state_dir.display()
                ));
            };
            let mut wait = Duration::from_millis(500);
            loop {
                match pair(&opts, &state, &clock, &token).await {
                    Ok(i) => break i,
                    Err(PairError::Refused(r)) => return Err(format!("pairing refused: {r}")),
                    Err(PairError::Network(e)) => {
                        tracing::warn!(error = %e, "cannot reach the core to pair; retrying");
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = stop.wait_for(|s| *s) => return Ok(AgentExit::Stopped),
                }
                wait = (wait * 2).min(opts.backoff_max);
            }
        }
    };
    let assignment = state.assignment()?;
    let clock_state = state.clock()?;
    let buffer = Buffer::open(&state.buffer_dir(), opts.buffer_cap_bytes)?;
    let concurrency = assignment.as_ref().map_or(32, |a| a.concurrency.max(1));
    let shared = Arc::new(Shared {
        clock,
        factory,
        clients,
        inner: Mutex::new(Inner {
            sensors: assignment.as_ref().map(by_id).unwrap_or_default(),
            assignment_revision: assignment.as_ref().map_or(-1, |a| a.revision),
            concurrency,
            credentials: HashMap::new(),
            references: assignment
                .as_ref()
                .map(|a| {
                    a.references
                        .iter()
                        .map(|r| (r.id, Arc::new(r.reference.clone())))
                        .collect()
                })
                .unwrap_or_default(),
            buffer,
            offset_ms: clock_state.offset_ms,
            session: None,
            running: HashMap::new(),
            states: state.sensor_states()?,
            states_dirty: false,
            built: HashMap::new(),
            live_inflight: HashSet::new(),
            replay_inflight: HashSet::new(),
            skipped: 0,
            next_due: HashMap::new(),
        }),
        permits: Mutex::new(Arc::new(Semaphore::new(concurrency as usize))),
        wake: Notify::new(),
        acked: Notify::new(),
        replayed: std::sync::atomic::AtomicU64::new(0),
        state,
        opts,
    });
    crate::telemetry::set_resource_attribute("probeward.probe.id", &identity.probe_id.to_string());
    crate::telemetry::add_source(Arc::new(ProbeSource(Arc::downgrade(&shared))));
    tracing::info!(
        probe = %identity.probe_id,
        name = %identity.probe_name,
        core = %shared.opts.core,
        version = %shared.opts.version,
        "probe started"
    );
    let scheduler = tokio::spawn(schedule(shared.clone()));
    let flusher = tokio::spawn({
        let s = shared.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                s.flush();
            }
        }
    });
    let mut wait = Duration::from_millis(250);
    let mut failed_updates: HashSet<String> = HashSet::new();
    // A version that was rolled back is not tried again by this binary; a newer one may be.
    if let Ok(Some(rec)) = shared.state.update_record()
        && !rec.ok
    {
        failed_updates.insert(rec.to);
    }
    let exit = loop {
        if *stop.borrow() {
            break AgentExit::Stopped;
        }
        let end = session(&shared, &identity, &mut stop, &mut failed_updates).await;
        let pause = match end {
            SessionEnd::Stopped => break AgentExit::Stopped,
            SessionEnd::Updated { exe, version } => break AgentExit::Updated { exe, version },
            SessionEnd::Refused(RefusalCode::Revoked, reason) => {
                tracing::error!(%reason, "the core refused this probe: its certificate was revoked. Pair it again with a new token (see docs/probes.md)");
                shared.forget_credentials();
                shared.opts.refused_backoff
            }
            SessionEnd::Refused(code, reason) => {
                tracing::error!(?code, %reason, "the core refused this probe");
                shared.opts.refused_backoff
            }
            SessionEnd::Dropped(why) => {
                tracing::warn!(reason = %why, "the session with the core ended; polling on and buffering");
                wait = Duration::from_millis(500);
                Duration::from_millis(250)
            }
            SessionEnd::Lost(why) => {
                tracing::warn!(reason = %why, "no session with the core; polling on and buffering");
                let w = wait;
                wait = (wait * 2).min(shared.opts.backoff_max);
                w
            }
        };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = stop.wait_for(|s| *s) => break AgentExit::Stopped,
        }
    };
    scheduler.abort();
    flusher.abort();
    {
        let mut g = shared.lock();
        for (_, (_, h)) in g.running.drain() {
            h.abort();
        }
    }
    shared.flush();
    Ok(exit)
}

/// Poll on the core's grid while there is no session.
async fn schedule(s: Arc<Shared>) {
    loop {
        let notified = s.wake.notified();
        let due = {
            let mut guard = s.lock();
            let g = &mut *guard;
            if g.session.is_some() {
                g.next_due.clear();
                None
            } else {
                let now = s.clock.now() + TimeDelta::milliseconds(g.offset_ms);
                let ids: Vec<SensorId> = g.sensors.keys().copied().collect();
                let mut earliest: Option<Timestamp> = None;
                for id in ids {
                    let Some(spec) = g.sensors.get(&id) else {
                        continue;
                    };
                    if spec.paused {
                        g.next_due.remove(&id);
                        continue;
                    }
                    let next = *g.next_due.entry(id).or_insert_with(|| next_slot(spec, now));
                    earliest = Some(earliest.map_or(next, |e: Timestamp| e.min(next)));
                }
                earliest
            }
        };
        match due {
            None => notified.await,
            Some(at) => {
                tokio::select! {
                    () = s.clock.sleep_until(s.to_local(at)) => {}
                    () = notified => continue,
                }
                let now = s.core_now();
                let start: Vec<SensorId> = {
                    let mut g = s.lock();
                    if g.session.is_some() {
                        continue;
                    }
                    let mut start = Vec::new();
                    let due: Vec<(SensorId, Timestamp)> = g
                        .next_due
                        .iter()
                        .filter(|(_, t)| **t <= now)
                        .map(|(k, t)| (*k, *t))
                        .collect();
                    for (id, _) in due {
                        let Some(spec) = g.sensors.get(&id).cloned() else {
                            continue;
                        };
                        g.next_due.insert(id, next_slot(&spec, now));
                        // A poll still running covers its slot, as on the core.
                        if !g.running.contains_key(&id) {
                            start.push(id);
                        }
                    }
                    start
                };
                for id in start {
                    s.spawn_poll(id, None, None);
                }
            }
        }
    }
}

/// The first slot of the sensor's grid strictly after `now` that is not inside one of its
/// halted spans: outside its monitoring schedule or in a window that stops polling, the core
/// would not poll it either.
fn next_slot(s: &AssignedSensor, now: Timestamp) -> Timestamp {
    let mut slot = grid_slot_after(s, now);
    for span in &s.halted {
        if slot >= span.until {
            continue;
        }
        if slot < span.from {
            break;
        }
        // The first slot at or after the end of the span.
        slot = grid_slot_after(s, span.until - TimeDelta::milliseconds(1));
    }
    slot
}

fn grid_slot_after(s: &AssignedSensor, now: Timestamp) -> Timestamp {
    let interval = s.interval_ms.max(1000) as i64;
    let offset = (s.offset_ms as i64) % interval;
    let t = now.timestamp_millis();
    let k = (t - offset).div_euclid(interval) + 1;
    chrono::DateTime::from_timestamp_millis(k * interval + offset).unwrap_or(now)
}

enum PairError {
    Refused(String),
    Network(String),
}

fn host_port(core: &str) -> &str {
    let c = core
        .strip_prefix("wss://")
        .or_else(|| core.strip_prefix("https://"))
        .unwrap_or(core);
    c.trim_end_matches('/')
}

async fn dial(
    core: &str,
    config: Arc<rustls::ClientConfig>,
    path: &str,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>, String>
{
    let addr = host_port(core);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let name = core_server_name()?;
    let tls = tokio::time::timeout(
        Duration::from_secs(10),
        TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .map_err(|_| "the TLS handshake timed out".to_owned())?
    .map_err(|e| format!("TLS: {e}"))?;
    let url = format!("wss://{}{path}", super::pki::CORE_NAME);
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async(url, tls),
    )
    .await
    .map_err(|_| "the WebSocket handshake timed out".to_owned())?
    .map_err(|e| format!("WebSocket: {e}"))?;
    Ok(ws)
}

async fn pair(
    opts: &AgentOptions,
    state: &StateDir,
    clock: &Arc<dyn Clock>,
    token: &str,
) -> Result<Identity, PairError> {
    let parsed = super::pki::PairingToken::parse(token).map_err(PairError::Refused)?;
    let verifier = Arc::new(PinnedCaVerifier::new(parsed.pin.clone()));
    let config = pairing_client_config(verifier.clone()).map_err(PairError::Refused)?;
    let mut ws = dial(&opts.core, config, PAIR_PATH)
        .await
        .map_err(PairError::Network)?;
    let (key, csr) = probe_key_and_csr().map_err(PairError::Refused)?;
    let req = PairRequest {
        token: token.trim().to_owned(),
        csr: B64.encode(&csr),
        version: opts.version.clone(),
        target: this_target().to_owned(),
    };
    let text =
        Zeroizing::new(serde_json::to_string(&req).map_err(|e| PairError::Refused(e.to_string()))?);
    ws.send(Message::text(text.as_str()))
        .await
        .map_err(|e| PairError::Network(e.to_string()))?;
    let reply = tokio::time::timeout(Duration::from_secs(30), ws.next())
        .await
        .map_err(|_| PairError::Network("no answer to the pairing request".into()))?;
    let Some(Ok(Message::Text(t))) = reply else {
        return Err(PairError::Network(
            "the core closed the pairing connection".into(),
        ));
    };
    let _ = ws.close(None).await;
    match serde_json::from_str::<PairResponse>(&t)
        .map_err(|e| PairError::Network(format!("unreadable pairing answer: {e}")))?
    {
        PairResponse::Refused { reason } => Err(PairError::Refused(reason)),
        PairResponse::Paired {
            probe_id,
            probe_name,
            certificate,
            ca,
            now,
        } => {
            let ca_der = B64
                .decode(ca.as_bytes())
                .map_err(|_| PairError::Refused("bad CA in the pairing answer".into()))?;
            // The CA sent in the answer must be the one the TLS handshake was pinned to.
            let seen = verifier.seen_ca.lock().ok().and_then(|g| g.clone());
            if seen.as_ref().map(|c| c.as_ref()) != Some(ca_der.as_slice()) || !parsed.pins(&ca_der)
            {
                return Err(PairError::Refused(
                    "the core's CA does not match the pairing token".into(),
                ));
            }
            let identity = Identity {
                probe_id,
                probe_name,
                certificate,
                key: B64.encode(&key),
                ca,
            };
            state.save_identity(&identity).map_err(PairError::Refused)?;
            // The token is spent; one left on disk would only be a secret lying around.
            match std::fs::remove_file(state.pairing_token_file()) {
                Ok(()) => tracing::info!("removed the installer's pairing token file"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(error = %e, "cannot remove the pairing token file"),
            }
            let off = (now - clock.now()).num_milliseconds();
            let _ = state.save_clock(&ClockState { offset_ms: off });
            tracing::info!(probe = %probe_id, "paired with the core");
            Ok(identity)
        }
    }
}

enum SessionEnd {
    Stopped,
    Updated {
        exe: PathBuf,
        version: String,
    },
    Refused(RefusalCode, String),
    /// No session could be established.
    Lost(String),
    /// An established session ended.
    Dropped(String),
}

fn session_config(identity: &Identity) -> Result<Arc<rustls::ClientConfig>, String> {
    let ca = B64
        .decode(identity.ca.as_bytes())
        .map_err(|_| "identity.json: bad CA".to_owned())?;
    let cert = B64
        .decode(identity.certificate.as_bytes())
        .map_err(|_| "identity.json: bad certificate".to_owned())?;
    let key = B64
        .decode(identity.key.as_bytes())
        .map_err(|_| "identity.json: bad key".to_owned())?;
    session_client_config(
        &CertificateDer::from(ca),
        CertificateDer::from(cert),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )
}

async fn session(
    s: &Arc<Shared>,
    identity: &Identity,
    stop: &mut watch::Receiver<bool>,
    failed_updates: &mut HashSet<String>,
) -> SessionEnd {
    let config = match session_config(identity) {
        Ok(c) => c,
        Err(e) => return SessionEnd::Refused(RefusalCode::Unknown, e),
    };
    // A stop must not wait for a connection attempt that may take until its timeout (seen as
    // a five-second service stop while the core was unreachable); nothing has started yet, so
    // abandoning the attempt loses nothing.
    let dialled = tokio::select! {
        r = dial(&s.opts.core, config, SESSION_PATH) => r,
        _ = stop.wait_for(|s| *s) => return SessionEnd::Stopped,
    };
    let ws = match dialled {
        Ok(ws) => ws,
        Err(e) if e.contains("CertificateRevoked") || e.contains("certificate revoked") => {
            return SessionEnd::Refused(
                RefusalCode::Revoked,
                "the core rejected this probe's certificate".into(),
            );
        }
        Err(e) => return SessionEnd::Lost(e),
    };
    let (mut sink, mut stream) = ws.split();
    let (buffer, _, _) = s.report();
    let hello = ProbeMessage::Hello {
        min_protocol: s.opts.protocol.0,
        max_protocol: s.opts.protocol.1,
        version: s.opts.version.clone(),
        target: this_target().to_owned(),
        buffer,
        now: s.clock.now(),
        features: if s.opts.secrets.configured() {
            vec![super::protocol::FEATURE_EXTERNAL_CREDENTIALS.to_owned()]
        } else {
            Vec::new()
        },
    };
    let Ok(text) = serde_json::to_string(&hello) else {
        return SessionEnd::Lost("cannot encode hello".into());
    };
    if let Err(e) = sink.send(Message::text(text)).await {
        return SessionEnd::Lost(e.to_string());
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let close = matches!(m, Message::Close(_));
            if sink.send(m).await.is_err() || close {
                break;
            }
        }
        let _ = sink.close().await;
    });
    let mut welcomed = false;
    let mut download: Option<Download> = None;
    // Installing copies and test-runs a large file: done aside, so polls keep being answered.
    type Installed = (UpdateOffer, PathBuf, Result<(), String>);
    let mut installing: Option<tokio::task::JoinHandle<Installed>> = None;
    let mut replayer: Option<tokio::task::JoinHandle<()>> = None;
    let mut status: Option<tokio::task::JoinHandle<()>> = None;
    let end = loop {
        let idle = if welcomed {
            s.opts.idle_timeout
        } else {
            Duration::from_secs(15)
        };
        let msg = tokio::select! {
            m = tokio::time::timeout(idle, stream.next()) => m,
            _ = stop.wait_for(|x| *x) => break SessionEnd::Stopped,
            r = async {
                match installing.as_mut() {
                    Some(h) => h.await,
                    None => std::future::pending().await,
                }
            } => {
                installing = None;
                let (offer, exe, result) = match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::error!(error = %e, "the update task failed");
                        continue;
                    }
                };
                match result {
                    Ok(()) => break installed(s, offer, exe),
                    Err(e) => update_failed(&tx, &offer, &e, failed_updates),
                }
                continue;
            }
        };
        let msg = match msg {
            Err(_) => break SessionEnd::Lost("the core went silent".into()),
            Ok(None) => break SessionEnd::Lost("the core closed the connection".into()),
            Ok(Some(Err(e))) => break SessionEnd::Lost(e.to_string()),
            Ok(Some(Ok(m))) => m,
        };
        let text = match msg {
            Message::Text(t) => t,
            Message::Binary(b) => {
                if let Some(d) = download.as_mut()
                    && let Err(e) = d.chunk(&b)
                {
                    let offer = d.offer.clone();
                    download = None;
                    update_failed(&tx, &offer, &e, failed_updates);
                }
                continue;
            }
            Message::Close(_) => break SessionEnd::Lost("the core closed the session".into()),
            _ => continue,
        };
        let m: CoreMessage = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "unreadable message from the core; ignored");
                continue;
            }
        };
        match m {
            CoreMessage::Welcome {
                protocol,
                core_version,
                now,
                ..
            } => {
                s.observe_core_time(now);
                welcomed = true;
                {
                    let mut g = s.lock();
                    g.session = Some(tx.clone());
                    g.live_inflight.clear();
                    g.replay_inflight.clear();
                }
                s.wake.notify_waiters();
                tracing::info!(protocol, %core_version, "session with the core established");
                report_update(s, &tx);
                replayer = Some(tokio::spawn(replay(s.clone())));
                status = Some(tokio::spawn(status_loop(s.clone())));
            }
            CoreMessage::Refused {
                code,
                reason,
                update,
            } => {
                if let Some(offer) = update
                    && start_update(s, &tx, offer, failed_updates, &mut download)
                {
                    // Stay connected for the download, then the core closes.
                    continue;
                }
                break SessionEnd::Refused(code, reason);
            }
            CoreMessage::Assignment(a) => {
                tracing::info!(
                    revision = a.revision,
                    sensors = a.sensors.len(),
                    "assignment received"
                );
                s.install_assignment(a);
            }
            CoreMessage::Poll {
                poll,
                sensor,
                deadline,
                ..
            } => s.spawn_poll(sensor, Some(poll), Some(deadline)),
            CoreMessage::Cancel { sensor, poll } => s.cancel(sensor, poll),
            CoreMessage::Ack { seqs } => s.ack(&seqs),
            CoreMessage::Ping { nonce, now } => {
                s.observe_core_time(now);
                let pong = ProbeMessage::Pong {
                    nonce,
                    now: s.clock.now(),
                };
                if let Ok(t) = serde_json::to_string(&pong) {
                    let _ = tx.send(Message::text(t));
                }
            }
            CoreMessage::Update(offer) => {
                start_update(s, &tx, offer, failed_updates, &mut download);
            }
            CoreMessage::UpdateEnd { version } => {
                let Some(d) = download.take() else {
                    continue;
                };
                if d.offer.version != version {
                    continue;
                }
                let Some(exe) = s.opts.exe.clone() else {
                    continue;
                };
                if installing.is_some() {
                    continue;
                }
                let offer = d.offer.clone();
                installing = Some(tokio::spawn(async move {
                    let r = d.install(&exe).await;
                    (offer, exe, r)
                }));
            }
        }
    };
    // An install under way when the session ends is finished, not torn halfway: if it swapped
    // the binary, the probe must restart into it.
    let end = match (installing, end) {
        (
            Some(h),
            end @ (SessionEnd::Lost(_) | SessionEnd::Dropped(_) | SessionEnd::Refused(..)),
        ) => match h.await {
            Ok((offer, exe, Ok(()))) => installed(s, offer, exe),
            Ok((offer, _, Err(e))) => {
                update_failed(&tx, &offer, &e, failed_updates);
                end
            }
            Err(_) => end,
        },
        (Some(h), end) => {
            let _ = h.await;
            end
        }
        (None, end) => end,
    };
    {
        let mut g = s.lock();
        g.session = None;
        g.live_inflight.clear();
        g.replay_inflight.clear();
    }
    s.wake.notify_waiters();
    if let Some(r) = replayer {
        r.abort();
    }
    if let Some(r) = status {
        r.abort();
    }
    let _ = tx.send(Message::Close(None));
    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    match end {
        SessionEnd::Lost(why) if welcomed => SessionEnd::Dropped(why),
        end => end,
    }
}

fn start_update(
    s: &Arc<Shared>,
    tx: &mpsc::UnboundedSender<Message>,
    offer: UpdateOffer,
    failed: &HashSet<String>,
    download: &mut Option<Download>,
) -> bool {
    let Some(exe) = s.opts.exe.as_ref() else {
        return false;
    };
    if !newer(&offer.version, &s.opts.version) || failed.contains(&offer.version) {
        return false;
    }
    match Download::start(exe, offer.clone()) {
        Ok(d) => {
            *download = Some(d);
            tracing::info!(version = %offer.version, size = offer.size, "downloading an update from the core");
            let m = ProbeMessage::UpdateFetch {
                version: offer.version,
            };
            if let Ok(t) = serde_json::to_string(&m) {
                let _ = tx.send(Message::text(t));
            }
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot start the update");
            false
        }
    }
}

fn update_failed(
    tx: &mpsc::UnboundedSender<Message>,
    offer: &UpdateOffer,
    e: &str,
    failed: &mut HashSet<String>,
) {
    tracing::error!(version = %offer.version, error = %e, "the update failed; the running version stays");
    failed.insert(offer.version.clone());
    let m = ProbeMessage::UpdateResult {
        version: offer.version.clone(),
        ok: false,
        message: e.to_owned(),
    };
    if let Ok(t) = serde_json::to_string(&m) {
        let _ = tx.send(Message::text(t));
    }
}

/// Tell the core how the last self-update went, once.
fn report_update(s: &Arc<Shared>, tx: &mpsc::UnboundedSender<Message>) {
    let Ok(Some(mut rec)) = s.state.update_record() else {
        return;
    };
    if rec.reported {
        return;
    }
    // Running the version we updated to means the restart worked.
    let ok = rec.ok && rec.to == s.opts.version;
    let message = if ok || !rec.ok {
        rec.message.clone()
    } else {
        format!(
            "the update to {} did not take effect; running {}",
            rec.to, s.opts.version
        )
    };
    let m = ProbeMessage::UpdateResult {
        version: rec.to.clone(),
        ok,
        message,
    };
    if let Ok(t) = serde_json::to_string(&m) {
        let _ = tx.send(Message::text(t));
    }
    rec.reported = true;
    let _ = s.state.save_update_record(&rec);
}

/// Send what is in the buffer, oldest first, a batch at a time, each acknowledged before the
/// next; a batch that is not acknowledged in time is sent again.
async fn replay(s: Arc<Shared>) {
    const BATCH: usize = 200;
    loop {
        let acked = s.acked.notified();
        let batch = {
            let g = s.lock();
            g.buffer.pending(0, BATCH, |seq| {
                g.live_inflight.contains(&seq) || g.replay_inflight.contains(&seq)
            })
        };
        let batch = match batch {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(error = %e, "cannot read the probe buffer");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if batch.is_empty() {
            tokio::select! {
                () = acked => {}
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        }
        let seqs: Vec<u64> = batch.iter().map(|x| x.seq).collect();
        s.replayed
            .fetch_add(seqs.len() as u64, std::sync::atomic::Ordering::Relaxed);
        s.lock().replay_inflight.extend(seqs.iter().copied());
        if !s.send(&ProbeMessage::Replay { samples: batch }) {
            return;
        }
        let deadline = tokio::time::Instant::now() + s.opts.ack_timeout;
        loop {
            let acked = s.acked.notified();
            let done = {
                let g = s.lock();
                seqs.iter().all(|q| g.buffer.is_acked(*q))
            };
            if done {
                break;
            }
            if tokio::time::timeout_at(deadline, acked).await.is_err() {
                let mut g = s.lock();
                for q in &seqs {
                    g.replay_inflight.remove(q);
                }
                break;
            }
        }
    }
}

async fn status_loop(s: Arc<Shared>) {
    loop {
        let (buffer, clock_offset_ms, skipped_polls) = s.report();
        if !s.send(&ProbeMessage::Status {
            buffer,
            clock_offset_ms,
            skipped_polls,
        }) {
            return;
        }
        tokio::time::sleep(s.opts.status_every).await;
    }
}

/// The probe's own figures for the optional telemetry export. Holds the agent weakly: telemetry
/// must not keep a stopped agent alive.
struct ProbeSource(std::sync::Weak<Shared>);

#[async_trait::async_trait]
impl crate::telemetry::MetricSource for ProbeSource {
    async fn gather(&self, b: &mut crate::telemetry::metrics::Batch) {
        use crate::telemetry::metrics::Def;
        const SESSION: Def = Def {
            name: "probeward.probe.session.connected",
            unit: "1",
            description: "1 while the probe has a session with the core",
        };
        const SENSORS: Def = Def {
            name: "probeward.probe.sensors",
            unit: "{sensor}",
            description: "Sensors assigned to this probe",
        };
        const BUFFER_SAMPLES: Def = Def {
            name: "probeward.probe.buffer.samples",
            unit: "{sample}",
            description: "Samples buffered on disk that the core has not acknowledged",
        };
        const BUFFER_BYTES: Def = Def {
            name: "probeward.probe.buffer.size",
            unit: "By",
            description: "Size of the on-disk sample buffer",
        };
        const LOST: Def = Def {
            name: "probeward.probe.buffer.lost_samples",
            unit: "{sample}",
            description: "Samples lost because the buffer was full",
        };
        const REPLAYED: Def = Def {
            name: "probeward.probe.replayed_samples",
            unit: "{sample}",
            description: "Samples sent in replay batches",
        };
        const SKIPPED: Def = Def {
            name: "probeward.probe.skipped_polls",
            unit: "{poll}",
            description: "Polls skipped because a credential was missing while the core was away",
        };
        let Some(s) = self.0.upgrade() else {
            return;
        };
        let (report, _, skipped) = s.report();
        let (connected, sensors) = {
            let g = s.lock();
            (g.session.is_some(), g.sensors.len())
        };
        b.gauge(&SESSION, vec![], i64::from(connected));
        b.gauge(&SENSORS, vec![], sensors);
        b.gauge(&BUFFER_SAMPLES, vec![], report.samples);
        b.gauge(&BUFFER_BYTES, vec![], report.bytes);
        b.sum(&LOST, vec![], report.lost);
        b.sum(
            &REPLAYED,
            vec![],
            s.replayed.load(std::sync::atomic::Ordering::Relaxed),
        );
        b.sum(&SKIPPED, vec![], skipped);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::protocol::HaltSpan;

    #[test]
    fn an_update_that_keeps_failing_to_reach_the_core_is_rolled_back() {
        let dir = tempfile::tempdir().expect("dir");
        let exe = dir.path().join("probeward");
        std::fs::write(&exe, b"new").expect("write");
        std::fs::write(super::super::update::previous_path(&exe), b"old").expect("write");
        let state = StateDir::open(&dir.path().join("state")).expect("state");
        let mut opts = AgentOptions::new("core:1".into(), dir.path().join("state"));
        opts.version = "0.2.0".into();
        opts.exe = Some(exe.clone());
        state
            .save_update_record(&UpdateRecord {
                from: "0.1.0".into(),
                to: "0.2.0".into(),
                ok: true,
                message: "updated".into(),
                reported: false,
                starts: 0,
            })
            .expect("save");
        for n in 1..=super::super::update::MAX_STARTS_BEFORE_ROLLBACK {
            assert_eq!(too_many_starts(&opts, &state), None, "start {n}");
        }
        assert_eq!(
            too_many_starts(&opts, &state),
            Some(AgentExit::Updated {
                exe: exe.clone(),
                version: "0.1.0".into()
            })
        );
        assert_eq!(std::fs::read(&exe).expect("read"), b"old");
        let rec = state.update_record().expect("read").expect("some");
        assert!(!rec.ok && rec.message.contains("rolled back"), "{rec:?}");
        // The rolled-back binary, now running 0.1.0, leaves the record alone.
        opts.version = "0.1.0".into();
        assert_eq!(too_many_starts(&opts, &state), None);
    }

    #[test]
    fn a_pairing_token_file_is_read_and_trimmed() {
        let dir = tempfile::tempdir().expect("dir");
        let state = StateDir::open(&dir.path().join("state")).expect("state");
        assert!(state.pairing_token().expect("read").is_none());
        std::fs::write(state.pairing_token_file(), "pw1-token\r\n").expect("write");
        assert_eq!(
            state
                .pairing_token()
                .expect("read")
                .as_deref()
                .map(String::as_str),
            Some("pw1-token")
        );
    }

    fn spec(interval_ms: u64, offset_ms: u64) -> AssignedSensor {
        AssignedSensor {
            id: SensorId(uuid::Uuid::from_u128(1)),
            device: probeward_model::DeviceId(uuid::Uuid::from_u128(2)),
            kind: "ping".into(),
            params: Value::Null,
            address: "192.0.2.1".parse().expect("ip"),
            hostname: None,
            interval_ms,
            timeout_ms: 5000,
            offset_ms,
            paused: false,
            snmp_credential: None,
            ssh_credential: None,
            windows_credential: None,
            radius_credential: None,
            vsphere_credential: None,
            tls_client_credential: None,
            aws_credential: None,
            kubernetes_credential: None,
            secret_credential: None,
            login_credential: None,
            windows_transport: probeward_model::WindowsTransport::Winrm,
            halted: Vec::new(),
        }
    }

    #[test]
    fn offline_slots_follow_the_cores_grid() {
        let t = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).expect("t");
        let s = spec(60_000, 7_000);
        assert_eq!(next_slot(&s, t(0)), t(7_000));
        assert_eq!(next_slot(&s, t(7_000)), t(67_000));
        assert_eq!(next_slot(&s, t(66_999)), t(67_000));
        assert_eq!(next_slot(&s, t(600_000 + 7_001)), t(667_000));
    }

    #[test]
    fn offline_slots_skip_halted_spans() {
        let t = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).expect("t");
        let mut s = spec(60_000, 7_000);
        // Halted from 1:00 to 3:00, and again from exactly 3:07 (a slot) to 4:00.
        s.halted = vec![
            HaltSpan {
                from: t(60_000),
                until: t(180_000),
            },
            HaltSpan {
                from: t(187_000),
                until: t(240_000),
            },
        ];
        assert_eq!(next_slot(&s, t(0)), t(7_000));
        assert_eq!(
            next_slot(&s, t(7_000)),
            t(247_000),
            "1:07 to 3:07 are halted"
        );
        assert_eq!(next_slot(&s, t(120_000)), t(247_000));
        assert_eq!(next_slot(&s, t(247_000)), t(307_000));
        // A span ending exactly on a slot leaves that slot to be polled.
        s.halted = vec![HaltSpan {
            from: t(60_000),
            until: t(127_000),
        }];
        assert_eq!(next_slot(&s, t(7_000)), t(127_000));
    }

    #[test]
    fn the_core_address_may_carry_a_scheme() {
        assert_eq!(host_port("wss://core.example:8443/"), "core.example:8443");
        assert_eq!(host_port("10.0.0.1:8443"), "10.0.0.1:8443");
    }
}
