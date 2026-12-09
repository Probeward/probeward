//! Carries out the engine's `StartPoll` and `CancelPoll` effects.
//!
//! Each poll runs as its own task, at most `concurrency` at a time, and races the engine's
//! deadline on the injected clock. The credential is resolved by inheritance and taken from
//! the vault (cached briefly, dropped on any configuration change, zeroised when the cache
//! lets go of it). Built sensors are cached per kind and parameters. The opaque state a sensor
//! hands back is kept in memory, authoritative while the process runs, and written behind to
//! the database by the state writer. A per-sensor generation number makes a cleared state
//! stay cleared even if a poll that started before the clear finishes afterwards.

use super::bundle::{Bundle, PollSpec};
use super::health::LoopHealth;
use super::writers::is_transient;
use crate::clock::Clock;
use crate::extstore::Resolver;
use probeward_engine::{PollId, PollRequest};
use probeward_model::{
    Credential, CredentialId, CredentialReference, FailureKind, PollOutcome, PollTarget, SensorId,
    Timestamp,
};
use probeward_sensors::{Clients, CredentialRequirement, PollContext, Registry, Sensor};
use probeward_store::vault::{Stored, Vault};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::AbortHandle;
use zeroize::Zeroize;

/// Builds sensors from kind and parameters. The default wraps the sensors [`Registry`]; tests
/// plug in scripted sensors.
pub trait SensorFactory: Send + Sync + 'static {
    fn build(&self, kind: &str, params: &Value) -> Result<Arc<dyn Sensor>, String>;
    fn requirement(&self, kind: &str) -> CredentialRequirement;
}

pub struct RegistryFactory {
    registry: Arc<Registry>,
}

impl RegistryFactory {
    pub fn new(registry: Arc<Registry>) -> Self {
        RegistryFactory { registry }
    }
}

impl SensorFactory for RegistryFactory {
    fn build(&self, kind: &str, params: &Value) -> Result<Arc<dyn Sensor>, String> {
        self.registry
            .build(kind, params)
            .map(Arc::from)
            .map_err(|e| match e.field {
                Some(f) => format!("parameter {f}: {}", e.message),
                None => e.message,
            })
    }

    fn requirement(&self, kind: &str) -> CredentialRequirement {
        self.registry
            .required_credential(kind)
            .unwrap_or(CredentialRequirement::None)
    }
}

/// A poll's result, for the engine loop.
#[derive(Debug)]
pub struct PollDone {
    pub sensor: SensorId,
    pub poll: PollId,
    pub started: Timestamp,
    pub finished: Timestamp,
    pub outcome: PollOutcome,
}

/// A credential held in the cache. Its secret strings are zeroised when it is dropped.
struct Held(Credential);

impl Drop for Held {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrite a credential's strings in place.
pub fn wipe(c: &mut Credential) {
    match c {
        Credential::SnmpV2c { community } => community.zeroize(),
        Credential::SnmpV3 {
            username,
            auth_password,
            priv_password,
            ..
        } => {
            username.zeroize();
            auth_password.zeroize();
            priv_password.zeroize();
        }
        Credential::SshPassword { username, password } => {
            username.zeroize();
            password.zeroize();
        }
        Credential::SshKey {
            username,
            private_key,
            passphrase,
        } => {
            username.zeroize();
            private_key.zeroize();
            passphrase.zeroize();
        }
        Credential::Smtp { username, password } => {
            username.zeroize();
            password.zeroize();
        }
        Credential::Login { username, password } => {
            username.zeroize();
            password.zeroize();
        }
        Credential::Secret { value } => value.zeroize(),
        Credential::Aws {
            access_key_id,
            secret_access_key,
            session_token,
        } => {
            access_key_id.zeroize();
            secret_access_key.zeroize();
            session_token.zeroize();
        }
        Credential::Vsphere { username, password } => {
            username.zeroize();
            password.zeroize();
        }
        Credential::Kubernetes {
            token,
            ca_certificate,
        } => {
            token.zeroize();
            ca_certificate.zeroize();
        }
        Credential::TlsClient {
            certificate,
            private_key,
            ca_certificate,
        } => {
            certificate.zeroize();
            private_key.zeroize();
            ca_certificate.zeroize();
        }
        Credential::Windows {
            username,
            password,
            domain,
            realm,
            kdc,
            ..
        } => {
            username.zeroize();
            password.zeroize();
            domain.zeroize();
            realm.zeroize();
            kdc.zeroize();
        }
        Credential::Radius {
            shared_secret,
            username,
            password,
        } => {
            shared_secret.zeroize();
            username.zeroize();
            password.zeroize();
        }
    }
}

/// How long a credential stays cached. A credential edited in the vault takes effect within
/// this time even if the tree does not change.
const CREDENTIAL_TTL: chrono::TimeDelta = chrono::TimeDelta::seconds(60);

/// The most a credential refresh may take before the cached copy is used instead. Real time:
/// it bounds I/O, so a stalled pool cannot eat the poll's own deadline.
const REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// While the vault cannot be read, how long a cached credential is used before the refresh is
/// tried again.
const REFRESH_RETRY: chrono::TimeDelta = chrono::TimeDelta::seconds(15);

/// What the vault holds for a credential, as cached: the value, or the reference to resolve.
/// References are resolved at every poll through the resolver, which keeps its own cache.
#[derive(Clone)]
enum Cached {
    Held(Arc<Held>),
    Reference(Arc<CredentialReference>),
}

#[derive(Default)]
struct Caches {
    credentials: HashMap<CredentialId, (Timestamp, Cached)>,
    sensors: HashMap<(String, String), Arc<dyn Sensor>>,
    revision: i64,
}

#[derive(Default)]
struct States {
    /// Current state and its generation per sensor.
    current: HashMap<SensorId, (u64, Option<Value>)>,
    /// Changed since the last write: `None` means delete.
    dirty: HashMap<SensorId, Option<Value>>,
}

pub struct Poller {
    clock: Arc<dyn Clock>,
    vault: Arc<Vault>,
    secrets: Arc<Resolver>,
    factory: Arc<dyn SensorFactory>,
    clients: Clients,
    permits: Arc<Semaphore>,
    bundle: watch::Receiver<Arc<Bundle>>,
    results: mpsc::UnboundedSender<PollDone>,
    running: Mutex<HashMap<SensorId, (PollId, AbortHandle)>>,
    caches: Mutex<Caches>,
    states: Mutex<States>,
    health: Arc<LoopHealth>,
    /// Polls are running on cached credentials because the vault cannot be read.
    vault_stale: std::sync::atomic::AtomicBool,
}

impl Poller {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        clock: Arc<dyn Clock>,
        vault: Arc<Vault>,
        secrets: Arc<Resolver>,
        factory: Arc<dyn SensorFactory>,
        clients: Clients,
        concurrency: usize,
        bundle: watch::Receiver<Arc<Bundle>>,
        results: mpsc::UnboundedSender<PollDone>,
        health: Arc<LoopHealth>,
        initial_states: Vec<(SensorId, Value)>,
    ) -> Arc<Self> {
        let states = States {
            current: initial_states
                .into_iter()
                .map(|(id, v)| (id, (0, Some(v))))
                .collect(),
            dirty: HashMap::new(),
        };
        Arc::new(Poller {
            clock,
            vault,
            secrets,
            factory,
            clients,
            permits: Arc::new(Semaphore::new(concurrency.max(1))),
            bundle,
            results,
            running: Mutex::new(HashMap::new()),
            caches: Mutex::new(Caches::default()),
            states: Mutex::new(states),
            health,
            vault_stale: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Whether a poll of this sensor ends in a credential refusal (see [`refusal`]) without
    /// touching the network. The engine loop then has this poller answer it, also for a sensor
    /// of a remote probe, so the failure is the same on every probe.
    pub fn refuses(&self, sensor: SensorId) -> bool {
        let bundle = self.bundle.borrow();
        bundle.sensors.get(&sensor).is_some_and(|spec| {
            refusal(
                self.factory.requirement(&spec.kind),
                spec,
                &bundle.credential_names,
            )
            .is_some()
        })
    }

    pub fn start(self: &Arc<Self>, req: PollRequest) {
        let me = self.clone();
        let sensor = req.sensor;
        let poll = req.poll;
        self.health.polls_started.fetch_add(1, Ordering::Relaxed);
        self.health.polls_in_flight.fetch_add(1, Ordering::Relaxed);
        // Hold the map while spawning, so a poll that finishes at once still finds itself
        // registered when it reports.
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let handle = tokio::spawn(async move {
            let done = me.observed(req).await;
            me.finish(done);
        });
        if let Some((_, old)) = running.insert(sensor, (poll, handle.abort_handle())) {
            // The engine never runs two polls of one sensor; an old entry is a poll it already
            // gave up on.
            old.abort();
            self.health.polls_in_flight.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn cancel(&self, sensor: SensorId, poll: PollId) {
        let mut r = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if r.get(&sensor).is_some_and(|(p, _)| *p == poll)
            && let Some((_, h)) = r.remove(&sensor)
        {
            h.abort();
            self.health.polls_in_flight.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Stop every running poll (shutdown).
    pub fn cancel_all(&self) {
        let mut r = self.running.lock().unwrap_or_else(|e| e.into_inner());
        for (_, (_, h)) in r.drain() {
            h.abort();
            self.health.polls_in_flight.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn finish(&self, done: PollDone) {
        let mine = {
            let mut r = self.running.lock().unwrap_or_else(|e| e.into_inner());
            if r.get(&done.sensor).is_some_and(|(p, _)| *p == done.poll) {
                r.remove(&done.sensor);
                true
            } else {
                false
            }
        };
        if mine {
            self.health.polls_in_flight.fetch_sub(1, Ordering::Relaxed);
            // The loop may be gone during shutdown; the result is then of no use.
            let _ = self.results.send(done);
        }
    }

    /// Forget a sensor's state now and ignore state from polls already running.
    pub fn clear_state(&self, sensor: SensorId) {
        if let Ok(mut s) = self.states.lock() {
            let generation = s.current.get(&sensor).map_or(0, |(g, _)| *g) + 1;
            s.current.insert(sensor, (generation, None));
            s.dirty.remove(&sensor);
        }
    }

    /// Take the states changed since the last call, for the state writer.
    pub fn take_dirty_states(&self) -> Vec<(SensorId, Option<Value>)> {
        match self.states.lock() {
            Ok(mut s) => s.dirty.drain().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Put back states a failed write did not store, unless newer ones replaced them.
    pub fn restore_dirty_states(&self, rows: Vec<(SensorId, Option<Value>)>) {
        if let Ok(mut s) = self.states.lock() {
            for (id, v) in rows {
                s.dirty.entry(id).or_insert(v);
            }
        }
    }

    /// Drop states of sensors that no longer exist.
    pub fn retain_states(&self, keep: &HashSet<SensorId>) {
        if let Ok(mut s) = self.states.lock() {
            s.current.retain(|id, _| keep.contains(id));
            s.dirty.retain(|id, _| keep.contains(id));
        }
    }

    fn cached_sensor(&self, spec: &PollSpec, revision: i64) -> Result<Arc<dyn Sensor>, String> {
        let key = (spec.kind.clone(), spec.params.to_string());
        if let Ok(mut c) = self.caches.lock() {
            if c.revision != revision {
                c.revision = revision;
                c.sensors.clear();
                c.credentials.clear();
            }
            if let Some(s) = c.sensors.get(&key) {
                return Ok(s.clone());
            }
        }
        let built = self.factory.build(&spec.kind, &spec.params)?;
        if let Ok(mut c) = self.caches.lock() {
            c.sensors.insert(key, built.clone());
        }
        Ok(built)
    }

    async fn credential(&self, id: CredentialId, now: Timestamp) -> Result<Arc<Held>, PollOutcome> {
        match self.stored(id, now).await? {
            Cached::Held(h) => Ok(h),
            Cached::Reference(r) => match self.secrets.resolve(&r, now).await {
                Ok(res) => {
                    if !res.stale
                        && res.read_at == now
                        && let Err(e) = self.vault.mark_resolved(id, now).await
                    {
                        tracing::debug!(credential = %id, error = %e, "cannot note when a credential was read");
                    }
                    Ok(Arc::new(Held(res.credential)))
                }
                Err(e) => Err(PollOutcome::failed(
                    FailureKind::CredentialUnavailable,
                    format!("the credential cannot be read from its external store: {e}"),
                )),
            },
        }
    }

    /// What the vault holds for the credential: cached briefly, and kept while the vault cannot
    /// be read.
    async fn stored(&self, id: CredentialId, now: Timestamp) -> Result<Cached, PollOutcome> {
        let cached = match self.caches.lock() {
            Ok(c) => c.credentials.get(&id).cloned(),
            Err(_) => None,
        };
        if let Some((at, held)) = &cached
            && now - *at < CREDENTIAL_TTL
        {
            return Ok(held.clone());
        }
        let loaded = match tokio::time::timeout(REFRESH_TIMEOUT, self.vault.load(id)).await {
            Ok(r) => r,
            Err(_) => Err(probeward_store::Error::Database(sqlx::Error::PoolTimedOut)),
        };
        match loaded {
            Ok(stored) => {
                let item = match stored {
                    Stored::Held(c) => Cached::Held(Arc::new(Held(c))),
                    Stored::Reference(r) => Cached::Reference(Arc::new(r)),
                };
                if let Ok(mut c) = self.caches.lock() {
                    c.credentials.insert(id, (now, item.clone()));
                }
                if self.vault_stale.swap(false, Ordering::Relaxed) {
                    tracing::info!("the credential vault can be read again");
                }
                Ok(item)
            }
            Err(probeward_store::Error::NotFound { .. }) => Err(PollOutcome::failed(
                FailureKind::Config,
                "the sensor's credential no longer exists",
            )),
            // Our own database is away, not the target: keep polling with the copy we have,
            // however old, rather than paging every credentialed sensor. The heartbeat already
            // reports the outage, and later polls try the refresh again.
            Err(e) if is_transient(&e) && cached.is_some() => {
                if !self.vault_stale.swap(true, Ordering::Relaxed) {
                    tracing::warn!(error = %e, "cannot read the credential vault; polling with cached credentials until it answers");
                }
                match cached {
                    Some((_, held)) => {
                        // Count the copy as fresh for a little while, so not every poll waits
                        // on a refresh that will fail again.
                        if let Ok(mut c) = self.caches.lock() {
                            c.credentials
                                .insert(id, (now - CREDENTIAL_TTL + REFRESH_RETRY, held.clone()));
                        }
                        Ok(held)
                    }
                    None => Err(vault_unreadable(&e)),
                }
            }
            Err(e) => Err(vault_unreadable(&e)),
        }
    }

    /// [`Self::run`] under a span and with its duration counted, when telemetry is on. The span
    /// carries ids and the outcome's kind only: a failure's message can quote the target.
    async fn observed(&self, req: PollRequest) -> PollDone {
        use tracing::Instrument;
        if !crate::telemetry::active() {
            return self.run(req).await;
        }
        let (device, kind) = {
            let b = self.bundle.borrow();
            match b.sensors.get(&req.sensor) {
                Some(s) => (Some(s.device), s.kind.clone()),
                None => (None, "unknown".to_owned()),
            }
        };
        let span = crate::otel_span!(
            "poll",
            probeward.sensor.id = %req.sensor,
            probeward.device.id = device.map(|d| d.to_string()).unwrap_or_default(),
            probeward.sensor.kind = %kind,
            probeward.poll.outcome = tracing::field::Empty,
            otel.error = tracing::field::Empty,
        );
        let done = self.run(req).instrument(span.clone()).await;
        let outcome = crate::telemetry::outcome_label(&done.outcome);
        span.record("probeward.poll.outcome", outcome);
        if !done.outcome.is_ok() {
            span.record("otel.error", outcome);
        }
        let took = (done.finished - done.started).to_std().unwrap_or_default();
        crate::telemetry::poll_finished(&kind, outcome, took.as_secs_f64());
        done
    }

    async fn run(&self, req: PollRequest) -> PollDone {
        let permit = self.permits.clone().acquire_owned().await;
        let started = self.clock.now();
        let fail = |outcome: PollOutcome| PollDone {
            sensor: req.sensor,
            poll: req.poll,
            started,
            finished: started,
            outcome,
        };
        if permit.is_err() {
            return fail(PollOutcome::failed(
                FailureKind::Internal,
                "the poller is shutting down",
            ));
        }
        let bundle = self.bundle.borrow().clone();
        let Some(spec) = bundle.sensors.get(&req.sensor).cloned() else {
            return fail(PollOutcome::failed(
                FailureKind::Config,
                "the sensor is not in the loaded configuration",
            ));
        };
        // Before the sensor is built: polls of remote probes' sensors come here to be refused,
        // and a kind only a remote probe runs must not fail on the core for another reason.
        let requirement = self.factory.requirement(&spec.kind);
        if let Some(refused) = refusal(requirement, &spec, &bundle.credential_names) {
            return fail(refused);
        }
        let sensor = match self.cached_sensor(&spec, bundle.revision) {
            Ok(s) => s,
            Err(m) => return fail(PollOutcome::failed(FailureKind::Config, m)),
        };
        let choice = credential_choice(
            requirement,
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
        let (want, kinds, label) = (choice.want, choice.kinds, choice.label);
        let mut credential = None;
        if choice.needed {
            let Some(id) = want else {
                return fail(no_credential(label));
            };
            let held = match self.credential(id, started).await {
                Ok(h) => h,
                Err(o) => return fail(o),
            };
            if !kinds.contains(&held.0.kind()) {
                return fail(wrong_credential(label, held.0.kind()));
            }
            credential = Some(held.0.clone());
        }
        let (generation, previous) = self
            .states
            .lock()
            .ok()
            .and_then(|s| s.current.get(&req.sensor).cloned())
            .unwrap_or((0, None));
        let timeout = (req.deadline - started)
            .to_std()
            .unwrap_or(Duration::ZERO)
            .max(Duration::from_millis(100));
        let mut ctx = PollContext {
            target: PollTarget {
                address: spec.address,
                hostname: spec.hostname.clone(),
            },
            credential,
            timeout,
            now: started,
            // On the core the native WMI client refuses with a configuration failure that
            // says to choose WinRM or move the device under a Windows probe.
            clients: self.clients.for_windows(spec.windows_transport),
        };
        let deadline = self.clock.sleep_until(req.deadline);
        let out = tokio::select! {
            out = sensor.poll(&ctx, previous.clone()) => Some(out),
            () = deadline => None,
        };
        if let Some(c) = ctx.credential.as_mut() {
            wipe(c);
        }
        drop(permit);
        let finished = self.clock.now();
        let outcome = match out {
            Some(out) => {
                if out.state != previous
                    && let Ok(mut s) = self.states.lock()
                    && s.current.get(&req.sensor).map_or(0, |(g, _)| *g) == generation
                {
                    s.current
                        .insert(req.sensor, (generation, out.state.clone()));
                    s.dirty.insert(req.sensor, out.state);
                }
                out.outcome
            }
            None => PollOutcome::failed(
                FailureKind::Timeout,
                format!("no result within {} ms", timeout.as_millis()),
            ),
        };
        PollDone {
            sensor: req.sensor,
            poll: req.poll,
            started,
            finished,
            outcome,
        }
    }
}

/// Which inherited credential a sensor kind uses, the credential kinds that fit, and a label
/// for messages. Shared with remote probes so both pick credentials the same way.
#[derive(Debug, Clone, Copy)]
pub struct CredentialChoice {
    pub want: Option<CredentialId>,
    pub kinds: &'static [&'static str],
    pub label: &'static str,
    /// Whether the poll has to have a credential before it runs.
    pub needed: bool,
}

/// The credentials a sensor inherits, one per slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialSlots {
    pub snmp: Option<CredentialId>,
    pub ssh: Option<CredentialId>,
    pub windows: Option<CredentialId>,
    pub radius: Option<CredentialId>,
    pub vsphere: Option<CredentialId>,
    pub tls_client: Option<CredentialId>,
    pub aws: Option<CredentialId>,
    pub kubernetes: Option<CredentialId>,
    pub secret: Option<CredentialId>,
    pub login: Option<CredentialId>,
}

pub fn credential_choice(
    requirement: CredentialRequirement,
    slots: CredentialSlots,
) -> CredentialChoice {
    let (want, kinds, label): (_, &'static [&'static str], _) = match requirement {
        CredentialRequirement::None => (None, &[], ""),
        CredentialRequirement::Snmp | CredentialRequirement::OptionalSnmp => {
            (slots.snmp, &["snmp_v2c", "snmp_v3"], "SNMP")
        }
        CredentialRequirement::Ssh => (slots.ssh, &["ssh_password", "ssh_key"], "SSH"),
        CredentialRequirement::Windows => (slots.windows, &["windows"], "Windows"),
        CredentialRequirement::Radius => (slots.radius, &["radius"], "RADIUS"),
        CredentialRequirement::Vsphere => (slots.vsphere, &["vsphere"], "vSphere"),
        CredentialRequirement::OptionalTlsClient => {
            (slots.tls_client, &["tls_client"], "TLS client")
        }
        CredentialRequirement::Aws => (slots.aws, &["aws"], "AWS"),
        CredentialRequirement::Kubernetes => (slots.kubernetes, &["kubernetes"], "Kubernetes"),
        CredentialRequirement::Secret | CredentialRequirement::OptionalSecret => {
            (slots.secret, &["secret"], "secret")
        }
        CredentialRequirement::Login | CredentialRequirement::OptionalLogin => {
            (slots.login, &["login"], "login")
        }
    };
    // A sensor that only uses a secret or a login when it has one runs without when none is set.
    let optional = matches!(
        requirement,
        CredentialRequirement::OptionalSnmp
            | CredentialRequirement::OptionalSecret
            | CredentialRequirement::OptionalLogin
            | CredentialRequirement::OptionalTlsClient
    );
    let needed = !kinds.is_empty() && !(optional && want.is_none());
    CredentialChoice {
        want,
        kinds,
        label,
        needed,
    }
}

/// The failure of a sensor whose credential for its kind was refused because the device's
/// address is outside the credential's allowed ranges, or `None` when it was not. Decided on the
/// core for every sensor, whichever probe polls it, so the message is the same everywhere and an
/// optional credential that was refused is not silently left out.
pub fn refusal(
    requirement: CredentialRequirement,
    spec: &PollSpec,
    names: &HashMap<CredentialId, String>,
) -> Option<PollOutcome> {
    let choice = credential_choice(requirement, spec.refused);
    let id = choice.want?;
    let name = names
        .get(&id)
        .map_or("(renamed or deleted)", String::as_str);
    Some(crate::authz::reach::refused_outcome(
        choice.label,
        name,
        spec.address,
    ))
}

/// The failure for a sensor that needs a credential none of its ancestors sets.
pub fn no_credential(label: &str) -> PollOutcome {
    PollOutcome::failed(
        FailureKind::Config,
        format!("no {label} credential is set for this sensor, its device or any group above it"),
    )
}

/// The failure for an inherited credential of the wrong kind.
pub fn wrong_credential(label: &str, kind: &str) -> PollOutcome {
    PollOutcome::failed(
        FailureKind::Config,
        format!("the inherited {label} credential is a {kind} credential"),
    )
}

fn vault_unreadable(e: &probeward_store::Error) -> PollOutcome {
    PollOutcome::failed(
        FailureKind::Internal,
        format!(
            "cannot read the credential vault ({})",
            e.sql_state()
                .map(|c| format!("database error {c}"))
                .unwrap_or_else(|| "database unavailable".into())
        ),
    )
}
