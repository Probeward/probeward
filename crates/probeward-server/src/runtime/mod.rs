//! The monitoring runtime: the engine loop and everything around it.
//!
//! ```text
//!   config watcher ──Config──▶ ┌─────────────┐ ──StartPoll──▶ poller ──PollDone──┐
//!   API controls ──Control───▶ │ engine loop │ ◀─────────────────────────────────┘
//!                              └─────────────┘
//!       samples (bounded) ─▶ sample writer      status rows ─▶ state writer
//!       incidents, notify, timeline (ordered) ─▶ journal ─▶ wakes ─▶ delivery worker
//!       snapshots (latest wins) ─▶ snapshot writer
//! ```
//!
//! Only the loop touches the [`probeward_engine::Engine`]. Everything that talks to the
//! database or the network runs on other tasks, so a slow or absent database never stalls
//! timers or polls. See [`writers`] and [`journal`] for what happens when it is.

pub mod baselines;
pub mod bundle;
pub mod discovery;
pub mod engine_loop;
pub mod health;
pub mod heartbeat;
pub mod housekeeping;
pub mod journal;
pub mod poller;
pub mod probes;
pub mod topology;
pub mod writers;

use crate::control::{ControlError, ControlPlane, RuntimeHealth};
use crate::discovery::DiscoveryRunner;
use crate::events::ServerEvent;
use crate::notify::payload::build_test;
use crate::notify::transport::{Channels, Outgoing, Transport};
use crate::notify::worker::{DeliveryConfig, DeliveryHealth, DeliveryWorker, publish_delivery};
use crate::state::AppState;
use async_trait::async_trait;
use bundle::Bundle;
use chrono::TimeDelta;
use engine_loop::{Command, EngineLoop};
use health::{DeliveryOverdue, HeartbeatState, LoopHealth, delivery_dto};
use poller::{Poller, RegistryFactory, SensorFactory};
use probeward_engine::{AckTarget, Engine, EngineError, EngineState, Input, STATE_VERSION};
use probeward_model::{DestinationId, EventId, SensorId, Timestamp, UserId};
use probeward_sensors::{Clients, Registry};
use probeward_store::{HeartbeatSettings, NewEvent, NewTimelineEntry, Store, TimelineKind};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use writers::{SnapshotSaver, StatusBuffer, WriterConfig};

/// How the runtime is built. [`RuntimeOptions::default`] is what `probeward serve` runs.
pub struct RuntimeOptions {
    /// Builds sensors from kind and parameters. Tests script their own.
    pub factory: Option<Arc<dyn SensorFactory>>,
    pub clients: Clients,
    /// How notifications leave the process. Tests use a fake.
    pub transport: Option<Arc<dyn Transport>>,
    pub delivery: DeliveryConfig,
    pub writer: WriterConfig,
    /// Polls running at once.
    pub poll_concurrency: usize,
    /// Samples between the loop and the sample writer.
    pub sample_queue: usize,
    /// Snapshot at most this often while the engine changed.
    pub snapshot_every: Duration,
    /// Check the configuration revision this often, besides reacting to change events.
    pub config_poll_every: Duration,
    pub heartbeat: bool,
    pub housekeeping: bool,
    /// Learn the usual range of watched channels and feed it to the engine.
    pub anomaly_baselines: bool,
    pub discovery_concurrency: usize,
    /// Remote probes: the listener and its timings.
    pub probes: probes::ProbeOptions,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        RuntimeOptions {
            factory: None,
            clients: Clients::system(),
            transport: None,
            delivery: DeliveryConfig::default(),
            writer: WriterConfig::default(),
            poll_concurrency: 512,
            sample_queue: 50_000,
            snapshot_every: Duration::from_secs(5),
            config_poll_every: Duration::from_secs(5),
            heartbeat: true,
            housekeeping: true,
            anomaly_baselines: true,
            discovery_concurrency: 64,
            probes: probes::ProbeOptions::default(),
        }
    }
}

/// State the runtime's tasks share for health and the heartbeat.
pub struct Shared {
    pub state: AppState,
    pub loop_health: Arc<LoopHealth>,
    pub delivery: Arc<DeliveryHealth>,
    pub delivery_config: DeliveryConfig,
    pub overdue: Arc<DeliveryOverdue>,
    pub heartbeat: HeartbeatState,
    pub last_heartbeat: Mutex<Option<HeartbeatSettings>>,
    pub settings_changed: Notify,
    pub sample_capacity: u64,
}

impl Shared {
    /// Why the delivery pipeline is unhealthy at `now`, if it is.
    pub fn delivery_problem(&self, now: Timestamp) -> Option<String> {
        let Some(last) = self.delivery.last_pass() else {
            return Some("the delivery worker has not started".into());
        };
        let allowed = TimeDelta::from_std(self.delivery_config.idle_poll)
            .unwrap_or(TimeDelta::minutes(1))
            + TimeDelta::seconds(60);
        if now - last > allowed {
            return Some(format!(
                "the delivery worker has not run for {} s",
                (now - last).num_seconds()
            ));
        }
        let overdue = self.overdue.overdue.load(Ordering::Relaxed);
        if overdue > 0 {
            return Some(format!(
                "{overdue} notification deliveries are overdue (stuck past their lease or not picked up)"
            ));
        }
        if let Some(e) = self.delivery.last_error() {
            return Some(format!("the delivery worker cannot work: {e}"));
        }
        None
    }

    /// Why this process cannot be trusted to alert at `now`, if it cannot.
    pub fn problem(&self, now: Timestamp) -> Option<String> {
        self.loop_health
            .problem(now, self.sample_capacity)
            .or_else(|| self.delivery_problem(now))
    }
}

/// The running runtime. Dropping it does not stop it; call [`Runtime::shutdown`].
pub struct Runtime {
    control: Arc<RuntimeControl>,
    discovery: Arc<discovery::Discoverer>,
    topology: Arc<topology::TopologyScanner>,
    stop_tx: watch::Sender<bool>,
    state_stop: watch::Sender<bool>,
    loop_task: JoinHandle<()>,
    journal_task: JoinHandle<()>,
    sample_task: JoinHandle<()>,
    state_task: JoinHandle<()>,
    others: Vec<JoinHandle<()>>,
    hub: Arc<probes::ProbeHub>,
}

impl Runtime {
    pub async fn start(state: AppState, opts: RuntimeOptions) -> Result<Runtime, String> {
        let clock = state.clock.clone();
        let store = state.store.clone();
        let now = clock.now();
        let loop_health = Arc::new(LoopHealth::default());

        let tree = store
            .tree()
            .load()
            .await
            .map_err(|e| format!("cannot load the configuration: {e}"))?;
        let bundle = Arc::new(Bundle::build(&tree, &*state.catalog, now));

        // Restore what the engine knew, or start clean and say so loudly.
        let snapshot = store
            .engine_snapshots()
            .load()
            .await
            .map_err(|e| format!("cannot load the engine snapshot: {e}"))?;
        let loaded_revision = snapshot.as_ref().map(|s| s.revision);
        let restored: Option<EngineState> = match snapshot {
            None => {
                tracing::warn!("no engine snapshot: starting clean (every sensor starts unknown)");
                None
            }
            Some(s) if s.format_version != STATE_VERSION as i32 => {
                tracing::error!(
                    found = s.format_version,
                    supported = STATE_VERSION,
                    "the engine snapshot has an incompatible format: starting clean; open incidents may page again"
                );
                None
            }
            Some(s) => match serde_json::from_slice::<EngineState>(&s.data) {
                Ok(st) => {
                    tracing::info!(saved_at = %s.saved_at, "engine state restored from the snapshot");
                    Some(st)
                }
                Err(e) => {
                    tracing::error!(error = %e, "the engine snapshot cannot be read: starting clean; open incidents may page again");
                    None
                }
            },
        };
        let (mut engine, mut initial) = match Engine::new(bundle.config.clone(), restored, now) {
            Ok(x) => x,
            Err(EngineError::UnsupportedStateVersion { found, supported }) => {
                tracing::error!(
                    found,
                    supported,
                    "the engine refused the snapshot's version: starting clean"
                );
                Engine::new(bundle.config.clone(), None, now).map_err(|e| e.to_string())?
            }
            Err(e) => {
                tracing::error!(error = %e, "the configuration is invalid; starting with none");
                loop_health.set_config_error(Some(e.to_string()));
                Engine::new(Bundle::empty(now).config, None, now).map_err(|e| e.to_string())?
            }
        };
        loop_health
            .config_revision
            .store(bundle.revision, Ordering::Relaxed);
        reconcile_incidents(&store, &engine, now).await;
        for p in &bundle.local_probes {
            initial.extend(engine.handle(now, Input::ProbeConnected { probe: *p }));
        }

        let poll_states = store
            .sensor_poll_states()
            .all()
            .await
            .map_err(|e| format!("cannot load sensor poll state: {e}"))?;

        let factory: Arc<dyn SensorFactory> = match opts.factory {
            Some(f) => f,
            None => Arc::new(RegistryFactory::new(Arc::new(Registry::new()))),
        };
        let transport: Arc<dyn Transport> = match opts.transport {
            Some(t) => t,
            None => Arc::new(Channels::new()?),
        };

        let (bundle_tx, bundle_rx) = watch::channel(bundle.clone());
        let (results_tx, results_rx) = mpsc::unbounded_channel();
        let discovery_clients = opts.clients.clone();
        let topology_clients = opts.clients.clone();
        let poller = Poller::new(
            clock.clone(),
            state.vault.clone(),
            state.secrets.clone(),
            factory.clone(),
            opts.clients,
            opts.poll_concurrency,
            bundle_rx.clone(),
            results_tx,
            loop_health.clone(),
            poll_states,
        );
        let (samples_tx, samples_rx) = mpsc::channel(opts.sample_queue.max(1));
        let status = Arc::new(StatusBuffer::default());
        let anomalies = Arc::new(crate::anomalies::AnomalyBoard::default());
        let (journal_tx, journal_rx) = journal::channel(loop_health.clone());
        let saver = SnapshotSaver::new(store.clone(), loop_health.clone(), loaded_revision);
        let (snapshot_tx, snapshot_rx) = watch::channel(None);
        let delivery_wake = Arc::new(Notify::new());
        let delivery_health = Arc::new(DeliveryHealth::default());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (state_stop, state_stop_rx) = watch::channel(false);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(1024);

        let shared = Arc::new(Shared {
            state: state.clone(),
            loop_health: loop_health.clone(),
            delivery: delivery_health.clone(),
            delivery_config: opts.delivery.clone(),
            overdue: Arc::new(DeliveryOverdue::default()),
            heartbeat: HeartbeatState::default(),
            last_heartbeat: Mutex::new(None),
            settings_changed: Notify::new(),
            sample_capacity: (opts.sample_queue + opts.writer.sample_buffer) as u64,
        });

        let mut lp = EngineLoop::new(
            engine,
            clock.clone(),
            loop_health.clone(),
            poller.clone(),
            samples_tx,
            status.clone(),
            journal_tx,
            state.events.clone(),
            bundle_tx,
            opts.snapshot_every,
            bundle.revision,
        );
        let hub = probes::ProbeHub::new(
            state.clone(),
            opts.probes.clone(),
            cmd_tx.clone(),
            bundle_rx.clone(),
            factory,
        );
        lp.hub = Some(hub.clone());
        lp.anomalies = anomalies.clone();
        // A restored snapshot can hold active anomalies; the engine does not announce them again.
        for id in bundle.sensors.keys() {
            for record in lp.engine.active_anomaly_records(*id) {
                anomalies.start(record);
            }
        }
        lp.apply(now, initial, None);
        for id in bundle.sensors.keys() {
            if let Some(v) = lp.engine.sensor(*id) {
                status.put(engine_loop::status_row(&v, now));
            }
        }
        loop_health.iteration(now, 0);

        let journal = journal::Journal::new(
            store.clone(),
            clock.clone(),
            state.events.clone(),
            state.catalog.clone(),
            bundle_rx.clone(),
            loop_health.clone(),
            delivery_wake.clone(),
            state.config.public_url.clone(),
        );
        let mut journal = journal;
        journal.snapshots = Some(snapshot_tx);
        let journal_task = tokio::spawn(journal.run(journal_rx));
        let sample_task = tokio::spawn(writers::sample_writer(
            Arc::new(state.metrics.clone()),
            clock.clone(),
            samples_rx,
            loop_health.clone(),
            opts.writer.clone(),
        ));
        let state_task = tokio::spawn(writers::state_writer(
            store.clone(),
            clock.clone(),
            status.clone(),
            poller,
            loop_health.clone(),
            opts.writer.clone(),
            state_stop_rx,
        ));
        let mut others = vec![tokio::spawn(writers::snapshot_writer(saver, snapshot_rx))];
        let loop_task = tokio::spawn(lp.run(cmd_rx, results_rx));
        // After the loop runs: start-up reports lost probes to it.
        if let Err(e) = hub.start_tasks(stop_rx.clone()).await {
            let _ = stop_tx.send(true);
            loop_task.abort();
            return Err(e);
        }

        let worker = DeliveryWorker::new(
            state.clone(),
            transport.clone(),
            opts.delivery.clone(),
            delivery_wake.clone(),
            delivery_health,
        );
        others.push(tokio::spawn(worker.run(stop_rx.clone())));
        others.push(tokio::spawn(config_watch(
            shared.clone(),
            cmd_tx.clone(),
            bundle.revision,
            bundle.next_pause_expiry,
            opts.config_poll_every,
            stop_rx.clone(),
        )));
        others.push(tokio::spawn(overdue_monitor(
            shared.clone(),
            stop_rx.clone(),
        )));
        if opts.heartbeat {
            let hb = heartbeat::Heartbeat::new(shared.clone())?;
            others.push(tokio::spawn(hb.run(stop_rx.clone())));
        }
        if opts.housekeeping {
            others.push(tokio::spawn(housekeeping::run(
                state.clone(),
                stop_rx.clone(),
            )));
            others.push(tokio::spawn(crate::wardens::run_sweeper(
                state.clone(),
                stop_rx.clone(),
            )));
        }
        if opts.anomaly_baselines {
            others.push(tokio::spawn(baselines::run(
                state.clone(),
                bundle_rx.clone(),
                cmd_tx.clone(),
                loop_health.clone(),
                stop_rx.clone(),
            )));
        }
        let discovery = discovery::Discoverer::new(
            state.clone(),
            discovery_clients,
            opts.discovery_concurrency,
            stop_rx.clone(),
        );
        discovery.resume_queued().await;
        let topology =
            topology::TopologyScanner::new(state.clone(), topology_clients, stop_rx.clone());
        topology.resume_queued().await;

        let control = Arc::new(RuntimeControl {
            cmd: cmd_tx,
            shared,
            transport,
            status,
            anomalies,
        });
        tracing::info!(
            sensors = bundle.sensors.len(),
            revision = bundle.revision,
            "monitoring runtime started"
        );
        Ok(Runtime {
            control,
            discovery,
            topology,
            stop_tx,
            state_stop,
            loop_task,
            journal_task,
            sample_task,
            state_task,
            others,
            hub,
        })
    }

    /// Remote probes: the listener address, sessions.
    pub fn probe_hub(&self) -> Arc<probes::ProbeHub> {
        self.hub.clone()
    }

    pub fn control(&self) -> Arc<dyn ControlPlane> {
        self.control.clone()
    }

    pub fn discovery(&self) -> Arc<dyn DiscoveryRunner> {
        Arc::new(self.discovery.clone())
    }

    pub fn topology_scans(&self) -> Arc<dyn crate::topology::TopologyRunner> {
        Arc::new(self.topology.clone())
    }

    pub fn shared(&self) -> Arc<Shared> {
        self.control.shared.clone()
    }

    /// Wait until every effect so far is handed on and the journal has written it.
    pub async fn sync(&self) -> Result<(), ControlError> {
        let (tx, rx) = oneshot::channel();
        self.control
            .cmd
            .send(Command::Sync(tx))
            .await
            .map_err(|_| unavailable())?;
        rx.await.map_err(|_| unavailable())
    }

    /// Abort every task at once, as a crash would: nothing more is written. For tests of what
    /// survives a crash.
    #[doc(hidden)]
    pub fn kill(self) {
        let _ = self.stop_tx.send(true);
        self.hub.stop();
        self.discovery.cancel_all();
        self.topology.cancel_all();
        self.loop_task.abort();
        self.journal_task.abort();
        self.sample_task.abort();
        self.state_task.abort();
        for t in self.others {
            t.abort();
        }
    }

    /// Stop polling, save a last snapshot, write what can be written and stop every task.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        self.hub.stop();
        self.discovery.cancel_all();
        self.topology.cancel_all();
        let (tx, rx) = oneshot::channel();
        if self.control.cmd.send(Command::Shutdown(tx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(15), rx).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.loop_task).await;
        // The loop is gone, so the journal and sample queues are closed: let them drain. The
        // last snapshot is behind everything else in the journal; if the journal cannot get
        // there it is not saved, and the restart works from the older one.
        let mut journal_task = self.journal_task;
        if tokio::time::timeout(Duration::from_secs(10), &mut journal_task)
            .await
            .is_err()
        {
            journal_task.abort();
            tracing::error!(
                "incidents or notifications not written at shutdown: the database is unavailable; the last engine snapshot was not saved either"
            );
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.sample_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.hub.flush()).await;
        let _ = self.state_stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.state_task).await;
        for t in self.others {
            if tokio::time::timeout(Duration::from_secs(6), t)
                .await
                .is_err()
            {
                tracing::warn!("a runtime task did not stop in time");
            }
        }
        tracing::info!("monitoring runtime stopped");
    }
}

/// Close incidents the database holds open but the engine does not: left over from a run
/// whose snapshot was lost. The engine opens a fresh one if the problem persists.
async fn reconcile_incidents(store: &Store, engine: &Engine, now: Timestamp) {
    let open: Vec<uuid::Uuid> = engine
        .open_incidents()
        .into_iter()
        .map(|i| i.id.0)
        .collect();
    let closed: Result<Vec<(uuid::Uuid, Option<uuid::Uuid>)>, sqlx::Error> = sqlx::query_as(
        "UPDATE incidents SET closed_at = $1
         WHERE closed_at IS NULL AND NOT (id = ANY($2))
         RETURNING id, sensor_id",
    )
    .bind(now)
    .bind(&open)
    .fetch_all(store.pool())
    .await;
    match closed {
        Ok(rows) if !rows.is_empty() => {
            tracing::warn!(
                count = rows.len(),
                "closed incidents the engine no longer tracks (state was lost)"
            );
            let entries: Vec<NewTimelineEntry> = rows
                .iter()
                .map(|(id, sensor)| {
                    let mut e = NewTimelineEntry::new(
                        now,
                        TimelineKind::StateChange,
                        "Incident closed at start-up: the monitoring state it belonged to was lost; it is opened again if the problem persists",
                    );
                    e.incident_id = Some(probeward_model::IncidentId(*id));
                    e.sensor_id = sensor.map(SensorId);
                    e
                })
                .collect();
            if let Err(e) = store.timeline().append(&entries).await {
                tracing::warn!(error = %e, "cannot write start-up timeline entries");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "cannot reconcile open incidents at start-up"),
    }
}

/// Rebuild the configuration when the tree's revision changes (event or polling), and when a
/// timed pause runs out.
async fn config_watch(
    shared: Arc<Shared>,
    cmd: mpsc::Sender<Command>,
    mut current: i64,
    mut pause_expiry: Option<Timestamp>,
    every: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let state = &shared.state;
    let clock = state.clock.clone();
    let mut events = state.events.subscribe();
    let mut poll = tokio::time::interval(every);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let far = clock.now() + TimeDelta::days(1);
        let expiry = clock.sleep_until(pause_expiry.unwrap_or(far));
        let mut force = false;
        tokio::select! {
            _ = stop.changed() => return,
            _ = poll.tick() => {}
            () = expiry => force = pause_expiry.is_some(),
            ev = events.recv() => match ev {
                Ok(ServerEvent::TreeChanged { .. }) => {}
                Ok(ServerEvent::SettingsChanged) => {
                    shared.settings_changed.notify_waiters();
                    continue;
                }
                Ok(_) => continue,
                // Missed events: check anyway.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => force = true,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            },
        }
        let revision = match state.store.tree().revision().await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "cannot read the configuration revision");
                continue;
            }
        };
        if revision == current && !force {
            continue;
        }
        // A change made by another process (the command-line import) reaches this server only
        // here: open event streams re-read the access before their next event.
        state
            .access_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let tree = match state.store.tree().load().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "cannot load the changed configuration; will retry");
                continue;
            }
        };
        let now = clock.now();
        let b = Bundle::build(&tree, &*state.catalog, now);
        current = b.revision;
        pause_expiry = b.next_pause_expiry;
        tracing::info!(
            revision = current,
            sensors = b.sensors.len(),
            "configuration reloaded"
        );
        if cmd.send(Command::Config(Arc::new(b))).await.is_err() {
            return;
        }
    }
}

/// Count deliveries due longer than a lease and not delivered: a worker that died, or one that
/// cannot keep up. Read by health and the heartbeat.
async fn overdue_monitor(shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let grace = shared.delivery_config.lease + Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        let now = shared.state.clock.now();
        match shared.state.store.notifications().overdue(now, grace).await {
            Ok(n) => {
                shared
                    .overdue
                    .overdue
                    .store(n.max(0) as u64, Ordering::Relaxed);
                shared
                    .overdue
                    .checked_ms
                    .store(now.timestamp_millis(), Ordering::Relaxed);
            }
            Err(e) => tracing::debug!(error = %e, "cannot count overdue deliveries"),
        }
    }
}

fn unavailable() -> ControlError {
    ControlError::Unavailable("the monitoring runtime is shutting down".into())
}

/// The API's handle on the running engine.
pub struct RuntimeControl {
    cmd: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    transport: Arc<dyn Transport>,
    status: Arc<StatusBuffer>,
    anomalies: Arc<crate::anomalies::AnomalyBoard>,
}

impl RuntimeControl {
    async fn control(&self, input: Input) -> Result<(), ControlError> {
        let (tx, rx) = oneshot::channel();
        let send = self.cmd.send(Command::Control { input, reply: tx });
        match tokio::time::timeout(Duration::from_secs(10), send).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(unavailable()),
            Err(_) => {
                return Err(ControlError::Failed(
                    "the engine loop is not taking commands".into(),
                ));
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(r))) => Err(ControlError::Rejected(r)),
            Ok(Err(_)) => Err(unavailable()),
            Err(_) => Err(ControlError::Failed(
                "the engine loop did not answer in time".into(),
            )),
        }
    }
}

#[async_trait]
impl ControlPlane for RuntimeControl {
    async fn scan_now(&self, sensor: SensorId, by: Option<UserId>) -> Result<(), ControlError> {
        self.control(Input::ScanNow { sensor, by }).await
    }

    async fn push(
        &self,
        sensor: SensorId,
        at: Timestamp,
        outcome: probeward_model::PollOutcome,
    ) -> Result<(), ControlError> {
        self.control(Input::Pushed {
            sensor,
            at,
            outcome,
        })
        .await
    }

    async fn acknowledge(
        &self,
        target: AckTarget,
        by: UserId,
        note: Option<String>,
    ) -> Result<(), ControlError> {
        self.control(Input::Acknowledge { target, by, note }).await
    }

    async fn simulate_error(&self, sensor: SensorId, by: UserId) -> Result<(), ControlError> {
        self.control(Input::SimulateError { sensor, by }).await
    }

    async fn clear_simulation(&self, sensor: SensorId, by: UserId) -> Result<(), ControlError> {
        self.control(Input::ClearSimulation { sensor, by }).await
    }

    async fn send_test_notification(
        &self,
        destination: DestinationId,
        by: UserId,
    ) -> Result<(), ControlError> {
        let state = &self.shared.state;
        let fail = |e: probeward_store::Error| ControlError::Failed(e.to_string());
        let dest = state
            .store
            .destinations()
            .get(destination)
            .await
            .map_err(fail)?;
        let by_name = state
            .store
            .users()
            .get(by)
            .await
            .ok()
            .map(|u| u.display_name.unwrap_or(u.username));
        let public = match state.store.settings().public_url().await {
            Ok(Some(u)) if !u.trim().is_empty() => u,
            _ => state.config.public_url.clone(),
        };
        let now = state.clock.now();
        let event_id = EventId::new();
        let payload = build_test(event_id, now, &dest.name, by_name.as_deref(), &public);
        let body = serde_json::to_value(&payload)
            .map_err(|e| ControlError::Failed(format!("cannot build the payload: {e}")))?;
        let result = match crate::notify::resolve_target(state, dest).await {
            Ok(target) => match Outgoing::new(payload, 1, now) {
                Ok(msg) => self.transport.send(&target, &msg).await,
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        let errors: Vec<(DestinationId, String)> = match &result {
            Ok(()) => Vec::new(),
            Err(e) => vec![(destination, e.message.clone())],
        };
        let event = NewEvent {
            id: event_id,
            event_type: "test".into(),
            incident_id: None,
            payload: body,
            created_at: now,
            destinations: vec![destination],
        };
        let at = state.clock.now();
        match state
            .store
            .notifications()
            .record_sent(&event, at, &errors)
            .await
        {
            Ok(()) => {
                if let Ok(d) = state
                    .store
                    .notifications()
                    .delivery(event_id, destination)
                    .await
                {
                    publish_delivery(state, &d, None, at).await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot record a test notification"),
        }
        result.map_err(|e| ControlError::Failed(e.message))
    }

    async fn clear_sensor_state(&self, sensor: SensorId) -> Result<(), ControlError> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(Command::ClearState { sensor, reply: tx })
            .await
            .map_err(|_| unavailable())?;
        rx.await.map_err(|_| unavailable())
    }

    fn live_status(&self, sensor: SensorId) -> Option<probeward_store::SensorStatus> {
        self.status.latest(sensor)
    }

    fn live_statuses(&self) -> Vec<probeward_store::SensorStatus> {
        self.status.latest_all()
    }

    fn active_anomalies(&self) -> Vec<crate::anomalies::ActiveAnomaly> {
        self.anomalies.all()
    }

    fn health(&self) -> RuntimeHealth {
        let s = &self.shared;
        let now = s.state.clock.now();
        let problem = s.problem(now);
        let delivery_problem = s.delivery_problem(now);
        RuntimeHealth {
            attached: true,
            healthy: problem.is_none(),
            detail: problem.unwrap_or_else(|| "engine loop running".into()),
            engine: Some(s.loop_health.dto()),
            delivery: Some(delivery_dto(&s.delivery, &s.overdue, delivery_problem)),
            heartbeat: Some(s.heartbeat.get()),
        }
    }
}
