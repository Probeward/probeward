//! The one task that owns the [`Engine`].
//!
//! It sleeps until the engine's next timer, a command (configuration, control, shutdown) or a
//! poll result, feeds the engine and carries out the effects in order. It never waits on the
//! database: polls run on their own tasks, samples go to a bounded queue (dropped and counted
//! when full), status rows to a coalescing buffer, incidents, notifications and timeline
//! entries to the journal, and snapshots into the journal behind them, so none is saved ahead
//! of the incidents and notifications it records.

use super::bundle::Bundle;
use super::health::LoopHealth;
use super::journal::{JournalItem, JournalTx};
use super::poller::{PollDone, Poller};
use super::probes::ProbeHub;
use super::writers::{SnapshotJob, StatusBuffer};
use crate::anomalies::AnomalyBoard;
use crate::clock::Clock;
use crate::dto::{SensorStatusDto, anomalies_of};
use crate::events::{EventBus, ServerEvent};
use chrono::TimeDelta;
use probeward_engine::{
    Effect, Engine, Input, PollId, Rejection, STATE_VERSION, SensorView, UnknownReason,
};
use probeward_model::{ChannelDescriptor, ChannelKey, PollOutcome, SensorId, Timestamp};
use probeward_store::SensorStatus as StoreStatus;
use probeward_store::metrics::{Scan, ScanOutcome};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

pub enum Command {
    Config(Arc<Bundle>),
    Control {
        input: Input,
        reply: oneshot::Sender<Result<(), Rejection>>,
    },
    ClearState {
        sensor: SensorId,
        reply: oneshot::Sender<()>,
    },
    /// Answered once every effect so far has been handed on and the journal has written it.
    Sync(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
    /// The result of a poll a remote probe carried out. Answered with the history rows it
    /// produced: the probe hub writes those itself, so it acknowledges a sample to the probe
    /// only once it is stored.
    RemoteResult {
        done: PollDone,
        reply: oneshot::Sender<Vec<Scan>>,
    },
    /// Samples a probe buffered while it had no session: history only, answered like
    /// [`Command::RemoteResult`].
    Replay {
        samples: Vec<Replayed>,
        reply: oneshot::Sender<Vec<Scan>>,
    },
    /// Polls sent to a probe whose session ended before they were answered.
    Abandon {
        polls: Vec<(SensorId, PollId)>,
    },
}

/// One buffered sample, as the engine takes it.
#[derive(Clone, Debug)]
pub struct Replayed {
    pub sensor: SensorId,
    pub started: Timestamp,
    pub finished: Timestamp,
    pub outcome: PollOutcome,
}

pub struct EngineLoop {
    pub engine: Engine,
    pub clock: Arc<dyn Clock>,
    pub health: Arc<LoopHealth>,
    pub poller: Arc<Poller>,
    pub samples: mpsc::Sender<Scan>,
    pub status: Arc<StatusBuffer>,
    pub journal: JournalTx,
    pub events: EventBus,
    pub bundle_tx: watch::Sender<Arc<Bundle>>,
    /// Snapshot at most this often while something changed.
    pub snapshot_every: Duration,
    pub revision: i64,
    pub dirty: bool,
    since_snapshot: Duration,
    missed_logged: HashMap<SensorId, Timestamp>,
    drop_logged: Option<Timestamp>,
    /// What clients were last told about each sensor, as [`headline`]s.
    published: HashMap<SensorId, StoreStatus>,
    /// The channel names and units last handed to the journal, per sensor.
    descriptors_seen: HashMap<SensorId, HashMap<ChannelKey, (String, String)>>,
    /// Remote probes. Polls of sensors on them go here instead of to the poller.
    pub hub: Option<Arc<ProbeHub>>,
    /// The anomalies active now, for the API.
    pub anomalies: Arc<AnomalyBoard>,
    /// While set, samples of these sensors are collected here instead of queued for the writer.
    capture: Option<(HashSet<SensorId>, Vec<Scan>)>,
}

/// One timeline entry per sensor per this long about missed intervals; the count is in the
/// status row anyway.
const MISSED_LOG_EVERY: TimeDelta = TimeDelta::minutes(10);
const PACE: Duration = Duration::from_millis(500);

impl EngineLoop {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        engine: Engine,
        clock: Arc<dyn Clock>,
        health: Arc<LoopHealth>,
        poller: Arc<Poller>,
        samples: mpsc::Sender<Scan>,
        status: Arc<StatusBuffer>,
        journal: JournalTx,
        events: EventBus,
        bundle_tx: watch::Sender<Arc<Bundle>>,
        snapshot_every: Duration,
        revision: i64,
    ) -> Self {
        EngineLoop {
            engine,
            clock,
            health,
            poller,
            samples,
            status,
            journal,
            events,
            bundle_tx,
            snapshot_every,
            revision,
            dirty: true,
            since_snapshot: Duration::ZERO,
            missed_logged: HashMap::new(),
            drop_logged: None,
            published: HashMap::new(),
            descriptors_seen: HashMap::new(),
            hub: None,
            anomalies: Arc::new(AnomalyBoard::default()),
            capture: None,
        }
    }

    pub async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut results: mpsc::UnboundedReceiver<PollDone>,
    ) {
        self.health.alive.store(true, Ordering::Relaxed);
        let mut pace = tokio::time::interval(PACE);
        pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let shutdown_reply = loop {
            let now = self.clock.now();
            let wake = self.engine.next_wakeup();
            // With nothing scheduled the loop still wakes on commands, results and the pace.
            let until = wake.unwrap_or(now + TimeDelta::hours(1)).max(now);
            let sleep = self.clock.sleep_until(until);
            let mut lag = 0;
            // Set by the branch that woke the loop, so that the time spent waiting is not
            // counted as work.
            let woke: std::time::Instant;
            tokio::select! {
                biased;
                cmd = commands.recv() => match cmd {
                    None => break None,
                    Some(Command::Shutdown(reply)) => break Some(reply),
                    Some(c) => {
                        woke = std::time::Instant::now();
                        self.command(c)
                    }
                },
                Some(done) = results.recv() => {
                    woke = std::time::Instant::now();
                    let input = Input::PollFinished {
                        sensor: done.sensor,
                        poll: done.poll,
                        started: done.started,
                        finished: done.finished,
                        outcome: done.outcome,
                    };
                    let now = self.clock.now();
                    let effects = self.engine.handle(now, input);
                    self.apply(now, effects, Some(done.sensor));
                }
                () = sleep => {
                    woke = std::time::Instant::now();
                    let now = self.clock.now();
                    if let Some(w) = wake {
                        lag = (now - w).num_milliseconds();
                    }
                    let effects = self.engine.handle(now, Input::Tick);
                    self.apply(now, effects, None);
                }
                _ = pace.tick() => {
                    woke = std::time::Instant::now();
                    self.since_snapshot += PACE;
                    if self.dirty && self.since_snapshot >= self.snapshot_every {
                        self.snapshot();
                    }
                }
            }
            self.health.iteration(self.clock.now(), lag);
            crate::telemetry::loop_iteration(woke.elapsed().as_secs_f64());
        };
        // Shutdown: stop polls and queue a last snapshot behind every effect so far. It is
        // saved only if the journal drains up to it.
        self.poller.cancel_all();
        if let Some(job) = self.snapshot_job() {
            self.journal.push_snapshot(job);
        }
        self.health.alive.store(false, Ordering::Relaxed);
        if let Some(r) = shutdown_reply {
            let _ = r.send(());
        }
    }

    fn command(&mut self, c: Command) {
        let now = self.clock.now();
        match c {
            Command::Config(b) => self.configure(now, b),
            Command::Control { input, reply } => {
                let effects = self.engine.handle(now, input);
                let rejected = effects.iter().find_map(|e| match e {
                    Effect::ControlRejected(r) => Some(*r),
                    _ => None,
                });
                self.apply(now, effects, None);
                let _ = reply.send(match rejected {
                    Some(r) => Err(r),
                    None => Ok(()),
                });
            }
            Command::ClearState { sensor, reply } => {
                self.poller.clear_state(sensor);
                let _ = reply.send(());
            }
            Command::Sync(reply) => self.journal.push(JournalItem::Barrier(reply)),
            Command::Shutdown(_) => {}
            Command::RemoteResult { done, reply } => {
                let sensor = done.sensor;
                self.capture = Some((HashSet::from([sensor]), Vec::new()));
                let effects = self.engine.handle(
                    now,
                    Input::PollFinished {
                        sensor,
                        poll: done.poll,
                        started: done.started,
                        finished: done.finished,
                        outcome: done.outcome,
                    },
                );
                self.apply(now, effects, Some(sensor));
                // Empty when the engine had already given up on the poll (its deadline passed
                // or it was cancelled): a late answer is dropped, as a local one would be.
                let scans = self.capture.take().map(|(_, v)| v).unwrap_or_default();
                let _ = reply.send(scans);
            }
            Command::Replay { samples, reply } => {
                let sensors: HashSet<SensorId> = samples.iter().map(|s| s.sensor).collect();
                self.capture = Some((sensors, Vec::new()));
                for r in samples {
                    let effects = self.engine.handle(
                        now,
                        Input::ReplayedSample {
                            sensor: r.sensor,
                            started: r.started,
                            finished: r.finished,
                            outcome: r.outcome,
                        },
                    );
                    self.apply(now, effects, None);
                }
                let scans = self.capture.take().map(|(_, v)| v).unwrap_or_default();
                let _ = reply.send(scans);
            }
            Command::Abandon { polls } => {
                for (sensor, poll) in polls {
                    let effects = self
                        .engine
                        .handle(now, Input::PollAbandoned { sensor, poll });
                    self.apply(now, effects, Some(sensor));
                }
            }
        }
    }

    fn configure(&mut self, now: Timestamp, b: Arc<Bundle>) {
        match self.engine.apply_config(now, b.config.clone()) {
            Ok(effects) => {
                self.revision = b.revision;
                self.health
                    .config_revision
                    .store(b.revision, Ordering::Relaxed);
                self.health.set_config_error(None);
                let keep: HashSet<SensorId> = b.sensors.keys().copied().collect();
                self.poller.retain_states(&keep);
                self.status.retain(&keep);
                self.published.retain(|k, _| keep.contains(k));
                self.descriptors_seen.retain(|k, _| keep.contains(k));
                // Polls started by these effects must see the new parameters and addresses.
                self.bundle_tx.send_replace(b);
                self.apply(now, effects, None);
            }
            Err(errors) => {
                let msg = errors
                    .iter()
                    .map(|e| format!("{e:?}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::error!(revision = b.revision, errors = %msg, "configuration refused by the engine; keeping the previous one");
                self.health
                    .set_config_error(Some(format!("revision {} refused: {msg}", b.revision)));
            }
        }
    }

    /// Carry out effects in order, then refresh the status rows of every sensor they touched.
    pub fn apply(&mut self, now: Timestamp, effects: Vec<Effect>, polled: Option<SensorId>) {
        let mut touched: HashSet<SensorId> = HashSet::new();
        let mut changed: HashSet<SensorId> = HashSet::new();
        if let Some(s) = polled {
            touched.insert(s);
        }
        if !effects.is_empty() {
            self.dirty = true;
        }
        let mut abandoned = Vec::new();
        for e in effects {
            match e {
                Effect::StartPoll(req) => match &self.hub {
                    // A refused credential is answered here, never by the probe; see
                    // `poller::refusal`.
                    Some(hub) if hub.is_remote(req.probe) && !self.poller.refuses(req.sensor) => {
                        if !hub.start(&req) {
                            abandoned.push((req.sensor, req.poll));
                        }
                    }
                    _ => self.poller.start(req),
                },
                Effect::CancelPoll { sensor, poll } => {
                    self.poller.cancel(sensor, poll);
                    if let Some(hub) = &self.hub {
                        hub.cancel(sensor, poll);
                    }
                }
                Effect::RecordSample(s) => {
                    touched.insert(s.sensor);
                    let (outcome, channels) = match s.outcome {
                        PollOutcome::Ok {
                            channels,
                            descriptors,
                            events,
                            ..
                        } => {
                            self.note_descriptors(s.sensor, s.started, descriptors);
                            if !events.is_empty() {
                                self.journal.push(JournalItem::Events {
                                    sensor: s.sensor,
                                    events: events.into_vec(),
                                });
                            }
                            (ScanOutcome::Ok, channels)
                        }
                        PollOutcome::Failed { kind, .. } => (ScanOutcome::Failed(kind), Vec::new()),
                    };
                    let scan = Scan {
                        sensor_id: s.sensor,
                        ts: s.started,
                        outcome,
                        health: s.health,
                        duration_ms: s.duration_ms.clamp(0, i64::from(u32::MAX)) as u32,
                        channels,
                    };
                    match &mut self.capture {
                        Some((sensors, scans)) if sensors.contains(&scan.sensor_id) => {
                            scans.push(scan);
                        }
                        _ => self.push_sample(now, scan),
                    }
                }
                Effect::IntervalMissed {
                    sensor,
                    slot,
                    total,
                } => {
                    touched.insert(sensor);
                    let due = self
                        .missed_logged
                        .get(&sensor)
                        .is_none_or(|t| now - *t >= MISSED_LOG_EVERY);
                    if due {
                        self.missed_logged.insert(sensor, now);
                        self.journal.push(JournalItem::Missed {
                            sensor,
                            slot,
                            total,
                        });
                    }
                }
                Effect::SensorStateChanged { sensor, .. } => {
                    touched.insert(sensor);
                    changed.insert(sensor);
                }
                Effect::ControlRejected(_) => {}
                // Shown, never paged: the board and the status event are all an anomaly
                // reaches. The timeline entry comes separately as `Effect::Timeline`.
                Effect::AnomalyStarted(rec) => {
                    touched.insert(rec.sensor);
                    changed.insert(rec.sensor);
                    self.anomalies.start(rec);
                }
                Effect::AnomalyEnded {
                    sensor, channel, ..
                } => {
                    touched.insert(sensor);
                    changed.insert(sensor);
                    self.anomalies.end(sensor, &channel);
                }
                Effect::IncidentOpened(inc) => {
                    if let probeward_engine::IncidentSubject::Sensor { sensor, .. } = inc.subject {
                        touched.insert(sensor);
                    }
                    self.journal
                        .push(JournalItem::Effect(Box::new(Effect::IncidentOpened(inc))));
                }
                other => self.journal.push(JournalItem::Effect(Box::new(other))),
            }
        }
        let active = if touched.is_empty() {
            Vec::new()
        } else {
            self.anomalies.all()
        };
        for s in touched {
            if let Some(view) = self.engine.sensor(s) {
                let row = status_row(&view, now);
                // The state can stay the same while what an operator watches moves on: the
                // second failure in a row opens the incident, or the error text changes.
                let head = headline(&row);
                let news = changed.contains(&s) || self.published.get(&s) != Some(&head);
                let event = news.then(|| ServerEvent::SensorStatusChanged {
                    sensor_id: s.0,
                    status: SensorStatusDto {
                        anomalies: anomalies_of(&active, s),
                        ..SensorStatusDto::from(&row)
                    },
                });
                if news {
                    self.published.insert(s, head);
                }
                // Stored first, so a client that refetches on the event reads this row.
                self.status.put(row);
                if let Some(e) = event {
                    self.events.publish(e);
                }
            }
        }
        // A remote probe without a session cannot take the poll: hand it straight back, so it
        // is neither a sample nor a failure (see `Input::PollAbandoned`).
        for (sensor, poll) in abandoned {
            let effects = self
                .engine
                .handle(now, Input::PollAbandoned { sensor, poll });
            self.apply(now, effects, Some(sensor));
        }
    }

    /// Hand channel names and units a poll reported to the journal, but only the ones that
    /// differ from what was last handed over, so a steady sensor writes nothing. The latest
    /// poll wins in the store by the time the poll started, so a late replay cannot undo it.
    fn note_descriptors(
        &mut self,
        sensor: SensorId,
        started: Timestamp,
        descriptors: Box<[ChannelDescriptor]>,
    ) {
        if descriptors.is_empty() {
            return;
        }
        let seen = self.descriptors_seen.entry(sensor).or_default();
        let changed: Vec<ChannelDescriptor> = descriptors
            .into_iter()
            .filter(|d| {
                let now = (d.name.clone(), d.unit.clone());
                seen.insert(d.key.clone(), now.clone()) != Some(now)
            })
            .collect();
        if !changed.is_empty() {
            self.journal.push(JournalItem::Descriptors {
                sensor,
                descriptors: changed,
                observed_at: started,
            });
        }
    }

    fn push_sample(&mut self, now: Timestamp, scan: Scan) {
        match self.samples.try_send(scan) {
            Ok(()) => {
                self.health.samples_queued.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.health.samples_dropped.fetch_add(1, Ordering::Relaxed);
                if self
                    .drop_logged
                    .is_none_or(|t| now - t >= TimeDelta::minutes(1))
                {
                    self.drop_logged = Some(now);
                    tracing::warn!(
                        dropped = self.health.samples_dropped.load(Ordering::Relaxed),
                        "the sample queue is full; samples are being dropped (history only, alerting is unaffected)"
                    );
                }
            }
        }
    }

    fn snapshot_job(&self) -> Option<SnapshotJob> {
        let state = self.engine.snapshot();
        match serde_json::to_vec(&state) {
            Ok(data) => Some(SnapshotJob {
                data: Arc::new(data),
                format_version: STATE_VERSION as i32,
                config_revision: self.revision,
                taken_at: state.taken_at,
            }),
            Err(e) => {
                tracing::error!(error = %e, "cannot serialise the engine snapshot");
                None
            }
        }
    }

    fn snapshot(&mut self) {
        // The one queued earlier is still behind unwritten effects; stay dirty and try later.
        if self.journal.snapshot_waiting() {
            return;
        }
        if let Some(job) = self.snapshot_job() {
            self.journal.push_snapshot(job);
            self.dirty = false;
            self.since_snapshot = Duration::ZERO;
        }
    }
}

fn unknown_text(r: &UnknownReason) -> String {
    match r {
        UnknownReason::NeverSampled => "not polled yet".into(),
        UnknownReason::Stale { .. } => "no recent result".into(),
        UnknownReason::ProbeNotReporting { .. } => "the probe is not reporting".into(),
        UnknownReason::AwaitingPollAfterPause => "polling after a pause".into(),
        UnknownReason::AwaitingPollAfterReconnect => "polling after the probe reconnected".into(),
        UnknownReason::AwaitingPollAfterSchedule => {
            "polling now that the monitoring schedule is open".into()
        }
        UnknownReason::AwaitingPollAfterMaintenance => "polling after a maintenance window".into(),
        UnknownReason::SourcesUnknown => "none of its sources can be read".into(),
        UnknownReason::CredentialUnavailable => {
            "its credential cannot be read from the external store".into()
        }
    }
}

/// The part of a status row worth an event: everything but the readings and times that move on
/// every successful poll, which clients refresh on their own.
fn headline(r: &StoreStatus) -> StoreStatus {
    let mut h = r.clone();
    h.last_values.clear();
    h.last_good_at = None;
    h.last_poll_at = None;
    h.updated_at = Timestamp::UNIX_EPOCH;
    if r.freshness == probeward_model::Freshness::Fresh {
        // A good poll's message carries its timing ("HTTP 200 in 3 ms").
        h.message = None;
    }
    h
}

/// The tree view's row for a sensor, from the engine's view of it.
pub fn status_row(v: &SensorView, now: Timestamp) -> StoreStatus {
    let h = &v.status.handling;
    let message = match &v.last_result {
        Some(r) if !r.ok => r.message.clone(),
        _ => v.last_good.as_ref().and_then(|g| g.message.clone()),
    };
    StoreStatus {
        sensor_id: v.id,
        health: v.status.health,
        freshness: v.status.freshness,
        freshness_reason: v
            .status
            .unknown_reason
            .as_ref()
            .map(unknown_text)
            .or_else(|| match (&v.last_result, v.status.freshness) {
                (Some(r), probeward_model::Freshness::CollectionFailure) => r
                    .failure
                    .and_then(|f| serde_json::to_value(f).ok())
                    .and_then(|x| x.as_str().map(|s| s.replace('_', " "))),
                _ => None,
            }),
        acknowledged: h.acknowledged,
        paused: h.paused,
        suppressed: h.suppressed_by.is_some(),
        simulated: h.simulated,
        last_values: v
            .last_good
            .as_ref()
            .map(|g| g.channels.clone())
            .unwrap_or_default(),
        last_good_at: v.last_good.as_ref().map(|g| g.finished),
        last_poll_at: v.last_result.as_ref().map(|r| r.finished),
        consecutive_failures: v.consecutive_failures,
        message,
        open_incident_id: v.open_incident.as_ref().map(|i| i.id),
        missed_intervals: v.missed_intervals,
        updated_at: now,
        maintenance: h
            .maintenance
            .as_ref()
            .map(|m| probeward_store::StatusMaintenance {
                window: m.window,
                name: m.name.clone(),
                until: m.until,
                stop_polling: m.stop_polling,
            }),
        outside_schedule: h.outside_schedule.as_ref().map(|o| {
            probeward_store::StatusOutsideSchedule {
                schedule: o.schedule,
                name: o.name.clone(),
                until: o.until,
            }
        }),
    }
}
