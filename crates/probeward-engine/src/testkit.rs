//! Scenario-test harness: a tree builder, scripted poll results and a simulated clock.
//!
//! ```
//! use probeward_engine::testkit::*;
//! use probeward_engine::{EventKind, NodeRef};
//! use probeward_model::FailureKind;
//!
//! let mut t = TreeBuilder::new();
//! let probe = t.probe("local");
//! let dev = t.device(NodeRef::Probe(probe), "web1");
//! let ping = t.sensor(dev, "ping");
//! t.master(dev, ping);
//! let mut sim = Sim::new(t.build(start()), start());
//! sim.script(ping, Script::fail_from(start() + secs(90), FailureKind::Timeout));
//! sim.run_for(secs(600));
//! assert_eq!(sim.pages(EventKind::Opened, ping), 1);
//! ```

use crate::{
    DeviceConfig, Effect, Engine, EngineConfig, EngineState, EventKind, GroupConfig, GroupParent,
    Input, NodeRef, NotificationEvent, PollId, PollRequest, ProbeConfig, PushConfig,
    ScheduleConfig, SensorConfig, TimelineKind, WindowConfig, resolve_settings,
};
use chrono::{TimeDelta, TimeZone, Utc};
use probeward_model::{
    AnomalySettings, ChannelKey, ChannelValue, DerivedSpec, DestinationId, DeviceId, FailureKind,
    GroupId, Health, Limits, LocalTime, MaintenanceWindowId, NodeSettings, NotifyRule, PollOutcome,
    ProbeId, ScheduleId, ScheduleSpec, SensorId, Timestamp, Weekday, WeeklyRange, WindowTiming,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Duration;
use uuid::Uuid;

/// The destination every probe built by [`TreeBuilder`] notifies by default.
pub const PAGER: DestinationId = DestinationId(Uuid::from_u128(0xD0D0));

/// A fixed starting instant for tests.
pub fn start() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 5, 9, 0, 0)
        .single()
        .unwrap_or_default()
}

pub fn secs(n: i64) -> TimeDelta {
    TimeDelta::seconds(n)
}

pub fn ok() -> PollOutcome {
    PollOutcome::Ok {
        channels: vec![],
        verdict: None,
        message: None,
        descriptors: Box::default(),
        events: Box::default(),
    }
}

pub fn ok_value(channel: &str, value: f64) -> PollOutcome {
    PollOutcome::Ok {
        channels: vec![ChannelValue::new(channel, value)],
        verdict: None,
        message: None,
        descriptors: Box::default(),
        events: Box::default(),
    }
}

pub fn fail(kind: FailureKind) -> PollOutcome {
    PollOutcome::failed(kind, format!("{kind:?}"))
}

pub fn down_verdict() -> PollOutcome {
    PollOutcome::Ok {
        channels: vec![],
        verdict: Some(Health::Down),
        message: Some("unexpected status".into()),
        descriptors: Box::default(),
        events: Box::default(),
    }
}

// ----- tree builder -------------------------------------------------------------------------

struct DeviceSpec {
    id: DeviceId,
    name: String,
    parent: NodeRef,
    master: Option<SensorId>,
    depends_on: Vec<SensorId>,
}

struct SensorSpec {
    id: SensorId,
    name: String,
    kind: String,
    device: DeviceId,
    limits: BTreeMap<ChannelKey, Limits>,
    anomaly: BTreeMap<ChannelKey, AnomalySettings>,
    depends_on: Vec<SensorId>,
    push: Option<PushConfig>,
    derived: Option<DerivedSpec>,
    restart_channel: Option<ChannelKey>,
}

/// Builds an [`EngineConfig`] from a tree with `NodeSettings` on every node, resolving
/// inheritance with [`resolve_settings`] exactly as the server does. Ids are deterministic.
pub struct TreeBuilder {
    next: u128,
    probes: Vec<(ProbeId, String)>,
    groups: Vec<(GroupId, String, NodeRef)>,
    devices: Vec<DeviceSpec>,
    sensors: Vec<SensorSpec>,
    settings: HashMap<NodeRef, NodeSettings>,
    schedules: Vec<ScheduleConfig>,
    windows: Vec<WindowConfig>,
}

impl Default for TreeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TreeBuilder {
    pub fn new() -> Self {
        Self {
            next: 0,
            probes: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
            sensors: Vec::new(),
            settings: HashMap::new(),
            schedules: Vec::new(),
            windows: Vec::new(),
        }
    }

    /// A named schedule.
    pub fn schedule(&mut self, name: &str, spec: ScheduleSpec) -> ScheduleId {
        let id = ScheduleId(self.id());
        self.schedules.push(ScheduleConfig {
            id,
            name: name.into(),
            spec,
        });
        id
    }

    /// A schedule open every day from `start` to `end` (`HH:MM`) in `zone`.
    pub fn daily_schedule(&mut self, name: &str, zone: &str, start: &str, end: &str) -> ScheduleId {
        self.schedule(
            name,
            ScheduleSpec {
                time_zone: zone.into(),
                ranges: vec![WeeklyRange {
                    days: Weekday::ALL.to_vec(),
                    start: start.parse().unwrap_or(LocalTime::MIDNIGHT),
                    end: end.parse().unwrap_or(LocalTime::END_OF_DAY),
                }],
                exceptions: vec![],
            },
        )
    }

    /// Replace a schedule's definition, keeping its id.
    pub fn set_schedule(&mut self, id: ScheduleId, spec: ScheduleSpec) {
        if let Some(s) = self.schedules.iter_mut().find(|s| s.id == id) {
            s.spec = spec;
        }
    }

    /// A maintenance window on `node`.
    pub fn window(
        &mut self,
        node: NodeRef,
        name: &str,
        timing: WindowTiming,
    ) -> MaintenanceWindowId {
        let id = MaintenanceWindowId(self.id());
        self.windows.push(WindowConfig {
            id,
            name: name.into(),
            node,
            timing,
            adjustment: None,
            stop_polling: false,
        });
        id
    }

    /// A one-off window on `node` from `start` to `end`.
    pub fn once(
        &mut self,
        node: NodeRef,
        name: &str,
        start: Timestamp,
        end: Timestamp,
    ) -> MaintenanceWindowId {
        self.window(node, name, WindowTiming::Once { start, end })
    }

    pub fn window_mut(&mut self, id: MaintenanceWindowId) -> Option<&mut WindowConfig> {
        self.windows.iter_mut().find(|w| w.id == id)
    }

    pub fn remove_window(&mut self, id: MaintenanceWindowId) {
        self.windows.retain(|w| w.id != id);
    }

    fn id(&mut self) -> Uuid {
        self.next += 1;
        Uuid::from_u128(0x5000_0000_0000_0000_0000_0000_0000_0000 + self.next)
    }

    /// A probe that notifies [`PAGER`] by default.
    pub fn probe(&mut self, name: &str) -> ProbeId {
        let id = ProbeId(self.id());
        self.probes.push((id, name.into()));
        self.settings.insert(
            NodeRef::Probe(id),
            NodeSettings {
                notify: Some(vec![NotifyRule {
                    destination: PAGER,
                    on_warning: false,
                    schedule: None,
                }]),
                ..Default::default()
            },
        );
        id
    }

    /// A group under a probe or another group.
    pub fn group(&mut self, parent: NodeRef, name: &str) -> GroupId {
        let id = GroupId(self.id());
        self.groups.push((id, name.into(), parent));
        id
    }

    /// A device under a probe or a group.
    pub fn device(&mut self, parent: NodeRef, name: &str) -> DeviceId {
        let id = DeviceId(self.id());
        self.devices.push(DeviceSpec {
            id,
            name: name.into(),
            parent,
            master: None,
            depends_on: Vec::new(),
        });
        id
    }

    /// A sensor named after its kind.
    pub fn sensor(&mut self, device: DeviceId, kind: &str) -> SensorId {
        let id = SensorId(self.id());
        self.sensors.push(SensorSpec {
            id,
            name: kind.into(),
            kind: kind.into(),
            device,
            limits: BTreeMap::new(),
            anomaly: BTreeMap::new(),
            depends_on: Vec::new(),
            push: None,
            derived: None,
            restart_channel: None,
        });
        id
    }

    /// Name the channel whose value above zero says the monitored system restarted, as the
    /// sensor template does for the uptime sensors.
    pub fn restart_channel(&mut self, sensor: SensorId, channel: &str) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            s.restart_channel = Some(ChannelKey::new(channel));
        }
    }

    /// Give a sensor a name other than its kind, for messages that name their sources.
    pub fn name_sensor(&mut self, sensor: SensorId, name: &str) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            s.name = name.into();
        }
    }

    /// A derived sensor (a combined sensor or a business process): never polled, computed by
    /// the engine from the sensors its parameters name. Its kind follows the parameters.
    pub fn derived_sensor(&mut self, device: DeviceId, name: &str, spec: DerivedSpec) -> SensorId {
        let kind = match spec {
            DerivedSpec::Combined(_) => probeward_model::COMBINED_KIND,
            DerivedSpec::Process(_) => probeward_model::BUSINESS_PROCESS_KIND,
        };
        let id = self.sensor(device, kind);
        self.name_sensor(id, name);
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == id) {
            s.derived = Some(spec);
        }
        id
    }

    /// Replace a derived sensor's parameters, as an operator editing it would.
    pub fn set_derived(&mut self, sensor: SensorId, spec: DerivedSpec) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            s.derived = Some(spec);
        }
    }

    /// A sensor of kind `http_push` that is never polled: its sender reports on its own.
    /// The expected interval comes from the node settings like any sensor's.
    pub fn push_sensor(
        &mut self,
        device: DeviceId,
        grace_secs: u64,
        stale_is_failure: bool,
    ) -> SensorId {
        let id = self.sensor(device, "http_push");
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == id) {
            s.push = Some(PushConfig {
                grace: Duration::from_secs(grace_secs),
                stale_is_failure,
            });
        }
        id
    }

    pub fn settings(&mut self, node: NodeRef) -> &mut NodeSettings {
        self.settings.entry(node).or_default()
    }

    /// Shorthand for the settings most scenarios change.
    pub fn timing(&mut self, node: NodeRef, interval: u32, failure_count: u32, repeat: u32) {
        let s = self.settings(node);
        s.interval_secs = Some(interval);
        s.failure_count = Some(failure_count);
        s.repeat_interval_secs = Some(repeat);
    }

    pub fn limits(&mut self, sensor: SensorId, channel: &str, limits: Limits) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            s.limits.insert(ChannelKey::new(channel), limits);
        }
    }

    /// Watch a channel for anomalies; an `off` direction removes it again.
    pub fn anomaly(&mut self, sensor: SensorId, channel: &str, settings: AnomalySettings) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            if settings.is_off() {
                s.anomaly.remove(&ChannelKey::new(channel));
            } else {
                s.anomaly.insert(ChannelKey::new(channel), settings);
            }
        }
    }

    pub fn master(&mut self, device: DeviceId, sensor: SensorId) {
        if let Some(d) = self.devices.iter_mut().find(|d| d.id == device) {
            d.master = Some(sensor);
        }
    }

    pub fn device_depends_on(&mut self, device: DeviceId, sensor: SensorId) {
        if let Some(d) = self.devices.iter_mut().find(|d| d.id == device) {
            d.depends_on.push(sensor);
        }
    }

    pub fn sensor_depends_on(&mut self, sensor: SensorId, dependency: SensorId) {
        if let Some(s) = self.sensors.iter_mut().find(|s| s.id == sensor) {
            s.depends_on.push(dependency);
        }
    }

    pub fn remove_sensor(&mut self, sensor: SensorId) {
        self.sensors.retain(|s| s.id != sensor);
        for d in &mut self.devices {
            if d.master == Some(sensor) {
                d.master = None;
            }
            d.depends_on.retain(|x| *x != sensor);
        }
        for s in &mut self.sensors {
            s.depends_on.retain(|x| *x != sensor);
        }
    }

    fn path_to(&self, node: NodeRef) -> Vec<NodeRef> {
        let mut path = vec![node];
        let mut cur = node;
        loop {
            let parent = match cur {
                NodeRef::Probe(_) => break,
                NodeRef::Group(g) => self.groups.iter().find(|x| x.0 == g).map(|x| x.2),
                NodeRef::Device(d) => self.devices.iter().find(|x| x.id == d).map(|x| x.parent),
                NodeRef::Sensor(s) => self
                    .sensors
                    .iter()
                    .find(|x| x.id == s)
                    .map(|x| NodeRef::Device(x.device)),
            };
            match parent {
                Some(p) => {
                    path.push(p);
                    cur = p;
                }
                None => break,
            }
        }
        path.reverse();
        path
    }

    /// Resolve the tree into an engine configuration as of `now`.
    pub fn build(&self, now: Timestamp) -> EngineConfig {
        let empty = NodeSettings::default();
        let resolve = |node: NodeRef| {
            let path = self.path_to(node);
            let levels: Vec<(NodeRef, &NodeSettings)> = path
                .iter()
                .map(|n| (*n, self.settings.get(n).unwrap_or(&empty)))
                .collect();
            resolve_settings(&levels, now)
        };
        let probe_of = |node: NodeRef| match self.path_to(node).first() {
            Some(NodeRef::Probe(p)) => *p,
            _ => ProbeId(Uuid::nil()),
        };
        let probes = self
            .probes
            .iter()
            .map(|(id, name)| {
                let e = resolve(NodeRef::Probe(*id));
                ProbeConfig {
                    id: *id,
                    name: name.clone(),
                    repeat_interval: e.repeat_interval(),
                    notify: e.notify.value,
                }
            })
            .collect();
        let groups = self
            .groups
            .iter()
            .map(|(id, name, parent)| GroupConfig {
                id: *id,
                name: name.clone(),
                parent: match parent {
                    NodeRef::Group(g) => GroupParent::Group(*g),
                    _ => GroupParent::Probe(probe_of(*parent)),
                },
            })
            .collect();
        let devices = self
            .devices
            .iter()
            .map(|d| DeviceConfig {
                id: d.id,
                name: d.name.clone(),
                probe: probe_of(NodeRef::Device(d.id)),
                group: match d.parent {
                    NodeRef::Group(g) => Some(g),
                    _ => None,
                },
                master_check: d.master,
                depends_on: d.depends_on.clone(),
                max_concurrent_polls: resolve(NodeRef::Device(d.id)).max_concurrent_polls.value,
                settle: Duration::from_secs(
                    resolve(NodeRef::Device(d.id)).settle_secs.value.into(),
                ),
            })
            .collect();
        let sensors = self
            .sensors
            .iter()
            .map(|s| {
                let e = resolve(NodeRef::Sensor(s.id));
                SensorConfig {
                    id: s.id,
                    name: s.name.clone(),
                    kind: s.kind.clone(),
                    device: s.device,
                    interval: e.interval(),
                    timeout: e.timeout(),
                    failure_count: e.failure_count.value,
                    repeat_interval: e.repeat_interval(),
                    limits: s.limits.clone(),
                    anomaly: s.anomaly.clone(),
                    notify: e.notify.value,
                    pause: e.pause.map(|p| p.value),
                    depends_on: s.depends_on.clone(),
                    push: s.push,
                    monitoring_schedule: e.monitoring_schedule.value,
                    derived: s.derived.clone(),
                    restart_channel: s.restart_channel.clone(),
                }
            })
            .collect();
        EngineConfig {
            probes,
            groups,
            devices,
            sensors,
            schedules: self.schedules.clone(),
            windows: self.windows.clone(),
        }
    }
}

// ----- scripted polls ---------------------------------------------------------------------

/// What one scripted poll does.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// Report `outcome` after `after`.
    Result {
        outcome: PollOutcome,
        after: Duration,
    },
    /// Never report anything; the engine's deadline must fire.
    Hang,
}

impl Step {
    pub fn quick(outcome: PollOutcome) -> Step {
        Step::Result {
            outcome,
            after: Duration::from_millis(100),
        }
    }
}

type StepFn = Box<dyn FnMut(&PollRequest) -> Step>;

/// How a sensor's polls behave.
pub enum Script {
    /// The same step every time.
    Always(Step),
    /// These steps in order, then `then` forever.
    Sequence { steps: VecDeque<Step>, then: Step },
    /// Anything, as a function of the poll request (its start time, reason, ...).
    Func(StepFn),
}

impl Script {
    pub fn up() -> Script {
        Script::Always(Step::quick(ok()))
    }
    pub fn failing(kind: FailureKind) -> Script {
        Script::Always(Step::quick(fail(kind)))
    }
    pub fn sequence(steps: Vec<PollOutcome>, then: PollOutcome) -> Script {
        Script::Sequence {
            steps: steps.into_iter().map(Step::quick).collect(),
            then: Step::quick(then),
        }
    }
    /// Up before `at`, failing with `kind` from `at` on (by poll start time).
    pub fn fail_from(at: Timestamp, kind: FailureKind) -> Script {
        Script::func(move |r| {
            if r.started >= at {
                Step::quick(fail(kind))
            } else {
                Step::quick(ok())
            }
        })
    }
    /// Failing with `kind` in `[from, until)`, up otherwise.
    pub fn fail_between(from: Timestamp, until: Timestamp, kind: FailureKind) -> Script {
        Script::func(move |r| {
            if r.started >= from && r.started < until {
                Step::quick(fail(kind))
            } else {
                Step::quick(ok())
            }
        })
    }
    pub fn func(f: impl FnMut(&PollRequest) -> Step + 'static) -> Script {
        Script::Func(Box::new(f))
    }

    fn next(&mut self, req: &PollRequest) -> Step {
        match self {
            Script::Always(s) => s.clone(),
            Script::Sequence { steps, then } => steps.pop_front().unwrap_or_else(|| then.clone()),
            Script::Func(f) => f(req),
        }
    }
}

// ----- the simulator ----------------------------------------------------------------------

/// The engine on a simulated clock, with scripted polls.
pub struct Sim {
    pub engine: Engine,
    pub now: Timestamp,
    scripts: HashMap<SensorId, Script>,
    inflight: BTreeMap<(Timestamp, u64), (SensorId, PollId, Timestamp, PollOutcome)>,
    seq: u64,
    /// Every effect with the time it was emitted (unless logging is off).
    pub log: Vec<(Timestamp, Effect)>,
    logging: bool,
    /// Counters that are kept even with logging off.
    pub polls_started: u64,
    pub effects_seen: u64,
    pub max_inflight: usize,
}

impl Sim {
    pub fn new(config: EngineConfig, now: Timestamp) -> Sim {
        Self::with_state(config, None, now)
    }

    pub fn with_state(config: EngineConfig, state: Option<EngineState>, now: Timestamp) -> Sim {
        let (engine, effects) = match Engine::new(config, state, now) {
            Ok(x) => x,
            Err(e) => panic!("engine rejected the test configuration: {e}"),
        };
        let mut sim = Sim {
            engine,
            now,
            scripts: HashMap::new(),
            inflight: BTreeMap::new(),
            seq: 0,
            log: Vec::new(),
            logging: true,
            polls_started: 0,
            effects_seen: 0,
            max_inflight: 0,
        };
        sim.absorb(effects);
        sim
    }

    /// Restart: snapshot the engine, round-trip the snapshot through JSON, drop everything in flight, and build a new engine from the
    /// snapshot at `now` (the simulated downtime is `now - self.now`). Scripts are kept.
    pub fn restart(&mut self, config: EngineConfig, now: Timestamp) {
        let state = self.engine.snapshot();
        let restored = match serde_json_roundtrip(&state) {
            Some(s) => s,
            None => panic!("snapshot did not survive a JSON round trip"),
        };
        self.inflight.clear();
        let (engine, effects) = match Engine::new(config, Some(restored), now) {
            Ok(x) => x,
            Err(e) => panic!("restore failed: {e}"),
        };
        self.engine = engine;
        self.now = now;
        self.absorb(effects);
    }

    /// Keep counters only; for large runs.
    pub fn set_logging(&mut self, on: bool) {
        self.logging = on;
    }

    pub fn script(&mut self, sensor: SensorId, script: Script) {
        self.scripts.insert(sensor, script);
    }

    /// Feed an input at the current simulated time.
    pub fn input(&mut self, input: Input) -> Vec<Effect> {
        let effects = self.engine.handle(self.now, input);
        self.absorb(effects.clone());
        effects
    }

    pub fn apply_config(&mut self, config: EngineConfig) {
        match self.engine.apply_config(self.now, config) {
            Ok(effects) => self.absorb(effects),
            Err(e) => panic!("configuration rejected: {e:?}"),
        }
    }

    pub fn run_for(&mut self, d: TimeDelta) {
        let until = self.now + d;
        self.run_until(until);
    }

    /// Advance the clock to `until`, delivering poll results and ticks as they fall due.
    pub fn run_until(&mut self, until: Timestamp) {
        let mut guard: u64 = 0;
        loop {
            guard += 1;
            assert!(guard < 200_000_000, "simulation does not settle");
            let next_engine = self.engine.next_wakeup();
            let next_result = self.inflight.keys().next().map(|k| k.0);
            let next = match (next_engine, next_result) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => break,
            };
            if next > until {
                break;
            }
            self.now = self.now.max(next);
            if next_result == Some(next) {
                let mut batch = Vec::new();
                while let Some(entry) = self.inflight.first_entry() {
                    if entry.key().0 != next {
                        break;
                    }
                    batch.push(entry.remove());
                }
                for (sensor, poll, started, outcome) in batch {
                    let input = Input::PollFinished {
                        sensor,
                        poll,
                        started,
                        finished: next,
                        outcome,
                    };
                    let effects = self.engine.handle(self.now, input);
                    self.absorb(effects);
                }
            } else {
                let effects = self.engine.handle(self.now, Input::Tick);
                self.absorb(effects);
            }
        }
        self.now = self.now.max(until);
    }

    fn absorb(&mut self, effects: Vec<Effect>) {
        for e in effects {
            self.effects_seen += 1;
            if let Effect::StartPoll(req) = &e {
                self.polls_started += 1;
                let step = match self.scripts.get_mut(&req.sensor) {
                    Some(s) => s.next(req),
                    None => Step::quick(ok()),
                };
                if let Step::Result { outcome, after } = step {
                    let after = TimeDelta::from_std(after).unwrap_or(TimeDelta::zero());
                    self.seq += 1;
                    self.inflight.insert(
                        (req.started + after, self.seq),
                        (req.sensor, req.poll, req.started, outcome),
                    );
                    self.max_inflight = self.max_inflight.max(self.inflight.len());
                }
            }
            if self.logging {
                self.log.push((self.now, e));
            }
        }
    }

    pub fn clear_log(&mut self) {
        self.log.clear();
    }

    // ----- assertions helpers -----

    pub fn notifications(&self) -> Vec<&NotificationEvent> {
        self.log
            .iter()
            .filter_map(|(_, e)| match e {
                Effect::Notify(n) => Some(n.as_ref()),
                _ => None,
            })
            .collect()
    }

    /// Notifications of `kind` about `sensor` (real and simulated alike).
    pub fn pages(&self, kind: EventKind, sensor: SensorId) -> usize {
        self.notifications()
            .iter()
            .filter(|n| n.kind == kind && n.sensor.as_ref().is_some_and(|s| s.id == sensor))
            .count()
    }

    /// All notifications of `kind`, about anything.
    pub fn pages_of(&self, kind: EventKind) -> usize {
        self.notifications()
            .iter()
            .filter(|n| n.kind == kind)
            .count()
    }

    pub fn polls_of(&self, sensor: SensorId) -> Vec<&PollRequest> {
        self.log
            .iter()
            .filter_map(|(_, e)| match e {
                Effect::StartPoll(r) if r.sensor == sensor => Some(r),
                _ => None,
            })
            .collect()
    }

    pub fn timeline_for(&self, sensor: SensorId) -> Vec<&TimelineKind> {
        self.log
            .iter()
            .filter_map(|(_, e)| match e {
                Effect::Timeline(t) if t.sensor == Some(sensor) => Some(&t.kind),
                _ => None,
            })
            .collect()
    }

    pub fn effects(&self) -> impl Iterator<Item = &Effect> {
        self.log.iter().map(|(_, e)| e)
    }
}

fn serde_json_roundtrip(state: &EngineState) -> Option<EngineState> {
    let json = serde_json::to_string(state).ok()?;
    serde_json::from_str(&json).ok()
}
