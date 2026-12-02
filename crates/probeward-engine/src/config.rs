//! The resolved configuration snapshot the engine runs on, and its validation.

use crate::calendar::{CompiledSchedule, CompiledWindow};
use crate::inherit::NodeRef;
use probeward_model::{
    AnomalySettings, ChannelKey, DerivedSpec, DeviceId, GroupId, Limits, MaintenanceAdjustment,
    MaintenanceWindowId, NotifyRule, Pause, ProbeId, ScheduleId, ScheduleSpec, SensorId,
    WindowTiming,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::Duration;

/// The resolved tree, handed to the engine by the caller.
///
/// "Resolved" means inheritance has already been applied (see [`crate::resolve_settings`]):
/// every sensor carries its effective interval, timeout, failure count, repeat interval, notify
/// rules and pause. The engine never looks at raw `NodeSettings`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngineConfig {
    pub probes: Vec<ProbeConfig>,
    pub groups: Vec<GroupConfig>,
    pub devices: Vec<DeviceConfig>,
    pub sensors: Vec<SensorConfig>,
    /// Every schedule a sensor or notify rule refers to.
    pub schedules: Vec<ScheduleConfig>,
    /// Every maintenance window, on whichever node it is attached to.
    pub windows: Vec<WindowConfig>,
}

/// A named weekly schedule, used as a monitoring schedule or a notification schedule.
#[derive(Clone, Debug, PartialEq)]
pub struct ScheduleConfig {
    pub id: ScheduleId,
    pub name: String,
    pub spec: ScheduleSpec,
}

/// A maintenance window. It covers its node and everything below it.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowConfig {
    pub id: MaintenanceWindowId,
    pub name: String,
    pub node: NodeRef,
    pub timing: WindowTiming,
    /// End early or extend of one occurrence of a recurring window.
    pub adjustment: Option<MaintenanceAdjustment>,
    /// Stop polling during the window, as a pause does. Off: polling and history continue.
    pub stop_polling: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProbeConfig {
    pub id: ProbeId,
    pub name: String,
    /// Who is paged when this probe stops reporting (the probe node's effective notify rules).
    pub notify: Vec<NotifyRule>,
    /// Repeat interval for the probe incident. Zero disables repeats.
    pub repeat_interval: Duration,
}

/// Where a group hangs in the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupParent {
    Probe(ProbeId),
    Group(GroupId),
}

/// Groups organise ownership and settings. They are carried only so that notifications can name
/// the group path; group membership never implies a dependency.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupConfig {
    pub id: GroupId,
    pub name: String,
    pub parent: GroupParent,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceConfig {
    pub id: DeviceId,
    pub name: String,
    pub probe: ProbeId,
    /// The group the device sits in, or `None` when it hangs directly under the probe.
    pub group: Option<GroupId>,
    /// The device's master check (its ping sensor, or its first reachability sensor). While it
    /// is confirmed failing, the device's other sensors are suppressed.
    pub master_check: Option<SensorId>,
    /// Explicit dependencies of the whole device on chosen health-check sensors, usually on
    /// another device (for example the upstream switch's ping).
    pub depends_on: Vec<SensorId>,
    /// Concurrent polls allowed against this device (effective value at the device node).
    pub max_concurrent_polls: u32,
    /// How long the device settles after its master check or something it depends on
    /// recovers, or a sensor reports a restart. Zero turns settling off.
    pub settle: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SensorConfig {
    pub id: SensorId,
    pub name: String,
    /// Sensor kind, e.g. `ping` or `snmp_cpu`. Passed through to `StartPoll` untouched.
    pub kind: String,
    pub device: DeviceId,
    pub interval: Duration,
    /// Clamped below the interval by the engine if the caller did not already.
    pub timeout: Duration,
    /// Consecutive failing polls before an incident opens. At least 1.
    pub failure_count: u32,
    /// Zero disables repeat notifications.
    pub repeat_interval: Duration,
    /// Limits per channel. Channels without an entry never affect health.
    pub limits: BTreeMap<ChannelKey, Limits>,
    /// Anomaly detection per channel. Only channels whose direction is not `off` are listed.
    /// Anomalies are shown but never change `health`, never page and never reach derived
    /// sensors; see `docs/anomaly-detection.md`.
    pub anomaly: BTreeMap<ChannelKey, AnomalySettings>,
    pub notify: Vec<NotifyRule>,
    /// The effective pause (the longest-lasting active pause on the sensor's path), if any.
    /// A pause whose `until` has passed is ignored; the engine tracks expiry itself.
    pub pause: Option<Pause>,
    /// Explicit dependencies of this one sensor on chosen health-check sensors.
    pub depends_on: Vec<SensorId>,
    /// Set for a sensor whose results arrive by inbound push instead of being polled. The
    /// sensor's `interval` is then the interval the sender is expected to report at.
    pub push: Option<PushConfig>,
    /// The effective monitoring schedule: outside it the sensor is not polled.
    pub monitoring_schedule: Option<ScheduleId>,
    /// Set for a sensor whose result the engine computes from other sensors (a combined sensor
    /// or a business process). It is never polled; its interval is how often it is evaluated.
    pub derived: Option<DerivedSpec>,
    /// The channel whose value above zero in a good sample says the monitored system has just
    /// restarted. The engine does not know what any channel means: the sensor template names
    /// this one (`restart_channel`), the caller copies it here, and a restart starts settling
    /// on the device.
    pub restart_channel: Option<ChannelKey>,
}

/// How the engine treats a sensor whose values are pushed to it ([`crate::Input::Pushed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushConfig {
    /// How long after the expected interval a push may still arrive before the sensor is
    /// considered silent.
    pub grace: Duration,
    /// Count each silent interval as a failed poll, so that the sensor's failure count can
    /// open an incident. Off: a silent sensor only becomes `Unknown` (stale) with its reason.
    pub stale_is_failure: bool,
}

impl SensorConfig {
    /// A sensor with built-in default settings, for callers that fill in the rest by hand.
    pub fn new(id: SensorId, device: DeviceId, kind: impl Into<String>) -> Self {
        use probeward_model::NodeSettings as N;
        Self {
            id,
            name: String::new(),
            kind: kind.into(),
            device,
            interval: Duration::from_secs(N::DEFAULT_INTERVAL_SECS.into()),
            timeout: Duration::from_secs(N::DEFAULT_TIMEOUT_SECS.into()),
            failure_count: N::DEFAULT_FAILURE_COUNT,
            repeat_interval: Duration::from_secs(N::DEFAULT_REPEAT_INTERVAL_SECS.into()),
            limits: BTreeMap::new(),
            anomaly: BTreeMap::new(),
            notify: Vec::new(),
            pause: None,
            depends_on: Vec::new(),
            push: None,
            monitoring_schedule: None,
            derived: None,
            restart_channel: None,
        }
    }
}

/// How a sensor came to depend on another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    /// The device's master check (automatic).
    MasterCheck,
    /// An explicit dependency set on the device.
    Device,
    /// An explicit dependency set on the sensor itself.
    Sensor,
}

/// The direct dependencies of a sensor, in a fixed order: master check, device dependencies,
/// sensor dependencies. Duplicates and self-references from device-level settings are dropped.
pub(crate) fn effective_dependencies(
    sensor: &SensorConfig,
    device: &DeviceConfig,
) -> Vec<(SensorId, DependencyKind)> {
    let mut out: Vec<(SensorId, DependencyKind)> = Vec::new();
    let mut push = |id: SensorId, kind| {
        if !out.iter().any(|(d, _)| *d == id) {
            out.push((id, kind));
        }
    };
    if let Some(m) = device.master_check
        && m != sensor.id
    {
        push(m, DependencyKind::MasterCheck);
    }
    for d in &device.depends_on {
        if *d != sensor.id {
            push(*d, DependencyKind::Device);
        }
    }
    // A sensor naming itself is kept so validation reports it as a cycle.
    for d in &sensor.depends_on {
        push(*d, DependencyKind::Sensor);
    }
    out
}

/// A reason a configuration cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    DuplicateId {
        id: String,
    },
    UnknownProbe {
        referenced_by: String,
        probe: ProbeId,
    },
    UnknownGroup {
        referenced_by: String,
        group: GroupId,
    },
    GroupCycle {
        group: GroupId,
    },
    /// A device's group belongs to a different probe than the device.
    GroupProbeMismatch {
        device: DeviceId,
    },
    UnknownDevice {
        sensor: SensorId,
        device: DeviceId,
    },
    /// The master check must be one of the device's own sensors.
    MasterCheckNotOnDevice {
        device: DeviceId,
        sensor: SensorId,
    },
    UnknownDependency {
        referenced_by: String,
        sensor: SensorId,
    },
    /// The dependency graph has a cycle. `path` starts and ends with the same sensor.
    DependencyCycle {
        path: Vec<SensorId>,
    },
    ZeroInterval {
        sensor: SensorId,
    },
    ZeroFailureCount {
        sensor: SensorId,
    },
    ZeroConcurrency {
        device: DeviceId,
    },
    /// A push sensor is never polled, so nothing can confirm its state on demand; it cannot
    /// be a master check or a dependency.
    PushNotPollable {
        referenced_by: String,
        sensor: SensorId,
    },
    /// A derived sensor is never polled either, so nothing can confirm its state on demand.
    DerivedNotPollable {
        referenced_by: String,
        sensor: SensorId,
    },
    /// Derived sensors read each other in a circle. `path` starts and ends with the same sensor.
    DerivedCycle {
        path: Vec<SensorId>,
    },
    UnknownSchedule {
        referenced_by: String,
        schedule: ScheduleId,
    },
    InvalidSchedule {
        schedule: ScheduleId,
        reason: String,
    },
    InvalidWindow {
        window: MaintenanceWindowId,
        reason: String,
    },
    /// A maintenance window is attached to a node that is not in the configuration.
    UnknownWindowNode {
        window: MaintenanceWindowId,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::DuplicateId { id } => write!(f, "identifier {id} is used twice"),
            ConfigError::UnknownProbe {
                referenced_by,
                probe,
            } => write!(f, "{referenced_by} refers to unknown probe {probe}"),
            ConfigError::UnknownGroup {
                referenced_by,
                group,
            } => write!(f, "{referenced_by} refers to unknown group {group}"),
            ConfigError::GroupCycle { group } => {
                write!(f, "group {group} is its own ancestor")
            }
            ConfigError::GroupProbeMismatch { device } => {
                write!(f, "device {device} sits in a group of a different probe")
            }
            ConfigError::UnknownDevice { sensor, device } => {
                write!(f, "sensor {sensor} refers to unknown device {device}")
            }
            ConfigError::MasterCheckNotOnDevice { device, sensor } => write!(
                f,
                "master check {sensor} of device {device} is not one of the device's sensors"
            ),
            ConfigError::UnknownDependency {
                referenced_by,
                sensor,
            } => write!(f, "{referenced_by} depends on unknown sensor {sensor}"),
            ConfigError::DependencyCycle { path } => {
                let p: Vec<String> = path.iter().map(|s| s.to_string()).collect();
                write!(f, "dependency cycle: {}", p.join(" -> "))
            }
            ConfigError::ZeroInterval { sensor } => {
                write!(f, "sensor {sensor} has a zero scan interval")
            }
            ConfigError::ZeroFailureCount { sensor } => {
                write!(f, "sensor {sensor} has a zero failure count")
            }
            ConfigError::ZeroConcurrency { device } => {
                write!(f, "device {device} allows zero concurrent polls")
            }
            ConfigError::PushNotPollable {
                referenced_by,
                sensor,
            } => write!(
                f,
                "{referenced_by} depends on push sensor {sensor}, which is never polled and so cannot be a master check or a dependency"
            ),
            ConfigError::DerivedNotPollable {
                referenced_by,
                sensor,
            } => write!(
                f,
                "{referenced_by} depends on derived sensor {sensor}, which is never polled and so cannot be a master check or a dependency"
            ),
            ConfigError::DerivedCycle { path } => {
                let p: Vec<String> = path.iter().map(|s| s.to_string()).collect();
                write!(
                    f,
                    "derived sensors read each other in a circle: {}",
                    p.join(" -> ")
                )
            }
            ConfigError::UnknownSchedule {
                referenced_by,
                schedule,
            } => write!(f, "{referenced_by} refers to unknown schedule {schedule}"),
            ConfigError::InvalidSchedule { schedule, reason } => {
                write!(f, "schedule {schedule} is invalid: {reason}")
            }
            ConfigError::InvalidWindow { window, reason } => {
                write!(f, "maintenance window {window} is invalid: {reason}")
            }
            ConfigError::UnknownWindowNode { window } => {
                write!(
                    f,
                    "maintenance window {window} is attached to an unknown node"
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Check a configuration before it is saved or applied. Returns every problem found, in a
/// deterministic order. The API calls this when a configuration change is saved, so that a
/// dependency cycle is rejected at save time; the engine calls it again before applying.
pub fn validate_config(config: &EngineConfig) -> Result<(), Vec<ConfigError>> {
    let mut errors = Vec::new();

    let mut seen: HashSet<uuid::Uuid> = HashSet::new();
    let ids = config
        .probes
        .iter()
        .map(|p| p.id.0)
        .chain(config.groups.iter().map(|g| g.id.0))
        .chain(config.devices.iter().map(|d| d.id.0))
        .chain(config.sensors.iter().map(|s| s.id.0));
    for id in ids {
        if !seen.insert(id) {
            errors.push(ConfigError::DuplicateId { id: id.to_string() });
        }
    }

    let probes: HashSet<ProbeId> = config.probes.iter().map(|p| p.id).collect();
    let groups: HashMap<GroupId, &GroupConfig> = config.groups.iter().map(|g| (g.id, g)).collect();
    let devices: HashMap<DeviceId, &DeviceConfig> =
        config.devices.iter().map(|d| (d.id, d)).collect();
    let sensors: HashMap<SensorId, &SensorConfig> =
        config.sensors.iter().map(|s| (s.id, s)).collect();

    // Groups: parents exist, no cycles; remember each group's probe.
    let mut group_probe: HashMap<GroupId, ProbeId> = HashMap::new();
    for g in &config.groups {
        let mut cur = g;
        let mut steps = 0usize;
        loop {
            match cur.parent {
                GroupParent::Probe(p) => {
                    if probes.contains(&p) {
                        group_probe.insert(g.id, p);
                    } else {
                        errors.push(ConfigError::UnknownProbe {
                            referenced_by: format!("group {}", cur.id),
                            probe: p,
                        });
                    }
                    break;
                }
                GroupParent::Group(parent) => match groups.get(&parent) {
                    Some(next) => {
                        steps += 1;
                        if steps > config.groups.len() {
                            errors.push(ConfigError::GroupCycle { group: g.id });
                            break;
                        }
                        cur = next;
                    }
                    None => {
                        errors.push(ConfigError::UnknownGroup {
                            referenced_by: format!("group {}", cur.id),
                            group: parent,
                        });
                        break;
                    }
                },
            }
        }
    }

    for d in &config.devices {
        if !probes.contains(&d.probe) {
            errors.push(ConfigError::UnknownProbe {
                referenced_by: format!("device {}", d.id),
                probe: d.probe,
            });
        }
        if let Some(g) = d.group {
            match group_probe.get(&g) {
                Some(p) if *p != d.probe => {
                    errors.push(ConfigError::GroupProbeMismatch { device: d.id })
                }
                Some(_) => {}
                None if !groups.contains_key(&g) => errors.push(ConfigError::UnknownGroup {
                    referenced_by: format!("device {}", d.id),
                    group: g,
                }),
                None => {}
            }
        }
        if d.max_concurrent_polls == 0 {
            errors.push(ConfigError::ZeroConcurrency { device: d.id });
        }
        if let Some(m) = d.master_check {
            match sensors.get(&m) {
                Some(s) if s.device == d.id => {}
                Some(_) => errors.push(ConfigError::MasterCheckNotOnDevice {
                    device: d.id,
                    sensor: m,
                }),
                None => errors.push(ConfigError::UnknownDependency {
                    referenced_by: format!("master check of device {}", d.id),
                    sensor: m,
                }),
            }
        }
        for dep in &d.depends_on {
            if !sensors.contains_key(dep) {
                errors.push(ConfigError::UnknownDependency {
                    referenced_by: format!("device {}", d.id),
                    sensor: *dep,
                });
            }
        }
    }

    for s in &config.sensors {
        if !devices.contains_key(&s.device) {
            errors.push(ConfigError::UnknownDevice {
                sensor: s.id,
                device: s.device,
            });
        }
        if s.interval.is_zero() {
            errors.push(ConfigError::ZeroInterval { sensor: s.id });
        }
        if s.failure_count == 0 {
            errors.push(ConfigError::ZeroFailureCount { sensor: s.id });
        }
        for dep in &s.depends_on {
            if !sensors.contains_key(dep) {
                errors.push(ConfigError::UnknownDependency {
                    referenced_by: format!("sensor {}", s.id),
                    sensor: *dep,
                });
            }
        }
    }

    // A push sensor cannot be asked for its state, so nothing may wait on it.
    let push_targets =
        |referenced_by: String, id: SensorId, errors: &mut Vec<ConfigError>| match sensors.get(&id)
        {
            Some(t) if t.push.is_some() => errors.push(ConfigError::PushNotPollable {
                referenced_by,
                sensor: id,
            }),
            Some(t) if t.derived.is_some() => errors.push(ConfigError::DerivedNotPollable {
                referenced_by,
                sensor: id,
            }),
            _ => {}
        };
    for d in &config.devices {
        if let Some(m) = d.master_check {
            push_targets(format!("master check of device {}", d.id), m, &mut errors);
        }
        for dep in &d.depends_on {
            push_targets(format!("device {}", d.id), *dep, &mut errors);
        }
    }
    for s in &config.sensors {
        for dep in &s.depends_on {
            push_targets(format!("sensor {}", s.id), *dep, &mut errors);
        }
    }

    validate_calendars(config, &mut errors);

    // A source that does not exist is allowed (it was deleted: the sensor reads it as unknown),
    // so only the sources that are there can form a circle.
    if let Some(path) = find_derived_cycle(&sensors) {
        errors.push(ConfigError::DerivedCycle { path });
    }

    if errors.is_empty() {
        // Only meaningful once every reference resolves.
        if let Some(path) = find_dependency_cycle(config, &devices, &sensors) {
            errors.push(ConfigError::DependencyCycle { path });
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_calendars(config: &EngineConfig, errors: &mut Vec<ConfigError>) {
    let mut schedules = HashSet::new();
    for sc in &config.schedules {
        if !schedules.insert(sc.id) {
            errors.push(ConfigError::DuplicateId {
                id: sc.id.to_string(),
            });
        }
        if let Err(e) = CompiledSchedule::compile(&sc.spec) {
            errors.push(ConfigError::InvalidSchedule {
                schedule: sc.id,
                reason: e.to_string(),
            });
        }
    }
    let known = |referenced_by: String, id: ScheduleId, errors: &mut Vec<ConfigError>| {
        if !schedules.contains(&id) {
            errors.push(ConfigError::UnknownSchedule {
                referenced_by,
                schedule: id,
            });
        }
    };
    for s in &config.sensors {
        if let Some(id) = s.monitoring_schedule {
            known(format!("sensor {}", s.id), id, errors);
        }
        for r in &s.notify {
            if let Some(id) = r.schedule {
                known(format!("a notify rule of sensor {}", s.id), id, errors);
            }
        }
    }
    for p in &config.probes {
        for r in &p.notify {
            if let Some(id) = r.schedule {
                known(format!("a notify rule of probe {}", p.id), id, errors);
            }
        }
    }
    let mut windows = HashSet::new();
    for w in &config.windows {
        if !windows.insert(w.id) {
            errors.push(ConfigError::DuplicateId {
                id: w.id.to_string(),
            });
        }
        if let Err(e) = CompiledWindow::compile(&w.timing, w.adjustment) {
            errors.push(ConfigError::InvalidWindow {
                window: w.id,
                reason: e.to_string(),
            });
        }
        let exists = match w.node {
            NodeRef::Probe(id) => config.probes.iter().any(|p| p.id == id),
            NodeRef::Group(id) => config.groups.iter().any(|g| g.id == id),
            NodeRef::Device(id) => config.devices.iter().any(|d| d.id == id),
            NodeRef::Sensor(id) => config.sensors.iter().any(|s| s.id == id),
        };
        if !exists {
            errors.push(ConfigError::UnknownWindowNode { window: w.id });
        }
    }
}

fn find_dependency_cycle(
    config: &EngineConfig,
    devices: &HashMap<DeviceId, &DeviceConfig>,
    sensors: &HashMap<SensorId, &SensorConfig>,
) -> Option<Vec<SensorId>> {
    let edges = |id: SensorId| -> Vec<SensorId> {
        match sensors
            .get(&id)
            .and_then(|s| devices.get(&s.device).map(|d| (s, d)))
        {
            Some((s, d)) => effective_dependencies(s, d)
                .into_iter()
                .map(|(x, _)| x)
                .collect(),
            None => Vec::new(),
        }
    };
    // 0 = unvisited, 1 = on the current path, 2 = done. Iterative so deep chains cannot
    // overflow the stack.
    let mut colour: HashMap<SensorId, u8> = HashMap::new();
    for start in config.sensors.iter().map(|s| s.id) {
        if colour.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(SensorId, Vec<SensorId>, usize)> = vec![(start, edges(start), 0)];
        colour.insert(start, 1);
        while let Some((node, next, i)) = stack.last_mut() {
            if *i < next.len() {
                let child = next[*i];
                *i += 1;
                match colour.get(&child).copied().unwrap_or(0) {
                    0 => {
                        colour.insert(child, 1);
                        let e = edges(child);
                        stack.push((child, e, 0));
                    }
                    1 => {
                        let mut path: Vec<SensorId> = Vec::new();
                        let mut on = false;
                        for (n, _, _) in stack.iter() {
                            if *n == child {
                                on = true;
                            }
                            if on {
                                path.push(*n);
                            }
                        }
                        path.push(child);
                        return Some(path);
                    }
                    _ => {}
                }
            } else {
                colour.insert(*node, 2);
                stack.pop();
            }
        }
    }
    None
}

/// A cycle among derived sensors, following only the sources that are themselves derived.
fn find_derived_cycle(sensors: &HashMap<SensorId, &SensorConfig>) -> Option<Vec<SensorId>> {
    let edges = |id: SensorId| -> Vec<SensorId> {
        sensors
            .get(&id)
            .and_then(|s| s.derived.as_ref())
            .map(|d| {
                d.sources()
                    .into_iter()
                    .filter(|x| sensors.get(x).is_some_and(|t| t.derived.is_some()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut starts: Vec<SensorId> = sensors
        .values()
        .filter(|s| s.derived.is_some())
        .map(|s| s.id)
        .collect();
    starts.sort();
    // 0 = unvisited, 1 = on the current path, 2 = done. Iterative, like the dependency check.
    let mut colour: HashMap<SensorId, u8> = HashMap::new();
    for start in starts {
        if colour.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(SensorId, Vec<SensorId>, usize)> = vec![(start, edges(start), 0)];
        colour.insert(start, 1);
        while let Some((node, next, i)) = stack.last_mut() {
            if *i < next.len() {
                let child = next[*i];
                *i += 1;
                match colour.get(&child).copied().unwrap_or(0) {
                    0 => {
                        colour.insert(child, 1);
                        let e = edges(child);
                        stack.push((child, e, 0));
                    }
                    1 => {
                        let mut path: Vec<SensorId> = Vec::new();
                        let mut on = false;
                        for (n, _, _) in stack.iter() {
                            if *n == child {
                                on = true;
                            }
                            if on {
                                path.push(*n);
                            }
                        }
                        path.push(child);
                        return Some(path);
                    }
                    _ => {}
                }
            } else {
                colour.insert(*node, 2);
                stack.pop();
            }
        }
    }
    None
}
