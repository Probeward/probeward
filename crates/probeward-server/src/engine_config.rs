//! From the stored tree to the engine's resolved configuration.
//!
//! [`build_engine_config`] is pure: the same tree, catalogue and time always give the same
//! [`EngineConfig`]. The API uses it to validate a change before committing it (a dependency
//! cycle is refused at save time); the runtime uses it unchanged to (re)configure the engine
//! whenever the configuration revision moves.
//!
//! Rules:
//! - Inheritance is resolved with [`probeward_engine::resolve_settings`] along
//!   probe → groups → device → sensor. The effective pause is the one active at `now`, so the
//!   runtime must rebuild when a timed pause ends (the earliest `until` is available from
//!   [`next_pause_expiry`]).
//! - Limits are the kind's default limits from the catalogue, with each channel overridden as
//!   a whole by the sensor's `channel_limits` entry for that channel.
//! - Anomaly settings are the kind's defaults with each channel overridden as a whole by the
//!   sensor's `channel_anomaly` entry; only channels that are not `off` reach the engine.
//! - Disabled sensors are left out entirely, and so is every reference to them: a dependency on
//!   a disabled sensor and a master check that is disabled are dropped, because the engine
//!   refuses unknown sensor references and a disabled sensor never polls.
//! - A probe's notify rules and repeat interval are the probe node's effective settings.
//! - Schedules and maintenance windows are passed through. One that the engine would refuse
//!   (an invalid definition, a window on a node that is gone or on a disabled sensor) is left
//!   out, and a reference to a schedule that is not there means "no schedule": the API refuses
//!   both at save time, so this only guards the running configuration against an old row.
//!   One-off windows that have ended are left out; they can no longer change anything.

use crate::catalog::SensorCatalog;
use probeward_engine::calendar::{CompiledSchedule, CompiledWindow};
use probeward_engine::{
    DeviceConfig, EffectiveSettings, EngineConfig, GroupConfig, GroupParent, NodeRef, ProbeConfig,
    ScheduleConfig, SensorConfig, WindowConfig, resolve_settings,
};
use probeward_model::{
    AnomalySettings, ChannelKey, DeviceId, GroupId, NodeSettings, NotifyRule, ProbeId, ScheduleId,
    SensorId, Timestamp, WindowTiming,
};
use probeward_store::{Dependent, Device, Group, Probe, Sensor, Tree};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// Lookup tables over a [`Tree`] for resolving paths quickly. Building it is linear in the
/// size of the tree.
pub struct TreeIndex<'a> {
    pub tree: &'a Tree,
    probes: HashMap<ProbeId, &'a Probe>,
    groups: HashMap<GroupId, &'a Group>,
    devices: HashMap<DeviceId, &'a Device>,
    sensors: HashMap<SensorId, &'a Sensor>,
}

impl<'a> TreeIndex<'a> {
    pub fn new(tree: &'a Tree) -> Self {
        TreeIndex {
            tree,
            probes: tree.probes.iter().map(|p| (p.id, p)).collect(),
            groups: tree.groups.iter().map(|g| (g.id, g)).collect(),
            devices: tree.devices.iter().map(|d| (d.id, d)).collect(),
            sensors: tree.sensors.iter().map(|s| (s.id, s)).collect(),
        }
    }

    pub fn probe(&self, id: ProbeId) -> Option<&'a Probe> {
        self.probes.get(&id).copied()
    }

    pub fn group(&self, id: GroupId) -> Option<&'a Group> {
        self.groups.get(&id).copied()
    }

    pub fn device(&self, id: DeviceId) -> Option<&'a Device> {
        self.devices.get(&id).copied()
    }

    pub fn sensor(&self, id: SensorId) -> Option<&'a Sensor> {
        self.sensors.get(&id).copied()
    }

    /// The path from the probe down to `node`, inclusive, with each node's own settings.
    /// `None` if the node or one of its ancestors is missing.
    pub fn path(&self, node: NodeRef) -> Option<Vec<(NodeRef, &'a NodeSettings)>> {
        let mut rev: Vec<(NodeRef, &'a NodeSettings)> = Vec::new();
        let mut group = match node {
            NodeRef::Probe(p) => {
                rev.push((node, &self.probe(p)?.settings));
                return Some(rev);
            }
            NodeRef::Group(g) => Some(g),
            NodeRef::Device(d) => {
                let dev = self.device(d)?;
                rev.push((node, &dev.settings));
                dev.group_id
            }
            NodeRef::Sensor(s) => {
                let sensor = self.sensor(s)?;
                let dev = self.device(sensor.device_id)?;
                rev.push((node, &sensor.settings));
                rev.push((NodeRef::Device(dev.id), &dev.settings));
                dev.group_id
            }
        };
        let probe_id = match node {
            NodeRef::Device(d) => Some(self.device(d)?.probe_id),
            NodeRef::Sensor(s) => Some(self.device(self.sensor(s)?.device_id)?.probe_id),
            _ => None,
        };
        let mut last_probe = probe_id;
        // The store prevents group cycles; the bound only guards against a corrupt snapshot.
        let mut guard = self.groups.len() + 1;
        while let Some(g) = group {
            if guard == 0 {
                return None;
            }
            guard -= 1;
            let grp = self.group(g)?;
            rev.push((NodeRef::Group(g), &grp.settings));
            last_probe = Some(grp.probe_id);
            group = grp.parent_group_id;
        }
        let p = self.probe(last_probe?)?;
        rev.push((NodeRef::Probe(p.id), &p.settings));
        rev.reverse();
        Some(rev)
    }

    /// Effective settings of `node`, or `None` if it is not in the tree.
    pub fn effective(&self, node: NodeRef, now: Timestamp) -> Option<EffectiveSettings> {
        self.path(node).map(|p| resolve_settings(&p, now))
    }
}

/// Build the engine's configuration from a tree snapshot. See the module documentation for
/// the rules.
pub fn build_engine_config(
    tree: &Tree,
    catalog: &dyn SensorCatalog,
    now: Timestamp,
) -> EngineConfig {
    let index = TreeIndex::new(tree);
    let enabled: HashSet<SensorId> = tree
        .sensors
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id)
        .collect();

    let mut device_deps: HashMap<DeviceId, Vec<SensorId>> = HashMap::new();
    let mut sensor_deps: HashMap<SensorId, Vec<SensorId>> = HashMap::new();
    for d in &tree.dependencies {
        if !enabled.contains(&d.health_check) {
            continue;
        }
        match d.dependent {
            Dependent::Device(dev) => device_deps.entry(dev).or_default().push(d.health_check),
            Dependent::Sensor(s) => sensor_deps.entry(s).or_default().push(d.health_check),
        }
    }

    let schedules: Vec<ScheduleConfig> = tree
        .schedules
        .iter()
        .filter(|s| CompiledSchedule::compile(&s.spec).is_ok())
        .map(|s| ScheduleConfig {
            id: s.id,
            name: s.name.clone(),
            spec: s.spec.clone(),
        })
        .collect();
    let known: HashSet<ScheduleId> = schedules.iter().map(|s| s.id).collect();
    let rules = |rules: Vec<NotifyRule>| -> Vec<NotifyRule> {
        rules
            .into_iter()
            .map(|mut r| {
                r.schedule = r.schedule.filter(|s| known.contains(s));
                r
            })
            .collect()
    };

    let probes = tree
        .probes
        .iter()
        .map(|p| {
            let eff = resolve_settings(&[(NodeRef::Probe(p.id), &p.settings)], now);
            ProbeConfig {
                id: p.id,
                name: p.name.clone(),
                notify: rules(eff.notify.value),
                repeat_interval: Duration::from_secs(eff.repeat_interval_secs.value.into()),
            }
        })
        .collect();

    let groups = tree
        .groups
        .iter()
        .map(|g| GroupConfig {
            id: g.id,
            name: g.name.clone(),
            parent: match g.parent_group_id {
                Some(parent) => GroupParent::Group(parent),
                None => GroupParent::Probe(g.probe_id),
            },
        })
        .collect();

    let devices = tree
        .devices
        .iter()
        .map(|d| {
            let effective = index.effective(NodeRef::Device(d.id), now);
            let max = effective
                .as_ref()
                .map(|e| e.max_concurrent_polls.value)
                .unwrap_or(NodeSettings::DEFAULT_MAX_CONCURRENT_POLLS);
            let settle = effective
                .as_ref()
                .map(|e| e.settle_secs.value)
                .unwrap_or(NodeSettings::DEFAULT_SETTLE_SECS);
            DeviceConfig {
                id: d.id,
                name: d.name.clone(),
                probe: d.probe_id,
                group: d.group_id,
                master_check: d.master_sensor_id.filter(|m| enabled.contains(m)),
                depends_on: device_deps.remove(&d.id).unwrap_or_default(),
                max_concurrent_polls: max,
                settle: Duration::from_secs(settle.into()),
            }
        })
        .collect();

    let sensors = tree
        .sensors
        .iter()
        .filter(|s| s.enabled)
        .map(|s| {
            let mut c = sensor_config(&index, catalog, s, sensor_deps.remove(&s.id), now);
            c.notify = rules(std::mem::take(&mut c.notify));
            c.monitoring_schedule = c.monitoring_schedule.filter(|s| known.contains(s));
            c
        })
        .collect();

    let windows = tree
        .windows
        .iter()
        .filter(|w| match w.timing {
            WindowTiming::Once { end, .. } => end > now,
            _ => true,
        })
        .filter(|w| CompiledWindow::compile(&w.timing, w.adjustment).is_ok())
        .filter_map(|w| {
            let node = match w.node {
                probeward_store::NodeRef::Probe(p) => index.probe(p).map(|_| NodeRef::Probe(p)),
                probeward_store::NodeRef::Group(g) => index.group(g).map(|_| NodeRef::Group(g)),
                probeward_store::NodeRef::Device(d) => index.device(d).map(|_| NodeRef::Device(d)),
                probeward_store::NodeRef::Sensor(s) => {
                    enabled.contains(&s).then_some(NodeRef::Sensor(s))
                }
            }?;
            Some(WindowConfig {
                id: w.id,
                name: w.name.clone(),
                node,
                timing: w.timing.clone(),
                adjustment: w.adjustment,
                stop_polling: w.stop_polling,
            })
        })
        .collect();

    EngineConfig {
        probes,
        groups,
        devices,
        sensors,
        schedules,
        windows,
    }
}

/// The kind's default anomaly settings, each channel replaced as a whole by the sensor's own
/// entry for it. An entry that is `off` stays in the result so callers can tell "turned off"
/// from "never set"; the engine only gets the ones that are not off.
pub fn effective_anomaly(
    catalog: &dyn SensorCatalog,
    s: &Sensor,
) -> std::collections::BTreeMap<ChannelKey, AnomalySettings> {
    let mut anomaly = catalog
        .kind(&s.kind)
        .map(|k| k.default_anomaly())
        .unwrap_or_default();
    for (channel, a) in &s.channel_anomaly {
        anomaly.insert(channel.clone(), *a);
    }
    anomaly
}

fn sensor_config(
    index: &TreeIndex<'_>,
    catalog: &dyn SensorCatalog,
    s: &Sensor,
    depends_on: Option<Vec<SensorId>>,
    now: Timestamp,
) -> SensorConfig {
    let mut c = SensorConfig::new(s.id, s.device_id, s.kind.clone());
    c.name = s.name.clone();
    if let Some(e) = index.effective(NodeRef::Sensor(s.id), now) {
        c.interval = Duration::from_secs(e.interval_secs.value.into());
        c.timeout = Duration::from_millis(e.timeout_ms.value);
        c.failure_count = e.failure_count.value;
        c.repeat_interval = Duration::from_secs(e.repeat_interval_secs.value.into());
        c.notify = e.notify.value;
        c.pause = e.pause.map(|p| p.value);
        c.monitoring_schedule = e.monitoring_schedule.value;
    }
    let mut limits = catalog
        .kind(&s.kind)
        .map(|k| k.default_limits())
        .unwrap_or_default();
    for (channel, l) in &s.channel_limits {
        limits.insert(channel.clone(), *l);
    }
    c.limits = limits;
    c.anomaly = effective_anomaly(catalog, s)
        .into_iter()
        .filter(|(_, a)| !a.is_off())
        .collect();
    c.restart_channel = catalog
        .kind(&s.kind)
        .and_then(|k| k.restart_channel)
        .map(ChannelKey::new);
    c.depends_on = depends_on.unwrap_or_default();
    c.derived = derived_spec(&s.kind, &s.params);
    if s.kind == probeward_sensors::sensors::http_push::KIND {
        // A push sensor is not polled: its interval is how often the sender should report.
        let grace = s
            .params
            .get("grace_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(60);
        c.push = Some(probeward_engine::PushConfig {
            grace: Duration::from_secs(grace),
            stale_is_failure: s
                .params
                .get("stale_is_failure")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        });
    }
    c
}

/// What a combined sensor or a business process reads, from its parameters. `None` for every
/// other kind, and for parameters that do not parse (the API refuses those at save time, so
/// this only guards the running configuration against an old row).
pub fn derived_spec(
    kind: &str,
    params: &serde_json::Value,
) -> Option<probeward_model::DerivedSpec> {
    use probeward_model::{BUSINESS_PROCESS_KIND, COMBINED_KIND, DerivedSpec};
    match kind {
        COMBINED_KIND => serde_json::from_value(params.clone())
            .ok()
            .map(DerivedSpec::Combined),
        BUSINESS_PROCESS_KIND => serde_json::from_value(params.clone())
            .ok()
            .map(DerivedSpec::Process),
        _ => None,
    }
}

/// The earliest moment after `now` at which a timed pause anywhere in the tree ends, so the
/// runtime knows when the effective configuration changes without a configuration change.
pub fn next_pause_expiry(tree: &Tree, now: Timestamp) -> Option<Timestamp> {
    let settings = tree
        .probes
        .iter()
        .map(|p| &p.settings)
        .chain(tree.groups.iter().map(|g| &g.settings))
        .chain(tree.devices.iter().map(|d| &d.settings))
        .chain(tree.sensors.iter().map(|s| &s.settings));
    settings
        .filter_map(|s| s.pause.as_ref()?.until)
        .filter(|u| *u > now)
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::SensorsCatalog;

    fn catalog() -> SensorsCatalog {
        SensorsCatalog::new().unwrap()
    }
    use chrono::{TimeZone, Utc};
    use probeward_engine::{ConfigError, validate_config};
    use probeward_model::{ChannelKey, CredentialId, DestinationId, Limits, NotifyRule, Pause};
    use probeward_store::Dependency;
    use std::net::IpAddr;
    use uuid::Uuid;

    fn t0() -> Timestamp {
        Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap()
    }

    fn probe(n: u128) -> Probe {
        Probe {
            id: ProbeId(Uuid::from_u128(n)),
            name: format!("probe {n}"),
            is_local: true,
            settings: NodeSettings::default(),
            position: 0,
            created_at: t0(),
            updated_at: t0(),
            version: 1,
        }
    }

    fn group(n: u128, probe: ProbeId, parent: Option<GroupId>) -> Group {
        Group {
            id: GroupId(Uuid::from_u128(n)),
            probe_id: probe,
            parent_group_id: parent,
            name: format!("group {n}"),
            settings: NodeSettings::default(),
            position: 0,
            created_at: t0(),
            updated_at: t0(),
            version: 1,
        }
    }

    fn device(n: u128, probe: ProbeId, group: Option<GroupId>) -> Device {
        Device {
            id: DeviceId(Uuid::from_u128(n)),
            probe_id: probe,
            group_id: group,
            name: format!("device {n}"),
            address: IpAddr::from([192, 0, 2, 1]),
            hostname: None,
            windows_transport: probeward_model::WindowsTransport::Winrm,
            protocol: None,
            template_id: None,
            template_version: None,
            master_sensor_id: None,
            settings: NodeSettings::default(),
            position: 0,
            created_at: t0(),
            updated_at: t0(),
            version: 1,
        }
    }

    fn sensor(n: u128, device: DeviceId, kind: &str) -> Sensor {
        Sensor {
            id: SensorId(Uuid::from_u128(n)),
            device_id: device,
            kind: kind.into(),
            name: format!("sensor {n}"),
            params: serde_json::json!({}),
            template_id: None,
            template_version: None,
            discovery_key: None,
            channel_limits: Default::default(),
            channel_anomaly: Default::default(),
            anomaly_rebaseline_at: None,
            enabled: true,
            settings: NodeSettings::default(),
            position: 0,
            created_at: t0(),
            updated_at: t0(),
            version: 1,
        }
    }

    fn dep(dependent: Dependent, on: SensorId) -> Dependency {
        Dependency {
            id: Uuid::now_v7(),
            dependent,
            health_check: on,
            created_at: t0(),
        }
    }

    /// Probe 1 → group 10 → group 11 → device 100 → sensors 1000 (ping), 1001 (snmp_cpu).
    fn sample() -> Tree {
        let p = probe(1);
        let g10 = group(10, p.id, None);
        let g11 = group(11, p.id, Some(g10.id));
        let d = device(100, p.id, Some(g11.id));
        let s0 = sensor(1000, d.id, "ping");
        let s1 = sensor(1001, d.id, "snmp_cpu");
        Tree {
            revision: 7,
            probes: vec![p],
            groups: vec![g10, g11],
            devices: vec![d],
            sensors: vec![s0, s1],
            dependencies: vec![],
            schedules: vec![],
            windows: vec![],
            credential_ranges: Default::default(),
            credential_names: Default::default(),
        }
    }

    fn sid(n: u128) -> SensorId {
        SensorId(Uuid::from_u128(n))
    }

    #[test]
    fn the_settling_time_is_inherited_by_the_device_and_the_restart_channel_comes_from_the_template()
     {
        let mut tree = sample();
        tree.groups[0].settings.settle_secs = Some(600);
        tree.sensors
            .push(sensor(1002, tree.devices[0].id, "snmp_uptime"));
        tree.sensors
            .push(sensor(1003, tree.devices[0].id, "win_uptime"));
        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(c.devices[0].settle, Duration::from_secs(600));
        assert!(c.sensors[0].restart_channel.is_none());
        assert_eq!(
            c.sensors[2].restart_channel,
            Some(ChannelKey::new("restarted"))
        );
        assert_eq!(
            c.sensors[3].restart_channel,
            Some(ChannelKey::new("restarted"))
        );
        // Off unless someone sets it.
        let off = build_engine_config(&sample(), &catalog(), t0());
        assert_eq!(off.devices[0].settle, Duration::ZERO);
    }

    #[test]
    fn inheritance_is_resolved_along_the_whole_path() {
        let mut tree = sample();
        let dest = DestinationId(Uuid::from_u128(77));
        tree.probes[0].settings.notify = Some(vec![NotifyRule {
            destination: dest,
            on_warning: false,
            schedule: None,
        }]);
        tree.probes[0].settings.repeat_interval_secs = Some(600);
        tree.groups[0].settings.interval_secs = Some(30);
        tree.groups[1].settings.failure_count = Some(5);
        tree.devices[0].settings.max_concurrent_polls = Some(2);
        tree.devices[0].settings.snmp_credential = Some(CredentialId(Uuid::from_u128(3)));
        tree.sensors[1].settings.interval_secs = Some(10);
        tree.sensors[1].settings.timeout_secs = Some(20);

        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(c.probes[0].notify.len(), 1);
        assert_eq!(c.probes[0].repeat_interval, Duration::from_secs(600));
        assert_eq!(c.devices[0].max_concurrent_polls, 2);
        let ping = &c.sensors[0];
        assert_eq!(ping.interval, Duration::from_secs(30));
        assert_eq!(ping.failure_count, 5);
        assert_eq!(ping.timeout, Duration::from_secs(10));
        assert_eq!(ping.notify[0].destination, dest);
        assert_eq!(ping.repeat_interval, Duration::from_secs(600));
        let cpu = &c.sensors[1];
        assert_eq!(cpu.interval, Duration::from_secs(10));
        assert!(
            cpu.timeout < cpu.interval,
            "timeout is clamped below the interval"
        );
        assert!(validate_config(&c).is_ok());

        let idx = TreeIndex::new(&tree);
        let eff = idx.effective(NodeRef::Sensor(sid(1001)), t0()).unwrap();
        assert_eq!(
            eff.failure_count.source,
            probeward_engine::Source::Node(NodeRef::Group(GroupId(Uuid::from_u128(11))))
        );
        assert_eq!(idx.path(NodeRef::Sensor(sid(1001))).unwrap().len(), 5);
    }

    #[test]
    fn a_push_sensor_carries_its_grace_and_whether_silence_is_a_failure() {
        let mut tree = sample();
        tree.sensors[0].kind = "http_push".into();
        tree.sensors[0].params = serde_json::json!({"grace_secs": 120, "stale_is_failure": true});
        tree.sensors[1].kind = "http_push".into();
        tree.sensors[1].params = serde_json::json!({});
        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(
            c.sensors[0].push,
            Some(probeward_engine::PushConfig {
                grace: Duration::from_secs(120),
                stale_is_failure: true
            })
        );
        assert_eq!(
            c.sensors[1].push,
            Some(probeward_engine::PushConfig {
                grace: Duration::from_secs(60),
                stale_is_failure: false
            }),
            "the defaults of the kind"
        );
        assert!(c.sensors.iter().skip(2).all(|s| s.push.is_none()));
    }

    #[test]
    fn limits_are_defaults_overlaid_with_overrides() {
        let mut tree = sample();
        let over = Limits {
            warn_max: Some(50.0),
            ..Default::default()
        };
        tree.sensors[1]
            .channel_limits
            .insert(ChannelKey::new("cpu_pct"), over);
        tree.sensors[0]
            .channel_limits
            .insert(ChannelKey::new("custom"), over);
        let c = build_engine_config(&tree, &catalog(), t0());
        let ping = &c.sensors[0];
        assert_eq!(
            ping.limits.len(),
            4,
            "three defaults plus one extra channel"
        );
        assert_eq!(
            ping.limits[&ChannelKey::new("rtt_avg_ms")].error_max,
            Some(1000.0)
        );
        let cpu = &c.sensors[1];
        assert_eq!(cpu.limits[&ChannelKey::new("cpu_pct")], over);
    }

    #[test]
    fn anomaly_settings_are_defaults_overlaid_with_overrides_and_off_is_left_out() {
        use probeward_model::{AnomalyDirection, AnomalySettings};
        let mut tree = sample();
        tree.sensors[1].kind = "snmp_interface".into();
        let c = build_engine_config(&tree, &catalog(), t0());
        let iface = &c.sensors[1];
        assert_eq!(
            iface.anomaly.keys().map(|k| k.as_str()).collect::<Vec<_>>(),
            ["in_bps", "out_bps"]
        );
        assert!(c.sensors[0].anomaly.is_empty(), "ping has none by default");

        let mine = AnomalySettings {
            direction: AnomalyDirection::Above,
            persist_n: 2,
            persist_m: 4,
            ..AnomalySettings::default()
        };
        let off = AnomalySettings::default();
        tree.sensors[1]
            .channel_anomaly
            .insert(ChannelKey::new("in_bps"), mine);
        tree.sensors[1]
            .channel_anomaly
            .insert(ChannelKey::new("out_bps"), off);
        tree.sensors[0]
            .channel_anomaly
            .insert(ChannelKey::new("rtt_avg_ms"), mine);
        let c = build_engine_config(&tree, &catalog(), t0());
        let iface = &c.sensors[1];
        assert_eq!(
            iface.anomaly.len(),
            1,
            "an explicit off removes the default"
        );
        assert_eq!(iface.anomaly[&ChannelKey::new("in_bps")], mine);
        assert_eq!(c.sensors[0].anomaly[&ChannelKey::new("rtt_avg_ms")], mine);
    }

    #[test]
    fn unknown_kinds_get_only_their_overrides() {
        let mut tree = sample();
        tree.sensors[0].kind = "not_in_catalogue".into();
        let c = build_engine_config(&tree, &catalog(), t0());
        assert!(c.sensors[0].limits.is_empty());
    }

    #[test]
    fn dependencies_and_master_check_are_carried() {
        let mut tree = sample();
        tree.devices[0].master_sensor_id = Some(sid(1000));
        tree.dependencies
            .push(dep(Dependent::Sensor(sid(1001)), sid(1000)));
        let other = device(101, tree.probes[0].id, None);
        let s2 = sensor(1002, other.id, "ping");
        tree.dependencies
            .push(dep(Dependent::Device(other.id), sid(1000)));
        tree.devices.push(other);
        tree.sensors.push(s2);
        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(c.devices[0].master_check, Some(sid(1000)));
        assert_eq!(c.devices[1].depends_on, vec![sid(1000)]);
        assert_eq!(c.sensors[1].depends_on, vec![sid(1000)]);
        assert_eq!(c.devices[1].group, None);
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn a_cycle_is_reported_by_validation() {
        let mut tree = sample();
        tree.dependencies
            .push(dep(Dependent::Sensor(sid(1001)), sid(1000)));
        tree.dependencies
            .push(dep(Dependent::Sensor(sid(1000)), sid(1001)));
        let c = build_engine_config(&tree, &catalog(), t0());
        let errors = validate_config(&c).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, ConfigError::DependencyCycle { path } if path.len() == 3))
        );
    }

    #[test]
    fn disabled_sensors_and_references_to_them_are_left_out() {
        let mut tree = sample();
        tree.sensors[0].enabled = false;
        tree.devices[0].master_sensor_id = Some(sid(1000));
        tree.dependencies
            .push(dep(Dependent::Sensor(sid(1001)), sid(1000)));
        tree.dependencies
            .push(dep(Dependent::Device(tree.devices[0].id), sid(1000)));
        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(c.sensors.len(), 1);
        assert_eq!(c.sensors[0].id, sid(1001));
        assert!(c.sensors[0].depends_on.is_empty());
        assert_eq!(c.devices[0].master_check, None);
        assert!(c.devices[0].depends_on.is_empty());
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn only_pauses_active_now_apply_and_the_next_expiry_is_found() {
        let mut tree = sample();
        let until = t0() + chrono::TimeDelta::hours(1);
        tree.groups[0].settings.pause = Some(Pause {
            until: Some(until),
            by: None,
            reason: Some("maintenance".into()),
        });
        tree.sensors[1].settings.pause = Some(Pause {
            until: Some(t0() - chrono::TimeDelta::hours(1)),
            by: None,
            reason: None,
        });
        let c = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(
            c.sensors[0].pause.as_ref().and_then(|p| p.until),
            Some(until)
        );
        assert_eq!(
            c.sensors[1].pause.as_ref().and_then(|p| p.until),
            Some(until)
        );
        assert_eq!(next_pause_expiry(&tree, t0()), Some(until));
        let later = build_engine_config(&tree, &catalog(), until);
        assert!(later.sensors.iter().all(|s| s.pause.is_none()));
        assert_eq!(next_pause_expiry(&tree, until), None);
    }

    #[test]
    fn the_result_is_deterministic() {
        let tree = sample();
        let a = build_engine_config(&tree, &catalog(), t0());
        let b = build_engine_config(&tree, &catalog(), t0());
        assert_eq!(a, b);
    }
}
