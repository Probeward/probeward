//! Topology scans: the seam to the runtime, what a scan stores, and the pure steps around the
//! SNMP reads (who is in scope, which of them can be read, how the answer is shaped).
//!
//! The API stores a scan as `queued` and tells the [`TopologyRunner`]. The runtime reads the
//! devices, infers the parents with `probeward_sensors::topology::infer` and finishes the scan
//! with a [`StoredResult`]. It never writes to the tree: accepting a proposal is the API's job and
//! produces an ordinary dependency.

use crate::authz::reach;
use crate::control::ControlError;
use crate::engine_config::TreeIndex;
use async_trait::async_trait;
use probeward_engine::NodeRef;
use probeward_model::{CredentialId, DeviceId, GroupId, ProbeId, Timestamp};
use probeward_sensors::topology::{Confidence, Inference, Protocol, RootBasis, ScopeDevice};
use probeward_store::{Device, TopologyScanId, Tree};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use utoipa::ToSchema;
use uuid::Uuid;

/// Scans that may be queued or running at once.
pub const MAX_ACTIVE_SCANS: i64 = 3;

/// What the API needs from the runtime for topology scans.
#[async_trait]
pub trait TopologyRunner: Send + Sync + 'static {
    /// A scan was stored as `queued`; start it. Must not block on the reads themselves.
    async fn scan_queued(&self, scan: TopologyScanId) -> Result<(), ControlError>;
}

/// The runner when no runtime is attached: scans stay queued until a runtime starts and picks
/// them up from the store.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTopologyRunner;

#[async_trait]
impl TopologyRunner for NoTopologyRunner {
    async fn scan_queued(&self, _: TopologyScanId) -> Result<(), ControlError> {
        Ok(())
    }
}

/// A device that was not read, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NotRead {
    pub device_id: Uuid,
    pub device_name: String,
    #[schema(example = "192.0.2.10")]
    pub address: String,
    #[schema(example = "no SNMP credential")]
    pub reason: String,
}

/// One device's proposed parent, as stored with the scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StoredProposal {
    pub device_id: Uuid,
    pub device_name: String,
    pub address: String,
    /// Whether the device itself was read. A device that was not read can still be placed by what
    /// the others saw of it.
    pub read: bool,
    pub parent_id: Option<Uuid>,
    pub parent_name: Option<String>,
    /// `lldp`, `cdp` or `mac_table`.
    pub protocol: Option<String>,
    /// The port on the parent that leads to the device.
    pub parent_port: Option<String>,
    /// The device's own port towards its parent, where known.
    pub child_port: Option<String>,
    /// How many devices were seen on that port of the parent.
    pub devices_on_port: Option<u32>,
    /// A caveat, such as a hop that could not be read.
    pub note: Option<String>,
    /// `high` (a neighbour protocol), `medium` (a MAC table, one device on the port) or `low`
    /// (a MAC table with several devices on the port).
    pub confidence: Option<String>,
    /// Why there is no parent: the root, or what was missing.
    pub reason: Option<String>,
}

/// What a finished scan keeps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StoredResult {
    pub root_device_id: Option<Uuid>,
    /// `chosen`, `most_neighbours` or `none`.
    pub root_basis: String,
    /// One sentence on how the root was chosen.
    pub root_note: String,
    pub notes: Vec<String>,
    pub proposals: Vec<StoredProposal>,
    pub not_read: Vec<NotRead>,
}

/// Who a scan covers: every device of a probe, or those under one group of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub probe: ProbeId,
    pub group: Option<GroupId>,
}

/// A device that can be read, with what is needed to read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub device: DeviceId,
    pub address: IpAddr,
    pub port: u16,
    pub credential: CredentialId,
}

/// The devices of a scan, and which of them can be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub devices: Vec<ScopeDevice>,
    pub targets: Vec<Target>,
    pub not_read: Vec<NotRead>,
}

/// The devices under `scope`, by name.
pub fn devices_in_scope(tree: &Tree, scope: Scope) -> Vec<&Device> {
    let groups: Option<HashSet<GroupId>> = scope.group.map(|root| {
        let mut set: HashSet<GroupId> = HashSet::from([root]);
        loop {
            let before = set.len();
            for g in &tree.groups {
                if g.probe_id == scope.probe && g.parent_group_id.is_some_and(|p| set.contains(&p))
                {
                    set.insert(g.id);
                }
            }
            if set.len() == before {
                break set;
            }
        }
    });
    let mut out: Vec<&Device> = tree
        .devices
        .iter()
        .filter(|d| d.probe_id == scope.probe)
        .filter(|d| match &groups {
            None => true,
            Some(set) => d.group_id.is_some_and(|g| set.contains(&g)),
        })
        .collect();
    out.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
    out
}

/// Work out which devices of `scope` can be read. A device is read with the SNMP credential it
/// inherits, on the port of its own SNMP sensors (161 when it has none), and only where the
/// credential's allowed address ranges include its address, as for a poll.
pub fn plan(tree: &Tree, scope: Scope, now: Timestamp) -> Plan {
    let index = TreeIndex::new(tree);
    let mut out = Plan::default();
    for d in devices_in_scope(tree, scope) {
        out.devices.push(ScopeDevice {
            id: d.id,
            name: d.name.clone(),
            address: d.address,
            has_master_check: d.master_sensor_id.is_some(),
        });
        let not_read = |reason: &str| NotRead {
            device_id: d.id.0,
            device_name: d.name.clone(),
            address: d.address.to_string(),
            reason: reason.to_owned(),
        };
        let credential = index
            .effective(NodeRef::Device(d.id), now)
            .and_then(|e| e.snmp_credential.value);
        let Some(credential) = credential else {
            out.not_read.push(not_read("no SNMP credential"));
            continue;
        };
        if !reach::allows(&tree.credential_ranges, credential, d.address) {
            out.not_read.push(not_read(
                "its SNMP credential is not allowed on this address",
            ));
            continue;
        }
        let port = tree
            .sensors
            .iter()
            .filter(|s| s.device_id == d.id && s.kind.starts_with("snmp_"))
            .find_map(|s| s.params.get("port").and_then(serde_json::Value::as_u64))
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .unwrap_or(161);
        out.targets.push(Target {
            device: d.id,
            address: d.address,
            port,
            credential,
        });
    }
    out
}

fn protocol_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Lldp => "lldp",
        Protocol::Cdp => "cdp",
        Protocol::MacTable => "mac_table",
    }
}

fn confidence_name(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

/// Shape an inference as the result a scan stores.
pub fn assemble(
    devices: &[ScopeDevice],
    read: &BTreeSet<DeviceId>,
    inference: &Inference,
    not_read: Vec<NotRead>,
    mut notes: Vec<String>,
) -> StoredResult {
    let name = |id: DeviceId| {
        devices
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    notes.extend(inference.notes.iter().cloned());
    let proposals = inference
        .proposals
        .iter()
        .filter_map(|p| {
            let d = devices.iter().find(|d| d.id == p.device)?;
            let e = p.evidence.as_ref();
            Some(StoredProposal {
                device_id: d.id.0,
                device_name: d.name.clone(),
                address: d.address.to_string(),
                read: read.contains(&d.id),
                parent_id: p.parent.map(|x| x.0),
                parent_name: p.parent.map(name),
                protocol: e.map(|e| protocol_name(e.protocol).to_owned()),
                parent_port: e.map(|e| e.parent_port.clone()),
                child_port: e.and_then(|e| e.child_port.clone()),
                devices_on_port: e.and_then(|e| u32::try_from(e.devices_on_port).ok()),
                note: e.and_then(|e| e.note.clone()),
                confidence: p.confidence.map(|c| confidence_name(c).to_owned()),
                reason: p.reason.clone(),
            })
        })
        .collect();
    StoredResult {
        root_device_id: inference.root.map(|r| r.0),
        root_basis: match inference.root_basis {
            RootBasis::Chosen => "chosen",
            RootBasis::MostNeighbours { .. } => "most_neighbours",
            RootBasis::None => "none",
        }
        .to_owned(),
        root_note: inference.root_note.clone(),
        notes,
        proposals,
        not_read,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::NodeSettings;
    use probeward_store::{Group, Probe, Sensor};
    use serde_json::json;
    use std::collections::{BTreeMap, HashMap};

    fn now() -> Timestamp {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn uid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn tree() -> (Tree, ProbeId, GroupId, GroupId) {
        let probe = ProbeId(uid(1));
        let top = GroupId(uid(10));
        let sub = GroupId(uid(11));
        let other = GroupId(uid(12));
        let settings = NodeSettings::default();
        let group = |id: GroupId, parent: Option<GroupId>, name: &str| Group {
            id,
            probe_id: probe,
            parent_group_id: parent,
            name: name.into(),
            settings: settings.clone(),
            position: 0,
            created_at: now(),
            updated_at: now(),
            version: 1,
        };
        let device = |n: u128, name: &str, group: Option<GroupId>, snmp: bool| {
            let mut s = settings.clone();
            if snmp {
                s.snmp_credential = Some(CredentialId(uid(500)));
            }
            Device {
                id: DeviceId(uid(n)),
                probe_id: probe,
                group_id: group,
                name: name.into(),
                address: format!("192.0.2.{n}").parse().unwrap(),
                hostname: None,
                windows_transport: Default::default(),
                protocol: None,
                template_id: None,
                template_version: None,
                master_sensor_id: None,
                settings: s,
                position: 0,
                created_at: now(),
                updated_at: now(),
                version: 1,
            }
        };
        let tree = Tree {
            revision: 1,
            probes: vec![Probe {
                id: probe,
                name: "Local probe".into(),
                is_local: true,
                settings: settings.clone(),
                position: 0,
                created_at: now(),
                updated_at: now(),
                version: 1,
            }],
            groups: vec![
                group(top, None, "Top"),
                group(sub, Some(top), "Sub"),
                group(other, None, "Other"),
            ],
            devices: vec![
                device(20, "b-switch", Some(top), true),
                device(21, "a-router", Some(sub), true),
                device(22, "c-printer", Some(sub), false),
                device(23, "elsewhere", Some(other), true),
                device(24, "loose", None, true),
            ],
            sensors: vec![Sensor {
                id: probeward_model::SensorId(uid(900)),
                device_id: DeviceId(uid(20)),
                kind: "snmp_uptime".into(),
                name: "Uptime".into(),
                params: json!({"port": 1161}),
                template_id: None,
                template_version: None,
                discovery_key: None,
                channel_limits: BTreeMap::new(),
                channel_anomaly: BTreeMap::new(),
                anomaly_rebaseline_at: None,
                enabled: true,
                settings: settings.clone(),
                position: 0,
                created_at: now(),
                updated_at: now(),
                version: 1,
            }],
            dependencies: vec![],
            schedules: vec![],
            windows: vec![],
            credential_ranges: HashMap::new(),
            credential_names: HashMap::new(),
        };
        (tree, probe, top, sub)
    }

    #[test]
    fn a_group_scope_takes_its_subgroups_and_a_probe_scope_everything() {
        let (t, probe, top, sub) = tree();
        let names = |s: Scope| {
            devices_in_scope(&t, s)
                .iter()
                .map(|d| d.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(Scope {
                probe,
                group: Some(top)
            }),
            ["a-router", "b-switch", "c-printer"]
        );
        assert_eq!(
            names(Scope {
                probe,
                group: Some(sub)
            }),
            ["a-router", "c-printer"]
        );
        assert_eq!(names(Scope { probe, group: None }).len(), 5);
    }

    #[test]
    fn devices_without_a_credential_or_outside_its_ranges_are_listed_as_not_read() {
        let (mut t, probe, top, _) = tree();
        let p = plan(
            &t,
            Scope {
                probe,
                group: Some(top),
            },
            now(),
        );
        assert_eq!(p.devices.len(), 3);
        assert_eq!(p.targets.len(), 2);
        assert_eq!(p.not_read.len(), 1);
        assert_eq!(p.not_read[0].device_name, "c-printer");
        assert_eq!(p.not_read[0].reason, "no SNMP credential");
        // The port of the device's own SNMP sensor is used.
        let switch = p
            .targets
            .iter()
            .find(|x| x.device == DeviceId(uid(20)))
            .unwrap();
        assert_eq!(switch.port, 1161);
        let router = p
            .targets
            .iter()
            .find(|x| x.device == DeviceId(uid(21)))
            .unwrap();
        assert_eq!(router.port, 161);

        t.credential_ranges.insert(
            CredentialId(uid(500)),
            vec!["198.51.100.0/24".parse().unwrap()],
        );
        let p = plan(
            &t,
            Scope {
                probe,
                group: Some(top),
            },
            now(),
        );
        assert!(p.targets.is_empty());
        assert!(
            p.not_read
                .iter()
                .any(|n| n.reason.contains("not allowed on this address"))
        );
    }
}
