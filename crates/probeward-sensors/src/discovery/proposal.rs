//! From a fingerprint to a proposal: which templates match, which protocol is used and
//! which sensors to create.

use super::compare::{compare, first_number, number};
use super::fingerprint::{CheckResult, Fingerprint, TableCell};
use crate::registry::{CredentialRequirement, Registry};
use crate::templates::{
    Condition, DeviceTemplate, Expansion, Protocol, Role, RowValue, SnmpTable, TemplateSensor,
    Templates, check_limits, fill_placeholders,
};
use probeward_model::{CredentialId, Limits};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TemplateRef {
    pub id: String,
    pub version: u32,
    pub name: String,
}

impl TemplateRef {
    fn of(t: &DeviceTemplate) -> Self {
        Self {
            id: t.id.clone(),
            version: t.version,
            name: t.name.clone(),
        }
    }
}

/// The protocol the device is polled with, shown as a badge.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ProtocolBadge {
    pub protocol: Protocol,
    /// `v2c`, `v3` for SNMP.
    pub version: Option<String>,
    /// For display: `SNMP v2c`, `SSH`, `HTTP`, `Reachability only`.
    pub label: String,
}

fn selected_by_default() -> bool {
    true
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ProposedSensor {
    pub kind: String,
    pub name: String,
    pub params: Value,
    /// Same for the same monitored thing on every discovery run; see
    /// [`Registry::identity_key`].
    pub identity_key: String,
    pub template_id: String,
    pub credential: CredentialRequirement,
    /// The discovery credential that worked for this sensor's protocol.
    pub credential_id: Option<CredentialId>,
    /// False for a sensor that is listed but should not be created unless the operator asks
    /// (a stopped guest, a template): a parked machine must not page.
    #[serde(default = "selected_by_default")]
    pub selected: bool,
    /// Limits for some channels, from the template or read from the device, replacing the
    /// kind's defaults.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub channel_limits: BTreeMap<String, Limits>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct DiscoveryProposal {
    pub address: IpAddr,
    /// Whether anything answered at this address.
    pub responded: bool,
    pub name_suggestion: String,
    /// The primary template. `None` when nothing answered.
    pub template: Option<TemplateRef>,
    /// Add-on templates that matched on top of it.
    pub addons: Vec<TemplateRef>,
    pub protocol: Option<ProtocolBadge>,
    /// True when the only thing known about the device is that it answers ping.
    pub reachability_only: bool,
    pub sensors: Vec<ProposedSensor>,
    /// Every check that was attempted, with the reason for each failure.
    pub checks: Vec<CheckResult>,
}

pub fn condition_holds(c: &Condition, fp: &Fingerprint) -> bool {
    match c {
        Condition::IcmpReachable(want) => fp.icmp.reachable == *want,
        Condition::SnmpReachable(want) => fp.snmp.is_some() == *want,
        Condition::SysObjectIdPrefix(prefix) => fp
            .snmp
            .as_ref()
            .and_then(|s| s.sys_object_id.as_deref())
            .zip(crate::proto::snmp::Oid::parse(prefix))
            .is_some_and(|(have, want)| {
                crate::proto::snmp::Oid::parse(have).is_some_and(|h| h.starts_with(&want))
            }),
        Condition::SysDescrRegex(p) => fp
            .snmp
            .as_ref()
            .and_then(|s| s.sys_descr.as_deref())
            .is_some_and(|d| regex_matches(p, d)),
        Condition::SnmpSupports(what) => {
            fp.snmp.as_ref().is_some_and(|s| s.supports.contains(what))
        }
        Condition::TcpPortOpen(port) => fp.port_open(*port),
        Condition::BannerRegex { port, pattern } => fp
            .tcp
            .iter()
            .find(|t| t.port == *port && t.open)
            .and_then(|t| t.banner.as_deref())
            .is_some_and(|b| regex_matches(pattern, b)),
        Condition::SshOk(want) => fp.ssh.is_some() == *want,
        Condition::UnameRegex(p) => fp.ssh.as_ref().is_some_and(|s| regex_matches(p, &s.uname)),
        Condition::WinrmListening(want) => !fp.winrm_listeners.is_empty() == *want,
        Condition::WinrmOk(want) => fp.winrm.is_some() == *want,
        Condition::ProxmoxWeb(want) => fp.proxmox.is_some() == *want,
        Condition::ProxmoxApi(want) => fp.proxmox.as_ref().is_some_and(|p| p.api) == *want,
        Condition::VmwareWeb(want) => fp.vmware.is_some() == *want,
        Condition::VmwareApi(want) => fp.vmware.as_ref().is_some_and(|v| v.api) == *want,
        Condition::DockerWeb(want) => fp.docker.is_some() == *want,
        Condition::DockerApi(want) => fp.docker.as_ref().is_some_and(|d| d.api) == *want,
        Condition::KubernetesWeb(want) => fp.kubernetes.is_some() == *want,
        Condition::KubernetesApi(want) => fp.kubernetes.as_ref().is_some_and(|k| k.api) == *want,
        Condition::WindowsRegex(p) => fp
            .winrm
            .as_ref()
            .is_some_and(|w| regex_matches(p, &w.description())),
        Condition::WindowsService(name) => fp
            .winrm
            .as_ref()
            .is_some_and(|w| w.services.iter().any(|s| s.name.eq_ignore_ascii_case(name))),
        Condition::SysObjectIdStartsWith(prefix) => {
            dotted_sys_object_id(fp).is_some_and(|o| o.starts_with(prefix.as_str()))
        }
        Condition::SysObjectIdRegex(p) => {
            dotted_sys_object_id(fp).is_some_and(|o| regex_matches(p, &o))
        }
        Condition::SysDescrContains(t) => fp
            .snmp
            .as_ref()
            .and_then(|s| s.sys_descr.as_deref())
            .is_some_and(|d| d.contains(t.as_str())),
        Condition::SnmpGet(g) => fp.snmp.as_ref().is_some_and(|s| {
            let key = crate::proto::snmp::Oid::parse(&g.oid)
                .map(|o| o.to_string())
                .unwrap_or_default();
            compare(s.objects.get(&key).map(String::as_str), g.op, &g.value)
        }),
        Condition::Not(inner) => !condition_holds(inner, fp),
        Condition::AllOf(list) => list.iter().all(|c| condition_holds(c, fp)),
        Condition::AnyOf(list) => list.iter().any(|c| condition_holds(c, fp)),
    }
}

/// `sysObjectID` with a leading dot, the way definitions written for other tools spell it.
fn dotted_sys_object_id(fp: &Fingerprint) -> Option<String> {
    fp.snmp
        .as_ref()
        .and_then(|s| s.sys_object_id.as_deref())
        .map(|o| format!(".{}", o.trim_start_matches('.')))
}

/// What can be said about a condition before the objects its `snmp_get` tests are read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    fn of(b: bool) -> Tri {
        if b { Tri::Yes } else { Tri::No }
    }
}

/// Evaluate a condition with every `snmp_get` unknown.
pub(crate) fn condition_before_gets(c: &Condition, fp: &Fingerprint) -> Tri {
    match c {
        Condition::SnmpGet(_) => {
            if fp.snmp.is_some() {
                Tri::Unknown
            } else {
                Tri::No
            }
        }
        Condition::Not(inner) => match condition_before_gets(inner, fp) {
            Tri::Yes => Tri::No,
            Tri::No => Tri::Yes,
            Tri::Unknown => Tri::Unknown,
        },
        Condition::AllOf(list) => all_tri(list, fp),
        Condition::AnyOf(list) => any_tri(list, fp),
        other => Tri::of(condition_holds(other, fp)),
    }
}

fn all_tri(list: &[Condition], fp: &Fingerprint) -> Tri {
    let mut out = Tri::Yes;
    for c in list {
        match condition_before_gets(c, fp) {
            Tri::No => return Tri::No,
            Tri::Unknown => out = Tri::Unknown,
            Tri::Yes => {}
        }
    }
    out
}

fn any_tri(list: &[Condition], fp: &Fingerprint) -> Tri {
    let mut out = Tri::No;
    for c in list {
        match condition_before_gets(c, fp) {
            Tri::Yes => return Tri::Yes,
            Tri::Unknown => out = Tri::Unknown,
            Tri::No => {}
        }
    }
    out
}

/// Can the template still match once its `snmp_get` objects are read?
pub(crate) fn template_before_gets(t: &DeviceTemplate, fp: &Fingerprint) -> Tri {
    let all = all_tri(&t.rules.all, fp);
    let any = if t.rules.any.is_empty() {
        Tri::Yes
    } else {
        any_tri(&t.rules.any, fp)
    };
    match (all, any) {
        (Tri::No, _) | (_, Tri::No) => Tri::No,
        (Tri::Yes, Tri::Yes) => Tri::Yes,
        _ => Tri::Unknown,
    }
}

/// The OIDs of the `snmp_get` conditions that still decide something: those inside branches
/// that are not settled by what the fingerprint already shows.
pub(crate) fn undecided_gets(c: &Condition, fp: &Fingerprint, out: &mut BTreeSet<String>) {
    if condition_before_gets(c, fp) != Tri::Unknown {
        return;
    }
    match c {
        Condition::SnmpGet(g) => {
            if let Some(o) = crate::proto::snmp::Oid::parse(&g.oid) {
                out.insert(o.to_string());
            }
        }
        Condition::Not(inner) => undecided_gets(inner, fp, out),
        Condition::AllOf(list) | Condition::AnyOf(list) => {
            for c in list {
                undecided_gets(c, fp, out);
            }
        }
        _ => {}
    }
}

/// The primary template and the add-ons a fingerprint selects, best first.
pub fn select_templates<'a>(
    templates: &'a Templates,
    fp: &Fingerprint,
) -> (Option<&'a DeviceTemplate>, Vec<&'a DeviceTemplate>) {
    let mut matching: Vec<&DeviceTemplate> = templates
        .device_templates()
        .iter()
        .filter(|t| template_matches(t, fp))
        .collect();
    matching.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    let primary = matching.iter().find(|t| t.role == Role::Primary).copied();
    let addons = matching
        .iter()
        .filter(|t| t.role == Role::Addon)
        .copied()
        .collect();
    (primary, addons)
}

fn regex_matches(pattern: &str, text: &str) -> bool {
    // Patterns are compiled and checked when templates load; a bad one simply never matches.
    regex::Regex::new(pattern).is_ok_and(|r| r.is_match(text))
}

/// Does the fingerprint satisfy the template's match rules?
pub fn template_matches(t: &DeviceTemplate, fp: &Fingerprint) -> bool {
    t.rules.all.iter().all(|c| condition_holds(c, fp))
        && (t.rules.any.is_empty() || t.rules.any.iter().any(|c| condition_holds(c, fp)))
}

/// The protocol family a sensor kind belongs to, which decides whether it fits the protocol
/// the device ended up with. Kinds that do not depend on the device's management protocol
/// return `None`.
fn family(kind: &str) -> Option<Protocol> {
    if kind.starts_with("snmp_") {
        Some(Protocol::Snmp)
    } else if kind.starts_with("ssh_") {
        Some(Protocol::Ssh)
    } else if kind.starts_with("win_") {
        Some(Protocol::Winrm)
    } else {
        None
    }
}

fn chain_step_works(p: Protocol, fp: &Fingerprint) -> bool {
    match p {
        Protocol::Snmp => fp.snmp.is_some(),
        Protocol::Ssh => fp.ssh.is_some(),
        Protocol::Http => fp.port_open(80) || fp.port_open(443),
        Protocol::Icmp => fp.icmp.reachable || fp.tcp.iter().any(|t| t.open),
        Protocol::Winrm => fp.winrm.is_some(),
    }
}

/// Fill `{field}` placeholders in a sensor name from its parameters.
fn render_name(template: &str, params: &Map<String, Value>, service: Option<&str>) -> String {
    let mut out = template.to_owned();
    for (k, v) in params {
        let text = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out = out.replace(&format!("{{{k}}}"), &text);
    }
    if let Some(s) = service {
        out = out.replace("{service}", s);
    }
    out
}

fn expansions(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    let base = ts.params.clone();
    let plain = |(params, service): (Map<String, Value>, Option<String>)| Expanded {
        params,
        service,
        name: None,
        selected: true,
        limits: ts.channel_limits.clone(),
    };
    let rows: Vec<(Map<String, Value>, Option<String>)> = match &ts.expand {
        None => vec![(base, None)],
        Some(Expansion::SnmpTable(t)) => return table_rows(ts, t, fp),
        Some(Expansion::ProxmoxNodes) => return proxmox_nodes(ts, fp),
        Some(Expansion::ProxmoxGuests) => return proxmox_guests(ts, fp),
        Some(Expansion::ProxmoxStorages) => return proxmox_storages(ts, fp),
        Some(Expansion::VmwareHosts) => return vmware_hosts(ts, fp),
        Some(Expansion::VmwareDatastores) => return vmware_datastores(ts, fp),
        Some(Expansion::VmwareVms) => return vmware_vms(ts, fp),
        Some(Expansion::WindowsHypervVms) => return hyperv_vms(ts, fp),
        Some(Expansion::DockerContainers) => return docker_containers(ts, fp),
        Some(Expansion::KubernetesNodes) => return kubernetes_nodes(ts, fp),
        Some(Expansion::KubernetesWorkloads) => return kubernetes_workloads(ts, fp),
        Some(Expansion::SnmpInterfaces) => fp
            .snmp
            .iter()
            .flat_map(|s| s.interfaces.iter())
            .filter(|i| i.is_operational() && !i.is_loopback())
            .map(|i| {
                let mut p = base.clone();
                p.insert("if_index".into(), json!(i.index));
                p.insert("if_name".into(), json!(i.name));
                if let Some(d) = &i.descr {
                    p.insert("if_descr".into(), json!(d));
                }
                (p, None)
            })
            .collect(),
        Some(Expansion::SshMounts) => fp
            .ssh
            .iter()
            .flat_map(|s| s.mounts.iter())
            .map(|m| {
                let mut p = base.clone();
                p.insert("mount".into(), json!(m.mount));
                (p, None)
            })
            .collect(),
        Some(Expansion::SnmpStorage) => fp
            .snmp
            .iter()
            .flat_map(|s| s.storage.iter())
            .map(|d| {
                let mut p = base.clone();
                p.insert("storage_index".into(), json!(d.index));
                p.insert("storage_descr".into(), json!(d.descr));
                (p, None)
            })
            .collect(),
        Some(Expansion::SshServices) => fp
            .ssh
            .iter()
            .flat_map(|s| s.services.iter())
            .map(|u| {
                let mut p = base.clone();
                p.insert("unit".into(), json!(u));
                (p, None)
            })
            .collect(),
        Some(Expansion::OpenTcpPorts { ports }) => ports
            .iter()
            .filter(|p| fp.port_open(p.port))
            .map(|p| {
                let mut params = base.clone();
                params.insert("port".into(), json!(p.port));
                (params, Some(p.service.clone()))
            })
            .collect(),
        Some(Expansion::WindowsVolumes) => fp
            .winrm
            .iter()
            .flat_map(|w| w.volumes.iter())
            .map(|v| {
                let mut p = base.clone();
                p.insert("volume".into(), json!(v));
                (p, None)
            })
            .collect(),
        Some(Expansion::WindowsAdapters) => fp
            .winrm
            .iter()
            .flat_map(|w| w.adapters.iter())
            .map(|a| {
                let mut p = base.clone();
                p.insert("adapter".into(), json!(a));
                (p, None)
            })
            .collect(),
        Some(Expansion::WindowsReplicationPartners) => fp
            .winrm
            .iter()
            .flat_map(|w| w.replication_partners.iter())
            .map(|partner| {
                let mut p = base.clone();
                p.insert("partner".into(), json!(partner));
                (p, None)
            })
            .collect(),
        Some(Expansion::WindowsServices) => fp
            .winrm
            .iter()
            .flat_map(|w| w.services.iter())
            .filter(|s| !crate::sensors::win_service::is_per_user_service(&s.name))
            .map(|s| {
                let mut p = base.clone();
                p.insert("name".into(), json!(s.name));
                (p, Some(s.display_name.clone()))
            })
            .collect(),
    };
    rows.into_iter().map(plain).collect()
}

/// One sensor an expansion asks for.
struct Expanded {
    params: Map<String, Value>,
    service: Option<String>,
    /// The name, when the expansion has already rendered it.
    name: Option<String>,
    /// Whether the sensor is created unless the operator leaves it out.
    selected: bool,
    /// Limits read from the device, by channel.
    limits: BTreeMap<String, Limits>,
}

/// The cells of one walked column, by row index. A column with a single cell is a scalar
/// object and stands for every row, the way definitions written for other tools expect.
struct Column<'a> {
    by_index: BTreeMap<&'a str, &'a str>,
    sole: Option<&'a str>,
}

impl<'a> Column<'a> {
    fn of(cells: Option<&'a Vec<TableCell>>) -> Self {
        let cells = cells.map(Vec::as_slice).unwrap_or_default();
        Column {
            by_index: cells
                .iter()
                .map(|c| (c.index.as_str(), c.value.as_str()))
                .collect(),
            sole: match cells {
                [only] => Some(only.value.as_str()),
                _ => None,
            },
        }
    }

    fn at(&self, index: &str) -> Option<&'a str> {
        self.by_index.get(index).copied().or(self.sole)
    }
}

fn dotted(o: &str) -> String {
    crate::proto::snmp::Oid::parse(o)
        .map(|o| o.to_string())
        .unwrap_or_default()
}

fn table_rows(ts: &TemplateSensor, t: &SnmpTable, fp: &Fingerprint) -> Vec<Expanded> {
    let Some(snmp) = fp.snmp.as_ref() else {
        return Vec::new();
    };
    let Some(values) = snmp.columns.get(&dotted(&t.value_column)) else {
        return Vec::new();
    };
    let columns: BTreeMap<&str, Column> = t
        .columns
        .iter()
        .map(|(name, o)| (name.as_str(), Column::of(snmp.columns.get(&dotted(o)))))
        .collect();
    let labels: Vec<String> = ts
        .params
        .get("value_map")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("label").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    for (count, cell) in values.iter().enumerate() {
        if out.len() >= t.max_rows as usize {
            break;
        }
        let index = cell.index.as_str();
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        vars.insert("index".into(), index.to_owned());
        vars.insert("count".into(), (count + 1).to_string());
        for (i, part) in index.split('.').enumerate() {
            vars.insert(format!("subindex{i}"), part.to_owned());
        }
        for (name, col) in &columns {
            vars.insert((*name).to_owned(), col.at(index).unwrap_or("").to_owned());
        }

        let skipped = t.skip.iter().any(|s| {
            let have = if s.index {
                Some(index)
            } else if let Some(c) = &s.column {
                columns.get(c.as_str()).and_then(|col| col.at(index))
            } else {
                Some(cell.value.as_str())
            };
            compare(have, s.op, &s.value)
        });
        if skipped {
            continue;
        }
        let usable = match t.value {
            RowValue::Number => first_number(&cell.value).is_some(),
            RowValue::State => first_number(&cell.value).is_some() || labels.contains(&cell.value),
            RowValue::Any => true,
        };
        if !usable {
            continue;
        }

        let mut params = ts.params.clone();
        for (k, v) in &t.row_params {
            params.insert(k.clone(), Value::String(fill_placeholders(v, &vars)));
        }
        let mut limits = ts.channel_limits.clone();
        if let Some(l) = &t.limits {
            let read = |c: &Option<String>| {
                c.as_ref()
                    .and_then(|c| columns.get(c.as_str()))
                    .and_then(|col| col.at(index))
                    .and_then(number)
                    .map(|n| n * l.scale + l.offset)
                    .filter(|n| n.is_finite())
            };
            let from_device = Limits {
                error_min: read(&l.error_min),
                warn_min: read(&l.warn_min),
                warn_max: read(&l.warn_max),
                error_max: read(&l.error_max),
            };
            let fixed = limits.get(&l.channel).copied().unwrap_or_default();
            let merged = Limits {
                error_min: from_device.error_min.or(fixed.error_min),
                warn_min: from_device.warn_min.or(fixed.warn_min),
                warn_max: from_device.warn_max.or(fixed.warn_max),
                error_max: from_device.error_max.or(fixed.error_max),
            };
            // The device's own thresholds win over the template's fixed ones; when the two
            // do not nest, only the device's are kept, and none when even those do not nest.
            let chosen = [merged, from_device]
                .into_iter()
                .find(|c| check_limits(c).is_ok())
                .unwrap_or_default();
            if chosen.is_empty() {
                limits.remove(&l.channel);
            } else {
                limits.insert(l.channel.clone(), chosen);
            }
        }
        let mut name = fill_placeholders(&ts.name, &vars).trim().to_owned();
        if name.is_empty()
            && let Some(f) = &t.fallback_name
        {
            name = fill_placeholders(f, &vars).trim().to_owned();
        }
        out.push(Expanded {
            params,
            service: None,
            name: Some(name.chars().take(200).collect()),
            selected: true,
            limits,
        });
    }
    out
}

fn proxmox_nodes(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.proxmox
        .iter()
        .flat_map(|p| p.nodes.iter())
        .filter(|n| n.online)
        .map(|n| {
            let mut params = ts.params.clone();
            params.insert("node".into(), json!(n.name));
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([("node".to_owned(), n.name.clone())]),
                )),
                selected: true,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn proxmox_guests(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.proxmox
        .iter()
        .flat_map(|p| p.guests.iter())
        .map(|g| {
            let mut params = ts.params.clone();
            params.insert("vmid".into(), json!(g.vmid));
            // A template can never run: expecting it to would be a permanent Down.
            if g.template {
                params.insert("expect_running".into(), json!(false));
            }
            let what = if g.template {
                "template"
            } else if g.kind == "lxc" {
                "container"
            } else {
                "VM"
            };
            let name = if g.name.is_empty() {
                format!("{what} {}", g.vmid)
            } else {
                format!("{what} {} ({})", g.name, g.vmid)
            };
            Expanded {
                params,
                service: None,
                name: Some(name),
                // A parked machine would otherwise page for being parked.
                selected: g.status == "running" && !g.template,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn proxmox_storages(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    let mut seen_shared = BTreeSet::new();
    fp.proxmox
        .iter()
        .flat_map(|p| p.storages.iter())
        .filter(|s| s.enabled)
        // A shared storage is the same on every node: one sensor is enough.
        .filter(|s| !s.shared || seen_shared.insert(s.storage.clone()))
        .map(|s| {
            let mut params = ts.params.clone();
            params.insert("node".into(), json!(s.node));
            params.insert("storage".into(), json!(s.storage));
            Expanded {
                params,
                service: None,
                name: Some(format!("Storage {}", s.storage)),
                selected: true,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn vmware_hosts(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.vmware
        .iter()
        .flat_map(|v| v.hosts.iter().map(move |h| (v, h)))
        .filter(|(_, h)| h.connected)
        .map(|(v, h)| {
            let mut params = ts.params.clone();
            // An ESXi host has only itself, and the sensor then needs no name, which keeps it
            // working when the host is renamed. vCenter holds many.
            if v.vcenter {
                params.insert("host".into(), json!(h.name));
            }
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([("host".to_owned(), h.name.clone())]),
                )),
                selected: true,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn vmware_datastores(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.vmware
        .iter()
        .flat_map(|v| v.datastores.iter())
        .map(|d| {
            let mut params = ts.params.clone();
            params.insert("datastore".into(), json!(d.name));
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([("datastore".to_owned(), d.name.clone())]),
                )),
                selected: d.accessible,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn vmware_vms(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.vmware
        .iter()
        .flat_map(|v| v.vms.iter())
        .map(|m| {
            let mut params = ts.params.clone();
            params.insert("vm".into(), json!(m.name));
            // A template can never run: expecting it to would be a permanent Down.
            if m.template {
                params.insert("expect_running".into(), json!(false));
            }
            let what = if m.template { "template" } else { "VM" };
            Expanded {
                params,
                service: None,
                name: Some(format!("{what} {}", m.name)),
                // A parked machine would otherwise page for being parked.
                selected: m.powered_on && !m.template,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn hyperv_vms(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.winrm
        .iter()
        .flat_map(|w| w.hyperv_vms.iter())
        .map(|m| {
            let mut params = ts.params.clone();
            params.insert("vm".into(), json!(m.name));
            // A machine that is off now is probably meant to be: expecting it to run would
            // page for it from the first poll.
            if !m.running {
                params.insert("expect_running".into(), json!(false));
            }
            Expanded {
                params,
                service: None,
                name: Some(format!("VM {}", m.name)),
                selected: m.running,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn docker_containers(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.docker
        .iter()
        .flat_map(|d| d.containers.iter())
        .map(|c| {
            let mut params = ts.params.clone();
            params.insert("container".into(), json!(c.name));
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([("container".to_owned(), c.name.clone())]),
                )),
                // A container someone stopped would otherwise page for being stopped.
                selected: c.state == "running",
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn kubernetes_nodes(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.kubernetes
        .iter()
        .flat_map(|k| k.nodes.iter())
        .map(|n| {
            let mut params = ts.params.clone();
            params.insert("node".into(), json!(n.name));
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([("node".to_owned(), n.name.clone())]),
                )),
                // A node that is not ready now would page from the first poll for something
                // that may be known (a node being replaced); a person decides.
                selected: n.ready,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn kubernetes_workloads(ts: &TemplateSensor, fp: &Fingerprint) -> Vec<Expanded> {
    fp.kubernetes
        .iter()
        .flat_map(|k| k.workloads.iter())
        .map(|w| {
            let mut params = ts.params.clone();
            params.insert("namespace".into(), json!(w.namespace));
            params.insert("kind".into(), json!(w.kind));
            params.insert("name".into(), json!(w.name));
            Expanded {
                params,
                service: None,
                name: Some(fill_placeholders(
                    &ts.name,
                    &BTreeMap::from([
                        ("kind".to_owned(), w.kind_label().to_owned()),
                        ("namespace".to_owned(), w.namespace.clone()),
                        ("name".to_owned(), w.name.clone()),
                    ]),
                )),
                selected: true,
                limits: ts.channel_limits.clone(),
            }
        })
        .collect()
}

fn name_suggestion(fp: &Fingerprint) -> String {
    let from_snmp = fp
        .snmp
        .as_ref()
        .and_then(|s| s.sys_name.as_deref())
        .map(str::trim)
        .filter(|n| !n.is_empty());
    let from_winrm = fp
        .winrm
        .as_ref()
        .and_then(|w| w.computer_name.as_deref())
        .map(str::trim)
        .filter(|n| !n.is_empty());
    let name = from_snmp
        .or(fp.hostname.as_deref().filter(|h| !h.is_empty()))
        .or(from_winrm)
        .map(str::to_owned)
        .unwrap_or_else(|| fp.address.to_string());
    name.chars().take(63).collect()
}

/// Turn a fingerprint into a proposal. Pure: the same fingerprint always gives the same
/// proposal, with sensors in a stable order, which is what makes a second discovery run
/// propose nothing new.
pub fn propose(templates: &Templates, registry: &Registry, fp: &Fingerprint) -> DiscoveryProposal {
    let (primary, addons) = select_templates(templates, fp);

    let mut proposal = DiscoveryProposal {
        address: fp.address,
        responded: fp.responded(),
        name_suggestion: name_suggestion(fp),
        template: primary.map(TemplateRef::of),
        addons: addons.iter().map(|t| TemplateRef::of(t)).collect(),
        protocol: None,
        reachability_only: false,
        sensors: Vec::new(),
        checks: fp.checks.clone(),
    };
    let Some(primary) = primary else {
        return proposal;
    };

    // The first protocol in the template's chain that actually worked is the one in use.
    let chosen = primary
        .protocol_chain
        .iter()
        .copied()
        .find(|p| chain_step_works(*p, fp));
    // A matched add-on means a recognised service answered, which is more than ping.
    proposal.reachability_only = chosen == Some(Protocol::Icmp)
        && fp.snmp.is_none()
        && fp.ssh.is_none()
        && fp.winrm.is_none()
        && addons.is_empty();
    proposal.protocol = chosen.map(|p| {
        let version = (p == Protocol::Snmp)
            .then(|| fp.snmp.as_ref().map(|s| s.version.clone()))
            .flatten();
        let label = match (p, &version) {
            (Protocol::Snmp, Some(v)) => format!("SNMP {v}"),
            (Protocol::Snmp, None) => "SNMP".to_owned(),
            (Protocol::Ssh, _) => "SSH".to_owned(),
            (Protocol::Http, _) => "HTTP".to_owned(),
            (Protocol::Winrm, _) if fp.winrm.as_ref().is_some_and(|w| w.https) => {
                "WinRM over HTTPS".to_owned()
            }
            (Protocol::Winrm, _) => "WinRM".to_owned(),
            (Protocol::Icmp, _) if proposal.reachability_only => "Reachability only".to_owned(),
            (Protocol::Icmp, _) => "ICMP".to_owned(),
        };
        ProtocolBadge {
            protocol: p,
            version,
            label,
        }
    });

    let mut seen: BTreeSet<String> = BTreeSet::new();
    for template in std::iter::once(primary).chain(addons.iter().copied()) {
        for ts in &template.sensors {
            if !ts.when.iter().all(|c| condition_holds(c, fp)) {
                continue;
            }
            // A sensor that speaks a protocol other than the one chosen would fail at
            // every poll; fallback happens here, not there.
            if let Some(fam) = family(&ts.kind)
                && chosen != Some(fam)
            {
                continue;
            }
            for Expanded {
                mut params,
                service,
                name,
                selected,
                limits,
            } in expansions(ts, fp)
            {
                // Sensors default to the standard ports; discovery may have found the
                // service elsewhere.
                match family(&ts.kind) {
                    Some(Protocol::Snmp) => {
                        if let Some(s) = fp.snmp.as_ref().filter(|s| s.port != 161) {
                            params.insert("port".into(), json!(s.port));
                        }
                    }
                    Some(Protocol::Ssh) => {
                        if let Some(s) = fp.ssh.as_ref().filter(|s| s.port != 22) {
                            params.insert("port".into(), json!(s.port));
                        }
                    }
                    Some(Protocol::Winrm) => {
                        if let Some(w) = fp.winrm.as_ref() {
                            let default = if w.https {
                                crate::proto::winrm::DEFAULT_HTTPS_PORT
                            } else {
                                crate::proto::winrm::DEFAULT_HTTP_PORT
                            };
                            if w.https {
                                params.insert("https".into(), json!(true));
                            }
                            if w.port != default {
                                params.insert("port".into(), json!(w.port));
                            }
                        }
                    }
                    _ => {}
                }
                // The Proxmox sensors pin the certificate discovery saw, and use the port it
                // was found on.
                if ts.kind.starts_with("proxmox_")
                    && let Some(pf) = fp.proxmox.as_ref()
                {
                    params
                        .entry("tls_fingerprint")
                        .or_insert_with(|| json!(pf.fingerprint));
                    if pf.port != 8006 {
                        params.insert("port".into(), json!(pf.port));
                    }
                }
                // The same for the VMware sensors.
                if ts.kind.starts_with("vmware_")
                    && let Some(vf) = fp.vmware.as_ref()
                {
                    params
                        .entry("tls_fingerprint")
                        .or_insert_with(|| json!(vf.fingerprint));
                    if vf.port != 443 {
                        params.insert("port".into(), json!(vf.port));
                    }
                }
                // The Docker sensors pin the certificate discovery saw, and use the port it was
                // found on.
                if ts.kind.starts_with("docker_")
                    && let Some(df) = fp.docker.as_ref()
                {
                    params
                        .entry("tls_fingerprint")
                        .or_insert_with(|| json!(df.fingerprint));
                    if df.port != 2376 {
                        params.insert("port".into(), json!(df.port));
                    }
                }
                // The Kubernetes sensors use the port the API server was found on, and pin its
                // certificate only when nothing vouched for it (see `discovery::kubernetes`).
                if ts.kind.starts_with("k8s_")
                    && let Some(kf) = fp.kubernetes.as_ref()
                {
                    if kf.pinned {
                        params
                            .entry("tls_fingerprint")
                            .or_insert_with(|| json!(kf.fingerprint));
                    }
                    if kf.port != crate::proto::kube::DEFAULT_PORT {
                        params.insert("port".into(), json!(kf.port));
                    }
                }
                let value = Value::Object(params.clone());
                let Ok(identity_key) = registry.identity_key(&ts.kind, &value) else {
                    continue;
                };
                if !seen.insert(identity_key.clone()) {
                    continue;
                }
                let credential = registry
                    .required_credential(&ts.kind)
                    .unwrap_or(CredentialRequirement::None);
                let credential_id = match credential {
                    CredentialRequirement::Snmp | CredentialRequirement::OptionalSnmp => {
                        fp.snmp.as_ref().map(|s| s.credential_id)
                    }
                    CredentialRequirement::Ssh => fp.ssh.as_ref().map(|s| s.credential_id),
                    CredentialRequirement::Windows => fp.winrm.as_ref().map(|w| w.credential_id),
                    CredentialRequirement::Secret => {
                        fp.proxmox.as_ref().and_then(|p| p.credential_id)
                    }
                    CredentialRequirement::Vsphere => {
                        fp.vmware.as_ref().and_then(|v| v.credential_id)
                    }
                    CredentialRequirement::OptionalTlsClient => {
                        fp.docker.as_ref().and_then(|d| d.credential_id)
                    }
                    CredentialRequirement::Kubernetes => {
                        fp.kubernetes.as_ref().and_then(|k| k.credential_id)
                    }
                    // Discovery has no RADIUS, mail, file transfer or AWS login to offer.
                    CredentialRequirement::None
                    | CredentialRequirement::Radius
                    | CredentialRequirement::Aws
                    | CredentialRequirement::OptionalSecret
                    | CredentialRequirement::Login
                    | CredentialRequirement::OptionalLogin => None,
                };
                proposal.sensors.push(ProposedSensor {
                    kind: ts.kind.clone(),
                    name: render_name(
                        name.as_deref().unwrap_or(&ts.name),
                        &params,
                        service.as_deref(),
                    ),
                    params: value,
                    identity_key,
                    template_id: template.id.clone(),
                    credential,
                    credential_id,
                    selected,
                    channel_limits: limits,
                });
            }
        }
    }
    proposal
}

/// An existing sensor, as the server stores it.
#[derive(Clone, PartialEq, Debug)]
pub struct ExistingSensor {
    pub kind: String,
    pub params: Value,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct ProposalDiff {
    /// Proposed sensors the device does not have yet.
    pub to_add: Vec<ProposedSensor>,
    /// Identity keys present on both sides. Left alone: overrides and history stay.
    pub unchanged: Vec<String>,
    /// Identity keys of existing sensors the new proposal no longer contains. Reported, never
    /// removed automatically.
    pub no_longer_proposed: Vec<String>,
}

/// Compare a rediscovery proposal with the sensors a device already has.
pub fn diff_against_existing(
    registry: &Registry,
    existing: &[ExistingSensor],
    proposal: &DiscoveryProposal,
) -> ProposalDiff {
    let have: BTreeSet<String> = existing
        .iter()
        .filter_map(|e| registry.identity_key(&e.kind, &e.params).ok())
        .collect();
    let proposed: BTreeSet<&str> = proposal
        .sensors
        .iter()
        .map(|s| s.identity_key.as_str())
        .collect();
    ProposalDiff {
        to_add: proposal
            .sensors
            .iter()
            .filter(|s| !have.contains(&s.identity_key))
            .cloned()
            .collect(),
        unchanged: proposal
            .sensors
            .iter()
            .filter(|s| have.contains(&s.identity_key))
            .map(|s| s.identity_key.clone())
            .collect(),
        no_longer_proposed: have
            .iter()
            .filter(|k| !proposed.contains(k.as_str()))
            .cloned()
            .collect(),
    }
}
