//! Building the export document from the tree.
//!
//! Only what the operator set is written. Settings go out as they are stored (an absent key
//! means "inherit", a present key is an override even when it equals the default), with ids of
//! credentials, destinations and schedules replaced by their names. The settings are read
//! through the model's own serialisation, so a setting added to the model is exported without
//! touching this file; `SETTINGS_FIELDS` says what each known one is, and a test fails when the
//! model has a field that is not listed.

use super::doc::{
    AnomalyDoc, CredentialDoc, DestinationDoc, DeviceDoc, GroupDoc, Layout, LimitsDoc, ParentRef,
    RangeDoc, Root, ScheduleDoc, Scope, ScopeKind, SensorDoc, SensorRef, Settings, SiteDoc,
    TemplateRef, TimingDoc, WindowDoc,
};
use probeward_model::{
    Credential, CredentialId, DestinationId, NodeSettings, PlaybookId, ScheduleId, WindowTiming,
    WindowsTransport,
};
use probeward_store::{
    Dependent, Destination, Device, Group, MaintenanceWindow, NodeRef, Probe, Sensor, Tree,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// How a webhook's signing key is written in the files: the credential's name, where the
/// database holds its id under `notify::SIGNING_CREDENTIAL_KEY`.
pub const SIGNING_NAME_KEY: &str = "signing_credential";

/// Where a credential's allowed address ranges are written: among its non-secret settings.
pub const ALLOWED_RANGES_KEY: &str = "allowed_ranges";

/// Where a credential kept in an external store says where: the whole reference (store, mount,
/// path, the key of each field and its plain settings), which holds no secret.
pub const REFERENCE_KEY: &str = "external_store";

/// What an export does with a field of the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Treatment {
    /// Written as it is.
    Plain,
    /// A credential id, written as the credential's name.
    CredentialName,
    /// A list of notification rules; destination and schedule ids become names.
    NotifyRules,
    /// `always` or a schedule id, written as `always` or the schedule's name.
    ScheduleChoice,
    /// A Warden policy; its playbook id is written as the playbook's name. Playbooks are not
    /// part of the files: the name must match one in the installation the files go to.
    WardenPolicy,
    /// Written under another name or as part of another field; the string says where.
    Elsewhere(&'static str),
    /// Operational state, identity of the row or bookkeeping: not configuration.
    NotConfiguration(&'static str),
}

/// Every field of `NodeSettings` and how it is exported.
pub const SETTINGS_FIELDS: &[(&str, Treatment)] = &[
    ("interval_secs", Treatment::Plain),
    ("timeout_secs", Treatment::Plain),
    ("failure_count", Treatment::Plain),
    ("repeat_interval_secs", Treatment::Plain),
    ("max_concurrent_polls", Treatment::Plain),
    ("settle_secs", Treatment::Plain),
    ("snmp_credential", Treatment::CredentialName),
    ("ssh_credential", Treatment::CredentialName),
    ("windows_credential", Treatment::CredentialName),
    ("radius_credential", Treatment::CredentialName),
    ("vsphere_credential", Treatment::CredentialName),
    ("tls_client_credential", Treatment::CredentialName),
    ("aws_credential", Treatment::CredentialName),
    ("kubernetes_credential", Treatment::CredentialName),
    ("notify", Treatment::NotifyRules),
    (
        "pause",
        Treatment::NotConfiguration(
            "a pause is operational state: it expires or is lifted by a person",
        ),
    ),
    ("secret_credential", Treatment::CredentialName),
    ("login_credential", Treatment::CredentialName),
    ("monitoring_schedule", Treatment::ScheduleChoice),
    ("warden", Treatment::WardenPolicy),
];

const ROW_BOOKKEEPING: &str = "bookkeeping of the row, not set by an operator";
const ROW_PARENT: &str = "where the object sits is the nesting of the document";

/// Every field of the tree objects and how it is exported. A test compares these lists with the
/// struct definitions in `probeward-store`.
pub const PROBE_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("name", Treatment::Plain),
    ("is_local", Treatment::Elsewhere("local")),
    ("settings", Treatment::Plain),
    ("position", Treatment::Plain),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];
pub const GROUP_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("probe_id", Treatment::NotConfiguration(ROW_PARENT)),
    ("parent_group_id", Treatment::NotConfiguration(ROW_PARENT)),
    ("name", Treatment::Plain),
    ("settings", Treatment::Plain),
    ("position", Treatment::Plain),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];
pub const DEVICE_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("probe_id", Treatment::NotConfiguration(ROW_PARENT)),
    ("group_id", Treatment::NotConfiguration(ROW_PARENT)),
    ("name", Treatment::Plain),
    ("address", Treatment::Plain),
    ("hostname", Treatment::Plain),
    ("protocol", Treatment::Plain),
    ("windows_transport", Treatment::Plain),
    ("template_id", Treatment::Elsewhere("template.id")),
    ("template_version", Treatment::Elsewhere("template.version")),
    (
        "master_sensor_id",
        Treatment::Elsewhere("master on the sensor"),
    ),
    ("settings", Treatment::Plain),
    ("position", Treatment::Plain),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];
pub const SENSOR_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("device_id", Treatment::NotConfiguration(ROW_PARENT)),
    ("kind", Treatment::Plain),
    ("name", Treatment::Plain),
    ("params", Treatment::Plain),
    ("template_id", Treatment::Elsewhere("template.id")),
    ("template_version", Treatment::Elsewhere("template.version")),
    ("discovery_key", Treatment::Plain),
    ("channel_limits", Treatment::Elsewhere("limits")),
    ("channel_anomaly", Treatment::Plain),
    (
        "anomaly_rebaseline_at",
        Treatment::NotConfiguration("operational state: when an operator asked to learn afresh"),
    ),
    ("enabled", Treatment::Plain),
    ("settings", Treatment::Plain),
    ("position", Treatment::Plain),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];

pub const WINDOW_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("name", Treatment::Plain),
    ("reason", Treatment::Plain),
    (
        "node",
        Treatment::Elsewhere("the nesting: a window is listed under its node"),
    ),
    ("timing", Treatment::Plain),
    (
        "adjustment",
        Treatment::NotConfiguration("ends one occurrence early or late; operational state"),
    ),
    ("stop_polling", Treatment::Plain),
    (
        "created_by",
        Treatment::NotConfiguration("who made it; the importing user is recorded in the audit log"),
    ),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];
pub const SCHEDULE_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("name", Treatment::Plain),
    (
        "spec",
        Treatment::Elsewhere("time_zone, ranges and exceptions"),
    ),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];
pub const SCHEDULE_SPEC_FIELDS: &[(&str, Treatment)] = &[
    ("time_zone", Treatment::Plain),
    ("ranges", Treatment::Plain),
    ("exceptions", Treatment::Plain),
];
pub const DESTINATION_FIELDS: &[(&str, Treatment)] = &[
    ("id", Treatment::Plain),
    ("name", Treatment::Plain),
    ("kind", Treatment::Plain),
    ("config", Treatment::Plain),
    ("credential_id", Treatment::Elsewhere("credential, by name")),
    ("enabled", Treatment::Plain),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("version", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
];

/// Every attribute of a credential as the API shows it, and how the export carries it. Its value
/// is never exported; `credential_details` decides which of its settings are not secret.
pub const CREDENTIAL_FIELDS: &[(&str, Treatment)] = &[
    (
        "id",
        Treatment::NotConfiguration("identity of the row; the files name credentials"),
    ),
    ("name", Treatment::Plain),
    ("kind", Treatment::Plain),
    (
        "allowed_ranges",
        Treatment::Elsewhere("details.allowed_ranges, written on export, not applied by import"),
    ),
    (
        "in_use",
        Treatment::NotConfiguration("a count of what refers to it"),
    ),
    ("created_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    ("updated_at", Treatment::NotConfiguration(ROW_BOOKKEEPING)),
    (
        "warden_release",
        Treatment::NotConfiguration(
            "whether a Warden may be handed it is decided by an administrator of the \
             installation that holds the value, like the value itself",
        ),
    ),
    (
        "source",
        Treatment::Elsewhere("details.external_store is present for a reference"),
    ),
    (
        "reference",
        Treatment::Elsewhere("details.external_store, written on export, not applied by import"),
    ),
    (
        "resolved_at",
        Treatment::NotConfiguration("when the core last read the store"),
    ),
];

/// A credential as the export may describe it: name, kind and settings that are not secret.
#[derive(Clone, Debug)]
pub struct CredentialInfo {
    pub id: CredentialId,
    pub name: String,
    pub kind: String,
    pub details: Map<String, Value>,
}

/// The parts of a credential that are not secret. The match has no catch-all: a field added to
/// a credential kind has to be classified here before the code compiles. Account names count as
/// secret, as they do for the redacted `Debug` output.
pub fn credential_details(c: &Credential) -> Map<String, Value> {
    let mut m = Map::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.to_owned(), v);
    };
    let text = |s: &Option<String>| {
        s.as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| Value::from(s.clone()))
    };
    match c {
        Credential::SnmpV2c { community: _ } => {}
        Credential::SnmpV3 {
            username: _,
            level,
            auth_protocol,
            auth_password: _,
            priv_protocol,
            priv_password: _,
        } => {
            put("level", serde_json::to_value(level).unwrap_or_default());
            if let Some(p) = auth_protocol {
                put("auth_protocol", serde_json::to_value(p).unwrap_or_default());
            }
            if let Some(p) = priv_protocol {
                put("priv_protocol", serde_json::to_value(p).unwrap_or_default());
            }
        }
        Credential::SshPassword {
            username: _,
            password: _,
        } => {}
        Credential::SshKey {
            username: _,
            private_key: _,
            passphrase: _,
        } => {}
        Credential::Smtp {
            username: _,
            password: _,
        } => {}
        Credential::Login {
            username: _,
            password: _,
        } => {}
        Credential::Secret { value: _ } => {}
        Credential::Vsphere {
            username: _,
            password: _,
        } => {}
        Credential::TlsClient {
            certificate: _,
            private_key: _,
            ca_certificate: _,
        } => {}
        Credential::Aws {
            access_key_id: _,
            secret_access_key: _,
            session_token: _,
        } => {}
        Credential::Kubernetes {
            token: _,
            ca_certificate: _,
        } => {}
        Credential::Windows {
            username: _,
            password: _,
            domain,
            realm,
            kdc,
            auth,
            tls_accept_self_signed,
        } => {
            if let Some(v) = text(domain) {
                put("domain", v);
            }
            if let Some(v) = text(realm) {
                put("realm", v);
            }
            if let Some(v) = text(kdc) {
                put("kdc", v);
            }
            put("auth", Value::from(auth.as_str()));
            if *tls_accept_self_signed {
                put("tls_accept_self_signed", Value::Bool(true));
            }
        }
        Credential::Radius {
            shared_secret: _,
            username: _,
            password: _,
        } => {}
    }
    m
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExportError(pub String);

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ExportError {}

/// What to export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Tree,
    /// A probe, group or device and everything below it.
    Node(NodeRef),
}

pub struct ExportData<'a> {
    pub tree: &'a Tree,
    pub destinations: &'a [Destination],
    /// Every general credential. `details` may be empty on a first pass.
    pub credentials: &'a [CredentialInfo],
    /// Every Warden playbook, by id and name.
    pub playbooks: &'a [(PlaybookId, String)],
}

/// The result of one pass: the document, and the credentials it refers to.
pub struct Exported {
    pub root: Root,
    pub credentials_used: BTreeSet<CredentialId>,
}

struct Names<'a> {
    credentials: BTreeMap<CredentialId, &'a CredentialInfo>,
    destinations: BTreeMap<DestinationId, &'a Destination>,
    schedules: BTreeMap<ScheduleId, &'a str>,
    playbooks: BTreeMap<PlaybookId, &'a str>,
}

struct Pass<'a> {
    data: &'a ExportData<'a>,
    names: Names<'a>,
    groups: BTreeMap<probeward_model::GroupId, &'a Group>,
    probes: BTreeMap<probeward_model::ProbeId, &'a Probe>,
    devices: BTreeMap<probeward_model::DeviceId, &'a Device>,
    sensors: BTreeMap<probeward_model::SensorId, &'a Sensor>,
    used_credentials: BTreeSet<CredentialId>,
    used_destinations: BTreeSet<DestinationId>,
    used_schedules: BTreeSet<ScheduleId>,
}

fn sort_key(name: &str, id: Uuid) -> (String, Uuid) {
    (name.to_owned(), id)
}

impl<'a> Pass<'a> {
    fn new(data: &'a ExportData<'a>) -> Self {
        Pass {
            data,
            names: Names {
                credentials: data.credentials.iter().map(|c| (c.id, c)).collect(),
                destinations: data.destinations.iter().map(|d| (d.id, d)).collect(),
                schedules: data
                    .tree
                    .schedules
                    .iter()
                    .map(|s| (s.id, s.name.as_str()))
                    .collect(),
                playbooks: data
                    .playbooks
                    .iter()
                    .map(|(id, n)| (*id, n.as_str()))
                    .collect(),
            },
            groups: data.tree.groups.iter().map(|g| (g.id, g)).collect(),
            probes: data.tree.probes.iter().map(|p| (p.id, p)).collect(),
            devices: data.tree.devices.iter().map(|d| (d.id, d)).collect(),
            sensors: data.tree.sensors.iter().map(|s| (s.id, s)).collect(),
            used_credentials: BTreeSet::new(),
            used_destinations: BTreeSet::new(),
            used_schedules: BTreeSet::new(),
        }
    }

    fn credential_name(&mut self, id: CredentialId, ctx: &str) -> Result<String, ExportError> {
        let c = self.names.credentials.get(&id).ok_or_else(|| {
            ExportError(format!(
                "{ctx} refers to a credential that no longer exists ({id})"
            ))
        })?;
        self.used_credentials.insert(id);
        Ok(c.name.clone())
    }

    fn destination_name(&mut self, id: DestinationId, ctx: &str) -> Result<String, ExportError> {
        let d = self.names.destinations.get(&id).ok_or_else(|| {
            ExportError(format!(
                "{ctx} refers to a destination that no longer exists ({id})"
            ))
        })?;
        self.used_destinations.insert(id);
        Ok(d.name.clone())
    }

    fn schedule_name(&mut self, id: ScheduleId, ctx: &str) -> Result<String, ExportError> {
        let n = self.names.schedules.get(&id).ok_or_else(|| {
            ExportError(format!(
                "{ctx} refers to a schedule that no longer exists ({id})"
            ))
        })?;
        self.used_schedules.insert(id);
        Ok((*n).to_owned())
    }

    fn uuid_of(v: &Value) -> Option<Uuid> {
        v.as_str().and_then(|s| Uuid::parse_str(s).ok())
    }

    fn settings(&mut self, s: &NodeSettings, ctx: &str) -> Result<Settings, ExportError> {
        let Value::Object(m) = serde_json::to_value(s)
            .map_err(|e| ExportError(format!("cannot read the settings of {ctx}: {e}")))?
        else {
            return Ok(Map::new());
        };
        let mut out = Map::new();
        for (key, value) in m {
            let treatment = SETTINGS_FIELDS.iter().find(|(k, _)| *k == key).map_or_else(
                || {
                    if key.ends_with("_credential") {
                        Treatment::CredentialName
                    } else {
                        Treatment::Plain
                    }
                },
                |(_, t)| *t,
            );
            let where_ = format!("{ctx}, setting `{key}`");
            match treatment {
                Treatment::NotConfiguration(_) => {}
                Treatment::CredentialName => {
                    let Some(id) = Self::uuid_of(&value) else {
                        return Err(ExportError(format!("{where_} is not a credential id")));
                    };
                    let name = self.credential_name(CredentialId(id), &where_)?;
                    out.insert(key, Value::String(name));
                }
                Treatment::NotifyRules => {
                    let Value::Array(rules) = value else {
                        return Err(ExportError(format!("{where_} is not a list")));
                    };
                    let mut rendered = Vec::new();
                    for rule in rules {
                        let Value::Object(mut r) = rule else { continue };
                        if let Some(id) = r.get("destination").and_then(Self::uuid_of) {
                            let n = self.destination_name(DestinationId(id), &where_)?;
                            r.insert("destination".into(), Value::String(n));
                        }
                        if let Some(id) = r.get("schedule").and_then(Self::uuid_of) {
                            let n = self.schedule_name(ScheduleId(id), &where_)?;
                            r.insert("schedule".into(), Value::String(n));
                        }
                        rendered.push(Value::Object(r));
                    }
                    out.insert(key, Value::Array(rendered));
                }
                Treatment::ScheduleChoice => {
                    let rendered = match &value {
                        Value::Object(o) => match o.get("schedule").and_then(Self::uuid_of) {
                            Some(id) => {
                                let n = self.schedule_name(ScheduleId(id), &where_)?;
                                let mut m = Map::new();
                                m.insert("schedule".into(), Value::String(n));
                                Value::Object(m)
                            }
                            None => value.clone(),
                        },
                        other => other.clone(),
                    };
                    out.insert(key, rendered);
                }
                Treatment::WardenPolicy => {
                    let Value::Object(mut policy) = value else {
                        return Err(ExportError(format!("{where_} is not a Warden policy")));
                    };
                    if let Some(id) = policy.get("playbook").and_then(Self::uuid_of) {
                        let n = self.names.playbooks.get(&PlaybookId(id)).ok_or_else(|| {
                            ExportError(format!(
                                "{where_} refers to a playbook that no longer exists ({id})"
                            ))
                        })?;
                        policy.insert("playbook".into(), Value::String((*n).to_owned()));
                    }
                    out.insert(key, Value::Object(policy));
                }
                Treatment::Plain | Treatment::Elsewhere(_) => {
                    out.insert(key, value);
                }
            }
        }
        Ok(out)
    }

    fn group_path(&self, mut g: Option<&'a Group>) -> Vec<String> {
        let mut rev = Vec::new();
        while let Some(group) = g {
            rev.push(group.name.clone());
            g = group
                .parent_group_id
                .and_then(|p| self.groups.get(&p).copied());
        }
        rev.reverse();
        rev
    }

    fn device_path(&self, d: &Device) -> Vec<String> {
        let mut p = vec![
            self.probes
                .get(&d.probe_id)
                .map(|p| p.name.clone())
                .unwrap_or_default(),
        ];
        p.extend(self.group_path(d.group_id.and_then(|g| self.groups.get(&g).copied())));
        p.push(d.name.clone());
        p
    }

    fn sensor_ref(&self, id: probeward_model::SensorId) -> SensorRef {
        let mut path = Vec::new();
        if let Some(s) = self.sensors.get(&id)
            && let Some(d) = self.devices.get(&s.device_id)
        {
            path = self.device_path(d);
            path.push(s.name.clone());
        }
        SensorRef {
            id: Some(id.0),
            path,
        }
    }

    fn windows(&self, node: NodeRef) -> Vec<WindowDoc> {
        let mut out: Vec<(&MaintenanceWindow, WindowDoc)> = self
            .data
            .tree
            .windows
            .iter()
            .filter(|w| w.node == node)
            .filter_map(|w| {
                let timing = match &w.timing {
                    WindowTiming::Once { .. } => return None,
                    WindowTiming::Weekly {
                        time_zone,
                        days,
                        start,
                        duration_minutes,
                    } => TimingDoc::Weekly {
                        time_zone: time_zone.clone(),
                        days: days.clone(),
                        start: *start,
                        duration_minutes: *duration_minutes,
                    },
                    WindowTiming::Monthly {
                        time_zone,
                        day,
                        start,
                        duration_minutes,
                    } => TimingDoc::Monthly {
                        time_zone: time_zone.clone(),
                        day: (*day).into(),
                        start: *start,
                        duration_minutes: *duration_minutes,
                    },
                };
                Some((
                    w,
                    WindowDoc {
                        id: Some(w.id.0),
                        name: w.name.clone(),
                        reason: w.reason.clone(),
                        stop_polling: w.stop_polling,
                        timing,
                    },
                ))
            })
            .collect();
        out.sort_by_key(|(w, _)| sort_key(&w.name, w.id.0));
        out.into_iter().map(|(_, d)| d).collect()
    }

    fn depends_on(&self, who: Dependent) -> Vec<SensorRef> {
        let mut refs: Vec<SensorRef> = self
            .data
            .tree
            .dependencies
            .iter()
            .filter(|d| d.dependent == who)
            .map(|d| self.sensor_ref(d.health_check))
            .collect();
        refs.sort_by(|a, b| (&a.path, a.id).cmp(&(&b.path, b.id)));
        refs
    }

    fn sensor(&mut self, s: &Sensor, device: &Device) -> Result<SensorDoc, ExportError> {
        let ctx = format!("sensor `{}` of device `{}`", s.name, device.name);
        let Value::Object(params) = s.params.clone() else {
            return Err(ExportError(format!(
                "{ctx} has parameters that are not a mapping"
            )));
        };
        Ok(SensorDoc {
            id: Some(s.id.0),
            name: s.name.clone(),
            kind: s.kind.clone(),
            enabled: s.enabled,
            master: device.master_sensor_id == Some(s.id),
            discovery_key: s.discovery_key.clone(),
            template: template(&s.template_id, &s.template_version),
            position: s.position,
            params,
            limits: s
                .channel_limits
                .iter()
                .filter(|(_, l)| !l.is_empty())
                .map(|(k, l)| (k.as_str().to_owned(), LimitsDoc::from(l)))
                .collect(),
            channel_anomaly: s
                .channel_anomaly
                .iter()
                .map(|(k, a)| (k.as_str().to_owned(), AnomalyDoc::from(a)))
                .collect(),
            settings: self.settings(&s.settings, &ctx)?,
            maintenance_windows: self.windows(NodeRef::Sensor(s.id)),
            depends_on: self.depends_on(Dependent::Sensor(s.id)),
        })
    }

    fn device(&mut self, d: &Device) -> Result<DeviceDoc, ExportError> {
        let mut sensors: Vec<&Sensor> = self
            .data
            .tree
            .sensors
            .iter()
            .filter(|s| s.device_id == d.id)
            .collect();
        sensors.sort_by_key(|s| sort_key(&s.name, s.id.0));
        let mut docs = Vec::new();
        for s in sensors {
            docs.push(self.sensor(s, d)?);
        }
        let ctx = format!("device `{}`", d.name);
        Ok(DeviceDoc {
            file: String::new(),
            id: Some(d.id.0),
            name: d.name.clone(),
            address: d.address.to_string(),
            hostname: d.hostname.clone(),
            protocol: d.protocol.clone(),
            windows_transport: (d.windows_transport != WindowsTransport::default())
                .then(|| d.windows_transport.as_str().to_owned()),
            template: template(&d.template_id, &d.template_version),
            position: d.position,
            settings: self.settings(&d.settings, &ctx)?,
            maintenance_windows: self.windows(NodeRef::Device(d.id)),
            depends_on: self.depends_on(Dependent::Device(d.id)),
            sensors: docs,
        })
    }

    fn devices_of(
        &mut self,
        probe: probeward_model::ProbeId,
        group: Option<probeward_model::GroupId>,
    ) -> Result<Vec<DeviceDoc>, ExportError> {
        let mut list: Vec<&Device> = self
            .data
            .tree
            .devices
            .iter()
            .filter(|d| d.probe_id == probe && d.group_id == group)
            .collect();
        list.sort_by_key(|d| sort_key(&d.name, d.id.0));
        list.into_iter().map(|d| self.device(d)).collect()
    }

    fn groups_of(
        &mut self,
        probe: probeward_model::ProbeId,
        parent: Option<probeward_model::GroupId>,
    ) -> Result<Vec<GroupDoc>, ExportError> {
        let mut list: Vec<&Group> = self
            .data
            .tree
            .groups
            .iter()
            .filter(|g| g.probe_id == probe && g.parent_group_id == parent)
            .collect();
        list.sort_by_key(|g| sort_key(&g.name, g.id.0));
        list.into_iter().map(|g| self.group(g)).collect()
    }

    fn group(&mut self, g: &Group) -> Result<GroupDoc, ExportError> {
        let ctx = format!("group `{}`", g.name);
        Ok(GroupDoc {
            file: String::new(),
            id: Some(g.id.0),
            name: g.name.clone(),
            position: g.position,
            settings: self.settings(&g.settings, &ctx)?,
            maintenance_windows: self.windows(NodeRef::Group(g.id)),
            groups: self.groups_of(g.probe_id, Some(g.id))?,
            devices: self.devices_of(g.probe_id, Some(g.id))?,
        })
    }

    fn site(&mut self, p: &Probe) -> Result<SiteDoc, ExportError> {
        let ctx = format!("site `{}`", p.name);
        Ok(SiteDoc {
            file: String::new(),
            id: (!p.is_local).then_some(p.id.0),
            local: p.is_local,
            name: p.name.clone(),
            position: p.position,
            settings: self.settings(&p.settings, &ctx)?,
            maintenance_windows: self.windows(NodeRef::Probe(p.id)),
            groups: self.groups_of(p.id, None)?,
            devices: self.devices_of(p.id, None)?,
        })
    }
}

fn template(id: &Option<String>, version: &Option<String>) -> Option<TemplateRef> {
    id.as_ref().map(|id| TemplateRef {
        id: id.clone(),
        version: version.clone(),
    })
}

fn unique_names<'a>(kind: &str, names: impl Iterator<Item = &'a str>) -> Result<(), ExportError> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(n.to_lowercase()) {
            return Err(ExportError(format!(
                "two {kind}s are named `{n}`; the files refer to them by name, so rename one first"
            )));
        }
    }
    Ok(())
}

/// Build the document for `target`.
pub fn build(
    data: &ExportData<'_>,
    target: Target,
    layout: Layout,
) -> Result<Exported, ExportError> {
    let mut pass = Pass::new(data);
    let mut root;
    match target {
        Target::Tree => {
            root = Root::new(
                layout,
                Scope {
                    kind: ScopeKind::Tree,
                    parent: None,
                },
            );
            let mut probes: Vec<&Probe> = data.tree.probes.iter().collect();
            probes.sort_by_key(|p| sort_key(&p.name, p.id.0));
            for p in probes {
                let site = pass.site(p)?;
                root.sites.push(site);
            }
        }
        Target::Node(NodeRef::Probe(id)) => {
            let p = pass
                .probes
                .get(&id)
                .copied()
                .ok_or_else(|| ExportError(format!("site {id} does not exist")))?;
            root = Root::new(
                layout,
                Scope {
                    kind: ScopeKind::Site,
                    parent: None,
                },
            );
            let site = pass.site(p)?;
            root.sites.push(site);
        }
        Target::Node(NodeRef::Group(id)) => {
            let g = pass
                .groups
                .get(&id)
                .copied()
                .ok_or_else(|| ExportError(format!("group {id} does not exist")))?;
            let parent_group = g.parent_group_id.and_then(|p| pass.groups.get(&p).copied());
            let mut path = vec![
                pass.probes
                    .get(&g.probe_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_default(),
            ];
            path.extend(pass.group_path(parent_group));
            let parent_id = parent_group.map_or(g.probe_id.0, |p| p.id.0);
            root = Root::new(
                layout,
                Scope {
                    kind: ScopeKind::Group,
                    parent: Some(ParentRef {
                        id: Some(parent_id),
                        path,
                    }),
                },
            );
            let doc = pass.group(g)?;
            root.groups.push(doc);
        }
        Target::Node(NodeRef::Device(id)) => {
            let d = pass
                .devices
                .get(&id)
                .copied()
                .ok_or_else(|| ExportError(format!("device {id} does not exist")))?;
            let mut path = pass.device_path(d);
            path.pop();
            let parent_id = d.group_id.map_or(d.probe_id.0, |g| g.0);
            root = Root::new(
                layout,
                Scope {
                    kind: ScopeKind::Device,
                    parent: Some(ParentRef {
                        id: Some(parent_id),
                        path,
                    }),
                },
            );
            let doc = pass.device(d)?;
            root.devices.push(doc);
        }
        Target::Node(NodeRef::Sensor(_)) => {
            return Err(ExportError(
                "a sensor cannot be exported on its own; export its device".into(),
            ));
        }
    }

    // The shared things the objects refer to.
    let whole = target == Target::Tree;
    let mut dest_ids: BTreeSet<DestinationId> = pass.used_destinations.clone();
    if whole {
        dest_ids.extend(data.destinations.iter().map(|d| d.id));
    }
    let mut destinations: Vec<&Destination> = data
        .destinations
        .iter()
        .filter(|d| dest_ids.contains(&d.id))
        .collect();
    destinations.sort_by_key(|d| sort_key(&d.name, d.id.0));
    unique_names("destination", destinations.iter().map(|d| d.name.as_str()))?;
    for d in destinations {
        let ctx = format!("destination `{}`", d.name);
        let mut config = match d.config.clone() {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        // The id of the signing key's credential is a reference, shown as the credential's name.
        if let Some(Value::String(s)) = config.get(crate::notify::SIGNING_CREDENTIAL_KEY)
            && let Ok(id) = Uuid::parse_str(s)
        {
            let n = pass.credential_name(CredentialId(id), &ctx)?;
            config.remove(crate::notify::SIGNING_CREDENTIAL_KEY);
            config.insert(SIGNING_NAME_KEY.into(), Value::String(n));
        }
        let credential = match d.credential_id {
            Some(c) => Some(pass.credential_name(c, &ctx)?),
            None => None,
        };
        root.destinations.push(DestinationDoc {
            id: Some(d.id.0),
            name: d.name.clone(),
            kind: d.kind.as_str().to_owned(),
            enabled: d.enabled,
            config,
            credential,
        });
    }

    let mut sched_ids: BTreeSet<ScheduleId> = pass.used_schedules.clone();
    if whole {
        sched_ids.extend(data.tree.schedules.iter().map(|s| s.id));
    }
    let mut schedules: Vec<&probeward_store::Schedule> = data
        .tree
        .schedules
        .iter()
        .filter(|s| sched_ids.contains(&s.id))
        .collect();
    schedules.sort_by_key(|s| sort_key(&s.name, s.id.0));
    unique_names("schedule", schedules.iter().map(|s| s.name.as_str()))?;
    for s in schedules {
        root.schedules.push(ScheduleDoc {
            id: Some(s.id.0),
            name: s.name.clone(),
            time_zone: s.spec.time_zone.clone(),
            ranges: s
                .spec
                .ranges
                .iter()
                .map(|r| RangeDoc {
                    days: r.days.clone(),
                    start: r.start,
                    end: r.end,
                })
                .collect(),
            exceptions: s.spec.exceptions.clone(),
        });
    }

    let mut used = pass.used_credentials.clone();
    if whole {
        used.extend(data.credentials.iter().map(|c| c.id));
    }
    let mut creds: Vec<&CredentialInfo> = data
        .credentials
        .iter()
        .filter(|c| used.contains(&c.id))
        .collect();
    creds.sort_by_key(|c| sort_key(&c.name, c.id.0));
    unique_names("credential", creds.iter().map(|c| c.name.as_str()))?;
    for c in creds {
        root.credentials.push(CredentialDoc {
            name: c.name.clone(),
            kind: c.kind.clone(),
            details: c.details.clone(),
        });
    }
    Ok(Exported {
        root,
        credentials_used: used,
    })
}

/// The field names serde knows for a struct, as the model itself reports them. Used by the
/// tests that compare the model with what the export handles.
pub fn serde_fields<T: serde::de::DeserializeOwned>() -> Vec<String> {
    struct Fields(Vec<String>);
    impl<'de> serde::Deserializer<'de> for &mut Fields {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            _: V,
        ) -> Result<V::Value, Self::Error> {
            Err(serde::de::Error::custom("probe"))
        }
        fn deserialize_struct<V: serde::de::Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            self.0 = fields.iter().map(|f| (*f).to_owned()).collect();
            Err(serde::de::Error::custom("probe"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map enum
            identifier ignored_any
        }
    }
    let mut f = Fields(Vec::new());
    let _ = T::deserialize(&mut f);
    f.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(table: &[(&str, Treatment)]) -> Vec<String> {
        let mut v: Vec<String> = table.iter().map(|(n, _)| (*n).to_owned()).collect();
        v.sort();
        v
    }

    /// The fields of `pub struct <name> { ... }` in a source file.
    fn struct_fields(source: &str, name: &str) -> Vec<String> {
        let start = source
            .find(&format!("pub struct {name} {{"))
            .unwrap_or_else(|| panic!("struct {name} not found"));
        let body = &source[start..];
        let end = body.find("\n}").expect("end of struct");
        let mut v: Vec<String> = body[..end]
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub "))
            .filter_map(|l| l.split_once(':').map(|(n, _)| n.trim().to_owned()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn every_setting_of_the_model_is_exported_or_listed_as_not_configuration() {
        let model = {
            let mut v = serde_fields::<NodeSettings>();
            v.sort();
            v
        };
        assert!(!model.is_empty(), "the settings model reported no fields");
        assert_eq!(
            model,
            names(SETTINGS_FIELDS),
            "NodeSettings and SETTINGS_FIELDS disagree: classify the new setting in SETTINGS_FIELDS \
             (exported as it is, a reference, or not configuration)"
        );
    }

    #[test]
    fn every_attribute_of_the_tree_objects_is_exported_or_listed_as_not_configuration() {
        let source = include_str!("../../../probeward-store/src/tree.rs");
        for (name, table) in [
            ("Probe", PROBE_FIELDS),
            ("Group", GROUP_FIELDS),
            ("Device", DEVICE_FIELDS),
            ("Sensor", SENSOR_FIELDS),
        ] {
            assert_eq!(
                struct_fields(source, name),
                names(table),
                "{name} and its field table disagree: classify the new attribute in the table"
            );
        }
    }

    #[test]
    fn every_attribute_of_windows_schedules_and_destinations_is_handled() {
        let calendars = include_str!("../../../probeward-store/src/calendars.rs");
        let destinations = include_str!("../../../probeward-store/src/destinations.rs");
        let model = include_str!("../../../probeward-model/src/calendar.rs");
        for (source, name, table) in [
            (calendars, "MaintenanceWindow", WINDOW_FIELDS),
            (calendars, "Schedule", SCHEDULE_FIELDS),
            (destinations, "Destination", DESTINATION_FIELDS),
            (model, "ScheduleSpec", SCHEDULE_SPEC_FIELDS),
        ] {
            assert_eq!(
                struct_fields(source, name),
                names(table),
                "{name} and its field table disagree: classify the new attribute in the table"
            );
        }
    }

    #[test]
    fn every_attribute_of_a_credential_is_exported_or_listed_as_not_configuration() {
        let source = include_str!("../api/credentials.rs");
        assert_eq!(
            struct_fields(source, "CredentialDto"),
            names(CREDENTIAL_FIELDS),
            "CredentialDto and CREDENTIAL_FIELDS disagree: classify the new attribute"
        );
    }

    #[test]
    fn the_limits_and_notification_rules_are_carried_whole() {
        let mut a = serde_fields::<probeward_model::Limits>();
        a.sort();
        let mut b = serde_fields::<super::super::doc::LimitsDoc>();
        b.sort();
        assert_eq!(a, b, "Limits has a bound the files do not carry");
        // A rule is exported by serialising it, so a new field of it is carried automatically;
        // this pins the ones we know.
        let mut r = serde_fields::<probeward_model::NotifyRule>();
        r.sort();
        assert_eq!(r, vec!["destination", "on_warning", "schedule"]);
    }

    #[test]
    fn credential_details_never_include_a_secret() {
        let c = Credential::Windows {
            username: "u-marker".into(),
            password: "p-marker".into(),
            domain: Some("CORP".into()),
            realm: None,
            kdc: None,
            auth: probeward_model::WindowsAuth::Ntlm,
            tls_accept_self_signed: false,
        };
        let text = serde_json::to_string(&credential_details(&c)).unwrap_or_default();
        assert!(text.contains("CORP") && text.contains("ntlm"));
        assert!(!text.contains("marker"), "{text}");
    }
}
