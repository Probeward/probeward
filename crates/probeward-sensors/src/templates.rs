//! Sensor templates and device templates: declarative YAML embedded in the binary.
//!
//! A sensor template describes a sensor kind to people and to the engine: names, units,
//! default limits, value maps. A device template says which sensors to attach when a
//! discovery fingerprint matches.

use crate::registry::Registry;
use include_dir::{Dir, include_dir};
use probeward_model::{ChannelKey, Health, Limits};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

static EMBEDDED: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/templates");

#[derive(Clone, PartialEq, Debug, thiserror::Error)]
#[error("template {file}: {message}")]
pub struct TemplateError {
    pub file: String,
    pub message: String,
}

fn err(file: &str, message: impl Into<String>) -> TemplateError {
    TemplateError {
        file: file.to_owned(),
        message: message.into(),
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueMapEntry {
    pub value: i64,
    pub label: String,
    /// The health this value stands for, when it has one.
    #[serde(default)]
    pub health: Option<Health>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelTemplate {
    /// Stable key. History is stored under it; never reuse a key for something else.
    pub key: ChannelKey,
    pub name: String,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Limits::is_empty")]
    pub limits: Limits,
    /// Anomaly detection this kind ships with for the channel; absent means off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anomaly: Option<probeward_model::AnomalySettings>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_map: Vec<ValueMapEntry>,
    /// The sensor reports this channel only when its parameters ask for it.
    #[serde(default)]
    pub optional: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorTemplate {
    /// Stable id, for example `sensor.ping`.
    pub id: String,
    /// Bumped whenever the template changes.
    pub version: u32,
    pub kind: String,
    pub name: String,
    /// What the sensor measures.
    pub description: String,
    /// What a failed poll of this sensor means.
    pub failure: String,
    pub suggested_interval_secs: u32,
    pub channels: Vec<ChannelTemplate>,
    /// The sender decides the channels (a push sensor), so the template may list none. Limits
    /// are then set per channel on the sensor, by key.
    #[serde(default)]
    pub dynamic_channels: bool,
    /// The channel that is above zero in the sample that finds the monitored system has
    /// restarted. The engine holds back new incidents on the device while it settles. It must
    /// be one of the sensor's channels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_channel: Option<ChannelKey>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Names the device and decides how it is polled. One per device: the best match wins.
    Primary,
    /// Adds sensors on top of the primary template. Every matching add-on applies.
    Addon,
}

/// The protocols in a device template's ordered chain.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Snmp,
    Ssh,
    Http,
    Icmp,
    Winrm,
}

/// One test against a fingerprint.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    IcmpReachable(bool),
    SnmpReachable(bool),
    /// `sysObjectID` starts with this dotted OID.
    SysObjectIdPrefix(String),
    /// `sysDescr` matches this regular expression.
    SysDescrRegex(String),
    /// The SNMP agent offers one of: `uptime`, `cpu`, `memory`, `interfaces`, `storage`, `ups`,
    /// `printer`, `environment`, `synology`.
    SnmpSupports(String),
    TcpPortOpen(u16),
    /// The banner read from this port matches the regular expression.
    BannerRegex {
        port: u16,
        pattern: String,
    },
    SshOk(bool),
    /// The output of `uname -sr` over SSH matches the regular expression.
    UnameRegex(String),
    /// A WinRM listener answered on its HTTP or HTTPS port, before any login.
    WinrmListening(bool),
    /// A Windows credential logged in over WinRM.
    WinrmOk(bool),
    /// The web interface on port 8006 answered as Proxmox VE.
    ProxmoxWeb(bool),
    /// A `secret` credential offered to discovery is an API token that Proxmox VE accepted.
    ProxmoxApi(bool),
    /// Port 443 answered as the vSphere API of an ESXi host or vCenter.
    VmwareWeb(bool),
    /// A `vsphere` credential offered to discovery logged in and could read the inventory.
    VmwareApi(bool),
    /// Port 2376 accepted a TLS connection: a Docker daemon.
    DockerWeb(bool),
    /// A `tls_client` credential offered to discovery was accepted by the Docker daemon, which
    /// listed its containers.
    DockerApi(bool),
    /// The API server port (6443) answered as Kubernetes, with its version or with the refusal
    /// an API server gives a request without a token.
    KubernetesWeb(bool),
    /// A `kubernetes` credential offered to discovery could read the cluster's nodes and
    /// workloads.
    KubernetesApi(bool),
    /// The Windows caption and version read over WinRM (`Microsoft Windows Server 2022
    /// Standard 10.0.20348`) match the regular expression.
    WindowsRegex(String),
    /// A server-role service (`W3SVC`, `MSSQLSERVER`, `NTDS`; the names in
    /// `win_service::ROLE_SERVICES`) is installed and set to start automatically, as found
    /// over WinRM. The name is compared without regard to case.
    WindowsService(String),
    /// `sysObjectID`, written with a leading dot (`.1.3.6.1.4.1.9.1.5`), starts with this text.
    /// Unlike `sys_object_id_prefix` this compares characters, not arcs, so `.1.3.6.1.4.1.9.1`
    /// also matches `.1.3.6.1.4.1.9.10`; imported definitions rely on that.
    SysObjectIdStartsWith(String),
    /// `sysObjectID`, written with a leading dot, matches this regular expression.
    SysObjectIdRegex(String),
    /// `sysDescr` contains this text (case-sensitive).
    SysDescrContains(String),
    /// The value of one SNMP object compares with the given values. Discovery reads the object
    /// only for templates whose other conditions already hold.
    SnmpGet(SnmpGetCheck),
    /// The condition does not hold.
    Not(Box<Condition>),
    /// Every condition in the list holds.
    AllOf(Vec<Condition>),
    /// At least one condition in the list holds.
    AnyOf(Vec<Condition>),
}

/// How a value read from the device is compared with the values a template gives. Numbers are
/// compared as numbers when either side is numeric, text as text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// The value contains one of the texts.
    Contains,
    NotContains,
    /// The value starts with one of the texts.
    Starts,
    NotStarts,
    Ends,
    NotEnds,
    /// The value matches one of the regular expressions.
    Regex,
    NotRegex,
    /// The value equals one of the listed values.
    In,
    NotIn,
    /// The object exists (`value: ["true"]`) or does not (`["false"]`).
    Exists,
}

/// One SNMP object and the test its value must pass.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpGetCheck {
    /// The object instance, in dotted form.
    pub oid: String,
    pub op: CompareOp,
    /// The values to compare with. Operators that compare with one value use the first.
    pub value: Vec<String>,
}

/// Where a generated template came from.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateSource {
    /// `librenms` for a converted LibreNMS definition.
    pub origin: String,
    /// The files it was converted from, as given to the importer.
    pub files: Vec<String>,
    /// The upstream release or commit, when the importer could tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_version: Option<String>,
    /// SHA-256 of the source files, so a re-import can tell whether anything changed upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The licence of the source files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence: Option<String>,
}

/// A rule that leaves a table row out of discovery.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowSkip {
    /// The column (a name from the expansion's `columns`) whose value is tested. Without it the
    /// row's own value is tested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    /// Test the row index instead of a value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub index: bool,
    pub op: CompareOp,
    pub value: Vec<String>,
}

/// Limits read from table columns at discovery, one column per bound. Each becomes
/// `value * scale + offset`, the way the row's value does.
#[derive(Clone, Default, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_max: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_max: Option<String>,
    #[serde(default = "one")]
    pub scale: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub offset: f64,
    /// The channel the limits apply to.
    #[serde(default = "value_channel")]
    pub channel: String,
}

fn one() -> f64 {
    1.0
}

fn is_zero(v: &f64) -> bool {
    *v == 0.0
}

fn value_channel() -> String {
    "value".to_owned()
}

/// How a row's value is read at discovery, to decide whether the row gets a sensor.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowValue {
    /// The value must be a number, or text with a number in it.
    #[default]
    Number,
    /// The value must be a number or one of the labels of the sensor's `value_map`.
    State,
    /// Any value will do.
    Any,
}

/// Table-walk discovery driven by the template: one sensor per row of an SNMP table column.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpTable {
    /// The column (or scalar object) whose rows decide which sensors exist, in dotted form.
    pub value_column: String,
    /// Further columns read at discovery, by name, for names, parameters, limits and skip rules.
    /// A placeholder `{name}` in the sensor name or in `row_params` takes the value of that column
    /// in the same row.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub columns: std::collections::BTreeMap<String, String>,
    /// Parameters filled in per row. Besides the column names, `{index}` (the row index, such
    /// as `3` or `1.4`), `{subindex0}`, `{subindex1}`, ... (its parts) and `{count}` (the row's
    /// position, from 1) are replaced.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub row_params: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub value: RowValue,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<RowSkip>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RowLimits>,
    /// The name used when the rendered one is empty. Placeholders work here as well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_name: Option<String>,
    /// At most this many rows become sensors.
    #[serde(default = "default_max_rows")]
    pub max_rows: u32,
}

fn default_max_rows() -> u32 {
    128
}

/// Rows beyond this are never read into a fingerprint, whatever a template asks for.
pub const MAX_TABLE_ROWS: u32 = 1024;

#[derive(Clone, Default, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRules {
    /// Every condition must hold.
    #[serde(default, with = "serde_norway::with::singleton_map_recursive")]
    pub all: Vec<Condition>,
    /// At least one must hold, when the list is not empty.
    #[serde(default, with = "serde_norway::with::singleton_map_recursive")]
    pub any: Vec<Condition>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PortSpec {
    pub port: u16,
    pub service: String,
}

/// Table-walk expansion: one sensor per row of something found on the device.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expansion {
    /// One per operational, non-loopback interface in the SNMP interface table.
    SnmpInterfaces,
    /// One per mount point of a real block device listed by `df` over SSH.
    SshMounts,
    /// One per listed port that was found open.
    OpenTcpPorts { ports: Vec<PortSpec> },
    /// One per fixed volume (drive letter) found over WinRM.
    WindowsVolumes,
    /// One per physical network adapter that is connected, found over WinRM.
    WindowsAdapters,
    /// One per replication partner of a domain controller, found over WinRM.
    WindowsReplicationPartners,
    /// One per service set to start automatically that was running, found over WinRM.
    /// Per-user service instances (`Name_1a2b3c`) are left out: their names change at every
    /// logon.
    WindowsServices,
    /// One per fixed disk in the SNMP host resources storage table.
    SnmpStorage,
    /// One per running, enabled, well-known systemd service found over SSH.
    SshServices,
    /// One per node of the Proxmox VE cluster that discovery read with an API token.
    ProxmoxNodes,
    /// One per guest of the cluster. Stopped guests and templates are proposed but not selected.
    ProxmoxGuests,
    /// One per enabled storage (a shared one once).
    ProxmoxStorages,
    /// One per connected host of the vSphere server (an ESXi host has only itself).
    VmwareHosts,
    /// One per datastore. Inaccessible ones are proposed but not selected.
    VmwareDatastores,
    /// One per virtual machine. Machines that are off and templates are proposed but not
    /// selected.
    VmwareVms,
    /// One per virtual machine of a Hyper-V host, found over WinRM. Machines that are off are
    /// proposed but not selected.
    WindowsHypervVms,
    /// One per container of the Docker host. Stopped containers are proposed but not selected.
    DockerContainers,
    /// One per node of the Kubernetes cluster. Nodes that are not ready are proposed but not
    /// selected.
    KubernetesNodes,
    /// One per Deployment, StatefulSet and DaemonSet in the namespaces discovery read.
    KubernetesWorkloads,
    /// One per row of an SNMP table column the template names.
    SnmpTable(Box<SnmpTable>),
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateSensor {
    pub kind: String,
    /// Display name. `{field}` is replaced by the sensor's parameters (and `{service}` for
    /// port expansions).
    pub name: String,
    #[serde(default)]
    pub params: serde_json::Map<String, Value>,
    /// Every condition must hold for the sensor to be proposed.
    #[serde(default, with = "serde_norway::with::singleton_map_recursive")]
    pub when: Vec<Condition>,
    #[serde(default, with = "serde_norway::with::singleton_map_recursive")]
    pub expand: Option<Expansion>,
    /// Limits for this sensor's channels, by channel key, replacing the kind's defaults. The
    /// operator can still change them on the sensor.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub channel_limits: std::collections::BTreeMap<String, Limits>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTemplate {
    /// Stable id, for example `device.generic-snmp`.
    pub id: String,
    pub version: u32,
    pub name: String,
    pub description: String,
    pub role: Role,
    /// Among matching primary templates the highest priority wins.
    pub priority: u32,
    #[serde(rename = "match")]
    pub rules: MatchRules,
    /// Protocols in the order discovery prefers them. Fallback to the next one happens at
    /// discovery only, never while polling.
    pub protocol_chain: Vec<Protocol>,
    pub sensors: Vec<TemplateSensor>,
    /// Set on templates generated from someone else's definitions. Shipped templates have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<TemplateSource>,
}

/// All templates that ship in this build, validated.
#[derive(Clone, Debug)]
pub struct Templates {
    sensors: Vec<SensorTemplate>,
    devices: Vec<DeviceTemplate>,
    /// Device templates read from the site template directory, by id, with their file.
    site: BTreeMap<String, String>,
}

impl Templates {
    /// Load and validate the embedded templates. Fails on the first problem, naming the file.
    pub fn load_embedded() -> Result<Templates, TemplateError> {
        let read = |sub: &str| -> Result<Vec<(String, String)>, TemplateError> {
            let dir = EMBEDDED
                .get_dir(sub)
                .ok_or_else(|| err(sub, "directory missing from the build"))?;
            let mut files: Vec<(String, String)> = dir
                .files()
                .filter(|f| f.path().extension().is_some_and(|e| e == "yaml"))
                .map(|f| {
                    let name = f.path().display().to_string();
                    let body = f
                        .contents_utf8()
                        .ok_or_else(|| err(&name, "not valid UTF-8"))?
                        .to_owned();
                    Ok((name, body))
                })
                .collect::<Result<_, TemplateError>>()?;
            files.sort();
            Ok(files)
        };
        let mut sensors = Vec::new();
        for (name, body) in read("sensors")? {
            sensors.push(
                serde_norway::from_str::<SensorTemplate>(&body)
                    .map_err(|e| err(&name, e.to_string()))?,
            );
        }
        let mut devices = Vec::new();
        for (name, body) in read("devices")? {
            devices.push(
                serde_norway::from_str::<DeviceTemplate>(&body)
                    .map_err(|e| err(&name, e.to_string()))?,
            );
        }
        let t = Templates {
            sensors,
            devices,
            site: BTreeMap::new(),
        };
        t.validate(&Registry::new())?;
        Ok(t)
    }

    fn validate(&self, registry: &Registry) -> Result<(), TemplateError> {
        let mut ids = BTreeSet::new();
        for s in &self.sensors {
            let at = format!("sensors/{}", s.id);
            if !ids.insert(s.id.clone()) {
                return Err(err(&at, "duplicate id"));
            }
            if s.version == 0 {
                return Err(err(&at, "version must be at least 1"));
            }
            if !registry.contains(&s.kind) {
                return Err(err(&at, format!("unknown sensor kind `{}`", s.kind)));
            }
            if s.suggested_interval_secs == 0 {
                return Err(err(&at, "suggested_interval_secs must be positive"));
            }
            if s.name.trim().is_empty()
                || s.description.trim().is_empty()
                || s.failure.trim().is_empty()
            {
                return Err(err(
                    &at,
                    "name, description and failure must all be filled in",
                ));
            }
            let mut keys = BTreeSet::new();
            for c in &s.channels {
                if c.key.as_str().is_empty()
                    || !c
                        .key
                        .as_str()
                        .chars()
                        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
                {
                    return Err(err(
                        &at,
                        format!(
                            "channel key {:?} must be lower-case snake_case",
                            c.key.as_str()
                        ),
                    ));
                }
                if !keys.insert(c.key.clone()) {
                    return Err(err(&at, format!("duplicate channel key {}", c.key)));
                }
                check_limits(&c.limits).map_err(|m| err(&at, format!("channel {}: {m}", c.key)))?;
                if let Some(a) = &c.anomaly {
                    a.validate()
                        .map_err(|m| err(&at, format!("channel {}: anomaly: {m}", c.key)))?;
                }
                let mut values = BTreeSet::new();
                for e in &c.value_map {
                    if !values.insert(e.value) {
                        return Err(err(
                            &at,
                            format!(
                                "channel {}: duplicate value {} in value_map",
                                c.key, e.value
                            ),
                        ));
                    }
                }
            }
            if let Some(r) = &s.restart_channel
                && !keys.contains(r)
            {
                return Err(err(
                    &at,
                    format!(
                        "restart_channel {} is not a channel of the sensor",
                        r.as_str()
                    ),
                ));
            }
            if s.channels.is_empty() && !s.dynamic_channels {
                return Err(err(&at, "a sensor needs at least one channel"));
            }
        }
        for k in registry.kinds() {
            if self.sensors.iter().filter(|s| s.kind == k).count() != 1 {
                return Err(err(
                    "sensors",
                    format!("sensor kind `{k}` needs exactly one template"),
                ));
            }
        }

        let mut dev_ids = BTreeSet::new();
        for d in &self.devices {
            let at = format!("devices/{}", d.id);
            if !dev_ids.insert(d.id.clone()) {
                return Err(err(&at, "duplicate id"));
            }
            validate_device(d, registry).map_err(|m| err(&at, m))?;
        }
        Ok(())
    }

    /// Add a device template parsed from YAML, validated like the shipped ones. For tests
    /// and for site-specific templates.
    pub fn with_device_template_yaml(mut self, yaml: &str) -> Result<Templates, TemplateError> {
        let d: DeviceTemplate =
            serde_norway::from_str(yaml).map_err(|e| err("<custom>", e.to_string()))?;
        self.devices.push(d);
        self.validate(&Registry::new())?;
        Ok(self)
    }

    /// Add the device templates kept in a directory on the server: site templates and
    /// imported definitions. Every `.yaml` file in `dir` and in its subdirectories (one level
    /// down) is read. A file that cannot be read, parsed or validated is left out and reported,
    /// so one bad file never takes the others with it. A template whose id is already taken,
    /// by a shipped template above all, is refused: a file on disk never replaces a shipped
    /// template.
    pub fn with_site_dir(mut self, dir: &Path) -> (Templates, Vec<TemplateError>) {
        let registry = Registry::new();
        let mut problems = Vec::new();
        let files = match site_files(dir) {
            Ok(f) => f,
            Err(e) => return (self, vec![e]),
        };
        for path in files {
            let name = path.display().to_string();
            let body = match read_bounded(&path) {
                Ok(b) => b,
                Err(m) => {
                    problems.push(err(&name, m));
                    continue;
                }
            };
            let d: DeviceTemplate = match serde_norway::from_str(&body) {
                Ok(d) => d,
                Err(e) => {
                    problems.push(err(&name, e.to_string()));
                    continue;
                }
            };
            if self.devices.iter().any(|x| x.id == d.id) {
                let whose = if self.site.contains_key(&d.id) {
                    "another file in the template directory"
                } else {
                    "a shipped template"
                };
                problems.push(err(
                    &name,
                    format!(
                        "id {} is already used by {whose}; the file is ignored",
                        d.id
                    ),
                ));
                continue;
            }
            if let Err(m) = validate_device(&d, &registry) {
                problems.push(err(&name, m));
                continue;
            }
            self.site.insert(d.id.clone(), name);
            self.devices.push(d);
        }
        (self, problems)
    }

    /// The file a device template was read from, for templates that do not ship with
    /// Probeward.
    pub fn site_file(&self, id: &str) -> Option<&str> {
        self.site.get(id).map(String::as_str)
    }

    pub fn sensor_templates(&self) -> &[SensorTemplate] {
        &self.sensors
    }

    pub fn device_templates(&self) -> &[DeviceTemplate] {
        &self.devices
    }

    /// The template of a sensor kind. Every kind in the registry has one.
    pub fn sensor_for_kind(&self, kind: &str) -> Option<&SensorTemplate> {
        self.sensors.iter().find(|s| s.kind == kind)
    }

    pub fn sensor_by_id(&self, id: &str) -> Option<&SensorTemplate> {
        self.sensors.iter().find(|s| s.id == id)
    }

    pub fn device_by_id(&self, id: &str) -> Option<&DeviceTemplate> {
        self.devices.iter().find(|d| d.id == id)
    }

    /// Channel metadata (key, name, unit, default limits, value map) of a sensor kind.
    pub fn channels(&self, kind: &str) -> &[ChannelTemplate] {
        self.sensor_for_kind(kind).map_or(&[], |s| &s.channels)
    }

    pub fn channel(&self, kind: &str, key: &str) -> Option<&ChannelTemplate> {
        self.channels(kind).iter().find(|c| c.key.as_str() == key)
    }
}

pub(crate) fn check_limits(l: &Limits) -> Result<(), String> {
    // Bounds that are present must nest: error_min <= warn_min <= warn_max <= error_max.
    let ordered = [l.error_min, l.warn_min, l.warn_max, l.error_max];
    let present: Vec<f64> = ordered.iter().flatten().copied().collect();
    if present.windows(2).any(|w| w[0] > w[1]) {
        return Err("limits must nest: error_min <= warn_min <= warn_max <= error_max".into());
    }
    if present.iter().any(|v| !v.is_finite()) {
        return Err("limits must be finite numbers".into());
    }
    Ok(())
}

/// Nested conditions deeper than this are refused, so a hostile file cannot exhaust the stack.
const MAX_CONDITION_DEPTH: usize = 12;
/// No template file is read past this size.
pub const MAX_TEMPLATE_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// At most this many files are read from a template directory.
pub const MAX_SITE_FILES: usize = 4096;

fn site_files(dir: &Path) -> Result<Vec<PathBuf>, TemplateError> {
    let name = dir.display().to_string();
    let list = |d: &Path| -> Result<Vec<PathBuf>, TemplateError> {
        let mut out = Vec::new();
        for entry in
            std::fs::read_dir(d).map_err(|e| err(&d.display().to_string(), e.to_string()))?
        {
            let entry = entry.map_err(|e| err(&d.display().to_string(), e.to_string()))?;
            out.push(entry.path());
        }
        out.sort();
        Ok(out)
    };
    let mut files = Vec::new();
    for path in list(dir)? {
        if path.is_dir() {
            for inner in list(&path)? {
                if inner.is_file() && inner.extension().is_some_and(|e| e == "yaml") {
                    files.push(inner);
                }
            }
        } else if path.extension().is_some_and(|e| e == "yaml") {
            files.push(path);
        }
        if files.len() > MAX_SITE_FILES {
            return Err(err(
                &name,
                format!("more than {MAX_SITE_FILES} template files; none were read"),
            ));
        }
    }
    Ok(files)
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_TEMPLATE_FILE_BYTES {
        return Err(format!(
            "the file is {} bytes, more than the limit of {MAX_TEMPLATE_FILE_BYTES}",
            meta.len()
        ));
    }
    std::fs::read_to_string(path).map_err(|e| e.to_string())
}

/// Fill `{name}` placeholders. Names without a value are left as they are, so validation can
/// see them.
pub fn fill_placeholders(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) if vars.contains_key(&after[..close]) => {
                out.push_str(&vars[&after[..close]]);
                rest = &after[close + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The placeholder variables of one table row, for checking a template: every name gets `1`.
fn sample_row_vars(t: &SnmpTable) -> BTreeMap<String, String> {
    let mut vars: BTreeMap<String, String> = t
        .columns
        .keys()
        .map(|k| (k.clone(), "1".to_owned()))
        .collect();
    for k in [
        "index",
        "count",
        "subindex0",
        "subindex1",
        "subindex2",
        "subindex3",
    ] {
        vars.insert(k.to_owned(), "1".to_owned());
    }
    vars
}

fn check_snmp_table(t: &SnmpTable) -> Result<(), String> {
    let oid_ok = |what: &str, o: &str| {
        crate::proto::snmp::Oid::parse(o)
            .filter(|o| (3..=128).contains(&o.0.len()))
            .map(|_| ())
            .ok_or_else(|| format!("snmp_table {what} {o:?} is not a dotted OID"))
    };
    oid_ok("value_column", &t.value_column)?;
    if t.columns.len() > 64 {
        return Err("snmp_table: at most 64 columns".into());
    }
    for (name, o) in &t.columns {
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "snmp_table column name {name:?} must be 1 to 64 letters, digits, `_` or `-`"
            ));
        }
        if matches!(name.as_str(), "index" | "count") || name.starts_with("subindex") {
            return Err(format!("snmp_table column name {name:?} is reserved"));
        }
        oid_ok("column", o)?;
    }
    if t.max_rows == 0 || t.max_rows > MAX_TABLE_ROWS {
        return Err(format!("snmp_table max_rows must be 1 to {MAX_TABLE_ROWS}"));
    }
    let known = |c: &str| t.columns.contains_key(c);
    for s in &t.skip {
        if let Some(c) = &s.column
            && !known(c)
        {
            return Err(format!(
                "snmp_table skip names column {c:?}, which is not listed"
            ));
        }
        if s.index && s.column.is_some() {
            return Err("snmp_table skip tests either the index or a column, not both".into());
        }
        check_compare(s.op, &s.value)?;
    }
    if let Some(l) = &t.limits {
        for c in [&l.error_min, &l.warn_min, &l.warn_max, &l.error_max]
            .into_iter()
            .flatten()
        {
            if !known(c) {
                return Err(format!(
                    "snmp_table limits name column {c:?}, which is not listed"
                ));
            }
        }
        if !l.scale.is_finite() || l.scale == 0.0 || !l.offset.is_finite() {
            return Err("snmp_table limits need a non-zero scale and a finite offset".into());
        }
    }
    Ok(())
}

fn check_compare(op: CompareOp, values: &[String]) -> Result<(), String> {
    if values.is_empty() || values.len() > 64 {
        return Err("a comparison needs 1 to 64 values".into());
    }
    match op {
        CompareOp::Regex | CompareOp::NotRegex => {
            for p in values {
                compile_bounded(p).map_err(|e| format!("bad regular expression {p:?}: {e}"))?;
            }
        }
        CompareOp::Exists if !matches!(values[0].as_str(), "true" | "false") => {
            return Err("`exists` compares with `true` or `false`".into());
        }
        _ => {}
    }
    Ok(())
}

/// Compile a regular expression from a template with bounded size. The `regex` crate runs in
/// linear time, so a pattern cannot backtrack catastrophically.
pub fn compile_bounded(p: &str) -> Result<regex::Regex, String> {
    if p.len() > 2048 {
        return Err("longer than 2048 characters".into());
    }
    regex::RegexBuilder::new(p)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string())
}

fn validate_device(d: &DeviceTemplate, registry: &Registry) -> Result<(), String> {
    if d.id.is_empty() || d.id.len() > 128 {
        return Err("id must be 1 to 128 characters".into());
    }
    if d.version == 0 {
        return Err("version must be at least 1".into());
    }
    if d.protocol_chain.is_empty() {
        return Err("protocol_chain must not be empty".into());
    }
    if d.rules.all.is_empty() && d.rules.any.is_empty() {
        return Err("a template with no match conditions would match everything".into());
    }
    for c in d.rules.all.iter().chain(&d.rules.any) {
        check_condition(c)?;
    }
    if d.sensors.is_empty() {
        return Err("a device template needs at least one sensor".into());
    }
    for ts in &d.sensors {
        if !registry.contains(&ts.kind) {
            return Err(format!("unknown sensor kind `{}`", ts.kind));
        }
        // Discovery is run by operators, and a proposal is applied without a second look
        // at each sensor, so a template cannot attach code that runs on the probe host.
        if registry.requires_admin(&ts.kind) {
            return Err(format!(
                "sensor kind `{}` runs programs and cannot be attached by a template",
                ts.kind
            ));
        }
        for c in &ts.when {
            check_condition(c)?;
        }
        for (key, l) in &ts.channel_limits {
            check_limits(l).map_err(|m| format!("channel_limits {key}: {m}"))?;
        }
        // Check the fixed part of the parameters against the kind, completing the
        // fields that an expansion fills in with plausible values.
        let mut params = ts.params.clone();
        match &ts.expand {
            Some(Expansion::SnmpInterfaces) => {
                params.insert("if_index".into(), 1.into());
                params.insert("if_name".into(), "eth0".into());
            }
            Some(Expansion::SshMounts) => {
                params.insert("mount".into(), "/".into());
            }
            Some(Expansion::WindowsVolumes) => {
                params.insert("volume".into(), "C:".into());
            }
            Some(Expansion::WindowsAdapters) => {
                params.insert("adapter".into(), "Ethernet Adapter".into());
            }
            Some(Expansion::WindowsReplicationPartners) => {
                params.insert("partner".into(), "DC2".into());
            }
            Some(Expansion::WindowsServices) => {
                params.insert("name".into(), "WinRM".into());
            }
            Some(Expansion::OpenTcpPorts { ports }) => {
                if ports.is_empty() {
                    return Err("open_tcp_ports needs at least one port".into());
                }
                params.insert("port".into(), 22.into());
            }
            Some(Expansion::SnmpStorage) => {
                params.insert("storage_index".into(), 1.into());
                params.insert("storage_descr".into(), "/".into());
            }
            Some(Expansion::SshServices) => {
                params.insert("unit".into(), "sshd.service".into());
            }
            Some(Expansion::ProxmoxNodes) => {
                params.insert("node".into(), "pve".into());
            }
            Some(Expansion::ProxmoxGuests) => {
                params.insert("vmid".into(), 100.into());
            }
            Some(Expansion::ProxmoxStorages) => {
                params.insert("node".into(), "pve".into());
                params.insert("storage".into(), "local".into());
            }
            Some(Expansion::VmwareHosts) => {}
            Some(Expansion::VmwareDatastores) => {
                params.insert("datastore".into(), "datastore1".into());
            }
            Some(Expansion::VmwareVms) | Some(Expansion::WindowsHypervVms) => {
                params.insert("vm".into(), "vm1".into());
            }
            Some(Expansion::DockerContainers) => {
                params.insert("container".into(), "app".into());
            }
            Some(Expansion::KubernetesNodes) => {
                params.insert("node".into(), "k8s-w1".into());
            }
            Some(Expansion::KubernetesWorkloads) => {
                params.insert("namespace".into(), "default".into());
                params.insert("kind".into(), "deployment".into());
                params.insert("name".into(), "web".into());
            }
            Some(Expansion::SnmpTable(t)) => {
                check_snmp_table(t)?;
                let vars = sample_row_vars(t);
                for (k, v) in &t.row_params {
                    params.insert(k.clone(), Value::String(fill_placeholders(v, &vars)));
                }
            }
            None => {}
        }
        registry
            .validate(&ts.kind, &Value::Object(params))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn check_condition(c: &Condition) -> Result<(), String> {
    check_condition_at(c, 0)
}

fn check_condition_at(c: &Condition, depth: usize) -> Result<(), String> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(format!(
            "conditions are nested more than {MAX_CONDITION_DEPTH} levels deep"
        ));
    }
    match c {
        Condition::Not(inner) => check_condition_at(inner, depth + 1),
        Condition::AllOf(list) | Condition::AnyOf(list) => {
            if list.is_empty() || list.len() > 512 {
                return Err("all_of and any_of need 1 to 512 conditions".into());
            }
            list.iter()
                .try_for_each(|c| check_condition_at(c, depth + 1))
        }
        Condition::SysObjectIdStartsWith(p) => {
            if p.starts_with('.')
                && p.len() > 1
                && p.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                Ok(())
            } else {
                Err(format!(
                    "sys_object_id_starts_with {p:?} must be digits and dots with a leading dot"
                ))
            }
        }
        Condition::SysDescrContains(t) => {
            if t.is_empty() || t.len() > 1024 {
                Err("sys_descr_contains needs 1 to 1024 characters".into())
            } else {
                Ok(())
            }
        }
        Condition::SysObjectIdRegex(p) => compile_bounded(p)
            .map(|_| ())
            .map_err(|e| format!("bad regular expression {p:?}: {e}")),
        Condition::SnmpGet(g) => {
            crate::proto::snmp::Oid::parse(&g.oid)
                .filter(|o| (3..=128).contains(&o.0.len()))
                .ok_or_else(|| format!("snmp_get oid {:?} is not a dotted OID", g.oid))?;
            check_compare(g.op, &g.value)
        }
        Condition::SysDescrRegex(p)
        | Condition::UnameRegex(p)
        | Condition::WindowsRegex(p)
        | Condition::BannerRegex { pattern: p, .. } => compile_bounded(p)
            .map(|_| ())
            .map_err(|e| format!("bad regular expression {p:?}: {e}")),
        Condition::WindowsService(n) => {
            if crate::sensors::win_service::ROLE_SERVICES
                .iter()
                .any(|r| r.eq_ignore_ascii_case(n))
            {
                Ok(())
            } else {
                Err(format!(
                    "windows_service {n:?} is not one of the role services discovery looks for: {}",
                    crate::sensors::win_service::ROLE_SERVICES.join(", ")
                ))
            }
        }
        Condition::SysObjectIdPrefix(p) => crate::proto::snmp::Oid::parse(p)
            .map(|_| ())
            .ok_or_else(|| format!("sys_object_id_prefix {p:?} is not a dotted OID")),
        Condition::SnmpSupports(s) => {
            if matches!(
                s.as_str(),
                "uptime"
                    | "cpu"
                    | "memory"
                    | "interfaces"
                    | "storage"
                    | "ups"
                    | "printer"
                    | "environment"
                    | "synology"
            ) {
                Ok(())
            } else {
                Err(format!(
                    "snmp_supports {s:?} is not one of uptime, cpu, memory, interfaces, storage, ups, printer, environment, synology"
                ))
            }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shipped_template_loads() {
        let t = Templates::load_embedded().expect("shipped templates must load");
        assert_eq!(t.sensor_templates().len(), Registry::new().kinds().len());
        assert!(t.device_templates().len() >= 6);
    }

    #[test]
    fn every_sensor_kind_has_channel_metadata() {
        let t = Templates::load_embedded().expect("load");
        for kind in Registry::new().kinds() {
            // A push sensor's channels are whatever its sender names, and a combined sensor's
            // are the ones its parameters define.
            if kind == "http_push" || kind == "combined" {
                assert!(t.channels(kind).is_empty());
                continue;
            }
            assert!(!t.channels(kind).is_empty(), "{kind}");
        }
        let c = t.channel("tls_cert", "days_remaining").expect("channel");
        assert_eq!(c.unit, "days");
        assert_eq!(c.limits.error_min, Some(7.0));
    }

    #[test]
    fn a_template_cannot_attach_a_sensor_that_runs_programs() {
        let t = Templates::load_embedded().expect("load");
        let yaml = |kind: &str| {
            format!(
                "id: device.sneaky\nversion: 1\nname: Sneaky\ndescription: x\nrole: addon\npriority: 1\nmatch:\n  all:\n    - icmp_reachable: true\nprotocol_chain: [icmp]\nsensors:\n  - kind: {kind}\n    name: X\n    params:\n      file: x.sh\n      output: native_json\n"
            )
        };
        for kind in ["script", "nagios_plugin"] {
            let e = t
                .clone()
                .with_device_template_yaml(&yaml(kind))
                .expect_err("refused");
            assert!(e.message.contains("runs programs"), "{e}");
        }
    }

    #[test]
    fn limits_must_nest() {
        let bad = Limits {
            warn_max: Some(90.0),
            error_max: Some(80.0),
            ..Default::default()
        };
        assert!(check_limits(&bad).is_err());
    }
}
