//! The data model of a configuration export: what the YAML files hold, once parsed.
//!
//! Every type refuses unknown fields. A field that is absent means "not set here": for
//! settings that is "inherit", for the other attributes the documented default. Nothing derived
//! or volatile is part of the model (no timestamps, versions or health), so exporting twice
//! gives identical text.
//!
//! The same structure serves both layouts. In the single-file layout the children are nested
//! inside their parents; in the directory layout they are separate files and the nesting is
//! rebuilt from the directories (see `layout`).

use chrono::NaiveDate;
use probeward_model::{LocalTime, MonthDay, WeekOfMonth, Weekday};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

pub const FORMAT: &str = "probeward-config";
pub const FORMAT_VERSION: u32 = 1;

/// Name of the top-level file of a directory export, and of a single-file export.
pub const ROOT_FILE: &str = "probeward.yaml";

pub type Settings = Map<String, Value>;

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_true(b: &bool) -> bool {
    *b
}
fn yes() -> bool {
    true
}
fn is_zero(n: &i32) -> bool {
    *n == 0
}
fn is_empty_map(m: &Map<String, Value>) -> bool {
    m.is_empty()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    Single,
    Directory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    /// Every site.
    Tree,
    /// One site and everything below it.
    Site,
    Group,
    Device,
}

/// What was exported, and where it hangs, so an import knows where to put it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub kind: ScopeKind,
    /// The parent of a group or device scope. The id is used when it exists in the installation
    /// the files are imported into, otherwise the path of names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    /// Names from the site down to the parent, for example `["Head office", "Core"]`.
    #[serde(default)]
    pub path: Vec<String>,
}

/// The top-level document: the whole of a single-file export, or `probeward.yaml` of a
/// directory export (which then leaves the object lists empty).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub format: String,
    pub format_version: u32,
    pub layout: Layout,
    pub scope: Scope,
    /// The credentials the files refer to, by name. Never values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<CredentialDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<DestinationDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schedules: Vec<ScheduleDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceDoc>,
}

impl Root {
    pub fn new(layout: Layout, scope: Scope) -> Self {
        Root {
            format: FORMAT.into(),
            format_version: FORMAT_VERSION,
            layout,
            scope,
            credentials: Vec::new(),
            destinations: Vec::new(),
            schedules: Vec::new(),
            sites: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
        }
    }
}

/// A credential the files need. The import never creates or changes one; it looks the name up.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialDoc {
    pub name: String,
    /// `snmp_v2c`, `snmp_v3`, `ssh_password`, `ssh_key`, `smtp`, `secret`, `windows`, `vsphere`, `aws`, `tls_client` or `kubernetes`.
    pub kind: String,
    /// The settings of the credential that are not secret, such as the SNMPv3 security level.
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub details: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    /// `email`, `webhook`, `discord`, `telegram`, `slack` or `teams`.
    pub kind: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Non-secret settings. A webhook's `signing_credential` names a credential.
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub config: Map<String, Value>,
    /// The name of the credential holding the secret part (URL, token or SMTP login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeDoc {
    pub days: Vec<Weekday>,
    pub start: LocalTime,
    pub end: LocalTime,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    pub time_zone: String,
    pub ranges: Vec<RangeDoc>,
    /// Local dates (`2026-12-25`) on which the schedule is closed all day.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<NaiveDate>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MonthDayDoc {
    Day { day: u8 },
    Weekday { week: WeekOfMonth, weekday: Weekday },
}

impl From<MonthDay> for MonthDayDoc {
    fn from(d: MonthDay) -> Self {
        match d {
            MonthDay::Day { day } => MonthDayDoc::Day { day },
            MonthDay::Weekday { week, weekday } => MonthDayDoc::Weekday { week, weekday },
        }
    }
}

impl From<&MonthDayDoc> for MonthDay {
    fn from(d: &MonthDayDoc) -> Self {
        match d {
            MonthDayDoc::Day { day } => MonthDay::Day { day: *day },
            MonthDayDoc::Weekday { week, weekday } => MonthDay::Weekday {
                week: *week,
                weekday: *weekday,
            },
        }
    }
}

/// When a recurring window is in force. A one-off window is operational state and has no place
/// in the files; the variant exists so that a file that contains one is refused with a reason
/// and not with "unknown variant".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TimingDoc {
    Weekly {
        time_zone: String,
        days: Vec<Weekday>,
        start: LocalTime,
        duration_minutes: u32,
    },
    Monthly {
        time_zone: String,
        day: MonthDayDoc,
        start: LocalTime,
        duration_minutes: u32,
    },
    Once {
        start: String,
        end: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stop_polling: bool,
    pub timing: TimingDoc,
}

/// A template a device or sensor was created from, by reference and version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// A reference to a sensor that something depends on. The id is authoritative; the path of
/// names is what a person reads, and what the import falls back to when the id is unknown to
/// the installation (a clone into another installation, or a file written by hand).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    /// Site, groups, device and sensor names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_max: Option<f64>,
}

/// Anomaly detection for one channel, as `probeward_model::AnomalySettings`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnomalyDoc {
    #[serde(default)]
    pub direction: probeward_model::AnomalyDirection,
    #[serde(default)]
    pub sensitivity: probeward_model::Sensitivity,
    #[serde(default)]
    pub min_deviation: f64,
    #[serde(default = "default_persist_n")]
    pub persist_n: u8,
    #[serde(default = "default_persist_m")]
    pub persist_m: u8,
}

fn default_persist_n() -> u8 {
    probeward_model::AnomalySettings::default().persist_n
}

fn default_persist_m() -> u8 {
    probeward_model::AnomalySettings::default().persist_m
}

impl From<&AnomalyDoc> for probeward_model::AnomalySettings {
    fn from(a: &AnomalyDoc) -> Self {
        probeward_model::AnomalySettings {
            direction: a.direction,
            sensitivity: a.sensitivity,
            min_deviation: a.min_deviation,
            persist_n: a.persist_n,
            persist_m: a.persist_m,
        }
    }
}

impl From<&probeward_model::AnomalySettings> for AnomalyDoc {
    fn from(a: &probeward_model::AnomalySettings) -> Self {
        AnomalyDoc {
            direction: a.direction,
            sensitivity: a.sensitivity,
            min_deviation: a.min_deviation,
            persist_n: a.persist_n,
            persist_m: a.persist_m,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    pub kind: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// This is the device's master check.
    #[serde(default, skip_serializing_if = "is_false")]
    pub master: bool,
    /// What discovery matched this sensor by; keeps rediscovery from creating a duplicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<TemplateRef>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub position: i32,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub params: Map<String, Value>,
    /// Limit overrides per channel key. A channel that is absent uses the template's limits.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub limits: std::collections::BTreeMap<String, LimitsDoc>,
    /// Anomaly detection overrides per channel key. A channel that is absent uses the sensor
    /// kind's defaults; an entry replaces them as a whole.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub channel_anomaly: std::collections::BTreeMap<String, AnomalyDoc>,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance_windows: Vec<WindowDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<SensorRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDoc {
    /// The file this was read from; set by the reader, never written.
    #[serde(skip)]
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The protocol badge discovery chose, for example `snmp_v2c`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// How Windows sensors reach the device: `winrm` (the default, left out) or `wmi`, which
    /// needs a probe that runs on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<TemplateRef>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub position: i32,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance_windows: Vec<WindowDoc>,
    /// The whole device is suppressed while one of these sensors is down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<SensorRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensors: Vec<SensorDoc>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDoc {
    /// The file this was read from; set by the reader, never written.
    #[serde(skip)]
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub position: i32,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance_windows: Vec<WindowDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceDoc>,
}

/// A probe, called a site in the files. Pairing is never part of it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteDoc {
    /// The file this was read from; set by the reader, never written.
    #[serde(skip)]
    pub file: String,
    /// Absent for the local site, which every installation has and which is matched by
    /// `local: true` instead of by id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub local: bool,
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub position: i32,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance_windows: Vec<WindowDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceDoc>,
}

impl From<&LimitsDoc> for probeward_model::Limits {
    fn from(l: &LimitsDoc) -> Self {
        probeward_model::Limits {
            error_min: l.error_min,
            warn_min: l.warn_min,
            warn_max: l.warn_max,
            error_max: l.error_max,
        }
    }
}

impl From<&probeward_model::Limits> for LimitsDoc {
    fn from(l: &probeward_model::Limits) -> Self {
        LimitsDoc {
            error_min: l.error_min,
            warn_min: l.warn_min,
            warn_max: l.warn_max,
            error_max: l.error_max,
        }
    }
}
