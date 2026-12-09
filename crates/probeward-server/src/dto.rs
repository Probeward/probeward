//! Wire types shared by several resources, with OpenAPI schemas.
//!
//! The model crate's types do not implement `utoipa::ToSchema` (the model has no dependency on
//! the documentation layer), so the types that cross the API boundary are mirrored here with
//! identical serde shapes and converted at the edge. Tests check that each mirror serialises
//! exactly like its model type.

use chrono::{DateTime, Utc};
use probeward_model as m;
use probeward_store as st;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use utoipa::ToSchema;
use uuid::Uuid;

// Tree nodes ----------------------------------------------------------------------------------

/// The four kinds of tree node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Probe,
    Group,
    Device,
    Sensor,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Probe => "probe",
            NodeKind::Group => "group",
            NodeKind::Device => "device",
            NodeKind::Sensor => "sensor",
        }
    }

    pub fn node_ref(self, id: Uuid) -> st::NodeRef {
        match self {
            NodeKind::Probe => st::NodeRef::Probe(m::ProbeId(id)),
            NodeKind::Group => st::NodeRef::Group(m::GroupId(id)),
            NodeKind::Device => st::NodeRef::Device(m::DeviceId(id)),
            NodeKind::Sensor => st::NodeRef::Sensor(m::SensorId(id)),
        }
    }
}

/// A reference to one tree node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct NodeRefDto {
    #[serde(rename = "type")]
    pub kind: NodeKind,
    pub id: Uuid,
}

impl From<st::NodeRef> for NodeRefDto {
    fn from(n: st::NodeRef) -> Self {
        match n {
            st::NodeRef::Probe(i) => NodeRefDto {
                kind: NodeKind::Probe,
                id: i.0,
            },
            st::NodeRef::Group(i) => NodeRefDto {
                kind: NodeKind::Group,
                id: i.0,
            },
            st::NodeRef::Device(i) => NodeRefDto {
                kind: NodeKind::Device,
                id: i.0,
            },
            st::NodeRef::Sensor(i) => NodeRefDto {
                kind: NodeKind::Sensor,
                id: i.0,
            },
        }
    }
}

impl From<probeward_engine::NodeRef> for NodeRefDto {
    fn from(n: probeward_engine::NodeRef) -> Self {
        use probeward_engine::NodeRef as E;
        match n {
            E::Probe(i) => NodeRefDto {
                kind: NodeKind::Probe,
                id: i.0,
            },
            E::Group(i) => NodeRefDto {
                kind: NodeKind::Group,
                id: i.0,
            },
            E::Device(i) => NodeRefDto {
                kind: NodeKind::Device,
                id: i.0,
            },
            E::Sensor(i) => NodeRefDto {
                kind: NodeKind::Sensor,
                id: i.0,
            },
        }
    }
}

/// Where a group or device hangs: a probe or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ParentDto {
    #[serde(rename = "type")]
    pub kind: ParentKind,
    pub id: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentKind {
    Probe,
    Group,
}

impl From<ParentDto> for st::ParentRef {
    fn from(p: ParentDto) -> Self {
        match p.kind {
            ParentKind::Probe => st::ParentRef::Probe(m::ProbeId(p.id)),
            ParentKind::Group => st::ParentRef::Group(m::GroupId(p.id)),
        }
    }
}

impl From<st::ParentRef> for ParentDto {
    fn from(p: st::ParentRef) -> Self {
        match p {
            st::ParentRef::Probe(i) => ParentDto {
                kind: ParentKind::Probe,
                id: i.0,
            },
            st::ParentRef::Group(i) => ParentDto {
                kind: ParentKind::Group,
                id: i.0,
            },
        }
    }
}

// Settings ------------------------------------------------------------------------------------

/// Settings set on one node. Absent means "not set here, inherited".
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[schema(as = NodeSettings)]
pub struct NodeSettingsDto {
    /// Scan interval in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u32>,
    /// Poll timeout in seconds; clamped below the interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    /// Consecutive failing polls before an incident opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_count: Option<u32>,
    /// Seconds between repeat notifications; 0 disables repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_interval_secs: Option<u32>,
    /// Concurrent polls allowed against one device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_polls: Option<u32>,
    /// Seconds a device settles after something it depends on recovers or it restarts; 0
    /// turns settling off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_credential: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_credential: Option<Uuid>,
    /// A `windows` credential for the WinRM sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_credential: Option<Uuid>,
    /// A `radius` credential for the RADIUS sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_credential: Option<Uuid>,
    /// A `vsphere` credential for the VMware sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsphere_credential: Option<Uuid>,
    /// A `tls_client` credential (client certificate) for the Docker sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_credential: Option<Uuid>,
    /// An `aws` credential for the CloudWatch sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_credential: Option<Uuid>,
    /// A `kubernetes` credential (service account token) for the Kubernetes sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_credential: Option<Uuid>,
    /// Replaces the inherited list as a whole; an empty list notifies nobody below here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<Vec<NotifyRuleDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<PauseDto>,
    /// Generic `secret` credential for web API sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_credential: Option<Uuid>,
    /// A `login` credential (user name and password) for the mail and FTP sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_credential: Option<Uuid>,
    /// When the sensors below are polled. `"always"` here overrides a schedule set higher up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring_schedule: Option<ScheduleChoiceDto>,
    /// What a Warden may do about incidents below. Replaces the inherited policy as a whole;
    /// only an administrator may set or change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warden: Option<WardenPolicyDto>,
}

/// What a Warden may do about an incident: `off` creates no session, `report` investigates
/// read-only, `propose` adds at most one playbook action for a person to approve, `fix` also
/// runs actions the playbook marks `auto`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = WardenMode)]
pub enum WardenModeDto {
    #[default]
    Off,
    Report,
    Propose,
    Fix,
}

/// The coding harness a Warden starts for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HarnessKind)]
pub enum HarnessKindDto {
    Claude,
    Codex,
}

/// The `warden` node setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = WardenPolicy)]
pub struct WardenPolicyDto {
    pub mode: WardenModeDto,
    /// A playbook id. Without one, or once it is deleted, `propose` and `fix` run as `report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook: Option<Uuid>,
    /// Without one the Warden starts the first harness it is configured with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessKindDto>,
    /// Seconds an incident must stay open before a session is queued for it, 0 to 86400.
    /// Without it, 300. 0 queues at once.
    #[serde(default = "default_start_delay_secs")]
    #[schema(default = 300, minimum = 0, maximum = 86400, required = false)]
    pub start_delay_secs: u32,
}

fn default_start_delay_secs() -> u32 {
    m::WardenPolicy::DEFAULT_START_DELAY_SECS
}

impl From<m::WardenMode> for WardenModeDto {
    fn from(v: m::WardenMode) -> Self {
        match v {
            m::WardenMode::Off => WardenModeDto::Off,
            m::WardenMode::Report => WardenModeDto::Report,
            m::WardenMode::Propose => WardenModeDto::Propose,
            m::WardenMode::Fix => WardenModeDto::Fix,
        }
    }
}

impl From<WardenModeDto> for m::WardenMode {
    fn from(v: WardenModeDto) -> Self {
        match v {
            WardenModeDto::Off => m::WardenMode::Off,
            WardenModeDto::Report => m::WardenMode::Report,
            WardenModeDto::Propose => m::WardenMode::Propose,
            WardenModeDto::Fix => m::WardenMode::Fix,
        }
    }
}

impl From<m::HarnessKind> for HarnessKindDto {
    fn from(v: m::HarnessKind) -> Self {
        match v {
            m::HarnessKind::Claude => HarnessKindDto::Claude,
            m::HarnessKind::Codex => HarnessKindDto::Codex,
        }
    }
}

impl From<HarnessKindDto> for m::HarnessKind {
    fn from(v: HarnessKindDto) -> Self {
        match v {
            HarnessKindDto::Claude => m::HarnessKind::Claude,
            HarnessKindDto::Codex => m::HarnessKind::Codex,
        }
    }
}

impl From<&m::WardenPolicy> for WardenPolicyDto {
    fn from(p: &m::WardenPolicy) -> Self {
        WardenPolicyDto {
            mode: p.mode.into(),
            playbook: p.playbook.map(|b| b.0),
            harness: p.harness.map(Into::into),
            start_delay_secs: p.start_delay_secs,
        }
    }
}

impl From<&WardenPolicyDto> for m::WardenPolicy {
    fn from(p: &WardenPolicyDto) -> Self {
        m::WardenPolicy {
            mode: p.mode.into(),
            playbook: p.playbook.map(m::PlaybookId),
            harness: p.harness.map(Into::into),
            start_delay_secs: p.start_delay_secs,
        }
    }
}

// Wardens -----------------------------------------------------------------------------------
//
// The Warden's types live in the model (`probeward_model::warden`) and are what the handlers
// read and write; these mirrors describe them in the OpenAPI document. A test checks that each
// one has exactly the model's shape.

/// What a service consists of and what a Warden may do to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = Playbook)]
pub struct PlaybookDto {
    #[schema(example = "Shop")]
    pub name: String,
    /// Markdown for the harness: how the parts connect, what healthy looks like, what never to
    /// do, whom to escalate to.
    #[serde(default)]
    pub body: String,
    /// The hosts of the service besides the device the incident is on.
    #[serde(default)]
    pub hosts: Vec<PlaybookHostDto>,
    /// Absolute paths the `log_tail` diagnostic may read.
    #[serde(default)]
    pub log_paths: Vec<String>,
    #[serde(default)]
    pub actions: Vec<PlaybookActionDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = PlaybookHost)]
pub struct PlaybookHostDto {
    /// A short name such as `web`, `app` or `db`; `incident` is the incident's own device.
    #[schema(example = "app")]
    pub role: String,
    pub device: Uuid,
}

/// One thing a Warden may change. The harness picks an action by id; it never supplies the
/// command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = PlaybookAction)]
pub struct PlaybookActionDto {
    #[schema(example = "restart-app")]
    pub id: String,
    #[schema(example = "Restart the application")]
    pub title: String,
    /// The role of the host it runs on.
    #[schema(example = "app")]
    pub role: String,
    #[serde(flatten)]
    pub kind: ActionKindDto,
    /// In `fix` mode, run without asking.
    #[serde(default)]
    pub auto: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schema(as = ActionKind)]
pub enum ActionKindDto {
    RestartUnit {
        unit: String,
    },
    ReloadUnit {
        unit: String,
    },
    StartUnit {
        unit: String,
    },
    /// A fixed command line, run as the administrator wrote it.
    Command {
        command: String,
    },
}

/// One host of a maintenance session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionHost)]
pub struct SessionHostDto {
    pub role: String,
    pub device: Uuid,
    pub name: String,
    /// The address the device is polled at.
    #[schema(example = "192.0.2.10")]
    pub address: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    /// The SSH credential the session may use on this host: only one an administrator marked
    /// for release, of an SSH kind and allowed on the address. Its value is never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Uuid>,
    /// The recorded SSH host key fingerprint, when a sensor recorded one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")]
    pub host_key: Option<String>,
}

fn default_ssh_port() -> u16 {
    22
}

/// A playbook action and why the Warden proposes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = Proposal)]
pub struct ProposalDto {
    #[schema(example = "restart-app")]
    pub action: String,
    pub reason: String,
}

/// Where a maintenance session is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SessionState)]
pub enum SessionStateDto {
    Queued,
    Running,
    AwaitingApproval,
    Approved,
    Executing,
    Finished,
    Failed,
    Expired,
    Cancelled,
    Rejected,
}

/// How a maintenance session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SessionOutcome)]
pub enum SessionOutcomeDto {
    Reported,
    Proposed,
    Fixed,
    NotFixed,
}

/// What a line of a session's trail is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SessionEventKind)]
pub enum SessionEventKindDto {
    Harness,
    Diagnostic,
    Action,
    Refused,
    Note,
}

/// Convert between a model type and its mirror through their shared serde shape. The mirrors
/// are checked to have the model's shape, so `None` means one drifted.
pub fn mirror<A: Serialize, B: serde::de::DeserializeOwned>(a: &A) -> Option<B> {
    serde_json::to_value(a)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
}

/// A monitoring schedule setting: always monitored, or only while a schedule is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ScheduleChoice)]
pub enum ScheduleChoiceDto {
    Always,
    Schedule(Uuid),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = NotifyRule)]
pub struct NotifyRuleDto {
    pub destination: Uuid,
    /// Page on Warning as well as on Down and collection failure.
    #[serde(default)]
    pub on_warning: bool,
    /// Notify this destination only while this schedule is open. Outside it incidents still
    /// open; the destination is told once, marked delayed, when the schedule opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Uuid>,
}

impl From<m::ScheduleChoice> for ScheduleChoiceDto {
    fn from(c: m::ScheduleChoice) -> Self {
        match c {
            m::ScheduleChoice::Always => ScheduleChoiceDto::Always,
            m::ScheduleChoice::Schedule(id) => ScheduleChoiceDto::Schedule(id.0),
        }
    }
}

impl From<ScheduleChoiceDto> for m::ScheduleChoice {
    fn from(c: ScheduleChoiceDto) -> Self {
        match c {
            ScheduleChoiceDto::Always => m::ScheduleChoice::Always,
            ScheduleChoiceDto::Schedule(id) => m::ScheduleChoice::Schedule(m::ScheduleId(id)),
        }
    }
}

/// A pause. Without `until` it lasts until resumed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = Pause)]
pub struct PauseDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    /// The user who paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<&m::NotifyRule> for NotifyRuleDto {
    fn from(r: &m::NotifyRule) -> Self {
        NotifyRuleDto {
            destination: r.destination.0,
            on_warning: r.on_warning,
            schedule: r.schedule.map(|s| s.0),
        }
    }
}

impl From<&NotifyRuleDto> for m::NotifyRule {
    fn from(r: &NotifyRuleDto) -> Self {
        m::NotifyRule {
            destination: m::DestinationId(r.destination),
            on_warning: r.on_warning,
            schedule: r.schedule.map(m::ScheduleId),
        }
    }
}

impl From<&m::Pause> for PauseDto {
    fn from(p: &m::Pause) -> Self {
        PauseDto {
            until: p.until,
            by: p.by.map(|u| u.0),
            reason: p.reason.clone(),
        }
    }
}

impl From<&PauseDto> for m::Pause {
    fn from(p: &PauseDto) -> Self {
        m::Pause {
            until: p.until,
            by: p.by.map(m::UserId),
            reason: p.reason.clone(),
        }
    }
}

impl From<&m::NodeSettings> for NodeSettingsDto {
    fn from(s: &m::NodeSettings) -> Self {
        NodeSettingsDto {
            interval_secs: s.interval_secs,
            timeout_secs: s.timeout_secs,
            failure_count: s.failure_count,
            repeat_interval_secs: s.repeat_interval_secs,
            max_concurrent_polls: s.max_concurrent_polls,
            settle_secs: s.settle_secs,
            snmp_credential: s.snmp_credential.map(|c| c.0),
            ssh_credential: s.ssh_credential.map(|c| c.0),
            windows_credential: s.windows_credential.map(|c| c.0),
            radius_credential: s.radius_credential.map(|c| c.0),
            vsphere_credential: s.vsphere_credential.map(|c| c.0),
            tls_client_credential: s.tls_client_credential.map(|c| c.0),
            aws_credential: s.aws_credential.map(|c| c.0),
            kubernetes_credential: s.kubernetes_credential.map(|c| c.0),
            notify: s
                .notify
                .as_ref()
                .map(|v| v.iter().map(NotifyRuleDto::from).collect()),
            pause: s.pause.as_ref().map(PauseDto::from),
            secret_credential: s.secret_credential.map(|c| c.0),
            login_credential: s.login_credential.map(|c| c.0),
            monitoring_schedule: s.monitoring_schedule.map(Into::into),
            warden: s.warden.as_ref().map(WardenPolicyDto::from),
        }
    }
}

impl From<&NodeSettingsDto> for m::NodeSettings {
    fn from(s: &NodeSettingsDto) -> Self {
        m::NodeSettings {
            interval_secs: s.interval_secs,
            timeout_secs: s.timeout_secs,
            failure_count: s.failure_count,
            repeat_interval_secs: s.repeat_interval_secs,
            max_concurrent_polls: s.max_concurrent_polls,
            settle_secs: s.settle_secs,
            snmp_credential: s.snmp_credential.map(m::CredentialId),
            ssh_credential: s.ssh_credential.map(m::CredentialId),
            windows_credential: s.windows_credential.map(m::CredentialId),
            radius_credential: s.radius_credential.map(m::CredentialId),
            vsphere_credential: s.vsphere_credential.map(m::CredentialId),
            tls_client_credential: s.tls_client_credential.map(m::CredentialId),
            aws_credential: s.aws_credential.map(m::CredentialId),
            kubernetes_credential: s.kubernetes_credential.map(m::CredentialId),
            notify: s
                .notify
                .as_ref()
                .map(|v| v.iter().map(m::NotifyRule::from).collect()),
            pause: s.pause.as_ref().map(m::Pause::from),
            secret_credential: s.secret_credential.map(m::CredentialId),
            login_credential: s.login_credential.map(m::CredentialId),
            monitoring_schedule: s.monitoring_schedule.map(Into::into),
            warden: s.warden.as_ref().map(m::WardenPolicy::from),
        }
    }
}

/// Warning and error bounds for one channel; each bound is optional and exclusive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[schema(as = Limits)]
pub struct LimitsDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_max: Option<f64>,
}

impl From<&m::Limits> for LimitsDto {
    fn from(l: &m::Limits) -> Self {
        LimitsDto {
            error_min: l.error_min,
            warn_min: l.warn_min,
            warn_max: l.warn_max,
            error_max: l.error_max,
        }
    }
}

impl From<&LimitsDto> for m::Limits {
    fn from(l: &LimitsDto) -> Self {
        m::Limits {
            error_min: l.error_min,
            warn_min: l.warn_min,
            warn_max: l.warn_max,
            error_max: l.error_max,
        }
    }
}

/// Which side of the usual range counts as an anomaly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnomalyDirection)]
pub enum AnomalyDirectionDto {
    #[default]
    Off,
    Above,
    Below,
    Both,
}

/// How wide the usual range is: `high` is the narrowest, `low` the widest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnomalySensitivity)]
pub enum SensitivityDto {
    Low,
    #[default]
    Medium,
    High,
}

/// Anomaly detection for one channel: a value outside the channel's learnt usual range is shown
/// as an anomaly, never paged. See `docs/anomaly-detection.md`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AnomalySettings)]
pub struct AnomalySettingsDto {
    #[serde(default)]
    pub direction: AnomalyDirectionDto,
    #[serde(default)]
    pub sensitivity: SensitivityDto,
    /// The band is never narrower than this on either side of the usual value, in the
    /// channel's unit.
    #[serde(default)]
    pub min_deviation: f64,
    /// An anomaly starts when `persist_n` of the last `persist_m` evaluated polls were outside
    /// the band. `1 <= persist_n <= persist_m <= 20`.
    #[serde(default = "default_persist_n")]
    pub persist_n: u8,
    #[serde(default = "default_persist_m")]
    pub persist_m: u8,
}

fn default_persist_n() -> u8 {
    3
}

fn default_persist_m() -> u8 {
    5
}

impl From<&m::AnomalySettings> for AnomalySettingsDto {
    fn from(a: &m::AnomalySettings) -> Self {
        AnomalySettingsDto {
            direction: match a.direction {
                m::AnomalyDirection::Off => AnomalyDirectionDto::Off,
                m::AnomalyDirection::Above => AnomalyDirectionDto::Above,
                m::AnomalyDirection::Below => AnomalyDirectionDto::Below,
                m::AnomalyDirection::Both => AnomalyDirectionDto::Both,
            },
            sensitivity: match a.sensitivity {
                m::Sensitivity::Low => SensitivityDto::Low,
                m::Sensitivity::Medium => SensitivityDto::Medium,
                m::Sensitivity::High => SensitivityDto::High,
            },
            min_deviation: a.min_deviation,
            persist_n: a.persist_n,
            persist_m: a.persist_m,
        }
    }
}

impl From<&AnomalySettingsDto> for m::AnomalySettings {
    fn from(a: &AnomalySettingsDto) -> Self {
        m::AnomalySettings {
            direction: match a.direction {
                AnomalyDirectionDto::Off => m::AnomalyDirection::Off,
                AnomalyDirectionDto::Above => m::AnomalyDirection::Above,
                AnomalyDirectionDto::Below => m::AnomalyDirection::Below,
                AnomalyDirectionDto::Both => m::AnomalyDirection::Both,
            },
            sensitivity: match a.sensitivity {
                SensitivityDto::Low => m::Sensitivity::Low,
                SensitivityDto::Medium => m::Sensitivity::Medium,
                SensitivityDto::High => m::Sensitivity::High,
            },
            min_deviation: a.min_deviation,
            persist_n: a.persist_n,
            persist_m: a.persist_m,
        }
    }
}

/// Which side of its usual range a value fell on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnomalyBreach)]
pub enum BreachDto {
    Above,
    Below,
}

impl From<m::Breach> for BreachDto {
    fn from(b: m::Breach) -> Self {
        match b {
            m::Breach::Above => BreachDto::Above,
            m::Breach::Below => BreachDto::Below,
        }
    }
}

/// A channel of a sensor that is outside its usual range now.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = SensorAnomaly)]
pub struct SensorAnomalyDto {
    pub channel: String,
    pub breach: BreachDto,
    /// When the anomaly started.
    pub since: DateTime<Utc>,
}

impl From<&crate::anomalies::ActiveAnomaly> for SensorAnomalyDto {
    fn from(a: &crate::anomalies::ActiveAnomaly) -> Self {
        SensorAnomalyDto {
            channel: a.channel.0.clone(),
            breach: a.breach.into(),
            since: a.at,
        }
    }
}

/// The active anomalies of one sensor, from the runtime's list.
pub fn anomalies_of(
    all: &[crate::anomalies::ActiveAnomaly],
    sensor: m::SensorId,
) -> Vec<SensorAnomalyDto> {
    all.iter()
        .filter(|a| a.sensor == sensor)
        .map(SensorAnomalyDto::from)
        .collect()
}

// Observation ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Health)]
pub enum HealthDto {
    Up,
    Warning,
    Down,
}

impl From<m::Health> for HealthDto {
    fn from(h: m::Health) -> Self {
        match h {
            m::Health::Up => HealthDto::Up,
            m::Health::Warning => HealthDto::Warning,
            m::Health::Down => HealthDto::Down,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Freshness)]
pub enum FreshnessDto {
    Fresh,
    CollectionFailure,
    Unknown,
}

impl From<m::Freshness> for FreshnessDto {
    fn from(f: m::Freshness) -> Self {
        match f {
            m::Freshness::Fresh => FreshnessDto::Fresh,
            m::Freshness::CollectionFailure => FreshnessDto::CollectionFailure,
            m::Freshness::Unknown => FreshnessDto::Unknown,
        }
    }
}

/// One channel value; `null` means unknown for that scan (for example after a counter reset).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[schema(as = ChannelValue)]
pub struct ChannelValueDto {
    pub key: String,
    pub value: Option<f64>,
}

impl From<&m::ChannelValue> for ChannelValueDto {
    fn from(c: &m::ChannelValue) -> Self {
        ChannelValueDto {
            key: c.key.0.clone(),
            value: c.value,
        }
    }
}

/// What the tree shows for one sensor: health, freshness with its reason, handling flags, the
/// last good values and when they were taken.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = SensorStatus)]
pub struct SensorStatusDto {
    /// `null` until the first successful poll.
    pub health: Option<HealthDto>,
    pub freshness: FreshnessDto,
    pub freshness_reason: Option<String>,
    pub acknowledged: bool,
    pub paused: bool,
    pub suppressed: bool,
    pub simulated: bool,
    pub last_values: Vec<ChannelValueDto>,
    pub last_good_at: Option<DateTime<Utc>>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    pub message: Option<String>,
    pub open_incident_id: Option<Uuid>,
    pub missed_intervals: u64,
    pub updated_at: DateTime<Utc>,
    /// In a maintenance window: no incident opens and nothing is notified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<MaintenanceHandlingDto>,
    /// Outside its monitoring schedule: not polled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside_schedule: Option<OutsideScheduleDto>,
    /// Channels outside their usual range now. Shown as a warning, never paged.
    pub anomalies: Vec<SensorAnomalyDto>,
}

/// The maintenance window a sensor is in. With overlapping windows, the one that lasts
/// longest; `stop_polling` is set when any of them stops polling.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = MaintenanceHandling)]
pub struct MaintenanceHandlingDto {
    pub window: Uuid,
    #[schema(example = "Firmware upgrade")]
    pub name: String,
    pub until: DateTime<Utc>,
    pub stop_polling: bool,
}

/// The monitoring schedule that is closed for a sensor.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = OutsideSchedule)]
pub struct OutsideScheduleDto {
    pub schedule: Uuid,
    #[schema(example = "Office hours")]
    pub name: String,
    /// When it opens again; `null` if it never does.
    pub until: Option<DateTime<Utc>>,
}

impl From<&st::SensorStatus> for SensorStatusDto {
    fn from(s: &st::SensorStatus) -> Self {
        SensorStatusDto {
            health: s.health.map(Into::into),
            freshness: s.freshness.into(),
            freshness_reason: s.freshness_reason.clone(),
            acknowledged: s.acknowledged,
            paused: s.paused,
            suppressed: s.suppressed,
            simulated: s.simulated,
            last_values: s.last_values.iter().map(Into::into).collect(),
            last_good_at: s.last_good_at,
            last_poll_at: s.last_poll_at,
            consecutive_failures: s.consecutive_failures,
            message: s.message.clone(),
            open_incident_id: s.open_incident_id.map(|i| i.0),
            missed_intervals: s.missed_intervals,
            updated_at: s.updated_at,
            maintenance: s.maintenance.as_ref().map(|m| MaintenanceHandlingDto {
                window: m.window.0,
                name: m.name.clone(),
                until: m.until,
                stop_polling: m.stop_polling,
            }),
            outside_schedule: s.outside_schedule.as_ref().map(|o| OutsideScheduleDto {
                schedule: o.schedule.0,
                name: o.name.clone(),
                until: o.until,
            }),
            anomalies: Vec::new(),
        }
    }
}

// Incidents and deliveries --------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = Incident)]
pub struct IncidentDto {
    pub id: Uuid,
    /// `null` for a probe incident.
    pub sensor_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub probe_id: Uuid,
    /// e.g. `down`, `collection_failure`, `warning`, `probe_lost`.
    pub severity: String,
    pub summary: String,
    pub opened_at: DateTime<Utc>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub acknowledged_by: Option<Uuid>,
    /// Who acknowledged, as shown to people: the display name, or the username without one.
    /// `null` when nobody has, or the user was deleted.
    #[schema(example = "Jo Admin")]
    pub acknowledged_by_name: Option<String>,
    pub ack_note: Option<String>,
    pub closed_at: Option<DateTime<Utc>>,
    pub simulated: bool,
    /// The engine's facts: trigger, value and limit, dependency path.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub facts: Value,
}

impl From<&st::Incident> for IncidentDto {
    fn from(i: &st::Incident) -> Self {
        IncidentDto {
            id: i.id.0,
            sensor_id: i.sensor_id.map(|s| s.0),
            device_id: i.device_id.map(|d| d.0),
            probe_id: i.probe_id.0,
            severity: i.severity.clone(),
            summary: i.summary.clone(),
            opened_at: i.opened_at,
            acknowledged_at: i.acknowledged_at,
            acknowledged_by: i.acknowledged_by.map(|u| u.0),
            acknowledged_by_name: i.acknowledged_by_name.clone(),
            ack_note: i.ack_note.clone(),
            closed_at: i.closed_at,
            simulated: i.simulated,
            facts: i.facts.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeliveryStatus)]
pub enum DeliveryStatusDto {
    Pending,
    Delivered,
    Retrying,
    Exhausted,
}

impl From<st::DeliveryStatus> for DeliveryStatusDto {
    fn from(s: st::DeliveryStatus) -> Self {
        match s {
            st::DeliveryStatus::Pending => DeliveryStatusDto::Pending,
            st::DeliveryStatus::Delivered => DeliveryStatusDto::Delivered,
            st::DeliveryStatus::Retrying => DeliveryStatusDto::Retrying,
            st::DeliveryStatus::Exhausted => DeliveryStatusDto::Exhausted,
        }
    }
}

/// One notification event to one destination. Retries reuse `event_id`.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[schema(as = Delivery)]
pub struct DeliveryDto {
    pub event_id: Uuid,
    pub destination_id: Uuid,
    pub destination_name: String,
    /// `opened`, `repeated`, `recovered`, `test`, `simulated`, `warden_report`, `warden_proposal` or
    /// `warden_failed`.
    pub event_type: String,
    pub incident_id: Option<Uuid>,
    pub status: DeliveryStatusDto,
    pub attempts: u32,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// Set when this event went out in one message together with others, which is why no
    /// message was sent for it alone. Every event of the group has the same id; the outcome
    /// above is the outcome of that one message.
    pub group_id: Option<Uuid>,
    /// How many events the one message stood for.
    pub group_size: Option<u32>,
}

impl From<&st::Delivery> for DeliveryDto {
    fn from(d: &st::Delivery) -> Self {
        DeliveryDto {
            event_id: d.event_id.0,
            destination_id: d.destination_id.0,
            destination_name: d.destination_name.clone(),
            event_type: d.event_type.clone(),
            incident_id: d.incident_id.map(|i| i.0),
            status: d.status.into(),
            attempts: d.attempts,
            next_attempt_at: d.next_attempt_at,
            last_attempt_at: d.last_attempt_at,
            last_error: d.last_error.clone(),
            delivered_at: d.delivered_at,
            created_at: d.created_at,
            group_id: d.group.map(|g| g.id),
            group_size: d.group.map(|g| g.size),
        }
    }
}

// Credentials ---------------------------------------------------------------------------------

/// How a Windows credential logs in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAuthDto {
    /// Kerberos when a realm is set, NTLM otherwise; never one after the other.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
    /// WinRM only, only over HTTPS, and only when chosen here.
    Basic,
    /// No account of its own: poll as the Windows probe's service account (its computer
    /// account or managed service account on the network). Native WMI only; leave the user
    /// name and password empty.
    ServiceAccount,
}

/// How a device's Windows sensors reach it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WindowsTransportDto {
    /// WS-Management on TCP 5985 or 5986, from any probe.
    #[default]
    Winrm,
    /// Native WMI over DCOM (or COM on the probe's own machine). Only from a Windows probe.
    Wmi,
}

impl From<WindowsTransportDto> for m::WindowsTransport {
    fn from(t: WindowsTransportDto) -> Self {
        match t {
            WindowsTransportDto::Winrm => m::WindowsTransport::Winrm,
            WindowsTransportDto::Wmi => m::WindowsTransport::Wmi,
        }
    }
}

impl From<m::WindowsTransport> for WindowsTransportDto {
    fn from(t: m::WindowsTransport) -> Self {
        match t {
            m::WindowsTransport::Winrm => WindowsTransportDto::Winrm,
            m::WindowsTransport::Wmi => WindowsTransportDto::Wmi,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnmpV3LevelDto {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnmpAuthProtocolDto {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnmpPrivProtocolDto {
    Des,
    Aes128,
    Aes256,
}

/// A credential value, accepted on create and replace and never returned. The `kind` tag picks
/// the variant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = CredentialValue)]
pub enum CredentialInput {
    SnmpV2c {
        community: String,
    },
    SnmpV3 {
        username: String,
        level: SnmpV3LevelDto,
        #[serde(default)]
        auth_protocol: Option<SnmpAuthProtocolDto>,
        #[serde(default)]
        auth_password: Option<String>,
        #[serde(default)]
        priv_protocol: Option<SnmpPrivProtocolDto>,
        #[serde(default)]
        priv_password: Option<String>,
    },
    SshPassword {
        username: String,
        password: String,
    },
    SshKey {
        username: String,
        /// OpenSSH-format private key.
        private_key: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    /// SMTP login for the email channel.
    Smtp {
        username: String,
        password: String,
    },
    /// A user name and password for a mail or file transfer service: the SMTP, IMAP, POP3, mail
    /// round trip and FTP sensors.
    Login {
        username: String,
        password: String,
    },
    /// A secret URL or token: webhook URL, Discord or Slack webhook URL, Teams workflow URL,
    /// Telegram bot token, HTTP bearer.
    Secret {
        value: String,
    },
    /// A Windows account for the WinRM sensors and discovery.
    Windows {
        /// `user`, `DOMAIN\\user` or `user@realm`. Empty, or left out, for `service_account`.
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        /// NetBIOS or DNS domain for NTLM; leave out for a local account.
        #[serde(default)]
        domain: Option<String>,
        /// Kerberos realm, normally the Active Directory domain's DNS name. Setting it makes
        /// `negotiate` use Kerberos.
        #[serde(default)]
        realm: Option<String>,
        /// KDC as `host` or `host:port`; defaults to the realm's name.
        #[serde(default)]
        kdc: Option<String>,
        #[serde(default)]
        auth: WindowsAuthDto,
        /// Accept a self-signed certificate on the HTTPS listener.
        #[serde(default)]
        tls_accept_self_signed: bool,
    },
    /// A RADIUS login for the RADIUS sensor: the secret shared with the server, and the account
    /// to try.
    Radius {
        shared_secret: String,
        username: String,
        password: String,
    },
    /// A VMware vSphere account for ESXi or vCenter: a local ESXi user, or `user@domain` in
    /// vCenter. A read-only role is enough.
    Vsphere {
        username: String,
        password: String,
    },
    /// A TLS client certificate and its key, for the Docker sensor and any other service that
    /// authenticates the client by certificate. All three are PEM text.
    TlsClient {
        /// The client certificate, then any intermediate certificates.
        certificate: String,
        /// The private key of the certificate, unencrypted.
        private_key: String,
        /// The authority to trust for the server's certificate, instead of the system store.
        #[serde(default)]
        ca_certificate: Option<String>,
    },
    /// An AWS access key for the CloudWatch sensors. The session token is only for temporary
    /// credentials. The IAM user needs `cloudwatch:GetMetricData` and `cloudwatch:ListMetrics`.
    Aws {
        access_key_id: String,
        secret_access_key: String,
        #[serde(default)]
        session_token: Option<String>,
    },
    /// A Kubernetes service account token for the Kubernetes sensors, and the cluster's
    /// authority. The account needs only the read-only role the documentation gives.
    Kubernetes {
        /// The bearer token of the service account.
        token: String,
        /// PEM: the cluster's authority, to trust for the API server's certificate instead of
        /// the system store.
        #[serde(default)]
        ca_certificate: Option<String>,
    },
}

impl fmt::Debug for CredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CredentialInput({}, <redacted>)", self.kind())
    }
}

impl CredentialInput {
    pub fn kind(&self) -> &'static str {
        match self {
            CredentialInput::SnmpV2c { .. } => "snmp_v2c",
            CredentialInput::SnmpV3 { .. } => "snmp_v3",
            CredentialInput::SshPassword { .. } => "ssh_password",
            CredentialInput::SshKey { .. } => "ssh_key",
            CredentialInput::Smtp { .. } => "smtp",
            CredentialInput::Login { .. } => "login",
            CredentialInput::Secret { .. } => "secret",
            CredentialInput::Windows { .. } => "windows",
            CredentialInput::Radius { .. } => "radius",
            CredentialInput::Vsphere { .. } => "vsphere",
            CredentialInput::TlsClient { .. } => "tls_client",
            CredentialInput::Aws { .. } => "aws",
            CredentialInput::Kubernetes { .. } => "kubernetes",
        }
    }

    /// Problems a value has that would only surface at the first poll otherwise. Field names
    /// are relative to the credential object.
    pub fn problems(&self) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::new();
        if let CredentialInput::TlsClient {
            certificate,
            private_key,
            ca_certificate,
        } = self
        {
            if !certificate.contains("-----BEGIN CERTIFICATE-----") {
                out.push(("certificate", "paste the client certificate in PEM form"));
            }
            if !private_key.contains("PRIVATE KEY-----") || private_key.contains("ENCRYPTED") {
                out.push((
                    "private_key",
                    "paste the private key in PEM form, without a passphrase",
                ));
            }
            if ca_certificate
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty() && !c.contains("-----BEGIN CERTIFICATE-----"))
            {
                out.push((
                    "ca_certificate",
                    "paste the authority's certificate in PEM form, or leave it empty",
                ));
            }
        }
        if let CredentialInput::Aws {
            access_key_id,
            secret_access_key,
            session_token,
        } = self
        {
            let clean = |v: &str| {
                !v.trim().is_empty() && v.trim() == v && !v.chars().any(char::is_whitespace)
            };
            if !clean(access_key_id) {
                out.push((
                    "access_key_id",
                    "give the access key id, without spaces or line breaks",
                ));
            }
            if !clean(secret_access_key) {
                out.push((
                    "secret_access_key",
                    "give the secret access key, without spaces or line breaks",
                ));
            }
            if session_token
                .as_deref()
                .is_some_and(|t| !t.is_empty() && !clean(t))
            {
                out.push((
                    "session_token",
                    "the session token has spaces or line breaks in it",
                ));
            }
        }
        if let CredentialInput::Kubernetes {
            token,
            ca_certificate,
        } = self
        {
            let token = token.trim();
            if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
                out.push((
                    "token",
                    "give the service account token, without spaces or line breaks",
                ));
            }
            if ca_certificate
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty() && !c.contains("-----BEGIN CERTIFICATE-----"))
            {
                out.push((
                    "ca_certificate",
                    "paste the cluster's authority certificate in PEM form, or leave it empty",
                ));
            }
        }
        if let CredentialInput::Vsphere { username, password } = self {
            if username.trim().is_empty() || username.chars().any(char::is_control) {
                out.push(("username", "give the account name"));
            }
            if password.is_empty() {
                out.push(("password", "give the password"));
            }
        }
        if let CredentialInput::Windows {
            username,
            password,
            realm,
            kdc,
            auth,
            ..
        } = self
        {
            if *auth == WindowsAuthDto::ServiceAccount {
                if !username.trim().is_empty() {
                    out.push((
                        "username",
                        "the service account has no user name here; leave it empty",
                    ));
                }
                if !password.is_empty() {
                    out.push((
                        "password",
                        "the service account has no password here; leave it empty",
                    ));
                }
            } else {
                if username.trim().is_empty() {
                    out.push(("username", "give the account name"));
                }
                if password.is_empty() {
                    out.push(("password", "give the password"));
                }
            }
            let realm = realm.as_deref().map(str::trim).filter(|r| !r.is_empty());
            if *auth == WindowsAuthDto::Kerberos && realm.is_none() {
                out.push(("realm", "Kerberos needs the realm"));
            }
            if realm.is_some()
                && matches!(
                    auth,
                    WindowsAuthDto::Ntlm | WindowsAuthDto::Basic | WindowsAuthDto::ServiceAccount
                )
            {
                out.push((
                    "realm",
                    "a realm is only used by Kerberos; clear it or choose kerberos or negotiate",
                ));
            }
            if kdc.as_deref().is_some_and(|k| !k.trim().is_empty()) && realm.is_none() {
                out.push(("kdc", "a KDC needs a realm"));
            }
        }
        if let CredentialInput::Radius {
            shared_secret,
            username,
            password,
        } = self
        {
            if shared_secret.is_empty() {
                out.push(("shared_secret", "give the shared secret"));
            }
            if username.trim().is_empty() {
                out.push(("username", "give the account name"));
            }
            if password.is_empty() {
                out.push(("password", "give the password"));
            }
            if password.len() > 128 {
                out.push(("password", "RADIUS passwords are at most 128 bytes"));
            }
        }
        out
    }

    pub fn into_model(self) -> m::Credential {
        match self {
            CredentialInput::SnmpV2c { community } => m::Credential::SnmpV2c { community },
            CredentialInput::SnmpV3 {
                username,
                level,
                auth_protocol,
                auth_password,
                priv_protocol,
                priv_password,
            } => m::Credential::SnmpV3 {
                username,
                level: match level {
                    SnmpV3LevelDto::NoAuthNoPriv => m::SnmpV3Level::NoAuthNoPriv,
                    SnmpV3LevelDto::AuthNoPriv => m::SnmpV3Level::AuthNoPriv,
                    SnmpV3LevelDto::AuthPriv => m::SnmpV3Level::AuthPriv,
                },
                auth_protocol: auth_protocol.map(|p| match p {
                    SnmpAuthProtocolDto::Md5 => m::SnmpAuthProtocol::Md5,
                    SnmpAuthProtocolDto::Sha1 => m::SnmpAuthProtocol::Sha1,
                    SnmpAuthProtocolDto::Sha256 => m::SnmpAuthProtocol::Sha256,
                    SnmpAuthProtocolDto::Sha512 => m::SnmpAuthProtocol::Sha512,
                }),
                auth_password,
                priv_protocol: priv_protocol.map(|p| match p {
                    SnmpPrivProtocolDto::Des => m::SnmpPrivProtocol::Des,
                    SnmpPrivProtocolDto::Aes128 => m::SnmpPrivProtocol::Aes128,
                    SnmpPrivProtocolDto::Aes256 => m::SnmpPrivProtocol::Aes256,
                }),
                priv_password,
            },
            CredentialInput::SshPassword { username, password } => {
                m::Credential::SshPassword { username, password }
            }
            CredentialInput::SshKey {
                username,
                private_key,
                passphrase,
            } => m::Credential::SshKey {
                username,
                private_key,
                passphrase,
            },
            CredentialInput::Smtp { username, password } => {
                m::Credential::Smtp { username, password }
            }
            CredentialInput::Login { username, password } => {
                m::Credential::Login { username, password }
            }
            CredentialInput::Secret { value } => m::Credential::Secret { value },
            CredentialInput::Aws {
                access_key_id,
                secret_access_key,
                session_token,
            } => m::Credential::Aws {
                access_key_id,
                secret_access_key,
                session_token: session_token.filter(|t| !t.is_empty()),
            },
            CredentialInput::Vsphere { username, password } => m::Credential::Vsphere {
                username: username.trim().to_owned(),
                password,
            },
            // A pasted token often ends with a line break, which would break the header.
            CredentialInput::Kubernetes {
                token,
                ca_certificate,
            } => m::Credential::Kubernetes {
                token: token.trim().to_owned(),
                ca_certificate: ca_certificate
                    .map(|c| c.trim().to_owned())
                    .filter(|c| !c.is_empty()),
            },
            CredentialInput::TlsClient {
                certificate,
                private_key,
                ca_certificate,
            } => m::Credential::TlsClient {
                certificate: certificate.trim().to_owned(),
                private_key: private_key.trim().to_owned(),
                ca_certificate: ca_certificate
                    .map(|c| c.trim().to_owned())
                    .filter(|c| !c.is_empty()),
            },
            CredentialInput::Windows {
                username,
                password,
                domain,
                realm,
                kdc,
                auth,
                tls_accept_self_signed,
            } => {
                let blank_to_none =
                    |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
                m::Credential::Windows {
                    username: username.trim().to_owned(),
                    password,
                    domain: blank_to_none(domain),
                    realm: blank_to_none(realm),
                    kdc: blank_to_none(kdc),
                    auth: match auth {
                        WindowsAuthDto::Negotiate => m::WindowsAuth::Negotiate,
                        WindowsAuthDto::Kerberos => m::WindowsAuth::Kerberos,
                        WindowsAuthDto::Ntlm => m::WindowsAuth::Ntlm,
                        WindowsAuthDto::Basic => m::WindowsAuth::Basic,
                        WindowsAuthDto::ServiceAccount => m::WindowsAuth::ServiceAccount,
                    },
                    tls_accept_self_signed,
                }
            }
            CredentialInput::Radius {
                shared_secret,
                username,
                password,
            } => m::Credential::Radius {
                shared_secret,
                username: username.trim().to_owned(),
                password,
            },
        }
    }
}

// Paging --------------------------------------------------------------------------------------

/// Default and maximum page sizes for list endpoints.
pub const DEFAULT_PAGE: usize = 50;
pub const MAX_PAGE: usize = 500;

pub fn page_limit(limit: Option<u32>) -> usize {
    limit
        .map(|l| (l as usize).clamp(1, MAX_PAGE))
        .unwrap_or(DEFAULT_PAGE)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The mirrors must serialise exactly like the model types they stand for.
    #[test]
    fn mirrors_have_the_model_shape() {
        let s = m::NodeSettings {
            interval_secs: Some(30),
            timeout_secs: None,
            failure_count: Some(3),
            repeat_interval_secs: Some(0),
            max_concurrent_polls: None,
            settle_secs: Some(600),
            snmp_credential: Some(m::CredentialId(Uuid::from_u128(5))),
            ssh_credential: None,
            windows_credential: Some(m::CredentialId(Uuid::from_u128(6))),
            radius_credential: Some(m::CredentialId(Uuid::from_u128(10))),
            vsphere_credential: Some(m::CredentialId(Uuid::from_u128(12))),
            tls_client_credential: Some(m::CredentialId(Uuid::from_u128(14))),
            aws_credential: Some(m::CredentialId(Uuid::from_u128(13))),
            kubernetes_credential: Some(m::CredentialId(Uuid::from_u128(15))),
            notify: Some(vec![m::NotifyRule {
                destination: m::DestinationId(Uuid::from_u128(7)),
                on_warning: true,
                schedule: Some(m::ScheduleId(Uuid::from_u128(8))),
            }]),
            pause: Some(m::Pause {
                until: Some(Utc::now()),
                by: Some(m::UserId(Uuid::from_u128(9))),
                reason: Some("patching".into()),
            }),
            secret_credential: Some(m::CredentialId(Uuid::from_u128(11))),
            login_credential: Some(m::CredentialId(Uuid::from_u128(13))),
            monitoring_schedule: Some(m::ScheduleChoice::Schedule(m::ScheduleId(Uuid::from_u128(
                12,
            )))),
            warden: Some(m::WardenPolicy {
                mode: m::WardenMode::Propose,
                playbook: Some(m::PlaybookId(Uuid::from_u128(15))),
                harness: Some(m::HarnessKind::Codex),
                start_delay_secs: 600,
            }),
        };
        let dto = NodeSettingsDto::from(&s);
        assert_eq!(
            serde_json::to_value(m::ScheduleChoice::Always).unwrap(),
            serde_json::to_value(ScheduleChoiceDto::Always).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::to_value(&dto).unwrap()
        );
        assert_eq!(m::NodeSettings::from(&dto), s);

        let l = m::Limits {
            warn_max: Some(80.0),
            error_max: Some(95.0),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(l).unwrap(),
            serde_json::to_value(LimitsDto::from(&l)).unwrap()
        );
    }

    /// The model value survives a trip through its mirror unchanged, both ways.
    pub(crate) fn same_shape<M, D>(model: &M)
    where
        M: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        D: Serialize + serde::de::DeserializeOwned,
    {
        let v = serde_json::to_value(model).unwrap();
        let dto: D = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&dto).unwrap(), v);
        let back: M = serde_json::from_value(serde_json::to_value(&dto).unwrap()).unwrap();
        assert_eq!(&back, model);
    }

    pub(crate) fn sample_playbook() -> m::Playbook {
        m::Playbook {
            name: "Shop".into(),
            body: "nginx, app, db".into(),
            hosts: vec![m::PlaybookHost {
                role: "app".into(),
                device: m::DeviceId(Uuid::from_u128(1)),
            }],
            log_paths: vec!["/var/log/nginx".into()],
            actions: vec![
                m::PlaybookAction {
                    id: "restart-app".into(),
                    title: "Restart".into(),
                    role: "app".into(),
                    kind: m::ActionKind::RestartUnit {
                        unit: "shop.service".into(),
                    },
                    auto: true,
                },
                m::PlaybookAction {
                    id: "flush".into(),
                    title: "Flush".into(),
                    role: "incident".into(),
                    kind: m::ActionKind::Command {
                        command: "/usr/local/bin/flush".into(),
                    },
                    auto: false,
                },
            ],
        }
    }

    #[test]
    fn warden_mirrors_have_the_model_shape() {
        same_shape::<_, PlaybookDto>(&sample_playbook());
        same_shape::<_, SessionHostDto>(&m::SessionHost {
            role: "incident".into(),
            device: m::DeviceId(Uuid::from_u128(2)),
            name: "web-1".into(),
            address: "192.0.2.10".into(),
            ssh_port: 2222,
            credential: Some(m::CredentialId(Uuid::from_u128(3))),
            host_key: Some("SHA256:x".into()),
        });
        same_shape::<_, ProposalDto>(&m::Proposal {
            action: "restart-app".into(),
            reason: "it hangs".into(),
        });
        for s in [
            m::SessionState::Queued,
            m::SessionState::Running,
            m::SessionState::AwaitingApproval,
            m::SessionState::Approved,
            m::SessionState::Executing,
            m::SessionState::Finished,
            m::SessionState::Failed,
            m::SessionState::Expired,
            m::SessionState::Cancelled,
            m::SessionState::Rejected,
        ] {
            same_shape::<_, SessionStateDto>(&s);
        }
        for o in [
            m::SessionOutcome::Reported,
            m::SessionOutcome::Proposed,
            m::SessionOutcome::Fixed,
            m::SessionOutcome::NotFixed,
        ] {
            same_shape::<_, SessionOutcomeDto>(&o);
        }
        for k in [
            m::SessionEventKind::Harness,
            m::SessionEventKind::Diagnostic,
            m::SessionEventKind::Action,
            m::SessionEventKind::Refused,
            m::SessionEventKind::Note,
        ] {
            same_shape::<_, SessionEventKindDto>(&k);
        }
        for h in [m::HarnessKind::Claude, m::HarnessKind::Codex] {
            same_shape::<_, HarnessKindDto>(&h);
        }
    }

    #[test]
    fn credential_input_has_the_model_shape_and_a_redacted_debug() {
        let json = serde_json::json!({
            "kind": "snmp_v3", "username": "mon", "level": "auth_priv",
            "auth_protocol": "sha256", "auth_password": "s3cret-auth",
            "priv_protocol": "aes128", "priv_password": "s3cret-priv"
        });
        let input: CredentialInput = serde_json::from_value(json.clone()).unwrap();
        assert!(!format!("{input:?}").contains("s3cret"));
        let model = input.into_model();
        assert_eq!(serde_json::to_value(&model).unwrap(), json);
        for v in [
            serde_json::json!({"kind": "snmp_v2c", "community": "c"}),
            serde_json::json!({"kind": "ssh_password", "username": "u", "password": "p"}),
            serde_json::json!({"kind": "ssh_key", "username": "u", "private_key": "k", "passphrase": null}),
            serde_json::json!({"kind": "smtp", "username": "u", "password": "p"}),
            serde_json::json!({"kind": "login", "username": "u", "password": "p"}),
            serde_json::json!({"kind": "secret", "value": "v"}),
            serde_json::json!({"kind": "kubernetes", "token": "t", "ca_certificate": null}),
            serde_json::json!({"kind": "windows", "username": "u", "password": "p",
                "domain": "EXAMPLE", "realm": "EXAMPLE.ORG", "kdc": "dc1.example.org",
                "auth": "kerberos", "tls_accept_self_signed": true}),
            serde_json::json!({"kind": "windows", "username": "u", "password": "p",
                "domain": null, "realm": null, "kdc": null, "auth": "negotiate",
                "tls_accept_self_signed": false}),
        ] {
            let i: CredentialInput = serde_json::from_value(v.clone()).unwrap();
            let kind = i.kind();
            let model = i.into_model();
            assert_eq!(model.kind(), kind);
            let back: m::Credential = serde_json::from_value(v).unwrap();
            assert_eq!(back, model);
        }
    }

    #[test]
    fn aws_credentials_are_checked_and_an_empty_token_is_no_token() {
        let parse =
            |v: serde_json::Value| -> CredentialInput { serde_json::from_value(v).unwrap() };
        let ok = parse(
            serde_json::json!({"kind": "aws", "access_key_id": "AKIDEXAMPLE",
            "secret_access_key": "secret", "session_token": ""}),
        );
        assert!(ok.problems().is_empty());
        let m::Credential::Aws { session_token, .. } = ok.into_model() else {
            panic!("not an aws credential");
        };
        assert!(session_token.is_none());
        let bad = parse(serde_json::json!({"kind": "aws", "access_key_id": " ",
            "secret_access_key": "a b", "session_token": "x\ny"}));
        let fields: Vec<_> = bad.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(
            fields,
            ["access_key_id", "secret_access_key", "session_token"]
        );
    }

    #[test]
    fn kubernetes_credentials_are_checked_and_stored_trimmed() {
        let parse =
            |v: serde_json::Value| -> CredentialInput { serde_json::from_value(v).unwrap() };
        let ca = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let ok = parse(serde_json::json!({"kind": "kubernetes",
            "token": " eyJhbGciOiJSUzI1NiJ9.e30.c2ln\n", "ca_certificate": format!("\n{ca}\n")})); // gitleaks:allow
        assert!(ok.problems().is_empty());
        let m::Credential::Kubernetes {
            token,
            ca_certificate,
        } = ok.into_model()
        else {
            panic!("not a kubernetes credential");
        };
        assert_eq!(token, "eyJhbGciOiJSUzI1NiJ9.e30.c2ln"); // gitleaks:allow
        assert_eq!(ca_certificate.as_deref(), Some(ca));
        let blank = parse(serde_json::json!({"kind": "kubernetes", "token": "t",
            "ca_certificate": "  "}));
        assert!(blank.problems().is_empty());
        let m::Credential::Kubernetes { ca_certificate, .. } = blank.into_model() else {
            panic!("not a kubernetes credential");
        };
        assert_eq!(ca_certificate, None);
        let bad = parse(serde_json::json!({"kind": "kubernetes", "token": "a b",
            "ca_certificate": "not pem"}));
        let fields: Vec<_> = bad.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["token", "ca_certificate"]);
        let empty = parse(serde_json::json!({"kind": "kubernetes", "token": " "}));
        let fields: Vec<_> = empty.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["token"]);
    }

    #[test]
    fn vsphere_credentials_are_checked_and_stored_trimmed() {
        let parse =
            |v: serde_json::Value| -> CredentialInput { serde_json::from_value(v).unwrap() };
        let ok = parse(
            serde_json::json!({"kind": "vsphere", "username": " monitor@example.test ",
            "password": " keep spaces "}),
        );
        assert!(ok.problems().is_empty());
        let m::Credential::Vsphere { username, password } = ok.into_model() else {
            panic!("not a vsphere credential");
        };
        assert_eq!(username, "monitor@example.test");
        // A password is taken as typed.
        assert_eq!(password, " keep spaces ");
        let bad = parse(serde_json::json!({"kind": "vsphere", "username": " ", "password": ""}));
        let fields: Vec<_> = bad.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["username", "password"]);
        assert!(
            serde_json::from_value::<CredentialInput>(
                serde_json::json!({"kind": "vsphere", "username": "u", "password": "p", "x": 1})
            )
            .is_err()
        );
    }

    #[test]
    fn tls_client_credentials_are_checked_and_stored_trimmed() {
        let parse =
            |v: serde_json::Value| -> CredentialInput { serde_json::from_value(v).unwrap() };
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        let ok = parse(serde_json::json!({"kind": "tls_client",
            "certificate": format!("\n{cert}\n"), "private_key": format!("{key}\n"),
            "ca_certificate": "  "}));
        assert!(ok.problems().is_empty());
        let m::Credential::TlsClient {
            certificate,
            private_key,
            ca_certificate,
        } = ok.into_model()
        else {
            panic!("not a tls_client credential");
        };
        assert_eq!((certificate.as_str(), private_key.as_str()), (cert, key));
        assert_eq!(ca_certificate, None);
        let bad = parse(serde_json::json!({"kind": "tls_client", "certificate": "x",
            "private_key": "-----BEGIN ENCRYPTED PRIVATE KEY-----", "ca_certificate": "y"}));
        let fields: Vec<_> = bad.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["certificate", "private_key", "ca_certificate"]);
    }

    #[test]
    fn windows_credentials_are_checked_before_they_are_stored() {
        let problems = |v: serde_json::Value| -> Vec<&'static str> {
            let i: CredentialInput = serde_json::from_value(v).unwrap();
            i.problems().into_iter().map(|(f, _)| f).collect()
        };
        assert!(
            problems(serde_json::json!({"kind": "windows", "username": "u", "password": "p"}))
                .is_empty()
        );
        assert!(
            problems(
                serde_json::json!({"kind": "windows", "username": "u", "password": "p",
            "realm": "EXAMPLE.ORG"})
            )
            .is_empty()
        );
        assert_eq!(
            problems(serde_json::json!({"kind": "windows", "username": " ", "password": ""})),
            ["username", "password"]
        );
        assert_eq!(
            problems(
                serde_json::json!({"kind": "windows", "username": "u", "password": "p",
            "auth": "kerberos", "realm": "  "})
            ),
            ["realm"]
        );
        assert_eq!(
            problems(
                serde_json::json!({"kind": "windows", "username": "u", "password": "p",
            "auth": "ntlm", "realm": "EXAMPLE.ORG"})
            ),
            ["realm"]
        );
        assert_eq!(
            problems(
                serde_json::json!({"kind": "windows", "username": "u", "password": "p",
            "kdc": "dc1"})
            ),
            ["kdc"]
        );
        // The probe's service account: no user name or password, and none accepted.
        assert!(
            problems(serde_json::json!({"kind": "windows", "auth": "service_account"})).is_empty()
        );
        assert_eq!(
            problems(
                serde_json::json!({"kind": "windows", "auth": "service_account",
                "username": "u", "password": "p", "realm": "EXAMPLE.ORG"})
            ),
            ["username", "password", "realm"]
        );
        assert!(problems(serde_json::json!({"kind": "windows"})).contains(&"username"));
        // A RADIUS login needs all three of its values, and a password RADIUS can carry.
        assert_eq!(
            problems(serde_json::json!({"kind": "radius", "shared_secret": "",
                "username": " ", "password": ""})),
            ["shared_secret", "username", "password"]
        );
        assert_eq!(
            problems(serde_json::json!({"kind": "radius", "shared_secret": "s",
                "username": "u", "password": "p".repeat(129)})),
            ["password"]
        );
        assert!(
            problems(serde_json::json!({"kind": "radius", "shared_secret": "s",
                "username": "u", "password": "p"}))
            .is_empty()
        );
        // Blank optional fields are stored as absent, so "negotiate" does not pick Kerberos.
        let i: CredentialInput = serde_json::from_value(serde_json::json!({"kind": "windows",
            "username": " u ", "password": "p", "domain": "", "realm": " "}))
        .unwrap();
        let m::Credential::Windows {
            username,
            domain,
            realm,
            ..
        } = i.into_model()
        else {
            panic!("not a Windows credential");
        };
        assert_eq!((username.as_str(), domain, realm), ("u", None, None));
        let i: CredentialInput = serde_json::from_value(serde_json::json!({"kind": "windows",
            "username": "u", "password": "secret-value"}))
        .unwrap();
        assert!(!format!("{i:?}").contains("secret-value"));
    }
}

/// The external store a reference reads from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ExternalStore)]
pub enum ExternalStoreDto {
    /// OpenBao, or another server with the Vault HTTP API, through a KV version 2 mount.
    Openbao,
}

/// Where a credential kept in an external store is read from. Holds no secret: the values are
/// read at poll time, by the core or by the remote probe that polls with them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CredentialReference)]
pub struct CredentialReferenceDto {
    /// The credential kind the values make up, as for a value: `ssh_password`, `snmp_v3` and so on.
    #[schema(example = "ssh_password")]
    pub kind: String,
    pub store: ExternalStoreDto,
    /// The KV version 2 mount.
    #[schema(example = "secret")]
    pub mount: String,
    /// The secret's path below the mount.
    #[schema(example = "probeward/linux-hosts")]
    pub path: String,
    /// Credential field to the key of the secret that holds it. Secrets and account names must
    /// be read this way.
    #[schema(example = json!({"username": "username", "password": "password"}))]
    pub fields: std::collections::BTreeMap<String, String>,
    /// Plain settings of the kind given here instead: an SNMPv3 `level`, `auth_protocol`,
    /// `priv_protocol`; a Windows `domain`, `realm`, `kdc`, `auth`, `tls_accept_self_signed`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub settings: std::collections::BTreeMap<String, Value>,
}

impl CredentialReferenceDto {
    pub fn into_model(self) -> m::CredentialReference {
        m::CredentialReference {
            kind: self.kind,
            store: match self.store {
                ExternalStoreDto::Openbao => m::ExternalStore::Openbao,
            },
            mount: self.mount,
            path: self.path,
            fields: self.fields,
            settings: self.settings,
        }
    }

    pub fn from_model(r: &m::CredentialReference) -> Self {
        CredentialReferenceDto {
            kind: r.kind.clone(),
            store: match r.store {
                m::ExternalStore::Openbao => ExternalStoreDto::Openbao,
            },
            mount: r.mount.clone(),
            path: r.path.clone(),
            fields: r.fields.clone(),
            settings: r.settings.clone(),
        }
    }
}
