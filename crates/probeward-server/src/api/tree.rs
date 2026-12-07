//! `GET /api/v1/tree` and the node representations shared by the node endpoints.

use crate::auth::Ctx;
use crate::authz::{Action, Authz, Node};
use crate::dto::{
    AnomalySettingsDto, LimitsDto, NodeKind, NodeRefDto, NodeSettingsDto, NotifyRuleDto, ParentDto,
    PauseDto, SensorStatusDto, WardenPolicyDto,
};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::State;
use chrono::{DateTime, Utc};
use probeward_engine::{EffectiveSettings, NodeRef as ENode, Source, Sourced};
use probeward_model::{NodeSettings, Timestamp};
use probeward_store::{Dependency, Dependent, Device, Group, ParentRef, Probe, Sensor};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use utoipa::ToSchema;
use uuid::Uuid;

// Full node representations --------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Probe)]
pub struct ProbeDto {
    pub id: Uuid,
    #[schema(example = "Local probe")]
    pub name: String,
    pub is_local: bool,
    /// Settings set on this node only.
    pub settings: NodeSettingsDto,
    pub position: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

impl From<&Probe> for ProbeDto {
    fn from(p: &Probe) -> Self {
        ProbeDto {
            id: p.id.0,
            name: p.name.clone(),
            is_local: p.is_local,
            settings: (&p.settings).into(),
            position: p.position,
            created_at: p.created_at,
            updated_at: p.updated_at,
            version: p.version,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Group)]
pub struct GroupDto {
    pub id: Uuid,
    pub probe_id: Uuid,
    pub parent: ParentDto,
    #[schema(example = "Servers")]
    pub name: String,
    pub settings: NodeSettingsDto,
    pub position: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

impl From<&Group> for GroupDto {
    fn from(g: &Group) -> Self {
        GroupDto {
            id: g.id.0,
            probe_id: g.probe_id.0,
            parent: g.parent().into(),
            name: g.name.clone(),
            settings: (&g.settings).into(),
            position: g.position,
            created_at: g.created_at,
            updated_at: g.updated_at,
            version: g.version,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Device)]
pub struct DeviceDto {
    pub id: Uuid,
    pub probe_id: Uuid,
    pub parent: ParentDto,
    #[schema(example = "core-switch-1")]
    pub name: String,
    /// IPv4 or IPv6 address.
    #[schema(example = "192.0.2.10")]
    pub address: String,
    pub hostname: Option<String>,
    /// How its Windows sensors reach it. `wmi` only works under a Windows probe.
    pub windows_transport: crate::dto::WindowsTransportDto,
    /// Protocol badge chosen at discovery, e.g. `snmp`.
    pub protocol: Option<String>,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    /// The sensor whose failure suppresses every other sensor of the device.
    pub master_sensor_id: Option<Uuid>,
    pub settings: NodeSettingsDto,
    pub position: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

pub fn device_parent(d: &Device) -> ParentDto {
    match d.group_id {
        Some(g) => ParentDto {
            kind: crate::dto::ParentKind::Group,
            id: g.0,
        },
        None => ParentDto {
            kind: crate::dto::ParentKind::Probe,
            id: d.probe_id.0,
        },
    }
}

impl From<&Device> for DeviceDto {
    fn from(d: &Device) -> Self {
        DeviceDto {
            id: d.id.0,
            probe_id: d.probe_id.0,
            parent: device_parent(d),
            name: d.name.clone(),
            address: d.address.to_string(),
            hostname: d.hostname.clone(),
            windows_transport: d.windows_transport.into(),
            protocol: d.protocol.clone(),
            template_id: d.template_id.clone(),
            template_version: d.template_version.clone(),
            master_sensor_id: d.master_sensor_id.map(|s| s.0),
            settings: (&d.settings).into(),
            position: d.position,
            created_at: d.created_at,
            updated_at: d.updated_at,
            version: d.version,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Sensor)]
pub struct SensorDto {
    pub id: Uuid,
    pub device_id: Uuid,
    #[schema(example = "ping")]
    pub kind: String,
    #[schema(example = "Ping")]
    pub name: String,
    /// Kind-specific parameters; see `GET /api/v1/sensor-kinds/{kind}`.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub params: Value,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub discovery_key: Option<String>,
    /// Operator overrides of the kind's default limits, by channel key.
    pub channel_limits: BTreeMap<String, LimitsDto>,
    /// Operator overrides of the kind's anomaly detection, by channel key; an entry replaces the
    /// default for that channel as a whole.
    pub channel_anomaly: BTreeMap<String, AnomalySettingsDto>,
    /// The kind's defaults with the overrides applied, by channel key. Only in answers that
    /// describe the sensor as it is now (read, create, update).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_anomaly: Option<BTreeMap<String, AnomalySettingsDto>>,
    /// History before this moment is not used to learn the usual range.
    pub anomaly_rebaseline_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub settings: NodeSettingsDto,
    pub position: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

impl SensorDto {
    /// Add the effective anomaly settings, which need the catalogue.
    pub fn with_effective_anomaly(
        mut self,
        catalog: &dyn crate::catalog::SensorCatalog,
        s: &Sensor,
    ) -> Self {
        self.effective_anomaly = Some(
            crate::engine_config::effective_anomaly(catalog, s)
                .iter()
                .map(|(k, a)| (k.0.clone(), a.into()))
                .collect(),
        );
        self
    }
}

impl From<&Sensor> for SensorDto {
    fn from(s: &Sensor) -> Self {
        SensorDto {
            id: s.id.0,
            device_id: s.device_id.0,
            kind: s.kind.clone(),
            name: s.name.clone(),
            params: s.params.clone(),
            template_id: s.template_id.clone(),
            template_version: s.template_version.clone(),
            discovery_key: s.discovery_key.clone(),
            channel_limits: s
                .channel_limits
                .iter()
                .map(|(k, l)| (k.0.clone(), l.into()))
                .collect(),
            channel_anomaly: s
                .channel_anomaly
                .iter()
                .map(|(k, a)| (k.0.clone(), a.into()))
                .collect(),
            effective_anomaly: None,
            anomaly_rebaseline_at: s.anomaly_rebaseline_at,
            enabled: s.enabled,
            settings: (&s.settings).into(),
            position: s.position,
            created_at: s.created_at,
            updated_at: s.updated_at,
            version: s.version,
        }
    }
}

/// An explicit dependency: `dependent` is suppressed while `health_check` is down.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Dependency)]
pub struct DependencyDto {
    pub id: Uuid,
    /// A sensor or a device.
    pub dependent: NodeRefDto,
    pub health_check: Uuid,
    pub created_at: DateTime<Utc>,
}

pub fn dependent_ref(d: Dependent) -> NodeRefDto {
    match d {
        Dependent::Sensor(s) => NodeRefDto {
            kind: NodeKind::Sensor,
            id: s.0,
        },
        Dependent::Device(d) => NodeRefDto {
            kind: NodeKind::Device,
            id: d.0,
        },
    }
}

impl From<&Dependency> for DependencyDto {
    fn from(d: &Dependency) -> Self {
        DependencyDto {
            id: d.id,
            dependent: dependent_ref(d.dependent),
            health_check: d.health_check.0,
            created_at: d.created_at,
        }
    }
}

// Effective settings ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// No node on the path sets it; the built-in default applies.
    Default,
    /// Set on `node`: the node itself, or an ancestor it inherits from.
    Node,
}

/// Where an effective value comes from.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct SourceDto {
    pub from: SourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<NodeRefDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "Servers")]
    pub node_name: Option<String>,
}

macro_rules! sourced {
    ($name:ident, $t:ty) => {
        #[derive(Clone, Debug, Serialize, ToSchema)]
        pub struct $name {
            pub value: $t,
            pub source: SourceDto,
        }
    };
}

sourced!(SourcedU32, u32);
sourced!(SourcedU64, u64);
sourced!(SourcedCredential, Option<Uuid>);
sourced!(SourcedNotify, Vec<NotifyRuleDto>);
sourced!(SourcedPause, PauseDto);
sourced!(SourcedSchedule, Option<Uuid>);
sourced!(SourcedWarden, Option<WardenPolicyDto>);

/// Effective settings of a node, each with its source.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct EffectiveSettingsDto {
    pub interval_secs: SourcedU32,
    /// Milliseconds; always shorter than the interval.
    pub timeout_ms: SourcedU64,
    /// True when the configured timeout was not shorter than the interval and was clamped.
    pub timeout_clamped: bool,
    pub failure_count: SourcedU32,
    pub repeat_interval_secs: SourcedU32,
    pub max_concurrent_polls: SourcedU32,
    /// Seconds a device settles after something it depends on recovers or it restarts. 0 is off.
    pub settle_secs: SourcedU32,
    pub snmp_credential: SourcedCredential,
    pub ssh_credential: SourcedCredential,
    pub windows_credential: SourcedCredential,
    pub radius_credential: SourcedCredential,
    pub vsphere_credential: SourcedCredential,
    /// The `tls_client` credential (client certificate) for the Docker sensor.
    pub tls_client_credential: SourcedCredential,
    pub aws_credential: SourcedCredential,
    /// The `kubernetes` credential (service account token) for the Kubernetes sensors.
    pub kubernetes_credential: SourcedCredential,
    pub notify: SourcedNotify,
    /// The pause in force now, if any.
    pub pause: Option<SourcedPause>,
    /// The generic `secret` credential for web API sensors.
    pub secret_credential: SourcedCredential,
    /// The `login` credential (user name and password) for the mail and FTP sensors.
    pub login_credential: SourcedCredential,
    /// The monitoring schedule in force; `null` means always monitored.
    pub monitoring_schedule: SourcedSchedule,
    /// The Warden policy in force; `null` means no Warden session is created.
    pub warden: SourcedWarden,
}

/// One node on the path from the probe down to a node.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PathItem {
    pub node: NodeRefDto,
    pub name: String,
}

pub struct Names(pub HashMap<ENode, String>);

impl Names {
    fn source(&self, s: Source) -> SourceDto {
        match s {
            Source::Default => SourceDto {
                from: SourceKind::Default,
                node: None,
                node_name: None,
            },
            Source::Node(n) => SourceDto {
                from: SourceKind::Node,
                node: Some(n.into()),
                node_name: self.0.get(&n).cloned(),
            },
        }
    }

    fn sourced<T, U>(&self, s: Sourced<T>, f: impl FnOnce(T) -> U) -> (U, SourceDto) {
        (f(s.value), self.source(s.source))
    }

    pub fn effective(&self, e: EffectiveSettings) -> EffectiveSettingsDto {
        macro_rules! conv {
            ($ty:ident, $field:expr, $f:expr) => {{
                let (value, source) = self.sourced($field, $f);
                $ty { value, source }
            }};
        }
        EffectiveSettingsDto {
            interval_secs: conv!(SourcedU32, e.interval_secs, |v| v),
            timeout_ms: conv!(SourcedU64, e.timeout_ms, |v| v),
            timeout_clamped: e.timeout_clamped,
            failure_count: conv!(SourcedU32, e.failure_count, |v| v),
            repeat_interval_secs: conv!(SourcedU32, e.repeat_interval_secs, |v| v),
            max_concurrent_polls: conv!(SourcedU32, e.max_concurrent_polls, |v| v),
            settle_secs: conv!(SourcedU32, e.settle_secs, |v| v),
            snmp_credential: conv!(SourcedCredential, e.snmp_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            ssh_credential: conv!(SourcedCredential, e.ssh_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            windows_credential: conv!(SourcedCredential, e.windows_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            radius_credential: conv!(SourcedCredential, e.radius_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            vsphere_credential: conv!(SourcedCredential, e.vsphere_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            tls_client_credential: conv!(
                SourcedCredential,
                e.tls_client_credential,
                |v: Option<probeward_model::CredentialId>| v.map(|c| c.0)
            ),
            aws_credential: conv!(SourcedCredential, e.aws_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            kubernetes_credential: conv!(
                SourcedCredential,
                e.kubernetes_credential,
                |v: Option<probeward_model::CredentialId>| v.map(|c| c.0)
            ),
            notify: conv!(SourcedNotify, e.notify, |v: Vec<
                probeward_model::NotifyRule,
            >| v
                .iter()
                .map(NotifyRuleDto::from)
                .collect()),
            pause: e.pause.map(|p| {
                conv!(SourcedPause, p, |v: probeward_model::Pause| PauseDto::from(
                    &v
                ))
            }),
            secret_credential: conv!(SourcedCredential, e.secret_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            login_credential: conv!(SourcedCredential, e.login_credential, |v: Option<
                probeward_model::CredentialId,
            >| v
                .map(|c| c.0)),
            monitoring_schedule: conv!(SourcedSchedule, e.monitoring_schedule, |v: Option<
                probeward_model::ScheduleId,
            >| v
                .map(|s| s.0)),
            warden: conv!(SourcedWarden, e.warden, |v: Option<
                probeward_model::WardenPolicy,
            >| v
                .as_ref()
                .map(WardenPolicyDto::from)),
        }
    }
}

pub fn engine_ref(n: probeward_store::NodeRef) -> ENode {
    match n {
        probeward_store::NodeRef::Probe(i) => ENode::Probe(i),
        probeward_store::NodeRef::Group(i) => ENode::Group(i),
        probeward_store::NodeRef::Device(i) => ENode::Device(i),
        probeward_store::NodeRef::Sensor(i) => ENode::Sensor(i),
    }
}

/// Effective settings and the path of a node, read with the store's `path_to_root`.
pub async fn effective_of(
    state: &AppState,
    node: probeward_store::NodeRef,
    now: Timestamp,
) -> ApiResult<(EffectiveSettingsDto, Vec<PathItem>)> {
    let mut path = state.store.tree().path_to_root(node).await?;
    path.reverse();
    let names = Names(
        path.iter()
            .map(|p| (engine_ref(p.node), p.name.clone()))
            .collect(),
    );
    let pairs: Vec<(ENode, &NodeSettings)> = path
        .iter()
        .map(|p| (engine_ref(p.node), &p.settings))
        .collect();
    let eff = probeward_engine::resolve_settings(&pairs, now);
    let items = path
        .iter()
        .map(|p| PathItem {
            node: p.node.into(),
            name: p.name.clone(),
        })
        .collect();
    Ok((names.effective(eff), items))
}

// The tree ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TreeProbe {
    pub id: Uuid,
    pub name: String,
    pub is_local: bool,
    pub position: i32,
    pub version: i64,
    /// A pause is in force on this node or one of its ancestors.
    pub paused: bool,
    /// Whether a remote probe is reporting; `local` for the probe inside the core.
    pub connection: crate::api::probes::ProbeConnection,
    /// What the caller may do here. Empty for a node shown only as the path to a branch the
    /// caller can see (then only its name is real).
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TreeGroup {
    pub id: Uuid,
    pub parent: ParentDto,
    pub name: String,
    pub position: i32,
    pub version: i64,
    /// A pause is in force on this node or one of its ancestors.
    pub paused: bool,
    /// What the caller may do here; empty for a node shown only as a path (see `TreeProbe`).
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TreeDevice {
    pub id: Uuid,
    pub parent: ParentDto,
    pub name: String,
    pub address: String,
    pub protocol: Option<String>,
    pub master_sensor_id: Option<Uuid>,
    pub position: i32,
    pub version: i64,
    /// A pause is in force on this node or one of its ancestors.
    pub paused: bool,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TreeSensor {
    pub id: Uuid,
    pub device_id: Uuid,
    pub kind: String,
    pub name: String,
    pub enabled: bool,
    pub position: i32,
    pub version: i64,
    /// A pause is in force on this node or one of its ancestors.
    pub paused: bool,
    /// From the runtime's last published status; `null` before the runtime has seen it.
    pub status: Option<SensorStatusDto>,
    pub actions: Vec<Action>,
}

/// The tree as flat lists; parents are referenced by id. Siblings are ordered by `position`,
/// then name. Only what the caller can see is listed, plus the names of the probes and groups
/// on the path to it.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TreeResponse {
    /// Configuration revision; `tree_changed` events carry the revision to compare with.
    pub revision: i64,
    pub probes: Vec<TreeProbe>,
    pub groups: Vec<TreeGroup>,
    pub devices: Vec<TreeDevice>,
    pub sensors: Vec<TreeSensor>,
    pub dependencies: Vec<DependencyDto>,
}

fn paused(s: &NodeSettings, now: Timestamp) -> bool {
    s.pause
        .as_ref()
        .is_some_and(|p| p.until.is_none_or(|u| u > now))
}

/// Which nodes are paused, counting pauses inherited from ancestors.
struct PauseMap {
    probes: HashMap<Uuid, bool>,
    groups: HashMap<Uuid, bool>,
    devices: HashMap<Uuid, bool>,
}

impl PauseMap {
    fn new(tree: &probeward_store::Tree, now: Timestamp) -> Self {
        let probes: HashMap<Uuid, bool> = tree
            .probes
            .iter()
            .map(|p| (p.id.0, paused(&p.settings, now)))
            .collect();
        let by_id: HashMap<Uuid, &Group> = tree.groups.iter().map(|g| (g.id.0, g)).collect();
        let mut groups: HashMap<Uuid, bool> = HashMap::with_capacity(tree.groups.len());
        for g in &tree.groups {
            // Walk up until a known answer, then fill in the chain. The depth is bounded by
            // the number of groups, so a corrupt cycle cannot loop for ever.
            let mut chain = Vec::new();
            let mut cur = Some(g);
            let mut answer = false;
            while let Some(n) = cur {
                if let Some(&known) = groups.get(&n.id.0) {
                    answer = known;
                    break;
                }
                if chain.len() > by_id.len() {
                    break;
                }
                chain.push(n);
                if paused(&n.settings, now) {
                    answer = true;
                    break;
                }
                cur = match n.parent() {
                    ParentRef::Group(p) => by_id.get(&p.0).copied(),
                    ParentRef::Probe(p) => {
                        answer = probes.get(&p.0).copied().unwrap_or(false);
                        None
                    }
                };
            }
            for n in chain {
                groups.insert(n.id.0, answer);
            }
        }
        let devices = tree
            .devices
            .iter()
            .map(|d| {
                let inherited = match d.group_id {
                    Some(g) => groups.get(&g.0).copied().unwrap_or(false),
                    None => probes.get(&d.probe_id.0).copied().unwrap_or(false),
                };
                (d.id.0, inherited || paused(&d.settings, now))
            })
            .collect();
        PauseMap {
            probes,
            groups,
            devices,
        }
    }
}

/// What the caller may do on a node, for the `actions` fields.
pub fn actions_of(az: &Authz, node: Node) -> Vec<Action> {
    az.actions(node).list()
}

/// How a node shows up in the tree for this caller.
enum Shown {
    Full(Vec<Action>),
    /// Only the name, as the path to something visible below it.
    Path,
    No,
}

fn shown(az: &Authz, context: &std::collections::HashSet<Node>, node: Node) -> Shown {
    let acts = az.actions(node);
    if acts.contains(Action::Read) {
        Shown::Full(acts.list())
    } else if context.contains(&node) {
        Shown::Path
    } else {
        Shown::No
    }
}

#[utoipa::path(get, path = "/api/v1/tree", tag = "tree",
    responses((status = 200, description = "Every probe, group, device, sensor and dependency the caller can see, with sensor status", body = TreeResponse)))]
pub async fn get_tree(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<TreeResponse>> {
    let az = ctx.authz()?;
    let context = az.context();
    let tree_repo = state.store.tree();
    let status_repo = state.store.sensor_statuses();
    let probe_repo = state.store.probes();
    let (tree, statuses, remote) =
        tokio::try_join!(tree_repo.load(), status_repo.all(), probe_repo.all())?;
    let now = state.now();
    let pauses = PauseMap::new(&tree, now);
    // The runtime's rows come last and win: the stored ones lag up to a writer flush behind
    // the events a client has already seen.
    let mut status: HashMap<Uuid, SensorStatusDto> = statuses
        .iter()
        .chain(state.control.live_statuses().iter())
        .map(|s| (s.sensor_id.0, SensorStatusDto::from(s)))
        .collect();
    for a in state.control.active_anomalies() {
        if let Some(st) = status.get_mut(&a.sensor.0) {
            st.anomalies.push((&a).into());
        }
    }
    let sensor_visible = |id: probeward_model::SensorId| az.sees(Node::Sensor(id));
    Ok(axum::Json(TreeResponse {
        revision: tree.revision,
        probes: tree
            .probes
            .iter()
            .filter_map(|p| {
                let (actions, full) = match shown(az, &context, Node::Probe(p.id)) {
                    Shown::Full(a) => (a, true),
                    Shown::Path => (vec![], false),
                    Shown::No => return None,
                };
                Some(TreeProbe {
                    id: p.id.0,
                    name: p.name.clone(),
                    is_local: p.is_local,
                    position: p.position,
                    version: p.version,
                    paused: full && pauses.probes.get(&p.id.0).copied().unwrap_or(false),
                    connection: if full {
                        crate::api::probes::connection_of(
                            remote.iter().find(|r| r.probe_id == p.id),
                        )
                    } else {
                        crate::api::probes::ProbeConnection::Hidden
                    },
                    actions,
                })
            })
            .collect(),
        groups: tree
            .groups
            .iter()
            .filter_map(|g| {
                let (actions, full) = match shown(az, &context, Node::Group(g.id)) {
                    Shown::Full(a) => (a, true),
                    Shown::Path => (vec![], false),
                    Shown::No => return None,
                };
                Some(TreeGroup {
                    id: g.id.0,
                    parent: g.parent().into(),
                    name: g.name.clone(),
                    position: g.position,
                    version: g.version,
                    paused: full && pauses.groups.get(&g.id.0).copied().unwrap_or(false),
                    actions,
                })
            })
            .collect(),
        devices: tree
            .devices
            .iter()
            .filter_map(|d| {
                let acts = az.actions(Node::Device(d.id));
                acts.contains(Action::Read).then(|| TreeDevice {
                    id: d.id.0,
                    parent: device_parent(d),
                    name: d.name.clone(),
                    address: d.address.to_string(),
                    protocol: d.protocol.clone(),
                    master_sensor_id: d.master_sensor_id.map(|s| s.0),
                    position: d.position,
                    version: d.version,
                    paused: pauses.devices.get(&d.id.0).copied().unwrap_or(false),
                    actions: acts.list(),
                })
            })
            .collect(),
        sensors: tree
            .sensors
            .iter()
            .filter_map(|s| {
                let acts = az.actions(Node::Sensor(s.id));
                if !acts.contains(Action::Read) {
                    return None;
                }
                Some(TreeSensor {
                    id: s.id.0,
                    device_id: s.device_id.0,
                    kind: s.kind.clone(),
                    name: s.name.clone(),
                    enabled: s.enabled,
                    position: s.position,
                    version: s.version,
                    paused: paused(&s.settings, now)
                        || pauses.devices.get(&s.device_id.0).copied().unwrap_or(false),
                    status: status.remove(&s.id.0),
                    actions: acts.list(),
                })
            })
            .collect(),
        // A dependency on a health check the caller cannot see is left out here; the node's
        // detail page says it exists without naming it.
        dependencies: tree
            .dependencies
            .iter()
            .filter(|d| {
                sensor_visible(d.health_check)
                    && match d.dependent {
                        Dependent::Sensor(s) => sensor_visible(s),
                        Dependent::Device(dev) => az.sees(Node::Device(dev)),
                    }
            })
            .map(DependencyDto::from)
            .collect(),
    }))
}
