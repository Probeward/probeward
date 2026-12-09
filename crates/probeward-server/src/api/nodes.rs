//! Probes, groups, devices and sensors: read one with its effective settings, create, update,
//! move, patch settings, pause and resume, delete with a preview, dependencies and the master
//! check.
//!
//! Dependency and master-check changes are validated against the whole configuration before
//! they are committed: the change runs in a transaction that first locks the configuration
//! revision row (which every tree write updates through a trigger, so concurrent tree writes
//! wait), applies the change to a freshly loaded tree in memory, builds the engine
//! configuration and runs the engine's validation. A cycle answers 422 naming the sensors on
//! it, and nothing is written.

use crate::api::probes::ProbePlatform;
use crate::api::tree::{
    DependencyDto, DeviceDto, EffectiveSettingsDto, GroupDto, PathItem, ProbeDto, SensorDto,
    effective_of,
};
use crate::api::{publish_tree_changed, with_current_version};
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Authz, Node};
use crate::catalog::resolve_channel_names;
use crate::dto::{
    AnomalySettingsDto, LimitsDto, NodeKind, NodeRefDto, NodeSettingsDto, ParentDto, PauseDto,
    SensorStatusDto, WindowsTransportDto,
};
use crate::engine_config::{build_engine_config, derived_spec};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use probeward_engine::{ConfigError, validate_config};
use probeward_model::{
    ChannelKey, DeviceId, GroupId, Limits, NodeSettings, Pause, ProbeId, SensorId, WindowsTransport,
};
use probeward_store::{
    Dependent, DeviceUpdate, GroupUpdate, NewDevice, NewGroup, NewSensor, NewTimelineEntry,
    NodeRef, ParentRef, ProbeUpdate, SensorUpdate, TimelineKind, Tree,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;
use utoipa::ToSchema;
use uuid::Uuid;

// Access -----------------------------------------------------------------------------------------

fn parent_node(p: ParentRef) -> Node {
    match p {
        ParentRef::Probe(id) => Node::Probe(id),
        ParentRef::Group(id) => Node::Group(id),
    }
}

/// Credential fields of node settings are set by root administrators only: they decide where
/// a credential may go (see "Credentials stay on their targets" in `docs/access-control.md`).
/// The Warden policy is too, because it decides what may be done to the hosts below.
fn check_credential_fields(
    az: &Authz,
    before: &NodeSettings,
    after: &NodeSettings,
) -> ApiResult<()> {
    let same = before.snmp_credential == after.snmp_credential
        && before.ssh_credential == after.ssh_credential
        && before.windows_credential == after.windows_credential
        && before.radius_credential == after.radius_credential
        && before.vsphere_credential == after.vsphere_credential
        && before.tls_client_credential == after.tls_client_credential
        && before.aws_credential == after.aws_credential
        && before.kubernetes_credential == after.kubernetes_credential
        && before.login_credential == after.login_credential
        && before.secret_credential == after.secret_credential;
    if az.global(Action::Administer) {
        return Ok(());
    }
    if !same {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "credentials_admin_only",
            "only administrators set the credentials of a node",
        ));
    }
    if before.warden != after.warden {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "warden_admin_only",
            "only administrators set the Warden policy of a node",
        ));
    }
    Ok(())
}

/// Put a device under `parent` in an in-memory tree.
fn place_device(tree: &mut Tree, d: DeviceId, parent: ParentRef) {
    let probe = probe_of_parent(tree, parent);
    if let Some(dev) = tree.devices.iter_mut().find(|x| x.id == d) {
        match parent {
            ParentRef::Probe(p) => {
                dev.probe_id = p;
                dev.group_id = None;
            }
            ParentRef::Group(g) => {
                dev.group_id = Some(g);
                if let Some(p) = probe {
                    dev.probe_id = p;
                }
            }
        }
    }
}

fn probe_of_parent(tree: &Tree, parent: ParentRef) -> Option<ProbeId> {
    match parent {
        ParentRef::Probe(p) => Some(p),
        ParentRef::Group(g) => tree.groups.iter().find(|x| x.id == g).map(|x| x.probe_id),
    }
}

/// The devices anywhere below group `g`.
fn devices_below(tree: &Tree, g: GroupId) -> Vec<DeviceId> {
    let mut groups = vec![g];
    let mut i = 0;
    while i < groups.len() && i <= tree.groups.len() {
        let cur = groups[i];
        groups.extend(
            tree.groups
                .iter()
                .filter(|x| x.parent_group_id == Some(cur))
                .map(|x| x.id),
        );
        i += 1;
    }
    tree.devices
        .iter()
        .filter(|d| d.group_id.is_some_and(|x| groups.contains(&x)))
        .map(|d| d.id)
        .collect()
}

/// A dependency's health check as the caller may see it.
fn shown_dependency(az: &Authz, mut d: EffectiveDependency) -> EffectiveDependency {
    if !az.sees(Node::Sensor(SensorId(d.health_check))) {
        d.health_check = Uuid::nil();
        d.health_check_name = HIDDEN_HEALTH_CHECK.into();
        d.health_check_visible = false;
    }
    d
}

/// The name shown for a health check outside the caller's scope.
pub const HIDDEN_HEALTH_CHECK: &str = "a device you cannot see";

// Validation -------------------------------------------------------------------------------------

pub const MAX_NAME: usize = 200;

pub fn check_name(field: &str, name: &str) -> Result<String, FieldError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > MAX_NAME {
        Err(FieldError::new(
            field,
            format!("must be 1 to {MAX_NAME} characters"),
        ))
    } else {
        Ok(n.to_owned())
    }
}

fn range(errors: &mut Vec<FieldError>, field: &str, v: Option<u32>, min: u32, max: u32) {
    if let Some(v) = v
        && !(min..=max).contains(&v)
    {
        errors.push(FieldError::new(
            format!("settings.{field}"),
            format!("must be between {min} and {max}"),
        ));
    }
}

/// What the references in node settings point at. The API answers from the database, the
/// configuration import from its own resolved tables; the rules below are the same.
pub(crate) trait SettingsRefs {
    /// The kind of the credential, or `None` when there is no such credential.
    fn credential_kind(&self, id: probeward_model::CredentialId) -> Option<String>;
    fn destination_exists(&self, id: probeward_model::DestinationId) -> bool;
    fn schedule_exists(&self, id: probeward_model::ScheduleId) -> bool;
    fn playbook_exists(&self, id: probeward_model::PlaybookId) -> bool;
}

/// Check the values of node settings and the references they hold.
pub(crate) fn settings_errors(s: &NodeSettings, refs: &dyn SettingsRefs) -> Vec<FieldError> {
    let mut e = Vec::new();
    range(&mut e, "interval_secs", s.interval_secs, 1, 86_400);
    range(&mut e, "timeout_secs", s.timeout_secs, 1, 3_600);
    range(&mut e, "failure_count", s.failure_count, 1, 100);
    range(
        &mut e,
        "repeat_interval_secs",
        s.repeat_interval_secs,
        0,
        7 * 86_400,
    );
    range(
        &mut e,
        "max_concurrent_polls",
        s.max_concurrent_polls,
        1,
        64,
    );
    range(
        &mut e,
        "settle_secs",
        s.settle_secs,
        0,
        NodeSettings::MAX_SETTLE_SECS,
    );
    range(
        &mut e,
        "warden.start_delay_secs",
        s.warden.as_ref().map(|w| w.start_delay_secs),
        0,
        probeward_model::WardenPolicy::MAX_START_DELAY_SECS,
    );
    for (field, id, prefix) in [
        ("snmp_credential", s.snmp_credential, "snmp_"),
        ("ssh_credential", s.ssh_credential, "ssh_"),
        ("windows_credential", s.windows_credential, "windows"),
        ("radius_credential", s.radius_credential, "radius"),
        ("vsphere_credential", s.vsphere_credential, "vsphere"),
        (
            "tls_client_credential",
            s.tls_client_credential,
            "tls_client",
        ),
        ("aws_credential", s.aws_credential, "aws"),
        (
            "kubernetes_credential",
            s.kubernetes_credential,
            "kubernetes",
        ),
        ("secret_credential", s.secret_credential, "secret"),
        ("login_credential", s.login_credential, "login"),
    ] {
        if let Some(id) = id {
            match refs.credential_kind(id) {
                Some(kind) if kind.starts_with(prefix) => {}
                Some(kind) => e.push(FieldError::new(
                    format!("settings.{field}"),
                    format!("refers to a {kind} credential"),
                )),
                None => e.push(FieldError::new(
                    format!("settings.{field}"),
                    "refers to a credential that does not exist",
                )),
            }
        }
    }
    if let Some(rules) = &s.notify {
        for (i, r) in rules.iter().enumerate() {
            if !refs.destination_exists(r.destination) {
                e.push(FieldError::new(
                    format!("settings.notify[{i}].destination"),
                    "refers to a destination that does not exist",
                ));
            }
            if let Some(id) = r.schedule
                && !refs.schedule_exists(id)
            {
                e.push(FieldError::new(
                    format!("settings.notify[{i}].schedule"),
                    "refers to a schedule that does not exist",
                ));
            }
        }
    }
    if let Some(id) = s.monitoring_schedule.and_then(|c| c.schedule())
        && !refs.schedule_exists(id)
    {
        e.push(FieldError::new(
            "settings.monitoring_schedule",
            "refers to a schedule that does not exist",
        ));
    }
    if let Some(id) = s.warden.as_ref().and_then(|w| w.playbook)
        && !refs.playbook_exists(id)
    {
        e.push(FieldError::new(
            "settings.warden.playbook",
            "refers to a playbook that does not exist",
        ));
    }
    if let Some(p) = &s.pause
        && p.reason.as_ref().is_some_and(|r| r.chars().count() > 500)
    {
        e.push(FieldError::new(
            "settings.pause.reason",
            "must be at most 500 characters",
        ));
    }
    e
}

/// Answers `SettingsRefs` from lookups made up front, because the check itself is not async.
struct Prefetched {
    credentials: std::collections::HashMap<probeward_model::CredentialId, Option<String>>,
    destinations: std::collections::HashSet<probeward_model::DestinationId>,
    schedules: std::collections::HashSet<probeward_model::ScheduleId>,
    playbooks: std::collections::HashSet<probeward_model::PlaybookId>,
}

impl SettingsRefs for Prefetched {
    fn credential_kind(&self, id: probeward_model::CredentialId) -> Option<String> {
        self.credentials.get(&id).cloned().flatten()
    }
    fn destination_exists(&self, id: probeward_model::DestinationId) -> bool {
        self.destinations.contains(&id)
    }
    fn schedule_exists(&self, id: probeward_model::ScheduleId) -> bool {
        self.schedules.contains(&id)
    }
    fn playbook_exists(&self, id: probeward_model::PlaybookId) -> bool {
        self.playbooks.contains(&id)
    }
}

/// Check values and references of node settings.
pub async fn check_settings(state: &AppState, s: &NodeSettings) -> ApiResult<()> {
    let mut refs = Prefetched {
        credentials: Default::default(),
        destinations: Default::default(),
        schedules: Default::default(),
        playbooks: Default::default(),
    };
    if let Some(id) = s.warden.as_ref().and_then(|w| w.playbook)
        && state.store.playbooks().find(id).await?.is_some()
    {
        refs.playbooks.insert(id);
    }
    for id in [
        s.snmp_credential,
        s.ssh_credential,
        s.windows_credential,
        s.radius_credential,
        s.vsphere_credential,
        s.tls_client_credential,
        s.aws_credential,
        s.kubernetes_credential,
        s.secret_credential,
        s.login_credential,
    ]
    .into_iter()
    .flatten()
    {
        match state.vault.meta(id).await {
            Ok(m) => {
                refs.credentials.insert(id, Some(m.kind));
            }
            Err(probeward_store::Error::NotFound { .. }) => {
                refs.credentials.insert(id, None);
            }
            Err(other) => return Err(other.into()),
        }
    }
    let mut schedules: Vec<probeward_model::ScheduleId> = s
        .monitoring_schedule
        .and_then(|c| c.schedule())
        .into_iter()
        .collect();
    for r in s.notify.iter().flatten() {
        match state.store.destinations().get(r.destination).await {
            Ok(_) => {
                refs.destinations.insert(r.destination);
            }
            Err(probeward_store::Error::NotFound { .. }) => {}
            Err(other) => return Err(other.into()),
        }
        schedules.extend(r.schedule);
    }
    for id in schedules {
        match state.store.schedules().get(id).await {
            Ok(_) => {
                refs.schedules.insert(id);
            }
            Err(probeward_store::Error::NotFound { .. }) => {}
            Err(other) => return Err(other.into()),
        }
    }
    let e = settings_errors(s, &refs);
    if e.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(e))
    }
}

pub(crate) fn check_limits(prefix: &str, limits: &BTreeMap<String, LimitsDto>) -> Vec<FieldError> {
    let mut e = Vec::new();
    for (k, l) in limits {
        if k.trim().is_empty() {
            e.push(FieldError::new(prefix, "channel keys must not be empty"));
        }
        let ordered = [l.error_min, l.warn_min, l.warn_max, l.error_max];
        let present: Vec<f64> = ordered.iter().flatten().copied().collect();
        if present.iter().any(|v| !v.is_finite()) {
            e.push(FieldError::new(
                format!("{prefix}.{k}"),
                "limits must be finite numbers",
            ));
        } else if present.windows(2).any(|w| w[0] > w[1]) {
            e.push(FieldError::new(
                format!("{prefix}.{k}"),
                "limits must satisfy error_min <= warn_min <= warn_max <= error_max",
            ));
        }
    }
    e
}

/// Anomaly settings are checked as limits are: empty channel keys, then each channel's own
/// settings, named by channel.
pub(crate) fn check_anomaly(
    prefix: &str,
    settings: &BTreeMap<String, AnomalySettingsDto>,
) -> Vec<FieldError> {
    let mut e = Vec::new();
    for (k, a) in settings {
        if k.trim().is_empty() {
            e.push(FieldError::new(prefix, "channel keys must not be empty"));
        }
        if let Err(m) = probeward_model::AnomalySettings::from(a).validate() {
            e.push(FieldError::new(format!("{prefix}.{k}"), m));
        }
    }
    e
}

pub(crate) fn to_anomaly(
    m: &BTreeMap<String, AnomalySettingsDto>,
) -> BTreeMap<ChannelKey, probeward_model::AnomalySettings> {
    m.iter()
        .map(|(k, a)| (ChannelKey::new(k.clone()), a.into()))
        .collect()
}

pub(crate) fn to_limits(m: &BTreeMap<String, LimitsDto>) -> BTreeMap<ChannelKey, Limits> {
    m.iter()
        .map(|(k, l)| (ChannelKey::new(k.clone()), Limits::from(l)))
        .collect()
}

fn parse_address(field: &str, s: &str) -> Result<IpAddr, FieldError> {
    s.trim()
        .parse()
        .map_err(|_| FieldError::new(field, "must be an IPv4 or IPv6 address"))
}

/// A device host name as entered: blank means none. Anything else must be a plain DNS name,
/// because sensors put it into URLs and protocol targets, and it must not be able to send a
/// credential anywhere but the stored address the reach rules check.
pub fn parse_hostname(field: &str, s: Option<&str>) -> Result<Option<String>, FieldError> {
    let Some(h) = s.map(str::trim).filter(|h| !h.is_empty()) else {
        return Ok(None);
    };
    probeward_model::check_hostname(h)
        .map(|()| Some(h.to_owned()))
        .map_err(|why| FieldError::new(field, why))
}

fn fail(errors: Vec<FieldError>) -> ApiResult<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(errors))
    }
}

/// The current version of a node, for a 409 answer.
pub async fn current_version(state: &AppState, node: NodeRef) -> Option<i64> {
    let (table, id) = match node {
        NodeRef::Probe(i) => ("probes", i.0),
        NodeRef::Group(i) => ("groups", i.0),
        NodeRef::Device(i) => ("devices", i.0),
        NodeRef::Sensor(i) => ("sensors", i.0),
    };
    sqlx::query_scalar(&format!("SELECT version FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_optional(state.store.pool())
        .await
        .ok()
        .flatten()
}

async fn conflict(state: &AppState, node: NodeRef, e: probeward_store::Error) -> ApiError {
    if matches!(e, probeward_store::Error::VersionConflict { .. }) {
        let v = current_version(state, node).await;
        with_current_version(e, v)
    } else {
        e.into()
    }
}

async fn node_image(state: &AppState, node: NodeRef) -> ApiResult<Value> {
    let t = state.store.tree();
    Ok(match node {
        NodeRef::Probe(i) => serde_json::to_value(ProbeDto::from(&t.probe(i).await?)),
        NodeRef::Group(i) => serde_json::to_value(GroupDto::from(&t.group(i).await?)),
        NodeRef::Device(i) => serde_json::to_value(DeviceDto::from(&t.device(i).await?)),
        NodeRef::Sensor(i) => serde_json::to_value(SensorDto::from(&t.sensor(i).await?)),
    }
    .unwrap_or_default())
}

fn kind_path(kind: NodeKind) -> &'static str {
    kind.as_str()
}

// Details ----------------------------------------------------------------------------------------

/// A dependency as it applies to a sensor or device, including the automatic master check.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct EffectiveDependency {
    /// The dependency's id; `null` for the automatic master-check dependency.
    pub id: Option<Uuid>,
    /// `master_check`, `device` (set on the device) or `sensor` (set on the sensor).
    #[schema(example = "master_check")]
    pub kind: String,
    /// The nil id when `health_check_visible` is false.
    pub health_check: Uuid,
    pub health_check_name: String,
    /// False when the health check is outside what the caller can see: then neither its id
    /// nor its name is given.
    pub health_check_visible: bool,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ProbeDetail {
    /// What the caller may do on this node.
    pub actions: Vec<Action>,
    pub probe: ProbeDto,
    pub effective: EffectiveSettingsDto,
    /// From the probe down to this node.
    pub path: Vec<PathItem>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct GroupDetail {
    pub actions: Vec<Action>,
    pub group: GroupDto,
    pub effective: EffectiveSettingsDto,
    pub path: Vec<PathItem>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct DeviceDetail {
    pub actions: Vec<Action>,
    pub device: DeviceDto,
    pub effective: EffectiveSettingsDto,
    pub path: Vec<PathItem>,
    /// The master check and the dependencies set on the device.
    pub dependencies: Vec<EffectiveDependency>,
}

/// One channel of a sensor with its limits.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ChannelDetail {
    pub key: String,
    pub name: String,
    pub unit: String,
    /// From the sensor kind.
    pub default_limits: Option<LimitsDto>,
    /// Set on this sensor; replaces the default for this channel.
    pub override_limits: Option<LimitsDto>,
    /// What the engine evaluates.
    pub effective_limits: Option<LimitsDto>,
    /// The last value from the sensor's status, if any.
    pub last_value: Option<f64>,
    /// Labels for the values of a channel that reports a state: the template's, or the ones the
    /// sensor's parameters declare.
    pub value_map: Vec<crate::catalog::ValueLabel>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct SensorDetail {
    pub actions: Vec<Action>,
    pub sensor: SensorDto,
    pub effective: EffectiveSettingsDto,
    pub path: Vec<PathItem>,
    /// Every dependency that applies: master check, the device's, the sensor's own.
    pub dependencies: Vec<EffectiveDependency>,
    pub channels: Vec<ChannelDetail>,
    pub status: Option<SensorStatusDto>,
}

async fn dependency_rows(
    state: &AppState,
    sensor: Option<SensorId>,
    device: DeviceId,
) -> ApiResult<Vec<(Uuid, Option<Uuid>, Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.dependent_sensor_id, d.health_check_sensor_id, s.name
         FROM dependencies d JOIN sensors s ON s.id = d.health_check_sensor_id
         WHERE d.dependent_sensor_id = $1 OR d.dependent_device_id = $2
         ORDER BY d.created_at, d.id",
    )
    .bind(sensor.map(|s| s.0))
    .bind(device.0)
    .fetch_all(state.store.pool())
    .await?)
}

async fn effective_dependencies(
    state: &AppState,
    sensor: Option<SensorId>,
    device: &probeward_store::Device,
) -> ApiResult<Vec<EffectiveDependency>> {
    let mut out = Vec::new();
    if let Some(m) = device.master_sensor_id
        && Some(m) != sensor
    {
        let name = state.store.tree().sensor(m).await?.name;
        out.push(EffectiveDependency {
            id: None,
            kind: "master_check".into(),
            health_check: m.0,
            health_check_name: name,
            health_check_visible: true,
        });
    }
    let rows = dependency_rows(state, sensor, device.id).await?;
    for (id, _, check, name) in rows.iter().filter(|r| r.1.is_none()) {
        if Some(SensorId(*check)) == sensor {
            continue;
        }
        out.push(EffectiveDependency {
            id: Some(*id),
            kind: "device".into(),
            health_check: *check,
            health_check_name: name.clone(),
            health_check_visible: true,
        });
    }
    for (id, _, check, name) in rows.iter().filter(|r| r.1.is_some()) {
        out.push(EffectiveDependency {
            id: Some(*id),
            kind: "sensor".into(),
            health_check: *check,
            health_check_name: name.clone(),
            health_check_visible: true,
        });
    }
    Ok(out)
}

#[utoipa::path(get, path = "/api/v1/probes/{id}", tag = "tree",
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 200, body = ProbeDetail), (status = 404, body = ErrorBody)))]
pub async fn get_probe(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<ProbeDetail>> {
    let p = state.store.tree().probe(ProbeId(id)).await?;
    let (effective, path) = effective_of(&state, NodeRef::Probe(p.id), state.now()).await?;
    Ok(axum::Json(ProbeDetail {
        actions: ctx.authz()?.actions(Node::Probe(p.id)).list(),
        probe: (&p).into(),
        effective,
        path,
    }))
}

#[utoipa::path(get, path = "/api/v1/groups/{id}", tag = "tree",
    params(("id" = Uuid, Path, description = "Group id")),
    responses((status = 200, body = GroupDetail), (status = 404, body = ErrorBody)))]
pub async fn get_group(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<GroupDetail>> {
    let g = state.store.tree().group(GroupId(id)).await?;
    let (effective, path) = effective_of(&state, NodeRef::Group(g.id), state.now()).await?;
    Ok(axum::Json(GroupDetail {
        actions: ctx.authz()?.actions(Node::Group(g.id)).list(),
        group: (&g).into(),
        effective,
        path,
    }))
}

#[utoipa::path(get, path = "/api/v1/devices/{id}", tag = "tree",
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = DeviceDetail), (status = 404, body = ErrorBody)))]
pub async fn get_device(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<DeviceDetail>> {
    let az = ctx.authz()?;
    let d = state.store.tree().device(DeviceId(id)).await?;
    let (effective, path) = effective_of(&state, NodeRef::Device(d.id), state.now()).await?;
    let dependencies = effective_dependencies(&state, None, &d)
        .await?
        .into_iter()
        .map(|x| shown_dependency(az, x))
        .collect();
    Ok(axum::Json(DeviceDetail {
        actions: az.actions(Node::Device(d.id)).list(),
        device: (&d).into(),
        effective,
        path,
        dependencies,
    }))
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}", tag = "tree",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = SensorDetail), (status = 404, body = ErrorBody)))]
pub async fn get_sensor(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<SensorDetail>> {
    let az = ctx.authz()?;
    let s = state.store.tree().sensor(SensorId(id)).await?;
    let d = state.store.tree().device(s.device_id).await?;
    let (effective, path) = effective_of(&state, NodeRef::Sensor(s.id), state.now()).await?;
    let dependencies = effective_dependencies(&state, Some(s.id), &d)
        .await?
        .into_iter()
        .map(|x| shown_dependency(az, x))
        .collect();
    let status = match state.control.live_status(s.id) {
        Some(live) => Some(live),
        None => state.store.sensor_statuses().get(s.id).await?,
    };
    let last = |key: &str| {
        status
            .as_ref()
            .and_then(|st| st.last_values.iter().find(|v| v.key.0 == key))
            .and_then(|v| v.value)
    };
    let mut channels: Vec<ChannelDetail> = Vec::new();
    let kind = state.catalog.kind(&s.kind);
    // Names and units: the parameters, the template, then what polls reported (see
    // `resolve_channel_names`), so a script, plugin, push or custom sensor shows its own
    // channels by name.
    let declared = state.catalog.declared_channels(&s.kind, &s.params);
    let reported = state.store.sensor_channels().for_sensor(s.id).await?;
    for c in resolve_channel_names(kind.as_ref(), &declared, &reported) {
        let default_limits = kind
            .as_ref()
            .and_then(|k| k.channel(&c.key))
            .and_then(|m| m.default_limits);
        let over = s
            .channel_limits
            .get(&ChannelKey::new(c.key.clone()))
            .map(LimitsDto::from);
        channels.push(ChannelDetail {
            last_value: last(&c.key),
            value_map: c.value_map,
            key: c.key,
            name: c.name,
            unit: c.unit,
            default_limits,
            override_limits: over,
            effective_limits: over.or(default_limits),
        });
    }
    for (k, l) in &s.channel_limits {
        if !channels.iter().any(|c| c.key == k.0) {
            channels.push(ChannelDetail {
                key: k.0.clone(),
                name: k.0.clone(),
                unit: String::new(),
                default_limits: None,
                override_limits: Some(l.into()),
                effective_limits: Some(l.into()),
                last_value: last(&k.0),
                value_map: Vec::new(),
            });
        }
    }
    // A sender decides the channels of a push sensor: those it has reported are listed so
    // that limits can be set on them by key.
    if let Some(st) = &status {
        for v in &st.last_values {
            if !channels.iter().any(|c| c.key == v.key.0) {
                channels.push(ChannelDetail {
                    key: v.key.0.clone(),
                    name: v.key.0.clone(),
                    unit: String::new(),
                    default_limits: None,
                    override_limits: None,
                    effective_limits: None,
                    last_value: v.value,
                    value_map: Vec::new(),
                });
            }
        }
    }
    Ok(axum::Json(SensorDetail {
        actions: az.actions(Node::Sensor(s.id)).list(),
        sensor: SensorDto::from(&s).with_effective_anomaly(state.catalog.as_ref(), &s),
        effective,
        path,
        dependencies,
        channels,
        status: status.as_ref().map(|st| SensorStatusDto {
            anomalies: crate::dto::anomalies_of(&state.control.active_anomalies(), s.id),
            ..SensorStatusDto::from(st)
        }),
    }))
}

// Probes -----------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProbe {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub position: Option<i32>,
}

#[utoipa::path(patch, path = "/api/v1/probes/{id}", tag = "tree", request_body = UpdateProbe,
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 200, body = ProbeDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_probe(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateProbe>,
) -> ApiResult<axum::Json<ProbeDto>> {
    let id = ProbeId(id);
    let before = state.store.tree().probe(id).await?;
    let name = match &body.name {
        Some(n) => check_name("name", n).map_err(|f| ApiError::validation(vec![f]))?,
        None => before.name.clone(),
    };
    let u = ProbeUpdate {
        name,
        settings: before.settings.clone(),
        position: body.position.unwrap_or(before.position),
    };
    let after = match state.store.tree().update_probe(id, body.version, &u).await {
        Ok(p) => p,
        Err(e) => return Err(conflict(&state, NodeRef::Probe(id), e).await),
    };
    Audit::new(&state, &ctx, "probe.update", "probe", Some(id.to_string()))
        .before(ProbeDto::from(&before))
        .after(ProbeDto::from(&after))
        .write(&state, &ctx)
        .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json((&after).into()))
}

// Groups -----------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGroup {
    pub parent: ParentDto,
    #[schema(example = "Servers")]
    pub name: String,
    #[serde(default)]
    pub position: Option<i32>,
    #[serde(default)]
    pub settings: Option<NodeSettingsDto>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroup {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub position: Option<i32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveNode {
    pub version: i64,
    /// The new parent: a probe or a group.
    pub parent: ParentDto,
}

#[utoipa::path(post, path = "/api/v1/groups", tag = "tree", request_body = CreateGroup,
    responses((status = 201, body = GroupDto), (status = 400, body = ErrorBody), (status = 404, description = "Parent not found", body = ErrorBody)))]
pub async fn create_group(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateGroup>,
) -> ApiResult<(StatusCode, axum::Json<GroupDto>)> {
    let az = ctx.authz()?;
    let parent: ParentRef = body.parent.into();
    az.require(Action::Configure, parent_node(parent))?;
    let name = check_name("name", &body.name).map_err(|f| ApiError::validation(vec![f]))?;
    let settings: NodeSettings = body.settings.as_ref().map(Into::into).unwrap_or_default();
    check_credential_fields(az, &NodeSettings::default(), &settings)?;
    check_settings(&state, &settings).await?;
    let mut g = NewGroup::new(parent, name);
    g.settings = settings;
    g.position = body.position.unwrap_or(0);
    let created = state.store.tree().create_group(&g).await?;
    Audit::new(
        &state,
        &ctx,
        "group.create",
        "group",
        Some(created.id.to_string()),
    )
    .after(GroupDto::from(&created))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok((StatusCode::CREATED, axum::Json((&created).into())))
}

#[utoipa::path(patch, path = "/api/v1/groups/{id}", tag = "tree", request_body = UpdateGroup,
    params(("id" = Uuid, Path, description = "Group id")),
    responses((status = 200, body = GroupDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_group(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateGroup>,
) -> ApiResult<axum::Json<GroupDto>> {
    let id = GroupId(id);
    let before = state.store.tree().group(id).await?;
    let name = match &body.name {
        Some(n) => check_name("name", n).map_err(|f| ApiError::validation(vec![f]))?,
        None => before.name.clone(),
    };
    let u = GroupUpdate {
        name,
        settings: before.settings.clone(),
        position: body.position.unwrap_or(before.position),
    };
    let after = match state.store.tree().update_group(id, body.version, &u).await {
        Ok(g) => g,
        Err(e) => return Err(conflict(&state, NodeRef::Group(id), e).await),
    };
    Audit::new(&state, &ctx, "group.update", "group", Some(id.to_string()))
        .before(GroupDto::from(&before))
        .after(GroupDto::from(&after))
        .write(&state, &ctx)
        .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json((&after).into()))
}

#[utoipa::path(post, path = "/api/v1/groups/{id}/move", tag = "tree", request_body = MoveNode,
    params(("id" = Uuid, Path, description = "Group id")),
    responses((status = 200, body = GroupDto), (status = 400, description = "The group would end up inside itself", body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn move_group(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<MoveNode>,
) -> ApiResult<axum::Json<GroupDto>> {
    let id = GroupId(id);
    let az = ctx.authz()?;
    let parent: ParentRef = body.parent.into();
    az.require(Action::Configure, parent_node(parent))?;
    let before = state.store.tree().group(id).await?;
    if !az.global(Action::Administer) {
        let mut tree = state.store.tree().load().await?;
        let probe = probe_of_parent(&tree, parent);
        if let Some(g) = tree.groups.iter_mut().find(|g| g.id == id) {
            g.parent_group_id = match parent {
                ParentRef::Group(p) => Some(p),
                ParentRef::Probe(_) => None,
            };
            if let Some(p) = probe {
                g.probe_id = p;
            }
        }
        let moved = devices_below(&tree, id);
        crate::authz::reach::check_devices(&state, az, &tree, &moved).await?;
    }
    let _change = crate::api::access_change(&state).await;
    let after = match state
        .store
        .tree()
        .move_group(id, body.version, parent)
        .await
    {
        Ok(g) => g,
        Err(e) => return Err(conflict(&state, NodeRef::Group(id), e).await),
    };
    Audit::new(&state, &ctx, "group.move", "group", Some(id.to_string()))
        .before(GroupDto::from(&before))
        .after(GroupDto::from(&after))
        .write(&state, &ctx)
        .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json((&after).into()))
}

// Devices ----------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDevice {
    pub parent: ParentDto,
    #[schema(example = "core-switch-1")]
    pub name: String,
    #[schema(example = "192.0.2.10")]
    pub address: String,
    #[serde(default)]
    pub hostname: Option<String>,
    /// `winrm` when left out. `wmi` is refused under a probe that does not run on Windows.
    #[serde(default)]
    pub windows_transport: Option<WindowsTransportDto>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub position: Option<i32>,
    #[serde(default)]
    pub settings: Option<NodeSettingsDto>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDevice {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<String>)]
    pub hostname: Option<Option<String>>,
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<String>)]
    pub protocol: Option<Option<String>>,
    /// `wmi` is refused under a probe that does not run on Windows.
    #[serde(default)]
    pub windows_transport: Option<WindowsTransportDto>,
    #[serde(default)]
    pub position: Option<i32>,
}

/// Native WMI is refused for a device whose probe is known not to run on Windows. A probe
/// that has never connected has no known platform yet, so it is allowed there; its polls say
/// what is wrong if the probe turns out not to be on Windows.
pub(crate) async fn check_transport(
    state: &AppState,
    probe: ProbeId,
    transport: WindowsTransport,
) -> ApiResult<()> {
    if transport != WindowsTransport::Wmi {
        return Ok(());
    }
    let (platform, name) = probe_platform(state, probe).await?;
    match platform {
        ProbePlatform::Windows | ProbePlatform::Unknown => Ok(()),
        ProbePlatform::Linux => Err(ApiError::validation(vec![FieldError::new(
            "windows_transport",
            format!(
                "native WMI needs a probe that runs on Windows, and {name} runs on Linux; choose \
                 WinRM, or put the device under a Windows probe"
            ),
        )])),
    }
}

/// What a probe runs on, as far as the core knows, and its name.
pub(crate) async fn probe_platform(
    state: &AppState,
    probe: ProbeId,
) -> ApiResult<(ProbePlatform, String)> {
    let p = state.store.tree().probe(probe).await?;
    let remote = if p.is_local {
        None
    } else {
        state.store.probes().get(probe).await?
    };
    let platform = crate::api::probes::platform_of(
        p.is_local,
        remote.as_ref().and_then(|r| r.status.target.as_deref()),
    );
    Ok((platform, p.name))
}

/// The probe a new or moved node ends up under.
async fn probe_of_parent_row(state: &AppState, parent: ParentRef) -> ApiResult<ProbeId> {
    Ok(match parent {
        ParentRef::Probe(p) => p,
        ParentRef::Group(g) => state.store.tree().group(g).await?.probe_id,
    })
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetMasterCheck {
    pub version: i64,
    /// One of the device's sensors, or `null` to have none.
    pub sensor_id: Option<Uuid>,
}

#[utoipa::path(post, path = "/api/v1/devices", tag = "tree", request_body = CreateDevice,
    responses((status = 201, body = DeviceDto), (status = 400, body = ErrorBody), (status = 404, description = "Parent not found", body = ErrorBody)))]
pub async fn create_device(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateDevice>,
) -> ApiResult<(StatusCode, axum::Json<DeviceDto>)> {
    let mut errors = Vec::new();
    let name = check_name("name", &body.name)
        .map_err(|f| errors.push(f))
        .ok();
    let address = parse_address("address", &body.address)
        .map_err(|f| errors.push(f))
        .ok();
    let hostname = parse_hostname("hostname", body.hostname.as_deref())
        .map_err(|f| errors.push(f))
        .ok();
    let (Some(name), Some(address), Some(hostname)) = (name, address, hostname) else {
        return Err(ApiError::validation(errors));
    };
    let az = ctx.authz()?;
    let parent: ParentRef = body.parent.into();
    az.require(Action::Configure, parent_node(parent))?;
    let settings: NodeSettings = body.settings.as_ref().map(Into::into).unwrap_or_default();
    check_credential_fields(az, &NodeSettings::default(), &settings)?;
    check_settings(&state, &settings).await?;
    let mut d = NewDevice::new(parent, name, address);
    if let Some(t) = body.windows_transport {
        d.windows_transport = t.into();
        let probe = probe_of_parent_row(&state, d.parent).await?;
        check_transport(&state, probe, d.windows_transport).await?;
    }
    d.hostname = hostname;
    d.protocol = body.protocol.filter(|h| !h.trim().is_empty());
    d.settings = settings;
    d.position = body.position.unwrap_or(0);
    if !az.global(Action::Administer) {
        let mut tree = state.store.tree().load().await?;
        let now = state.now();
        tree.devices.push(probeward_store::Device {
            id: d.id,
            probe_id: probe_of_parent(&tree, parent).unwrap_or(ProbeId(Uuid::nil())),
            group_id: match parent {
                ParentRef::Group(g) => Some(g),
                ParentRef::Probe(_) => None,
            },
            name: d.name.clone(),
            address,
            hostname: None,
            windows_transport: d.windows_transport,
            protocol: None,
            template_id: None,
            template_version: None,
            master_sensor_id: None,
            settings: d.settings.clone(),
            position: 0,
            created_at: now,
            updated_at: now,
            version: 1,
        });
        crate::authz::reach::check_devices(&state, az, &tree, &[d.id]).await?;
    }
    let created = state.store.tree().create_device(&d).await?;
    Audit::new(
        &state,
        &ctx,
        "device.create",
        "device",
        Some(created.id.to_string()),
    )
    .after(DeviceDto::from(&created))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok((StatusCode::CREATED, axum::Json((&created).into())))
}

#[utoipa::path(patch, path = "/api/v1/devices/{id}", tag = "tree", request_body = UpdateDevice,
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = DeviceDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_device(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDevice>,
) -> ApiResult<axum::Json<DeviceDto>> {
    let id = DeviceId(id);
    let before = state.store.tree().device(id).await?;
    let mut u = DeviceUpdate::from(&before);
    let mut errors = Vec::new();
    if let Some(n) = &body.name {
        match check_name("name", n) {
            Ok(n) => u.name = n,
            Err(f) => errors.push(f),
        }
    }
    if let Some(a) = &body.address {
        match parse_address("address", a) {
            Ok(a) => u.address = a,
            Err(f) => errors.push(f),
        }
    }
    if let Some(h) = &body.hostname {
        match parse_hostname("hostname", h.as_deref()) {
            Ok(h) => u.hostname = h,
            Err(f) => errors.push(f),
        }
    }
    fail(errors)?;
    if let Some(p) = body.protocol {
        u.protocol = p.filter(|p| !p.trim().is_empty());
    }
    if let Some(p) = body.position {
        u.position = p;
    }
    if u.address != before.address {
        let az = ctx.authz()?;
        if !az.global(Action::Administer) {
            let mut tree = state.store.tree().load().await?;
            if let Some(dev) = tree.devices.iter_mut().find(|x| x.id == id) {
                dev.address = u.address;
            }
            crate::authz::reach::check_devices(&state, az, &tree, &[id]).await?;
        }
    }
    if let Some(t) = body.windows_transport {
        u.windows_transport = t.into();
        check_transport(&state, before.probe_id, u.windows_transport).await?;
    }
    let after = match state.store.tree().update_device(id, body.version, &u).await {
        Ok(d) => d,
        Err(e) => return Err(conflict(&state, NodeRef::Device(id), e).await),
    };
    Audit::new(
        &state,
        &ctx,
        "device.update",
        "device",
        Some(id.to_string()),
    )
    .before(DeviceDto::from(&before))
    .after(DeviceDto::from(&after))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json((&after).into()))
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/move", tag = "tree", request_body = MoveNode,
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = DeviceDto), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn move_device(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<MoveNode>,
) -> ApiResult<axum::Json<DeviceDto>> {
    let id = DeviceId(id);
    let az = ctx.authz()?;
    let parent: ParentRef = body.parent.into();
    az.require(Action::Configure, parent_node(parent))?;
    let before = state.store.tree().device(id).await?;
    if !az.global(Action::Administer) {
        let mut tree = state.store.tree().load().await?;
        place_device(&mut tree, id, parent);
        crate::authz::reach::check_devices(&state, az, &tree, &[id]).await?;
    }
    let to = probe_of_parent_row(&state, parent).await?;
    if to != before.probe_id {
        check_transport(&state, to, before.windows_transport).await?;
    }
    let _change = crate::api::access_change(&state).await;
    let after = match state
        .store
        .tree()
        .move_device(id, body.version, parent)
        .await
    {
        Ok(d) => d,
        Err(e) => return Err(conflict(&state, NodeRef::Device(id), e).await),
    };
    Audit::new(&state, &ctx, "device.move", "device", Some(id.to_string()))
        .before(DeviceDto::from(&before))
        .after(DeviceDto::from(&after))
        .write(&state, &ctx)
        .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json((&after).into()))
}

/// Begin a transaction holding the configuration lock, and load the tree as it is now.
pub(crate) async fn locked_tree(
    state: &AppState,
) -> ApiResult<(sqlx::Transaction<'static, sqlx::Postgres>, Tree)> {
    let mut tx = state.store.pool().begin().await?;
    sqlx::query("SELECT revision FROM config_revision FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let tree = state.store.tree().load().await?;
    Ok((tx, tree))
}

/// Validate a tree that has had a change applied in memory.
pub(crate) fn validate_tree(state: &AppState, tree: &Tree) -> ApiResult<()> {
    let config = build_engine_config(tree, state.catalog.as_ref(), state.now());
    let Err(errors) = validate_config(&config) else {
        return Ok(());
    };
    let name = |id: SensorId| {
        tree.sensors
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| id.to_string())
    };
    if let Some(ConfigError::DerivedCycle { path }) = errors
        .iter()
        .find(|e| matches!(e, ConfigError::DerivedCycle { .. }))
    {
        let names: Vec<String> = path.iter().map(|s| name(*s)).collect();
        let mut e = ApiError::unprocessable(
            "source_cycle",
            format!(
                "these sensors would read each other in a circle: {}",
                names.join(" -> ")
            ),
        );
        e.detail.cycle = Some(path.iter().map(|s| s.0).collect());
        return Err(e);
    }
    if let Some(ConfigError::DependencyCycle { path }) = errors
        .iter()
        .find(|e| matches!(e, ConfigError::DependencyCycle { .. }))
    {
        let names: Vec<String> = path.iter().map(|s| name(*s)).collect();
        let mut e = ApiError::unprocessable(
            "dependency_cycle",
            format!(
                "this would create a dependency cycle: {}",
                names.join(" -> ")
            ),
        );
        e.detail.cycle = Some(path.iter().map(|s| s.0).collect());
        return Err(e);
    }
    let text: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
    Err(ApiError::unprocessable(
        "invalid_configuration",
        format!("the configuration would be invalid: {}", text.join("; ")),
    ))
}

#[utoipa::path(put, path = "/api/v1/devices/{id}/master-check", tag = "tree", request_body = SetMasterCheck,
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = DeviceDto), (status = 400, description = "The sensor is not on this device", body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
              (status = 422, description = "The change would create a dependency cycle", body = ErrorBody)))]
pub async fn set_master_check(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<SetMasterCheck>,
) -> ApiResult<axum::Json<DeviceDto>> {
    let id = DeviceId(id);
    let (mut tx, mut tree) = locked_tree(&state).await?;
    let Some(dev) = tree.devices.iter_mut().find(|d| d.id == id) else {
        return Err(ApiError::not_found(format!("device {id} not found")));
    };
    if dev.version != body.version {
        return Err(ApiError::version_conflict(
            "the device was changed by someone else; reload and try again",
            Some(dev.version),
        ));
    }
    let before = DeviceDto::from(&*dev);
    let sensor = body.sensor_id.map(SensorId);
    dev.master_sensor_id = sensor;
    if let Some(s) = sensor
        && !tree.sensors.iter().any(|x| x.id == s && x.device_id == id)
    {
        return Err(ApiError::field(
            "sensor_id",
            "must be one of this device's sensors",
        ));
    }
    validate_tree(&state, &tree)?;
    sqlx::query(
        "UPDATE devices SET master_sensor_id = $3, version = version + 1, updated_at = $4
         WHERE id = $1 AND version = $2",
    )
    .bind(id.0)
    .bind(body.version)
    .bind(sensor.map(|s| s.0))
    .bind(state.now())
    .execute(&mut *tx)
    .await?;
    let mut after = before.clone();
    after.master_sensor_id = body.sensor_id;
    after.version += 1;
    Audit::new(
        &state,
        &ctx,
        "device.set_master_check",
        "device",
        Some(id.to_string()),
    )
    .before(&before)
    .after(&after)
    .write_with(&mut *tx, &ctx)
    .await?;
    tx.commit().await?;
    publish_tree_changed(&state).await;
    let d = state.store.tree().device(id).await?;
    Ok(axum::Json((&d).into()))
}

// Sensors ----------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSensor {
    pub device_id: Uuid,
    /// A kind from `GET /api/v1/sensor-kinds`.
    #[schema(example = "tcp_port")]
    pub kind: String,
    #[schema(example = "SSH port")]
    pub name: String,
    #[serde(default)]
    #[schema(value_type = HashMap<String, serde_json::Value>, example = json!({"port": 22}))]
    pub params: Option<Value>,
    #[serde(default)]
    pub channel_limits: Option<BTreeMap<String, LimitsDto>>,
    #[serde(default)]
    pub channel_anomaly: Option<BTreeMap<String, AnomalySettingsDto>>,
    /// Defaults to true.
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub position: Option<i32>,
    #[serde(default)]
    pub settings: Option<NodeSettingsDto>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSensor {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    /// Replaces all parameters.
    #[serde(default)]
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub params: Option<Value>,
    /// Replaces all overrides.
    #[serde(default)]
    pub channel_limits: Option<BTreeMap<String, LimitsDto>>,
    /// Replaces all anomaly overrides. Invalid settings are a 422 naming the channel.
    #[serde(default)]
    pub channel_anomaly: Option<BTreeMap<String, AnomalySettingsDto>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub position: Option<i32>,
}

pub(crate) fn check_params(state: &AppState, kind: &str, params: &Value) -> Vec<FieldError> {
    check_params_with(state.catalog.as_ref(), kind, params)
}

/// The parameter check against a catalogue, for callers that have no `AppState` to hand.
pub(crate) fn check_params_with(
    catalog: &dyn crate::catalog::SensorCatalog,
    kind: &str,
    params: &Value,
) -> Vec<FieldError> {
    let mut e = Vec::new();
    if !params.is_object() {
        e.push(FieldError::new("params", "must be a JSON object"));
        return e;
    }
    if let Err(more) = catalog.validate_params(kind, params) {
        e.extend(more);
    }
    e
}

/// The sources of a combined sensor or a business process: each must be a sensor the caller can
/// see (so a branch operator cannot read what is outside the branch through a sensor of their
/// own), and the change must not make derived sensors read each other in a circle. A source that
/// does not exist is refused here; one that is deleted later is read as unknown.
async fn check_derived_sources(
    state: &AppState,
    ctx: &Ctx,
    kind: &str,
    params: &Value,
    existing: Option<SensorId>,
    device: DeviceId,
    name: &str,
) -> ApiResult<()> {
    let Some(spec) = derived_spec(kind, params) else {
        return Ok(());
    };
    let az = ctx.authz()?;
    let mut tree = state.store.tree().load().await?;
    let field = if kind == probeward_model::COMBINED_KIND {
        "params.channels"
    } else {
        "params.sources"
    };
    let mut errors = Vec::new();
    for src in spec.sources() {
        let there = tree.sensors.iter().any(|s| s.id == src);
        if !there || !az.sees(Node::Sensor(src)) {
            errors.push(FieldError::new(
                field,
                format!("names the sensor {src}, which does not exist or is not one you can see"),
            ));
        }
    }
    fail(errors)?;
    match existing {
        Some(id) => {
            if let Some(s) = tree.sensors.iter_mut().find(|s| s.id == id) {
                s.params = params.clone();
            }
        }
        None => {
            let now = state.now();
            tree.sensors.push(probeward_store::Sensor {
                id: SensorId::new(),
                device_id: device,
                kind: kind.to_owned(),
                name: name.to_owned(),
                params: params.clone(),
                template_id: None,
                template_version: None,
                discovery_key: None,
                channel_limits: BTreeMap::new(),
                channel_anomaly: BTreeMap::new(),
                anomaly_rebaseline_at: None,
                enabled: true,
                settings: NodeSettings::default(),
                position: 0,
                created_at: now,
                updated_at: now,
                version: 1,
            });
        }
    }
    validate_tree(state, &tree)
}

/// Sensors that run programs on the probe host (script, Nagios plugin) are for global
/// administrators only: a program runs with the probe's rights, whatever branch it sits in.
/// So is the Windows WQL sensor, which sends a query of the administrator's own with a
/// credential the operator cannot see. The route guard lets branch operators in; this is the
/// stricter rule for these kinds.
fn require_admin_for_kind(state: &AppState, ctx: &Ctx, kind: &str) -> ApiResult<()> {
    if state.catalog.kind(kind).is_some_and(|k| k.admin_only)
        && !ctx.authz()?.global(crate::authz::Action::Administer)
    {
        return Err(ApiError::forbidden(
            "sensors that run programs on the probe host, or send a query of the administrator's own, can be attached and changed by administrators only",
        ));
    }
    Ok(())
}

#[utoipa::path(post, path = "/api/v1/sensors", tag = "tree", request_body = CreateSensor,
    responses((status = 201, body = SensorDto), (status = 400, body = ErrorBody), (status = 404, description = "Device not found", body = ErrorBody)))]
pub async fn create_sensor(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateSensor>,
) -> ApiResult<(StatusCode, axum::Json<SensorDto>)> {
    ctx.authz()?
        .require(Action::Configure, Node::Device(DeviceId(body.device_id)))?;
    require_admin_for_kind(&state, &ctx, &body.kind)?;
    let mut errors = Vec::new();
    let name = check_name("name", &body.name)
        .map_err(|f| errors.push(f))
        .ok();
    if state.catalog.kind(&body.kind).is_none() {
        errors.push(FieldError::new("kind", "is not a known sensor kind"));
    }
    let params = body.params.unwrap_or_else(|| Value::Object(Map::new()));
    if errors.is_empty() {
        errors.extend(check_params(&state, &body.kind, &params));
    }
    let limits = body.channel_limits.unwrap_or_default();
    errors.extend(check_limits("channel_limits", &limits));
    let anomaly = body.channel_anomaly.unwrap_or_default();
    let anomaly_errors = check_anomaly("channel_anomaly", &anomaly);
    let Some(name) = name else {
        errors.extend(anomaly_errors);
        return Err(ApiError::validation(errors));
    };
    fail(errors)?;
    if !anomaly_errors.is_empty() {
        return Err(ApiError::unprocessable_fields(anomaly_errors));
    }
    check_derived_sources(
        &state,
        &ctx,
        &body.kind,
        &params,
        None,
        DeviceId(body.device_id),
        &name,
    )
    .await?;
    let settings: NodeSettings = body.settings.as_ref().map(Into::into).unwrap_or_default();
    check_credential_fields(ctx.authz()?, &NodeSettings::default(), &settings)?;
    check_settings(&state, &settings).await?;
    let device = state.store.tree().device(DeviceId(body.device_id)).await?;
    let mut s = NewSensor::new(device.id, body.kind, name);
    s.params = params;
    s.channel_limits = to_limits(&limits);
    s.channel_anomaly = to_anomaly(&anomaly);
    s.enabled = body.enabled.unwrap_or(true);
    s.position = body.position.unwrap_or(0);
    s.settings = settings;
    let created = state.store.tree().create_sensor(&s).await?;
    Audit::new(
        &state,
        &ctx,
        "sensor.create",
        "sensor",
        Some(created.id.to_string()),
    )
    .after(SensorDto::from(&created))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok((
        StatusCode::CREATED,
        axum::Json(
            SensorDto::from(&created).with_effective_anomaly(state.catalog.as_ref(), &created),
        ),
    ))
}

#[utoipa::path(patch, path = "/api/v1/sensors/{id}", tag = "tree", request_body = UpdateSensor,
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = SensorDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_sensor(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateSensor>,
) -> ApiResult<axum::Json<SensorDto>> {
    let id = SensorId(id);
    let before = state.store.tree().sensor(id).await?;
    // What a script sensor runs is its parameters, so changing them is attaching new code.
    // Renaming, reordering or switching it off is ordinary operator work.
    if body.params.is_some() {
        require_admin_for_kind(&state, &ctx, &before.kind)?;
    }
    let mut u = SensorUpdate::from(&before);
    let mut errors = Vec::new();
    if let Some(n) = &body.name {
        match check_name("name", n) {
            Ok(n) => u.name = n,
            Err(f) => errors.push(f),
        }
    }
    let params_changed = body.params.is_some();
    if let Some(p) = body.params {
        errors.extend(check_params(&state, &before.kind, &p));
        u.params = p;
    }
    if let Some(l) = &body.channel_limits {
        errors.extend(check_limits("channel_limits", l));
        u.channel_limits = to_limits(l);
    }
    fail(errors)?;
    if let Some(a) = &body.channel_anomaly {
        let anomaly_errors = check_anomaly("channel_anomaly", a);
        if !anomaly_errors.is_empty() {
            return Err(ApiError::unprocessable_fields(anomaly_errors));
        }
        u.channel_anomaly = to_anomaly(a);
    }
    if params_changed {
        check_derived_sources(
            &state,
            &ctx,
            &before.kind,
            &u.params,
            Some(id),
            before.device_id,
            &u.name,
        )
        .await?;
    }
    if let Some(e) = body.enabled {
        u.enabled = e;
    }
    if let Some(p) = body.position {
        u.position = p;
    }
    let after = match state.store.tree().update_sensor(id, body.version, &u).await {
        Ok(s) => s,
        Err(e) => return Err(conflict(&state, NodeRef::Sensor(id), e).await),
    };
    Audit::new(
        &state,
        &ctx,
        "sensor.update",
        "sensor",
        Some(id.to_string()),
    )
    .before(SensorDto::from(&before))
    .after(SensorDto::from(&after))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json(
        SensorDto::from(&after).with_effective_anomaly(state.catalog.as_ref(), &after),
    ))
}

// Settings, pause, delete on any node -------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct NodePath {
    /// `probe`, `group`, `device` or `sensor`.
    pub kind: NodeKind,
    pub id: Uuid,
}

/// Set or clear individual settings of one node.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsPatch {
    pub version: i64,
    /// Each field present is set to its value, or cleared (inherited again) when `null`;
    /// fields not present are left as they are. Pauses have their own endpoints.
    #[schema(value_type = HashMap<String, serde_json::Value>, example = json!({"interval_secs": 30, "failure_count": null}))]
    pub settings: Map<String, Value>,
}

const PATCHABLE: &[&str] = &[
    "interval_secs",
    "timeout_secs",
    "failure_count",
    "repeat_interval_secs",
    "max_concurrent_polls",
    "settle_secs",
    "snmp_credential",
    "ssh_credential",
    "windows_credential",
    "radius_credential",
    "vsphere_credential",
    "tls_client_credential",
    "aws_credential",
    "kubernetes_credential",
    "notify",
    "secret_credential",
    "login_credential",
    "monitoring_schedule",
    "warden",
];

/// A node's own settings and version after a change.
#[derive(Debug, Serialize, ToSchema)]
pub struct NodeSettingsResult {
    pub node: NodeRefDto,
    pub version: i64,
    pub settings: NodeSettingsDto,
    pub effective: EffectiveSettingsDto,
}

async fn own_settings(state: &AppState, node: NodeRef) -> ApiResult<(NodeSettings, i64)> {
    let t = state.store.tree();
    Ok(match node {
        NodeRef::Probe(i) => t.probe(i).await.map(|n| (n.settings, n.version))?,
        NodeRef::Group(i) => t.group(i).await.map(|n| (n.settings, n.version))?,
        NodeRef::Device(i) => t.device(i).await.map(|n| (n.settings, n.version))?,
        NodeRef::Sensor(i) => t.sensor(i).await.map(|n| (n.settings, n.version))?,
    })
}

async fn write_settings(
    state: &AppState,
    ctx: &Ctx,
    node: NodeRef,
    version: i64,
    before: &NodeSettings,
    after: &NodeSettings,
    action: &str,
) -> ApiResult<NodeSettingsResult> {
    let new_version = match state.store.tree().set_settings(node, version, after).await {
        Ok(v) => v,
        Err(e) => return Err(conflict(state, node, e).await),
    };
    let r: NodeRefDto = node.into();
    Audit::new(state, ctx, action, r.kind.as_str(), Some(r.id.to_string()))
        .before(NodeSettingsDto::from(before))
        .after(NodeSettingsDto::from(after))
        .write(state, ctx)
        .await?;
    publish_tree_changed(state).await;
    let (effective, _) = effective_of(state, node, state.now()).await?;
    Ok(NodeSettingsResult {
        node: r,
        version: new_version,
        settings: after.into(),
        effective,
    })
}

#[utoipa::path(patch, path = "/api/v1/nodes/{kind}/{id}/settings", tag = "tree", request_body = SettingsPatch,
    params(NodePath),
    responses((status = 200, body = NodeSettingsResult), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn patch_settings(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(p): Path<NodePath>,
    Json(body): Json<SettingsPatch>,
) -> ApiResult<axum::Json<NodeSettingsResult>> {
    let node = p.kind.node_ref(p.id);
    let (before, _) = own_settings(&state, node).await?;
    let mut errors = Vec::new();
    for k in body.settings.keys() {
        if !PATCHABLE.contains(&k.as_str()) {
            let msg = if k == "pause" {
                "use the pause and resume endpoints"
            } else {
                "is not a setting"
            };
            errors.push(FieldError::new(format!("settings.{k}"), msg));
        }
    }
    fail(errors)?;
    let mut merged = match serde_json::to_value(NodeSettingsDto::from(&before)) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    for (k, v) in body.settings {
        if v.is_null() {
            merged.remove(&k);
        } else {
            merged.insert(k, v);
        }
    }
    let wrapped = serde_json::to_vec(&Value::Object(merged)).unwrap_or_default();
    let dto: NodeSettingsDto = crate::extract::parse(&wrapped).map_err(|mut e| {
        if let Some(fields) = e.detail.fields.as_mut() {
            for f in fields {
                f.field = format!("settings.{}", f.field);
            }
        }
        e
    })?;
    let after = NodeSettings::from(&dto);
    check_credential_fields(ctx.authz()?, &before, &after)?;
    check_settings(&state, &after).await?;
    let action = format!("{}.settings_update", kind_path(p.kind));
    let r = write_settings(&state, &ctx, node, body.version, &before, &after, &action).await?;
    Ok(axum::Json(r))
}

/// Pause a node and everything below it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PauseRequest {
    pub version: i64,
    /// When the pause ends. Give this or `duration_minutes`, or neither for an open-ended pause.
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    #[schema(example = 60)]
    pub duration_minutes: Option<u32>,
    #[serde(default)]
    #[schema(example = "Firmware upgrade")]
    pub reason: Option<String>,
}

fn timeline_for(node: NodeRef, entry: &mut NewTimelineEntry) {
    match node {
        NodeRef::Probe(p) => entry.probe_id = Some(p),
        NodeRef::Device(d) => entry.device_id = Some(d),
        NodeRef::Sensor(s) => entry.sensor_id = Some(s),
        NodeRef::Group(_) => {}
    }
}

async fn timeline_control(
    state: &AppState,
    ctx: &Ctx,
    node: NodeRef,
    summary: String,
    detail: Value,
) {
    let mut e = NewTimelineEntry::new(state.now(), TimelineKind::ControlAction, summary);
    e.actor = ctx.actor();
    e.detail = detail;
    timeline_for(node, &mut e);
    if let NodeRef::Group(g) = node
        && let Ok(group) = state.store.tree().group(g).await
    {
        e.probe_id = Some(group.probe_id);
    }
    if let Err(err) = state.store.timeline().append(&[e]).await {
        tracing::warn!(error = %err, "could not record a control action on the timeline");
    }
}

#[utoipa::path(post, path = "/api/v1/nodes/{kind}/{id}/pause", tag = "controls", request_body = PauseRequest,
    params(NodePath),
    responses((status = 200, body = NodeSettingsResult), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn pause(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(p): Path<NodePath>,
    Json(body): Json<PauseRequest>,
) -> ApiResult<axum::Json<NodeSettingsResult>> {
    let user = ctx.user()?.clone();
    let node = p.kind.node_ref(p.id);
    let now = state.now();
    let until = match (body.until, body.duration_minutes) {
        (Some(_), Some(_)) => {
            return Err(ApiError::field(
                "until",
                "give until or duration_minutes, not both",
            ));
        }
        (Some(u), None) if u <= now => {
            return Err(ApiError::field("until", "must be in the future"));
        }
        (Some(u), None) => Some(u),
        (None, Some(0)) => {
            return Err(ApiError::field("duration_minutes", "must be at least 1"));
        }
        (None, Some(m)) if m > 366 * 24 * 60 => {
            return Err(ApiError::field(
                "duration_minutes",
                "must be at most a year",
            ));
        }
        (None, Some(m)) => Some(now + TimeDelta::minutes(i64::from(m))),
        (None, None) => None,
    };
    let reason = body
        .reason
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty());
    if reason.as_ref().is_some_and(|r| r.chars().count() > 500) {
        return Err(ApiError::field("reason", "must be at most 500 characters"));
    }
    let (before, _) = own_settings(&state, node).await?;
    let mut after = before.clone();
    let pause = Pause {
        until,
        by: Some(user.id),
        reason: reason.clone(),
    };
    let pause_detail = PauseDto::from(&pause);
    after.pause = Some(pause);
    let action = format!("{}.pause", kind_path(p.kind));
    let r = write_settings(&state, &ctx, node, body.version, &before, &after, &action).await?;
    let summary = match (&until, &reason) {
        (Some(u), Some(why)) => format!(
            "Paused by {} until {}: {why}",
            user.username,
            u.to_rfc3339()
        ),
        (Some(u), None) => format!("Paused by {} until {}", user.username, u.to_rfc3339()),
        (None, Some(why)) => format!("Paused by {}: {why}", user.username),
        (None, None) => format!("Paused by {}", user.username),
    };
    timeline_control(
        &state,
        &ctx,
        node,
        summary,
        serde_json::json!({"action": "pause", "node": NodeRefDto::from(node), "pause": pause_detail}),
    )
    .await;
    Ok(axum::Json(r))
}

#[utoipa::path(post, path = "/api/v1/nodes/{kind}/{id}/resume", tag = "controls", request_body = crate::api::VersionBody,
    params(NodePath),
    responses((status = 200, body = NodeSettingsResult), (status = 404, body = ErrorBody),
              (status = 409, description = "Version conflict, or the node itself is not paused", body = ErrorBody)))]
pub async fn resume(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(p): Path<NodePath>,
    Json(body): Json<crate::api::VersionBody>,
) -> ApiResult<axum::Json<NodeSettingsResult>> {
    let user = ctx.user()?.clone();
    let node = p.kind.node_ref(p.id);
    let (before, _) = own_settings(&state, node).await?;
    if before.pause.is_none() {
        return Err(ApiError::conflict(
            "not_paused",
            "this node has no pause of its own; a pause on an ancestor must be ended there",
        ));
    }
    let mut after = before.clone();
    after.pause = None;
    let action = format!("{}.resume", kind_path(p.kind));
    let r = write_settings(&state, &ctx, node, body.version, &before, &after, &action).await?;
    timeline_control(
        &state,
        &ctx,
        node,
        format!("Resumed by {}", user.username),
        serde_json::json!({"action": "resume", "node": NodeRefDto::from(node)}),
    )
    .await;
    Ok(axum::Json(r))
}

/// What a delete removes, or removed.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
pub struct DeletePreviewDto {
    pub groups: i64,
    pub devices: i64,
    pub sensors: i64,
    pub dependencies: i64,
    pub incidents: i64,
    /// Stored scans of the removed sensors.
    pub scans: i64,
}

impl From<probeward_store::DeletePreview> for DeletePreviewDto {
    fn from(p: probeward_store::DeletePreview) -> Self {
        DeletePreviewDto {
            groups: p.groups,
            devices: p.devices,
            sensors: p.sensors,
            dependencies: p.dependencies,
            incidents: p.incidents,
            scans: p.scans,
        }
    }
}

#[utoipa::path(get, path = "/api/v1/nodes/{kind}/{id}/delete-preview", tag = "tree",
    params(NodePath),
    responses((status = 200, body = DeletePreviewDto), (status = 404, body = ErrorBody)))]
pub async fn delete_preview(
    State(state): State<AppState>,
    Path(p): Path<NodePath>,
) -> ApiResult<axum::Json<DeletePreviewDto>> {
    let node = p.kind.node_ref(p.id);
    let preview = state.store.tree().delete_preview(node).await?;
    Ok(axum::Json(preview.into()))
}

#[utoipa::path(delete, path = "/api/v1/nodes/{kind}/{id}", tag = "tree",
    params(NodePath, crate::api::VersionParam),
    responses((status = 200, description = "Deleted, with what was removed", body = DeletePreviewDto),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
              (status = 422, description = "Probes cannot be deleted", body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(p): Path<NodePath>,
    Query(v): Query<crate::api::VersionParam>,
) -> ApiResult<axum::Json<DeletePreviewDto>> {
    if p.kind == NodeKind::Probe {
        return Err(ApiError::unprocessable(
            "probe_not_deletable",
            "probes cannot be deleted; delete their groups and devices instead",
        ));
    }
    let node = p.kind.node_ref(p.id);
    let before = node_image(&state, node).await?;
    let _change = crate::api::access_change(&state).await;
    let removed = match state.store.tree().delete(node, v.version).await {
        Ok(r) => r,
        Err(e) => return Err(conflict(&state, node, e).await),
    };
    let removed = DeletePreviewDto::from(removed);
    Audit::new(
        &state,
        &ctx,
        &format!("{}.delete", kind_path(p.kind)),
        p.kind.as_str(),
        Some(p.id.to_string()),
    )
    .before(before)
    .after(serde_json::json!({ "removed": removed }))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json(removed))
}

// Dependencies -----------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDependency {
    /// The sensor or device to suppress while `health_check` is down.
    pub dependent: NodeRefDto,
    /// The sensor depended on.
    pub health_check: Uuid,
}

#[utoipa::path(post, path = "/api/v1/dependencies", tag = "tree", request_body = CreateDependency,
    responses((status = 201, body = DependencyDto), (status = 400, body = ErrorBody),
              (status = 404, description = "Dependent or health check not found", body = ErrorBody),
              (status = 409, description = "It already exists", body = ErrorBody),
              (status = 422, description = "It would create a dependency cycle; `cycle` lists the sensors", body = ErrorBody)))]
pub async fn create_dependency(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateDependency>,
) -> ApiResult<(StatusCode, axum::Json<DependencyDto>)> {
    let dependent = match body.dependent.kind {
        NodeKind::Sensor => Dependent::Sensor(SensorId(body.dependent.id)),
        NodeKind::Device => Dependent::Device(DeviceId(body.dependent.id)),
        _ => {
            return Err(ApiError::field(
                "dependent.type",
                "must be sensor or device",
            ));
        }
    };
    let check = SensorId(body.health_check);
    let az = ctx.authz()?;
    let dependent_node = match dependent {
        Dependent::Sensor(s) => Node::Sensor(s),
        Dependent::Device(d) => Node::Device(d),
    };
    az.require(Action::Configure, dependent_node)?;
    // The health check must be one the caller can see; outside that it does not exist.
    az.require(Action::Read, Node::Sensor(check))?;
    let (mut tx, mut tree) = locked_tree(&state).await?;
    let exists = match dependent {
        Dependent::Sensor(s) => tree.sensors.iter().any(|x| x.id == s),
        Dependent::Device(d) => tree.devices.iter().any(|x| x.id == d),
    };
    if !exists {
        return Err(ApiError::not_found(format!(
            "{} {} not found",
            body.dependent.kind.as_str(),
            body.dependent.id
        )));
    }
    if !tree.sensors.iter().any(|x| x.id == check) {
        return Err(ApiError::not_found(format!("sensor {check} not found")));
    }
    if tree
        .dependencies
        .iter()
        .any(|d| d.dependent == dependent && d.health_check == check)
    {
        return Err(ApiError::conflict(
            "conflict",
            "this dependency already exists",
        ));
    }
    let now = state.now();
    let dep = probeward_store::Dependency {
        id: Uuid::now_v7(),
        dependent,
        health_check: check,
        created_at: now,
    };
    tree.dependencies.push(dep.clone());
    validate_tree(&state, &tree)?;
    let (s, d) = match dependent {
        Dependent::Sensor(s) => (Some(s.0), None),
        Dependent::Device(d) => (None, Some(d.0)),
    };
    sqlx::query(
        "INSERT INTO dependencies (id, dependent_sensor_id, dependent_device_id, health_check_sensor_id, created_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(dep.id)
    .bind(s)
    .bind(d)
    .bind(check.0)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let dto = DependencyDto::from(&dep);
    Audit::new(
        &state,
        &ctx,
        "dependency.create",
        "dependency",
        Some(dep.id.to_string()),
    )
    .after(&dto)
    .write_with(&mut *tx, &ctx)
    .await?;
    tx.commit().await?;
    publish_tree_changed(&state).await;
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

#[utoipa::path(delete, path = "/api/v1/dependencies/{id}", tag = "tree",
    params(("id" = Uuid, Path, description = "Dependency id")),
    responses((status = 200, body = DependencyDto), (status = 404, body = ErrorBody)))]
pub async fn delete_dependency(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<DependencyDto>> {
    let tree = state.store.tree().load().await?;
    let Some(dep) = tree.dependencies.iter().find(|d| d.id == id) else {
        return Err(ApiError::not_found(format!("dependency {id} not found")));
    };
    let dto = DependencyDto::from(dep);
    state.store.tree().remove_dependency(id).await?;
    Audit::new(
        &state,
        &ctx,
        "dependency.delete",
        "dependency",
        Some(id.to_string()),
    )
    .before(&dto)
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok(axum::Json(dto))
}
