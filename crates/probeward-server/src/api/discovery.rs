//! Discovery jobs: create (queued, then handed to the runner), list, read with per-address
//! results, cancel, and apply chosen results to the tree from the stored proposals.
//!
//! Applying is idempotent per address: an existing device with the address on the same probe
//! is reused, and a proposed sensor is skipped when the device already has one monitoring the
//! same thing (by discovery key, or by the sensor's identity for ones added by hand), so
//! applying twice creates nothing new. Each address is applied in one transaction. Nothing is
//! ever deleted or overwritten: overrides and history stay.

use crate::api::controls::control_error;
use crate::api::nodes::{check_limits, check_name, to_limits};
use crate::api::publish_tree_changed;
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Authz, Node};
use crate::discovery::{DiscoveryOptions, DiscoveryProposal, MAX_ADDRESSES, parse_ranges};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::events::ServerEvent;
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::{CredentialId, DestinationId, DeviceId, GroupId, ProbeId};
use probeward_sensors::Registry;
use probeward_sensors::discovery::{
    DiscoveryProposal as SensorProposal, ExistingSensor, ProposedSensor as SensorProposed,
    diff_against_existing,
};
use probeward_sensors::registry::CredentialRequirement;
use probeward_store::{
    Device, DiscoveredDevice, DiscoveryJob, DiscoveryJobId, DiscoveryResult, DiscoveryStatus,
    NewDevice, NewDiscoveryJob, NewSensor, NewTimelineEntry, ParentRef, Reuse, TimelineKind,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Jobs that may be queued or running at once, so a burst of requests cannot flood the network.
pub const MAX_ACTIVE_JOBS: i64 = 3;

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = DiscoveryJob)]
pub struct DiscoveryJobDto {
    pub id: Uuid,
    pub probe_id: Uuid,
    /// Where new devices go; `null` puts them directly under the probe.
    pub target_group_id: Option<Uuid>,
    #[schema(example = json!(["192.0.2.0/24"]))]
    pub ranges: Vec<String>,
    pub credential_ids: Vec<Uuid>,
    /// `queued`, `running`, `finished`, `failed` or `cancelled`.
    #[schema(example = "running")]
    pub status: String,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub addresses_total: i32,
    pub addresses_scanned: i32,
    pub addresses_responded: i32,
    pub devices_created: i32,
    pub sensors_created: i32,
    pub error: Option<String>,
    /// Becomes the notification rule of the target group, or of the probe without a group, on
    /// apply if that node has none.
    pub notify_destination_id: Option<Uuid>,
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub options: Value,
}

impl From<&DiscoveryJob> for DiscoveryJobDto {
    fn from(j: &DiscoveryJob) -> Self {
        DiscoveryJobDto {
            id: j.id.0,
            probe_id: j.probe_id.0,
            target_group_id: j.target_group_id.map(|g| g.0),
            ranges: j.ranges.clone(),
            credential_ids: j.credential_ids.iter().map(|c| c.0).collect(),
            status: j.status.as_str().into(),
            created_by: j.created_by.map(|u| u.0),
            created_at: j.created_at,
            started_at: j.started_at,
            finished_at: j.finished_at,
            addresses_total: j.addresses_total,
            addresses_scanned: j.addresses_scanned,
            addresses_responded: j.addresses_responded,
            devices_created: j.devices_created,
            sensors_created: j.sensors_created,
            error: j.error.clone(),
            notify_destination_id: j.notify_destination_id.map(|d| d.0),
            options: j.options.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = DiscoveryResult)]
pub struct DiscoveryResultDto {
    #[schema(example = "192.0.2.10")]
    pub address: String,
    pub responded: bool,
    /// What answered and how.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub fingerprint: Value,
    /// What applying would create; `null` when the runtime proposed nothing.
    pub proposal: Option<DiscoveryProposal>,
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub applied: Option<Value>,
    pub applied_at: Option<DateTime<Utc>>,
    pub device_id: Option<Uuid>,
}

fn proposal_of(r: &DiscoveryResult) -> Option<DiscoveryProposal> {
    serde_json::from_value(r.proposal.clone()).ok()
}

impl From<&DiscoveryResult> for DiscoveryResultDto {
    fn from(r: &DiscoveryResult) -> Self {
        DiscoveryResultDto {
            address: r.address.to_string(),
            responded: r.responded,
            fingerprint: r.fingerprint.clone(),
            proposal: proposal_of(r),
            applied: r.applied.clone(),
            applied_at: r.applied_at,
            device_id: r.device_id.map(|d| d.0),
        }
    }
}

fn progress(state: &AppState, j: &DiscoveryJob) {
    state.events.publish(ServerEvent::DiscoveryProgress {
        job_id: j.id.0,
        status: j.status.as_str().into(),
        addresses_total: j.addresses_total,
        addresses_scanned: j.addresses_scanned,
        addresses_responded: j.addresses_responded,
    });
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct JobListParams {
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/discovery/jobs", tag = "discovery",
    params(JobListParams),
    responses((status = 200, description = "Newest first", body = [DiscoveryJobDto])))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<JobListParams>,
) -> ApiResult<axum::Json<Vec<DiscoveryJobDto>>> {
    let az = ctx.authz()?;
    let limit = crate::dto::page_limit(p.limit);
    let repo = state.store.discovery();
    if az.sees_everything() {
        let jobs = repo.recent_jobs(limit).await?;
        return Ok(axum::Json(jobs.iter().map(DiscoveryJobDto::from).collect()));
    }
    // Jobs are few (at most a handful run at a time, and old ones are pruned with the logs), so
    // filtering the newest ones in memory is cheaper than another query shape.
    let jobs = repo.recent_jobs(crate::dto::page_limit(Some(500))).await?;
    Ok(axum::Json(
        jobs.iter()
            .filter(|j| az.sees(target_node(j)))
            .take(limit)
            .map(DiscoveryJobDto::from)
            .collect(),
    ))
}

/// The node a job puts its devices under, which decides who may see and run it.
fn target_node(j: &DiscoveryJob) -> Node {
    match j.target_group_id {
        Some(g) => Node::Group(g),
        None => Node::Probe(j.probe_id),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateJob {
    /// Defaults to the local probe.
    #[serde(default)]
    pub probe_id: Option<Uuid>,
    /// Where new devices go; must be under the probe. Absent puts them under the probe.
    #[serde(default)]
    pub target_group_id: Option<Uuid>,
    /// CIDR (`192.0.2.0/24`), `a-b`, `a-lastoctet` or single addresses; 4096 addresses at most.
    #[schema(example = json!(["192.0.2.0/24"]))]
    pub ranges: Vec<String>,
    /// SNMP, SSH, Windows and `vsphere` credentials to try (the last against ESXi and vCenter on
    /// port 443), `tls_client` credentials (against a Docker daemon on port 2376), `secret`
    /// credentials holding Proxmox VE API tokens (`user@realm!tokenid=secret`), which a host
    /// answering on port 8006 as Proxmox is read with, and `kubernetes` credentials (service
    /// account tokens), which a Kubernetes API server on port 6443 is read with. The one that works
    /// is stored on the device.
    #[serde(default)]
    pub credential_ids: Vec<Uuid>,
    /// Where incidents of the new devices are sent: on apply, becomes the notification rule of
    /// the target group (or of the probe, without a target group) if that node has none.
    #[serde(default)]
    pub notify_destination_id: Option<Uuid>,
    /// Ports and timeouts; see [`DiscoveryOptions`].
    #[serde(default)]
    pub options: Option<DiscoveryOptions>,
}

#[utoipa::path(post, path = "/api/v1/discovery/jobs", tag = "discovery", request_body = CreateJob,
    responses((status = 201, body = DiscoveryJobDto), (status = 400, body = ErrorBody),
              (status = 404, description = "Probe or group not found", body = ErrorBody),
              (status = 409, description = "Too many jobs are queued or running", body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateJob>,
) -> ApiResult<(StatusCode, axum::Json<DiscoveryJobDto>)> {
    let user = ctx.user()?.id;
    let az = ctx.authz()?;
    let mut errors = Vec::new();
    if body.ranges.is_empty() {
        errors.push(FieldError::new("ranges", "give at least one range"));
    }
    if body.ranges.len() > 64 {
        errors.push(FieldError::new("ranges", "give at most 64 ranges"));
    }
    let ranges: Vec<String> = body.ranges.iter().map(|r| r.trim().to_owned()).collect();
    let scanned: Vec<IpAddr> = match parse_ranges(&ranges) {
        Ok((parsed, _)) => parsed
            .iter()
            .flat_map(|r| r.addresses())
            .map(IpAddr::V4)
            .collect(),
        Err(bad) => {
            for (i, msg) in bad {
                errors.push(FieldError::new(format!("ranges[{i}]"), msg));
            }
            Vec::new()
        }
    };
    let mut creds = Vec::new();
    for (i, c) in body.credential_ids.iter().enumerate() {
        match state.vault.meta(CredentialId(*c)).await {
            Ok(m)
                if m.kind.starts_with("snmp_")
                    || m.kind.starts_with("ssh_")
                    || m.kind == "windows"
                    || m.kind == "vsphere"
                    || m.kind == "tls_client"
                    || m.kind == "secret"
                    || m.kind == "kubernetes" =>
            {
                creds.push(CredentialId(*c));
            }
            Ok(m) => errors.push(FieldError::new(
                format!("credential_ids[{i}]"),
                format!(
                    "must be an SNMP, SSH, Windows, vSphere, TLS client, secret or Kubernetes credential, not {}",
                    m.kind
                ),
            )),
            Err(probeward_store::Error::NotFound { .. }) => errors.push(FieldError::new(
                format!("credential_ids[{i}]"),
                "refers to a credential that does not exist",
            )),
            Err(e) => return Err(e.into()),
        }
    }
    let options = body.options.clone().unwrap_or_default();
    if let Some(ports) = &options.tcp_ports
        && (ports.len() > 64 || ports.contains(&0))
    {
        errors.push(FieldError::new(
            "options.tcp_ports",
            "give at most 64 ports, each 1 to 65535",
        ));
    }
    if options.snmp_port == Some(0) {
        errors.push(FieldError::new("options.snmp_port", "must be 1 to 65535"));
    }
    if options.ssh_port == Some(0) {
        errors.push(FieldError::new("options.ssh_port", "must be 1 to 65535"));
    }
    if options.kubernetes_port == Some(0) {
        errors.push(FieldError::new(
            "options.kubernetes_port",
            "must be 1 to 65535",
        ));
    }
    if let Some(list) = &options.kubernetes_namespaces {
        if list.len() > probeward_sensors::discovery::MAX_NAMESPACES {
            errors.push(FieldError::new(
                "options.kubernetes_namespaces",
                format!(
                    "give at most {} namespaces",
                    probeward_sensors::discovery::MAX_NAMESPACES
                ),
            ));
        }
        for (i, ns) in list.iter().enumerate() {
            if let Err(m) = probeward_sensors::proto::kube::validate_namespace(ns) {
                errors.push(FieldError::new(
                    format!("options.kubernetes_namespaces[{i}]"),
                    m,
                ));
            }
        }
    }
    if let Some(ms) = options.check_timeout_ms
        && !(100..=30_000).contains(&ms)
    {
        errors.push(FieldError::new(
            "options.check_timeout_ms",
            "must be 100 to 30000",
        ));
    }
    let notify = match body.notify_destination_id {
        Some(d) => match state.store.destinations().get(DestinationId(d)).await {
            Ok(d) => Some(d.id),
            Err(probeward_store::Error::NotFound { .. }) => {
                errors.push(FieldError::new(
                    "notify_destination_id",
                    "refers to a destination that does not exist",
                ));
                None
            }
            Err(e) => return Err(e.into()),
        },
        None => None,
    };
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    let tree = state.store.tree();
    let probe = match body.probe_id {
        Some(p) => tree.probe(ProbeId(p)).await?,
        None => tree
            .local_probe()
            .await?
            .ok_or_else(|| ApiError::not_found("there is no local probe"))?,
    };
    let target = match body.target_group_id {
        Some(g) => {
            let g = tree.group(GroupId(g)).await?;
            if g.probe_id != probe.id {
                return Err(ApiError::field(
                    "target_group_id",
                    "must be a group under the chosen probe",
                ));
            }
            Some(g.id)
        }
        None => None,
    };
    az.require(
        Action::Configure,
        match target {
            Some(g) => Node::Group(g),
            None => Node::Probe(probe.id),
        },
    )?;
    crate::authz::reach::check_discovery_credentials(&state, az, &creds, &scanned).await?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM discovery_jobs WHERE status IN ('queued', 'running')",
    )
    .fetch_one(state.store.pool())
    .await?;
    if active >= MAX_ACTIVE_JOBS {
        return Err(ApiError::conflict(
            "too_many_jobs",
            format!(
                "{active} discovery jobs are queued or running; wait for one to finish or cancel one"
            ),
        ));
    }
    let options = serde_json::to_value(&options).unwrap_or_else(|_| serde_json::json!({}));
    let job = state
        .store
        .discovery()
        .create_job_with(
            &NewDiscoveryJob {
                id: DiscoveryJobId::new(),
                probe_id: probe.id,
                target_group_id: target,
                ranges,
                credential_ids: creds,
                created_by: Some(user),
                created_at: state.now(),
            },
            notify,
            &options,
        )
        .await?;
    let dto = DiscoveryJobDto::from(&job);
    Audit::new(
        &state,
        &ctx,
        "discovery.create",
        "discovery_job",
        Some(job.id.to_string()),
    )
    .after(&dto)
    .write(&state, &ctx)
    .await?;
    progress(&state, &job);
    if let Err(e) = state.discovery.job_queued(job.id).await {
        // The job stays queued in the store; a runtime picks up queued jobs when it starts.
        tracing::warn!(job = %job.id, error = ?e, "the discovery runner did not take the job");
    }
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct JobParams {
    /// Leave out addresses that did not respond; default true.
    pub responded_only: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoveryJobDetail {
    pub job: DiscoveryJobDto,
    pub results: Vec<DiscoveryResultDto>,
}

#[utoipa::path(get, path = "/api/v1/discovery/jobs/{id}", tag = "discovery",
    params(("id" = Uuid, Path, description = "Job id"), JobParams),
    responses((status = 200, body = DiscoveryJobDetail), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<JobParams>,
) -> ApiResult<axum::Json<DiscoveryJobDetail>> {
    let repo = state.store.discovery();
    let job = repo.job(DiscoveryJobId(id)).await?;
    let results = repo
        .results(job.id, p.responded_only.unwrap_or(true))
        .await?;
    Ok(axum::Json(DiscoveryJobDetail {
        job: (&job).into(),
        results: results.iter().map(DiscoveryResultDto::from).collect(),
    }))
}

#[utoipa::path(post, path = "/api/v1/discovery/jobs/{id}/cancel", tag = "discovery",
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 200, body = DiscoveryJobDto), (status = 404, body = ErrorBody),
              (status = 409, description = "The job has already ended", body = ErrorBody)))]
pub async fn cancel(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<DiscoveryJobDto>> {
    let repo = state.store.discovery();
    let id = DiscoveryJobId(id);
    let job = repo.job(id).await?;
    if !matches!(
        job.status,
        DiscoveryStatus::Queued | DiscoveryStatus::Running
    ) {
        return Err(ApiError::conflict("job_ended", "the job has already ended"));
    }
    state.discovery.cancel(id).await.map_err(control_error)?;
    match repo
        .finish(id, state.now(), DiscoveryStatus::Cancelled, None)
        .await
    {
        // The runner may have finished it in the meantime; that is not an error for the user.
        Ok(()) | Err(probeward_store::Error::Conflict(_)) => {}
        Err(e) => return Err(e.into()),
    }
    let after = repo.job(id).await?;
    Audit::new(
        &state,
        &ctx,
        "discovery.cancel",
        "discovery_job",
        Some(id.to_string()),
    )
    .before(DiscoveryJobDto::from(&job))
    .after(DiscoveryJobDto::from(&after))
    .write(&state, &ctx)
    .await?;
    progress(&state, &after);
    Ok(axum::Json((&after).into()))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    /// Responding addresses whose proposals to apply; empty or absent applies all of them.
    #[serde(default)]
    #[schema(example = json!(["192.0.2.10"]))]
    pub addresses: Vec<String>,
    /// Discovery keys of proposed sensors that are listed but not selected by default (a stopped
    /// guest, a template) and that you want created too. A key that no chosen address proposes
    /// is refused.
    #[serde(default)]
    pub include: Vec<String>,
    /// Per chosen address, exactly which proposed sensors to create, by discovery key, selected
    /// by default or not; an empty list adds the device with none. An address left out of the
    /// map gets the selected sensors plus `include`. Sensors the device already has are kept
    /// either way.
    #[serde(default)]
    #[schema(example = json!({"192.0.2.10": ["ping", "snmp_if:3"]}))]
    pub sensors: BTreeMap<String, Vec<String>>,
}

/// What applying one address did.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct AppliedAddress {
    pub address: String,
    pub device_id: Uuid,
    pub device_created: bool,
    pub sensors_created: u32,
    /// Proposed sensors the device already had (same discovery key or same monitored thing).
    pub sensors_existing: u32,
    pub master_check_set: bool,
    /// The working SNMP or SSH credential was stored on the device.
    pub credentials_set: bool,
    /// The job's destination became the notification rule of the target group or probe.
    pub notify_rule_set: bool,
    /// Proposed sensors not created, with the reason.
    pub skipped: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApplyResult {
    pub applied: Vec<AppliedAddress>,
    pub job: DiscoveryJobDto,
}

/// What applying an address would change on a device that already exists.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct AddressPreview {
    pub address: String,
    /// The device already monitoring this address on the job's probe, if any and if the caller
    /// can see it.
    pub existing_device_id: Option<Uuid>,
    /// The address is already monitored by a device the caller may not change, so `apply` refuses
    /// it. When the caller cannot see that device either, its id and sensors are left out and
    /// every list is empty.
    pub outside_access: bool,
    /// Discovery keys of sensors that would be added: the selected ones the device lacks.
    pub to_add: Vec<String>,
    /// Discovery keys of sensors that are proposed but not selected by default (a stopped guest, a
    /// template) and that the device lacks. `apply` creates them only when named in `include`.
    pub optional: Vec<String>,
    /// Discovery keys already monitored; left alone with their overrides and history.
    pub unchanged: Vec<String>,
    /// Sensors the device has that discovery no longer proposes. Never removed automatically.
    pub no_longer_proposed: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewResult {
    pub job: DiscoveryJobDto,
    pub addresses: Vec<AddressPreview>,
}

/// The stored proposal in the sensors crate's shape, for [`diff_against_existing`].
fn as_sensor_proposal(address: IpAddr, p: &DiscoveryProposal) -> SensorProposal {
    SensorProposal {
        address,
        responded: true,
        name_suggestion: p.device.name.clone(),
        template: None,
        addons: Vec::new(),
        protocol: None,
        reachability_only: p.device.reachability_only,
        sensors: p
            .sensors
            .iter()
            .map(|s| SensorProposed {
                kind: s.kind.clone(),
                name: s.name.clone(),
                params: s.params.clone(),
                identity_key: s.discovery_key.clone(),
                template_id: s.template_id.clone().unwrap_or_default(),
                credential: CredentialRequirement::None,
                credential_id: None,
                selected: s.selected,
                channel_limits: s
                    .channel_limits
                    .iter()
                    .map(|(k, l)| (k.clone(), l.into()))
                    .collect(),
            })
            .collect(),
        checks: Vec::new(),
    }
}

/// Which proposed sensors an existing device lacks, by identity, including sensors added by
/// hand without a discovery key.
async fn preview_one(
    state: &AppState,
    registry: &Registry,
    az: &Authz,
    address: IpAddr,
    proposal: &DiscoveryProposal,
    device: Option<&Device>,
) -> ApiResult<AddressPreview> {
    let tree = state.store.tree();
    let Some(device) = device else {
        return Ok(AddressPreview {
            address: address.to_string(),
            existing_device_id: None,
            outside_access: false,
            to_add: proposal
                .sensors
                .iter()
                .filter(|s| s.selected)
                .map(|s| s.discovery_key.clone())
                .collect(),
            optional: proposal
                .sensors
                .iter()
                .filter(|s| !s.selected)
                .map(|s| s.discovery_key.clone())
                .collect(),
            unchanged: Vec::new(),
            no_longer_proposed: Vec::new(),
        });
    };
    let outside_access = !az.can(Action::Configure, Node::Device(device.id));
    if !az.sees(Node::Device(device.id)) {
        return Ok(AddressPreview {
            address: address.to_string(),
            existing_device_id: None,
            outside_access,
            to_add: Vec::new(),
            optional: Vec::new(),
            unchanged: Vec::new(),
            no_longer_proposed: Vec::new(),
        });
    }
    let sensors = tree.sensors_of_device(device.id).await?;
    let existing: Vec<ExistingSensor> = sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let diff = diff_against_existing(registry, &existing, &as_sensor_proposal(address, proposal));
    // A key the device holds as a discovery key counts as present even if its parameters
    // were edited since (the operator's override wins).
    let keys: std::collections::HashSet<&str> = sensors
        .iter()
        .filter_map(|s| s.discovery_key.as_deref())
        .collect();
    let (missing, mut unchanged): (Vec<String>, Vec<String>) = diff
        .to_add
        .iter()
        .map(|s| s.identity_key.clone())
        .partition(|k| !keys.contains(k.as_str()));
    unchanged.extend(diff.unchanged);
    let selected = |k: &String| {
        proposal
            .sensors
            .iter()
            .find(|s| &s.discovery_key == k)
            .is_none_or(|s| s.selected)
    };
    let (to_add, optional): (Vec<String>, Vec<String>) = missing.into_iter().partition(selected);
    let no_longer_proposed = diff
        .no_longer_proposed
        .into_iter()
        .filter(|k| !proposal.sensors.iter().any(|s| &s.discovery_key == k))
        .collect();
    Ok(AddressPreview {
        address: address.to_string(),
        existing_device_id: Some(device.id.0),
        outside_access,
        to_add,
        optional,
        unchanged,
        no_longer_proposed,
    })
}

/// Apply one address. `existing` is the device it merges into (see
/// [`probeward_store::TreeRepo::discovery_device`]), already checked against the caller's access;
/// `reuse` makes the store hold to it.
#[allow(clippy::too_many_arguments)]
async fn apply_one(
    state: &AppState,
    registry: &Registry,
    az: &Authz,
    job: &DiscoveryJob,
    address: IpAddr,
    proposal: &DiscoveryProposal,
    existing: Option<&Device>,
    reuse: Reuse,
    include: &[String],
    only: Option<&[String]>,
) -> ApiResult<AppliedAddress> {
    let preview = preview_one(state, registry, az, address, proposal, existing).await?;
    let parent = match job.target_group_id {
        Some(g) => ParentRef::Group(g),
        None => ParentRef::Probe(job.probe_id),
    };
    let name = check_name("name", &proposal.device.name).unwrap_or_else(|_| address.to_string());
    let mut device = NewDevice::new(parent, name, address);
    // The name came from the scanned host itself, so one that is not a plain DNS name is left
    // out rather than trusted.
    device.hostname =
        crate::api::nodes::parse_hostname("hostname", proposal.device.hostname.as_deref())
            .ok()
            .flatten();
    device.protocol = proposal.device.protocol.clone();
    device.template_id = proposal.device.template_id.clone();
    device.template_version = proposal.device.template_version.clone();
    // A Windows probe reaches Windows hosts over native WMI without WinRM on the target; the
    // scan found the host with the Windows credential, which native WMI uses too.
    if proposal.device.windows_credential_id.is_some()
        && crate::api::nodes::probe_platform(state, job.probe_id)
            .await?
            .0
            == crate::api::probes::ProbePlatform::Windows
    {
        device.windows_transport = probeward_model::WindowsTransport::Wmi;
    }
    let mut skipped = Vec::new();
    let mut sensors = Vec::new();
    let mut already = 0u32;
    for p in &proposal.sensors {
        match only {
            // The caller listed this address's sensors: nothing else is created.
            Some(keys) if !keys.contains(&p.discovery_key) => continue,
            Some(_) => {}
            // A sensor proposed but not selected is left out unless the caller named it.
            None if preview.optional.contains(&p.discovery_key)
                && !include.contains(&p.discovery_key) =>
            {
                continue;
            }
            None => {}
        }
        if !preview.to_add.contains(&p.discovery_key)
            && !preview.optional.contains(&p.discovery_key)
        {
            already += 1;
            continue;
        }
        if state.catalog.kind(&p.kind).is_none() {
            skipped.push(format!("{}: unknown sensor kind", p.discovery_key));
            continue;
        }
        if !check_limits("channel_limits", &p.channel_limits).is_empty() {
            skipped.push(format!("{}: invalid channel limits", p.discovery_key));
            continue;
        }
        let params = if p.params.is_null() {
            Value::Object(Default::default())
        } else {
            p.params.clone()
        };
        if let Err(e) = registry.validate(&p.kind, &params) {
            skipped.push(format!("{}: {}", p.discovery_key, e.message));
            continue;
        }
        let name = check_name("name", &p.name).unwrap_or_else(|_| p.kind.clone());
        let mut s = NewSensor::new(device.id, p.kind.clone(), name);
        s.params = params;
        s.template_id = p.template_id.clone();
        s.template_version = p.template_version.clone();
        s.discovery_key = Some(p.discovery_key.clone());
        s.channel_limits = to_limits(&p.channel_limits);
        sensors.push(s);
    }
    // The master check must be one of the sensors this apply creates, or the device already
    // has its own; a skipped proposal cannot become the master.
    let master_key = proposal
        .master_check
        .clone()
        .filter(|k| sensors.iter().any(|s| s.discovery_key.as_ref() == Some(k)));
    let applied = state
        .store
        .tree()
        .apply_discovered(&DiscoveredDevice {
            device,
            sensors,
            master_key,
            snmp_credential: proposal.device.snmp_credential_id.map(CredentialId),
            ssh_credential: proposal.device.ssh_credential_id.map(CredentialId),
            windows_credential: proposal.device.windows_credential_id.map(CredentialId),
            vsphere_credential: proposal.device.vsphere_credential_id.map(CredentialId),
            tls_client_credential: proposal.device.tls_client_credential_id.map(CredentialId),
            secret_credential: proposal.device.secret_credential_id.map(CredentialId),
            kubernetes_credential: proposal.device.kubernetes_credential_id.map(CredentialId),
            notify_destination: job.notify_destination_id,
            reuse,
        })
        .await?;
    let out = AppliedAddress {
        address: address.to_string(),
        device_id: applied.device_id.0,
        device_created: applied.device_created,
        sensors_created: applied.sensors_created.len() as u32,
        sensors_existing: already + applied.sensors_existing.len() as u32,
        master_check_set: applied.master_set,
        credentials_set: applied.credentials_set,
        notify_rule_set: applied.notify_rule_set,
        skipped,
    };
    let summary = if out.device_created {
        format!(
            "Discovery added {} ({address}) with {} sensor(s)",
            proposal.device.name, out.sensors_created
        )
    } else {
        format!(
            "Rediscovery of {address} added {} sensor(s); {} already monitored were left alone",
            out.sensors_created, out.sensors_existing
        )
    };
    let mut e = NewTimelineEntry::new(state.now(), TimelineKind::Discovery, summary);
    e.device_id = Some(applied.device_id);
    e.probe_id = Some(job.probe_id);
    e.detail = serde_json::json!({"job_id": job.id.0, "applied": &out});
    if let Err(err) = state.store.timeline().append(&[e]).await {
        tracing::warn!(error = %err, "cannot write a discovery timeline entry");
    }
    Ok(out)
}

/// The chosen results of a job, or all responding ones when `addresses` is empty.
fn choose(
    results: &[DiscoveryResult],
    addresses: &[String],
) -> Result<Vec<(IpAddr, DiscoveryProposal)>, ApiError> {
    if addresses.is_empty() {
        return Ok(results
            .iter()
            .filter_map(|r| proposal_of(r).map(|p| (r.address, p)))
            .collect());
    }
    let mut chosen = Vec::new();
    let mut errors = Vec::new();
    for (i, a) in addresses.iter().enumerate() {
        let field = format!("addresses[{i}]");
        let Ok(addr) = a.trim().parse::<IpAddr>() else {
            errors.push(FieldError::new(field, "must be an IP address"));
            continue;
        };
        match results.iter().find(|r| r.address == addr) {
            None => errors.push(FieldError::new(field, "did not respond in this job")),
            Some(r) => match proposal_of(r) {
                Some(p) => chosen.push((addr, p)),
                None => errors.push(FieldError::new(field, "has no proposal to apply")),
            },
        }
    }
    if errors.is_empty() {
        Ok(chosen)
    } else {
        Err(ApiError::validation(errors))
    }
}

#[utoipa::path(get, path = "/api/v1/discovery/jobs/{id}/preview", tag = "discovery",
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 200, description = "What applying every responding address would change", body = PreviewResult),
              (status = 404, body = ErrorBody)))]
pub async fn preview(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<PreviewResult>> {
    let az = ctx.authz()?;
    let repo = state.store.discovery();
    let job = repo.job(DiscoveryJobId(id)).await?;
    let results = repo.results(job.id, true).await?;
    let registry = Registry::new();
    let tree = state.store.tree();
    let mut addresses = Vec::new();
    for (addr, p) in choose(&results, &[])? {
        let device = tree.discovery_device(job.probe_id, addr).await?;
        addresses.push(preview_one(&state, &registry, az, addr, &p, device.as_ref()).await?);
    }
    Ok(axum::Json(PreviewResult {
        job: (&job).into(),
        addresses,
    }))
}

/// The `sensors` map of an apply request, by address: every address must be one being applied,
/// and every key one its proposal lists.
fn per_address_sensors(
    sensors: &BTreeMap<String, Vec<String>>,
    chosen: &[(IpAddr, DiscoveryProposal)],
) -> ApiResult<BTreeMap<IpAddr, Vec<String>>> {
    let mut errors = Vec::new();
    let mut out = BTreeMap::new();
    for (addr, keys) in sensors {
        let field = format!("sensors.{addr}");
        let Some((ip, proposal)) = addr
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| chosen.iter().find(|(a, _)| *a == ip))
        else {
            errors.push(FieldError::new(field, "is not an address being applied"));
            continue;
        };
        for (i, k) in keys.iter().enumerate() {
            if !proposal.sensors.iter().any(|s| &s.discovery_key == k) {
                errors.push(FieldError::new(
                    format!("{field}[{i}]"),
                    "is not a sensor this address proposes",
                ));
            }
        }
        out.insert(*ip, keys.clone());
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(ApiError::validation(errors))
    }
}

#[utoipa::path(post, path = "/api/v1/discovery/jobs/{id}/apply", tag = "discovery", request_body = ApplyRequest,
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 200, body = ApplyResult), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody),
              (status = 409, description = "The job is still queued", body = ErrorBody)))]
pub async fn apply(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<ApplyRequest>,
) -> ApiResult<axum::Json<ApplyResult>> {
    let repo = state.store.discovery();
    let job = repo.job(DiscoveryJobId(id)).await?;
    if job.status == DiscoveryStatus::Queued {
        return Err(ApiError::conflict(
            "job_queued",
            "the job has not started yet; there is nothing to apply",
        ));
    }
    if body.addresses.len() > MAX_ADDRESSES as usize {
        return Err(ApiError::field(
            "addresses",
            format!("give at most {MAX_ADDRESSES} addresses"),
        ));
    }
    let results = repo.results(job.id, true).await?;
    let chosen = choose(&results, &body.addresses)?;
    let unknown: Vec<FieldError> = body
        .include
        .iter()
        .enumerate()
        .filter(|(_, k)| {
            !chosen.iter().any(|(_, p)| {
                p.sensors
                    .iter()
                    .any(|s| &s.discovery_key == *k && !s.selected)
            })
        })
        .map(|(i, _)| {
            FieldError::new(
                format!("include[{i}]"),
                "is not a sensor that the chosen addresses propose without selecting it",
            )
        })
        .collect();
    if !unknown.is_empty() {
        return Err(ApiError::validation(unknown));
    }
    let only = per_address_sensors(&body.sensors, &chosen)?;
    let parent = match job.target_group_id {
        Some(g) => ParentRef::Group(g),
        None => ParentRef::Probe(job.probe_id),
    };
    let az = ctx.authz()?;
    let admin = az.global(Action::Administer);
    let tree = state.store.tree();
    let mut existing = Vec::with_capacity(chosen.len());
    for (addr, _) in &chosen {
        existing.push(tree.discovery_device(job.probe_id, *addr).await?);
    }
    if !admin {
        // Discovery merges into whichever device has the address on the probe, in any group, so
        // without this a scan from one branch would add sensors and credentials to a device in
        // another. The address is refused rather than skipped, and the device is not named.
        let outside: Vec<FieldError> = chosen
            .iter()
            .zip(&existing)
            .enumerate()
            .filter(|(_, (_, d))| {
                d.as_ref()
                    .is_some_and(|d| !az.can(Action::Configure, Node::Device(d.id)))
            })
            .map(|(i, ((addr, _), _))| {
                if body.addresses.is_empty() {
                    FieldError::new(
                        "addresses",
                        format!(
                            "{addr} is already monitored by a device outside your access; choose the other addresses"
                        ),
                    )
                } else {
                    FieldError::new(
                        format!("addresses[{i}]"),
                        "is already monitored by a device outside your access",
                    )
                }
            })
            .collect();
        if !outside.is_empty() {
            return Err(ApiError::validation(outside));
        }
        let new: Vec<IpAddr> = chosen
            .iter()
            .zip(&existing)
            .filter(|(_, d)| d.is_none())
            .map(|((a, _), _)| *a)
            .collect();
        crate::authz::reach::check_new_devices(&state, az, parent, &new).await?;
    }
    let registry = Registry::new();
    let mut applied = Vec::new();
    for ((addr, proposal), device) in chosen.iter().zip(&existing) {
        // An administrator merges into whatever is there when the change is written; anyone else
        // only into the device checked above.
        let reuse = if admin {
            Reuse::Any
        } else {
            Reuse::Exactly(device.as_ref().map(|d| d.id))
        };
        let a = apply_one(
            &state,
            &registry,
            az,
            &job,
            *addr,
            proposal,
            device.as_ref(),
            reuse,
            &body.include,
            only.get(addr).map(Vec::as_slice),
        )
        .await?;
        let summary = serde_json::to_value(&a).unwrap_or_default();
        repo.mark_applied(
            job.id,
            *addr,
            &summary,
            Some(DeviceId(a.device_id)),
            i32::from(a.device_created),
            i32::try_from(a.sensors_created).unwrap_or(i32::MAX),
            state.now(),
        )
        .await?;
        applied.push(a);
    }
    let after = repo.job(job.id).await?;
    Audit::new(
        &state,
        &ctx,
        "discovery.apply",
        "discovery_job",
        Some(job.id.to_string()),
    )
    .after(serde_json::json!({ "applied": applied }))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    progress(&state, &after);
    Ok(axum::Json(ApplyResult {
        applied,
        job: (&after).into(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposals_parse_from_the_documented_shape() {
        let v = serde_json::json!({
            "device": {"name": "sw1", "protocol": "snmp"},
            "sensors": [{"discovery_key": "ping", "kind": "ping", "name": "Ping"}],
            "master_check": "ping"
        });
        let p: DiscoveryProposal = serde_json::from_value(v).unwrap();
        assert_eq!(p.sensors.len(), 1);
        assert_eq!(p.master_check.as_deref(), Some("ping"));
    }
}
