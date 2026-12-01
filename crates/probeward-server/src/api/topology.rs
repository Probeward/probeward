//! Topology scans: start one for a probe or group, poll it, read its proposals and accept chosen
//! ones.
//!
//! A proposal says which device another one sits behind. Accepting it writes an ordinary device
//! dependency on the parent's master check, through the same checks as `POST /dependencies`
//! (access, existence, cycles). Nothing is applied by the scan itself, and accepting never
//! removes a dependency that was set by hand.

use crate::api::nodes::{locked_tree, validate_tree};
use crate::api::publish_tree_changed;
use crate::api::tree::{DependencyDto, dependent_ref};
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Node};
use crate::dto::page_limit;
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use crate::topology::{MAX_ACTIVE_SCANS, Scope, StoredProposal, StoredResult, devices_in_scope};
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::{DeviceId, GroupId, ProbeId};
use probeward_store::{
    Dependency, Dependent, NewTopologyScan, TopologyScan, TopologyScanId, TopologyStatus, Tree,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = TopologyScan)]
pub struct TopologyScanDto {
    pub id: Uuid,
    pub probe_id: Uuid,
    /// The group scanned, with the groups under it; `null` scans every device of the probe.
    pub group_id: Option<Uuid>,
    /// The root the scan was asked to use; `null` lets it pick one, which the result says.
    pub root_device_id: Option<Uuid>,
    /// `queued`, `running`, `finished` or `failed`.
    #[schema(example = "running")]
    pub status: String,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Devices that can be read (they have an SNMP credential that reaches them).
    pub devices_total: i32,
    /// Devices answered so far, readable or not.
    pub devices_read: i32,
    pub error: Option<String>,
    /// Devices with a proposed parent, once finished.
    pub proposals: Option<u32>,
    /// Devices that were not read, once finished.
    pub not_read: Option<u32>,
}

impl From<&TopologyScan> for TopologyScanDto {
    fn from(s: &TopologyScan) -> Self {
        let result = stored(s);
        TopologyScanDto {
            id: s.id.0,
            probe_id: s.probe_id.0,
            group_id: s.group_id.map(|g| g.0),
            root_device_id: s.root_device_id.map(|d| d.0),
            status: s.status.as_str().into(),
            created_by: s.created_by.map(|u| u.0),
            created_at: s.created_at,
            started_at: s.started_at,
            finished_at: s.finished_at,
            devices_total: s.devices_total,
            devices_read: s.devices_read,
            error: s.error.clone(),
            proposals: result
                .as_ref()
                .map(|r| r.proposals.iter().filter(|p| p.parent_id.is_some()).count() as u32),
            not_read: result.as_ref().map(|r| r.not_read.len() as u32),
        }
    }
}

fn stored(s: &TopologyScan) -> Option<StoredResult> {
    s.result
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn scope_node(s: &TopologyScan) -> Node {
    match s.group_id {
        Some(g) => Node::Group(g),
        None => Node::Probe(s.probe_id),
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    /// Only scans of this probe.
    pub probe_id: Option<Uuid>,
    /// Only scans of this group; leave out for scans of whole probes too.
    pub group_id: Option<Uuid>,
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/topology/scans", tag = "topology",
    params(ListParams),
    responses((status = 200, description = "Newest first, only scans of nodes the caller can read", body = [TopologyScanDto])))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<ListParams>,
) -> ApiResult<axum::Json<Vec<TopologyScanDto>>> {
    let az = ctx.authz()?;
    let limit = page_limit(p.limit);
    // Few scans are kept (a handful per scope), so filtering the newest in memory is cheap.
    let all = state
        .store
        .topology_scans()
        .recent(i64::from(crate::dto::MAX_PAGE as u32))
        .await?;
    Ok(axum::Json(
        all.iter()
            .filter(|s| p.probe_id.is_none_or(|id| s.probe_id.0 == id))
            .filter(|s| {
                p.group_id
                    .is_none_or(|id| s.group_id.map(|g| g.0) == Some(id))
            })
            .filter(|s| az.sees(scope_node(s)))
            .take(limit)
            .map(TopologyScanDto::from)
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateScan {
    /// Defaults to the probe of `group_id`, or the local probe.
    #[serde(default)]
    pub probe_id: Option<Uuid>,
    /// Scan only this group and the groups under it; must be under the probe.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// The device everything else is placed below, normally the core switch or router. Without
    /// one the device that sees the most others is used, and the result says so.
    #[serde(default)]
    pub root_device_id: Option<Uuid>,
}

#[utoipa::path(post, path = "/api/v1/topology/scans", tag = "topology", request_body = CreateScan,
    responses((status = 201, body = TopologyScanDto), (status = 400, body = ErrorBody),
              (status = 404, description = "Probe or group not found", body = ErrorBody),
              (status = 409, description = "Too many scans are queued or running", body = ErrorBody),
              (status = 422, description = "The probe is a remote probe, which scans do not cover yet", body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateScan>,
) -> ApiResult<(StatusCode, axum::Json<TopologyScanDto>)> {
    let user = ctx.user()?.id;
    let az = ctx.authz()?;
    let tree = state.store.tree();
    let group = match body.group_id {
        Some(g) => Some(tree.group(GroupId(g)).await?),
        None => None,
    };
    let probe = match (body.probe_id, &group) {
        (Some(p), Some(g)) if g.probe_id.0 != p => {
            return Err(ApiError::field(
                "group_id",
                "must be a group under the chosen probe",
            ));
        }
        (Some(p), _) => tree.probe(ProbeId(p)).await?,
        (None, Some(g)) => tree.probe(g.probe_id).await?,
        (None, None) => tree
            .local_probe()
            .await?
            .ok_or_else(|| ApiError::not_found("there is no local probe"))?,
    };
    let node = match &group {
        Some(g) => Node::Group(g.id),
        None => Node::Probe(probe.id),
    };
    az.require(Action::Configure, node)?;
    if !probe.is_local {
        return Err(ApiError::unprocessable(
            "remote_probe",
            "topology scans read devices from the server, so they cover the local probe only; devices behind a remote probe are not covered yet",
        ));
    }
    let scope = Scope {
        probe: probe.id,
        group: group.as_ref().map(|g| g.id),
    };
    let loaded = tree.load().await?;
    let root = match body.root_device_id {
        Some(d) => {
            let in_scope = devices_in_scope(&loaded, scope).iter().any(|x| x.id.0 == d);
            if !in_scope || !az.sees(Node::Device(DeviceId(d))) {
                return Err(ApiError::validation(vec![FieldError::new(
                    "root_device_id",
                    "must be a device in the scanned probe or group",
                )]));
            }
            Some(DeviceId(d))
        }
        None => None,
    };
    let repo = state.store.topology_scans();
    if repo.active_count().await? >= MAX_ACTIVE_SCANS {
        return Err(ApiError::conflict(
            "too_many_scans",
            "topology scans are already queued or running; wait for one to finish",
        ));
    }
    let scan = repo
        .create(&NewTopologyScan {
            id: TopologyScanId::new(),
            probe_id: probe.id,
            group_id: scope.group,
            root_device_id: root,
            created_by: Some(user),
            created_at: state.now(),
        })
        .await?;
    let dto = TopologyScanDto::from(&scan);
    Audit::new(
        &state,
        &ctx,
        "topology.scan",
        "topology_scan",
        Some(scan.id.to_string()),
    )
    .after(&dto)
    .write(&state, &ctx)
    .await?;
    if let Err(e) = state.topology_scans.scan_queued(scan.id).await {
        // The scan stays queued in the store; a runtime picks up queued scans when it starts.
        tracing::warn!(scan = %scan.id, error = ?e, "the topology runner did not take the scan");
    }
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

/// What a device depends on now, by hand.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct CurrentDependency {
    pub dependency_id: Uuid,
    pub health_check: Uuid,
    pub health_check_name: String,
    pub on_device: String,
}

/// A stored proposal with the dependency state of the device as it is now.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ProposalDto {
    #[serde(flatten)]
    pub proposal: StoredProposal,
    /// Whether the parent has a master check now; accepting needs one.
    pub parent_has_master_check: bool,
    /// `none` (no dependency set), `this_parent` (the parent's master check is already a
    /// dependency), `different` (dependencies set by hand that do not name this parent), or
    /// `gone` (the device or the parent no longer exists).
    #[schema(example = "none")]
    pub current: String,
    pub current_dependencies: Vec<CurrentDependency>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TopologyScanDetail {
    pub scan: TopologyScanDto,
    /// Present once the scan has finished.
    pub result: Option<ResultDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ResultDto {
    pub root_device_id: Option<Uuid>,
    /// `chosen`, `most_neighbours` or `none`.
    pub root_basis: String,
    pub root_note: String,
    pub notes: Vec<String>,
    pub proposals: Vec<ProposalDto>,
    pub not_read: Vec<crate::topology::NotRead>,
}

fn present(tree: &Tree, r: StoredResult) -> ResultDto {
    let proposals = r
        .proposals
        .into_iter()
        .map(|p| {
            let device = tree.devices.iter().find(|d| d.id.0 == p.device_id);
            let parent = p
                .parent_id
                .and_then(|id| tree.devices.iter().find(|d| d.id.0 == id));
            let master = parent.and_then(|d| d.master_sensor_id);
            let own: Vec<&Dependency> = tree
                .dependencies
                .iter()
                .filter(|d| matches!(d.dependent, Dependent::Device(x) if x.0 == p.device_id))
                .collect();
            let current_dependencies = own
                .iter()
                .map(|d| {
                    let sensor = tree.sensors.iter().find(|s| s.id == d.health_check);
                    CurrentDependency {
                        dependency_id: d.id,
                        health_check: d.health_check.0,
                        health_check_name: sensor.map(|s| s.name.clone()).unwrap_or_default(),
                        on_device: sensor
                            .and_then(|s| tree.devices.iter().find(|d| d.id == s.device_id))
                            .map(|d| d.name.clone())
                            .unwrap_or_default(),
                    }
                })
                .collect();
            let current = if device.is_none() || (p.parent_id.is_some() && parent.is_none()) {
                "gone"
            } else if master.is_some_and(|m| own.iter().any(|d| d.health_check == m)) {
                "this_parent"
            } else if own.is_empty() {
                "none"
            } else {
                "different"
            };
            ProposalDto {
                proposal: p,
                parent_has_master_check: master.is_some(),
                current: current.into(),
                current_dependencies,
            }
        })
        .collect();
    ResultDto {
        root_device_id: r.root_device_id,
        root_basis: r.root_basis,
        root_note: r.root_note,
        notes: r.notes,
        proposals,
        not_read: r.not_read,
    }
}

#[utoipa::path(get, path = "/api/v1/topology/scans/{id}", tag = "topology",
    params(("id" = Uuid, Path, description = "Scan id")),
    responses((status = 200, body = TopologyScanDetail), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<TopologyScanDetail>> {
    let scan = state.store.topology_scans().get(TopologyScanId(id)).await?;
    let result = match stored(&scan) {
        Some(r) => Some(present(&state.store.tree().load().await?, r)),
        None => None,
    };
    Ok(axum::Json(TopologyScanDetail {
        scan: TopologyScanDto::from(&scan),
        result,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptRequest {
    /// The devices whose proposed parent to accept.
    #[serde(default)]
    pub device_ids: Vec<Uuid>,
    /// Accept every proposal that has a parent. Give this or `device_ids`, not both.
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AcceptOutcome {
    pub device_id: Uuid,
    pub device_name: String,
    /// `applied`, `already` (the dependency exists) or `refused`.
    #[schema(example = "applied")]
    pub status: String,
    /// Why it was refused.
    pub reason: Option<String>,
    /// The dependency that was written.
    pub dependency_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AcceptResponse {
    pub results: Vec<AcceptOutcome>,
}

const MAX_ACCEPT: usize = 2000;

#[utoipa::path(post, path = "/api/v1/topology/scans/{id}/accept", tag = "topology",
    params(("id" = Uuid, Path, description = "Scan id")), request_body = AcceptRequest,
    responses((status = 200, description = "One outcome per device; a refusal does not stop the others", body = AcceptResponse),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "The scan has not finished", body = ErrorBody)))]
pub async fn accept(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<AcceptRequest>,
) -> ApiResult<axum::Json<AcceptResponse>> {
    let az = ctx.authz()?;
    let scan = state.store.topology_scans().get(TopologyScanId(id)).await?;
    az.require(Action::Configure, scope_node(&scan))?;
    if body.all == !body.device_ids.is_empty() {
        return Err(ApiError::validation(vec![FieldError::new(
            "device_ids",
            "give the devices to accept, or all, but not both",
        )]));
    }
    if body.device_ids.len() > MAX_ACCEPT {
        return Err(ApiError::field(
            "device_ids",
            format!("give at most {MAX_ACCEPT} devices"),
        ));
    }
    let (TopologyStatus::Finished, Some(result)) = (scan.status, stored(&scan)) else {
        return Err(ApiError::conflict(
            "scan_not_finished",
            "the scan has not finished, so there is nothing to accept yet",
        ));
    };
    let wanted: Vec<Uuid> = if body.all {
        result
            .proposals
            .iter()
            .filter(|p| p.parent_id.is_some())
            .map(|p| p.device_id)
            .collect()
    } else {
        let mut seen = BTreeSet::new();
        body.device_ids
            .iter()
            .copied()
            .filter(|d| seen.insert(*d))
            .collect()
    };

    let mut outcomes = Vec::with_capacity(wanted.len());
    let mut changed = false;
    for device in wanted {
        let proposal = result.proposals.iter().find(|p| p.device_id == device);
        let name = proposal.map(|p| p.device_name.clone()).unwrap_or_default();
        let (status, reason, dependency) = match proposal {
            None => (
                "refused",
                Some("this scan has no proposal for that device".to_owned()),
                None,
            ),
            Some(p) => match accept_one(&state, &ctx, &scan, p).await {
                Ok(Accepted::Written(id)) => ("applied", None, Some(id)),
                Ok(Accepted::Already) => ("already", None, None),
                Err(reason) => ("refused", Some(reason), None),
            },
        };
        changed |= status == "applied";
        outcomes.push(AcceptOutcome {
            device_id: device,
            device_name: name,
            status: status.into(),
            reason,
            dependency_id: dependency,
        });
    }
    if changed {
        publish_tree_changed(&state).await;
    } else {
        // Nothing was written, but the request is still on the record: who asked, and why each
        // proposal was not applied.
        Audit::new(
            &state,
            &ctx,
            "topology.accept",
            "topology_scan",
            Some(scan.id.to_string()),
        )
        .after(json!({
            "outcomes": outcomes.iter().map(|o| json!({
                "device_id": o.device_id,
                "status": o.status,
                "reason": o.reason,
            })).collect::<Vec<_>>(),
        }))
        .write(&state, &ctx)
        .await?;
    }
    Ok(axum::Json(AcceptResponse { results: outcomes }))
}

enum Accepted {
    Written(Uuid),
    Already,
}

/// Add the parent's master check to the device's dependencies. `Err` is the reason, in words.
async fn accept_one(
    state: &AppState,
    ctx: &Ctx,
    scan: &TopologyScan,
    p: &StoredProposal,
) -> Result<Accepted, String> {
    let az = ctx.authz().map_err(|e| e.detail.message.clone())?;
    let Some(parent_id) = p.parent_id else {
        return Err(p
            .reason
            .clone()
            .map(|r| format!("no parent was proposed: {r}"))
            .unwrap_or_else(|| "no parent was proposed for this device".into()));
    };
    let device = DeviceId(p.device_id);
    if !az.sees(Node::Device(device)) {
        return Err("the device no longer exists".into());
    }
    if !az.can(Action::Configure, Node::Device(device)) {
        return Err(format!("you may not change {}", p.device_name));
    }
    let failed = |e: ApiError| e.detail.message.clone();
    let (mut tx, mut tree) = locked_tree(state).await.map_err(failed)?;
    if !tree.devices.iter().any(|d| d.id == device) {
        return Err("the device no longer exists".into());
    }
    let parent = tree
        .devices
        .iter()
        .find(|d| d.id.0 == parent_id)
        .ok_or_else(|| format!("the proposed parent {} no longer exists", name_of(p)))?;
    let Some(check) = parent.master_sensor_id else {
        return Err(format!(
            "{} has no master check, so there is nothing for {} to depend on; set a master check on it first",
            name_of(p),
            p.device_name
        ));
    };
    if !az.can(Action::Read, Node::Sensor(check)) {
        return Err(format!(
            "you may not read the master check of {}",
            name_of(p)
        ));
    }
    let dependent = Dependent::Device(device);
    if tree
        .dependencies
        .iter()
        .any(|d| d.dependent == dependent && d.health_check == check)
    {
        return Ok(Accepted::Already);
    }
    let now = state.now();
    let dep = Dependency {
        id: Uuid::now_v7(),
        dependent,
        health_check: check,
        created_at: now,
    };
    tree.dependencies.push(dep.clone());
    validate_tree(state, &tree).map_err(failed)?;
    sqlx::query(
        "INSERT INTO dependencies (id, dependent_sensor_id, dependent_device_id, health_check_sensor_id, created_at)
         VALUES ($1, NULL, $2, $3, $4)",
    )
    .bind(dep.id)
    .bind(device.0)
    .bind(check.0)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("the dependency could not be saved ({})", sqlx_state(&e)))?;
    let dto = DependencyDto {
        id: dep.id,
        dependent: dependent_ref(dependent),
        health_check: check.0,
        created_at: now,
    };
    Audit::new(
        state,
        ctx,
        "topology.accept",
        "dependency",
        Some(dep.id.to_string()),
    )
    .after(json!({
        "dependency": dto,
        "scan_id": scan.id.to_string(),
        "device": {"id": p.device_id, "name": p.device_name},
        "parent": {"id": parent_id, "name": p.parent_name},
        "evidence": {
            "protocol": p.protocol,
            "parent_port": p.parent_port,
            "child_port": p.child_port,
            "confidence": p.confidence,
        },
    }))
    .write_with(&mut *tx, ctx)
    .await
    .map_err(failed)?;
    tx.commit()
        .await
        .map_err(|e| format!("the dependency could not be saved ({})", sqlx_state(&e)))?;
    Ok(Accepted::Written(dep.id))
}

fn name_of(p: &StoredProposal) -> String {
    p.parent_name.clone().unwrap_or_else(|| "the parent".into())
}

/// The SQL state of a database error, which names the kind of failure without the query.
fn sqlx_state(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.into_owned()))
        .unwrap_or_else(|| "database error".into())
}
