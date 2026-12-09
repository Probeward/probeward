//! Credentials in the vault. Values go in and are never sent back: every answer, audit record
//! and error describes a credential by its id, name and kind only.
//!
//! Root readers see every credential. Others see the credentials that the nodes they can see
//! use or inherit, and where those nodes use them; nothing else is confirmed to exist.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Authz, Node};
use crate::dto::{CredentialInput, CredentialReferenceDto};
use crate::engine_config::TreeIndex;
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError, UsageRef};
use crate::extract::{Json, Path};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::CredentialId;
use probeward_store::ipnetwork::IpNetwork;
use probeward_store::vault::{CredentialMeta, NewValue};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use utoipa::ToSchema;
use uuid::Uuid;

/// A credential as the API shows it: never the value.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Credential)]
pub struct CredentialDto {
    pub id: Uuid,
    #[schema(example = "Core switches SNMP")]
    pub name: String,
    /// `snmp_v2c`, `snmp_v3`, `ssh_password`, `ssh_key`, `smtp`, `login`, `secret` or `windows`.
    #[schema(example = "snmp_v2c")]
    pub kind: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// How many settings, sensors, destinations and running discovery jobs refer to it; for a
    /// caller without a root grant, only those they can see.
    pub in_use: i64,
    /// The addresses it may be used on, as CIDR ranges; `null` for no limit. Users without
    /// `administer` may put it only on devices inside these ranges.
    #[schema(example = json!(["192.0.2.0/24"]))]
    pub allowed_ranges: Option<Vec<String>>,
    /// An administrator allows handing it to a Warden for a maintenance session. Only SSH
    /// credentials are ever handed out, and only for the session's hosts.
    pub warden_release: bool,
    /// `vault` when the value is held by Probeward, `openbao` when it is read from OpenBao.
    #[schema(example = "vault")]
    pub source: String,
    /// Where the value is read from, for a credential kept in an external store.
    pub reference: Option<CredentialReferenceDto>,
    /// When the core last read it from the external store. Remote probes that read it
    /// themselves do not change this.
    pub resolved_at: Option<DateTime<Utc>>,
}

impl From<&CredentialMeta> for CredentialDto {
    fn from(m: &CredentialMeta) -> Self {
        CredentialDto {
            id: m.id.0,
            name: m.name.clone(),
            kind: m.kind.clone(),
            created_at: m.created_at,
            updated_at: m.updated_at,
            in_use: m.in_use,
            allowed_ranges: None,
            warden_release: m.warden_release,
            source: m.source.clone(),
            reference: m.reference.as_ref().map(CredentialReferenceDto::from_model),
            resolved_at: m.resolved_at,
        }
    }
}

async fn ranges_map(state: &AppState) -> ApiResult<HashMap<CredentialId, Vec<IpNetwork>>> {
    Ok(state.vault.targets().await?.into_iter().collect())
}

fn with_ranges(
    mut dto: CredentialDto,
    ranges: &HashMap<CredentialId, Vec<IpNetwork>>,
) -> CredentialDto {
    dto.allowed_ranges = ranges
        .get(&CredentialId(dto.id))
        .map(|r| r.iter().map(ToString::to_string).collect());
    dto
}

/// The credentials the caller can see: `None` for all of them (a root reader), otherwise those
/// that the visible nodes use or inherit.
async fn visible_credentials(
    state: &AppState,
    az: &Authz,
) -> ApiResult<Option<HashSet<CredentialId>>> {
    if az.can(Action::Read, Node::Root) {
        return Ok(None);
    }
    let tree = state.store.tree().load().await?;
    let index = TreeIndex::new(&tree);
    let now = state.now();
    let nodes = tree
        .probes
        .iter()
        .map(|p| (Node::Probe(p.id), probeward_engine::NodeRef::Probe(p.id)))
        .chain(
            tree.groups
                .iter()
                .map(|g| (Node::Group(g.id), probeward_engine::NodeRef::Group(g.id))),
        )
        .chain(
            tree.devices
                .iter()
                .map(|d| (Node::Device(d.id), probeward_engine::NodeRef::Device(d.id))),
        )
        .chain(
            tree.sensors
                .iter()
                .map(|s| (Node::Sensor(s.id), probeward_engine::NodeRef::Sensor(s.id))),
        );
    let mut out = HashSet::new();
    for (node, eref) in nodes {
        if !az.sees(node) {
            continue;
        }
        if let Some(e) = index.effective(eref, now) {
            out.extend(
                [
                    e.snmp_credential.value,
                    e.ssh_credential.value,
                    e.windows_credential.value,
                    e.radius_credential.value,
                    e.vsphere_credential.value,
                    e.tls_client_credential.value,
                    e.aws_credential.value,
                    e.kubernetes_credential.value,
                    e.secret_credential.value,
                    e.login_credential.value,
                ]
                .into_iter()
                .flatten(),
            );
        }
    }
    Ok(Some(out))
}

fn usage_visible(az: &Authz, u: &UsageRef) -> bool {
    let id = u.object_id.as_deref().and_then(|i| i.parse::<Uuid>().ok());
    let node = match (u.object_type.as_str(), id) {
        ("probe", Some(i)) => Node::Probe(probeward_model::ProbeId(i)),
        ("group", Some(i)) => Node::Group(probeward_model::GroupId(i)),
        ("device", Some(i)) => Node::Device(probeward_model::DeviceId(i)),
        ("sensor", Some(i)) => Node::Sensor(probeward_model::SensorId(i)),
        _ => Node::Root,
    };
    az.sees(node)
}

/// Parse allowed ranges; a bare address is a single-address range.
fn parse_ranges(field: &str, list: &[String]) -> ApiResult<Vec<IpNetwork>> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (i, r) in list.iter().enumerate() {
        match r.trim().parse::<IpNetwork>() {
            Ok(n) => out.push(n),
            Err(_) => errors.push(FieldError::new(
                format!("{field}[{i}]"),
                "must be an address or a range like 192.0.2.0/24",
            )),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(ApiError::validation(errors))
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCredential {
    #[schema(example = "Core switches SNMP")]
    pub name: String,
    /// The value, held encrypted by Probeward. Give this or `reference`.
    #[serde(default)]
    pub credential: Option<CredentialInput>,
    /// Where to read the value from an external store instead. Give this or `credential`.
    #[serde(default)]
    pub reference: Option<CredentialReferenceDto>,
    /// Limit it to these addresses (CIDR ranges). Leave out for no limit.
    #[serde(default)]
    pub allowed_ranges: Option<Vec<String>>,
    /// Allow handing it to a Warden (SSH credentials only). Default false.
    #[serde(default)]
    pub warden_release: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCredential {
    #[serde(default)]
    pub name: Option<String>,
    /// Replaces the value, and may change the kind. Absent keeps the value. A credential kept
    /// in an external store becomes one held by Probeward.
    #[serde(default)]
    pub credential: Option<CredentialInput>,
    /// Makes it a reference to an external store, or changes where it points. Not with
    /// `credential`.
    #[serde(default)]
    pub reference: Option<CredentialReferenceDto>,
    /// Replaces the allowed ranges; `null` removes the limit, absent keeps them.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<Vec<String>>)]
    pub allowed_ranges: Option<Option<Vec<String>>>,
    /// Allow or stop handing it to a Warden; absent keeps it.
    #[serde(default)]
    pub warden_release: Option<bool>,
}

/// Where a credential is referred to.
#[derive(Debug, Serialize, ToSchema)]
pub struct CredentialUsage {
    pub usage: Vec<UsageRef>,
}

fn image(dto: &CredentialDto) -> serde_json::Value {
    serde_json::json!({
        "id": dto.id,
        "name": dto.name,
        "kind": dto.kind,
        "allowed_ranges": dto.allowed_ranges,
        "warden_release": dto.warden_release,
        "source": dto.source,
        "reference": dto.reference,
    })
}

/// The new value of a request: held, a reference, or neither. Both is refused.
fn new_value(
    credential: Option<CredentialInput>,
    reference: Option<CredentialReferenceDto>,
) -> ApiResult<Option<NewValueOwned>> {
    match (credential, reference) {
        (Some(_), Some(_)) => Err(ApiError::validation(vec![FieldError::new(
            "reference",
            "give the value or a reference to an external store, not both",
        )])),
        (Some(c), None) => {
            check_value(&c)?;
            Ok(Some(NewValueOwned::Held(c.into_model())))
        }
        (None, Some(r)) => {
            let r = r.into_model();
            let problems = r.problems();
            if !problems.is_empty() {
                return Err(ApiError::validation(
                    problems
                        .into_iter()
                        .map(|p| FieldError::new(format!("reference.{}", p.field), p.message))
                        .collect(),
                ));
            }
            Ok(Some(NewValueOwned::Reference(r)))
        }
        (None, None) => Ok(None),
    }
}

enum NewValueOwned {
    Held(probeward_model::Credential),
    Reference(probeward_model::CredentialReference),
}

impl NewValueOwned {
    fn as_new(&self) -> NewValue<'_> {
        match self {
            NewValueOwned::Held(c) => NewValue::Held(c),
            NewValueOwned::Reference(r) => NewValue::Reference(r),
        }
    }
}

fn check_value(c: &CredentialInput) -> ApiResult<()> {
    let problems = c.problems();
    if problems.is_empty() {
        return Ok(());
    }
    Err(ApiError::validation(
        problems
            .into_iter()
            .map(|(field, msg)| FieldError::new(format!("credential.{field}"), msg))
            .collect(),
    ))
}

fn check_name(name: &str) -> ApiResult<String> {
    crate::api::nodes::check_name("name", name).map_err(|f| ApiError::validation(vec![f]))
}

/// Every reference to a credential, naming the object and the field. This mirrors what the
/// vault counts as "in use", plus the global SMTP settings.
pub async fn usage_of(state: &AppState, id: CredentialId) -> ApiResult<Vec<UsageRef>> {
    let rows: Vec<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT 'probe', id::text, name, 'settings.' || key FROM probes, jsonb_each_text(settings)
             WHERE key LIKE '%credential%' AND value = $1::text
         UNION ALL SELECT 'group', id::text, name, 'settings.' || key FROM groups, jsonb_each_text(settings)
             WHERE key LIKE '%credential%' AND value = $1::text
         UNION ALL SELECT 'device', id::text, name, 'settings.' || key FROM devices, jsonb_each_text(settings)
             WHERE key LIKE '%credential%' AND value = $1::text
         UNION ALL SELECT 'sensor', id::text, name, 'settings.' || key FROM sensors, jsonb_each_text(settings)
             WHERE key LIKE '%credential%' AND value = $1::text
         UNION ALL SELECT 'sensor', id::text, name, 'params.' || key FROM sensors,
                 jsonb_each_text(CASE jsonb_typeof(params) WHEN 'object' THEN params ELSE '{}'::jsonb END)
             WHERE key LIKE '%credential%' AND value = $1::text
         UNION ALL SELECT 'destination', id::text, name, 'credential_id' FROM notification_destinations
             WHERE credential_id = $1
         UNION ALL SELECT 'discovery_job', id::text, 'discovery job ' || id::text, 'credential_ids'
             FROM discovery_jobs WHERE status IN ('queued', 'running') AND $1 = ANY(credential_ids)
         UNION ALL SELECT 'smtp_settings', NULL, 'SMTP settings', 'smtp.credential_id' FROM settings
             WHERE key = 'smtp' AND value->>'credential_id' = $1::text",
    )
    .bind(id.0)
    .fetch_all(state.store.pool())
    .await?;
    Ok(rows
        .into_iter()
        .map(|(object_type, object_id, name, field)| UsageRef {
            object_type,
            object_id,
            name,
            field,
        })
        .collect())
}

#[utoipa::path(get, path = "/api/v1/credentials", tag = "credentials",
    responses((status = 200, body = [CredentialDto])))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<Vec<CredentialDto>>> {
    let az = ctx.authz()?;
    let all = state.vault.list().await?;
    let ranges = ranges_map(&state).await?;
    let Some(visible) = visible_credentials(&state, az).await? else {
        return Ok(axum::Json(
            all.iter()
                .map(|m| with_ranges(CredentialDto::from(m), &ranges))
                .collect(),
        ));
    };
    let mut out = Vec::new();
    for m in all.iter().filter(|m| visible.contains(&m.id)) {
        let mut dto = with_ranges(CredentialDto::from(m), &ranges);
        dto.in_use = usage_of(&state, m.id)
            .await?
            .iter()
            .filter(|u| usage_visible(az, u))
            .count() as i64;
        out.push(dto);
    }
    Ok(axum::Json(out))
}

/// 404 for a credential the caller cannot see, exactly as for a missing one.
async fn require_visible(state: &AppState, az: &Authz, id: CredentialId) -> ApiResult<()> {
    match visible_credentials(state, az).await? {
        Some(v) if !v.contains(&id) => Err(crate::authz::not_found_entity("credential", id)),
        _ => Ok(()),
    }
}

#[utoipa::path(get, path = "/api/v1/credentials/{id}", tag = "credentials",
    params(("id" = Uuid, Path, description = "Credential id")),
    responses((status = 200, body = CredentialDto), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<CredentialDto>> {
    let az = ctx.authz()?;
    let id = CredentialId(id);
    require_visible(&state, az, id).await?;
    let m = state.vault.meta(id).await?;
    let mut dto = with_ranges(CredentialDto::from(&m), &ranges_map(&state).await?);
    if !az.can(Action::Read, Node::Root) {
        dto.in_use = usage_of(&state, id)
            .await?
            .iter()
            .filter(|u| usage_visible(az, u))
            .count() as i64;
    }
    Ok(axum::Json(dto))
}

#[utoipa::path(get, path = "/api/v1/credentials/{id}/usage", tag = "credentials",
    params(("id" = Uuid, Path, description = "Credential id")),
    responses((status = 200, body = CredentialUsage), (status = 404, body = ErrorBody)))]
pub async fn usage(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<CredentialUsage>> {
    let az = ctx.authz()?;
    let id = CredentialId(id);
    require_visible(&state, az, id).await?;
    state.vault.meta(id).await?;
    let mut usage = usage_of(&state, id).await?;
    if !az.can(Action::Read, Node::Root) {
        usage.retain(|u| usage_visible(az, u));
    }
    Ok(axum::Json(CredentialUsage { usage }))
}

#[utoipa::path(post, path = "/api/v1/credentials", tag = "credentials", request_body = CreateCredential,
    responses((status = 201, body = CredentialDto), (status = 400, body = ErrorBody),
              (status = 409, description = "The name is taken", body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateCredential>,
) -> ApiResult<(StatusCode, axum::Json<CredentialDto>)> {
    let name = check_name(&body.name)?;
    let value = new_value(body.credential, body.reference)?.ok_or_else(|| {
        ApiError::validation(vec![FieldError::new(
            "credential",
            "give the value, or a reference to an external store",
        )])
    })?;
    let ranges = body
        .allowed_ranges
        .as_deref()
        .map(|r| parse_ranges("allowed_ranges", r))
        .transpose()?;
    let m = state
        .vault
        .create_value(&name, value.as_new(), state.now())
        .await?;
    if let Some(r) = &ranges {
        state.vault.set_targets(m.id, Some(r)).await?;
    }
    let m = if body.warden_release {
        state
            .vault
            .set_warden_release(m.id, true, state.now())
            .await?
    } else {
        m
    };
    let dto = with_ranges(CredentialDto::from(&m), &ranges_map(&state).await?);
    Audit::new(
        &state,
        &ctx,
        "credential.create",
        "credential",
        Some(dto.id.to_string()),
    )
    .after(image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

#[utoipa::path(patch, path = "/api/v1/credentials/{id}", tag = "credentials", request_body = UpdateCredential,
    params(("id" = Uuid, Path, description = "Credential id")),
    responses((status = 200, body = CredentialDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, description = "The name is taken", body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateCredential>,
) -> ApiResult<axum::Json<CredentialDto>> {
    let id = CredentialId(id);
    let before = with_ranges(
        CredentialDto::from(&state.vault.meta(id).await?),
        &ranges_map(&state).await?,
    );
    let name = body.name.as_deref().map(check_name).transpose()?;
    if name.is_none()
        && body.credential.is_none()
        && body.reference.is_none()
        && body.allowed_ranges.is_none()
        && body.warden_release.is_none()
    {
        return Err(ApiError::validation(vec![FieldError::new(
            "name",
            "give a new name, a new credential, new allowed ranges, whether a Warden may have \
             it, or several",
        )]));
    }
    let ranges = match &body.allowed_ranges {
        Some(Some(r)) => Some(Some(parse_ranges("allowed_ranges", r)?)),
        Some(None) => Some(None),
        None => None,
    };
    let value = new_value(body.credential, body.reference)?;
    let replaced = value.is_some();
    let m = if name.is_some() || value.is_some() {
        state
            .vault
            .update_value(
                id,
                name.as_deref(),
                value.as_ref().map(NewValueOwned::as_new),
                state.now(),
            )
            .await?
    } else {
        state.vault.meta(id).await?
    };
    if let Some(r) = &ranges {
        state.vault.set_targets(id, r.as_deref()).await?;
    }
    let m = match body.warden_release {
        Some(w) if w != m.warden_release => {
            state.vault.set_warden_release(id, w, state.now()).await?
        }
        _ => m,
    };
    let after = with_ranges(CredentialDto::from(&m), &ranges_map(&state).await?);
    let mut after_image = image(&after);
    if let Some(o) = after_image.as_object_mut() {
        o.insert("value_replaced".into(), replaced.into());
    }
    Audit::new(
        &state,
        &ctx,
        "credential.update",
        "credential",
        Some(id.to_string()),
    )
    .before(image(&before))
    .after(after_image)
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(after))
}

#[utoipa::path(delete, path = "/api/v1/credentials/{id}", tag = "credentials",
    params(("id" = Uuid, Path, description = "Credential id")),
    responses((status = 204, description = "Deleted"), (status = 404, body = ErrorBody),
              (status = 409, description = "Still in use; `usage` says where", body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let id = CredentialId(id);
    let before = CredentialDto::from(&state.vault.meta(id).await?);
    let used = usage_of(&state, id).await?;
    if !used.is_empty() {
        return Err(in_use(used));
    }
    match state.vault.delete(id).await {
        Ok(()) => {}
        Err(probeward_store::Error::InUse { .. }) => {
            return Err(in_use(usage_of(&state, id).await?));
        }
        Err(e) => return Err(e.into()),
    }
    Audit::new(
        &state,
        &ctx,
        "credential.delete",
        "credential",
        Some(id.to_string()),
    )
    .before(image(&before))
    .write(&state, &ctx)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn in_use(usage: Vec<UsageRef>) -> ApiError {
    let n = usage.len();
    ApiError::conflict(
        "in_use",
        format!(
            "the credential is still used in {n} place{}; remove those references first",
            if n == 1 { "" } else { "s" }
        ),
    )
    .with_usage(usage)
}
