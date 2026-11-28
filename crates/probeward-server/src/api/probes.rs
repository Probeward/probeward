//! Remote probes: create one with a pairing token, list them with their connection and buffer
//! state, issue a new token, revoke, delete and switch self-update. Devices move between
//! probes with `POST /api/v1/devices/{id}/move`. See `docs/probes.md`.
//!
//! The pairing token is returned once, by the request that creates it, and never again: the
//! database keeps only its hash, and the audit log records that a token was issued, not the
//! token.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::events::ServerEvent;
use crate::extract::{Json, Path};
use crate::probe::pki::{PairingToken, fingerprint, generate_ca};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::ProbeId;
use probeward_store::RemoteProbe;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// How long a pairing token can be used.
pub const TOKEN_TTL: TimeDelta = TimeDelta::hours(1);

/// A clock difference above this is shown as a warning.
pub const CLOCK_SKEW_WARNING_MS: i64 = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeConnection {
    /// The probe inside the core.
    Local,
    /// Created; no probe has used its pairing token yet.
    NotPaired,
    Connected,
    /// Paired, with no session now.
    Disconnected,
    /// The core refused its last attempt (incompatible version); `refusal` says why.
    Refused,
    Revoked,
    /// Not shown: the caller sees this probe only as the path to a branch below it.
    Hidden,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ProbeBuffer {
    /// Samples held on the probe, not yet acknowledged by the core.
    pub samples: i64,
    pub bytes: i64,
    pub cap_bytes: i64,
    /// Samples dropped because the buffer was full, oldest first, since the probe was paired.
    pub lost_samples: i64,
    pub lost_from: Option<DateTime<Utc>>,
    pub lost_until: Option<DateTime<Utc>>,
    /// Buffered samples written to history after reconnecting.
    pub replayed_samples: i64,
    /// Samples received again that history already had (retransmissions); not stored twice.
    pub duplicate_samples: i64,
    /// Samples refused: stamped too far in the future, older than retention, or of a sensor
    /// the core no longer has.
    pub rejected_samples: i64,
    /// Polls the probe skipped because it restarted while disconnected and holds no
    /// credentials (they are kept in memory only).
    pub skipped_polls: i64,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = ProbeInfo)]
pub struct ProbeDto {
    pub id: Uuid,
    pub name: String,
    pub is_local: bool,
    pub connection: ProbeConnection,
    pub paired_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub certificate_not_after: Option<DateTime<Utc>>,
    pub auto_update: bool,
    pub connected_since: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub version: Option<String>,
    pub protocol_version: Option<i32>,
    /// e.g. `x86_64-unknown-linux-musl`.
    pub target: Option<String>,
    /// What the probe runs on. Native WMI is only possible under a `windows` probe.
    pub platform: ProbePlatform,
    /// Why the core refused the probe, if it did.
    pub refusal: Option<String>,
    /// The probe's clock minus the core's, in milliseconds. Samples are stamped in core time
    /// either way; a large value points at a probe without time synchronisation.
    pub clock_offset_ms: Option<i64>,
    pub clock_skew_warning: bool,
    pub buffer: ProbeBuffer,
    /// The last self-update attempt.
    pub update_status: Option<String>,
    pub devices: i64,
    pub groups: i64,
}

/// The operating system a probe runs on, from the build target it reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbePlatform {
    Linux,
    Windows,
    /// A remote probe that has not connected yet.
    Unknown,
}

/// The local probe is the core, which runs on Linux; a remote probe says its target.
pub fn platform_of(is_local: bool, target: Option<&str>) -> ProbePlatform {
    match target {
        _ if is_local => ProbePlatform::Linux,
        Some(t) if t.contains("windows") => ProbePlatform::Windows,
        Some(t) if t.contains("linux") => ProbePlatform::Linux,
        _ => ProbePlatform::Unknown,
    }
}

/// A probe's connection state from its remote row (`None`: the local probe).
pub fn connection_of(r: Option<&RemoteProbe>) -> ProbeConnection {
    match r {
        None => ProbeConnection::Local,
        Some(r) if r.revoked_at.is_some() => ProbeConnection::Revoked,
        Some(r) if r.paired_at.is_none() => ProbeConnection::NotPaired,
        Some(r) if r.status.connected => ProbeConnection::Connected,
        Some(r) if r.status.refusal.is_some() => ProbeConnection::Refused,
        Some(_) => ProbeConnection::Disconnected,
    }
}

fn dto(p: &probeward_store::Probe, r: Option<&RemoteProbe>, devices: i64, groups: i64) -> ProbeDto {
    let s = r.map(|r| r.status.clone()).unwrap_or_default();
    let connection = connection_of(r);
    ProbeDto {
        id: p.id.0,
        name: p.name.clone(),
        is_local: p.is_local,
        connection,
        paired_at: r.and_then(|r| r.paired_at),
        revoked_at: r.and_then(|r| r.revoked_at),
        certificate_not_after: r.and_then(|r| r.cert_not_after),
        auto_update: r.is_some_and(|r| r.auto_update),
        connected_since: s.connected_since,
        last_seen: s.last_seen,
        version: s.probe_version.clone(),
        protocol_version: s.protocol_version,
        target: s.target.clone(),
        platform: platform_of(p.is_local, s.target.as_deref()),
        refusal: s.refusal.clone(),
        clock_offset_ms: s.clock_offset_ms,
        clock_skew_warning: s
            .clock_offset_ms
            .is_some_and(|o| o.abs() > CLOCK_SKEW_WARNING_MS),
        buffer: ProbeBuffer {
            samples: s.buffered_samples,
            bytes: s.buffered_bytes,
            cap_bytes: s.buffer_cap_bytes,
            lost_samples: s.lost_samples,
            lost_from: s.lost_from,
            lost_until: s.lost_until,
            replayed_samples: s.replayed_samples,
            duplicate_samples: s.duplicate_samples,
            rejected_samples: s.rejected_samples,
            skipped_polls: s.skipped_polls,
        },
        update_status: s.update_status.clone(),
        devices,
        groups,
    }
}

/// Every probe, local and remote, in tree order.
pub async fn all_probes(state: &AppState) -> ApiResult<Vec<ProbeDto>> {
    let tree = state.store.tree().load().await?;
    let remote = state.store.probes().all().await?;
    Ok(tree
        .probes
        .iter()
        .map(|p| {
            let devices = tree.devices.iter().filter(|d| d.probe_id == p.id).count() as i64;
            let groups = tree.groups.iter().filter(|g| g.probe_id == p.id).count() as i64;
            dto(
                p,
                remote.iter().find(|r| r.probe_id == p.id),
                devices,
                groups,
            )
        })
        .collect())
}

async fn one(state: &AppState, id: ProbeId) -> ApiResult<ProbeDto> {
    all_probes(state)
        .await?
        .into_iter()
        .find(|p| p.id == id.0)
        .ok_or_else(|| ApiError::not_found("there is no such probe"))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProbe {
    #[schema(example = "Branch office")]
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PairingTokenDto {
    pub probe: ProbeDto,
    /// Give this to the probe (`PROBEWARD_PROBE_PAIRING_TOKEN`). Shown once: only its hash is
    /// stored. It can be used once, until `expires_at`.
    pub pairing_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdate {
    pub enabled: bool,
}

/// Issue a token for `probe`, after the probe CA exists (the token pins it).
async fn issue(state: &AppState, ctx: &Ctx, probe: ProbeId) -> ApiResult<(String, DateTime<Utc>)> {
    let now = state.now();
    let ca = state
        .vault
        .probe_ca(now, || generate_ca(now))
        .await
        .map_err(|e| ApiError::internal(format!("cannot load the probe CA: {e}")))?;
    let token = PairingToken::generate(&fingerprint(&ca.cert_der)).map_err(ApiError::internal)?;
    let expires = now + TOKEN_TTL;
    let by = ctx.user().ok().map(|u| u.id);
    state
        .store
        .probes()
        .issue_token(probe, &token.hash(), now, expires, by)
        .await?;
    Ok((token.encode().to_string(), expires))
}

fn changed(state: &AppState, probe: ProbeId) {
    state
        .events
        .publish(ServerEvent::ProbeChanged { probe_id: probe.0 });
}

#[utoipa::path(get, path = "/api/v1/probes", tag = "probes",
    responses((status = 200, body = [ProbeDto])))]
pub async fn list(State(state): State<AppState>, ctx: Ctx) -> ApiResult<axum::Json<Vec<ProbeDto>>> {
    let az = ctx.authz()?;
    az.mark();
    // A probe is listed to those who see it whole; its counts then cover only what they see.
    let mut all = all_probes(&state).await?;
    all.retain(|p| az.sees(crate::authz::Node::Probe(probeward_model::ProbeId(p.id))));
    Ok(axum::Json(all))
}

#[utoipa::path(post, path = "/api/v1/probes", tag = "probes", request_body = CreateProbe,
    responses((status = 201, description = "Created, with its one-time pairing token", body = PairingTokenDto),
              (status = 400, body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateProbe>,
) -> ApiResult<(StatusCode, axum::Json<PairingTokenDto>)> {
    let name = crate::api::nodes::check_name("name", &body.name)
        .map_err(|f| ApiError::validation(vec![f]))?;
    let p = state.store.probes().create(&name, state.now()).await?;
    let (token, expires_at) = issue(&state, &ctx, p.id).await?;
    let probe = one(&state, p.id).await?;
    Audit::new(
        &state,
        &ctx,
        "probe.create",
        "probe",
        Some(p.id.to_string()),
    )
    .after(serde_json::json!({ "probe": &probe, "pairing_token_expires_at": expires_at }))
    .write(&state, &ctx)
    .await?;
    crate::api::publish_tree_changed(&state).await;
    changed(&state, p.id);
    Ok((
        StatusCode::CREATED,
        axum::Json(PairingTokenDto {
            probe,
            pairing_token: token,
            expires_at,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/probes/{id}/pairing-token", tag = "probes",
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 200, description = "A new one-time token; earlier unused ones stop working. Pairing with it replaces the probe's certificate and clears a revocation.", body = PairingTokenDto),
              (status = 400, description = "The local probe needs no pairing", body = ErrorBody),
              (status = 404, body = ErrorBody)))]
pub async fn pairing_token(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<PairingTokenDto>> {
    let id = ProbeId(id);
    let (token, expires_at) = issue(&state, &ctx, id).await?;
    Audit::new(
        &state,
        &ctx,
        "probe.pairing_token",
        "probe",
        Some(id.to_string()),
    )
    .after(serde_json::json!({ "pairing_token_expires_at": expires_at }))
    .write(&state, &ctx)
    .await?;
    changed(&state, id);
    Ok(axum::Json(PairingTokenDto {
        probe: one(&state, id).await?,
        pairing_token: token,
        expires_at,
    }))
}

#[utoipa::path(post, path = "/api/v1/probes/{id}/revoke", tag = "probes",
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 200, description = "Revoked: its certificate is refused from now on and its session is dropped at once. It must be assumed to have seen the credentials of its sensors.", body = ProbeDto),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "Already revoked", body = ErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<ProbeDto>> {
    let id = ProbeId(id);
    let before = one(&state, id).await?;
    let by = ctx.user().ok().map(|u| u.id);
    state.store.probes().revoke(id, by, state.now()).await?;
    let after = one(&state, id).await?;
    Audit::new(&state, &ctx, "probe.revoke", "probe", Some(id.to_string()))
        .before(&before)
        .after(&after)
        .write(&state, &ctx)
        .await?;
    changed(&state, id);
    Ok(axum::Json(after))
}

#[utoipa::path(put, path = "/api/v1/probes/{id}/auto-update", tag = "probes", request_body = AutoUpdate,
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 200, body = ProbeDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody)))]
pub async fn auto_update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<AutoUpdate>,
) -> ApiResult<axum::Json<ProbeDto>> {
    let id = ProbeId(id);
    let before = one(&state, id).await?;
    state
        .store
        .probes()
        .set_auto_update(id, body.enabled, state.now())
        .await?;
    let after = one(&state, id).await?;
    Audit::new(
        &state,
        &ctx,
        "probe.auto_update",
        "probe",
        Some(id.to_string()),
    )
    .before(&before)
    .after(&after)
    .write(&state, &ctx)
    .await?;
    changed(&state, id);
    Ok(axum::Json(after))
}

#[utoipa::path(delete, path = "/api/v1/probes/{id}", tag = "probes",
    params(("id" = Uuid, Path, description = "Probe id")),
    responses((status = 204, description = "Deleted; a connected probe is dropped"),
              (status = 400, description = "The local probe cannot be deleted", body = ErrorBody),
              (status = 404, body = ErrorBody),
              (status = 409, description = "Groups or devices are still under it; move them first", body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let id = ProbeId(id);
    let before = one(&state, id).await?;
    let _change = crate::api::access_change(&state).await;
    state.store.probes().delete(id).await?;
    Audit::new(&state, &ctx, "probe.delete", "probe", Some(id.to_string()))
        .before(&before)
        .write(&state, &ctx)
        .await?;
    crate::api::publish_tree_changed(&state).await;
    changed(&state, id);
    Ok(StatusCode::NO_CONTENT)
}
