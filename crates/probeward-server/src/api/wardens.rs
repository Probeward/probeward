//! The administrator's side of the Warden: registering Wardens, the switch for all of them,
//! playbooks, and the maintenance sessions with their approval.
//!
//! Everything here needs `administer` on the root, except reading sessions, which anyone who
//! may read the incident's sensor can do. A Warden's token is shown once, when it is created or
//! rotated; only its hash is kept. No answer and no audit record carries a credential value:
//! sessions name credentials by id.

use crate::api::{VersionParam, decode_cursor, encode_cursor, split_list};
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::Node;
use crate::dto::{
    HarnessKindDto, PlaybookDto, ProposalDto, SessionEventKindDto, SessionHostDto,
    SessionOutcomeDto, SessionStateDto, WardenModeDto, mirror, page_limit,
};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError, UsageRef};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use crate::wardens::{self, EXECUTE_CLAIM_WITHIN};
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::{
    IncidentId, Playbook, PlaybookId, ProbeId, SensorId, SessionId, SessionState, WardenId,
};
use probeward_store::{
    Actor, MaintenanceSession, NewWarden, OPEN_STATES, SessionChange, SessionCursor, SessionQuery,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

fn decided_by(ctx: &Ctx) -> ApiResult<(probeward_model::UserId, String)> {
    match ctx.actor() {
        Actor::User { id, name } => Ok((id, name)),
        Actor::System => Err(ApiError::unauthenticated("log in first")),
    }
}

async fn warden_dto(state: &AppState, w: &probeward_store::Warden) -> ApiResult<WardenDto> {
    let probe = state.store.tree().probe(w.probe_id).await?;
    Ok(WardenDto::new(w, probe.name))
}

fn audit_image(w: &WardenDto) -> serde_json::Value {
    serde_json::json!({
        "id": w.id,
        "probe_id": w.probe_id,
        "name": w.name,
        "enabled": w.enabled,
        "token_prefix": w.token_prefix,
    })
}

// Wardens -----------------------------------------------------------------------------------------

#[utoipa::path(get, path = "/api/v1/wardens", tag = "wardens",
    responses((status = 200, body = [WardenDto])))]
pub async fn list(
    State(state): State<AppState>,
    _ctx: Ctx,
) -> ApiResult<axum::Json<Vec<WardenDto>>> {
    let mut out = Vec::new();
    for w in state.store.wardens().list().await? {
        out.push(warden_dto(&state, &w).await?);
    }
    Ok(axum::Json(out))
}

fn check_warden_name(name: &str) -> ApiResult<String> {
    crate::api::nodes::check_name("name", name).map_err(|f| ApiError::validation(vec![f]))
}

#[utoipa::path(post, path = "/api/v1/wardens", tag = "wardens", request_body = CreateWarden,
    responses((status = 201, description = "The token is in `token` and is shown only now", body = WardenWithToken),
              (status = 400, body = ErrorBody),
              (status = 409, description = "The probe already has a Warden", body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateWarden>,
) -> ApiResult<(StatusCode, axum::Json<WardenWithToken>)> {
    let probe = match state.store.tree().probe(ProbeId(body.probe_id)).await {
        Ok(p) => p,
        Err(probeward_store::Error::NotFound { .. }) => {
            return Err(ApiError::field("probe_id", "there is no such probe"));
        }
        Err(e) => return Err(e.into()),
    };
    let name = match &body.name {
        Some(n) => check_warden_name(n)?,
        None => format!("Warden on {}", probe.name),
    };
    let token = crate::api::warden::new_token()?;
    let w = state
        .store
        .wardens()
        .create(&NewWarden {
            id: WardenId::new(),
            probe_id: probe.id,
            name,
            token_hash: token.hash,
            token_prefix: token.prefix.clone(),
            created_at: state.now(),
        })
        .await?;
    let dto = WardenDto::new(&w, probe.name);
    Audit::new(
        &state,
        &ctx,
        "warden.create",
        "warden",
        Some(w.id.to_string()),
    )
    .after(audit_image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(WardenWithToken {
            warden: dto,
            token: token.secret.to_string(),
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/wardens/{id}/token", tag = "wardens",
    params(("id" = Uuid, Path, description = "Warden id")),
    responses((status = 200, description = "The new token is in `token` and is shown only now; the old one stops working at once", body = WardenWithToken),
              (status = 404, body = ErrorBody)))]
pub async fn rotate_token(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<WardenWithToken>> {
    let id = WardenId(id);
    let before = warden_dto(&state, &state.store.wardens().get(id).await?).await?;
    let token = crate::api::warden::new_token()?;
    let w = state
        .store
        .wardens()
        .rotate_token(id, &token.hash, &token.prefix, state.now())
        .await?;
    let dto = warden_dto(&state, &w).await?;
    Audit::new(
        &state,
        &ctx,
        "warden.token_rotate",
        "warden",
        Some(id.to_string()),
    )
    .before(audit_image(&before))
    .after(audit_image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(WardenWithToken {
        warden: dto,
        token: token.secret.to_string(),
    }))
}

#[utoipa::path(patch, path = "/api/v1/wardens/{id}", tag = "wardens", request_body = UpdateWarden,
    params(("id" = Uuid, Path, description = "Warden id")),
    responses((status = 200, description = "Disabling ends the Warden's open sessions", body = WardenDto),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateWarden>,
) -> ApiResult<axum::Json<WardenDto>> {
    let id = WardenId(id);
    let name = body.name.as_deref().map(check_warden_name).transpose()?;
    if name.is_none() && body.enabled.is_none() {
        return Err(ApiError::field(
            "enabled",
            "give a new name, enabled, or both",
        ));
    }
    let before = warden_dto(&state, &state.store.wardens().get(id).await?).await?;
    let w = state
        .store
        .wardens()
        .update(id, name.as_deref(), body.enabled)
        .await?;
    let now = state.now();
    if before.enabled && !w.enabled {
        wardens::stop_warden(
            &state.store,
            &state.events,
            id,
            "the Warden was disabled",
            now,
        )
        .await?;
    }
    let dto = warden_dto(&state, &w).await?;
    Audit::new(
        &state,
        &ctx,
        "warden.update",
        "warden",
        Some(id.to_string()),
    )
    .before(audit_image(&before))
    .after(audit_image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(dto))
}

#[utoipa::path(delete, path = "/api/v1/wardens/{id}", tag = "wardens",
    params(("id" = Uuid, Path, description = "Warden id")),
    responses((status = 204, description = "Deleted; its open sessions were cancelled and its finished ones kept"),
              (status = 404, body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let id = WardenId(id);
    let before = warden_dto(&state, &state.store.wardens().get(id).await?).await?;
    wardens::stop_warden(
        &state.store,
        &state.events,
        id,
        "the Warden was deleted",
        state.now(),
    )
    .await?;
    state.store.wardens().delete(id).await?;
    Audit::new(
        &state,
        &ctx,
        "warden.delete",
        "warden",
        Some(id.to_string()),
    )
    .before(audit_image(&before))
    .write(&state, &ctx)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// The switch --------------------------------------------------------------------------------------

#[utoipa::path(get, path = "/api/v1/settings/warden", tag = "wardens",
    responses((status = 200, body = WardenSwitch)))]
pub async fn get_switch(
    State(state): State<AppState>,
    _ctx: Ctx,
) -> ApiResult<axum::Json<WardenSwitch>> {
    Ok(axum::Json(WardenSwitch {
        enabled: state.store.settings().wardens_enabled().await?,
    }))
}

#[utoipa::path(put, path = "/api/v1/settings/warden", tag = "wardens", request_body = WardenSwitch,
    responses((status = 200, description = "Off cancels every session that has not ended and tells Wardens at work to stop", body = WardenSwitchResult),
              (status = 400, body = ErrorBody)))]
pub async fn put_switch(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<WardenSwitch>,
) -> ApiResult<axum::Json<WardenSwitchResult>> {
    let before = state.store.settings().wardens_enabled().await?;
    let cancelled = wardens::switch(&state.store, &state.events, body.enabled, state.now()).await?;
    Audit::new(
        &state,
        &ctx,
        "settings.warden",
        "settings",
        Some("wardens_enabled".into()),
    )
    .before(serde_json::json!({"enabled": before}))
    .after(serde_json::json!({"enabled": body.enabled, "sessions_cancelled": cancelled}))
    .write(&state, &ctx)
    .await?;
    state
        .events
        .publish(crate::events::ServerEvent::SettingsChanged);
    Ok(axum::Json(WardenSwitchResult {
        enabled: body.enabled,
        sessions_cancelled: cancelled as u64,
    }))
}

// Playbooks ---------------------------------------------------------------------------------------

/// Validate a playbook: its own rules, and the devices it names must exist.
async fn check_playbook(state: &AppState, dto: &PlaybookDto) -> ApiResult<Playbook> {
    let p: Playbook = mirror(dto).ok_or_else(|| ApiError::bad_request("not a playbook"))?;
    if let Err(e) = p.validate() {
        return Err(ApiError::validation(vec![FieldError::new(
            "playbook",
            e.to_string(),
        )]));
    }
    let mut errors = Vec::new();
    for (i, h) in p.hosts.iter().enumerate() {
        match state.store.tree().device(h.device).await {
            Ok(_) => {}
            Err(probeward_store::Error::NotFound { .. }) => errors.push(FieldError::new(
                format!("playbook.hosts[{i}].device"),
                "refers to a device that does not exist",
            )),
            Err(e) => return Err(e.into()),
        }
    }
    if errors.is_empty() {
        Ok(p)
    } else {
        Err(ApiError::validation(errors))
    }
}

fn playbook_image(p: &StoredPlaybookDto) -> serde_json::Value {
    serde_json::to_value(p).unwrap_or_default()
}

#[utoipa::path(get, path = "/api/v1/playbooks", tag = "wardens",
    responses((status = 200, body = [StoredPlaybookDto])))]
pub async fn list_playbooks(
    State(state): State<AppState>,
    _ctx: Ctx,
) -> ApiResult<axum::Json<Vec<StoredPlaybookDto>>> {
    Ok(axum::Json(
        state
            .store
            .playbooks()
            .list()
            .await?
            .iter()
            .map(StoredPlaybookDto::from)
            .collect(),
    ))
}

#[utoipa::path(get, path = "/api/v1/playbooks/{id}", tag = "wardens",
    params(("id" = Uuid, Path, description = "Playbook id")),
    responses((status = 200, body = StoredPlaybookDto), (status = 404, body = ErrorBody)))]
pub async fn get_playbook(
    State(state): State<AppState>,
    _ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<StoredPlaybookDto>> {
    let p = state.store.playbooks().get(PlaybookId(id)).await?;
    Ok(axum::Json(StoredPlaybookDto::from(&p)))
}

#[utoipa::path(post, path = "/api/v1/playbooks", tag = "wardens", request_body = PlaybookDto,
    responses((status = 201, body = StoredPlaybookDto), (status = 400, body = ErrorBody),
              (status = 409, description = "The name is taken", body = ErrorBody)))]
pub async fn create_playbook(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<PlaybookDto>,
) -> ApiResult<(StatusCode, axum::Json<StoredPlaybookDto>)> {
    let p = check_playbook(&state, &body).await?;
    let stored = state
        .store
        .playbooks()
        .create(PlaybookId::new(), &p, state.now())
        .await?;
    let dto = StoredPlaybookDto::from(&stored);
    Audit::new(
        &state,
        &ctx,
        "playbook.create",
        "playbook",
        Some(dto.id.to_string()),
    )
    .after(playbook_image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

#[utoipa::path(put, path = "/api/v1/playbooks/{id}", tag = "wardens", request_body = UpdatePlaybook,
    params(("id" = Uuid, Path, description = "Playbook id")),
    responses((status = 200, description = "Sessions already created keep the playbook they were made with", body = StoredPlaybookDto),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "The name is taken, or a version conflict", body = ErrorBody)))]
pub async fn update_playbook(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePlaybook>,
) -> ApiResult<axum::Json<StoredPlaybookDto>> {
    let id = PlaybookId(id);
    let before = StoredPlaybookDto::from(&state.store.playbooks().get(id).await?);
    let p = check_playbook(&state, &body.playbook).await?;
    let after = match state
        .store
        .playbooks()
        .update(id, body.version, &p, state.now())
        .await
    {
        Ok(a) => a,
        Err(probeward_store::Error::VersionConflict { .. }) => {
            return Err(ApiError::version_conflict(
                "the playbook was changed by someone else; reload it and try again",
                Some(before.version),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let dto = StoredPlaybookDto::from(&after);
    Audit::new(
        &state,
        &ctx,
        "playbook.update",
        "playbook",
        Some(id.to_string()),
    )
    .before(playbook_image(&before))
    .after(playbook_image(&dto))
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(dto))
}

#[utoipa::path(delete, path = "/api/v1/playbooks/{id}", tag = "wardens",
    params(("id" = Uuid, Path, description = "Playbook id"), VersionParam),
    responses((status = 204, description = "Deleted"), (status = 404, body = ErrorBody),
              (status = 409, description = "Still named by a node's Warden policy (see `usage`), or a version conflict", body = ErrorBody)))]
pub async fn delete_playbook(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Query(v): Query<VersionParam>,
) -> ApiResult<StatusCode> {
    let id = PlaybookId(id);
    let before = StoredPlaybookDto::from(&state.store.playbooks().get(id).await?);
    if before.version != v.version {
        return Err(ApiError::version_conflict(
            "the playbook was changed by someone else; reload it and try again",
            Some(before.version),
        ));
    }
    let used = state.store.playbooks().usage(id).await?;
    if !used.is_empty() {
        let n = used.len();
        let usage = used
            .into_iter()
            .map(|u| UsageRef {
                object_type: u.node_kind,
                object_id: Some(u.node_id.to_string()),
                name: u.name,
                field: "settings.warden.playbook".into(),
            })
            .collect();
        return Err(ApiError::conflict(
            "in_use",
            format!(
                "the playbook is named in the Warden policy of {n} node{}; change those first",
                if n == 1 { "" } else { "s" }
            ),
        )
        .with_usage(usage));
    }
    match state.store.playbooks().delete(id, v.version).await {
        Ok(_) => {}
        Err(probeward_store::Error::VersionConflict { .. }) => {
            return Err(ApiError::version_conflict(
                "the playbook was changed by someone else; reload it and try again",
                None,
            ));
        }
        Err(e) => return Err(e.into()),
    }
    Audit::new(
        &state,
        &ctx,
        "playbook.delete",
        "playbook",
        Some(id.to_string()),
    )
    .before(playbook_image(&before))
    .write(&state, &ctx)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// Sessions ----------------------------------------------------------------------------------------

fn parse_states(s: &Option<String>) -> ApiResult<Option<Vec<SessionState>>> {
    match split_list(s) {
        None => Ok(None),
        Some(list) => list
            .iter()
            .map(|n| {
                SessionState::parse(n).ok_or_else(|| {
                    ApiError::field("state", format!("`{n}` is not a session state"))
                })
            })
            .collect::<ApiResult<Vec<_>>>()
            .map(Some),
    }
}

fn session_cursor(c: &Option<String>) -> ApiResult<Option<SessionCursor>> {
    match c {
        None => Ok(None),
        Some(c) => {
            let (at, key) = decode_cursor(c)?;
            let id = key
                .parse::<Uuid>()
                .map_err(|_| ApiError::field("cursor", "is not a cursor returned by this API"))?;
            Ok(Some(SessionCursor {
                at,
                id: SessionId(id),
            }))
        }
    }
}

#[utoipa::path(get, path = "/api/v1/maintenance-sessions", tag = "wardens",
    params(SessionParams),
    responses((status = 200, body = MaintenanceSessionPage), (status = 400, body = ErrorBody)))]
pub async fn list_sessions(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<SessionParams>,
) -> ApiResult<axum::Json<MaintenanceSessionPage>> {
    let az = ctx.authz()?;
    if let Some(s) = p.sensor_id {
        az.require(crate::authz::Action::Read, Node::Sensor(SensorId(s)))?;
    }
    let page = state
        .store
        .maintenance_sessions()
        .list(&SessionQuery {
            incident: p.incident_id.map(IncidentId),
            sensor: p.sensor_id.map(SensorId),
            states: parse_states(&p.state)?,
            after: session_cursor(&p.cursor)?,
            limit: page_limit(p.limit),
            visible: az.visible(),
        })
        .await?;
    Ok(axum::Json(MaintenanceSessionPage {
        items: page.items.iter().map(MaintenanceSessionDto::from).collect(),
        next_cursor: page.next.map(|c| encode_cursor(c.at, &c.id.0.to_string())),
    }))
}

async fn detail(state: &AppState, s: &MaintenanceSession) -> ApiResult<MaintenanceSessionDetail> {
    let events = state.store.maintenance_sessions().events(s.id).await?;
    Ok(MaintenanceSessionDetail {
        session: MaintenanceSessionDto::from(s),
        events: events.iter().map(SessionEventDto::from).collect(),
    })
}

#[utoipa::path(get, path = "/api/v1/maintenance-sessions/{id}", tag = "wardens",
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, body = MaintenanceSessionDetail), (status = 404, body = ErrorBody)))]
pub async fn get_session(
    State(state): State<AppState>,
    _ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<MaintenanceSessionDetail>> {
    let s = state
        .store
        .maintenance_sessions()
        .get(SessionId(id))
        .await?;
    Ok(axum::Json(detail(&state, &s).await?))
}

fn moved_elsewhere(s: Option<MaintenanceSession>) -> ApiResult<MaintenanceSession> {
    s.ok_or_else(|| ApiError::conflict("session_state", "the session changed meanwhile; reload it"))
}

async fn audit_session(
    state: &AppState,
    ctx: &Ctx,
    action: &str,
    before: &MaintenanceSession,
    after: &MaintenanceSession,
) -> ApiResult<()> {
    let image = |s: &MaintenanceSession| {
        serde_json::json!({
            "state": s.state.as_str(),
            "incident_id": s.incident_id,
            "sensor_id": s.sensor_id,
            "proposal": s.proposal.as_ref().map(|p| &p.action),
            "reason": s.reason,
        })
    };
    Audit::new(
        state,
        ctx,
        action,
        "maintenance_session",
        Some(before.id.to_string()),
    )
    .before(image(before))
    .after(image(after))
    .write(state, ctx)
    .await
}

#[utoipa::path(post, path = "/api/v1/maintenance-sessions/{id}/approve", tag = "wardens",
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, description = "The Warden will carry out the proposed action; it must take it up within 10 minutes", body = MaintenanceSessionDetail),
              (status = 404, body = ErrorBody),
              (status = 409, description = "Not awaiting approval, the action is gone, or Wardens are switched off", body = ErrorBody)))]
pub async fn approve(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<MaintenanceSessionDetail>> {
    let s = state
        .store
        .maintenance_sessions()
        .get(SessionId(id))
        .await?;
    let now = state.now();
    if s.state != SessionState::AwaitingApproval || s.deadline_at <= now {
        return Err(ApiError::conflict(
            "session_state",
            format!(
                "only a proposal awaiting approval can be approved; this session is {}",
                s.state.as_str().replace('_', " ")
            ),
        ));
    }
    let action = s.proposal.as_ref().map(|p| p.action.clone());
    let exists = action.as_deref().is_some_and(|a| {
        s.playbook
            .as_ref()
            .is_some_and(|p| p.actions.iter().any(|x| x.id == a))
    });
    if !exists {
        return Err(ApiError::conflict(
            "action_missing",
            "the proposed action is not in the session's playbook",
        ));
    }
    if !state.store.settings().wardens_enabled().await? {
        return Err(ApiError::conflict(
            "wardens_off",
            "every Warden is switched off",
        ));
    }
    let warden_ok = match s.warden_id {
        Some(w) => state.store.wardens().get(w).await.is_ok_and(|w| w.enabled),
        None => false,
    };
    if !warden_ok {
        return Err(ApiError::conflict(
            "warden_unavailable",
            "the session's Warden was disabled or deleted",
        ));
    }
    let who = decided_by(&ctx)?;
    let after = moved_elsewhere(
        wardens::transition(
            &state.store,
            &state.events,
            s.id,
            &[SessionState::AwaitingApproval],
            &SessionChange {
                state: Some(SessionState::Approved),
                deadline_at: Some(now + EXECUTE_CLAIM_WITHIN),
                decided: Some((who.0, who.1, now)),
                ..Default::default()
            },
            now,
        )
        .await?,
    )?;
    audit_session(&state, &ctx, "maintenance_session.approve", &s, &after).await?;
    Ok(axum::Json(detail(&state, &after).await?))
}

#[utoipa::path(post, path = "/api/v1/maintenance-sessions/{id}/reject", tag = "wardens",
    request_body = DecisionBody,
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, body = MaintenanceSessionDetail), (status = 404, body = ErrorBody),
              (status = 409, description = "Not awaiting approval", body = ErrorBody)))]
pub async fn reject(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionBody>,
) -> ApiResult<axum::Json<MaintenanceSessionDetail>> {
    let s = state
        .store
        .maintenance_sessions()
        .get(SessionId(id))
        .await?;
    if s.state != SessionState::AwaitingApproval {
        return Err(ApiError::conflict(
            "session_state",
            "only a proposal awaiting approval can be rejected",
        ));
    }
    let now = state.now();
    let who = decided_by(&ctx)?;
    let reason = body
        .reason
        .map(|r| r.trim().chars().take(500).collect::<String>())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| format!("rejected by {}", who.1));
    let after = moved_elsewhere(
        wardens::transition(
            &state.store,
            &state.events,
            s.id,
            &[SessionState::AwaitingApproval],
            &SessionChange {
                state: Some(SessionState::Rejected),
                finished_at: Some(now),
                reason: Some(reason),
                decided: Some((who.0, who.1, now)),
                ..Default::default()
            },
            now,
        )
        .await?,
    )?;
    audit_session(&state, &ctx, "maintenance_session.reject", &s, &after).await?;
    Ok(axum::Json(detail(&state, &after).await?))
}

#[utoipa::path(post, path = "/api/v1/maintenance-sessions/{id}/cancel", tag = "wardens",
    request_body = DecisionBody,
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, description = "Cancelled; a Warden at work is told to stop by its next call", body = MaintenanceSessionDetail),
              (status = 404, body = ErrorBody),
              (status = 409, description = "The session already ended", body = ErrorBody)))]
pub async fn cancel(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionBody>,
) -> ApiResult<axum::Json<MaintenanceSessionDetail>> {
    let s = state
        .store
        .maintenance_sessions()
        .get(SessionId(id))
        .await?;
    if s.state.is_terminal() {
        return Err(ApiError::conflict(
            "session_state",
            "the session already ended",
        ));
    }
    let now = state.now();
    let who = decided_by(&ctx)?;
    let reason = body
        .reason
        .map(|r| r.trim().chars().take(500).collect::<String>())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| format!("cancelled by {}", who.1));
    let after = moved_elsewhere(
        wardens::transition(
            &state.store,
            &state.events,
            s.id,
            OPEN_STATES,
            &wardens::ending(SessionState::Cancelled, &reason, now),
            now,
        )
        .await?,
    )?;
    audit_session(&state, &ctx, "maintenance_session.cancel", &s, &after).await?;
    Ok(axum::Json(detail(&state, &after).await?))
}

// Wire types --------------------------------------------------------------------------------------

/// A registered Warden. Never its token.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Warden)]
pub struct WardenDto {
    pub id: Uuid,
    pub probe_id: Uuid,
    pub probe_name: String,
    #[schema(example = "Warden on Local probe")]
    pub name: String,
    /// A disabled Warden is handed nothing; disabling it cancels its open sessions.
    pub enabled: bool,
    /// The first characters of the token's random part, to tell tokens apart.
    pub token_prefix: String,
    pub created_at: DateTime<Utc>,
    pub token_rotated_at: Option<DateTime<Utc>>,
    /// What the Warden said in its last hello, and when it last called.
    pub last_seen_at: Option<DateTime<Utc>>,
    pub last_seen_ip: Option<String>,
    pub version: Option<String>,
    pub hostname: Option<String>,
    /// The harnesses the Warden can start, in its order of preference.
    pub harnesses: Vec<String>,
}

impl WardenDto {
    fn new(w: &probeward_store::Warden, probe_name: String) -> Self {
        WardenDto {
            id: w.id.0,
            probe_id: w.probe_id.0,
            probe_name,
            name: w.name.clone(),
            enabled: w.enabled,
            token_prefix: w.token_prefix.clone(),
            created_at: w.created_at,
            token_rotated_at: w.token_rotated_at,
            last_seen_at: w.last_seen_at,
            last_seen_ip: w.last_seen_ip.map(|i| i.to_string()),
            version: w.version.clone(),
            hostname: w.hostname.clone(),
            harnesses: w.harnesses.clone(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWarden {
    /// The probe it serves; a probe has at most one Warden.
    pub probe_id: Uuid,
    /// Default "Warden on" and the probe's name.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateWarden {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A Warden and its token, which is shown only in this answer.
#[derive(Debug, Serialize, ToSchema)]
pub struct WardenWithToken {
    pub warden: WardenDto,
    /// `pww_` and 43 characters. Configure the Warden with it; it cannot be shown again.
    pub token: String,
}

/// The switch for every Warden at once.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WardenSwitch {
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
pub struct WardenSwitchResult {
    pub enabled: bool,
    /// Sessions ended because Wardens were switched off.
    pub sessions_cancelled: u64,
}

/// A stored playbook.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = StoredPlaybook)]
pub struct StoredPlaybookDto {
    pub id: Uuid,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub playbook: PlaybookDto,
}

impl From<&probeward_store::StoredPlaybook> for StoredPlaybookDto {
    fn from(p: &probeward_store::StoredPlaybook) -> Self {
        StoredPlaybookDto {
            id: p.id.0,
            version: p.version,
            created_at: p.created_at,
            updated_at: p.updated_at,
            playbook: mirror(&p.playbook).unwrap_or_else(|| PlaybookDto {
                name: p.playbook.name.clone(),
                body: String::new(),
                hosts: Vec::new(),
                log_paths: Vec::new(),
                actions: Vec::new(),
            }),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePlaybook {
    /// The playbook's `version` as last read.
    pub version: i64,
    pub playbook: PlaybookDto,
}

/// When credentials were handed to the Warden, in which step, and which. Never a value.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct CredentialRelease {
    /// `investigate` or `execute`.
    pub step: String,
    pub at: DateTime<Utc>,
    pub credential_ids: Vec<Uuid>,
}

/// One Warden working on one incident.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = MaintenanceSession)]
pub struct MaintenanceSessionDto {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub sensor_id: Uuid,
    pub device_id: Uuid,
    pub probe_id: Uuid,
    /// `null` once the Warden was deleted.
    pub warden_id: Option<Uuid>,
    pub state: SessionStateDto,
    /// The effective mode: `report` when the policy named no playbook that exists.
    pub mode: WardenModeDto,
    pub harness: Option<HarnessKindDto>,
    pub playbook_id: Option<Uuid>,
    /// The playbook as it was when the session was created.
    pub playbook: Option<PlaybookDto>,
    pub hosts: Vec<SessionHostDto>,
    /// The step of the last claim: `investigate` or `execute`.
    pub step: Option<String>,
    pub created_at: DateTime<Utc>,
    pub claimed_at: Option<DateTime<Utc>>,
    /// The deadline of the current state.
    pub deadline_at: DateTime<Utc>,
    pub proposed_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub outcome: Option<SessionOutcomeDto>,
    /// Markdown, as the Warden wrote it, with credential values replaced by `[redacted]`.
    pub report: String,
    pub proposal: Option<ProposalDto>,
    /// Why it failed, expired, was cancelled or rejected.
    pub reason: Option<String>,
    /// Who approved or rejected the proposal, and when.
    pub decided_by: Option<Uuid>,
    pub decided_by_name: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub releases: Vec<CredentialRelease>,
    /// How many credential values the core replaced in what the Warden sent.
    pub redactions: i32,
}

impl From<&MaintenanceSession> for MaintenanceSessionDto {
    fn from(s: &MaintenanceSession) -> Self {
        MaintenanceSessionDto {
            id: s.id.0,
            incident_id: s.incident_id.0,
            sensor_id: s.sensor_id.0,
            device_id: s.device_id.0,
            probe_id: s.probe_id.0,
            warden_id: s.warden_id.map(|w| w.0),
            state: mirror(&s.state).unwrap_or(SessionStateDto::Failed),
            mode: s.mode.into(),
            harness: s.harness.map(Into::into),
            playbook_id: s.playbook_id.map(|p| p.0),
            playbook: s.playbook.as_ref().and_then(mirror),
            hosts: s.hosts.iter().filter_map(mirror).collect(),
            step: s.step.map(|st| st.as_str().to_owned()),
            created_at: s.created_at,
            claimed_at: s.claimed_at,
            deadline_at: s.deadline_at,
            proposed_at: s.proposed_at,
            finished_at: s.finished_at,
            outcome: s.outcome.as_ref().and_then(mirror),
            report: s.report.clone(),
            proposal: s.proposal.as_ref().and_then(mirror),
            reason: s.reason.clone(),
            decided_by: s.decided_by.map(|u| u.0),
            decided_by_name: s.decided_by_name.clone(),
            decided_at: s.decided_at,
            releases: s
                .releases
                .iter()
                .map(|r| CredentialRelease {
                    step: r.step.as_str().to_owned(),
                    at: r.at,
                    credential_ids: r.credentials.iter().map(|c| c.0).collect(),
                })
                .collect(),
            redactions: s.redactions,
        }
    }
}

/// One line of a session's trail.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = SessionEvent)]
pub struct SessionEventDto {
    pub seq: i32,
    pub at: DateTime<Utc>,
    pub kind: SessionEventKindDto,
    pub summary: String,
    pub role: Option<String>,
    pub detail: String,
}

impl From<&probeward_store::SessionEvent> for SessionEventDto {
    fn from(e: &probeward_store::SessionEvent) -> Self {
        SessionEventDto {
            seq: e.seq,
            at: e.at,
            kind: mirror(&e.kind).unwrap_or(SessionEventKindDto::Note),
            summary: e.summary.clone(),
            role: e.role.clone(),
            detail: e.detail.clone(),
        }
    }
}

/// A session with its trail.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct MaintenanceSessionDetail {
    pub session: MaintenanceSessionDto,
    pub events: Vec<SessionEventDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MaintenanceSessionPage {
    pub items: Vec<MaintenanceSessionDto>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionParams {
    pub incident_id: Option<Uuid>,
    pub sensor_id: Option<Uuid>,
    /// Comma-separated states, e.g. `awaiting_approval,approved`.
    pub state: Option<String>,
    pub cursor: Option<String>,
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

/// An optional reason for a rejection or a cancellation.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionBody {
    #[serde(default)]
    pub reason: Option<String>,
}
