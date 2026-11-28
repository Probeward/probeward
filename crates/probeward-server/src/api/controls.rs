//! Instant controls: scan now, acknowledge, simulate an error and clear it. Each goes to the
//! runtime through [`crate::control::ControlPlane`] and is audited once the engine accepted it.
//! Refusals are audited too, since an operator trying to act matters for the record.

use crate::api::Accepted;
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::control::ControlError;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Json, Path};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use probeward_engine::{AckTarget, Rejection};
use probeward_model::{IncidentId, SensorId};
use probeward_store::{NewTimelineEntry, TimelineKind};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

/// The answer for a control the runtime did not carry out.
pub fn control_error(e: ControlError) -> ApiError {
    match e {
        ControlError::Rejected(r) => rejection(r),
        ControlError::Unavailable(m) => ApiError::unavailable(m),
        ControlError::Failed(m) => ApiError::new(StatusCode::BAD_GATEWAY, "control_failed", m),
    }
}

fn rejection(r: Rejection) -> ApiError {
    let (status, code, msg) = match r {
        Rejection::UnknownSensor => (
            StatusCode::NOT_FOUND,
            "unknown_sensor",
            "the runtime does not know this sensor (it may be disabled)",
        ),
        Rejection::UnknownProbe => (
            StatusCode::NOT_FOUND,
            "unknown_probe",
            "the runtime does not know this probe",
        ),
        Rejection::UnknownIncident => (
            StatusCode::NOT_FOUND,
            "unknown_incident",
            "the runtime does not know this incident",
        ),
        Rejection::NoOpenIncident => (
            StatusCode::CONFLICT,
            "no_open_incident",
            "there is no open incident to acknowledge",
        ),
        Rejection::Paused => (
            StatusCode::CONFLICT,
            "paused",
            "the sensor is paused; resume it first",
        ),
        Rejection::ProbeNotReporting => (
            StatusCode::CONFLICT,
            "probe_not_reporting",
            "the sensor's probe is not reporting",
        ),
        Rejection::IncidentAlreadyOpen => (
            StatusCode::CONFLICT,
            "incident_already_open",
            "a real incident is already open on this sensor",
        ),
        Rejection::AlreadySimulated => (
            StatusCode::CONFLICT,
            "already_simulated",
            "an error is already being simulated on this sensor",
        ),
        Rejection::NotSimulated => (
            StatusCode::CONFLICT,
            "not_simulated",
            "no error is being simulated on this sensor",
        ),
        Rejection::OutsideSchedule => (
            StatusCode::CONFLICT,
            "outside_schedule",
            "the sensor is outside its monitoring schedule and is not polled",
        ),
        Rejection::InMaintenance => (
            StatusCode::CONFLICT,
            "in_maintenance",
            "the sensor is in a maintenance window that stops polling",
        ),
    };
    ApiError::new(status, code, msg)
}

async fn run(
    state: &AppState,
    ctx: &Ctx,
    action: &str,
    object_type: &str,
    object_id: Uuid,
    detail: serde_json::Value,
    result: Result<(), ControlError>,
) -> ApiResult<axum::Json<Accepted>> {
    let outcome = match &result {
        Ok(()) => "accepted".to_owned(),
        Err(ControlError::Rejected(r)) => format!("rejected: {r:?}"),
        Err(ControlError::Unavailable(_)) => "unavailable".to_owned(),
        Err(ControlError::Failed(_)) => "failed".to_owned(),
    };
    let mut after = detail;
    if let Some(o) = after.as_object_mut() {
        o.insert("outcome".into(), outcome.into());
    }
    Audit::new(state, ctx, action, object_type, Some(object_id.to_string()))
        .after(after)
        .write(state, ctx)
        .await?;
    result.map_err(control_error)?;
    Ok(Accepted::yes())
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/scan-now", tag = "controls",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = Accepted), (status = 404, body = ErrorBody),
              (status = 409, description = "Refused by the engine, e.g. paused", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn scan_now(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    if sensor.kind == crate::api::push::KIND {
        return Err(ApiError::conflict(
            "not_pollable",
            "a push sensor is not polled, so there is nothing to scan; its sender reports to its push URL",
        ));
    }
    let r = state.control.scan_now(sensor.id, Some(user)).await;
    run(
        &state,
        &ctx,
        "sensor.scan_now",
        "sensor",
        id,
        serde_json::json!({}),
        r,
    )
    .await
}

#[utoipa::path(delete, path = "/api/v1/sensors/{id}/state", tag = "controls",
    description = "Forget what the sensor keeps between polls: counter baselines of rate sensors \
        and the SSH host key learnt on first contact. Use it after an expected host key change \
        (the sensor fails with `SSH host key changed` until then) or a counter wrap that left a \
        rate wrong. The next poll starts afresh and learns the current host key again. Audited \
        as `sensor.clear_state` and recorded on the sensor's timeline.",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, description = "Stored poll state forgotten; the next poll starts afresh", body = Accepted),
              (status = 404, body = ErrorBody)))]
pub async fn clear_state(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Accepted>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    // The runtime first, so a poll finishing meanwhile cannot write the old state back.
    match state.control.clear_sensor_state(sensor.id).await {
        Ok(()) | Err(ControlError::Unavailable(_)) => {}
        Err(e) => return Err(control_error(e)),
    }
    let had = state
        .store
        .sensor_poll_states()
        .get(sensor.id)
        .await?
        .is_some();
    state.store.sensor_poll_states().clear(sensor.id).await?;
    Audit::new(
        &state,
        &ctx,
        "sensor.clear_state",
        "sensor",
        Some(id.to_string()),
    )
    .after(serde_json::json!({ "had_state": had }))
    .write(&state, &ctx)
    .await?;
    let who = ctx.user()?;
    let who = who
        .display_name
        .clone()
        .unwrap_or_else(|| who.username.clone());
    let mut entry = NewTimelineEntry::new(
        state.now(),
        TimelineKind::ControlAction,
        format!(
            "{who} cleared the stored state of {}{}",
            sensor.name,
            if had { "" } else { " (there was none)" }
        ),
    );
    entry.sensor_id = Some(sensor.id);
    entry.actor = ctx.actor();
    entry.detail = serde_json::json!({ "action": "clear_state", "had_state": had });
    // The audit record is the one that must exist; a missing timeline line is only logged.
    if let Err(e) = state.store.timeline().append(&[entry]).await {
        tracing::warn!(error = %e, "cannot record clearing a sensor's state on the timeline");
    }
    Ok(Accepted::yes())
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    #[serde(default)]
    #[schema(example = "Looking into it")]
    pub note: Option<String>,
}

fn note(n: Option<String>) -> ApiResult<Option<String>> {
    let n = n.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if n.as_ref().is_some_and(|s| s.chars().count() > 1000) {
        return Err(ApiError::field("note", "must be at most 1000 characters"));
    }
    Ok(n)
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/acknowledge", tag = "controls", request_body = AckRequest,
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = Accepted), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "No open incident", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn acknowledge_sensor(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<AckRequest>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let note = note(body.note)?;
    let r = state
        .control
        .acknowledge(AckTarget::Sensor(sensor.id), user, note.clone())
        .await;
    run(
        &state,
        &ctx,
        "sensor.acknowledge",
        "sensor",
        id,
        serde_json::json!({ "note": note }),
        r,
    )
    .await
}

#[utoipa::path(post, path = "/api/v1/incidents/{id}/acknowledge", tag = "controls", request_body = AckRequest,
    params(("id" = Uuid, Path, description = "Incident id")),
    responses((status = 200, body = Accepted), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "The incident is closed", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn acknowledge_incident(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<AckRequest>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let incident = state.store.incidents().get(IncidentId(id)).await?;
    if !incident.is_open() {
        return Err(ApiError::conflict(
            "incident_closed",
            "the incident is closed",
        ));
    }
    let note = note(body.note)?;
    let r = state
        .control
        .acknowledge(AckTarget::Incident(incident.id), user, note.clone())
        .await;
    run(
        &state,
        &ctx,
        "incident.acknowledge",
        "incident",
        id,
        serde_json::json!({ "note": note }),
        r,
    )
    .await
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/simulate-error", tag = "controls",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = Accepted), (status = 404, body = ErrorBody),
              (status = 409, description = "Refused by the engine", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn simulate_error(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let r = state.control.simulate_error(sensor.id, user).await;
    run(
        &state,
        &ctx,
        "sensor.simulate_error",
        "sensor",
        id,
        serde_json::json!({}),
        r,
    )
    .await
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/clear-simulation", tag = "controls",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = Accepted), (status = 404, body = ErrorBody),
              (status = 409, description = "Nothing is being simulated", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn clear_simulation(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let r = state.control.clear_simulation(sensor.id, user).await;
    run(
        &state,
        &ctx,
        "sensor.clear_simulation",
        "sensor",
        id,
        serde_json::json!({}),
        r,
    )
    .await
}
