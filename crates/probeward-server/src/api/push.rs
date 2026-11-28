//! HTTP push: the public ingest endpoint of push sensors, and the endpoints that issue and
//! describe a sensor's ingest token.
//!
//! The ingest endpoint takes no session. Its secret is the last path segment, so:
//!
//! - an unknown, malformed or rotated token is a plain 404, the same body and status as any
//!   unknown API path, and failures are throttled per source address;
//! - the token is compared by its hash, in constant time, and never logged: the request log
//!   masks the segment, and nothing here writes it anywhere;
//! - bodies are limited to [`push::MAX_BODY`] bytes and each token to a steady rate with a
//!   small burst;
//! - a push is data, not a configuration change, so it is not audited; issuing and rotating
//!   a token is.

use crate::audit::Audit;
use crate::auth::{Ctx, api_token, throttle};
use crate::control::ControlError;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Path;
use crate::push::{self, Report};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use probeward_engine::Rejection;
use probeward_model::SensorId;
use serde::Serialize;
use std::time::Instant;
use utoipa::ToSchema;
use uuid::Uuid;

/// The sensor kind that has an ingest token.
pub const KIND: &str = "http_push";

fn not_found() -> ApiError {
    // The same answer as any path that does not exist.
    ApiError::not_found("there is no such API endpoint")
}

fn failure_keys(ip: Option<std::net::IpAddr>) -> Vec<(String, u32)> {
    let who = ip.map_or_else(|| "unknown".to_owned(), |i| i.to_string());
    vec![(format!("push:{who}"), push::FREE_FAILURES)]
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PushAccepted {
    #[schema(example = true)]
    pub accepted: bool,
}

#[utoipa::path(post, path = "/api/v1/push/{token}", tag = "push",
    params(("token" = String, Path, description = "The sensor's ingest token")),
    request_body(content = String, description = "A JSON object: `{\"status\": \"ok\" | \"warning\" | \"down\", \"message\": \"...\", \"values\": {\"name\": 1.5}}` (all optional; a value may also be `{\"value\": 1.5, \"name\": \"Display name\", \"unit\": \"s\"}`), or the incumbent's custom sensor result format. At most 16 KiB.", content_type = "application/json"),
    responses((status = 200, description = "The report was taken as the sensor's result", body = PushAccepted),
              (status = 400, body = ErrorBody),
              (status = 404, description = "No such token. Also what a rotated or mistyped token gets", body = ErrorBody),
              (status = 409, description = "The sensor is disabled and takes no reports", body = ErrorBody),
              (status = 413, body = ErrorBody),
              (status = 429, description = "Too many reports for this token, or too many unknown tokens from this address; see `Retry-After`", body = ErrorBody),
              (status = 503, description = "The monitoring runtime is not running", body = ErrorBody)))]
pub async fn ingest_post(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(token): Path<String>,
    req: Request,
) -> Response {
    ingest(state, ctx, token, req).await.into_response()
}

#[utoipa::path(get, path = "/api/v1/push/{token}", tag = "push",
    params(("token" = String, Path, description = "The sensor's ingest token"),
           ("status" = Option<String>, Query, description = "`ok` (default), `warning` or `down`"),
           ("message" = Option<String>, Query, description = "A short text shown with the result")),
    responses((status = 200, description = "Every other query parameter is a value; it must be a number. Same answers as POST", body = PushAccepted),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, body = ErrorBody), (status = 429, body = ErrorBody),
              (status = 503, body = ErrorBody)))]
pub async fn ingest_get(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(token): Path<String>,
    req: Request,
) -> Response {
    ingest(state, ctx, token, req).await.into_response()
}

async fn ingest(
    state: AppState,
    ctx: Ctx,
    token: String,
    req: Request,
) -> ApiResult<axum::Json<PushAccepted>> {
    let keys = failure_keys(ctx.ip);
    throttle::check(&state, &keys).await?;
    let unknown = || async {
        throttle::record_failure(&state, &keys).await?;
        Err::<SensorId, ApiError>(not_found())
    };
    if !push::well_formed(&token) {
        unknown().await?;
    }
    let digest = push::hash_token(&token);
    let sensor = match state.store.push_tokens().find_by_hash(&digest).await? {
        Some((sensor, stored)) if api_token::same_hash(&stored, &digest) => sensor,
        _ => unknown().await?,
    };

    if let Err(wait) = state.push_limiter.take(sensor.0, Instant::now()) {
        let secs = wait.as_secs().max(1);
        let mut e = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("too many reports for this token; wait {secs} seconds"),
        );
        e.detail.retry_after_secs = Some(secs);
        return Err(e);
    }

    let (parts, body) = req.into_parts();
    let report: Report = match parts.method {
        Method::GET => push::parse_query(parts.uri.query().unwrap_or_default())
            .map_err(ApiError::validation)?,
        _ => {
            let bytes = read_body(body).await?;
            push::parse_json(&bytes).map_err(ApiError::validation)?
        }
    };

    let now = state.now();
    match state.control.push(sensor, now, report.into_outcome()).await {
        Ok(()) => {}
        Err(ControlError::Rejected(Rejection::UnknownSensor)) => {
            // The token is valid, but the engine has no such sensor: it is disabled.
            return Err(ApiError::conflict(
                "sensor_not_monitored",
                "this sensor is disabled and takes no reports",
            ));
        }
        Err(ControlError::Rejected(_)) => {
            return Err(ApiError::conflict(
                "sensor_not_monitored",
                "this sensor cannot take a report now",
            ));
        }
        Err(ControlError::Unavailable(m)) => return Err(ApiError::unavailable(m)),
        Err(ControlError::Failed(m)) => {
            tracing::error!(error = %m, "a push report could not be handed to the engine");
            return Err(ApiError::internal("the report could not be processed"));
        }
    }
    if let Err(e) = state.store.push_tokens().touch(sensor, now, ctx.ip).await {
        tracing::warn!(error = %e, "could not record the time of a push");
    }
    Ok(axum::Json(PushAccepted { accepted: true }))
}

async fn read_body(body: Body) -> ApiResult<axum::body::Bytes> {
    axum::body::to_bytes(body, push::MAX_BODY)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!("a report may be at most {} bytes", push::MAX_BODY),
            )
        })
}

// ---- Issuing the token ---------------------------------------------------------------------

/// What is known about a sensor's ingest token. The token itself is never part of it.
#[derive(Debug, Serialize, ToSchema)]
pub struct PushTokenStatus {
    /// False until a token was issued.
    pub issued: bool,
    pub created_at: Option<DateTime<Utc>>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub last_push_at: Option<DateTime<Utc>>,
    pub last_push_ip: Option<String>,
    /// The URL a sender posts to, with the token left out: `https://host/api/v1/push/<token>`.
    pub url_template: String,
}

/// The one response that carries the token.
#[derive(Debug, Serialize, ToSchema)]
pub struct PushTokenIssued {
    /// The ingest token. Shown here once; rotate to get a new one.
    #[schema(example = "pwp_ExampleExampleExampleExampleExampleExample")]
    pub token: String,
    /// The full URL to post to. It contains the token: treat it as a password.
    pub url: String,
    /// Whether this replaced an earlier token, which no longer works.
    pub rotated: bool,
    pub created_at: DateTime<Utc>,
}

async fn base_url(state: &AppState) -> ApiResult<String> {
    let url = state
        .store
        .settings()
        .public_url()
        .await?
        .unwrap_or_else(|| state.config.public_url.clone());
    Ok(url.trim_end_matches('/').to_owned())
}

async fn push_sensor(state: &AppState, id: Uuid) -> ApiResult<probeward_store::Sensor> {
    let s = state.store.tree().sensor(SensorId(id)).await?;
    if s.kind != KIND {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_a_push_sensor",
            "only an HTTP push sensor has a push token",
        ));
    }
    Ok(s)
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/push-token", tag = "push",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, body = PushTokenStatus), (status = 404, body = ErrorBody),
              (status = 409, description = "Not a push sensor", body = ErrorBody)))]
pub async fn token_status(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<PushTokenStatus>> {
    push_sensor(&state, id).await?;
    let t = state.store.push_tokens().get(SensorId(id)).await?;
    Ok(axum::Json(PushTokenStatus {
        issued: t.is_some(),
        created_at: t.as_ref().map(|t| t.created_at),
        rotated_at: t.as_ref().and_then(|t| t.rotated_at),
        last_push_at: t.as_ref().and_then(|t| t.last_push_at),
        last_push_ip: t
            .as_ref()
            .and_then(|t| t.last_push_ip)
            .map(|i| i.to_string()),
        url_template: format!("{}/api/v1/push/<token>", base_url(&state).await?),
    }))
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/push-token", tag = "push",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 200, description = "A new token. Any earlier token stops working at once", body = PushTokenIssued),
              (status = 404, body = ErrorBody), (status = 409, description = "Not a push sensor", body = ErrorBody)))]
pub async fn issue_token(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<PushTokenIssued>> {
    let sensor = push_sensor(&state, id).await?;
    let now = state.now();
    let (secret, hash) = push::generate_token().map_err(ApiError::internal)?;
    let rotated = state.store.push_tokens().set(sensor.id, &hash, now).await?;
    let action = if rotated {
        "sensor.push_token_rotate"
    } else {
        "sensor.push_token_issue"
    };
    // The record names the sensor, never the token.
    Audit::new(&state, &ctx, action, "sensor", Some(id.to_string()))
        .after(serde_json::json!({"sensor": sensor.name, "rotated": rotated}))
        .write(&state, &ctx)
        .await?;
    let url = format!("{}/api/v1/push/{secret}", base_url(&state).await?);
    Ok(axum::Json(PushTokenIssued {
        token: secret,
        url,
        rotated,
        created_at: now,
    }))
}
