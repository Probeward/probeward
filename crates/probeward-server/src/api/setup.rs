//! First-run setup: create the first admin. Refused for ever once any user exists. The check
//! and the insert run in one transaction holding a lock on the users table, so two concurrent
//! setup requests cannot both create an admin.

use crate::api::auth::SessionInfo;
use crate::api::users::{UserDto, check_username, image};
use crate::audit::Audit;
use crate::auth::{Ctx, password, start_session};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Json;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use probeward_model::UserId;
use probeward_store::{Actor, Role};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStatus {
    /// True until the first user exists.
    pub needed: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    #[schema(example = "admin")]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    /// At least 12 characters, not containing the username.
    #[schema(example = "a long passphrase")]
    pub password: String,
}

#[utoipa::path(get, path = "/api/v1/setup", tag = "auth",
    responses((status = 200, body = SetupStatus)))]
pub async fn status(State(state): State<AppState>) -> ApiResult<axum::Json<SetupStatus>> {
    let n = state.store.users().count().await?;
    Ok(axum::Json(SetupStatus { needed: n == 0 }))
}

/// Create the first admin and log in as them.
#[utoipa::path(post, path = "/api/v1/setup", tag = "auth", request_body = SetupRequest,
    responses((status = 201, description = "Admin created and logged in; sets the session cookie", body = SessionInfo),
              (status = 400, body = ErrorBody),
              (status = 409, description = "Setup was already done", body = ErrorBody)))]
pub async fn run(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<SetupRequest>,
) -> ApiResult<Response> {
    let username = check_username(&body.username)?;
    password::check_policy(&username, &body.password, "password")
        .map_err(|f| ApiError::validation(vec![f]))?;
    // Cheap early answer; the transaction below is what makes it safe.
    if state.store.users().count().await? > 0 {
        return Err(already_done());
    }
    let hash = state
        .passwords
        .hash_blocking(body.password)
        .await
        .map_err(ApiError::internal)?;
    let id = UserId::new();
    let now = state.now();
    let display_name = body.display_name.filter(|d| !d.trim().is_empty());

    let mut tx = state.store.pool().begin().await?;
    sqlx::query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    if existing > 0 {
        return Err(already_done());
    }
    sqlx::query(
        "INSERT INTO users (id, username, display_name, password_hash, role, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 'admin', $5, $5)",
    )
    .bind(id.0)
    .bind(&username)
    .bind(&display_name)
    .bind(&hash)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let user = probeward_store::User {
        id,
        username: username.clone(),
        display_name,
        password_hash: String::new(),
        role: Some(Role::Admin),
        break_glass: false,
        disabled: false,
        totp_credential_id: None,
        totp_enabled: false,
        created_at: now,
        updated_at: now,
        version: 1,
    };
    Audit::new(&state, &ctx, "setup.complete", "user", Some(id.to_string()))
        .actor(Actor::User { id, name: username })
        .after(image(&user))
        .write_with(&mut *tx, &ctx)
        .await?;
    tx.commit().await?;

    let user = state.store.users().get(id).await?;
    let (_, cookie) = start_session(&state, &ctx, &user, true, "password").await?;
    let info = SessionInfo {
        authenticated: true,
        second_factor_required: false,
        user: Some(UserDto::from(&user)),
    };
    let mut resp = (StatusCode::CREATED, axum::Json(info)).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

fn already_done() -> ApiError {
    ApiError::conflict("setup_done", "setup has already been completed")
}
