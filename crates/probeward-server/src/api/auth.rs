//! Login, logout, the current session, own password and second factor.

use crate::api::Accepted;
use crate::api::users::UserDto;
use crate::audit::Audit;
use crate::auth::{
    AuthSession, Ctx, password, set_cookie, start_session, throttle, token, token_hash, totp,
};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Json;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use probeward_store::{Actor, User};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const ISSUER: &str = "Probeward";
const RECOVERY_CODES: usize = 10;

/// The state of the caller's session.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionInfo {
    /// True when fully logged in.
    pub authenticated: bool,
    /// True after a correct password for a user with TOTP, until the code is given.
    pub second_factor_required: bool,
    /// The logged-in user; absent unless authenticated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionDetail {
    #[serde(flatten)]
    pub info: SessionInfo,
    /// When the session ends without further activity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// What the user may do outside the tree (the actions of their root grant): `read` shows
    /// global settings, the audit log and system status, `administer` the administration pages.
    /// Empty for users who hold grants only on parts of the tree, and when not logged in.
    pub global_actions: Vec<crate::authz::Action>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    #[schema(example = "alice")]
    pub username: String,
    #[schema(example = "a long passphrase")]
    pub password: String,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Exactly one of `code` (from the authenticator app) or `recovery_code`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecondFactorRequest {
    #[serde(default)]
    #[schema(example = "123456")]
    pub code: Option<String>,
    #[serde(default)]
    #[schema(example = "k7qd-3mzx-a9pe")]
    pub recovery_code: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePassword {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordConfirmation {
    /// The caller's current password.
    pub password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TotpConfirm {
    #[schema(example = "123456")]
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TotpEnrolment {
    /// Base32 secret, for typing into an authenticator by hand. Shown only here, once.
    pub secret: String,
    /// `otpauth://` URI to render as a QR code.
    pub provisioning_uri: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Ten single-use codes. Shown only here, once.
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoggedOut {
    /// Sessions ended.
    pub sessions_ended: u64,
}

fn with_cookie(mut resp: Response, cookie: HeaderValue) -> Response {
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    resp
}

fn invalid_login() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "wrong username or password",
    )
}

/// While single sign-on is required, only break-glass users may log in with a password. The
/// answer to everyone else is the same as for a wrong password, so it reveals nothing.
async fn password_login_allowed(state: &AppState, u: &User) -> ApiResult<bool> {
    let required = crate::api::oidc::load_config(state)
        .await?
        .is_some_and(|c| c.enabled && c.require_oidc);
    Ok(!required || u.break_glass)
}

fn user_actor(u: &User) -> Actor {
    Actor::User {
        id: u.id,
        name: u.username.clone(),
    }
}

#[utoipa::path(get, path = "/api/v1/auth/session", tag = "auth",
    responses((status = 200, description = "The caller's session state; never 401", body = SessionDetail)))]
pub async fn session(ctx: Ctx) -> axum::Json<SessionDetail> {
    let detail = match &ctx.session {
        Some(s) if s.authenticated() => SessionDetail {
            info: SessionInfo {
                authenticated: true,
                second_factor_required: false,
                user: Some(UserDto::from(&s.user)),
            },
            expires_at: Some(s.session.expires_at),
            global_actions: ctx
                .authz
                .as_ref()
                .map(|a| a.actions(crate::authz::Node::Root).list())
                .unwrap_or_default(),
        },
        Some(s) => SessionDetail {
            info: SessionInfo {
                authenticated: false,
                second_factor_required: true,
                user: None,
            },
            expires_at: Some(s.session.expires_at),
            global_actions: Vec::new(),
        },
        None => SessionDetail {
            info: SessionInfo {
                authenticated: false,
                second_factor_required: false,
                user: None,
            },
            expires_at: None,
            global_actions: Vec::new(),
        },
    };
    axum::Json(detail)
}

#[utoipa::path(post, path = "/api/v1/auth/login", tag = "auth", request_body = LoginRequest,
    responses(
        (status = 200, description = "Password accepted. Sets the session cookie; if `second_factor_required`, the session is pending until `/auth/login/second-factor`.", body = SessionInfo),
        (status = 401, description = "Wrong username or password (the same answer for unknown users)", body = ErrorBody),
        (status = 429, description = "Too many failed attempts; see `Retry-After`", body = ErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<LoginRequest>,
) -> ApiResult<Response> {
    let username = body.username.trim().to_owned();
    let keys = throttle::keys(&username, ctx.ip);
    if let Err(e) = throttle::check(&state, &keys).await {
        Audit::new(&state, &ctx, "auth.login_throttled", "user", Some(username))
            .write(&state, &ctx)
            .await?;
        return Err(e);
    }
    let user = state.store.users().by_username(&username).await?;
    let ok = state
        .passwords
        .verify_blocking(
            body.password,
            user.as_ref().map(|u| u.password_hash.clone()),
        )
        .await;
    let user = match user {
        Some(u) if ok && !u.disabled && password_login_allowed(&state, &u).await? => u,
        _ => {
            throttle::record_failure(&state, &keys).await?;
            Audit::new(&state, &ctx, "auth.login_failed", "user", Some(username))
                .write(&state, &ctx)
                .await?;
            return Err(invalid_login());
        }
    };
    throttle::clear_user(&state, &user.username).await?;
    let pending = user.totp_enabled;
    let (_, cookie) = start_session(&state, &ctx, &user, !pending, "password").await?;
    let action = if pending {
        "auth.login_password_accepted"
    } else {
        "auth.login"
    };
    Audit::new(&state, &ctx, action, "user", Some(user.id.to_string()))
        .actor(user_actor(&user))
        .write(&state, &ctx)
        .await?;
    let info = SessionInfo {
        authenticated: !pending,
        second_factor_required: pending,
        user: (!pending).then(|| UserDto::from(&user)),
    };
    Ok(with_cookie(axum::Json(info).into_response(), cookie))
}

#[utoipa::path(post, path = "/api/v1/auth/login/second-factor", tag = "auth", request_body = SecondFactorRequest,
    responses(
        (status = 200, description = "Logged in; the session cookie is replaced by a new one", body = SessionInfo),
        (status = 400, body = ErrorBody),
        (status = 401, description = "Wrong or reused code, or no pending login", body = ErrorBody),
        (status = 429, body = ErrorBody)))]
pub async fn second_factor(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<SecondFactorRequest>,
) -> ApiResult<Response> {
    let Some(pending) = ctx.session.clone() else {
        return Err(ApiError::unauthenticated("log in with your password first"));
    };
    let user = pending.user.clone();
    let keys = vec![(
        throttle::user_key(&user.username),
        throttle::USER_FREE_ATTEMPTS,
    )];
    throttle::check(&state, &keys).await?;
    let now = state.now();
    let ok = match (body.code.as_deref(), body.recovery_code.as_deref()) {
        (Some(code), None) => {
            let secret = state.vault.reveal_totp_secret(user.id).await?;
            match secret.and_then(|s| totp::verify(&s, code, now)) {
                Some(step) => state.totp_replay.accept(user.id.0, step),
                None => false,
            }
        }
        (None, Some(rc)) => {
            state
                .store
                .users()
                .consume_recovery_code(user.id, &token::hash_recovery_code(rc), now)
                .await?
        }
        _ => {
            return Err(ApiError::field("code", "give either code or recovery_code"));
        }
    };
    if !ok {
        throttle::record_failure(&state, &keys).await?;
        Audit::new(
            &state,
            &ctx,
            "auth.second_factor_failed",
            "user",
            Some(user.id.to_string()),
        )
        .actor(user_actor(&user))
        .write(&state, &ctx)
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_code",
            "the code is wrong, expired or already used",
        ));
    }
    throttle::clear_user(&state, &user.username).await?;
    // A new token, so a token seen before the second factor is worth nothing after it.
    state.store.sessions().delete(&pending.token).await?;
    let (_, cookie) = start_session(&state, &ctx, &user, true, "password").await?;
    let action = if body.recovery_code.is_some() {
        "auth.login_recovery_code"
    } else {
        "auth.login"
    };
    Audit::new(&state, &ctx, action, "user", Some(user.id.to_string()))
        .actor(user_actor(&user))
        .write(&state, &ctx)
        .await?;
    let info = SessionInfo {
        authenticated: true,
        second_factor_required: false,
        user: Some(UserDto::from(&user)),
    };
    Ok(with_cookie(axum::Json(info).into_response(), cookie))
}

fn require_session(ctx: &Ctx) -> ApiResult<AuthSession> {
    ctx.session
        .clone()
        .ok_or_else(|| ApiError::unauthenticated("there is no session to end"))
}

#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth",
    responses((status = 200, description = "Session ended; the cookie is cleared", body = LoggedOut),
              (status = 401, description = "No session", body = ErrorBody)))]
pub async fn logout(State(state): State<AppState>, ctx: Ctx) -> ApiResult<Response> {
    let s = require_session(&ctx)?;
    let _change = crate::api::access_change(&state).await;
    let ended = state.store.sessions().delete(&s.token).await?;
    Audit::new(
        &state,
        &ctx,
        "auth.logout",
        "user",
        Some(s.user.id.to_string()),
    )
    .actor(user_actor(&s.user))
    .write(&state, &ctx)
    .await?;
    let resp = axum::Json(LoggedOut {
        sessions_ended: u64::from(ended),
    })
    .into_response();
    Ok(with_cookie(resp, set_cookie(&state, "", None)))
}

#[utoipa::path(post, path = "/api/v1/auth/logout-others", tag = "auth",
    responses((status = 200, description = "Every other session of the caller ended", body = LoggedOut)))]
pub async fn logout_others(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<LoggedOut>> {
    let s = require_session(&ctx)?;
    let _change = crate::api::access_change(&state).await;
    let n = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(s.user.id.0)
        .bind(token_hash(&s.token))
        .execute(state.store.pool())
        .await?
        .rows_affected();
    Audit::new(
        &state,
        &ctx,
        "auth.logout_others",
        "user",
        Some(s.user.id.to_string()),
    )
    .after(serde_json::json!({ "sessions_ended": n }))
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(LoggedOut { sessions_ended: n }))
}

/// Check the caller's own password, counting failures like a login.
async fn confirm_password(state: &AppState, user: &User, password: String) -> ApiResult<()> {
    let keys = vec![(
        throttle::user_key(&user.username),
        throttle::USER_FREE_ATTEMPTS,
    )];
    throttle::check(state, &keys).await?;
    if state
        .passwords
        .verify_blocking(password, Some(user.password_hash.clone()))
        .await
    {
        Ok(())
    } else {
        throttle::record_failure(state, &keys).await?;
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "wrong_password",
            "the current password is wrong",
        ))
    }
}

#[utoipa::path(post, path = "/api/v1/auth/password", tag = "auth", request_body = ChangePassword,
    responses((status = 200, description = "Changed. Every session of the user ends; the caller gets a new one.", body = SessionInfo),
              (status = 400, body = ErrorBody),
              (status = 403, description = "Current password wrong", body = ErrorBody)))]
pub async fn change_password(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<ChangePassword>,
) -> ApiResult<Response> {
    let user = ctx.user()?.clone();
    password::check_policy(&user.username, &body.new_password, "new_password")
        .map_err(|f| ApiError::validation(vec![f]))?;
    confirm_password(&state, &user, body.current_password).await?;
    let hash = state
        .passwords
        .hash_blocking(body.new_password)
        .await
        .map_err(ApiError::internal)?;
    state
        .store
        .users()
        .set_password_hash(user.id, &hash)
        .await?;
    let _change = crate::api::access_change(&state).await;
    state.store.sessions().delete_for_user(user.id).await?;
    Audit::new(
        &state,
        &ctx,
        "user.password_change",
        "user",
        Some(user.id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    let (_, cookie) = start_session(&state, &ctx, &user, true, "password").await?;
    let user = state.store.users().get(user.id).await?;
    let info = SessionInfo {
        authenticated: true,
        second_factor_required: false,
        user: Some(UserDto::from(&user)),
    };
    Ok(with_cookie(axum::Json(info).into_response(), cookie))
}

#[utoipa::path(post, path = "/api/v1/auth/totp/enrol", tag = "auth", request_body = PasswordConfirmation,
    responses((status = 200, description = "A new secret; TOTP stays off until confirmed", body = TotpEnrolment),
              (status = 403, body = ErrorBody),
              (status = 409, description = "TOTP is already on; disable it first", body = ErrorBody)))]
pub async fn totp_enrol(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<PasswordConfirmation>,
) -> ApiResult<axum::Json<TotpEnrolment>> {
    let user = ctx.user()?.clone();
    if user.totp_enabled {
        return Err(ApiError::conflict(
            "totp_enabled",
            "two-factor login is already on; disable it before enrolling again",
        ));
    }
    confirm_password(&state, &user, body.password).await?;
    let secret = totp::generate_secret().map_err(ApiError::internal)?;
    state
        .vault
        .set_totp_secret(user.id, &secret, state.now())
        .await?;
    Audit::new(
        &state,
        &ctx,
        "user.totp_enrol",
        "user",
        Some(user.id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    let provisioning_uri = totp::provisioning_uri(&secret, ISSUER, &user.username);
    Ok(axum::Json(TotpEnrolment {
        secret,
        provisioning_uri,
    }))
}

async fn new_recovery_codes(state: &AppState, user: &User) -> ApiResult<Vec<String>> {
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| token::recovery_code())
        .collect::<Result<_, _>>()
        .map_err(ApiError::internal)?;
    let hashes: Vec<String> = codes.iter().map(|c| token::hash_recovery_code(c)).collect();
    state
        .store
        .users()
        .replace_recovery_codes(user.id, &hashes)
        .await?;
    Ok(codes)
}

#[utoipa::path(post, path = "/api/v1/auth/totp/confirm", tag = "auth", request_body = TotpConfirm,
    responses((status = 200, description = "TOTP is on; here are the recovery codes", body = RecoveryCodes),
              (status = 400, description = "Wrong code", body = ErrorBody),
              (status = 409, description = "Nothing to confirm", body = ErrorBody)))]
pub async fn totp_confirm(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<TotpConfirm>,
) -> ApiResult<axum::Json<RecoveryCodes>> {
    let user = ctx.user()?.clone();
    if user.totp_enabled {
        return Err(ApiError::conflict(
            "totp_enabled",
            "two-factor login is already on",
        ));
    }
    let Some(secret) = state.vault.reveal_totp_secret(user.id).await? else {
        return Err(ApiError::conflict("totp_not_enrolled", "enrol first"));
    };
    let ok = totp::verify(&secret, &body.code, state.now())
        .is_some_and(|step| state.totp_replay.accept(user.id.0, step));
    if !ok {
        return Err(ApiError::field("code", "is wrong or expired"));
    }
    state.store.users().set_totp_enabled(user.id, true).await?;
    let codes = new_recovery_codes(&state, &user).await?;
    Audit::new(
        &state,
        &ctx,
        "user.totp_enable",
        "user",
        Some(user.id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(RecoveryCodes {
        recovery_codes: codes,
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/totp/disable", tag = "auth", request_body = PasswordConfirmation,
    responses((status = 200, body = Accepted), (status = 403, body = ErrorBody)))]
pub async fn totp_disable(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<PasswordConfirmation>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.clone();
    confirm_password(&state, &user, body.password).await?;
    state.vault.clear_totp_secret(user.id).await?;
    state
        .store
        .users()
        .replace_recovery_codes(user.id, &[])
        .await?;
    Audit::new(
        &state,
        &ctx,
        "user.totp_disable",
        "user",
        Some(user.id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    Ok(Accepted::yes())
}

#[utoipa::path(post, path = "/api/v1/auth/recovery-codes", tag = "auth", request_body = PasswordConfirmation,
    responses((status = 200, description = "New codes; the old ones stop working", body = RecoveryCodes),
              (status = 403, body = ErrorBody), (status = 409, description = "TOTP is off", body = ErrorBody)))]
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<PasswordConfirmation>,
) -> ApiResult<axum::Json<RecoveryCodes>> {
    let user = ctx.user()?.clone();
    if !user.totp_enabled {
        return Err(ApiError::conflict(
            "totp_not_enabled",
            "two-factor login is off",
        ));
    }
    confirm_password(&state, &user, body.password).await?;
    let codes = new_recovery_codes(&state, &user).await?;
    Audit::new(
        &state,
        &ctx,
        "user.recovery_codes_regenerate",
        "user",
        Some(user.id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(RecoveryCodes {
        recovery_codes: codes,
    }))
}
