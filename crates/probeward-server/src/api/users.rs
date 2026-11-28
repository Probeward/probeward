//! User administration (root admins only). Users are never deleted through the API, only
//! disabled, so the audit log keeps naming them.
//!
//! There is always an enabled root admin who can sign in with a password, and, while single
//! sign-on is required, is marked break-glass ([`check_not_locked_out`]). Every change that
//! could break that runs in a transaction that locks the users table and checks the outcome
//! before committing, so two admins demoting each other at once cannot both succeed.

use crate::api::{VersionBody, with_current_version};
use crate::audit::Audit;
use crate::auth::{Ctx, password};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Json, Path};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::UserId;
use probeward_store::{NewUser, Role, User};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleDto {
    Admin,
    Operator,
    Viewer,
}

impl From<Role> for RoleDto {
    fn from(r: Role) -> Self {
        match r {
            Role::Admin => RoleDto::Admin,
            Role::Operator => RoleDto::Operator,
            Role::Viewer => RoleDto::Viewer,
        }
    }
}

impl From<RoleDto> for Role {
    fn from(r: RoleDto) -> Self {
        match r {
            RoleDto::Admin => Role::Admin,
            RoleDto::Operator => Role::Operator,
            RoleDto::Viewer => Role::Viewer,
        }
    }
}

/// A user account. The password hash and TOTP secret are never shown.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = User)]
pub struct UserDto {
    pub id: Uuid,
    #[schema(example = "alice")]
    pub username: String,
    pub display_name: Option<String>,
    /// The global role: the user's grant on the root of the tree. `null` for users who only
    /// hold grants on parts of the tree.
    pub role: Option<RoleDto>,
    pub disabled: bool,
    /// May sign in with a password while single sign-on is required for everyone else.
    pub break_glass: bool,
    /// Whether the user has a password (users created at their first single sign-on have none).
    pub has_password: bool,
    pub totp_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
    /// The single sign-on subject (`sub`) this user signs in as at the configured provider.
    /// Shown in the user list and detail for administrators; absent elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso_subject: Option<String>,
}

impl From<&User> for UserDto {
    fn from(u: &User) -> Self {
        UserDto {
            id: u.id.0,
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            role: u.role.map(Into::into),
            disabled: u.disabled,
            break_glass: u.break_glass,
            has_password: has_password(u),
            totp_enabled: u.totp_enabled,
            created_at: u.created_at,
            updated_at: u.updated_at,
            version: u.version,
            sso_subject: None,
        }
    }
}

/// The subject the user is linked to at the configured provider, if any.
async fn subject_of(state: &AppState, user: UserId) -> ApiResult<Option<String>> {
    let Some(issuer) = crate::api::oidc::load_config(state)
        .await?
        .map(|c| c.issuer)
    else {
        return Ok(None);
    };
    Ok(state
        .store
        .oidc()
        .identities_of(user)
        .await?
        .into_iter()
        .find(|(i, _)| *i == issuer)
        .map(|(_, s)| s))
}

async fn with_subject(state: &AppState, u: &User) -> ApiResult<UserDto> {
    let mut dto = UserDto::from(u);
    dto.sso_subject = subject_of(state, u.id).await?;
    Ok(dto)
}

/// Audit image of a user.
#[derive(Serialize)]
struct UserImage<'a> {
    username: &'a str,
    display_name: &'a Option<String>,
    role: Option<&'static str>,
    disabled: bool,
    break_glass: bool,
    totp_enabled: bool,
}

pub fn image(u: &User) -> serde_json::Value {
    serde_json::to_value(UserImage {
        username: &u.username,
        display_name: &u.display_name,
        role: u.role.map(Role::as_str),
        disabled: u.disabled,
        break_glass: u.break_glass,
        totp_enabled: u.totp_enabled,
    })
    .unwrap_or_default()
}

/// The stored hash of a user who has no password: no PHC string starts with `!`.
pub const NO_PASSWORD: &str = "!none";

pub fn has_password(u: &User) -> bool {
    !u.password_hash.starts_with('!')
}

/// Refuse (409) a change, made in `tx` before this is called, that would leave nobody able to
/// administer the server: there must be an enabled root admin with a password who, while
/// single sign-on is required, is also marked break-glass.
pub async fn check_not_locked_out(
    tx: &mut sqlx::PgConnection,
    oidc_required: bool,
) -> ApiResult<()> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users
         WHERE role = 'admin' AND NOT disabled AND password_hash NOT LIKE '!%'
           AND (NOT $1 OR break_glass)",
    )
    .bind(oidc_required)
    .fetch_one(&mut *tx)
    .await?;
    if n == 0 {
        return Err(ApiError::conflict(
            "last_admin",
            if oidc_required {
                "this would leave no enabled administrator who can sign in with a password while single sign-on is required; mark another administrator break-glass first"
            } else {
                "this is the last enabled admin; make another user an admin first"
            },
        ));
    }
    Ok(())
}

/// Lock the users table for a change that could remove the last admin.
pub async fn lock_users(tx: &mut sqlx::PgConnection) -> ApiResult<()> {
    sqlx::query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    Ok(())
}

pub fn check_username(name: &str) -> ApiResult<String> {
    let n = name.trim();
    let ok = (1..=64).contains(&n.chars().count())
        && n.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if ok {
        Ok(n.to_owned())
    } else {
        Err(ApiError::field(
            "username",
            "must be 1 to 64 letters, digits, dots, dashes, underscores or @",
        ))
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUser {
    #[schema(example = "bob")]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    /// At least 12 characters, not containing the username.
    #[schema(example = "a long passphrase")]
    pub password: String,
    /// The global role; `null` or absent for a user who will only get grants on parts of the
    /// tree.
    #[serde(default)]
    pub role: Option<RoleDto>,
    #[serde(default)]
    pub break_glass: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUser {
    pub version: i64,
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<String>)]
    pub display_name: Option<Option<String>>,
    /// Absent leaves it; `null` removes the global role.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<RoleDto>)]
    pub role: Option<Option<RoleDto>>,
    /// Disabling ends the user's sessions.
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub break_glass: Option<bool>,
    /// Link the user to this subject (`sub`) at the configured single sign-on provider, so
    /// they can sign in there without being provisioned; `null` removes the link.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<String>)]
    pub sso_subject: Option<Option<String>>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResetPassword {
    pub version: i64,
    pub new_password: String,
}

#[utoipa::path(get, path = "/api/v1/users", tag = "users",
    responses((status = 200, description = "All users", body = Vec<UserDto>)))]
pub async fn list(State(state): State<AppState>) -> ApiResult<axum::Json<Vec<UserDto>>> {
    let users = state.store.users().list().await?;
    let mut out = Vec::with_capacity(users.len());
    for u in &users {
        out.push(with_subject(&state, u).await?);
    }
    Ok(axum::Json(out))
}

#[utoipa::path(get, path = "/api/v1/users/{id}", tag = "users",
    params(("id" = Uuid, Path, description = "User id")),
    responses((status = 200, body = UserDto), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<UserDto>> {
    let u = state.store.users().get(UserId(id)).await?;
    Ok(axum::Json(with_subject(&state, &u).await?))
}

#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = CreateUser,
    responses((status = 201, body = UserDto), (status = 400, body = ErrorBody),
              (status = 409, description = "Username taken", body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateUser>,
) -> ApiResult<(StatusCode, axum::Json<UserDto>)> {
    let username = check_username(&body.username)?;
    password::check_policy(&username, &body.password, "password")
        .map_err(|f| ApiError::validation(vec![f]))?;
    let hash = state
        .passwords
        .hash_blocking(body.password)
        .await
        .map_err(ApiError::internal)?;
    let u = state
        .store
        .users()
        .create(&NewUser {
            id: UserId::new(),
            username,
            display_name: body.display_name.filter(|d| !d.trim().is_empty()),
            password_hash: hash,
            role: body.role.map(Into::into),
        })
        .await?;
    let u = if body.break_glass {
        state
            .store
            .users()
            .update(
                u.id,
                u.version,
                &probeward_store::UserUpdate {
                    display_name: u.display_name.clone(),
                    role: u.role,
                    disabled: false,
                    break_glass: true,
                },
            )
            .await?
    } else {
        u
    };
    Audit::new(&state, &ctx, "user.create", "user", Some(u.id.to_string()))
        .after(image(&u))
        .write(&state, &ctx)
        .await?;
    crate::api::publish_access_changed(&state, Some(u.id));
    Ok((StatusCode::CREATED, axum::Json(UserDto::from(&u))))
}

#[utoipa::path(patch, path = "/api/v1/users/{id}", tag = "users", request_body = UpdateUser,
    params(("id" = Uuid, Path, description = "User id")),
    responses((status = 200, body = UserDto), (status = 404, body = ErrorBody),
              (status = 409, description = "Version conflict, or the change would leave no enabled admin", body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUser>,
) -> ApiResult<axum::Json<UserDto>> {
    let id = UserId(id);
    let config = crate::api::oidc::load_config(&state).await?;
    let link = match &body.sso_subject {
        None => None,
        Some(s) => {
            let Some(c) = &config else {
                return Err(ApiError::field(
                    "sso_subject",
                    "set up single sign-on first (Settings, Single sign-on)",
                ));
            };
            let s = s.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if s.is_some_and(|s| s.len() > 255 || s.chars().any(char::is_control)) {
                return Err(ApiError::field(
                    "sso_subject",
                    "must be at most 255 characters, with no control characters",
                ));
            }
            Some((c.issuer.clone(), s.map(str::to_owned)))
        }
    };
    let _change = crate::api::access_change(&state).await;
    let mut tx = state.store.pool().begin().await?;
    lock_users(&mut tx).await?;
    let before = state.store.users().get(id).await?;
    if before.version != body.version {
        return Err(ApiError::version_conflict(
            "the user was changed by someone else; reload and try again",
            Some(before.version),
        ));
    }
    let role: Option<Role> = match body.role {
        Some(r) => r.map(Into::into),
        None => before.role,
    };
    let disabled = body.disabled.unwrap_or(before.disabled);
    let break_glass = body.break_glass.unwrap_or(before.break_glass);
    let display_name = match body.display_name {
        Some(d) => d.filter(|d| !d.trim().is_empty()),
        None => before.display_name.clone(),
    };
    sqlx::query(
        "UPDATE users SET display_name = $3, role = $4, disabled = $5, break_glass = $7,
                version = version + 1, updated_at = $6
         WHERE id = $1 AND version = $2",
    )
    .bind(id.0)
    .bind(body.version)
    .bind(&display_name)
    .bind(role.map(Role::as_str))
    .bind(disabled)
    .bind(state.now())
    .bind(break_glass)
    .execute(&mut *tx)
    .await?;
    let oidc_required = config.as_ref().is_some_and(|c| c.enabled && c.require_oidc);
    check_not_locked_out(&mut tx, oidc_required).await?;
    if disabled && !before.disabled {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
    }
    let mut after = before.clone();
    after.role = role;
    after.disabled = disabled;
    after.break_glass = break_glass;
    after.display_name = display_name;
    Audit::new(&state, &ctx, "user.update", "user", Some(id.to_string()))
        .before(image(&before))
        .after(image(&after))
        .write_with(&mut *tx, &ctx)
        .await?;
    tx.commit().await?;
    if before.role != role || before.disabled != disabled {
        crate::api::publish_access_changed(&state, Some(id));
    }
    if let Some((issuer, subject)) = link {
        let was = subject_of(&state, id).await?;
        let oidc = state.store.oidc();
        match &subject {
            Some(s) => oidc.link(id, &issuer, s, state.now()).await?,
            None => {
                oidc.unlink(id).await?;
            }
        }
        if was != subject {
            Audit::new(&state, &ctx, "user.sso_link", "user", Some(id.to_string()))
                .before(serde_json::json!({ "issuer": issuer, "subject": was }))
                .after(serde_json::json!({ "issuer": issuer, "subject": subject }))
                .write(&state, &ctx)
                .await?;
        }
    }
    let u = state.store.users().get(id).await?;
    Ok(axum::Json(with_subject(&state, &u).await?))
}

#[utoipa::path(post, path = "/api/v1/users/{id}/password", tag = "users", request_body = ResetPassword,
    params(("id" = Uuid, Path, description = "User id")),
    responses((status = 200, body = UserDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn reset_password(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<ResetPassword>,
) -> ApiResult<axum::Json<UserDto>> {
    let id = UserId(id);
    let u = state.store.users().get(id).await?;
    if u.version != body.version {
        return Err(with_current_version(
            probeward_store::Error::VersionConflict {
                entity: "user",
                id: id.to_string(),
                expected: body.version,
            },
            Some(u.version),
        ));
    }
    password::check_policy(&u.username, &body.new_password, "new_password")
        .map_err(|f| ApiError::validation(vec![f]))?;
    let hash = state
        .passwords
        .hash_blocking(body.new_password)
        .await
        .map_err(ApiError::internal)?;
    let _change = crate::api::access_change(&state).await;
    state.store.users().set_password_hash(id, &hash).await?;
    state.store.sessions().delete_for_user(id).await?;
    Audit::new(
        &state,
        &ctx,
        "user.password_reset",
        "user",
        Some(id.to_string()),
    )
    .write(&state, &ctx)
    .await?;
    let u = state.store.users().get(id).await?;
    Ok(axum::Json(UserDto::from(&u)))
}

/// Admin reset of a user's second factor, for a lost authenticator.
#[utoipa::path(post, path = "/api/v1/users/{id}/totp/reset", tag = "users", request_body = VersionBody,
    params(("id" = Uuid, Path, description = "User id")),
    responses((status = 200, body = UserDto), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn reset_totp(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<VersionBody>,
) -> ApiResult<axum::Json<UserDto>> {
    let id = UserId(id);
    let u = state.store.users().get(id).await?;
    if u.version != body.version {
        return Err(ApiError::version_conflict(
            "the user was changed by someone else; reload and try again",
            Some(u.version),
        ));
    }
    let _change = crate::api::access_change(&state).await;
    state.vault.clear_totp_secret(id).await?;
    state.store.users().replace_recovery_codes(id, &[]).await?;
    state.store.sessions().delete_for_user(id).await?;
    Audit::new(
        &state,
        &ctx,
        "user.totp_reset",
        "user",
        Some(id.to_string()),
    )
    .before(image(&u))
    .write(&state, &ctx)
    .await?;
    let u = state.store.users().get(id).await?;
    Ok(axum::Json(UserDto::from(&u)))
}
