//! Personal API tokens for scripts.
//!
//! A user creates tokens for themselves; the secret is in the creation response and nowhere
//! else, ever. A token can be limited to a subtree and to a set of actions, never beyond what
//! its creator holds there; on every use it is checked again against what the owner holds
//! now (see `docs/access-control.md`). Global administrators can list and revoke anyone's
//! tokens. Every creation, revocation
//! and expiry is audited, and so is every change a token makes (the actor names the owner and
//! the token). See [`crate::auth::api_token`] for how requests are authenticated.

use crate::api::users::RoleDto;
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::auth::api_token::{self, MAX_ACTIVE_PER_USER};
use crate::authz::{Action, Actions, Node};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::UserId;
use probeward_store::{ApiToken, GrantNode, NewApiToken, Role, TokenScope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Longest a token may live. Tokens meant to last longer can be recreated.
pub const MAX_LIFETIME_DAYS: i64 = 3650;

/// An API token as listed. The secret is never part of it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = ApiToken)]
pub struct ApiTokenDto {
    pub id: Uuid,
    #[schema(example = "backup script")]
    pub name: String,
    /// What the token may do. Never more than its owner's role, which may have dropped since.
    pub role: RoleDto,
    /// The first characters of the secret, to tell tokens apart: `pwt_Ab3dEf…`.
    pub hint: String,
    pub owner_id: Uuid,
    pub owner: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// `active`, `expired` or `revoked`.
    #[schema(example = "active")]
    pub status: String,
    /// Where the token works.
    pub scope: TokenScopeDto,
    /// The actions it is limited to; absent for every action of its role.
    pub actions: Option<Vec<Action>>,
}

/// Where a token works: `all` (everything its owner can reach), one `probe`, `group` or
/// `device` and everything below it, or `gone` when that node was deleted (the token then
/// reaches nothing).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TokenScope)]
pub struct TokenScopeDto {
    #[schema(example = "group")]
    pub kind: String,
    #[serde(default)]
    pub id: Option<Uuid>,
}

fn scope_dto(s: TokenScope) -> TokenScopeDto {
    match s {
        TokenScope::Whole => TokenScopeDto {
            kind: "all".into(),
            id: None,
        },
        TokenScope::Gone => TokenScopeDto {
            kind: "gone".into(),
            id: None,
        },
        TokenScope::Node(n) => TokenScopeDto {
            kind: n.kind().into(),
            id: Some(n.id()),
        },
    }
}

fn token_actions(t: &ApiToken) -> Option<Vec<Action>> {
    t.actions
        .as_ref()
        .map(|a| a.iter().filter_map(|s| Action::parse(s)).collect())
}

fn status(t: &ApiToken, now: DateTime<Utc>) -> &'static str {
    if t.revoked_at.is_some() {
        "revoked"
    } else if t.expired_at(now) {
        "expired"
    } else {
        "active"
    }
}

fn dto(t: &ApiToken, owner: Option<String>, now: DateTime<Utc>) -> ApiTokenDto {
    ApiTokenDto {
        id: t.id,
        name: t.name.clone(),
        role: t.role.into(),
        hint: format!("{}{}…", api_token::TOKEN_PREFIX, t.prefix),
        owner_id: t.user_id.0,
        owner,
        created_at: t.created_at,
        expires_at: t.expires_at,
        last_used_at: t.last_used_at,
        last_used_ip: t.last_used_ip.map(|i| i.to_string()),
        revoked_at: t.revoked_at,
        status: status(t, now).to_owned(),
        scope: scope_dto(t.scope),
        actions: token_actions(t),
    }
}

/// What the audit log keeps of a token: everything but the secret and its hash.
fn image(t: &ApiToken, owner: &str) -> serde_json::Value {
    serde_json::json!({
        "token_id": t.id,
        "name": t.name,
        "role": t.role.as_str(),
        "owner": owner,
        "owner_id": t.user_id.0,
        "expires_at": t.expires_at,
        "scope": scope_dto(t.scope),
        "actions": t.actions,
    })
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    /// Global administrators only: list everyone's tokens instead of their own.
    pub all: Option<bool>,
}

#[utoipa::path(get, path = "/api/v1/tokens", tag = "tokens", params(ListParams),
    responses((status = 200, description = "Your tokens, newest first; with `all=true`, an administrator sees everyone's", body = [ApiTokenDto]),
              (status = 403, body = ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<ListParams>,
) -> ApiResult<axum::Json<Vec<ApiTokenDto>>> {
    let me = ctx.user()?;
    let now = state.now();
    let tokens = if p.all.unwrap_or(false) {
        if !ctx.authz()?.global(Action::Administer) {
            return Err(ApiError::forbidden(
                "only administrators can list everyone's tokens",
            ));
        }
        state.store.api_tokens().list_all().await?
    } else {
        state.store.api_tokens().list_for_user(me.id).await?
    };
    let names: std::collections::HashMap<UserId, String> = state
        .store
        .users()
        .list()
        .await?
        .into_iter()
        .map(|u| (u.id, u.username))
        .collect();
    Ok(axum::Json(
        tokens
            .iter()
            .map(|t| dto(t, names.get(&t.user_id).cloned(), now))
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateToken {
    /// What the token is for, shown in lists and in the audit log.
    #[schema(example = "nightly backup check")]
    pub name: String,
    /// At most your own role.
    pub role: RoleDto,
    /// When the token stops working. Leave out for a token that never expires.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Limit the token to one probe, group or device and everything below it. Leave out (or
    /// `all`) for everything you can reach. You must hold the role you ask for on that node.
    #[serde(default)]
    pub scope: Option<TokenScopeDto>,
    /// Limit the token to these actions. Leave out for every action of the role.
    #[serde(default)]
    pub actions: Option<Vec<Action>>,
}

/// The one response that carries the secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedToken {
    #[serde(flatten)]
    pub token: ApiTokenDto,
    /// The token. It is shown here once and cannot be read again; send it as
    /// `Authorization: Bearer <token>`.
    #[schema(example = "pwt_ExampleExampleExampleExampleExampleExample")]
    pub secret: String,
}

fn check_name(name: &str) -> Result<String, FieldError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 80 || n.chars().any(char::is_control) {
        return Err(FieldError::new(
            "name",
            "must be 1 to 80 characters, with no control characters",
        ));
    }
    Ok(n.to_owned())
}

#[utoipa::path(post, path = "/api/v1/tokens", tag = "tokens", request_body = CreateToken,
    responses((status = 201, description = "Created. The secret is in this response only.", body = CreatedToken),
              (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateToken>,
) -> ApiResult<(StatusCode, axum::Json<CreatedToken>)> {
    let me = ctx.user()?.clone();
    let now = state.now();
    let mut errors = Vec::new();
    let name = match check_name(&body.name) {
        Ok(n) => Some(n),
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let role: Role = body.role.into();
    let authz = ctx.authz()?;
    let scope = match body.scope.as_ref().map(|s| (s.kind.as_str(), s.id)) {
        None | Some(("all", None)) => Some(TokenScope::Whole),
        Some((kind, Some(id))) => match GrantNode::parse(kind, id) {
            Some(n) if authz.sees(n.into()) => Some(TokenScope::Node(n)),
            Some(_) => {
                errors.push(FieldError::new("scope", format!("{kind} {id} not found")));
                None
            }
            None => {
                errors.push(FieldError::new(
                    "scope.kind",
                    "must be all, probe, group or device",
                ));
                None
            }
        },
        Some(_) => {
            errors.push(FieldError::new(
                "scope",
                "all takes no id; probe, group and device need one",
            ));
            None
        }
    };
    let limit: Option<Actions> = body.actions.as_ref().map(|a| a.iter().copied().collect());
    if limit.is_some_and(Actions::is_empty) {
        errors.push(FieldError::new("actions", "must name at least one action"));
    }
    // Actions narrow the role; one the role does not give would be a promise the token never
    // keeps. `administer` comes only with an admin token over everything.
    let whole = matches!(scope, Some(TokenScope::Whole));
    let of_role = Actions::of_role(role, whole);
    if let Some(l) = limit {
        for a in l.list() {
            if !of_role.contains(a) {
                errors.push(FieldError::new(
                    "actions",
                    format!(
                        "{} is not part of the {} role here",
                        a.as_str(),
                        role.as_str()
                    ),
                ));
            }
        }
    }
    match scope {
        Some(TokenScope::Node(n)) => {
            let at = Node::from(n);
            let mut asked = Actions::of_role(role, false);
            if let Some(l) = limit {
                asked = asked.intersect(l);
            }
            if !asked.is_subset_of(authz.actions(at)) {
                errors.push(FieldError::new(
                    "role",
                    format!("cannot be more than you hold on this {}", n.kind()),
                ));
            }
        }
        Some(_) => {
            let mine = authz.principal.highest_role();
            if !mine.is_some_and(|m| api_token::role_allowed(role, m)) {
                errors.push(FieldError::new(
                    "role",
                    match mine {
                        Some(m) => format!("cannot be higher than your own role ({})", m.as_str()),
                        None => "you hold no role anywhere".to_owned(),
                    },
                ));
            }
        }
        None => {}
    }
    if let Some(e) = body.expires_at {
        if e <= now {
            errors.push(FieldError::new("expires_at", "must be in the future"));
        } else if e - now > TimeDelta::days(MAX_LIFETIME_DAYS) {
            errors.push(FieldError::new(
                "expires_at",
                format!("must be within {MAX_LIFETIME_DAYS} days"),
            ));
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    let (Some(name), Some(scope)) = (name, scope) else {
        return Err(ApiError::internal("token fields missing after validation"));
    };
    if state.store.api_tokens().count_active(me.id, now).await? >= MAX_ACTIVE_PER_USER {
        return Err(ApiError::conflict(
            "too_many_tokens",
            format!("you already have {MAX_ACTIVE_PER_USER} active tokens; revoke some first"),
        ));
    }
    let generated = api_token::generate().map_err(ApiError::internal)?;
    let stored = state
        .store
        .api_tokens()
        .create(&NewApiToken {
            id: Uuid::now_v7(),
            user_id: me.id,
            name,
            role,
            token_hash: generated.hash,
            prefix: generated.prefix,
            created_at: now,
            expires_at: body.expires_at,
            scope,
            actions: limit.map(|l| l.names()),
        })
        .await?;
    Audit::new(
        &state,
        &ctx,
        "token.create",
        "api_token",
        Some(stored.id.to_string()),
    )
    .after(image(&stored, &me.username))
    .write(&state, &ctx)
    .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(CreatedToken {
            token: dto(&stored, Some(me.username.clone()), now),
            secret: generated.secret,
        }),
    ))
}

#[utoipa::path(delete, path = "/api/v1/tokens/{id}", tag = "tokens",
    params(("id" = Uuid, Path, description = "Token id")),
    responses((status = 200, description = "Revoked (or already was); it stops working at once", body = ApiTokenDto),
              (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<ApiTokenDto>> {
    let me = ctx.user()?.clone();
    let now = state.now();
    let tokens = state.store.api_tokens();
    let token = tokens.get(id).await?;
    // Someone else's token is not even confirmed to exist to a non-administrator.
    if token.user_id != me.id && !ctx.authz()?.global(Action::Administer) {
        return Err(ApiError::not_found(format!("token {id} not found")));
    }
    let owner = state
        .store
        .users()
        .get(token.user_id)
        .await
        .map(|u| u.username)
        .unwrap_or_default();
    if let Some(before) = tokens.revoke(id, me.id, now).await? {
        Audit::new(
            &state,
            &ctx,
            "token.revoke",
            "api_token",
            Some(id.to_string()),
        )
        .before(image(&before, &owner))
        .after(serde_json::json!({"revoked_by": me.username, "revoked_at": now}))
        .write(&state, &ctx)
        .await?;
    } else {
        // Revoking twice changes nothing, so there is nothing to audit; say so to the caller.
        ctx.mark_audited();
    }
    let after = tokens.get(id).await?;
    Ok(axum::Json(dto(&after, Some(owner), now)))
}
