//! Notification destinations. The secret part of each (webhook URL, bot token, SMTP login)
//! lives in the vault and is referred to by `credential_id`; `config` holds only non-secret
//! settings, from a fixed list of keys per kind so that nothing secret is stored in the clear
//! by mistake.

use crate::api::controls::control_error;
use crate::api::{Accepted, with_current_version};
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError, UsageRef};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::{CredentialId, DestinationId};
use probeward_store::{
    Destination, DestinationKind, DestinationUpdate, MAX_GROUP_ABOVE, NewDestination,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DestinationKindDto {
    Email,
    Webhook,
    Discord,
    Telegram,
    Slack,
    Teams,
}

impl From<DestinationKind> for DestinationKindDto {
    fn from(k: DestinationKind) -> Self {
        match k {
            DestinationKind::Email => DestinationKindDto::Email,
            DestinationKind::Webhook => DestinationKindDto::Webhook,
            DestinationKind::Discord => DestinationKindDto::Discord,
            DestinationKind::Telegram => DestinationKindDto::Telegram,
            DestinationKind::Slack => DestinationKindDto::Slack,
            DestinationKind::Teams => DestinationKindDto::Teams,
        }
    }
}

impl From<DestinationKindDto> for DestinationKind {
    fn from(k: DestinationKindDto) -> Self {
        match k {
            DestinationKindDto::Email => DestinationKind::Email,
            DestinationKindDto::Webhook => DestinationKind::Webhook,
            DestinationKindDto::Discord => DestinationKind::Discord,
            DestinationKindDto::Telegram => DestinationKind::Telegram,
            DestinationKindDto::Slack => DestinationKind::Slack,
            DestinationKindDto::Teams => DestinationKind::Teams,
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Destination)]
pub struct DestinationDto {
    pub id: Uuid,
    #[schema(example = "On-call email")]
    pub name: String,
    pub kind: DestinationKindDto,
    /// Non-secret settings. email: `to` (list of addresses), `subject_prefix`;
    /// telegram: `chat_id`; webhook: `signing_credential_id`. Every kind but webhook also takes
    /// `group_above` (0 to 100, default 5): when more notifications than that fall due at once
    /// they are sent as one message; 0 never groups. Webhooks are never grouped.
    #[schema(value_type = HashMap<String, serde_json::Value>, example = json!({"to": ["ops@example.org"]}))]
    pub config: Value,
    /// The vault credential with the secret part: a `secret` credential holding the URL or bot
    /// token for webhook, discord, telegram, slack and teams (the workflow webhook URL);
    /// optionally an `smtp` login for email (the global SMTP login is used otherwise).
    pub credential_id: Option<Uuid>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

impl From<&Destination> for DestinationDto {
    fn from(d: &Destination) -> Self {
        DestinationDto {
            id: d.id.0,
            name: d.name.clone(),
            kind: d.kind.into(),
            config: d.config.clone(),
            credential_id: d.credential_id.map(|c| c.0),
            enabled: d.enabled,
            created_at: d.created_at,
            updated_at: d.updated_at,
            version: d.version,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDestination {
    pub name: String,
    pub kind: DestinationKindDto,
    #[serde(default)]
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub config: Option<Value>,
    #[serde(default)]
    pub credential_id: Option<Uuid>,
    /// Defaults to true.
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDestination {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    /// Replaces the whole config.
    #[serde(default)]
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub config: Option<Value>,
    /// Absent leaves it; `null` clears it.
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<Uuid>)]
    pub credential_id: Option<Option<Uuid>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c == ',' || c == '<' || c == '>')
        && s.len() <= 254
}

/// Check a destination's config and credential for its kind. Returns the config to store.
async fn check(
    state: &AppState,
    kind: DestinationKind,
    config: Value,
    credential: Option<CredentialId>,
) -> ApiResult<Value> {
    // The credentials the config names are looked up first, because the check is not async.
    let mut kinds = std::collections::HashMap::new();
    let mut wanted: Vec<CredentialId> = credential.into_iter().collect();
    if let Some(Value::String(s)) = config.get(crate::notify::SIGNING_CREDENTIAL_KEY)
        && let Ok(id) = Uuid::parse_str(s.trim())
    {
        wanted.push(CredentialId(id));
    }
    for id in wanted {
        match state.vault.meta(id).await {
            Ok(m) => {
                kinds.insert(id, m.kind);
            }
            Err(probeward_store::Error::NotFound { .. }) => {}
            Err(other) => return Err(other.into()),
        }
    }
    check_with(kind, config, credential, &|id| kinds.get(&id).cloned())
        .map_err(ApiError::validation)
}

/// The rules for a destination, answered from `credential_kind` instead of the vault, so that
/// the configuration import applies the same ones.
pub(crate) fn check_with(
    kind: DestinationKind,
    config: Value,
    credential: Option<CredentialId>,
    credential_kind: &dyn Fn(CredentialId) -> Option<String>,
) -> Result<Value, Vec<FieldError>> {
    let mut e = Vec::new();
    let Value::Object(config) = config else {
        return Err(vec![FieldError::new("config", "must be a JSON object")]);
    };
    let allowed: &[&str] = match kind {
        DestinationKind::Email => &["to", "subject_prefix", "group_above"],
        DestinationKind::Telegram => &["chat_id", "group_above"],
        DestinationKind::Webhook => &[crate::notify::SIGNING_CREDENTIAL_KEY],
        DestinationKind::Discord => &["group_above"],
        DestinationKind::Slack | DestinationKind::Teams => &["group_above"],
    };
    for k in config.keys() {
        if !allowed.contains(&k.as_str()) {
            e.push(FieldError::new(
                format!("config.{k}"),
                format!("is not a {} setting", kind.as_str()),
            ));
        }
    }
    let mut out = Map::new();
    if kind != DestinationKind::Webhook {
        match config.get("group_above") {
            None | Some(Value::Null) => {}
            Some(v) => match v.as_u64().filter(|n| *n <= u64::from(MAX_GROUP_ABOVE)) {
                Some(n) => {
                    out.insert("group_above".into(), Value::from(n));
                }
                None => e.push(FieldError::new(
                    "config.group_above",
                    format!("must be a whole number from 0 to {MAX_GROUP_ABOVE}; 0 never groups"),
                )),
            },
        }
    }
    match kind {
        DestinationKind::Email => {
            match config.get("to") {
                Some(Value::Array(list)) if !list.is_empty() && list.len() <= 50 => {
                    let mut to = Vec::new();
                    for (i, v) in list.iter().enumerate() {
                        match v.as_str().map(str::trim) {
                            Some(a) if looks_like_email(a) => to.push(Value::from(a)),
                            _ => e.push(FieldError::new(
                                format!("config.to[{i}]"),
                                "must be an email address",
                            )),
                        }
                    }
                    out.insert("to".into(), Value::Array(to));
                }
                _ => e.push(FieldError::new(
                    "config.to",
                    "must be a list of 1 to 50 email addresses",
                )),
            }
            match config.get("subject_prefix") {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) if s.chars().count() <= 100 => {
                    out.insert("subject_prefix".into(), Value::from(s.as_str()));
                }
                Some(_) => e.push(FieldError::new(
                    "config.subject_prefix",
                    "must be text of at most 100 characters",
                )),
            }
        }
        DestinationKind::Telegram => match config.get("chat_id") {
            Some(Value::String(s)) if !s.trim().is_empty() && s.len() <= 100 => {
                out.insert("chat_id".into(), Value::from(s.trim()));
            }
            Some(Value::Number(n)) if n.is_i64() => {
                out.insert("chat_id".into(), Value::from(n.to_string()));
            }
            _ => e.push(FieldError::new(
                "config.chat_id",
                "must be the chat id, e.g. -1001234567890 or @channel",
            )),
        },
        DestinationKind::Webhook => match config.get(crate::notify::SIGNING_CREDENTIAL_KEY) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                let field = format!("config.{}", crate::notify::SIGNING_CREDENTIAL_KEY);
                match uuid::Uuid::parse_str(s.trim()) {
                    Ok(id) => match credential_kind(CredentialId(id)) {
                        Some(k) if k == "secret" => {
                            out.insert(
                                crate::notify::SIGNING_CREDENTIAL_KEY.into(),
                                Value::from(id.to_string()),
                            );
                        }
                        Some(k) => e.push(FieldError::new(
                            field,
                            format!("must be a secret credential, not {k}"),
                        )),
                        None => e.push(FieldError::new(
                            field,
                            "refers to a credential that does not exist",
                        )),
                    },
                    Err(_) => e.push(FieldError::new(field, "must be a credential id")),
                }
            }
            Some(_) => e.push(FieldError::new(
                format!("config.{}", crate::notify::SIGNING_CREDENTIAL_KEY),
                "must be the id of a secret credential holding the signing key",
            )),
        },
        DestinationKind::Discord => {}
        DestinationKind::Slack | DestinationKind::Teams => {}
    }
    let wanted = match kind {
        DestinationKind::Email => "smtp",
        _ => "secret",
    };
    match credential {
        None if kind != DestinationKind::Email => e.push(FieldError::new(
            "credential_id",
            match kind {
                DestinationKind::Telegram => {
                    "is required: a secret credential holding the bot token"
                }
                _ => "is required: a secret credential holding the URL",
            },
        )),
        None => {}
        Some(id) => match credential_kind(id) {
            Some(k) if k == wanted => {}
            Some(k) => e.push(FieldError::new(
                "credential_id",
                format!("must be a {wanted} credential, not {k}"),
            )),
            None => e.push(FieldError::new(
                "credential_id",
                "refers to a credential that does not exist",
            )),
        },
    }
    if e.is_empty() {
        Ok(Value::Object(out))
    } else {
        Err(e)
    }
}

/// Where a destination is named in notification rules.
pub async fn usage_of(state: &AppState, id: DestinationId) -> ApiResult<Vec<UsageRef>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT t, id::text, name FROM (
             SELECT 'probe' AS t, id, name, settings FROM probes
             UNION ALL SELECT 'group', id, name, settings FROM groups
             UNION ALL SELECT 'device', id, name, settings FROM devices
             UNION ALL SELECT 'sensor', id, name, settings FROM sensors) n
         WHERE jsonb_path_exists(n.settings, '$.notify[*] ? (@.destination == $d)',
                                 jsonb_build_object('d', $1::text))
         ORDER BY t, name",
    )
    .bind(id.0)
    .fetch_all(state.store.pool())
    .await?;
    Ok(rows
        .into_iter()
        .map(|(object_type, object_id, name)| UsageRef {
            object_type,
            object_id: Some(object_id),
            name,
            field: "settings.notify".into(),
        })
        .collect())
}

#[utoipa::path(get, path = "/api/v1/destinations", tag = "notifications",
    responses((status = 200, body = [DestinationDto])))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<Vec<DestinationDto>>> {
    let full = ctx.authz()?.global(crate::authz::Action::Read);
    let all = state.store.destinations().list().await?;
    Ok(axum::Json(all.iter().map(|d| shown(d, full)).collect()))
}

/// Without a root grant a destination is shown by name and kind only, so it can be chosen in a
/// notification rule: never its recipients or settings.
fn shown(d: &Destination, full: bool) -> DestinationDto {
    let mut dto = DestinationDto::from(d);
    if !full {
        dto.config = Value::Object(Map::new());
        dto.credential_id = None;
    }
    dto
}

#[utoipa::path(get, path = "/api/v1/destinations/{id}", tag = "notifications",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses((status = 200, body = DestinationDto), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<DestinationDto>> {
    let full = ctx.authz()?.global(crate::authz::Action::Read);
    let d = state.store.destinations().get(DestinationId(id)).await?;
    Ok(axum::Json(shown(&d, full)))
}

#[utoipa::path(post, path = "/api/v1/destinations", tag = "notifications", request_body = CreateDestination,
    responses((status = 201, body = DestinationDto), (status = 400, body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateDestination>,
) -> ApiResult<(StatusCode, axum::Json<DestinationDto>)> {
    let name = crate::api::nodes::check_name("name", &body.name)
        .map_err(|f| ApiError::validation(vec![f]))?;
    let kind: DestinationKind = body.kind.into();
    let credential = body.credential_id.map(CredentialId);
    let config = check(
        &state,
        kind,
        body.config.unwrap_or_else(|| Value::Object(Map::new())),
        credential,
    )
    .await?;
    let d = state
        .store
        .destinations()
        .create(&NewDestination {
            id: DestinationId::new(),
            name,
            kind,
            config,
            credential_id: credential,
            enabled: body.enabled.unwrap_or(true),
        })
        .await?;
    let dto = DestinationDto::from(&d);
    Audit::new(
        &state,
        &ctx,
        "destination.create",
        "destination",
        Some(d.id.to_string()),
    )
    .after(&dto)
    .write(&state, &ctx)
    .await?;
    Ok((StatusCode::CREATED, axum::Json(dto)))
}

#[utoipa::path(patch, path = "/api/v1/destinations/{id}", tag = "notifications", request_body = UpdateDestination,
    params(("id" = Uuid, Path, description = "Destination id")),
    responses((status = 200, body = DestinationDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDestination>,
) -> ApiResult<axum::Json<DestinationDto>> {
    let id = DestinationId(id);
    let before = state.store.destinations().get(id).await?;
    let name = match &body.name {
        Some(n) => {
            crate::api::nodes::check_name("name", n).map_err(|f| ApiError::validation(vec![f]))?
        }
        None => before.name.clone(),
    };
    let credential = match body.credential_id {
        Some(c) => c.map(CredentialId),
        None => before.credential_id,
    };
    let config = check(
        &state,
        before.kind,
        body.config.unwrap_or_else(|| before.config.clone()),
        credential,
    )
    .await?;
    let u = DestinationUpdate {
        name,
        config,
        credential_id: credential,
        enabled: body.enabled.unwrap_or(before.enabled),
    };
    let after = match state
        .store
        .destinations()
        .update(id, body.version, &u)
        .await
    {
        Ok(d) => d,
        Err(e) => {
            let current = state
                .store
                .destinations()
                .get(id)
                .await
                .ok()
                .map(|d| d.version);
            return Err(with_current_version(e, current));
        }
    };
    let dto = DestinationDto::from(&after);
    Audit::new(
        &state,
        &ctx,
        "destination.update",
        "destination",
        Some(id.to_string()),
    )
    .before(DestinationDto::from(&before))
    .after(&dto)
    .write(&state, &ctx)
    .await?;
    Ok(axum::Json(dto))
}

#[utoipa::path(delete, path = "/api/v1/destinations/{id}", tag = "notifications",
    params(("id" = Uuid, Path, description = "Destination id"), crate::api::VersionParam),
    responses((status = 204, description = "Deleted"), (status = 404, body = ErrorBody),
              (status = 409, description = "Still named in notification rules (see `usage`), or a version conflict", body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Query(v): Query<crate::api::VersionParam>,
) -> ApiResult<StatusCode> {
    let id = DestinationId(id);
    let before = state.store.destinations().get(id).await?;
    if before.version != v.version {
        return Err(ApiError::version_conflict(
            "the destination was changed by someone else; reload it and try again",
            Some(before.version),
        ));
    }
    let used = usage_of(&state, id).await?;
    if !used.is_empty() {
        let n = used.len();
        return Err(ApiError::conflict(
            "in_use",
            format!(
                "the destination is named in the notification rules of {n} node{}; remove those rules first",
                if n == 1 { "" } else { "s" }
            ),
        )
        .with_usage(used));
    }
    state.store.destinations().delete(id).await?;
    Audit::new(
        &state,
        &ctx,
        "destination.delete",
        "destination",
        Some(id.to_string()),
    )
    .before(DestinationDto::from(&before))
    .write(&state, &ctx)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/destinations/{id}/test", tag = "notifications",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses((status = 200, description = "The test notification was sent", body = Accepted),
              (status = 404, body = ErrorBody),
              (status = 502, description = "The channel refused or failed; the message says why", body = ErrorBody),
              (status = 503, description = "No runtime attached", body = ErrorBody)))]
pub async fn test(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Accepted>> {
    let user = ctx.user()?.id;
    let d = state.store.destinations().get(DestinationId(id)).await?;
    let result = state.control.send_test_notification(d.id, user).await;
    let outcome = match &result {
        Ok(()) => "sent",
        Err(_) => "failed",
    };
    Audit::new(
        &state,
        &ctx,
        "destination.test",
        "destination",
        Some(id.to_string()),
    )
    .after(serde_json::json!({ "outcome": outcome }))
    .write(&state, &ctx)
    .await?;
    result.map_err(control_error)?;
    Ok(Accepted::yes())
}

#[cfg(test)]
mod tests {
    use super::looks_like_email;

    #[test]
    fn email_check_is_plausible_not_strict() {
        assert!(looks_like_email("ops@example.org"));
        assert!(!looks_like_email("ops@example"));
        assert!(!looks_like_email("a b@example.org"));
        assert!(!looks_like_email("@example.org"));
        assert!(!looks_like_email("ops@example.org, x@y.z"));
    }
}
