//! Single sign-on with an OpenID Connect provider: the configuration (root admins), the sign-in
//! options on the login page, and the authorisation code flow with PKCE.
//!
//! Users are matched by the provider's issuer and subject, never by email. With just-in-time
//! provisioning off a subject no administrator linked is refused; with it on, the first login
//! creates a user with no password and no rights. Group mappings turn values of a groups claim
//! into grants, re-evaluated at every login. Sign-out is local only: the provider's session is
//! left alone, and back-channel logout is not supported (see `docs/sso.md`).

use crate::api::access::grant_image;
use crate::api::users::{NO_PASSWORD, RoleDto, check_not_locked_out, lock_users};
use crate::audit::Audit;
use crate::auth::jose::{self, Expect};
use crate::auth::oidc::{self as rp, OidcError, random_token, sha256};
use crate::auth::{Ctx, start_session};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Json, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::TimeDelta;
use probeward_model::{CredentialId, UserId};
use probeward_store::{Actor, GrantNode, LoginAttempt, NewUser, OidcGrant, Role, TakenLogin, User};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// The settings key the configuration is stored under.
pub const SETTINGS_KEY: &str = "oidc";
/// The cookie that ties a login to the browser that started it.
pub const BINDING_COOKIE: &str = "probeward_oidc";
pub const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";
/// A login must come back from the provider within this time.
pub const LOGIN_TTL_SECS: i64 = 10 * 60;

/// One provider group mapped to a role on a node (or on the root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = OidcGroupMapping)]
pub struct GroupMapping {
    /// The value in the groups claim.
    #[schema(example = "noc-oslo")]
    pub group: String,
    /// `root`, `probe`, `group` or `device`.
    #[schema(example = "group")]
    pub node_kind: String,
    /// `null` for the root.
    pub node_id: Option<Uuid>,
    pub role: RoleDto,
}

/// The stored configuration. The client secret is a vault entry and never leaves it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OidcConfig {
    pub enabled: bool,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<CredentialId>,
    pub scopes: Vec<String>,
    /// The claim holding the username for new users.
    pub username_claim: String,
    pub groups_claim: Option<String>,
    pub group_mappings: Vec<GroupMapping>,
    pub jit_provisioning: bool,
    pub require_oidc: bool,
}

pub async fn load_config(state: &AppState) -> ApiResult<Option<OidcConfig>> {
    Ok(state.store.settings().get(SETTINGS_KEY).await?)
}

/// The configuration as shown to administrators.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = OidcSettings)]
pub struct OidcSettingsDto {
    pub enabled: bool,
    /// The button text on the login page, after "Sign in with".
    #[schema(example = "Company login")]
    pub display_name: String,
    /// The provider's issuer URL; its discovery document is at
    /// `{issuer}/.well-known/openid-configuration`.
    #[schema(example = "https://login.example.org/realms/acme")]
    pub issuer: String,
    pub client_id: String,
    /// Whether a client secret is stored. The secret itself is never returned.
    pub client_secret_set: bool,
    /// Requested besides `openid`.
    pub scopes: Vec<String>,
    pub username_claim: String,
    pub groups_claim: Option<String>,
    pub group_mappings: Vec<GroupMapping>,
    /// Create a user, with no rights, at the first login of an unknown subject.
    pub jit_provisioning: bool,
    /// Refuse password logins except for break-glass users.
    pub require_oidc: bool,
    /// What to register at the provider as the redirect URI.
    pub redirect_uri: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = OidcSettingsUpdate)]
pub struct OidcSettingsUpdate {
    pub enabled: bool,
    #[serde(default)]
    pub display_name: Option<String>,
    pub issuer: String,
    pub client_id: String,
    /// A new client secret; absent keeps the stored one.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub username_claim: Option<String>,
    #[serde(default)]
    pub groups_claim: Option<String>,
    #[serde(default)]
    pub group_mappings: Vec<GroupMapping>,
    #[serde(default)]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub require_oidc: bool,
}

impl std::fmt::Debug for OidcSettingsUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcSettingsUpdate")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

pub async fn redirect_uri(state: &AppState) -> ApiResult<String> {
    let base = state
        .store
        .settings()
        .public_url()
        .await?
        .unwrap_or_else(|| state.config.public_url.clone());
    Ok(format!("{}{CALLBACK_PATH}", base.trim_end_matches('/')))
}

fn settings_dto(c: Option<&OidcConfig>, redirect_uri: String) -> OidcSettingsDto {
    match c {
        Some(c) => OidcSettingsDto {
            enabled: c.enabled,
            display_name: c.display_name.clone(),
            issuer: c.issuer.clone(),
            client_id: c.client_id.clone(),
            client_secret_set: c.client_secret.is_some(),
            scopes: c.scopes.clone(),
            username_claim: c.username_claim.clone(),
            groups_claim: c.groups_claim.clone(),
            group_mappings: c.group_mappings.clone(),
            jit_provisioning: c.jit_provisioning,
            require_oidc: c.require_oidc,
            redirect_uri,
        },
        None => OidcSettingsDto {
            enabled: false,
            display_name: String::new(),
            issuer: String::new(),
            client_id: String::new(),
            client_secret_set: false,
            scopes: vec!["profile".into(), "email".into()],
            username_claim: "preferred_username".into(),
            groups_claim: None,
            group_mappings: vec![],
            jit_provisioning: false,
            require_oidc: false,
            redirect_uri,
        },
    }
}

/// Audit image: everything but the secret, which is only said to be set.
fn config_image(c: &OidcConfig) -> serde_json::Value {
    serde_json::json!({
        "enabled": c.enabled,
        "display_name": c.display_name,
        "issuer": c.issuer,
        "client_id": c.client_id,
        "client_secret_set": c.client_secret.is_some(),
        "scopes": c.scopes,
        "username_claim": c.username_claim,
        "groups_claim": c.groups_claim,
        "group_mappings": c.group_mappings,
        "jit_provisioning": c.jit_provisioning,
        "require_oidc": c.require_oidc,
    })
}

#[utoipa::path(get, path = "/api/v1/settings/oidc", tag = "settings",
    responses((status = 200, body = OidcSettingsDto)))]
pub async fn get_config(State(state): State<AppState>) -> ApiResult<axum::Json<OidcSettingsDto>> {
    let c = load_config(&state).await?;
    Ok(axum::Json(settings_dto(
        c.as_ref(),
        redirect_uri(&state).await?,
    )))
}

fn mapping_node(m: &GroupMapping) -> Result<Option<GrantNode>, String> {
    match (m.node_kind.as_str(), m.node_id) {
        ("root", None) => Ok(None),
        ("root", Some(_)) => Err("a root mapping has no node id".into()),
        (kind, Some(id)) => GrantNode::parse(kind, id)
            .map(Some)
            .ok_or_else(|| format!("{kind:?} is not root, probe, group or device")),
        (_, None) => Err("needs a node id".into()),
    }
}

#[utoipa::path(put, path = "/api/v1/settings/oidc", tag = "settings", request_body = OidcSettingsUpdate,
    responses((status = 200, body = OidcSettingsDto), (status = 400, body = ErrorBody),
              (status = 409, description = "Requiring single sign-on would lock every administrator out", body = ErrorBody)))]
pub async fn put_config(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<OidcSettingsUpdate>,
) -> ApiResult<axum::Json<OidcSettingsDto>> {
    let mut fields = Vec::new();
    let issuer = body.issuer.trim().to_owned();
    let issuer_ok = url::Url::parse(&issuer)
        .ok()
        .is_some_and(|u| rp::allowed_url(&u, state.oidc.allow_http_loopback()));
    if body.enabled || !issuer.is_empty() {
        if !issuer_ok {
            fields.push(crate::error::FieldError::new(
                "issuer",
                "must be an https URL",
            ));
        }
        if body.client_id.trim().is_empty() {
            fields.push(crate::error::FieldError::new("client_id", "is required"));
        }
    }
    for (i, m) in body.group_mappings.iter().enumerate() {
        if m.group.trim().is_empty() {
            fields.push(crate::error::FieldError::new(
                format!("group_mappings[{i}].group"),
                "is required",
            ));
        }
        if let Err(e) = mapping_node(m) {
            fields.push(crate::error::FieldError::new(
                format!("group_mappings[{i}].node_kind"),
                e,
            ));
        }
    }
    if !body.group_mappings.is_empty()
        && body
            .groups_claim
            .as_deref()
            .is_none_or(|c| c.trim().is_empty())
    {
        fields.push(crate::error::FieldError::new(
            "groups_claim",
            "is required for group mappings",
        ));
    }
    if !fields.is_empty() {
        return Err(ApiError::validation(fields));
    }
    let before = load_config(&state).await?;
    if body.enabled
        && body.client_secret.is_none()
        && before.as_ref().and_then(|c| c.client_secret).is_none()
    {
        return Err(ApiError::field("client_secret", "is required"));
    }
    let now = state.now();
    let previous = before.as_ref().and_then(|c| c.client_secret);
    // Stored before the users lock is taken; the one it replaces goes in the transaction.
    let added = match body.client_secret.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(state.vault.add_oidc_secret(s, now).await?),
        _ => None,
    };
    let result = save_config(&state, &ctx, body, issuer, before, previous, added, now).await;
    if result.is_err()
        && let Some(id) = added
        && let Ok(mut conn) = state.store.pool().acquire().await
    {
        // Best effort: the change was refused, so the new secret is referred to by nothing.
        let _ = probeward_store::vault::Vault::remove_oidc_secret(&mut conn, id).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn save_config(
    state: &AppState,
    ctx: &Ctx,
    body: OidcSettingsUpdate,
    issuer: String,
    before: Option<OidcConfig>,
    previous: Option<CredentialId>,
    added: Option<CredentialId>,
    now: chrono::DateTime<chrono::Utc>,
) -> ApiResult<axum::Json<OidcSettingsDto>> {
    let mut tx = state.store.pool().begin().await?;
    lock_users(&mut tx).await?;
    check_not_locked_out(&mut tx, body.enabled && body.require_oidc).await?;
    let secret = added.or(previous);
    if let (Some(_), Some(old)) = (added, previous) {
        probeward_store::vault::Vault::remove_oidc_secret(&mut tx, old).await?;
    }
    let config = OidcConfig {
        enabled: body.enabled,
        display_name: body
            .display_name
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "single sign-on".into()),
        issuer,
        client_id: body.client_id.trim().to_owned(),
        client_secret: secret,
        scopes: body
            .scopes
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s != "openid")
            .collect(),
        username_claim: body
            .username_claim
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "preferred_username".into()),
        groups_claim: body
            .groups_claim
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty()),
        group_mappings: body.group_mappings,
        jit_provisioning: body.jit_provisioning,
        require_oidc: body.require_oidc,
    };
    let value = serde_json::to_value(&config).map_err(|e| ApiError::internal(e.to_string()))?;
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(SETTINGS_KEY)
    .bind(&value)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let mut audit = Audit::new(
        state,
        ctx,
        "oidc.configure",
        "settings",
        Some("oidc".into()),
    )
    .after(config_image(&config));
    if let Some(b) = &before {
        audit = audit.before(config_image(b));
    }
    audit.write_with(&mut *tx, ctx).await?;
    tx.commit().await?;
    state.oidc.forget();
    Ok(axum::Json(settings_dto(
        Some(&config),
        redirect_uri(state).await?,
    )))
}

/// How the login page can sign people in.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct LoginProviders {
    /// The configured provider, if single sign-on is on.
    pub oidc: Option<OidcProviderDto>,
    /// Whether password login is open to everyone (false while single sign-on is required:
    /// then only break-glass users may use it).
    pub password_for_everyone: bool,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = OidcProvider)]
pub struct OidcProviderDto {
    #[schema(example = "Company login")]
    pub display_name: String,
    /// Where to send the browser to start a login.
    #[schema(example = "/api/v1/auth/oidc/start")]
    pub start_url: String,
}

#[utoipa::path(get, path = "/api/v1/auth/providers", tag = "auth",
    responses((status = 200, body = LoginProviders)))]
pub async fn providers(State(state): State<AppState>) -> ApiResult<axum::Json<LoginProviders>> {
    let c = load_config(&state).await?.filter(|c| c.enabled);
    Ok(axum::Json(LoginProviders {
        password_for_everyone: !c.as_ref().is_some_and(|c| c.require_oidc),
        oidc: c.map(|c| OidcProviderDto {
            display_name: c.display_name,
            start_url: "/api/v1/auth/oidc/start".into(),
        }),
    }))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StartParams {
    /// Where to go after the login: a path of this site.
    #[serde(default)]
    pub next: Option<String>,
}

/// Only paths of this site, so the login cannot be used to send someone elsewhere.
fn safe_next(next: Option<&str>) -> Option<String> {
    let n = next?;
    let ok = n.starts_with('/')
        && !n.starts_with("//")
        && !n.contains('\\')
        && !n.starts_with("/api/")
        && n.len() <= 512
        && n.chars().all(|c| !c.is_control());
    ok.then(|| n.to_owned())
}

fn redirect(location: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

fn login_error(code: &str) -> Response {
    redirect(&format!("/login?oidc_error={code}"))
}

fn binding_cookie(state: &AppState, value: Option<&str>) -> HeaderValue {
    let secure = if state.config.secure_cookies() {
        "; Secure"
    } else {
        ""
    };
    // Lax, not Strict: the browser comes back from the provider by a cross-site redirect.
    let s = match value {
        Some(v) => format!(
            "{BINDING_COOKIE}={v}; Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax; Max-Age={LOGIN_TTL_SECS}{secure}"
        ),
        None => format!(
            "{BINDING_COOKIE}=; Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
        ),
    };
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty())
}

async fn audit_refusal(state: &AppState, ctx: &Ctx, reason: &str, subject: Option<&str>) {
    let res = Audit::new(state, ctx, "auth.oidc_login_failed", "user", None)
        .after(serde_json::json!({ "reason": reason, "subject": subject }))
        .write(state, ctx)
        .await;
    if let Err(e) = res {
        tracing::warn!(error = ?e.detail.message, "could not audit a refused single sign-on");
    }
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/start", tag = "auth", params(StartParams),
    responses((status = 303, description = "To the provider's login page, or back to `/login?oidc_error=…`")))]
pub async fn start(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(q): Query<StartParams>,
) -> ApiResult<Response> {
    let Some(config) = load_config(&state).await?.filter(|c| c.enabled) else {
        return Ok(login_error("not_configured"));
    };
    let discovery = match state.oidc.discovery(&config.issuer).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "single sign-on: cannot read the provider's configuration");
            audit_refusal(&state, &ctx, e.code(), None).await;
            return Ok(login_error(e.code()));
        }
    };
    let token = || random_token().map_err(ApiError::internal);
    let (state_value, nonce, verifier, binding) = (token()?, token()?, token()?, token()?);
    let now = state.now();
    state
        .store
        .oidc()
        .start_login(&LoginAttempt {
            state_hash: sha256(&state_value),
            browser_hash: sha256(&binding),
            nonce: nonce.clone(),
            code_verifier: verifier.clone(),
            next_path: safe_next(q.next.as_deref()),
            created_at: now,
            expires_at: now + TimeDelta::seconds(LOGIN_TTL_SECS),
        })
        .await?;
    let url = rp::authorization_url(
        &discovery,
        &config.client_id,
        &redirect_uri(&state).await?,
        &config.scopes,
        &state_value,
        &nonce,
        &verifier,
    )
    .map_err(|e| ApiError::unavailable(e.to_string()))?;
    let mut resp = redirect(url.as_str());
    resp.headers_mut()
        .insert(header::SET_COOKIE, binding_cookie(&state, Some(&binding)));
    Ok(resp)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CallbackParams {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    /// Set by the provider when the login failed there.
    #[serde(default)]
    pub error: Option<String>,
}

/// Why a login was refused: the code for the login page and the audit record.
struct Refusal {
    code: &'static str,
    subject: Option<String>,
}

fn refuse(code: &'static str) -> Refusal {
    Refusal {
        code,
        subject: None,
    }
}

impl From<OidcError> for Refusal {
    fn from(e: OidcError) -> Refusal {
        tracing::warn!(error = %e, "single sign-on refused");
        refuse(e.code())
    }
}

impl From<jose::JoseError> for Refusal {
    fn from(e: jose::JoseError) -> Refusal {
        tracing::warn!(error = %e, "single sign-on: the ID token was refused");
        refuse(e.code())
    }
}

impl From<ApiError> for Refusal {
    fn from(e: ApiError) -> Refusal {
        tracing::error!(error = ?e.detail.message, "single sign-on failed");
        refuse("server_error")
    }
}

impl From<probeward_store::Error> for Refusal {
    fn from(e: probeward_store::Error) -> Refusal {
        Refusal::from(ApiError::from(e))
    }
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/callback", tag = "auth", params(CallbackParams),
    responses((status = 303, description = "Signed in, to the page the login started from; or to `/login?oidc_error=…`")))]
pub async fn callback(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Query(q): Query<CallbackParams>,
) -> Response {
    let clear = binding_cookie(&state, None);
    let mut resp = match finish(&state, &ctx, &headers, q).await {
        Ok((user, next, cookie)) => {
            let mut r = redirect(next.as_deref().unwrap_or("/"));
            r.headers_mut().append(header::SET_COOKIE, cookie);
            tracing::info!(user = %user.username, "signed in with single sign-on");
            r
        }
        Err(refusal) => {
            audit_refusal(&state, &ctx, refusal.code, refusal.subject.as_deref()).await;
            login_error(refusal.code)
        }
    };
    resp.headers_mut().append(header::SET_COOKIE, clear);
    resp
}

async fn finish(
    state: &AppState,
    ctx: &Ctx,
    headers: &HeaderMap,
    q: CallbackParams,
) -> Result<(User, Option<String>, HeaderValue), Refusal> {
    let Some(config) = load_config(state).await?.filter(|c| c.enabled) else {
        return Err(refuse("not_configured"));
    };
    let Some(state_value) = q.state.filter(|s| !s.is_empty() && s.len() <= 128) else {
        return Err(refuse("state_missing"));
    };
    // Taken out of the store before anything else, so a replayed state finds nothing; but only
    // together with the binding of the browser that started it, so a callback from anyone else
    // is refused and leaves the user's sign-in in place. The hashes of two random values are
    // compared, so the comparison tells an attacker nothing about the binding.
    let browser = cookie(headers, BINDING_COOKIE).map(|b| sha256(&b));
    let attempt = match state
        .store
        .oidc()
        .take_login(&sha256(&state_value), browser.as_ref())
        .await?
    {
        TakenLogin::Taken(a) => a,
        TakenLogin::OtherBrowser => return Err(refuse("browser_mismatch")),
        TakenLogin::Unknown => return Err(refuse("state_unknown")),
    };
    if attempt.expires_at <= state.now() {
        return Err(refuse("login_expired"));
    }
    if q.error.is_some() {
        return Err(refuse("provider_refused"));
    }
    let Some(code) = q.code.filter(|c| !c.is_empty() && c.len() <= 2048) else {
        return Err(refuse("code_missing"));
    };
    let Some(secret_id) = config.client_secret else {
        return Err(refuse("not_configured"));
    };
    let secret = state.vault.reveal_oidc_secret(secret_id).await?;
    let id_token = state
        .oidc
        .exchange(
            &config.issuer,
            &config.client_id,
            &secret,
            &code,
            &redirect_uri(state).await?,
            &attempt.code_verifier,
        )
        .await?;
    drop(secret);
    let (kid, _) = jose::peek_kid(&id_token)?;
    let jwks = state.oidc.keys_for(&config.issuer, kid.as_deref()).await?;
    let claims = jose::verify(
        &id_token,
        &jwks,
        &Expect {
            issuer: &config.issuer,
            client_id: &config.client_id,
            nonce: &attempt.nonce,
            now: state.now(),
        },
    )?;
    let with_subject = |code: &'static str| Refusal {
        code,
        subject: Some(claims.subject.clone()),
    };
    let now = state.now();
    let users = state.store.users();
    let user = match state
        .store
        .oidc()
        .user_for(&claims.issuer, &claims.subject)
        .await?
    {
        Some(id) => users.get(id).await?,
        None if config.jit_provisioning => provision(state, ctx, &config, &claims)
            .await
            .map_err(|_| with_subject("provisioning_failed"))?,
        None => return Err(with_subject("not_provisioned")),
    };
    if user.disabled {
        return Err(with_subject("user_disabled"));
    }
    state
        .store
        .oidc()
        .touch_identity(&claims.issuer, &claims.subject, now)
        .await?;
    sync_groups(state, ctx, &config, &user, &claims).await?;
    let (_, cookie) = start_session(state, ctx, &user, true, "oidc").await?;
    Audit::new(
        state,
        ctx,
        "auth.oidc_login",
        "user",
        Some(user.id.to_string()),
    )
    .actor(Actor::User {
        id: user.id,
        name: user.username.clone(),
    })
    .after(serde_json::json!({ "issuer": claims.issuer, "subject": claims.subject }))
    .write(state, ctx)
    .await?;
    Ok((user, attempt.next_path, cookie))
}

/// A username for a new user from the provider's claim: kept to the characters usernames
/// allow, and made unique with a number.
fn username_base(claims: &jose::IdClaims, claim: &str) -> String {
    let raw = claims
        .string(claim)
        .or_else(|| claims.string("preferred_username"))
        .or_else(|| claims.string("email"))
        .unwrap_or_else(|| format!("sso-{}", claims.subject));
    let clean: String = raw
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        .take(56)
        .collect();
    if clean.is_empty() {
        "sso-user".into()
    } else {
        clean
    }
}

async fn provision(
    state: &AppState,
    ctx: &Ctx,
    config: &OidcConfig,
    claims: &jose::IdClaims,
) -> ApiResult<User> {
    let base = username_base(claims, &config.username_claim);
    let display = claims.string("name").filter(|n| !n.trim().is_empty());
    let mut created = None;
    for n in 0..20 {
        let username = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        match state
            .store
            .users()
            .create(&NewUser {
                id: UserId::new(),
                username,
                display_name: display.clone(),
                password_hash: NO_PASSWORD.into(),
                role: None,
            })
            .await
        {
            Ok(u) => {
                created = Some(u);
                break;
            }
            Err(probeward_store::Error::Conflict(_)) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let user = created.ok_or_else(|| ApiError::internal("no free username"))?;
    state
        .store
        .oidc()
        .link(user.id, &claims.issuer, &claims.subject, state.now())
        .await?;
    Audit::new(
        state,
        ctx,
        "user.provision",
        "user",
        Some(user.id.to_string()),
    )
    .actor(Actor::System)
    .after(serde_json::json!({
        "username": user.username,
        "issuer": claims.issuer,
        "subject": claims.subject,
    }))
    .write(state, ctx)
    .await?;
    Ok(user)
}

/// Make the user's provider-group grants match the groups in this login.
async fn sync_groups(
    state: &AppState,
    ctx: &Ctx,
    config: &OidcConfig,
    user: &User,
    claims: &jose::IdClaims,
) -> ApiResult<()> {
    let groups = config
        .groups_claim
        .as_deref()
        .map(|c| claims.groups(c))
        .unwrap_or_default();
    let wanted: Vec<OidcGrant> = config
        .group_mappings
        .iter()
        .filter(|m| groups.contains(&m.group))
        .filter_map(|m| {
            mapping_node(m).ok().map(|node| OidcGrant {
                node,
                role: Role::from(m.role),
                group: m.group.clone(),
            })
        })
        .collect();
    let _change = crate::api::access_change(state).await;
    let (removed, added) = state
        .store
        .grants()
        .replace_oidc(user.id, &wanted, state.now())
        .await?;
    for g in &removed {
        Audit::new(
            state,
            ctx,
            "grant.oidc_remove",
            "grant",
            Some(g.id.to_string()),
        )
        .actor(Actor::System)
        .before(grant_image(g, &user.username))
        .write(state, ctx)
        .await?;
    }
    for g in &added {
        Audit::new(
            state,
            ctx,
            "grant.oidc_add",
            "grant",
            Some(g.id.to_string()),
        )
        .actor(Actor::System)
        .after(grant_image(g, &user.username))
        .write(state, ctx)
        .await?;
    }
    if !removed.is_empty() || !added.is_empty() {
        crate::api::publish_access_changed(state, Some(user.id));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_paths_stay_on_this_site() {
        assert_eq!(safe_next(Some("/devices/1")), Some("/devices/1".into()));
        for bad in [
            "//evil.test/",
            "https://evil.test/",
            "/\\evil.test",
            "devices",
            "/api/v1/users",
            "/a\nb",
        ] {
            assert_eq!(safe_next(Some(bad)), None, "{bad}");
        }
        assert_eq!(safe_next(None), None);
    }
}
