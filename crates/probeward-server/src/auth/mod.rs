//! Authentication, sessions, roles, CSRF and the request context.
//!
//! # Sessions
//! A session is a random 256-bit token in the `probeward_session` cookie
//! (`HttpOnly; SameSite=Strict; Path=/`, plus `Secure` when the public URL is https). Only its
//! SHA-256 is stored. Expiry slides with activity (`PROBEWARD_SESSION_IDLE_MINUTES`) but never
//! passes the absolute maximum (`PROBEWARD_SESSION_MAX_HOURS`) from creation. A password change
//! ends every session of the user; "log out other sessions" keeps only the current one.
//!
//! When the user has TOTP enabled, a successful password check creates a *pending* session
//! that lasts five minutes and is good only for `POST /api/v1/auth/login/second-factor`. A
//! correct code (or an unused recovery code) replaces it with a fresh, fully authenticated
//! session under a new token.
//!
//! # CSRF
//! Every request other than GET, HEAD and OPTIONS must carry a non-empty `X-Probeward-CSRF`
//! header. That is enough because a browser will not attach a custom header to a cross-origin
//! request without a CORS preflight, and this server never answers preflights with permission;
//! plain HTML forms and `<img>`/`<script>` cannot set headers at all. The session cookie being
//! `SameSite=Strict` is a second, independent barrier. The UI sends the header on every call.
//!
//! # Source addresses
//! The peer address is used unless the peer is a trusted proxy (`PROBEWARD_TRUSTED_PROXIES`,
//! loopback by default), in which case the right-most `X-Forwarded-For` entry that is not itself
//! a trusted proxy is used.

pub mod api_token;
pub mod jose;
pub mod oidc;
pub mod password;
pub mod throttle;
pub mod token;
pub mod totp;

use crate::config::IpNet;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::TimeDelta;
use probeward_model::Timestamp;
use probeward_store::{Actor, Session, User};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const SESSION_COOKIE: &str = "probeward_session";
pub const CSRF_HEADER: &str = "x-probeward-csrf";
/// How long a password-checked session waits for its second factor.
pub const PENDING_SESSION_SECS: i64 = 5 * 60;
/// Sessions are touched at most this often, to keep reads cheap.
pub const TOUCH_AFTER_SECS: i64 = 60;

/// The session behind the request, if any.
#[derive(Clone)]
pub struct AuthSession {
    /// The raw token from the cookie; needed to touch, rotate or end the session.
    pub token: Arc<str>,
    pub session: Session,
    pub user: User,
}

impl std::fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSession")
            .field("user", &self.user.username)
            .field("second_factor_passed", &self.session.second_factor_passed)
            .finish_non_exhaustive()
    }
}

impl AuthSession {
    pub fn authenticated(&self) -> bool {
        self.session.second_factor_passed
    }
}

/// Per-request context, put in place by [`context_middleware`].
#[derive(Clone, Debug)]
pub struct Ctx {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub session: Option<AuthSession>,
    /// Set when the request was authenticated by an API token rather than a cookie.
    pub api_token: Option<Arc<api_token::TokenUse>>,
    /// Set when the request wrote an audit entry.
    pub audited: Arc<AtomicBool>,
    /// What the signed-in caller may see and do; `None` without a full session.
    pub authz: Option<crate::authz::Authz>,
}

impl Ctx {
    /// The authenticated user, or 401.
    pub fn user(&self) -> ApiResult<&User> {
        match &self.session {
            Some(s) if s.authenticated() => Ok(&s.user),
            _ => Err(ApiError::unauthenticated("log in first")),
        }
    }

    pub fn actor(&self) -> Actor {
        match (&self.session, &self.api_token) {
            // The audit record names both the owner and the token.
            (Some(s), Some(t)) if s.authenticated() => Actor::User {
                id: s.user.id,
                name: t.actor_name(),
            },
            (Some(s), None) if s.authenticated() => Actor::User {
                id: s.user.id,
                name: s.user.username.clone(),
            },
            _ => Actor::System,
        }
    }

    /// The caller's access, or 401.
    pub fn authz(&self) -> ApiResult<&crate::authz::Authz> {
        self.user()?;
        self.authz
            .as_ref()
            .ok_or_else(|| ApiError::unauthenticated("log in first"))
    }

    pub fn mark_audited(&self) {
        self.audited.store(true, Ordering::Relaxed);
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Ctx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Ctx>()
            .cloned()
            .ok_or_else(|| ApiError::internal("request context missing"))
    }
}

/// The source address of a request; see the module documentation.
pub fn client_ip(peer: Option<IpAddr>, headers: &HeaderMap, trusted: &[IpNet]) -> Option<IpAddr> {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    let peer = peer?;
    if !is_trusted(peer) {
        return Some(peer);
    }
    let forwarded: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for ip in forwarded.iter().rev() {
        if !is_trusted(*ip) {
            return Some(*ip);
        }
    }
    // Every hop was a trusted proxy: the left-most one is the closest we know to the client.
    forwarded.first().copied().or(Some(peer))
}

pub fn session_cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty())
}

/// `Set-Cookie` for a session. `max_age` of `None` clears the cookie.
pub fn set_cookie(state: &AppState, token: &str, max_age: Option<TimeDelta>) -> HeaderValue {
    let secure = if state.config.secure_cookies() {
        "; Secure"
    } else {
        ""
    };
    let s = match max_age {
        Some(age) => format!(
            "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
            age.num_seconds().max(0)
        ),
        None => format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"),
    };
    // The token is base64url, so the value is always a valid header.
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The sliding expiry for a session created at `created`.
pub fn next_expiry(state: &AppState, created: Timestamp, now: Timestamp) -> Timestamp {
    (now + state.config.session_idle).min(created + state.config.session_max)
}

/// Start a session for `user` and return its token and the cookie to set.
pub async fn start_session(
    state: &AppState,
    ctx: &Ctx,
    user: &User,
    second_factor_passed: bool,
    auth_method: &'static str,
) -> ApiResult<(String, HeaderValue)> {
    let token = token::session_token().map_err(ApiError::internal)?;
    let now = state.now();
    let expires_at = if second_factor_passed {
        next_expiry(state, now, now)
    } else {
        now + TimeDelta::seconds(PENDING_SESSION_SECS)
    };
    state
        .store
        .sessions()
        .create(&probeward_store::NewSession {
            token: &token,
            user_id: user.id,
            created_at: now,
            expires_at,
            second_factor_passed,
            source_ip: ctx.ip,
            user_agent: ctx.user_agent.clone(),
            auth_method,
        })
        .await?;
    let cookie = set_cookie(state, &token, Some(expires_at - now));
    Ok((token, cookie))
}

/// SHA-256 of a session token, as the store keys sessions.
pub fn token_hash(token: &str) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes()).to_vec()
}

fn is_safe_method(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn ctx_user_name(req: &Request) -> Option<String> {
    req.extensions()
        .get::<Ctx>()
        .and_then(|c| c.session.as_ref())
        .map(|s| s.user.username.clone())
}

/// The push endpoint's path prefix. The rest of the path is a secret.
pub const PUSH_PREFIX: &str = "/api/v1/push/";

/// The Warden's API. It takes a Warden's token only (see `crate::api::warden`): no session
/// cookie or personal API token is read for it, and no CSRF header is needed because a browser
/// never sends the token on its own.
pub const WARDEN_PREFIX: &str = "/api/v1/warden/";

/// A path that is safe to log: the push token in it is replaced.
pub fn loggable_path(path: &str) -> String {
    if path.starts_with(PUSH_PREFIX) {
        format!("{PUSH_PREFIX}<token>")
    } else {
        path.to_owned()
    }
}

/// Builds the [`Ctx`]: source address, then either an API token (`Authorization: Bearer`) or
/// the session cookie with sliding expiry, and the CSRF check for cookie sessions. Also counts
/// mutating requests that succeeded without an audit entry.
///
/// The push endpoint is public: its secret is in the path, it ignores cookies and tokens, and
/// it needs no CSRF header because nothing it does depends on who the browser is.
pub async fn context_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let is_push = req.uri().path().starts_with(PUSH_PREFIX);
    let is_warden = req.uri().path().starts_with(WARDEN_PREFIX);
    let secret = if is_push || is_warden {
        None
    } else {
        api_token::bearer(req.headers())
    };
    if !is_safe_method(&method) && secret.is_none() && !is_push && !is_warden {
        let ok = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty());
        if !ok {
            return ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "csrf_header_missing",
                "state-changing requests need a non-empty X-Probeward-CSRF header",
            )
            .into_response();
        }
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let ip = client_ip(peer, req.headers(), &state.config.trusted_proxies);
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect());

    let mut session = None;
    let mut token_use = None;
    if is_push || is_warden {
        // No user identity: the push secret is in the path, and the Warden's handlers check
        // its own token.
    } else if let Some(secret) = secret {
        if let Err(e) = api_token::may_call(&method, req.uri().path()) {
            // Refused before the token is even looked at, so a refusal says nothing about it.
            return e.into_response();
        }
        match api_token::authenticate(&state, ip, user_agent.clone(), &secret).await {
            Ok(a) => {
                session = Some(a.session);
                token_use = Some(a.usage);
            }
            Err(e) => return e.into_response(),
        }
    } else if let Some(token) = session_cookie_value(req.headers()) {
        let now = state.now();
        match state.store.sessions().find_valid(&token, now).await {
            Ok(Some((s, user))) => {
                if s.second_factor_passed
                    && (now - s.last_seen_at).num_seconds() >= TOUCH_AFTER_SECS
                {
                    let exp = next_expiry(&state, s.created_at, now);
                    if let Err(e) = state.store.sessions().touch(&token, now, exp).await {
                        tracing::warn!(error = %e, "could not extend a session");
                    }
                }
                session = Some(AuthSession {
                    token: Arc::from(token.as_str()),
                    session: s,
                    user,
                });
            }
            Ok(None) => {}
            Err(e) => return ApiError::from(e).into_response(),
        }
    }

    let authz = match &session {
        Some(s) if s.authenticated() => {
            let limit = token_use.as_ref().map(|t| t.limit.clone());
            match crate::authz::load(&state, &s.user, limit).await {
                Ok(a) => Some(a),
                Err(e) => return e.into_response(),
            }
        }
        _ => None,
    };
    let ctx = Ctx {
        ip,
        user_agent,
        session,
        api_token: token_use,
        audited: Arc::new(AtomicBool::new(false)),
        authz,
    };
    let audited = ctx.audited.clone();
    req.extensions_mut().insert(ctx);
    // The push path holds a secret; every log line uses the masked form.
    let path = loggable_path(req.uri().path());
    let user = ctx_user_name(&req);
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    // The path holds ids only, never bodies or query strings, so it is safe to log.
    tracing::debug!(
        %method,
        path,
        status = resp.status().as_u16(),
        ms = started.elapsed().as_millis() as u64,
        user = user.as_deref().unwrap_or("-"),
        ip = ?ip,
        "request"
    );
    // Pushing a value is data, not a change to the configuration, and is not audited. A
    // Warden's calls are recorded on its session; the release of credentials writes its own
    // audit record.
    if !is_safe_method(&method)
        && !is_push
        && !is_warden
        && resp.status().is_success()
        && !audited.load(Ordering::Relaxed)
    {
        state
            .audit_misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::error!(%method, path, "a successful change wrote no audit entry");
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_for_is_believed_only_from_trusted_proxies() {
        let trusted = vec![
            IpNet::parse("127.0.0.0/8").unwrap(),
            IpNet::parse("10.0.0.0/8").unwrap(),
        ];
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.9, 203.0.113.5, 10.1.1.1"),
        );
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("203.0.113.5"));
        assert_eq!(client_ip(ip("192.0.2.1"), &h, &trusted), ip("192.0.2.1"));
        assert_eq!(
            client_ip(ip("127.0.0.1"), &HeaderMap::new(), &trusted),
            ip("127.0.0.1")
        );
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &[]), ip("127.0.0.1"));
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=b; probeward_session=tok; c=d"),
        );
        assert_eq!(session_cookie_value(&h).as_deref(), Some("tok"));
        assert_eq!(session_cookie_value(&HeaderMap::new()), None);
    }
}
