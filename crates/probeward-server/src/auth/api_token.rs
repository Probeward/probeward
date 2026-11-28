//! Personal API tokens for scripts.
//!
//! A token is `pwt_` followed by 43 base64url characters: 256 random bits. It is shown once, when
//! it is created, and only its SHA-256 is stored.
//!
//! **Why a plain hash is right here.** A password hash is slow and salted because people choose
//! passwords from a small space that an attacker can search offline. A token is not chosen: it
//! is 256 random bits, so there is nothing to search and a slow hash would add nothing but cost
//! on every request. SHA-256 keeps a copy of the table from being usable as credentials. A keyed
//! hash (HMAC with a server secret) would add protection only if the database leaked without
//! the server's configuration, at the price of one more secret to back up and rotate; it is not
//! worth that here.
//!
//! Requests carry `Authorization: Bearer <token>`. They need no CSRF header (a browser never
//! attaches that header on its own), never create or read a session cookie, and run with the
//! role the token was given or its owner's current role, whichever is lower. A disabled or
//! deleted owner's tokens stop working on their next request. Failed attempts are throttled
//! per source address, separately from login.
//!
//! A token cannot manage tokens, change passwords or two-factor settings, or open the event
//! stream: those need the browser session of a person.

use super::{AuthSession, throttle};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::{HeaderMap, Method, StatusCode, header};
use probeward_store::{ApiToken, Role, Session, User};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

pub const TOKEN_PREFIX: &str = "pwt_";
/// Characters of the random part shown in lists.
pub const SHOWN_PREFIX_LEN: usize = 6;
const RANDOM_LEN: usize = 43;
/// Failed token attempts from one address before it must wait.
pub const FREE_FAILURES: u32 = 10;
/// Tokens one user may hold at a time, so a runaway script cannot fill the table.
pub const MAX_ACTIVE_PER_USER: i64 = 50;

/// A new token: the secret to show once, its hash and the prefix to store.
pub struct Generated {
    pub secret: String,
    pub hash: [u8; 32],
    pub prefix: String,
}

pub fn generate() -> Result<Generated, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    let random = data_encoding::BASE64URL_NOPAD.encode(&b);
    let secret = format!("{TOKEN_PREFIX}{random}");
    Ok(Generated {
        hash: hash(&secret),
        prefix: random.chars().take(SHOWN_PREFIX_LEN).collect(),
        secret,
    })
}

pub fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Compares in constant time for equal lengths. The hashes are already unpredictable, so this
/// is a second line of defence against timing in the lookup, not the first.
pub fn same_hash(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn well_formed(secret: &str) -> bool {
    secret.len() == TOKEN_PREFIX.len() + RANDOM_LEN
        && secret.starts_with(TOKEN_PREFIX)
        && secret[TOKEN_PREFIX.len()..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// The secret of an `Authorization: Bearer` header. `None` for any other kind of header.
pub fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| rest.trim().to_owned())
}

/// Who a token request is, for the audit trail.
#[derive(Clone, Debug)]
pub struct TokenUse {
    pub token_id: Uuid,
    pub token_name: String,
    pub owner_id: probeward_model::UserId,
    pub owner_name: String,
    pub limit: crate::authz::TokenLimit,
}

impl TokenUse {
    /// The actor name written to the audit log: the owner and the token, never the secret.
    pub fn actor_name(&self) -> String {
        format!(
            "{} via API token \"{}\" ({})",
            self.owner_name, self.token_name, self.token_id
        )
    }
}

pub struct Authenticated {
    pub session: AuthSession,
    pub usage: Arc<TokenUse>,
}

fn rejected(message: &str) -> ApiError {
    let mut e = ApiError::unauthenticated(message);
    e.detail.code = "invalid_token".into();
    e
}

fn keys(ip: Option<IpAddr>) -> Vec<(String, u32)> {
    let who = ip.map_or_else(|| "unknown".to_owned(), |i| i.to_string());
    vec![(format!("token:{who}"), FREE_FAILURES)]
}

/// Check a bearer secret and build the identity the request runs as.
pub async fn authenticate(
    state: &AppState,
    ip: Option<IpAddr>,
    user_agent: Option<String>,
    secret: &str,
) -> ApiResult<Authenticated> {
    let throttle_keys = keys(ip);
    throttle::check(state, &throttle_keys).await?;
    let fail = |message: &str| {
        let message = message.to_owned();
        let keys = throttle_keys.clone();
        async move {
            throttle::record_failure(state, &keys).await?;
            Err::<Authenticated, ApiError>(rejected(&message))
        }
    };
    if !well_formed(secret) {
        return fail("the API token is not valid").await;
    }
    let digest = hash(secret);
    let Some((tok, stored)) = state.store.api_tokens().find_by_hash(&digest).await? else {
        return fail("the API token is not valid").await;
    };
    if !same_hash(&stored, &digest) {
        return fail("the API token is not valid").await;
    }
    let now = state.now();
    if tok.revoked_at.is_some() {
        return fail("this API token was revoked").await;
    }
    if tok.expired_at(now) {
        if let Err(e) = audit_expiry(state, &tok).await {
            tracing::warn!(error = ?e.detail.message, "could not audit the expiry of an API token");
        }
        return fail("this API token has expired").await;
    }
    let owner = match state.store.users().get(tok.user_id).await {
        Ok(u) if !u.disabled => u,
        // A disabled or deleted owner: the token is worth nothing, and says no more than that.
        Ok(_) | Err(probeward_store::Error::NotFound { .. }) => {
            return fail("the API token is not valid").await;
        }
        Err(e) => return Err(e.into()),
    };
    state.store.api_tokens().touch(tok.id, now, ip).await?;
    Ok(build(tok, owner, now, ip, user_agent))
}

fn build(
    tok: ApiToken,
    mut owner: User,
    now: probeward_model::Timestamp,
    ip: Option<IpAddr>,
    user_agent: Option<String>,
) -> Authenticated {
    // The token never exceeds its owner, even if the owner was demoted after creating it.
    owner.role = owner.role.map(|r| r.at_most(tok.role));
    let usage = Arc::new(TokenUse {
        token_id: tok.id,
        token_name: tok.name.clone(),
        owner_id: owner.id,
        owner_name: owner.username.clone(),
        limit: crate::authz::TokenLimit {
            role: tok.role,
            scope: tok.scope,
            actions: tok.actions.as_ref().map(|names| {
                names
                    .iter()
                    .filter_map(|n| crate::authz::Action::parse(n))
                    .collect()
            }),
        },
    });
    let session = Session {
        user_id: owner.id,
        created_at: tok.created_at,
        expires_at: tok.expires_at.unwrap_or(now + chrono::TimeDelta::days(1)),
        last_seen_at: now,
        second_factor_passed: true,
        source_ip: ip,
        user_agent,
        auth_method: "token".into(),
    };
    Authenticated {
        session: AuthSession {
            // There is no session token behind a token request.
            token: Arc::from(""),
            session,
            user: owner,
        },
        usage,
    }
}

/// Write the audit record of a token's expiry, once. Called when an expired token is used and
/// by the housekeeping sweep, whichever sees it first.
pub async fn audit_expiry(state: &AppState, tok: &ApiToken) -> ApiResult<()> {
    if tok.expiry_audited_at.is_some() || tok.revoked_at.is_some() {
        return Ok(());
    }
    let now = state.now();
    let owner = state
        .store
        .users()
        .get(tok.user_id)
        .await
        .map(|u| u.username)
        .unwrap_or_default();
    state
        .store
        .audit()
        .append(&probeward_store::NewAuditEntry {
            at: tok.expires_at.unwrap_or(now),
            actor: probeward_store::Actor::System,
            action: "token.expire".into(),
            object_type: "api_token".into(),
            object_id: Some(tok.id.to_string()),
            before: None,
            after: Some(serde_json::json!({
                "token_id": tok.id,
                "name": tok.name,
                "owner": owner,
                "owner_id": tok.user_id.0,
                "expired_at": tok.expires_at,
            })),
            source_ip: None,
        })
        .await?;
    state
        .store
        .api_tokens()
        .mark_expiry_audited(tok.id, now)
        .await?;
    Ok(())
}

/// Requests an API token may not make. They need a person at a browser: tokens manage
/// themselves, passwords and two-factor settings, and the live event stream is tied to a
/// session.
pub fn may_call(method: &Method, path: &str) -> Result<(), ApiError> {
    let refused = |what: &str| {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "token_not_allowed",
            format!("{what} needs a login session in the browser, not an API token"),
        ))
    };
    if path.starts_with("/api/v1/auth/") && !(method == Method::GET && path.ends_with("/session")) {
        return refused("account and login changes");
    }
    if path == "/api/v1/tokens" && method != Method::GET
        || path.starts_with("/api/v1/tokens/") && method != Method::GET
    {
        return refused("creating and revoking API tokens");
    }
    if path == "/api/v1/events" {
        return refused("the live event stream");
    }
    if path.starts_with("/api/v1/users/")
        && (path.ends_with("/password") || path.ends_with("/totp/reset"))
    {
        return refused("resetting a password or two-factor login");
    }
    Ok(())
}

/// The role a new token may have: at most its creator's.
pub fn role_allowed(requested: Role, creator: Role) -> bool {
    requested.rank() <= creator.rank()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_well_formed_and_hash_stably() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_ne!(a.secret, b.secret);
        assert!(well_formed(&a.secret));
        assert_eq!(a.secret.len(), 47);
        assert_eq!(a.hash, hash(&a.secret));
        assert_eq!(a.prefix.len(), SHOWN_PREFIX_LEN);
        assert!(a.secret.contains(&a.prefix));
        assert!(!well_formed("pwt_short"));
        assert!(!well_formed(&format!("xxx_{}", "a".repeat(43))));
    }

    #[test]
    fn constant_time_compare_is_exact() {
        let a = hash("one");
        let mut b = a;
        assert!(same_hash(&a, &b));
        b[31] ^= 1;
        assert!(!same_hash(&a, &b));
    }

    #[test]
    fn bearer_header_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), None);
        h.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer(&h).as_deref(), Some("abc"));
        h.insert(header::AUTHORIZATION, "bearer  abc ".parse().unwrap());
        assert_eq!(bearer(&h).as_deref(), Some("abc"));
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer(&h), None);
    }

    #[test]
    fn what_a_token_may_not_do() {
        assert!(may_call(&Method::GET, "/api/v1/tree").is_ok());
        assert!(may_call(&Method::POST, "/api/v1/sensors/x/scan-now").is_ok());
        assert!(may_call(&Method::GET, "/api/v1/auth/session").is_ok());
        assert!(may_call(&Method::POST, "/api/v1/auth/password").is_err());
        assert!(may_call(&Method::POST, "/api/v1/auth/logout-others").is_err());
        assert!(may_call(&Method::POST, "/api/v1/tokens").is_err());
        assert!(may_call(&Method::DELETE, "/api/v1/tokens/abc").is_err());
        assert!(may_call(&Method::GET, "/api/v1/tokens").is_ok());
        assert!(may_call(&Method::GET, "/api/v1/events").is_err());
        assert!(may_call(&Method::POST, "/api/v1/users/x/password").is_err());
        assert!(may_call(&Method::POST, "/api/v1/users/x/totp/reset").is_err());
    }

    #[test]
    fn roles_cannot_be_raised() {
        assert!(role_allowed(Role::Viewer, Role::Viewer));
        assert!(role_allowed(Role::Viewer, Role::Admin));
        assert!(!role_allowed(Role::Admin, Role::Operator));
        assert!(!role_allowed(Role::Operator, Role::Viewer));
    }
}
