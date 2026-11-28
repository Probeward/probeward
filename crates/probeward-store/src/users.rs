//! Local users, sessions and failed-login bookkeeping. Password hashing (Argon2id) and TOTP
//! verification are the server's job; this module stores what it is given.

use crate::convert::{inet, ip};
use crate::error::{Error, Result, on_unique};
use ipnetwork::IpNetwork;
use probeward_model::{CredentialId, Timestamp, UserId};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use std::fmt;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }

    /// 0 viewer, 1 operator, 2 admin: the order in which a role includes the ones below it.
    pub fn rank(self) -> u8 {
        match self {
            Role::Viewer => 0,
            Role::Operator => 1,
            Role::Admin => 2,
        }
    }

    /// The lower of two roles.
    pub fn at_most(self, ceiling: Role) -> Role {
        if self.rank() <= ceiling.rank() {
            self
        } else {
            ceiling
        }
    }

    pub fn parse(s: &str) -> Result<Role> {
        Ok(match s {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            "viewer" => Role::Viewer,
            other => return Err(Error::decode("role", other)),
        })
    }
}

#[derive(Clone, PartialEq)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub display_name: Option<String>,
    /// PHC string (Argon2id), as produced by the server.
    pub password_hash: String,
    /// The user's grant on the root of the tree (their global role); `None` for users who
    /// only hold grants on parts of the tree.
    pub role: Option<Role>,
    pub disabled: bool,
    /// May still sign in with a password when single sign-on is required for everyone else.
    pub break_glass: bool,
    /// The vault entry holding the TOTP secret, if one was enrolled.
    pub totp_credential_id: Option<CredentialId>,
    pub totp_enabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field("totp_enabled", &self.totp_enabled)
            .field("password_hash", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct NewUser {
    pub id: UserId,
    pub username: String,
    pub display_name: Option<String>,
    pub password_hash: String,
    pub role: Option<Role>,
}

impl fmt::Debug for NewUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserUpdate {
    pub display_name: Option<String>,
    pub role: Option<Role>,
    pub disabled: bool,
    pub break_glass: bool,
}

#[derive(FromRow)]
struct UserRow {
    id: Uuid,
    username: String,
    display_name: Option<String>,
    password_hash: String,
    role: Option<String>,
    disabled: bool,
    break_glass: bool,
    totp_credential_id: Option<Uuid>,
    totp_enabled: bool,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl TryFrom<UserRow> for User {
    type Error = Error;
    fn try_from(r: UserRow) -> Result<User> {
        Ok(User {
            id: UserId(r.id),
            username: r.username,
            display_name: r.display_name,
            password_hash: r.password_hash,
            role: r.role.as_deref().map(Role::parse).transpose()?,
            disabled: r.disabled,
            break_glass: r.break_glass,
            totp_credential_id: r.totp_credential_id.map(CredentialId),
            totp_enabled: r.totp_enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        })
    }
}

const USER_COLS: &str = "id, username, display_name, password_hash, role, disabled, break_glass, \
     totp_credential_id, totp_enabled, created_at, updated_at, version";

pub struct Users<'a> {
    pool: &'a PgPool,
}

impl<'a> Users<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Users { pool }
    }

    /// Usernames are unique ignoring case.
    pub async fn create(&self, u: &NewUser) -> Result<User> {
        sqlx::query_as::<_, UserRow>(&format!(
            "INSERT INTO users (id, username, display_name, password_hash, role)
             VALUES ($1, $2, $3, $4, $5) RETURNING {USER_COLS}"
        ))
        .bind(u.id.0)
        .bind(&u.username)
        .bind(&u.display_name)
        .bind(&u.password_hash)
        .bind(u.role.map(Role::as_str))
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || format!("username {:?} is taken", u.username)))?
        .try_into()
    }

    pub async fn get(&self, id: UserId) -> Result<User> {
        sqlx::query_as::<_, UserRow>(&format!("SELECT {USER_COLS} FROM users WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .ok_or_else(|| Error::not_found("user", id))?
            .try_into()
    }

    /// Case-insensitive lookup, for login.
    pub async fn by_username(&self, username: &str) -> Result<Option<User>> {
        sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLS} FROM users WHERE lower(username) = lower($1)"
        ))
        .bind(username)
        .fetch_optional(self.pool)
        .await?
        .map(User::try_from)
        .transpose()
    }

    pub async fn list(&self) -> Result<Vec<User>> {
        sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLS} FROM users ORDER BY lower(username)"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(User::try_from)
        .collect()
    }

    /// For first start: no users means the server offers to create the first administrator.
    pub async fn count(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(self.pool)
            .await?)
    }

    pub async fn update(&self, id: UserId, expected_version: i64, u: &UserUpdate) -> Result<User> {
        let row = sqlx::query_as::<_, UserRow>(&format!(
            "UPDATE users SET display_name = $3, role = $4, disabled = $5, break_glass = $6,
                    version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {USER_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.display_name)
        .bind(u.role.map(Role::as_str))
        .bind(u.disabled)
        .bind(u.break_glass)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => r.try_into(),
            None => Err(self.missing_or_conflict(id, expected_version).await),
        }
    }

    pub async fn set_password_hash(&self, id: UserId, password_hash: &str) -> Result<()> {
        let n = sqlx::query(
            "UPDATE users SET password_hash = $2, version = version + 1, updated_at = now()
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(password_hash)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found("user", id));
        }
        Ok(())
    }

    /// Turn two-factor login on once the server has verified a code against the enrolled
    /// secret (stored with `Vault::set_totp_secret`), or off.
    pub async fn set_totp_enabled(&self, id: UserId, enabled: bool) -> Result<()> {
        let n = sqlx::query(
            "UPDATE users SET totp_enabled = $2, version = version + 1, updated_at = now()
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(enabled)
        .execute(self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => {
                Error::Invalid(format!("user {id} has no TOTP secret enrolled"))
            }
            _ => Error::Database(e),
        })?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found("user", id));
        }
        Ok(())
    }

    /// Delete a user, their sessions, recovery codes and TOTP secret.
    pub async fn delete(&self, id: UserId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let totp: Option<Option<Uuid>> =
            sqlx::query_scalar("DELETE FROM users WHERE id = $1 RETURNING totp_credential_id")
                .bind(id.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(totp) = totp else {
            return Err(Error::not_found("user", id));
        };
        if let Some(c) = totp {
            sqlx::query("DELETE FROM credentials WHERE id = $1 AND purpose = 'totp'")
                .bind(c)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Replace all recovery codes with freshly generated ones (already hashed by the server).
    pub async fn replace_recovery_codes(&self, id: UserId, code_hashes: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO user_recovery_codes (user_id, code_hash)
             SELECT $1, h FROM UNNEST($2::text[]) AS h",
        )
        .bind(id.0)
        .bind(code_hashes)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Hashes of the codes not used yet, for the server to verify a submitted code against.
    pub async fn unused_recovery_codes(&self, id: UserId) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT code_hash FROM user_recovery_codes
             WHERE user_id = $1 AND used_at IS NULL ORDER BY code_hash",
        )
        .bind(id.0)
        .fetch_all(self.pool)
        .await?)
    }

    /// Mark a code used. Returns false if it was already used (or never existed), so a code
    /// works exactly once even if two logins race.
    pub async fn consume_recovery_code(
        &self,
        id: UserId,
        code_hash: &str,
        now: Timestamp,
    ) -> Result<bool> {
        let n = sqlx::query(
            "UPDATE user_recovery_codes SET used_at = $3
             WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
        )
        .bind(id.0)
        .bind(code_hash)
        .bind(now)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    async fn missing_or_conflict(&self, id: UserId, expected: i64) -> Error {
        match self.get(id).await {
            Ok(_) => Error::VersionConflict {
                entity: "user",
                id: id.to_string(),
                expected,
            },
            Err(e) => e,
        }
    }
}

// Sessions ------------------------------------------------------------------------------------

/// A login session. Only the hash of its token is stored.
#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub user_id: UserId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub second_factor_passed: bool,
    pub source_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    /// `password` or `oidc`.
    pub auth_method: String,
}

pub struct NewSession<'t> {
    /// The bearer token handed to the client. Never stored; only its SHA-256 is.
    pub token: &'t str,
    pub user_id: UserId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub second_factor_passed: bool,
    pub source_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    /// `password` or `oidc`.
    pub auth_method: &'static str,
}

#[derive(FromRow)]
struct SessionRow {
    user_id: Uuid,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_seen_at: Timestamp,
    second_factor_passed: bool,
    source_ip: Option<IpNetwork>,
    user_agent: Option<String>,
    auth_method: String,
}

impl From<SessionRow> for Session {
    fn from(r: SessionRow) -> Self {
        Session {
            user_id: UserId(r.user_id),
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_seen_at: r.last_seen_at,
            second_factor_passed: r.second_factor_passed,
            source_ip: r.source_ip.map(ip),
            user_agent: r.user_agent,
            auth_method: r.auth_method,
        }
    }
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub struct Sessions<'a> {
    pool: &'a PgPool,
}

impl<'a> Sessions<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Sessions { pool }
    }

    pub async fn create(&self, s: &NewSession<'_>) -> Result<()> {
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at,
                                   second_factor_passed, source_ip, user_agent, auth_method)
             VALUES ($1, $2, $3, $4, $3, $5, $6, $7, $8)",
        )
        .bind(token_hash(s.token))
        .bind(s.user_id.0)
        .bind(s.created_at)
        .bind(s.expires_at)
        .bind(s.second_factor_passed)
        .bind(s.source_ip.map(inet))
        .bind(&s.user_agent)
        .bind(s.auth_method)
        .execute(self.pool)
        .await
        .map_err(|e| on_unique(e, || "session token collision".into()))?;
        Ok(())
    }

    /// The session and its user, if the token is known, unexpired, and the user is enabled.
    pub async fn find_valid(&self, token: &str, now: Timestamp) -> Result<Option<(Session, User)>> {
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.second_factor_passed,
                    s.source_ip, s.user_agent, s.auth_method
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > $2 AND NOT u.disabled",
        )
        .bind(token_hash(token))
        .bind(now)
        .fetch_optional(self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let user = Users::new(self.pool).get(UserId(row.user_id)).await?;
        Ok(Some((row.into(), user)))
    }

    /// Record activity and slide the expiry.
    pub async fn touch(&self, token: &str, now: Timestamp, expires_at: Timestamp) -> Result<bool> {
        let n = sqlx::query(
            "UPDATE sessions SET last_seen_at = $2, expires_at = $3
             WHERE token_hash = $1 AND expires_at > $2",
        )
        .bind(token_hash(token))
        .bind(now)
        .bind(expires_at)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    pub async fn mark_second_factor_passed(&self, token: &str) -> Result<bool> {
        let n =
            sqlx::query("UPDATE sessions SET second_factor_passed = true WHERE token_hash = $1")
                .bind(token_hash(token))
                .execute(self.pool)
                .await?
                .rows_affected();
        Ok(n == 1)
    }

    pub async fn delete(&self, token: &str) -> Result<bool> {
        let n = sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash(token))
            .execute(self.pool)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// Log a user out everywhere (password change, disable, 2FA reset).
    pub async fn delete_for_user(&self, user: UserId) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user.0)
            .execute(self.pool)
            .await?
            .rows_affected())
    }

    pub async fn purge_expired(&self, now: Timestamp) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
            .bind(now)
            .execute(self.pool)
            .await?
            .rows_affected())
    }
}

// Login throttling ----------------------------------------------------------------------------

/// Failures recorded against one throttle key since its last success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThrottleState {
    pub consecutive_failures: u32,
    pub first_failure_at: Timestamp,
    pub last_failure_at: Timestamp,
}

pub struct LoginThrottle<'a> {
    pool: &'a PgPool,
}

impl<'a> LoginThrottle<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        LoginThrottle { pool }
    }

    /// Count a failed attempt against `key` and return the new state. The server decides the
    /// lockout or back-off from it.
    pub async fn record_failure(&self, key: &str, now: Timestamp) -> Result<ThrottleState> {
        let (n, first, last): (i32, Timestamp, Timestamp) = sqlx::query_as(
            "INSERT INTO login_throttle (key, consecutive_failures, first_failure_at, last_failure_at)
             VALUES ($1, 1, $2, $2)
             ON CONFLICT (key) DO UPDATE
               SET consecutive_failures = login_throttle.consecutive_failures + 1,
                   last_failure_at = greatest(login_throttle.last_failure_at, $2)
             RETURNING consecutive_failures, first_failure_at, last_failure_at",
        )
        .bind(key)
        .bind(now)
        .fetch_one(self.pool)
        .await?;
        Ok(ThrottleState {
            consecutive_failures: n.max(0) as u32,
            first_failure_at: first,
            last_failure_at: last,
        })
    }

    pub async fn get(&self, key: &str) -> Result<Option<ThrottleState>> {
        let row: Option<(i32, Timestamp, Timestamp)> = sqlx::query_as(
            "SELECT consecutive_failures, first_failure_at, last_failure_at
             FROM login_throttle WHERE key = $1",
        )
        .bind(key)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(|(n, first, last)| ThrottleState {
            consecutive_failures: n.max(0) as u32,
            first_failure_at: first,
            last_failure_at: last,
        }))
    }

    /// Forget failures after a successful login.
    pub async fn clear(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM login_throttle WHERE key = $1")
            .bind(key)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// Drop entries whose last failure is older than `cutoff`.
    pub async fn purge_older_than(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM login_throttle WHERE last_failure_at < $1")
                .bind(cutoff)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }
}
