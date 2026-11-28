//! Single sign-on bookkeeping: which provider identity is which user, and logins waiting for
//! the browser to come back from the provider. The configuration itself is a setting.

use crate::error::{Error, Result, on_unique};
use probeward_model::{Timestamp, UserId};
use sqlx::PgPool;
use uuid::Uuid;

/// A login on its way through the provider. Secrets are kept only as hashes where the browser
/// presents them back (`state`, the binding cookie); the nonce and PKCE verifier are needed in
/// clear to finish the login and live at most a few minutes.
#[derive(Clone, PartialEq)]
pub struct LoginAttempt {
    pub state_hash: [u8; 32],
    pub browser_hash: [u8; 32],
    pub nonce: String,
    pub code_verifier: String,
    pub next_path: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for LoginAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginAttempt")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What [`Oidc::take_login`] found.
#[derive(Debug)]
pub enum TakenLogin {
    /// The attempt, now removed.
    Taken(LoginAttempt),
    /// An attempt with this state is pending for another browser; it was left in place.
    OtherBrowser,
    /// No attempt with this state: never started, already used, or purged after expiry.
    Unknown,
}

pub struct Oidc<'a> {
    pool: &'a PgPool,
}

impl<'a> Oidc<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Oidc { pool }
    }

    pub async fn user_for(&self, issuer: &str, subject: &str) -> Result<Option<UserId>> {
        Ok(sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM oidc_identities WHERE issuer = $1 AND subject = $2",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(self.pool)
        .await?
        .map(UserId))
    }

    /// The identities linked to a user: `(issuer, subject)`.
    pub async fn identities_of(&self, user: UserId) -> Result<Vec<(String, String)>> {
        Ok(sqlx::query_as(
            "SELECT issuer, subject FROM oidc_identities WHERE user_id = $1 ORDER BY issuer, subject",
        )
        .bind(user.0)
        .fetch_all(self.pool)
        .await?)
    }

    /// Link `user` to the provider subject, replacing any subject they had at that issuer.
    pub async fn link(
        &self,
        user: UserId,
        issuer: &str,
        subject: &str,
        now: Timestamp,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM oidc_identities WHERE user_id = $1 AND issuer = $2")
            .bind(user.0)
            .bind(issuer)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO oidc_identities (issuer, subject, user_id, created_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(issuer)
        .bind(subject)
        .bind(user.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| on_unique(e, || "that subject belongs to another user".into()))?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn unlink(&self, user: UserId) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM oidc_identities WHERE user_id = $1")
                .bind(user.0)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }

    pub async fn touch_identity(&self, issuer: &str, subject: &str, now: Timestamp) -> Result<()> {
        sqlx::query(
            "UPDATE oidc_identities SET last_login_at = $3 WHERE issuer = $1 AND subject = $2",
        )
        .bind(issuer)
        .bind(subject)
        .bind(now)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    pub async fn start_login(&self, a: &LoginAttempt) -> Result<()> {
        sqlx::query(
            "INSERT INTO oidc_login_attempts (state_hash, browser_hash, nonce, code_verifier,
                                              next_path, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(a.state_hash.as_slice())
        .bind(a.browser_hash.as_slice())
        .bind(&a.nonce)
        .bind(&a.code_verifier)
        .bind(&a.next_path)
        .bind(a.created_at)
        .bind(a.expires_at)
        .execute(self.pool)
        .await
        .map_err(|e| on_unique(e, || "login state collision".into()))?;
        Ok(())
    }

    /// Take the attempt for `state_hash` out of the store, so it can be used once only, but only
    /// for the browser that started it: a callback without that browser's binding leaves the
    /// attempt in place, so whoever learns the callback address cannot cancel the sign-in.
    /// Returns it whatever its expiry; the caller checks.
    pub async fn take_login(
        &self,
        state_hash: &[u8; 32],
        browser_hash: Option<&[u8; 32]>,
    ) -> Result<TakenLogin> {
        type Row = (
            Vec<u8>,
            Vec<u8>,
            String,
            String,
            Option<String>,
            Timestamp,
            Timestamp,
        );
        let row: Option<Row> =
            match browser_hash {
                Some(browser) => sqlx::query_as(
                    "DELETE FROM oidc_login_attempts WHERE state_hash = $1 AND browser_hash = $2
                     RETURNING state_hash, browser_hash, nonce, code_verifier, next_path,
                               created_at, expires_at",
                )
                .bind(state_hash.as_slice())
                .bind(browser.as_slice())
                .fetch_optional(self.pool)
                .await?,
                None => None,
            };
        let Some((s, b, nonce, code_verifier, next_path, created_at, expires_at)) = row else {
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM oidc_login_attempts WHERE state_hash = $1)",
            )
            .bind(state_hash.as_slice())
            .fetch_one(self.pool)
            .await?;
            return Ok(if pending {
                TakenLogin::OtherBrowser
            } else {
                TakenLogin::Unknown
            });
        };
        let hash = |v: Vec<u8>| -> Result<[u8; 32]> {
            v.try_into()
                .map_err(|_| Error::decode("login state hash", "wrong length"))
        };
        Ok(TakenLogin::Taken(LoginAttempt {
            state_hash: hash(s)?,
            browser_hash: hash(b)?,
            nonce,
            code_verifier,
            next_path,
            created_at,
            expires_at,
        }))
    }

    pub async fn purge_expired_logins(&self, now: Timestamp) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM oidc_login_attempts WHERE expires_at <= $1")
                .bind(now)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }
}
