//! API tokens and push-sensor ingest tokens. Both are random secrets shown once; only their
//! SHA-256 is stored (`token_hash`). The server generates and hashes them, so this module
//! stores what it is given and never sees a token.

use crate::access::GrantNode;
use crate::convert::{inet, ip};
use crate::error::{Error, Result, on_unique};
use crate::users::Role;
use ipnetwork::IpNetwork;
use probeward_model::{DeviceId, GroupId, ProbeId, SensorId, Timestamp, UserId};
use sqlx::{FromRow, PgPool};
use std::net::IpAddr;
use uuid::Uuid;

/// A personal API token as stored (never the secret).
#[derive(Clone, Debug, PartialEq)]
pub struct ApiToken {
    pub id: Uuid,
    pub user_id: UserId,
    pub name: String,
    /// What the token may do, at most what its owner may.
    pub role: Role,
    /// The first characters of the secret, to tell tokens apart in a list.
    pub prefix: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
    pub last_used_ip: Option<IpAddr>,
    pub revoked_at: Option<Timestamp>,
    pub revoked_by: Option<UserId>,
    pub expiry_audited_at: Option<Timestamp>,
    /// The part of the tree the token acts on.
    pub scope: TokenScope,
    /// The actions the token may use, by name; `None` is every action of its role.
    pub actions: Option<Vec<String>>,
}

/// Where a token acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenScope {
    /// Wherever its owner has a role (tokens from before M3).
    Whole,
    /// One probe, group or device and everything below it.
    Node(GrantNode),
    /// The node was deleted: the token acts nowhere.
    Gone,
}

impl TokenScope {
    fn columns(
        self,
    ) -> (
        Option<&'static str>,
        Option<Uuid>,
        Option<Uuid>,
        Option<Uuid>,
    ) {
        match self {
            TokenScope::Whole => (None, None, None, None),
            TokenScope::Node(GrantNode::Probe(p)) => (Some("probe"), Some(p.0), None, None),
            TokenScope::Node(GrantNode::Group(g)) => (Some("group"), None, Some(g.0), None),
            TokenScope::Node(GrantNode::Device(d)) => (Some("device"), None, None, Some(d.0)),
            // Never stored: a scope is only gone once its node has been deleted.
            TokenScope::Gone => (Some("probe"), None, None, None),
        }
    }
}

impl ApiToken {
    pub fn expired_at(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewApiToken {
    pub id: Uuid,
    pub user_id: UserId,
    pub name: String,
    pub role: Role,
    pub token_hash: [u8; 32],
    pub prefix: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub scope: TokenScope,
    pub actions: Option<Vec<String>>,
}

#[derive(FromRow)]
struct TokenRow {
    id: Uuid,
    user_id: Uuid,
    name: String,
    role: String,
    prefix: String,
    created_at: Timestamp,
    expires_at: Option<Timestamp>,
    last_used_at: Option<Timestamp>,
    last_used_ip: Option<IpNetwork>,
    revoked_at: Option<Timestamp>,
    revoked_by: Option<Uuid>,
    expiry_audited_at: Option<Timestamp>,
    scope_kind: Option<String>,
    scope_probe_id: Option<Uuid>,
    scope_group_id: Option<Uuid>,
    scope_device_id: Option<Uuid>,
    actions: Option<Vec<String>>,
}

#[derive(FromRow)]
struct TokenRowWithHash {
    #[sqlx(flatten)]
    row: TokenRow,
    token_hash: Vec<u8>,
}

impl TryFrom<TokenRow> for ApiToken {
    type Error = Error;
    fn try_from(r: TokenRow) -> Result<ApiToken> {
        let scope = match (
            r.scope_kind.as_deref(),
            r.scope_probe_id,
            r.scope_group_id,
            r.scope_device_id,
        ) {
            (None, ..) => TokenScope::Whole,
            (Some(_), Some(p), _, _) => TokenScope::Node(GrantNode::Probe(ProbeId(p))),
            (Some(_), _, Some(g), _) => TokenScope::Node(GrantNode::Group(GroupId(g))),
            (Some(_), _, _, Some(d)) => TokenScope::Node(GrantNode::Device(DeviceId(d))),
            (Some(_), None, None, None) => TokenScope::Gone,
        };
        Ok(ApiToken {
            id: r.id,
            user_id: UserId(r.user_id),
            name: r.name,
            role: Role::parse(&r.role)?,
            prefix: r.prefix,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at,
            last_used_ip: r.last_used_ip.map(ip),
            revoked_at: r.revoked_at,
            revoked_by: r.revoked_by.map(UserId),
            expiry_audited_at: r.expiry_audited_at,
            scope,
            actions: r.actions,
        })
    }
}

const COLS: &str = "id, user_id, name, role, prefix, created_at, expires_at, last_used_at, \
     last_used_ip, revoked_at, revoked_by, expiry_audited_at, scope_kind, scope_probe_id, \
     scope_group_id, scope_device_id, actions";

pub struct ApiTokens<'a> {
    pool: &'a PgPool,
}

impl<'a> ApiTokens<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        ApiTokens { pool }
    }

    pub async fn create(&self, t: &NewApiToken) -> Result<ApiToken> {
        if t.scope == TokenScope::Gone {
            return Err(Error::Invalid("a token needs a scope that exists".into()));
        }
        let (kind, probe, group, device) = t.scope.columns();
        sqlx::query_as::<_, TokenRow>(&format!(
            "INSERT INTO api_tokens (id, user_id, name, role, token_hash, prefix, created_at, expires_at,
                                     scope_kind, scope_probe_id, scope_group_id, scope_device_id, actions)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING {COLS}"
        ))
        .bind(t.id)
        .bind(t.user_id.0)
        .bind(&t.name)
        .bind(t.role.as_str())
        .bind(t.token_hash.as_slice())
        .bind(&t.prefix)
        .bind(t.created_at)
        .bind(t.expires_at)
        .bind(kind)
        .bind(probe)
        .bind(group)
        .bind(device)
        .bind(&t.actions)
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || "that token already exists".to_owned()))?
        .try_into()
    }

    /// The token whose secret hashes to `hash`, whatever its state (revoked, expired), with the
    /// hash as stored so the caller can compare it in constant time. The caller decides what
    /// each state means.
    pub async fn find_by_hash(&self, hash: &[u8; 32]) -> Result<Option<(ApiToken, [u8; 32])>> {
        let row: Option<(TokenRow, Vec<u8>)> = {
            let r = sqlx::query_as::<_, TokenRowWithHash>(&format!(
                "SELECT {COLS}, token_hash FROM api_tokens WHERE token_hash = $1"
            ))
            .bind(hash.as_slice())
            .fetch_optional(self.pool)
            .await?;
            r.map(|r| (r.row, r.token_hash))
        };
        match row {
            None => Ok(None),
            Some((row, stored)) => {
                let stored: [u8; 32] = stored
                    .try_into()
                    .map_err(|_| Error::decode("token hash", "wrong length"))?;
                Ok(Some((ApiToken::try_from(row)?, stored)))
            }
        }
    }

    pub async fn get(&self, id: Uuid) -> Result<ApiToken> {
        sqlx::query_as::<_, TokenRow>(&format!("SELECT {COLS} FROM api_tokens WHERE id = $1"))
            .bind(id)
            .fetch_optional(self.pool)
            .await?
            .ok_or_else(|| Error::not_found("token", id))?
            .try_into()
    }

    /// One user's tokens, newest first.
    pub async fn list_for_user(&self, user: UserId) -> Result<Vec<ApiToken>> {
        sqlx::query_as::<_, TokenRow>(&format!(
            "SELECT {COLS} FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC, id"
        ))
        .bind(user.0)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(ApiToken::try_from)
        .collect()
    }

    /// Everyone's tokens, newest first.
    pub async fn list_all(&self) -> Result<Vec<ApiToken>> {
        sqlx::query_as::<_, TokenRow>(&format!(
            "SELECT {COLS} FROM api_tokens ORDER BY created_at DESC, id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(ApiToken::try_from)
        .collect()
    }

    /// Tokens of `user` that could still be used at `now`.
    pub async fn count_active(&self, user: UserId, now: Timestamp) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM api_tokens
             WHERE user_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(user.0)
        .bind(now)
        .fetch_one(self.pool)
        .await?)
    }

    /// Revoke a token. Returns the token as it was, or `None` if it was already revoked.
    pub async fn revoke(&self, id: Uuid, by: UserId, now: Timestamp) -> Result<Option<ApiToken>> {
        let row = sqlx::query_as::<_, TokenRow>(&format!(
            "UPDATE api_tokens SET revoked_at = $2, revoked_by = $3
             WHERE id = $1 AND revoked_at IS NULL RETURNING {COLS}"
        ))
        .bind(id)
        .bind(now)
        .bind(by.0)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(r.try_into()?)),
            None => {
                // Distinguish "already revoked" from "no such token".
                self.get(id).await?;
                Ok(None)
            }
        }
    }

    /// Record a use, at most once a minute per token so a busy script does not write on every
    /// request.
    pub async fn touch(&self, id: Uuid, now: Timestamp, from: Option<IpAddr>) -> Result<()> {
        sqlx::query(
            "UPDATE api_tokens SET last_used_at = $2, last_used_ip = $3
             WHERE id = $1 AND (last_used_at IS NULL OR last_used_at <= $2 - interval '1 minute'
                                OR last_used_ip IS DISTINCT FROM $3)",
        )
        .bind(id)
        .bind(now)
        .bind(from.map(inet))
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Tokens whose expiry has passed and has not been audited yet. Revoked tokens are left
    /// out: their end is already on record.
    pub async fn expired_unaudited(&self, now: Timestamp, limit: i64) -> Result<Vec<ApiToken>> {
        sqlx::query_as::<_, TokenRow>(&format!(
            "SELECT {COLS} FROM api_tokens
             WHERE expires_at <= $1 AND expiry_audited_at IS NULL AND revoked_at IS NULL
             ORDER BY expires_at LIMIT $2"
        ))
        .bind(now)
        .bind(limit)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(ApiToken::try_from)
        .collect()
    }

    pub async fn mark_expiry_audited(&self, id: Uuid, now: Timestamp) -> Result<()> {
        sqlx::query("UPDATE api_tokens SET expiry_audited_at = $2 WHERE id = $1")
            .bind(id)
            .bind(now)
            .execute(self.pool)
            .await?;
        Ok(())
    }
}

/// What is stored about a push sensor's ingest token (never the secret).
#[derive(Clone, Debug, PartialEq)]
pub struct PushToken {
    pub sensor_id: SensorId,
    pub created_at: Timestamp,
    pub rotated_at: Option<Timestamp>,
    pub last_push_at: Option<Timestamp>,
    pub last_push_ip: Option<IpAddr>,
}

#[derive(FromRow)]
struct PushRow {
    sensor_id: Uuid,
    created_at: Timestamp,
    rotated_at: Option<Timestamp>,
    last_push_at: Option<Timestamp>,
    last_push_ip: Option<IpNetwork>,
}

impl From<PushRow> for PushToken {
    fn from(r: PushRow) -> Self {
        PushToken {
            sensor_id: SensorId(r.sensor_id),
            created_at: r.created_at,
            rotated_at: r.rotated_at,
            last_push_at: r.last_push_at,
            last_push_ip: r.last_push_ip.map(ip),
        }
    }
}

const PUSH_COLS: &str = "sensor_id, created_at, rotated_at, last_push_at, last_push_ip";

pub struct PushTokens<'a> {
    pool: &'a PgPool,
}

impl<'a> PushTokens<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        PushTokens { pool }
    }

    /// Issue a token for a sensor, or replace its current one (the old secret stops working
    /// at once). Returns whether a token existed before.
    pub async fn set(&self, sensor: SensorId, hash: &[u8; 32], now: Timestamp) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let existed: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM push_tokens WHERE sensor_id = $1)")
                .bind(sensor.0)
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query(
            "INSERT INTO push_tokens (sensor_id, token_hash, created_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (sensor_id) DO UPDATE SET token_hash = EXCLUDED.token_hash,
                 rotated_at = $3, last_push_at = NULL, last_push_ip = NULL",
        )
        .bind(sensor.0)
        .bind(hash.as_slice())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(existed)
    }

    /// The sensor a token belongs to, with the hash as stored so the caller can compare it in
    /// constant time.
    pub async fn find_by_hash(&self, hash: &[u8; 32]) -> Result<Option<(SensorId, [u8; 32])>> {
        let row: Option<(Uuid, Vec<u8>)> =
            sqlx::query_as("SELECT sensor_id, token_hash FROM push_tokens WHERE token_hash = $1")
                .bind(hash.as_slice())
                .fetch_optional(self.pool)
                .await?;
        match row {
            None => Ok(None),
            Some((sensor, stored)) => {
                let stored: [u8; 32] = stored
                    .try_into()
                    .map_err(|_| Error::decode("token hash", "wrong length"))?;
                Ok(Some((SensorId(sensor), stored)))
            }
        }
    }

    pub async fn get(&self, sensor: SensorId) -> Result<Option<PushToken>> {
        Ok(sqlx::query_as::<_, PushRow>(&format!(
            "SELECT {PUSH_COLS} FROM push_tokens WHERE sensor_id = $1"
        ))
        .bind(sensor.0)
        .fetch_optional(self.pool)
        .await?
        .map(PushToken::from))
    }

    pub async fn touch(
        &self,
        sensor: SensorId,
        now: Timestamp,
        from: Option<IpAddr>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE push_tokens SET last_push_at = $2, last_push_ip = $3 WHERE sensor_id = $1",
        )
        .bind(sensor.0)
        .bind(now)
        .bind(from.map(inet))
        .execute(self.pool)
        .await?;
        Ok(())
    }
}
