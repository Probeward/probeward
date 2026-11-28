//! Remote probes: creation, one-time pairing tokens, certificate identity, revocation and the
//! connection status the core last saw.
//!
//! The probe nodes themselves live in the tree (`probes`); this module keeps what only a remote
//! probe has, in `probe_remote` and `probe_pairing_tokens`. Neither table bumps the configuration
//! revision: status moves every few seconds, and the runtime hears about pairing and revocation
//! from the API directly.

use crate::error::{Error, Result};
use crate::tree::{Probe, TreeRepo};
use probeward_model::{ProbeId, Timestamp, UserId};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// A remote probe's identity and settings, with its last known connection state.
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteProbe {
    pub probe_id: ProbeId,
    pub auto_update: bool,
    pub paired_at: Option<Timestamp>,
    /// SHA-256 of the client certificate, lower-case hex.
    pub cert_fingerprint: Option<String>,
    pub cert_serial: Option<String>,
    pub cert_not_after: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub revoked_by: Option<UserId>,
    pub status: ProbeStatus,
    pub updated_at: Timestamp,
}

/// What the core last knew about a remote probe's connection, buffer and clock.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProbeStatus {
    pub connected: bool,
    pub connected_since: Option<Timestamp>,
    pub last_seen: Option<Timestamp>,
    pub probe_version: Option<String>,
    pub protocol_version: Option<i32>,
    pub target: Option<String>,
    pub refusal: Option<String>,
    pub clock_offset_ms: Option<i64>,
    pub buffered_samples: i64,
    pub buffered_bytes: i64,
    pub buffer_cap_bytes: i64,
    pub lost_samples: i64,
    pub lost_from: Option<Timestamp>,
    pub lost_until: Option<Timestamp>,
    pub replayed_samples: i64,
    pub duplicate_samples: i64,
    pub rejected_samples: i64,
    pub skipped_polls: i64,
    pub update_status: Option<String>,
}

/// A newly issued client certificate, recorded when a pairing token is redeemed.
#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub fingerprint: String,
    pub serial: String,
    pub not_after: Timestamp,
}

#[derive(FromRow)]
struct RemoteRow {
    probe_id: Uuid,
    auto_update: bool,
    paired_at: Option<Timestamp>,
    cert_fingerprint: Option<String>,
    cert_serial: Option<String>,
    cert_not_after: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    revoked_by: Option<Uuid>,
    connected: bool,
    connected_since: Option<Timestamp>,
    last_seen: Option<Timestamp>,
    probe_version: Option<String>,
    protocol_version: Option<i32>,
    target: Option<String>,
    refusal: Option<String>,
    clock_offset_ms: Option<i64>,
    buffered_samples: i64,
    buffered_bytes: i64,
    buffer_cap_bytes: i64,
    lost_samples: i64,
    lost_from: Option<Timestamp>,
    lost_until: Option<Timestamp>,
    replayed_samples: i64,
    duplicate_samples: i64,
    rejected_samples: i64,
    skipped_polls: i64,
    update_status: Option<String>,
    updated_at: Timestamp,
}

impl From<RemoteRow> for RemoteProbe {
    fn from(r: RemoteRow) -> Self {
        RemoteProbe {
            probe_id: ProbeId(r.probe_id),
            auto_update: r.auto_update,
            paired_at: r.paired_at,
            cert_fingerprint: r.cert_fingerprint,
            cert_serial: r.cert_serial,
            cert_not_after: r.cert_not_after,
            revoked_at: r.revoked_at,
            revoked_by: r.revoked_by.map(UserId),
            status: ProbeStatus {
                connected: r.connected,
                connected_since: r.connected_since,
                last_seen: r.last_seen,
                probe_version: r.probe_version,
                protocol_version: r.protocol_version,
                target: r.target,
                refusal: r.refusal,
                clock_offset_ms: r.clock_offset_ms,
                buffered_samples: r.buffered_samples,
                buffered_bytes: r.buffered_bytes,
                buffer_cap_bytes: r.buffer_cap_bytes,
                lost_samples: r.lost_samples,
                lost_from: r.lost_from,
                lost_until: r.lost_until,
                replayed_samples: r.replayed_samples,
                duplicate_samples: r.duplicate_samples,
                rejected_samples: r.rejected_samples,
                skipped_polls: r.skipped_polls,
                update_status: r.update_status,
            },
            updated_at: r.updated_at,
        }
    }
}

const REMOTE_COLS: &str = "probe_id, auto_update, paired_at, cert_fingerprint, cert_serial, \
    cert_not_after, revoked_at, revoked_by, connected, connected_since, last_seen, probe_version, \
    protocol_version, target, refusal, clock_offset_ms, buffered_samples, buffered_bytes, \
    buffer_cap_bytes, lost_samples, lost_from, lost_until, replayed_samples, duplicate_samples, \
    rejected_samples, skipped_polls, update_status, updated_at";

pub struct Probes<'a> {
    pool: &'a PgPool,
}

impl<'a> Probes<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Probes { pool }
    }

    /// Create a remote probe node, positioned after the existing probes.
    pub async fn create(&self, name: &str, now: Timestamp) -> Result<Probe> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid("a probe needs a name".into()));
        }
        let id = ProbeId::new();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO probes (id, name, is_local, position, created_at, updated_at)
             VALUES ($1, $2, false, (SELECT coalesce(max(position), 0) + 1 FROM probes), $3, $3)",
        )
        .bind(id.0)
        .bind(name)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO probe_remote (probe_id, updated_at) VALUES ($1, $2)")
            .bind(id.0)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        TreeRepo::new(self.pool).probe(id).await
    }

    /// Every remote probe's row.
    pub async fn all(&self) -> Result<Vec<RemoteProbe>> {
        let rows = sqlx::query_as::<_, RemoteRow>(&format!(
            "SELECT {REMOTE_COLS} FROM probe_remote ORDER BY probe_id"
        ))
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// The remote row of a probe; `None` for the local probe or an unknown id.
    pub async fn get(&self, id: ProbeId) -> Result<Option<RemoteProbe>> {
        let row = sqlx::query_as::<_, RemoteRow>(&format!(
            "SELECT {REMOTE_COLS} FROM probe_remote WHERE probe_id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn require(&self, id: ProbeId) -> Result<RemoteProbe> {
        match self.get(id).await? {
            Some(r) => Ok(r),
            None => {
                // Distinguish the local probe from a missing one for a clearer message.
                let local: Option<bool> =
                    sqlx::query_scalar("SELECT is_local FROM probes WHERE id = $1")
                        .bind(id.0)
                        .fetch_optional(self.pool)
                        .await?;
                match local {
                    Some(true) => Err(Error::Invalid(
                        "the local probe runs inside the core; it is not paired or revoked".into(),
                    )),
                    _ => Err(Error::not_found("probe", id)),
                }
            }
        }
    }

    /// Record a new pairing token (its hash only). Unused tokens issued earlier for the same
    /// probe stop working.
    pub async fn issue_token(
        &self,
        probe: ProbeId,
        token_hash: &[u8],
        now: Timestamp,
        expires_at: Timestamp,
        by: Option<UserId>,
    ) -> Result<()> {
        self.require(probe).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM probe_pairing_tokens WHERE probe_id = $1 AND used_at IS NULL")
            .bind(probe.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO probe_pairing_tokens (token_hash, probe_id, created_at, expires_at, created_by)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(token_hash)
        .bind(probe.0)
        .bind(now)
        .bind(expires_at)
        .bind(by.map(|u| u.0))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The probe a token is for, if the token is unused and unexpired. Does not use it up.
    pub async fn token_probe(&self, token_hash: &[u8], now: Timestamp) -> Result<Option<ProbeId>> {
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT probe_id FROM probe_pairing_tokens
             WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(self.pool)
        .await?;
        Ok(id.map(ProbeId))
    }

    /// Use up a token and record the certificate issued with it, in one transaction. Fails if
    /// the token was used, expired or replaced in the meantime. Clears an earlier revocation:
    /// pairing again is how a revoked probe comes back.
    pub async fn pair(
        &self,
        token_hash: &[u8],
        probe: ProbeId,
        cert: &IssuedCert,
        now: Timestamp,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let used: Option<Uuid> = sqlx::query_scalar(
            "UPDATE probe_pairing_tokens SET used_at = $3
             WHERE token_hash = $1 AND probe_id = $2 AND used_at IS NULL AND expires_at > $3
             RETURNING probe_id",
        )
        .bind(token_hash)
        .bind(probe.0)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if used.is_none() {
            return Err(Error::Invalid(
                "the pairing token is unknown, expired or already used".into(),
            ));
        }
        sqlx::query(
            "UPDATE probe_remote SET paired_at = $2, cert_fingerprint = $3, cert_serial = $4,
                 cert_not_after = $5, revoked_at = NULL, revoked_by = NULL, refusal = NULL,
                 updated_at = $2
             WHERE probe_id = $1",
        )
        .bind(probe.0)
        .bind(now)
        .bind(&cert.fingerprint)
        .bind(&cert.serial)
        .bind(cert.not_after)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Revoke a probe's certificate. Its unused pairing tokens go too. Returns the row before.
    pub async fn revoke(
        &self,
        probe: ProbeId,
        by: Option<UserId>,
        now: Timestamp,
    ) -> Result<RemoteProbe> {
        let before = self.require(probe).await?;
        if before.revoked_at.is_some() {
            return Err(Error::Conflict("the probe is already revoked".into()));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE probe_remote SET revoked_at = $2, revoked_by = $3, connected = false,
                 refusal = 'the probe certificate was revoked', updated_at = $2
             WHERE probe_id = $1",
        )
        .bind(probe.0)
        .bind(now)
        .bind(by.map(|u| u.0))
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM probe_pairing_tokens WHERE probe_id = $1 AND used_at IS NULL")
            .bind(probe.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(before)
    }

    pub async fn set_auto_update(
        &self,
        probe: ProbeId,
        enabled: bool,
        now: Timestamp,
    ) -> Result<RemoteProbe> {
        self.require(probe).await?;
        sqlx::query(
            "UPDATE probe_remote SET auto_update = $2, updated_at = $3 WHERE probe_id = $1",
        )
        .bind(probe.0)
        .bind(enabled)
        .bind(now)
        .execute(self.pool)
        .await?;
        self.require(probe).await
    }

    /// Certificates the probe listener accepts: paired, not revoked.
    pub async fn trusted(&self) -> Result<Vec<(ProbeId, String)>> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT probe_id, cert_fingerprint FROM probe_remote
             WHERE cert_fingerprint IS NOT NULL AND revoked_at IS NULL",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(|(p, f)| (ProbeId(p), f)).collect())
    }

    /// Store what the core knows about a probe's connection now.
    pub async fn save_status(&self, probe: ProbeId, s: &ProbeStatus, now: Timestamp) -> Result<()> {
        sqlx::query(
            "UPDATE probe_remote SET connected = $2, connected_since = $3, last_seen = $4,
                 probe_version = $5, protocol_version = $6, target = $7, refusal = $8,
                 clock_offset_ms = $9, buffered_samples = $10, buffered_bytes = $11,
                 buffer_cap_bytes = $12, lost_samples = $13, lost_from = $14, lost_until = $15,
                 replayed_samples = $16, duplicate_samples = $17, rejected_samples = $18,
                 skipped_polls = $19, update_status = $20, updated_at = $21
             WHERE probe_id = $1",
        )
        .bind(probe.0)
        .bind(s.connected)
        .bind(s.connected_since)
        .bind(s.last_seen)
        .bind(&s.probe_version)
        .bind(s.protocol_version)
        .bind(&s.target)
        .bind(&s.refusal)
        .bind(s.clock_offset_ms)
        .bind(s.buffered_samples)
        .bind(s.buffered_bytes)
        .bind(s.buffer_cap_bytes)
        .bind(s.lost_samples)
        .bind(s.lost_from)
        .bind(s.lost_until)
        .bind(s.replayed_samples)
        .bind(s.duplicate_samples)
        .bind(s.rejected_samples)
        .bind(s.skipped_polls)
        .bind(&s.update_status)
        .bind(now)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Delete a remote probe. Refused while groups or devices still hang under it: move them to
    /// another probe first, so nothing is deleted by surprise.
    pub async fn delete(&self, probe: ProbeId) -> Result<Probe> {
        let before = TreeRepo::new(self.pool).probe(probe).await?;
        if before.is_local {
            return Err(Error::Invalid("the local probe cannot be deleted".into()));
        }
        let mut tx = self.pool.begin().await?;
        // A row lock on the probe blocks inserts of groups and devices that reference it until
        // the delete commits, so none can slip in after the count and be cascaded away.
        sqlx::query("SELECT 1 FROM probes WHERE id = $1 FOR UPDATE")
            .bind(probe.0)
            .execute(&mut *tx)
            .await?;
        let (groups, devices): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM groups WHERE probe_id = $1),
                    (SELECT count(*) FROM devices WHERE probe_id = $1)",
        )
        .bind(probe.0)
        .fetch_one(&mut *tx)
        .await?;
        if groups + devices > 0 {
            return Err(Error::Conflict(format!(
                "the probe still has {groups} group(s) and {devices} device(s); move them to another probe first"
            )));
        }
        sqlx::query("DELETE FROM probes WHERE id = $1 AND NOT is_local")
            .bind(probe.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(before)
    }
}
