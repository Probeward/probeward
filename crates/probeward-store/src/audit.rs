//! The audit log: every configuration change and control action with actor, action and object.
//! Append-only (updates are refused by a trigger); old entries can be pruned.

use crate::convert::{inet, ip};
use crate::error::Result;
use crate::paging::{Actor, LogCursor, Page};
use ipnetwork::IpNetwork;
use probeward_model::{Timestamp, UserId};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgExecutor, PgPool};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct NewAuditEntry {
    pub at: Timestamp,
    pub actor: Actor,
    /// e.g. `sensor.update`, `incident.acknowledge`, `credential.create`.
    pub action: String,
    pub object_type: String,
    pub object_id: Option<String>,
    /// State before and after, with credential values already redacted by the caller.
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: Timestamp,
    pub actor: Actor,
    pub action: String,
    pub object_type: String,
    pub object_id: Option<String>,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub source_ip: Option<IpAddr>,
}

/// Filter for [`AuditLog::query`]. Entries come newest first.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct AuditQuery {
    /// `(object_type, object_id)`; `object_id: None` matches every object of the type.
    pub object: Option<(String, Option<String>)>,
    pub actor: Option<UserId>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    pub after: Option<LogCursor>,
    pub limit: usize,
}

#[derive(FromRow)]
struct Row {
    id: i64,
    at: Timestamp,
    actor_user_id: Option<Uuid>,
    actor_name: Option<String>,
    action: String,
    object_type: String,
    object_id: Option<String>,
    before: Option<Json<Value>>,
    after: Option<Json<Value>>,
    source_ip: Option<IpNetwork>,
}

impl From<Row> for AuditEntry {
    fn from(r: Row) -> Self {
        AuditEntry {
            id: r.id,
            at: r.at,
            actor: Actor::from_columns(r.actor_user_id, r.actor_name),
            action: r.action,
            object_type: r.object_type,
            object_id: r.object_id,
            before: r.before.map(|j| j.0),
            after: r.after.map(|j| j.0),
            source_ip: r.source_ip.map(ip),
        }
    }
}

/// Append an entry using any executor, so the caller can write it in the same transaction as
/// the change it records.
pub async fn append_with<'e>(exec: impl PgExecutor<'e>, e: &NewAuditEntry) -> Result<i64> {
    let (actor_id, actor_name) = e.actor.columns();
    Ok(sqlx::query_scalar(
        "INSERT INTO audit_log (at, actor_user_id, actor_name, action, object_type, object_id,
                                before, after, source_ip)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(e.at)
    .bind(actor_id)
    .bind(actor_name)
    .bind(&e.action)
    .bind(&e.object_type)
    .bind(&e.object_id)
    .bind(&e.before)
    .bind(&e.after)
    .bind(e.source_ip.map(inet))
    .fetch_one(exec)
    .await?)
}

pub struct AuditLog<'a> {
    pool: &'a PgPool,
}

impl<'a> AuditLog<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        AuditLog { pool }
    }

    pub async fn append(&self, e: &NewAuditEntry) -> Result<i64> {
        append_with(self.pool, e).await
    }

    pub async fn query(&self, q: &AuditQuery) -> Result<Page<AuditEntry, LogCursor>> {
        let (otype, oid) = match &q.object {
            Some((t, id)) => (Some(t.as_str()), id.as_deref()),
            None => (None, None),
        };
        let rows = sqlx::query_as::<_, Row>(
            "SELECT id, at, actor_user_id, actor_name, action, object_type, object_id,
                    before, after, source_ip
             FROM audit_log
             WHERE ($1::text IS NULL OR object_type = $1)
               AND ($2::text IS NULL OR object_id = $2)
               AND ($3::uuid IS NULL OR actor_user_id = $3)
               AND ($4::timestamptz IS NULL OR at >= $4)
               AND ($5::timestamptz IS NULL OR at < $5)
               AND ($6::timestamptz IS NULL OR (at, id) < ($6, $7))
             ORDER BY at DESC, id DESC
             LIMIT $8",
        )
        .bind(otype)
        .bind(oid)
        .bind(q.actor.map(|a| a.0))
        .bind(q.from)
        .bind(q.to)
        .bind(q.after.map(|c| c.at))
        .bind(q.after.map(|c| c.id))
        .bind(q.limit as i64 + 1)
        .fetch_all(self.pool)
        .await?;
        let items: Vec<AuditEntry> = rows.into_iter().map(Into::into).collect();
        Ok(Page::from_overfetch(items, q.limit, |e: &AuditEntry| {
            LogCursor { at: e.at, id: e.id }
        }))
    }

    pub async fn prune_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM audit_log WHERE at < $1")
            .bind(cutoff)
            .execute(self.pool)
            .await?
            .rows_affected())
    }
}
