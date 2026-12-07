//! Notification destinations. Secret parts live in the vault and are referenced by id.

use crate::error::{Error, Result, on_foreign_key};
use probeward_model::{CredentialId, DestinationId, Timestamp};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DestinationKind {
    Email,
    Webhook,
    Discord,
    Telegram,
    Slack,
    Teams,
}

impl DestinationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DestinationKind::Email => "email",
            DestinationKind::Webhook => "webhook",
            DestinationKind::Discord => "discord",
            DestinationKind::Telegram => "telegram",
            DestinationKind::Slack => "slack",
            DestinationKind::Teams => "teams",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "email" => DestinationKind::Email,
            "webhook" => DestinationKind::Webhook,
            "discord" => DestinationKind::Discord,
            "telegram" => DestinationKind::Telegram,
            "slack" => DestinationKind::Slack,
            "teams" => DestinationKind::Teams,
            other => return Err(Error::decode("destination kind", other)),
        })
    }
}

/// How many deliveries due at once a destination other than a webhook takes as separate
/// messages before it sends them as one, unless its config says otherwise.
pub const DEFAULT_GROUP_ABOVE: u32 = 5;
/// The largest `group_above` a destination can be given.
pub const MAX_GROUP_ABOVE: u32 = 100;

/// The `group_above` of a destination of `kind` with `config`: `None` when it never groups (a
/// webhook, or `group_above` set to 0), otherwise the number of messages it sends separately
/// before grouping. A value that is missing or unusable means the default, so a destination
/// written before the setting existed groups like a new one.
pub fn group_above(kind: DestinationKind, config: &Value) -> Option<u32> {
    if kind == DestinationKind::Webhook {
        return None;
    }
    let above = config
        .get("group_above")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_GROUP_ABOVE, |n| {
            n.min(u64::from(MAX_GROUP_ABOVE)) as u32
        });
    (above > 0).then_some(above)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Destination {
    pub id: DestinationId,
    pub name: String,
    pub kind: DestinationKind,
    /// Non-secret configuration (recipients, SMTP host and port, chat id, ...).
    pub config: Value,
    /// The vault credential holding the secret part (webhook URL, bot token, SMTP login).
    pub credential_id: Option<CredentialId>,
    pub enabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewDestination {
    pub id: DestinationId,
    pub name: String,
    pub kind: DestinationKind,
    pub config: Value,
    pub credential_id: Option<CredentialId>,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DestinationUpdate {
    pub name: String,
    pub config: Value,
    pub credential_id: Option<CredentialId>,
    pub enabled: bool,
}

#[derive(FromRow)]
struct DestinationRow {
    id: Uuid,
    name: String,
    kind: String,
    config: sqlx::types::Json<Value>,
    credential_id: Option<Uuid>,
    enabled: bool,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl TryFrom<DestinationRow> for Destination {
    type Error = Error;
    fn try_from(r: DestinationRow) -> Result<Self> {
        Ok(Destination {
            id: DestinationId(r.id),
            name: r.name,
            kind: DestinationKind::parse(&r.kind)?,
            config: r.config.0,
            credential_id: r.credential_id.map(CredentialId),
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        })
    }
}

const COLS: &str =
    "id, name, kind, config, credential_id, enabled, created_at, updated_at, version";

fn check_config(config: &Value) -> Result<()> {
    if config.is_object() {
        Ok(())
    } else {
        Err(Error::Invalid(
            "destination config must be a JSON object".into(),
        ))
    }
}

impl Destination {
    /// See [`group_above`].
    pub fn group_above(&self) -> Option<u32> {
        group_above(self.kind, &self.config)
    }
}

pub struct Destinations<'a> {
    pool: &'a PgPool,
}

impl<'a> Destinations<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Destinations { pool }
    }

    pub async fn create(&self, d: &NewDestination) -> Result<Destination> {
        check_config(&d.config)?;
        sqlx::query_as::<_, DestinationRow>(&format!(
            "INSERT INTO notification_destinations (id, name, kind, config, credential_id, enabled)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {COLS}"
        ))
        .bind(d.id.0)
        .bind(&d.name)
        .bind(d.kind.as_str())
        .bind(&d.config)
        .bind(d.credential_id.map(|c| c.0))
        .bind(d.enabled)
        .fetch_one(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| on_foreign_key(e, || "the referenced credential does not exist".into()))?
        .try_into()
    }

    pub async fn get(&self, id: DestinationId) -> Result<Destination> {
        sqlx::query_as::<_, DestinationRow>(&format!(
            "SELECT {COLS} FROM notification_destinations WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| Error::not_found("destination", id))?
        .try_into()
    }

    pub async fn list(&self) -> Result<Vec<Destination>> {
        sqlx::query_as::<_, DestinationRow>(&format!(
            "SELECT {COLS} FROM notification_destinations ORDER BY lower(name), id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Destination::try_from)
        .collect()
    }

    pub async fn update(
        &self,
        id: DestinationId,
        expected_version: i64,
        u: &DestinationUpdate,
    ) -> Result<Destination> {
        check_config(&u.config)?;
        let row = sqlx::query_as::<_, DestinationRow>(&format!(
            "UPDATE notification_destinations
             SET name = $3, config = $4, credential_id = $5, enabled = $6,
                 version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(&u.config)
        .bind(u.credential_id.map(|c| c.0))
        .bind(u.enabled)
        .fetch_optional(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| on_foreign_key(e, || "the referenced credential does not exist".into()))?;
        match row {
            Some(r) => r.try_into(),
            None => match self.get(id).await {
                Ok(_) => Err(Error::VersionConflict {
                    entity: "destination",
                    id: id.to_string(),
                    expected: expected_version,
                }),
                Err(e) => Err(e),
            },
        }
    }

    /// Delete a destination and its delivery records. Notification rules in node settings that
    /// still name it are the caller's to clean up (the API refuses while any remain).
    pub async fn delete(&self, id: DestinationId) -> Result<()> {
        let n = sqlx::query("DELETE FROM notification_destinations WHERE id = $1")
            .bind(id.0)
            .execute(self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(Error::not_found("destination", id));
        }
        Ok(())
    }

    /// How many tree nodes name this destination in their notification rules.
    pub async fn rule_references(&self, id: DestinationId) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM (
                 SELECT settings FROM probes UNION ALL SELECT settings FROM groups
                 UNION ALL SELECT settings FROM devices UNION ALL SELECT settings FROM sensors) n
             WHERE jsonb_path_exists(n.settings, '$.notify[*] ? (@.destination == $d)',
                                     jsonb_build_object('d', $1::text))",
        )
        .bind(id.0)
        .fetch_one(self.pool)
        .await?)
    }
}
