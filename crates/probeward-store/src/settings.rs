//! Global settings: a key to JSON map with typed accessors for the keys the core uses.

use crate::error::{Error, Result};
use probeward_model::{CredentialId, Timestamp};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

pub const RAW_RETENTION_DAYS: &str = "raw_retention_days";
pub const ROLLUP_5M_RETENTION_DAYS: &str = "rollup_5m_retention_days";
pub const ROLLUP_1H_RETENTION_DAYS: &str = "rollup_1h_retention_days";
pub const TIMELINE_RETENTION_DAYS: &str = "timeline_retention_days";
pub const AUDIT_RETENTION_DAYS: &str = "audit_retention_days";
pub const HEARTBEAT: &str = "heartbeat";
pub const HEARTBEAT_WARNING_DISMISSED: &str = "heartbeat_warning_dismissed";
pub const SMTP: &str = "smtp";
pub const PUBLIC_URL: &str = "public_url";
/// The switch for every Warden at once. Off, nothing is queued or handed out.
pub const WARDENS_ENABLED: &str = "wardens_enabled";

/// Where and how often the external heartbeat is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatSettings {
    pub url: String,
    pub interval_secs: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    None,
    StartTls,
    Implicit,
}

/// Defaults for the email channel. The login lives in the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub tls: SmtpTls,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<CredentialId>,
}

pub struct Settings<'a> {
    pool: &'a PgPool,
}

impl<'a> Settings<'a> {
    pub const DEFAULT_RAW_RETENTION_DAYS: u32 = 30;
    pub const DEFAULT_ROLLUP_5M_RETENTION_DAYS: u32 = 90;
    pub const DEFAULT_ROLLUP_1H_RETENTION_DAYS: u32 = 730;
    pub const DEFAULT_TIMELINE_RETENTION_DAYS: u32 = 365;
    pub const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 730;

    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Settings { pool }
    }

    pub async fn get_json(&self, key: &str) -> Result<Option<Value>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
                .bind(key)
                .fetch_optional(self.pool)
                .await?,
        )
    }

    pub async fn set_json(&self, key: &str, value: &Value, now: Timestamp) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = $3",
        )
        .bind(key)
        .bind(value)
        .bind(now)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    pub async fn remove(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM settings WHERE key = $1")
            .bind(key)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// All settings, for display and backup checks.
    pub async fn all(&self) -> Result<Vec<(String, Value)>> {
        Ok(
            sqlx::query_as("SELECT key, value FROM settings ORDER BY key")
                .fetch_all(self.pool)
                .await?,
        )
    }

    pub async fn get<T: DeserializeOwned>(&self, key: &'static str) -> Result<Option<T>> {
        match self.get_json(key).await? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::decode(key, e)),
        }
    }

    pub async fn set<T: Serialize>(&self, key: &str, value: &T, now: Timestamp) -> Result<()> {
        let v = serde_json::to_value(value).map_err(|e| Error::Invalid(e.to_string()))?;
        self.set_json(key, &v, now).await
    }

    /// Whether Wardens may work at all. Default on: a Warden still needs registering and a node
    /// a policy before anything happens.
    pub async fn wardens_enabled(&self) -> Result<bool> {
        Ok(self.get(WARDENS_ENABLED).await?.unwrap_or(true))
    }

    pub async fn set_wardens_enabled(&self, on: bool, now: Timestamp) -> Result<()> {
        self.set(WARDENS_ENABLED, &on, now).await
    }

    /// Days of raw scan history kept. Default 30.
    pub async fn raw_retention_days(&self) -> Result<u32> {
        Ok(self
            .get(RAW_RETENTION_DAYS)
            .await?
            .unwrap_or(Self::DEFAULT_RAW_RETENTION_DAYS))
    }

    pub async fn set_raw_retention_days(&self, days: u32, now: Timestamp) -> Result<()> {
        check_days(days)?;
        self.set(RAW_RETENTION_DAYS, &days, now).await
    }

    /// Days of 5-minute rollups kept. Default 90.
    pub async fn rollup_5m_retention_days(&self) -> Result<u32> {
        Ok(self
            .get(ROLLUP_5M_RETENTION_DAYS)
            .await?
            .unwrap_or(Self::DEFAULT_ROLLUP_5M_RETENTION_DAYS))
    }

    pub async fn set_rollup_5m_retention_days(&self, days: u32, now: Timestamp) -> Result<()> {
        check_days(days)?;
        self.set(ROLLUP_5M_RETENTION_DAYS, &days, now).await
    }

    /// Days of hourly rollups kept. Default 730.
    pub async fn rollup_1h_retention_days(&self) -> Result<u32> {
        Ok(self
            .get(ROLLUP_1H_RETENTION_DAYS)
            .await?
            .unwrap_or(Self::DEFAULT_ROLLUP_1H_RETENTION_DAYS))
    }

    pub async fn set_rollup_1h_retention_days(&self, days: u32, now: Timestamp) -> Result<()> {
        check_days(days)?;
        self.set(ROLLUP_1H_RETENTION_DAYS, &days, now).await
    }

    pub async fn timeline_retention_days(&self) -> Result<u32> {
        Ok(self
            .get(TIMELINE_RETENTION_DAYS)
            .await?
            .unwrap_or(Self::DEFAULT_TIMELINE_RETENTION_DAYS))
    }

    pub async fn set_timeline_retention_days(&self, days: u32, now: Timestamp) -> Result<()> {
        check_days(days)?;
        self.set(TIMELINE_RETENTION_DAYS, &days, now).await
    }

    pub async fn audit_retention_days(&self) -> Result<u32> {
        Ok(self
            .get(AUDIT_RETENTION_DAYS)
            .await?
            .unwrap_or(Self::DEFAULT_AUDIT_RETENTION_DAYS))
    }

    pub async fn set_audit_retention_days(&self, days: u32, now: Timestamp) -> Result<()> {
        check_days(days)?;
        self.set(AUDIT_RETENTION_DAYS, &days, now).await
    }

    /// `None` while no heartbeat destination is configured (the UI warns about that).
    pub async fn heartbeat(&self) -> Result<Option<HeartbeatSettings>> {
        self.get(HEARTBEAT).await
    }

    /// Whether an administrator has chosen to hide the "no heartbeat" warning.
    pub async fn heartbeat_warning_dismissed(&self) -> Result<bool> {
        Ok(self
            .get(HEARTBEAT_WARNING_DISMISSED)
            .await?
            .unwrap_or(false))
    }

    pub async fn set_heartbeat(
        &self,
        hb: Option<&HeartbeatSettings>,
        now: Timestamp,
    ) -> Result<()> {
        match hb {
            Some(hb) if hb.interval_secs == 0 => Err(Error::Invalid(
                "heartbeat interval must be at least one second".into(),
            )),
            Some(hb) => self.set(HEARTBEAT, hb, now).await,
            None => self.remove(HEARTBEAT).await,
        }
    }

    pub async fn smtp(&self) -> Result<Option<SmtpSettings>> {
        self.get(SMTP).await
    }

    pub async fn set_smtp(&self, smtp: Option<&SmtpSettings>, now: Timestamp) -> Result<()> {
        match smtp {
            Some(s) => self.set(SMTP, s, now).await,
            None => self.remove(SMTP).await,
        }
    }

    /// Base URL for links in notifications, when set in the UI rather than the environment.
    pub async fn public_url(&self) -> Result<Option<String>> {
        self.get(PUBLIC_URL).await
    }

    pub async fn set_public_url(&self, url: Option<&str>, now: Timestamp) -> Result<()> {
        match url {
            Some(u) => self.set(PUBLIC_URL, &u, now).await,
            None => self.remove(PUBLIC_URL).await,
        }
    }
}

fn check_days(days: u32) -> Result<()> {
    if (1..=3650).contains(&days) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "retention must be between 1 and 3650 days, not {days}"
        )))
    }
}
