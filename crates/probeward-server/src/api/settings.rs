//! Global settings: retention, the external heartbeat, SMTP defaults and the public URL.
//!
//! Heartbeat URLs of hosted check services usually carry their token in the path, so only
//! admins see the full URL; everyone else (and the audit log) sees the scheme and host.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::events::ServerEvent;
use crate::extract::Json;
use crate::state::AppState;
use axum::extract::State;
use probeward_model::CredentialId;
use probeward_store::{HeartbeatSettings, SmtpSettings, SmtpTls};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsDto {
    None,
    StartTls,
    Implicit,
}

impl From<SmtpTls> for SmtpTlsDto {
    fn from(t: SmtpTls) -> Self {
        match t {
            SmtpTls::None => SmtpTlsDto::None,
            SmtpTls::StartTls => SmtpTlsDto::StartTls,
            SmtpTls::Implicit => SmtpTlsDto::Implicit,
        }
    }
}

impl From<SmtpTlsDto> for SmtpTls {
    fn from(t: SmtpTlsDto) -> Self {
        match t {
            SmtpTlsDto::None => SmtpTls::None,
            SmtpTlsDto::StartTls => SmtpTls::StartTls,
            SmtpTlsDto::Implicit => SmtpTls::Implicit,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatDto {
    /// An http or https URL requested every interval while the core is healthy. Reads return
    /// it masked; sending the masked value back unchanged keeps the stored URL.
    #[schema(example = "https://heartbeat.example.org/ping/abc")]
    pub url: String,
    #[schema(example = 60)]
    pub interval_secs: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtpDto {
    #[schema(example = "smtp.example.org")]
    pub host: String,
    #[schema(example = 587)]
    pub port: u16,
    #[schema(example = "probeward@example.org")]
    pub from: String,
    pub tls: SmtpTlsDto,
    /// An `smtp` credential with the login; `null` to send without authentication.
    #[serde(default)]
    pub credential_id: Option<Uuid>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct GlobalSettings {
    pub raw_retention_days: u32,
    /// Days of 5-minute rollups kept; default 90.
    pub rollup_5m_retention_days: u32,
    /// Days of hourly rollups kept; default 730.
    pub rollup_1h_retention_days: u32,
    pub timeline_retention_days: u32,
    pub audit_retention_days: u32,
    /// `null` while no heartbeat is configured. The URL is masked for everyone (`scheme://host[:port]/…`).
    pub heartbeat: Option<HeartbeatDto>,
    /// True when the warning about a missing heartbeat has been hidden for everyone.
    pub heartbeat_warning_dismissed: bool,
    pub smtp: Option<SmtpDto>,
    /// Base URL used in links in notifications; `null` uses the server's configured URL.
    pub public_url: Option<String>,
    /// The URL actually used: `public_url`, or the server's configured URL.
    pub effective_public_url: String,
}

/// Change some settings. Absent fields are left; `null` clears heartbeat, smtp and public_url.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsUpdate {
    #[serde(default)]
    pub raw_retention_days: Option<u32>,
    #[serde(default)]
    pub rollup_5m_retention_days: Option<u32>,
    #[serde(default)]
    pub rollup_1h_retention_days: Option<u32>,
    #[serde(default)]
    pub timeline_retention_days: Option<u32>,
    #[serde(default)]
    pub audit_retention_days: Option<u32>,
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<HeartbeatDto>)]
    pub heartbeat: Option<Option<HeartbeatDto>>,
    /// Hides or restores the warning about a missing heartbeat. Saving a heartbeat restores it.
    #[serde(default)]
    pub heartbeat_warning_dismissed: Option<bool>,
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<SmtpDto>)]
    pub smtp: Option<Option<SmtpDto>>,
    #[serde(default, deserialize_with = "crate::api::double_option")]
    #[schema(value_type = Option<String>)]
    pub public_url: Option<Option<String>>,
}

/// `scheme://host[:port]/…` for a URL whose path may hold a token.
pub fn mask_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(p) => {
            let host = p.host_str().unwrap_or_default();
            match p.port() {
                Some(port) => format!("{}://{host}:{port}/…", p.scheme()),
                None => format!("{}://{host}/…", p.scheme()),
            }
        }
        Err(_) => "…".into(),
    }
}

/// The heartbeat URL is masked for everyone, admins included: its path or query is usually
/// the watcher's secret, and an admin who needs to change it sends a new one.
async fn load(state: &AppState) -> ApiResult<GlobalSettings> {
    let s = state.store.settings();
    let heartbeat = s.heartbeat().await?.map(|h| HeartbeatDto {
        url: mask_url(&h.url),
        interval_secs: h.interval_secs,
    });
    let smtp = s.smtp().await?.map(|m| SmtpDto {
        host: m.host,
        port: m.port,
        from: m.from,
        tls: m.tls.into(),
        credential_id: m.credential_id.map(|c| c.0),
    });
    let public_url = s.public_url().await?;
    Ok(GlobalSettings {
        raw_retention_days: s.raw_retention_days().await?,
        rollup_5m_retention_days: s.rollup_5m_retention_days().await?,
        rollup_1h_retention_days: s.rollup_1h_retention_days().await?,
        timeline_retention_days: s.timeline_retention_days().await?,
        audit_retention_days: s.audit_retention_days().await?,
        heartbeat,
        heartbeat_warning_dismissed: s.heartbeat_warning_dismissed().await?,
        smtp,
        effective_public_url: public_url
            .clone()
            .unwrap_or_else(|| state.config.public_url.clone()),
        public_url,
    })
}

#[utoipa::path(get, path = "/api/v1/settings", tag = "settings",
    responses((status = 200, body = GlobalSettings)))]
pub async fn get(State(state): State<AppState>, ctx: Ctx) -> ApiResult<axum::Json<GlobalSettings>> {
    ctx.user()?;
    Ok(axum::Json(load(&state).await?))
}

fn http_url(field: &str, u: &str, e: &mut Vec<FieldError>) -> Option<String> {
    match url::Url::parse(u.trim()) {
        Ok(p) if matches!(p.scheme(), "http" | "https") && p.host_str().is_some() => {
            Some(u.trim().to_owned())
        }
        _ => {
            e.push(FieldError::new(field, "must be an http or https URL"));
            None
        }
    }
}

fn days(field: &str, v: Option<u32>, e: &mut Vec<FieldError>) {
    if let Some(d) = v
        && !(1..=3650).contains(&d)
    {
        e.push(FieldError::new(field, "must be between 1 and 3650 days"));
    }
}

#[utoipa::path(patch, path = "/api/v1/settings", tag = "settings", request_body = SettingsUpdate,
    responses((status = 200, body = GlobalSettings), (status = 400, body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<SettingsUpdate>,
) -> ApiResult<axum::Json<GlobalSettings>> {
    let mut e = Vec::new();
    days("raw_retention_days", body.raw_retention_days, &mut e);
    days(
        "rollup_5m_retention_days",
        body.rollup_5m_retention_days,
        &mut e,
    );
    days(
        "rollup_1h_retention_days",
        body.rollup_1h_retention_days,
        &mut e,
    );
    days(
        "timeline_retention_days",
        body.timeline_retention_days,
        &mut e,
    );
    days("audit_retention_days", body.audit_retention_days, &mut e);
    let heartbeat = match &body.heartbeat {
        Some(Some(h)) => {
            if !(10..=86_400).contains(&h.interval_secs) {
                e.push(FieldError::new(
                    "heartbeat.interval_secs",
                    "must be between 10 and 86400",
                ));
            }
            // Reads only ever see the masked URL. A form that sends it back unchanged (to
            // change the interval, say) means "keep the URL", not "store this text".
            let current = state.store.settings().heartbeat().await?;
            let kept = current
                .filter(|c| h.url.trim() == mask_url(&c.url))
                .map(|c| c.url);
            let url = match kept {
                Some(u) => Some(u),
                None if h.url.contains('\u{2026}') => {
                    e.push(FieldError::new(
                        "heartbeat.url",
                        "is the masked form of a URL that is no longer stored; enter the full URL",
                    ));
                    None
                }
                None => http_url("heartbeat.url", &h.url, &mut e),
            };
            url.map(|url| {
                Some(HeartbeatSettings {
                    url,
                    interval_secs: h.interval_secs,
                })
            })
        }
        Some(None) => Some(None),
        None => None,
    };
    let smtp = match &body.smtp {
        Some(Some(m)) => {
            let host = m.host.trim();
            if host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace) {
                e.push(FieldError::new(
                    "smtp.host",
                    "must be a host name or address",
                ));
            }
            if m.port == 0 {
                e.push(FieldError::new("smtp.port", "must be between 1 and 65535"));
            }
            if !m.from.contains('@') || m.from.chars().any(char::is_whitespace) {
                e.push(FieldError::new("smtp.from", "must be an email address"));
            }
            if let Some(c) = m.credential_id {
                match state.vault.meta(CredentialId(c)).await {
                    Ok(meta) if meta.kind == "smtp" => {}
                    Ok(meta) => e.push(FieldError::new(
                        "smtp.credential_id",
                        format!("must be an smtp credential, not {}", meta.kind),
                    )),
                    Err(probeward_store::Error::NotFound { .. }) => e.push(FieldError::new(
                        "smtp.credential_id",
                        "refers to a credential that does not exist",
                    )),
                    Err(other) => return Err(other.into()),
                }
            }
            Some(Some(SmtpSettings {
                host: host.to_owned(),
                port: m.port,
                from: m.from.trim().to_owned(),
                tls: m.tls.into(),
                credential_id: m.credential_id.map(CredentialId),
            }))
        }
        Some(None) => Some(None),
        None => None,
    };
    let public_url = match &body.public_url {
        Some(Some(u)) => {
            http_url("public_url", u, &mut e).map(|u| Some(u.trim_end_matches('/').to_owned()))
        }
        Some(None) => Some(None),
        None => None,
    };
    if !e.is_empty() {
        return Err(ApiError::validation(e));
    }

    let before = load(&state).await?;
    let now = state.now();
    // The settings are separate rows and the store writes them one at a time; one transaction
    // keeps a partly applied update from being visible. Keys and encodings match the store's.
    let mut tx = state.store.pool().begin().await?;
    let set = |key: &'static str, v: serde_json::Value| (key, Some(v));
    let mut writes: Vec<(&'static str, Option<serde_json::Value>)> = Vec::new();
    if let Some(d) = body.raw_retention_days {
        writes.push(set("raw_retention_days", d.into()));
    }
    if let Some(d) = body.rollup_5m_retention_days {
        writes.push(set("rollup_5m_retention_days", d.into()));
    }
    if let Some(d) = body.rollup_1h_retention_days {
        writes.push(set("rollup_1h_retention_days", d.into()));
    }
    if let Some(d) = body.timeline_retention_days {
        writes.push(set("timeline_retention_days", d.into()));
    }
    if let Some(d) = body.audit_retention_days {
        writes.push(set("audit_retention_days", d.into()));
    }
    if let Some(dismissed) = body.heartbeat_warning_dismissed {
        writes.push((
            "heartbeat_warning_dismissed",
            dismissed.then(|| true.into()),
        ));
    }
    if let Some(h) = heartbeat {
        // A choice to go without a heartbeat ends when one is set up, so that losing it later
        // is warned about again.
        if h.is_some() {
            writes.push(("heartbeat_warning_dismissed", None));
        }
        writes.push((
            "heartbeat",
            h.map(|h| serde_json::to_value(h).unwrap_or_default()),
        ));
    }
    if let Some(m) = smtp {
        writes.push((
            "smtp",
            m.map(|m| serde_json::to_value(m).unwrap_or_default()),
        ));
    }
    if let Some(u) = public_url {
        writes.push(("public_url", u.map(Into::into)));
    }
    for (key, value) in &writes {
        match value {
            Some(v) => {
                sqlx::query(
                    "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, $3)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
                )
                .bind(key)
                .bind(v)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM settings WHERE key = $1")
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await?;
    let after = load(&state).await?;
    Audit::new(&state, &ctx, "settings.update", "settings", None)
        .before(&before)
        .after(&after)
        .write(&state, &ctx)
        .await?;
    state.events.publish(ServerEvent::SettingsChanged);
    Ok(axum::Json(load(&state).await?))
}
