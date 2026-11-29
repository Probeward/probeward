//! Health and status: `/healthz` (the process answers), `/readyz` (the database answers too) and
//! `GET /api/v1/system/status` for the status page.

use crate::control::RuntimeHealth;
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use probeward_store::metrics::rollup::RollupStore;
use probeward_store::metrics::{MetricsStore, estimate_retention};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use utoipa::ToSchema;

/// Days of complete history used to estimate growth.
const GROWTH_WINDOW_DAYS: u32 = 7;

#[derive(Debug, Serialize, ToSchema)]
pub struct Liveness {
    #[schema(example = "ok")]
    pub status: String,
}

#[utoipa::path(get, path = "/healthz", tag = "system",
    responses((status = 200, description = "The process is up", body = Liveness)))]
pub async fn healthz() -> axum::Json<Liveness> {
    axum::Json(Liveness {
        status: "ok".into(),
    })
}

#[utoipa::path(get, path = "/readyz", tag = "system",
    responses((status = 200, description = "Ready to serve", body = Liveness),
              (status = 503, description = "The database does not answer", body = Liveness)))]
pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.ping().await {
        Ok(()) => (
            StatusCode::OK,
            axum::Json(Liveness {
                status: "ok".into(),
            }),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "readiness check: the database does not answer");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(Liveness {
                    status: "database unavailable".into(),
                }),
            )
        }
    }
}

/// Disk use and progress of one rollup level.
#[derive(Debug, Serialize, ToSchema)]
pub struct RollupLevelStatus {
    /// `5m` or `1h`.
    #[schema(example = "5m")]
    pub level: String,
    pub bytes: i64,
    pub rows: i64,
    pub partitions: usize,
    pub retention_days: u32,
    /// Buckets ending at or before this are computed; `null` before the first pass.
    pub watermark: Option<DateTime<Utc>>,
    /// Start of the oldest stored partition.
    pub oldest: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DiskStatus {
    pub database_bytes: i64,
    pub scan_bytes: i64,
    /// Average growth of scan data per day over the last complete days; `null` until there is
    /// a complete day.
    pub bytes_per_day: Option<f64>,
    /// Free space on the database volume; `null` when `PROBEWARD_DB_VOLUME_PATH` is not set
    /// or cannot be read.
    pub free_bytes: Option<u64>,
    /// Days of raw history the stored data plus free space can hold at the current rate.
    pub affordable_days: Option<f64>,
    /// Days until the volume is full; `null` when retention keeps it bounded.
    pub days_until_full: Option<f64>,
    pub raw_retention_days: u32,
    /// Disk use of the 5-minute and hourly rollups; `scan_bytes` is the raw level.
    pub rollups: Vec<RollupLevelStatus>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SystemStatus {
    #[schema(example = "0.1.0")]
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub uptime_secs: i64,
    pub database_ok: bool,
    pub runtime: RuntimeHealth,
    pub probes: i64,
    pub devices: i64,
    pub sensors: i64,
    pub open_incidents: i64,
    pub disk: Option<DiskStatus>,
    /// True while no heartbeat destination is configured.
    pub heartbeat_missing: bool,
    /// True when an administrator has hidden the warning about a missing heartbeat.
    pub heartbeat_warning_dismissed: bool,
    /// Live event stream connections.
    pub event_subscribers: usize,
    /// Changes that completed without writing an audit record since start (should be 0).
    pub audit_misses: u64,
    /// Whether this process exports its own telemetry, and how that is going.
    pub telemetry: crate::telemetry::TelemetryStatus,
}

/// The core runs only on Linux; a Windows build is a probe and has no database volume.
#[cfg(not(unix))]
fn free_bytes(_path: PathBuf) -> Option<u64> {
    None
}

#[cfg(unix)]
fn free_bytes(path: PathBuf) -> Option<u64> {
    match rustix::fs::statvfs(&path) {
        Ok(s) => Some(s.f_bavail.saturating_mul(s.f_frsize)),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read free space of the database volume");
            None
        }
    }
}

async fn disk(state: &AppState) -> ApiResult<DiskStatus> {
    let now = state.now();
    let usage = state.metrics.disk_usage(now, GROWTH_WINDOW_DAYS).await?;
    let retention = state.store.settings().raw_retention_days().await?;
    let free = match state.config.db_volume_path.clone() {
        Some(p) => tokio::task::spawn_blocking(move || free_bytes(p))
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let estimate = free.and_then(|f| estimate_retention(&usage, f, retention));
    let settings = state.store.settings();
    let (r5, r1) = (
        settings.rollup_5m_retention_days().await?,
        settings.rollup_1h_retention_days().await?,
    );
    let rollups = state
        .metrics
        .rollup_usage()
        .await?
        .into_iter()
        .map(|u| RollupLevelStatus {
            retention_days: if u.level == probeward_store::metrics::rollup::Level::Min5 {
                r5
            } else {
                r1
            },
            level: u.level.as_str().to_owned(),
            bytes: u.bytes,
            rows: u.rows,
            partitions: u.partitions,
            watermark: u.watermark,
            oldest: u.oldest,
        })
        .collect();
    Ok(DiskStatus {
        database_bytes: usage.database_bytes,
        scan_bytes: usage.scan_bytes,
        bytes_per_day: usage.bytes_per_day,
        free_bytes: free,
        affordable_days: estimate.map(|e| e.affordable_days),
        days_until_full: estimate.and_then(|e| e.days_until_full),
        raw_retention_days: retention,
        rollups,
    })
}

#[utoipa::path(get, path = "/api/v1/system/status", tag = "system",
    responses((status = 200, body = SystemStatus)))]
pub async fn status(State(state): State<AppState>) -> ApiResult<axum::Json<SystemStatus>> {
    let now = state.now();
    let database_ok = state.store.ping().await.is_ok();
    let counts: Option<(i64, i64, i64, i64)> = if database_ok {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM probes), (SELECT count(*) FROM devices),
                    (SELECT count(*) FROM sensors),
                    (SELECT count(*) FROM incidents WHERE closed_at IS NULL)",
        )
        .fetch_one(state.store.pool())
        .await
        .ok()
    } else {
        None
    };
    let (probes, devices, sensors, open_incidents) = counts.unwrap_or_default();
    let disk = if database_ok {
        match disk(&state).await {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::warn!(error = ?e.detail.message, "cannot compute disk usage");
                None
            }
        }
    } else {
        None
    };
    let (heartbeat_missing, heartbeat_warning_dismissed) = if database_ok {
        let settings = state.store.settings();
        (
            settings.heartbeat().await?.is_none(),
            settings.heartbeat_warning_dismissed().await?,
        )
    } else {
        (false, false)
    };
    Ok(axum::Json(SystemStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        started_at: state.started_at,
        uptime_secs: (now - state.started_at).num_seconds().max(0),
        database_ok,
        runtime: state.control.health(),
        probes,
        devices,
        sensors,
        open_incidents,
        disk,
        heartbeat_missing,
        heartbeat_warning_dismissed,
        event_subscribers: state.events.subscriber_count(),
        audit_misses: state.audit_misses.load(Ordering::Relaxed),
        telemetry: crate::telemetry::status(),
    }))
}
