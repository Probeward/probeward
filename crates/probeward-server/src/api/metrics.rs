//! Sensor history: chart series (downsampled), raw scans over a short range, and the latest
//! scans.

use crate::api::split_list;
use crate::dto::{ChannelValueDto, HealthDto};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Path, Query};
use crate::state::AppState;
use axum::extract::State;
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::{ChannelKey, SensorId};
use probeward_store::metrics::rollup::{Level, RollupStore, SeriesQuery};
use probeward_store::metrics::{MetricsStore, ScanOutcome, ScanRecord};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Raw scans are for drilling into an event; charts over longer ranges use the series.
pub const MAX_RAW_RANGE_HOURS: i64 = 48;
pub const MAX_SERIES_RANGE_DAYS: i64 = 3650;
pub const MAX_POINTS: u32 = 2000;
pub const DEFAULT_POINTS: u32 = 300;
pub const MAX_LATEST: u32 = 100;
/// Failed polls returned with a series; a range with more says so with `failures_truncated`.
pub const MAX_FAILURES: u32 = 2000;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RangeParams {
    /// Inclusive start; default 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Exclusive end; default now.
    pub to: Option<DateTime<Utc>>,
    /// Comma-separated channel keys; default all.
    pub channels: Option<String>,
    /// For series only: the most buckets per channel, 2 to 2000; default 300.
    pub max_points: Option<u32>,
    /// For series only: `raw`, `5m` or `1h`. Without it the level is chosen from the range and
    /// `max_points`: raw scans for ranges up to 48 hours or while a bucket would be shorter
    /// than 5 minutes, then 5-minute rollups, then hourly ones from 1 hour per bucket, falling
    /// back to a coarser level when the finer one does not reach back far enough.
    pub level: Option<String>,
}

fn range(
    state: &AppState,
    p: &RangeParams,
    max: TimeDelta,
) -> ApiResult<(DateTime<Utc>, DateTime<Utc>)> {
    let to = p.to.unwrap_or_else(|| state.now());
    let from = p.from.unwrap_or(to - TimeDelta::hours(24));
    if from >= to {
        return Err(ApiError::field("to", "must be after from"));
    }
    if to - from > max {
        let limit = if max.num_hours() > 48 {
            format!("{} days", max.num_days())
        } else {
            format!("{} hours", max.num_hours())
        };
        return Err(ApiError::field(
            "from",
            format!("the range may be at most {limit}"),
        ));
    }
    Ok((from, to))
}

fn channels(p: &RangeParams) -> Option<Vec<ChannelKey>> {
    split_list(&p.channels).map(|l| l.into_iter().map(ChannelKey::new).collect())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeriesPointDto {
    pub bucket_start: DateTime<Utc>,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
    /// Known values in the bucket.
    pub count: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelSeriesDto {
    pub key: String,
    pub points: Vec<SeriesPointDto>,
}

/// A failed poll, for marking on a chart.
#[derive(Debug, Serialize, ToSchema)]
pub struct FailedPollDto {
    pub ts: DateTime<Utc>,
    /// Why it failed: `timeout`, `unreachable`, `auth_failed`, `protocol`, `config` or
    /// `internal`.
    #[schema(example = "timeout")]
    pub kind: String,
}

/// Polls of one bucket of a series, by result. Present for rollup levels.
#[derive(Debug, Serialize, ToSchema)]
pub struct OutcomeBucketDto {
    pub bucket_start: DateTime<Utc>,
    pub polls: i64,
    /// Polls that produced no result (timeout, unreachable, and so on).
    pub failed: i64,
    pub up: i64,
    pub warning: i64,
    pub down: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeriesResponse {
    pub sensor_id: Uuid,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Width of each bucket. For `raw` buckets start at `from`; for rollup levels they are
    /// whole multiples of the level's width aligned to the UTC epoch, so the first bucket may
    /// start before `from`.
    pub bucket_secs: i64,
    /// The level that served the series: `raw`, `5m` or `1h`.
    #[schema(example = "5m")]
    pub level: String,
    /// For a rollup level: buckets starting here or later were computed from raw scans because
    /// the rollup job had not reached them yet.
    pub tail_from: Option<DateTime<Utc>>,
    pub channels: Vec<ChannelSeriesDto>,
    /// Poll counts per bucket, for rollup levels (empty for `raw`). A bucket with `failed > 0`
    /// had polls that gave no result, also where the raw scans are gone.
    pub outcome_buckets: Vec<OutcomeBucketDto>,
    /// Failed polls in the range, oldest first. A failed poll has no values, so the series
    /// itself only shows a gap; these say when and why.
    pub failures: Vec<FailedPollDto>,
    /// More than the newest 2000 failed polls fell in the range; only those are listed.
    pub failures_truncated: bool,
}

fn failure_name(k: probeward_model::FailureKind) -> String {
    serde_json::to_value(k)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "failed".into())
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/series", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), RangeParams),
    responses((status = 200, body = SeriesResponse), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn series(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<RangeParams>,
) -> ApiResult<axum::Json<SeriesResponse>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let (from, to) = range(&state, &p, TimeDelta::days(MAX_SERIES_RANGE_DAYS))?;
    let points = p.max_points.unwrap_or(DEFAULT_POINTS);
    if !(2..=MAX_POINTS).contains(&points) {
        return Err(ApiError::field(
            "max_points",
            format!("must be between 2 and {MAX_POINTS}"),
        ));
    }
    let ch = channels(&p);
    let level = match p.level.as_deref() {
        None => None,
        Some(l) => {
            Some(Level::parse(l).ok_or_else(|| ApiError::field("level", "must be raw, 5m or 1h"))?)
        }
    };
    let d = state
        .metrics
        .series(&SeriesQuery {
            sensor: sensor.id,
            from,
            to,
            max_points: points,
            level,
            channels: ch.as_deref(),
        })
        .await?;
    let mut failed = state
        .metrics
        .failed_polls(sensor.id, from, to, MAX_FAILURES + 1)
        .await?;
    let failures_truncated = failed.len() > MAX_FAILURES as usize;
    failed.truncate(MAX_FAILURES as usize);
    failed.reverse();
    Ok(axum::Json(SeriesResponse {
        sensor_id: id,
        from,
        to,
        bucket_secs: d.bucket_secs,
        level: d.level.as_str().to_owned(),
        tail_from: d.tail_from,
        outcome_buckets: d
            .buckets
            .iter()
            .map(|b| OutcomeBucketDto {
                bucket_start: b.bucket_start,
                polls: b.polls,
                failed: b.failed,
                up: b.up,
                warning: b.warn,
                down: b.down,
            })
            .collect(),
        channels: d
            .channels
            .into_iter()
            .map(|c| ChannelSeriesDto {
                key: c.key.0,
                points: c
                    .points
                    .into_iter()
                    .map(|p| SeriesPointDto {
                        bucket_start: p.bucket_start,
                        min: p.min,
                        avg: p.avg,
                        max: p.max,
                        count: p.count,
                    })
                    .collect(),
            })
            .collect(),
        failures: failed
            .into_iter()
            .map(|f| FailedPollDto {
                ts: f.ts,
                kind: failure_name(f.kind),
            })
            .collect(),
        failures_truncated,
    }))
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Scan)]
pub struct ScanDto {
    pub ts: DateTime<Utc>,
    /// `ok`, or why the poll failed: `timeout`, `unreachable`, `auth_failed`, `protocol`,
    /// `config` or `internal`.
    #[schema(example = "ok")]
    pub outcome: String,
    /// `null` for a failed poll.
    pub health: Option<HealthDto>,
    pub duration_ms: u32,
    pub channels: Vec<ChannelValueDto>,
}

impl From<&ScanRecord> for ScanDto {
    fn from(r: &ScanRecord) -> Self {
        let outcome = match r.outcome {
            ScanOutcome::Ok => "ok".to_owned(),
            ScanOutcome::Failed(k) => failure_name(k),
        };
        ScanDto {
            ts: r.ts,
            outcome,
            health: r.health.map(HealthDto::from),
            duration_ms: r.duration_ms,
            channels: r.channels.iter().map(ChannelValueDto::from).collect(),
        }
    }
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/scans", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), RangeParams),
    responses((status = 200, description = "Raw scans, oldest first; the range may be at most 48 hours", body = [ScanDto]),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn scans(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<RangeParams>,
) -> ApiResult<axum::Json<Vec<ScanDto>>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let (from, to) = range(&state, &p, TimeDelta::hours(MAX_RAW_RANGE_HOURS))?;
    let ch = channels(&p);
    let rows = state
        .metrics
        .raw(sensor.id, from, to, ch.as_deref())
        .await?;
    Ok(axum::Json(rows.iter().map(ScanDto::from).collect()))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LatestParams {
    /// 1 to 100; default 20.
    pub n: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/scans/latest", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), LatestParams),
    responses((status = 200, description = "The newest scans, newest first", body = [ScanDto]),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn latest(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<LatestParams>,
) -> ApiResult<axum::Json<Vec<ScanDto>>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let n = p.n.unwrap_or(20);
    if !(1..=MAX_LATEST).contains(&n) {
        return Err(ApiError::field(
            "n",
            format!("must be between 1 and {MAX_LATEST}"),
        ));
    }
    let rows = state.metrics.latest(sensor.id, n).await?;
    Ok(axum::Json(rows.iter().map(ScanDto::from).collect()))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AvailabilityParams {
    /// Inclusive start; default 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Exclusive end; default now.
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AvailabilityResponse {
    pub sensor_id: Uuid,
    /// The range summed. Rollup levels round `from` down to a whole bucket.
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Where the counts came from: `raw` for ranges up to 48 hours, `5m` up to 14 days,
    /// otherwise `1h`; a coarser level when the finer one does not reach back far enough.
    pub level: String,
    pub polls: i64,
    /// Polls that gave no result.
    pub failed: i64,
    pub up: i64,
    pub warning: i64,
    pub down: i64,
    /// Share of polls that found the sensor up or warning, in percent; down polls and failed
    /// polls count against it. `null` when there were no polls in the range. This is a share
    /// of polls, which equals the share of time while the sensor is polled at a steady
    /// interval.
    pub availability_percent: Option<f64>,
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/availability", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), AvailabilityParams),
    responses((status = 200, body = AvailabilityResponse), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn availability(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<AvailabilityParams>,
) -> ApiResult<axum::Json<AvailabilityResponse>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let to = p.to.unwrap_or_else(|| state.now());
    let from = p.from.unwrap_or(to - TimeDelta::hours(24));
    if from >= to {
        return Err(ApiError::field("to", "must be after from"));
    }
    if to - from > TimeDelta::days(MAX_SERIES_RANGE_DAYS) {
        return Err(ApiError::field(
            "from",
            "the range may be at most 3650 days",
        ));
    }
    let a = state.metrics.availability(sensor.id, from, to).await?;
    Ok(axum::Json(AvailabilityResponse {
        sensor_id: id,
        from: a.from,
        to: a.to,
        level: a.level.as_str().to_owned(),
        polls: a.polls,
        failed: a.failed,
        up: a.up,
        warning: a.warn,
        down: a.down,
        availability_percent: a.percent(),
    }))
}
