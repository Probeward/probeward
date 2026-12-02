//! Anomaly detection: the band of a channel over a time range, the active anomalies grouped by
//! device, and re-baselining. See `docs/anomaly-detection.md`.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::Node;
use crate::catalog::resolve_channel_names;
use crate::dto::BreachDto;
use crate::engine_config::effective_anomaly;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::{BaselineMode, ChannelKey, SLOTS_PER_WEEK, SensorId};
use probeward_store::baselines::compute::Baseline;
use probeward_store::{NewTimelineEntry, NodeRef, TimelineKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// The longest range the band is expanded over.
pub const MAX_BAND_DAYS: i64 = 31;
const SLOT_SECS: i64 = 300;
/// Unix time of Monday 1970-01-05 00:00 UTC, which is slot 0 of every week.
const WEEK_ORIGIN_SECS: i64 = 4 * 86_400;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BandParams {
    /// The channel key.
    pub channel: String,
    /// Inclusive start; default 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Exclusive end; default now. At most 31 days after `from`.
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BaselineMode)]
pub enum BandMode {
    Weekly,
    Daily,
    Learning,
}

#[derive(Debug, Serialize, PartialEq, ToSchema)]
pub struct BandPoint {
    /// Start of the 5-minute slot.
    pub t: DateTime<Utc>,
    pub lower: f64,
    pub usual: f64,
    pub upper: f64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BandResponse {
    pub channel: String,
    pub mode: BandMode,
    /// Days of usable history learnt so far.
    pub learned_days: u32,
    /// One point per 5-minute slot; none while the channel is learning.
    pub points: Vec<BandPoint>,
}

/// The slot of the UTC week a time falls in, 0 being Monday 00:00.
pub fn slot_of(t: DateTime<Utc>) -> usize {
    let slot = (t.timestamp() - WEEK_ORIGIN_SECS).div_euclid(SLOT_SECS);
    slot.rem_euclid(SLOTS_PER_WEEK as i64) as usize
}

/// One point per 5-minute slot boundary in `[from, to)`, read from the weekly profile.
pub fn expand(b: &Baseline, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<BandPoint> {
    if b.lower.len() != SLOTS_PER_WEEK
        || b.usual.len() != SLOTS_PER_WEEK
        || b.upper.len() != SLOTS_PER_WEEK
    {
        return Vec::new();
    }
    let first = from.timestamp().div_euclid(SLOT_SECS) * SLOT_SECS;
    let mut points = Vec::new();
    let mut ts = first;
    while ts < to.timestamp() {
        if let Some(t) = DateTime::<Utc>::from_timestamp(ts, 0) {
            let i = slot_of(t);
            let (lower, usual, upper) = (
                f64::from(b.lower[i]),
                f64::from(b.usual[i]),
                f64::from(b.upper[i]),
            );
            if lower.is_finite() && usual.is_finite() && upper.is_finite() {
                points.push(BandPoint {
                    t,
                    lower,
                    usual,
                    upper,
                });
            }
        }
        ts += SLOT_SECS;
    }
    points
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/band", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), BandParams),
    responses((status = 200, body = BandResponse), (status = 400, body = ErrorBody),
              (status = 404, description = "No such sensor, or the channel is not watched for anomalies", body = ErrorBody)))]
pub async fn band(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<BandParams>,
) -> ApiResult<axum::Json<BandResponse>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let watched = effective_anomaly(state.catalog.as_ref(), &sensor)
        .get(&ChannelKey::new(p.channel.clone()))
        .is_some_and(|a| !a.is_off());
    if !watched {
        return Err(ApiError::not_found(
            "this channel is not watched for anomalies",
        ));
    }
    let to = p.to.unwrap_or_else(|| state.now());
    let from = p.from.unwrap_or(to - TimeDelta::hours(24));
    if from >= to {
        return Err(ApiError::field("to", "must be after from"));
    }
    if to - from > TimeDelta::days(MAX_BAND_DAYS) {
        return Err(ApiError::field(
            "from",
            format!("the range may be at most {MAX_BAND_DAYS} days"),
        ));
    }
    let stored = state
        .store
        .baselines()
        .get(sensor.id, &ChannelKey::new(p.channel.clone()))
        .await?;
    let response = match stored {
        None => BandResponse {
            channel: p.channel,
            mode: BandMode::Learning,
            learned_days: 0,
            points: Vec::new(),
        },
        Some(stored) => {
            let b = stored.baseline;
            let (mode, points) = match b.mode {
                BaselineMode::Learning => (BandMode::Learning, Vec::new()),
                BaselineMode::Weekly => (BandMode::Weekly, expand(&b, from, to)),
                BaselineMode::Daily => (BandMode::Daily, expand(&b, from, to)),
            };
            BandResponse {
                channel: p.channel,
                mode,
                learned_days: b.learned_days,
                points,
            }
        }
    };
    Ok(axum::Json(response))
}

#[utoipa::path(post, path = "/api/v1/sensors/{id}/rebaseline", tag = "controls",
    description = "Forget the history before now when learning the usual range of the sensor's \
        channels; they go back to learning. Use it after a planned change that makes the old \
        pattern meaningless. Audited as `sensor.rebaseline` and recorded on the timeline.",
    params(("id" = Uuid, Path, description = "Sensor id")),
    responses((status = 204, description = "Re-baselined"), (status = 404, body = ErrorBody)))]
pub async fn rebaseline(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let now = state.now();
    let sensor = state
        .store
        .tree()
        .set_anomaly_rebaseline(SensorId(id), now)
        .await?;
    Audit::new(
        &state,
        &ctx,
        "sensor.rebaseline",
        "sensor",
        Some(id.to_string()),
    )
    .after(serde_json::json!({ "anomaly_rebaseline_at": now }))
    .write(&state, &ctx)
    .await?;
    let who = ctx.user()?;
    let who = who
        .display_name
        .clone()
        .unwrap_or_else(|| who.username.clone());
    let mut entry = NewTimelineEntry::new(
        now,
        TimelineKind::ControlAction,
        format!(
            "{who} re-baselined {}: the usual ranges are learnt afresh",
            sensor.name
        ),
    );
    entry.sensor_id = Some(sensor.id);
    entry.actor = ctx.actor();
    entry.detail = serde_json::json!({ "action": "rebaseline" });
    // The audit record is the one that must exist; a missing timeline line is only logged.
    if let Err(e) = state.store.timeline().append(&[entry]).await {
        tracing::warn!(error = %e, "cannot record a re-baseline on the timeline");
    }
    crate::api::publish_tree_changed(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// One active anomaly with the names a person reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct AnomalyItem {
    pub sensor_id: Uuid,
    pub sensor_name: String,
    pub channel: String,
    pub channel_name: String,
    pub unit: String,
    pub breach: BreachDto,
    pub since: DateTime<Utc>,
    /// The value that tipped it.
    pub value: f64,
    pub lower: f64,
    pub usual: f64,
    pub upper: f64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AnomalyDevice {
    pub device_id: Uuid,
    pub device_name: String,
    /// Names of the groups the device is in, outermost first; empty when it hangs on a probe.
    pub group_path: Vec<String>,
    pub anomalies: Vec<AnomalyItem>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AnomaliesResponse {
    /// Devices with the most anomalies first.
    pub devices: Vec<AnomalyDevice>,
}

#[utoipa::path(get, path = "/api/v1/anomalies", tag = "metrics",
    responses((status = 200, description = "The channels outside their usual range now, on the devices the caller can see", body = AnomaliesResponse)))]
pub async fn active(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<AnomaliesResponse>> {
    let az = ctx.authz()?;
    let tree = state.store.tree();
    let everything = az.sees_everything();
    let mut devices: Vec<AnomalyDevice> = Vec::new();
    let mut index: HashMap<Uuid, usize> = HashMap::new();
    let mut names: HashMap<SensorId, Vec<crate::catalog::ChannelName>> = HashMap::new();
    for a in state.control.active_anomalies() {
        if !everything && !az.sees(Node::Sensor(a.sensor)) {
            continue;
        }
        // A sensor deleted since the anomaly started is simply gone.
        let (Ok(sensor), Ok(device)) = (tree.sensor(a.sensor).await, tree.device(a.device).await)
        else {
            continue;
        };
        if let std::collections::hash_map::Entry::Vacant(e) = names.entry(sensor.id) {
            let kind = state.catalog.kind(&sensor.kind);
            let declared = state
                .catalog
                .declared_channels(&sensor.kind, &sensor.params);
            let reported = state
                .store
                .sensor_channels()
                .for_sensor(sensor.id)
                .await
                .unwrap_or_default();
            e.insert(resolve_channel_names(kind.as_ref(), &declared, &reported));
        }
        let (channel_name, unit) = names
            .get(&sensor.id)
            .and_then(|n| n.iter().find(|c| c.key == a.channel.as_str()))
            .map(|c| (c.name.clone(), c.unit.clone()))
            .unwrap_or_else(|| (a.channel.0.clone(), String::new()));
        let slot = match index.get(&device.id.0) {
            Some(i) => *i,
            None => {
                let group_path = match tree.path_to_root(NodeRef::Device(device.id)).await {
                    Ok(path) => path
                        .iter()
                        .rev()
                        .filter(|n| matches!(n.node, NodeRef::Group(_)))
                        .map(|n| n.name.clone())
                        .collect(),
                    Err(_) => Vec::new(),
                };
                devices.push(AnomalyDevice {
                    device_id: device.id.0,
                    device_name: device.name.clone(),
                    group_path,
                    anomalies: Vec::new(),
                });
                index.insert(device.id.0, devices.len() - 1);
                devices.len() - 1
            }
        };
        devices[slot].anomalies.push(AnomalyItem {
            sensor_id: sensor.id.0,
            sensor_name: sensor.name.clone(),
            channel: a.channel.0.clone(),
            channel_name,
            unit,
            breach: a.breach.into(),
            since: a.at,
            value: a.value,
            lower: a.lower,
            usual: a.usual,
            upper: a.upper,
        });
    }
    devices.sort_by(|a, b| {
        b.anomalies
            .len()
            .cmp(&a.anomalies.len())
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    Ok(axum::Json(AnomaliesResponse { devices }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn profile() -> Baseline {
        let ramp = |base: f32| (0..SLOTS_PER_WEEK).map(|i| base + i as f32).collect();
        Baseline {
            mode: BaselineMode::Weekly,
            learned_days: 30,
            lower: ramp(0.0),
            usual: ramp(10_000.0),
            upper: ramp(20_000.0),
        }
    }

    #[test]
    fn slot_zero_is_monday_midnight_utc_and_the_week_wraps() {
        let monday = Utc.with_ymd_and_hms(2026, 3, 2, 0, 0, 0).unwrap();
        assert_eq!(slot_of(monday), 0);
        assert_eq!(slot_of(monday + TimeDelta::minutes(5)), 1);
        assert_eq!(slot_of(monday + TimeDelta::minutes(4)), 0);
        assert_eq!(slot_of(monday - TimeDelta::minutes(5)), SLOTS_PER_WEEK - 1);
        assert_eq!(slot_of(monday + TimeDelta::days(7)), 0);
        assert_eq!(slot_of(monday + TimeDelta::days(1)), 288);
    }

    #[test]
    fn the_band_has_one_point_per_slot_boundary_and_follows_the_week() {
        let monday = Utc.with_ymd_and_hms(2026, 3, 2, 0, 0, 0).unwrap();
        let points = expand(
            &profile(),
            monday + TimeDelta::minutes(3),
            monday + TimeDelta::minutes(16),
        );
        assert_eq!(points.len(), 4, "slots 0 to 3 touch the range");
        assert_eq!(points[0].t, monday);
        assert_eq!(points[1].usual, 10_001.0);
        assert_eq!(points[3].upper, 20_003.0);
        let next_week = expand(
            &profile(),
            monday + TimeDelta::days(7),
            monday + TimeDelta::days(7) + TimeDelta::minutes(5),
        );
        assert_eq!(next_week[0].usual, 10_000.0);
    }

    #[test]
    fn a_learning_row_has_no_points() {
        let mut b = profile();
        b.lower.clear();
        b.usual.clear();
        b.upper.clear();
        let t = Utc.with_ymd_and_hms(2026, 3, 2, 0, 0, 0).unwrap();
        assert!(expand(&b, t, t + TimeDelta::hours(1)).is_empty());
    }
}
