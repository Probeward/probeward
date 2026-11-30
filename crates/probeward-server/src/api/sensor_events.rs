//! The messages a receiver sensor matched (SNMP traps, syslog lines), for the sensor's page.

use crate::dto::HealthDto;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Path, Query};
use crate::state::AppState;
use axum::extract::State;
use chrono::{DateTime, Utc};
use probeward_model::SensorId;
use probeward_store::StoredEvent;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

pub const MAX_PAGE: u32 = 200;
pub const DEFAULT_PAGE: u32 = 50;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventParams {
    /// 1 to 200; default 50.
    pub n: Option<u32>,
    /// The `id` of the last event of the previous page; the next page starts after it.
    pub before: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = SensorEvent)]
pub struct SensorEventDto {
    /// Position in the list, for paging with `before`.
    pub id: i64,
    /// When the receiver got the message.
    pub at: DateTime<Utc>,
    /// How serious the sender says it is: for syslog, emergency to error is `down` and warning
    /// is `warning`; traps carry no level.
    pub level: Option<HealthDto>,
    /// One line.
    pub summary: String,
    /// The parsed message, as the sensor kind's page documents it. Credentials are never in it.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub detail: serde_json::Value,
}

impl From<StoredEvent> for SensorEventDto {
    fn from(s: StoredEvent) -> Self {
        SensorEventDto {
            id: s.id,
            at: s.event.at,
            level: s.event.level.map(HealthDto::from),
            summary: s.event.summary,
            detail: s.event.detail,
        }
    }
}

#[utoipa::path(get, path = "/api/v1/sensors/{id}/events", tag = "metrics",
    params(("id" = Uuid, Path, description = "Sensor id"), EventParams),
    responses((status = 200, description = "The messages the sensor matched, newest first. Empty for a kind that keeps none.", body = [SensorEventDto]),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(p): Query<EventParams>,
) -> ApiResult<axum::Json<Vec<SensorEventDto>>> {
    let sensor = state.store.tree().sensor(SensorId(id)).await?;
    let n = p.n.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&n) {
        return Err(ApiError::field(
            "n",
            format!("must be between 1 and {MAX_PAGE}"),
        ));
    }
    let rows = state
        .store
        .sensor_events()
        .latest(sensor.id, n, p.before)
        .await?;
    Ok(axum::Json(
        rows.into_iter().map(SensorEventDto::from).collect(),
    ))
}
