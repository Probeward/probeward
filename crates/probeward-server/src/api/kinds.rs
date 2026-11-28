//! The sensor kinds this server can create, from the [`crate::catalog::SensorCatalog`].

use crate::auth::Ctx;
use crate::authz::{Action, Node};
use crate::catalog::{ChannelName, SensorKindInfo, resolve_channel_names};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Path;
use crate::state::AppState;
use axum::extract::State;
use probeward_model::SensorId;
use serde::Serialize;
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

#[utoipa::path(get, path = "/api/v1/sensor-kinds", tag = "tree",
    responses((status = 200, body = [SensorKindInfo])))]
pub async fn list(State(state): State<AppState>) -> axum::Json<Vec<SensorKindInfo>> {
    axum::Json(state.catalog.kinds())
}

#[utoipa::path(get, path = "/api/v1/sensor-kinds/{kind}", tag = "tree",
    params(("kind" = String, Path, description = "Sensor kind, e.g. `ping`")),
    responses((status = 200, body = SensorKindInfo), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    Path(kind): Path<String>,
) -> ApiResult<axum::Json<SensorKindInfo>> {
    state
        .catalog
        .kind(&kind)
        .map(axum::Json)
        .ok_or_else(|| ApiError::not_found("there is no such sensor kind"))
}

/// The channel names and units of one sensor that its kind's template does not give.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct SensorChannelNames {
    pub sensor_id: Uuid,
    /// Every channel the sensor is known to have, with the best name and unit available.
    /// Look a channel up here first, then in the sensor kind.
    pub channels: Vec<ChannelName>,
}

/// Channel names and units for the sensors whose channels depend on their parameters or on what
/// the target reports (scripts, plugins, push, Prometheus, REST and custom SNMP sensors). Sensors
/// whose channels the sensor kind describes completely are left out, so the answer stays small
/// however big the tree is. The names are untrusted text from the monitored side: show them as
/// text only. Only sensors the caller can see are listed.
#[utoipa::path(get, path = "/api/v1/channel-names", tag = "tree",
    responses((status = 200, body = [SensorChannelNames])))]
pub async fn channel_names(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<Vec<SensorChannelNames>>> {
    let authz = ctx.authz()?;
    // A channel name is reported by the monitored side and can name the host or its services.
    let all = authz.sees_everything();
    let mut reported = state.store.sensor_channels().all().await?;
    let declaring = state.catalog.kinds_declaring_channels();
    let rows: Vec<(Uuid, String, serde_json::Value)> =
        sqlx::query_as("SELECT id, kind, params FROM sensors WHERE kind = ANY($1)")
            .bind(&declaring)
            .fetch_all(state.store.pool())
            .await?;
    let mut by_sensor: BTreeMap<SensorId, (Option<String>, Vec<_>)> = BTreeMap::new();
    for (id, kind, params) in rows {
        let declared = state.catalog.declared_channels(&kind, &params);
        by_sensor.insert(SensorId(id), (Some(kind), declared));
    }
    for id in reported.keys() {
        if !by_sensor.contains_key(id) {
            let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM sensors WHERE id = $1")
                .bind(id.0)
                .fetch_optional(state.store.pool())
                .await?;
            by_sensor.insert(*id, (kind, Vec::new()));
        }
    }
    let mut out = Vec::new();
    for (id, (kind, declared)) in by_sensor {
        if !all && !authz.can(Action::Read, Node::Sensor(id)) {
            continue;
        }
        let info = kind.as_deref().and_then(|k| state.catalog.kind(k));
        let stored = reported.remove(&id).unwrap_or_default();
        // The kind's own channels are already in the catalogue the client holds.
        let extra: Vec<ChannelName> = resolve_channel_names(info.as_ref(), &declared, &stored)
            .into_iter()
            .filter(|n| {
                info.as_ref()
                    .and_then(|k| k.channel(&n.key))
                    .is_none_or(|t| {
                        t.name != n.name || t.unit != n.unit || t.value_map != n.value_map
                    })
            })
            .collect();
        if !extra.is_empty() {
            out.push(SensorChannelNames {
                sensor_id: id.0,
                channels: extra,
            });
        }
    }
    Ok(axum::Json(out))
}
