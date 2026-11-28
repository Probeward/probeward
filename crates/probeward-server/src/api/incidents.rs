//! Incidents (alarms) with keyset paging and a subtree filter, their deliveries, and the
//! deliveries that need attention.

use crate::api::{decode_cursor, encode_cursor};
use crate::auth::Ctx;
use crate::dto::{DeliveryDto, IncidentDto, NodeKind, page_limit};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Path, Query};
use crate::state::AppState;
use axum::extract::State;
use probeward_model::{DeviceId, GroupId, IncidentId, ProbeId, SensorId};
use probeward_store::{IncidentCursor, Scope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Restrict a list to one subtree: give both or neither.
#[derive(Clone, Copy, Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ScopeParams {
    /// `probe`, `group`, `device` or `sensor`.
    pub node_type: Option<NodeKind>,
    /// The node whose subtree to include.
    pub node_id: Option<Uuid>,
}

impl ScopeParams {
    pub fn scope(&self) -> ApiResult<Scope> {
        Ok(match (self.node_type, self.node_id) {
            (None, None) => Scope::All,
            (Some(k), Some(id)) => match k {
                NodeKind::Probe => Scope::Probe(ProbeId(id)),
                NodeKind::Group => Scope::Group(GroupId(id)),
                NodeKind::Device => Scope::Device(DeviceId(id)),
                NodeKind::Sensor => Scope::Sensor(SensorId(id)),
            },
            (Some(_), None) => {
                return Err(ApiError::field("node_id", "is required with node_type"));
            }
            (None, Some(_)) => {
                return Err(ApiError::field("node_type", "is required with node_id"));
            }
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    #[default]
    Open,
    Closed,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IncidentListParams {
    /// `open` (newest first, the default) or `closed` (most recently closed first).
    #[serde(default)]
    #[param(inline)]
    pub state: IncidentState,
    /// `next_cursor` from the previous page.
    pub cursor: Option<String>,
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
    /// With `node_id`: only incidents in this node's subtree.
    pub node_type: Option<NodeKind>,
    pub node_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentPage {
    pub items: Vec<IncidentDto>,
    /// Pass as `cursor` to get the next page; `null` on the last page.
    pub next_cursor: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/incidents", tag = "incidents",
    params(IncidentListParams),
    responses((status = 200, body = IncidentPage), (status = 400, body = ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<IncidentListParams>,
) -> ApiResult<axum::Json<IncidentPage>> {
    let az = ctx.authz()?;
    let scope = ScopeParams {
        node_type: p.node_type,
        node_id: p.node_id,
    }
    .scope()?;
    az.require_scope(scope)?;
    let visible = az.visible();
    let limit = page_limit(p.limit);
    let after = match &p.cursor {
        Some(c) => {
            let (at, key) = decode_cursor(c)?;
            let id = key
                .parse::<Uuid>()
                .map_err(|_| ApiError::field("cursor", "is not a cursor returned by this API"))?;
            Some(IncidentCursor {
                at,
                id: IncidentId(id),
            })
        }
        None => None,
    };
    let repo = state.store.incidents();
    let open = p.state == IncidentState::Open;
    let page = repo
        .list_visible(open, scope, &visible, after, limit)
        .await?;
    Ok(axum::Json(IncidentPage {
        items: page.items.iter().map(IncidentDto::from).collect(),
        next_cursor: page.next.map(|c| encode_cursor(c.at, &c.id.to_string())),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentDetail {
    pub incident: IncidentDto,
    pub sensor_name: Option<String>,
    pub device_name: Option<String>,
    /// Every notification of the incident to every destination, oldest first.
    pub deliveries: Vec<DeliveryDto>,
}

#[utoipa::path(get, path = "/api/v1/incidents/{id}", tag = "incidents",
    params(("id" = Uuid, Path, description = "Incident id")),
    responses((status = 200, body = IncidentDetail), (status = 404, body = ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<IncidentDetail>> {
    let i = state.store.incidents().get(IncidentId(id)).await?;
    let deliveries = state.store.notifications().for_incident(i.id).await?;
    let tree = state.store.tree();
    let sensor_name = match i.sensor_id {
        Some(s) => tree.sensor(s).await.ok().map(|s| s.name),
        None => None,
    };
    let device_name = match i.device_id {
        Some(d) => tree.device(d).await.ok().map(|d| d.name),
        None => None,
    };
    Ok(axum::Json(IncidentDetail {
        incident: (&i).into(),
        sensor_name,
        device_name,
        deliveries: deliveries.iter().map(DeliveryDto::from).collect(),
    }))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AttentionParams {
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/deliveries/attention", tag = "incidents",
    params(AttentionParams),
    responses((status = 200, description = "Retrying or exhausted deliveries, most recent attempt first", body = [DeliveryDto])))]
pub async fn attention(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<AttentionParams>,
) -> ApiResult<axum::Json<Vec<DeliveryDto>>> {
    let limit = page_limit(p.limit);
    let visible = ctx.authz()?.visible();
    let d = state
        .store
        .notifications()
        .needing_attention_visible(limit, &visible)
        .await?;
    Ok(axum::Json(d.iter().map(DeliveryDto::from).collect()))
}
