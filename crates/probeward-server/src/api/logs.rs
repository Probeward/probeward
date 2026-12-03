//! The timeline (what happened to the monitored things) and the audit log (who changed what).
//! Both page newest first with an opaque cursor.

use crate::api::incidents::ScopeParams;
use crate::api::{decode_cursor, encode_cursor, split_list};
use crate::auth::Ctx;
use crate::authz::{Authz, Node};
use crate::dto::{NodeKind, page_limit};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Query;
use crate::state::AppState;
use axum::extract::State;
use chrono::{DateTime, Utc};
use probeward_model::{IncidentId, UserId};
use probeward_store::{
    Actor, AuditEntry, AuditQuery, LogCursor, TimelineEntry, TimelineKind, TimelineQuery,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Who did something: `null` id and name for the system.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ActorDto {
    /// `user` or `system`.
    #[schema(example = "user")]
    pub kind: String,
    pub user_id: Option<Uuid>,
    /// The username at the time.
    pub name: Option<String>,
}

impl From<&Actor> for ActorDto {
    fn from(a: &Actor) -> Self {
        match a {
            Actor::System => ActorDto {
                kind: "system".into(),
                user_id: None,
                name: None,
            },
            Actor::User { id, name } => ActorDto {
                kind: "user".into(),
                user_id: Some(id.0),
                name: Some(name.clone()),
            },
        }
    }
}

const KINDS: &[(&str, TimelineKind)] = &[
    ("state_change", TimelineKind::StateChange),
    ("suppression", TimelineKind::Suppression),
    ("control_action", TimelineKind::ControlAction),
    ("delivery", TimelineKind::Delivery),
    ("discovery", TimelineKind::Discovery),
    ("simulation", TimelineKind::Simulation),
    ("warden", TimelineKind::Warden),
];

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = TimelineEntry)]
pub struct TimelineEntryDto {
    pub id: i64,
    pub at: DateTime<Utc>,
    /// `state_change`, `suppression`, `control_action`, `delivery`, `discovery`, `simulation`,
    /// `anomaly` or `warden`.
    pub kind: String,
    pub probe_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub sensor_id: Option<Uuid>,
    pub incident_id: Option<Uuid>,
    pub actor: ActorDto,
    pub summary: String,
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub detail: Value,
}

impl From<&TimelineEntry> for TimelineEntryDto {
    fn from(e: &TimelineEntry) -> Self {
        TimelineEntryDto {
            id: e.id,
            at: e.at,
            kind: e.kind.as_str().into(),
            probe_id: e.probe_id.map(|i| i.0),
            device_id: e.device_id.map(|i| i.0),
            sensor_id: e.sensor_id.map(|i| i.0),
            incident_id: e.incident_id.map(|i| i.0),
            actor: (&e.actor).into(),
            summary: e.summary.clone(),
            detail: e.detail.clone(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TimelinePage {
    pub items: Vec<TimelineEntryDto>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TimelineParams {
    /// With `node_id`: only entries in this node's subtree.
    pub node_type: Option<NodeKind>,
    pub node_id: Option<Uuid>,
    /// Inclusive lower bound.
    pub from: Option<DateTime<Utc>>,
    /// Exclusive upper bound.
    pub to: Option<DateTime<Utc>>,
    /// Comma-separated kinds, e.g. `state_change,control_action`.
    pub kinds: Option<String>,
    /// Only entries about this incident: its opening, acknowledgement, deliveries and closing.
    pub incident_id: Option<Uuid>,
    pub cursor: Option<String>,
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

fn log_cursor(c: &Option<String>) -> ApiResult<Option<LogCursor>> {
    match c {
        Some(c) => {
            let (at, key) = decode_cursor(c)?;
            let id = key
                .parse::<i64>()
                .map_err(|_| ApiError::field("cursor", "is not a cursor returned by this API"))?;
            Ok(Some(LogCursor { at, id }))
        }
        None => Ok(None),
    }
}

fn check_range(from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>) -> ApiResult<()> {
    if let (Some(f), Some(t)) = (from, to)
        && f >= t
    {
        return Err(ApiError::field("to", "must be after from"));
    }
    Ok(())
}

/// A health check outside the caller's scope, as timeline entries name it.
const HIDDEN: &str = "a device you cannot see";

fn hidden_sensor(az: &Authz, detail: &Value, key: &str) -> bool {
    detail
        .get(key)
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Uuid>().ok())
        .is_some_and(|id| !az.sees(Node::Sensor(probeward_model::SensorId(id))))
}

/// An entry as the caller may see it: a suppression by a health check outside the caller's
/// scope says so without naming it (`docs/access-control.md`, dependencies across a scope
/// boundary).
pub fn shown_entry(az: &Authz, e: &TimelineEntry) -> TimelineEntryDto {
    let mut dto = TimelineEntryDto::from(e);
    let ty = dto.detail.get("type").and_then(Value::as_str).unwrap_or("");
    let rewrite = |summary: &str, marker: &str, tail: &str| -> Option<String> {
        summary
            .split_once(marker)
            .map(|(subject, _)| format!("{subject}{marker}{HIDDEN}{tail}"))
    };
    let mut hide = Vec::new();
    match ty {
        "suppressed" => {
            if hidden_sensor(az, &dto.detail, "by") {
                // The reason names the health check too, so it goes with it.
                if let Some(s) = rewrite(&dto.summary, " is failing but suppressed by ", "") {
                    dto.summary = s;
                }
                hide.extend(["by", "reason"]);
            }
            if hidden_sensor(az, &dto.detail, "root") {
                hide.push("root");
            }
        }
        "suppression_lifted" if hidden_sensor(az, &dto.detail, "by") => {
            if let Some((subject, _)) = dto.summary.split_once(" is no longer suppressed") {
                dto.summary = format!("{subject} is no longer suppressed");
            }
            hide.extend(["by", "reason"]);
        }
        "awaiting_dependency" if hidden_sensor(az, &dto.detail, "dependency") => {
            if let Some(s) = rewrite(
                &dto.summary,
                " reached its failure count; checking ",
                " before paging",
            ) {
                dto.summary = s;
            }
            hide.push("dependency");
        }
        _ => {}
    }
    if let Some(o) = dto.detail.as_object_mut() {
        for k in hide {
            o.remove(k);
        }
    }
    dto
}

#[utoipa::path(get, path = "/api/v1/timeline", tag = "logs",
    params(TimelineParams),
    responses((status = 200, body = TimelinePage), (status = 400, body = ErrorBody)))]
pub async fn timeline(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(p): Query<TimelineParams>,
) -> ApiResult<axum::Json<TimelinePage>> {
    let az = ctx.authz()?;
    let scope = ScopeParams {
        node_type: p.node_type,
        node_id: p.node_id,
    }
    .scope()?;
    az.require_scope(scope)?;
    check_range(p.from, p.to)?;
    let mut q = TimelineQuery::new(scope, page_limit(p.limit));
    q.visible = az.visible();
    q.from = p.from;
    q.to = p.to;
    q.incident = p.incident_id.map(IncidentId);
    q.after = log_cursor(&p.cursor)?;
    if let Some(list) = split_list(&p.kinds) {
        let mut kinds = Vec::new();
        for k in list {
            match KINDS.iter().find(|(n, _)| *n == k) {
                Some((_, kind)) => kinds.push(*kind),
                None => {
                    return Err(ApiError::field(
                        "kinds",
                        "must list only state_change, suppression, control_action, delivery, discovery, simulation or warden",
                    ));
                }
            }
        }
        q.kinds = Some(kinds);
    }
    let page = state.store.timeline().query(&q).await?;
    Ok(axum::Json(TimelinePage {
        items: page.items.iter().map(|e| shown_entry(az, e)).collect(),
        next_cursor: page.next.map(|c| encode_cursor(c.at, &c.id.to_string())),
    }))
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = AuditEntry)]
pub struct AuditEntryDto {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub actor: ActorDto,
    #[schema(example = "sensor.update")]
    pub action: String,
    #[schema(example = "sensor")]
    pub object_type: String,
    pub object_id: Option<String>,
    /// The object before the change, with secrets redacted.
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub before: Option<Value>,
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub after: Option<Value>,
    pub source_ip: Option<String>,
}

impl From<&AuditEntry> for AuditEntryDto {
    fn from(e: &AuditEntry) -> Self {
        AuditEntryDto {
            id: e.id,
            at: e.at,
            actor: (&e.actor).into(),
            action: e.action.clone(),
            object_type: e.object_type.clone(),
            object_id: e.object_id.clone(),
            before: e.before.clone(),
            after: e.after.clone(),
            source_ip: e.source_ip.map(|i| i.to_string()),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditPage {
    pub items: Vec<AuditEntryDto>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditParams {
    /// e.g. `sensor`, `user`, `credential`.
    pub object_type: Option<String>,
    /// Requires `object_type`.
    pub object_id: Option<String>,
    /// Only actions of this user.
    pub actor: Option<Uuid>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub cursor: Option<String>,
    /// 1 to 500; default 50.
    pub limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/audit", tag = "logs",
    params(AuditParams),
    responses((status = 200, body = AuditPage), (status = 400, body = ErrorBody)))]
pub async fn audit(
    State(state): State<AppState>,
    Query(p): Query<AuditParams>,
) -> ApiResult<axum::Json<AuditPage>> {
    check_range(p.from, p.to)?;
    let object = match (p.object_type, p.object_id) {
        (Some(t), id) => Some((t, id)),
        (None, Some(_)) => {
            return Err(ApiError::field("object_type", "is required with object_id"));
        }
        (None, None) => None,
    };
    let q = AuditQuery {
        object,
        actor: p.actor.map(UserId),
        from: p.from,
        to: p.to,
        after: log_cursor(&p.cursor)?,
        limit: page_limit(p.limit),
    };
    let page = state.store.audit().query(&q).await?;
    Ok(axum::Json(AuditPage {
        items: page.items.iter().map(AuditEntryDto::from).collect(),
        next_cursor: page.next.map(|c| encode_cursor(c.at, &c.id.to_string())),
    }))
}
