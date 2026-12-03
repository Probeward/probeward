//! The timeline: an append-only record of state changes, suppressions, control actions,
//! deliveries, discovery and simulations, shown per device, sensor or subtree.

use crate::error::{Error, Result};
use crate::paging::{
    Actor, LogCursor, Page, Scope, Visible, scope_groups_cte, scope_predicate, visible_predicate,
};
use probeward_model::{DeviceId, IncidentId, ProbeId, SensorId, Timestamp};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimelineKind {
    StateChange,
    Suppression,
    ControlAction,
    Delivery,
    Discovery,
    Simulation,
    Anomaly,
    /// A Warden's maintenance session started, finished, failed, proposed or was skipped.
    Warden,
}

impl TimelineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TimelineKind::StateChange => "state_change",
            TimelineKind::Suppression => "suppression",
            TimelineKind::ControlAction => "control_action",
            TimelineKind::Delivery => "delivery",
            TimelineKind::Discovery => "discovery",
            TimelineKind::Simulation => "simulation",
            TimelineKind::Anomaly => "anomaly",
            TimelineKind::Warden => "warden",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "state_change" => TimelineKind::StateChange,
            "suppression" => TimelineKind::Suppression,
            "control_action" => TimelineKind::ControlAction,
            "delivery" => TimelineKind::Delivery,
            "discovery" => TimelineKind::Discovery,
            "simulation" => TimelineKind::Simulation,
            "anomaly" => TimelineKind::Anomaly,
            "warden" => TimelineKind::Warden,
            other => return Err(Error::decode("timeline kind", other)),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewTimelineEntry {
    pub at: Timestamp,
    pub kind: TimelineKind,
    /// Device and probe are filled in from the sensor (and probe from the device) when absent.
    pub probe_id: Option<ProbeId>,
    pub device_id: Option<DeviceId>,
    pub sensor_id: Option<SensorId>,
    pub incident_id: Option<IncidentId>,
    pub actor: Actor,
    pub summary: String,
    pub detail: Value,
}

impl NewTimelineEntry {
    pub fn new(at: Timestamp, kind: TimelineKind, summary: impl Into<String>) -> Self {
        NewTimelineEntry {
            at,
            kind,
            probe_id: None,
            device_id: None,
            sensor_id: None,
            incident_id: None,
            actor: Actor::System,
            summary: summary.into(),
            detail: Value::Object(Default::default()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TimelineEntry {
    pub id: i64,
    pub at: Timestamp,
    pub kind: TimelineKind,
    pub probe_id: Option<ProbeId>,
    pub device_id: Option<DeviceId>,
    pub sensor_id: Option<SensorId>,
    pub incident_id: Option<IncidentId>,
    pub actor: Actor,
    pub summary: String,
    pub detail: Value,
}

/// Filter for [`Timeline::query`]. Entries come newest first.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineQuery {
    pub scope: Scope,
    /// Inclusive lower bound.
    pub from: Option<Timestamp>,
    /// Exclusive upper bound.
    pub to: Option<Timestamp>,
    pub kinds: Option<Vec<TimelineKind>>,
    /// Only entries about this incident.
    pub incident: Option<IncidentId>,
    /// Continue after this entry (from the previous page's `next`).
    pub after: Option<LogCursor>,
    pub limit: usize,
    /// Only entries about what the caller may see.
    pub visible: Visible,
}

impl TimelineQuery {
    pub fn new(scope: Scope, limit: usize) -> Self {
        TimelineQuery {
            scope,
            from: None,
            to: None,
            kinds: None,
            incident: None,
            after: None,
            limit,
            visible: Visible::everything(),
        }
    }
}

#[derive(FromRow)]
struct Row {
    id: i64,
    at: Timestamp,
    kind: String,
    probe_id: Option<Uuid>,
    device_id: Option<Uuid>,
    sensor_id: Option<Uuid>,
    incident_id: Option<Uuid>,
    actor_user_id: Option<Uuid>,
    actor_name: Option<String>,
    summary: String,
    detail: Json<Value>,
}

impl TryFrom<Row> for TimelineEntry {
    type Error = Error;
    fn try_from(r: Row) -> Result<Self> {
        Ok(TimelineEntry {
            id: r.id,
            at: r.at,
            kind: TimelineKind::parse(&r.kind)?,
            probe_id: r.probe_id.map(ProbeId),
            device_id: r.device_id.map(DeviceId),
            sensor_id: r.sensor_id.map(SensorId),
            incident_id: r.incident_id.map(IncidentId),
            actor: Actor::from_columns(r.actor_user_id, r.actor_name),
            summary: r.summary,
            detail: r.detail.0,
        })
    }
}

pub struct Timeline<'a> {
    pool: &'a PgPool,
}

impl<'a> Timeline<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Timeline { pool }
    }

    /// Append entries in one statement, in the order given.
    pub async fn append(&self, entries: &[NewTimelineEntry]) -> Result<Vec<i64>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let n = entries.len();
        let mut at = Vec::with_capacity(n);
        let mut kind = Vec::with_capacity(n);
        let mut probe = Vec::with_capacity(n);
        let mut device = Vec::with_capacity(n);
        let mut sensor = Vec::with_capacity(n);
        let mut incident = Vec::with_capacity(n);
        let mut actor_id = Vec::with_capacity(n);
        let mut actor_name = Vec::with_capacity(n);
        let mut summary = Vec::with_capacity(n);
        let mut detail = Vec::with_capacity(n);
        for e in entries {
            at.push(e.at);
            kind.push(e.kind.as_str());
            probe.push(e.probe_id.map(|x| x.0));
            device.push(e.device_id.map(|x| x.0));
            sensor.push(e.sensor_id.map(|x| x.0));
            incident.push(e.incident_id.map(|x| x.0));
            let (id, name) = e.actor.columns();
            actor_id.push(id);
            actor_name.push(name);
            summary.push(e.summary.as_str());
            detail.push(&e.detail);
        }
        let ids: Vec<i64> = sqlx::query_scalar(
            "INSERT INTO timeline (at, kind, probe_id, device_id, sensor_id, incident_id,
                                   actor_user_id, actor_name, summary, detail)
             SELECT u.at, u.kind, coalesce(u.probe, d.probe_id), coalesce(u.device, s.device_id),
                    u.sensor, u.incident, u.actor_id, u.actor_name, u.summary, u.detail
             FROM UNNEST($1::timestamptz[], $2::text[], $3::uuid[], $4::uuid[], $5::uuid[],
                         $6::uuid[], $7::uuid[], $8::text[], $9::text[], $10::jsonb[])
                  WITH ORDINALITY AS u(at, kind, probe, device, sensor, incident, actor_id,
                                       actor_name, summary, detail, ord)
             LEFT JOIN sensors s ON s.id = u.sensor
             LEFT JOIN devices d ON d.id = coalesce(u.device, s.device_id)
             ORDER BY u.ord
             RETURNING id",
        )
        .bind(&at)
        .bind(&kind)
        .bind(&probe)
        .bind(&device)
        .bind(&sensor)
        .bind(&incident)
        .bind(&actor_id)
        .bind(&actor_name)
        .bind(&summary)
        .bind(&detail)
        .fetch_all(self.pool)
        .await?;
        Ok(ids)
    }

    pub async fn query(&self, q: &TimelineQuery) -> Result<Page<TimelineEntry, LogCursor>> {
        let (kind, id) = q.scope.params();
        let kinds: Option<Vec<&str>> = q
            .kinds
            .as_ref()
            .map(|ks| ks.iter().map(|k| k.as_str()).collect());
        let sql = format!(
            "WITH RECURSIVE {cte}
             SELECT t.id, t.at, t.kind, t.probe_id, t.device_id, t.sensor_id, t.incident_id,
                    t.actor_user_id, t.actor_name, t.summary, t.detail
             FROM timeline t
             WHERE {pred}
               AND ($3::timestamptz IS NULL OR t.at >= $3)
               AND ($4::timestamptz IS NULL OR t.at < $4)
               AND ($5::text[] IS NULL OR t.kind = ANY($5))
               AND ($6::timestamptz IS NULL OR (t.at, t.id) < ($6, $7))
               AND ($9::uuid IS NULL OR t.incident_id = $9)
               AND {vis}
             ORDER BY t.at DESC, t.id DESC
             LIMIT $8",
            cte = scope_groups_cte("$1", "$2"),
            pred = scope_predicate("t", "$1", "$2"),
            vis = visible_predicate("t", 10),
        );
        let rows = sqlx::query_as::<_, Row>(&sql)
            .bind(kind)
            .bind(id)
            .bind(q.from)
            .bind(q.to)
            .bind(kinds)
            .bind(q.after.map(|c| c.at))
            .bind(q.after.map(|c| c.id))
            .bind(q.limit as i64 + 1)
            .bind(q.incident.map(|i| i.0))
            .bind(q.visible.all)
            .bind(&q.visible.probes)
            .bind(&q.visible.devices)
            .bind(&q.visible.sensors)
            .fetch_all(self.pool)
            .await?;
        let items = rows
            .into_iter()
            .map(TimelineEntry::try_from)
            .collect::<Result<Vec<_>>>()?;
        Ok(Page::from_overfetch(items, q.limit, |e: &TimelineEntry| {
            LogCursor { at: e.at, id: e.id }
        }))
    }

    /// Bounded retention: delete entries older than `cutoff`.
    pub async fn prune_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM timeline WHERE at < $1")
            .bind(cutoff)
            .execute(self.pool)
            .await?
            .rows_affected())
    }
}
