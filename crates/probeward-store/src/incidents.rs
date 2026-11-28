//! Incidents: what the alarms list shows and notifications refer to.

use crate::error::{Error, Result};
use crate::paging::{Page, Scope, Visible, scope_groups_cte, scope_predicate, visible_predicate};
use probeward_model::{DeviceId, IncidentId, ProbeId, SensorId, Timestamp, UserId};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentSubject {
    Sensor(SensorId),
    /// A probe that stopped reporting.
    Probe(ProbeId),
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewIncident {
    pub id: IncidentId,
    pub subject: IncidentSubject,
    /// Set by the engine, e.g. `down`, `collection_failure`, `warning`, `probe_lost`.
    pub severity: String,
    pub summary: String,
    pub opened_at: Timestamp,
    pub simulated: bool,
    /// The engine's facts about the incident (triggering channel, value, limit, dependency path).
    pub facts: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Incident {
    pub id: IncidentId,
    pub sensor_id: Option<SensorId>,
    pub device_id: Option<DeviceId>,
    pub probe_id: ProbeId,
    pub severity: String,
    pub summary: String,
    pub opened_at: Timestamp,
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<UserId>,
    /// The acknowledging user's display name, or username without one; `None` once the
    /// user is gone.
    pub acknowledged_by_name: Option<String>,
    pub ack_note: Option<String>,
    pub closed_at: Option<Timestamp>,
    pub simulated: bool,
    pub facts: Value,
}

impl Incident {
    pub fn is_open(&self) -> bool {
        self.closed_at.is_none()
    }
}

/// Keyset position in an incident list (`opened_at` for open incidents, `closed_at` for closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncidentCursor {
    pub at: Timestamp,
    pub id: IncidentId,
}

#[derive(FromRow)]
struct IncidentRow {
    id: Uuid,
    sensor_id: Option<Uuid>,
    device_id: Option<Uuid>,
    probe_id: Uuid,
    severity: String,
    summary: String,
    opened_at: Timestamp,
    acknowledged_at: Option<Timestamp>,
    acknowledged_by: Option<Uuid>,
    acknowledged_by_name: Option<String>,
    ack_note: Option<String>,
    closed_at: Option<Timestamp>,
    simulated: bool,
    facts: Json<Value>,
}

impl From<IncidentRow> for Incident {
    fn from(r: IncidentRow) -> Self {
        Incident {
            id: IncidentId(r.id),
            sensor_id: r.sensor_id.map(SensorId),
            device_id: r.device_id.map(DeviceId),
            probe_id: ProbeId(r.probe_id),
            severity: r.severity,
            summary: r.summary,
            opened_at: r.opened_at,
            acknowledged_at: r.acknowledged_at,
            acknowledged_by: r.acknowledged_by.map(UserId),
            acknowledged_by_name: r.acknowledged_by_name,
            ack_note: r.ack_note,
            closed_at: r.closed_at,
            simulated: r.simulated,
            facts: r.facts.0,
        }
    }
}

// A scalar subquery rather than a join, so the same list works after RETURNING.
const COLS: &str = "i.id, i.sensor_id, i.device_id, i.probe_id, i.severity, i.summary, i.opened_at, \
     i.acknowledged_at, i.acknowledged_by, \
     (SELECT coalesce(u.display_name, u.username) FROM users u WHERE u.id = i.acknowledged_by) \
       AS acknowledged_by_name, \
     i.ack_note, i.closed_at, i.simulated, i.facts";

pub struct Incidents<'a> {
    pool: &'a PgPool,
}

impl<'a> Incidents<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Incidents { pool }
    }

    /// Open an incident. A sensor (or probe) can have only one open incident; a second is a
    /// `Conflict`. Device and probe are filled in from the sensor.
    pub async fn open(&self, n: &NewIncident) -> Result<Incident> {
        let (sensor, probe) = match n.subject {
            IncidentSubject::Sensor(s) => (Some(s.0), None),
            IncidentSubject::Probe(p) => (None, Some(p.0)),
        };
        let row = sqlx::query_as::<_, IncidentRow>(&format!(
            "WITH src AS (
                 SELECT s.id AS sensor_id, d.id AS device_id, d.probe_id
                 FROM sensors s JOIN devices d ON d.id = s.device_id WHERE s.id = $2
                 UNION ALL
                 SELECT NULL, NULL, p.id FROM probes p WHERE p.id = $3)
             INSERT INTO incidents AS i (id, sensor_id, device_id, probe_id, severity, summary,
                                         opened_at, simulated, facts)
             SELECT $1, src.sensor_id, src.device_id, src.probe_id, $4, $5, $6, $7, $8 FROM src
             RETURNING {COLS}"
        ))
        .bind(n.id.0)
        .bind(sensor)
        .bind(probe)
        .bind(&n.severity)
        .bind(&n.summary)
        .bind(n.opened_at)
        .bind(n.simulated)
        .bind(&n.facts)
        .fetch_optional(self.pool)
        .await
        .map_err(|e| {
            crate::error::on_unique(e, || match n.subject {
                IncidentSubject::Sensor(s) => format!("sensor {s} already has an open incident"),
                IncidentSubject::Probe(p) => format!("probe {p} already has an open incident"),
            })
        })?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(match n.subject {
                IncidentSubject::Sensor(s) => Error::not_found("sensor", s),
                IncidentSubject::Probe(p) => Error::not_found("probe", p),
            }),
        }
    }

    pub async fn get(&self, id: IncidentId) -> Result<Incident> {
        sqlx::query_as::<_, IncidentRow>(&format!("SELECT {COLS} FROM incidents i WHERE i.id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::not_found("incident", id))
    }

    pub async fn open_for(&self, subject: IncidentSubject) -> Result<Option<Incident>> {
        let q = match subject {
            IncidentSubject::Sensor(_) => {
                format!(
                    "SELECT {COLS} FROM incidents i WHERE i.sensor_id = $1 AND i.closed_at IS NULL"
                )
            }
            IncidentSubject::Probe(_) => format!(
                "SELECT {COLS} FROM incidents i
                 WHERE i.probe_id = $1 AND i.sensor_id IS NULL AND i.closed_at IS NULL"
            ),
        };
        let id = match subject {
            IncidentSubject::Sensor(s) => s.0,
            IncidentSubject::Probe(p) => p.0,
        };
        Ok(sqlx::query_as::<_, IncidentRow>(&q)
            .bind(id)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into))
    }

    /// Record who owns an open incident. Acknowledging again replaces the owner and note.
    pub async fn acknowledge(
        &self,
        id: IncidentId,
        by: UserId,
        note: Option<&str>,
        at: Timestamp,
    ) -> Result<Incident> {
        let row = sqlx::query_as::<_, IncidentRow>(&format!(
            "UPDATE incidents i SET acknowledged_at = $3, acknowledged_by = $2, ack_note = $4
             WHERE i.id = $1 AND i.closed_at IS NULL RETURNING {COLS}"
        ))
        .bind(id.0)
        .bind(by.0)
        .bind(at)
        .bind(note)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => {
                self.get(id).await?;
                Err(Error::Conflict(format!("incident {id} is already closed")))
            }
        }
    }

    pub async fn close(&self, id: IncidentId, at: Timestamp) -> Result<Incident> {
        let row = sqlx::query_as::<_, IncidentRow>(&format!(
            "UPDATE incidents i SET closed_at = $2
             WHERE i.id = $1 AND i.closed_at IS NULL RETURNING {COLS}"
        ))
        .bind(id.0)
        .bind(at)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => {
                self.get(id).await?;
                Err(Error::Conflict(format!("incident {id} is already closed")))
            }
        }
    }

    /// Update the engine's facts and severity while the incident is open.
    pub async fn update_facts(
        &self,
        id: IncidentId,
        severity: &str,
        summary: &str,
        facts: &Value,
    ) -> Result<Incident> {
        sqlx::query_as::<_, IncidentRow>(&format!(
            "UPDATE incidents i SET severity = $2, summary = $3, facts = $4
             WHERE i.id = $1 RETURNING {COLS}"
        ))
        .bind(id.0)
        .bind(severity)
        .bind(summary)
        .bind(facts)
        .fetch_optional(self.pool)
        .await?
        .map(Into::into)
        .ok_or_else(|| Error::not_found("incident", id))
    }

    /// Open incidents in `scope`, newest first.
    pub async fn list_open(
        &self,
        scope: Scope,
        after: Option<IncidentCursor>,
        limit: usize,
    ) -> Result<Page<Incident, IncidentCursor>> {
        self.list(scope, &Visible::everything(), after, limit, true)
            .await
    }

    /// Open or closed incidents in `scope` that are also in `visible`.
    pub async fn list_visible(
        &self,
        open: bool,
        scope: Scope,
        visible: &Visible,
        after: Option<IncidentCursor>,
        limit: usize,
    ) -> Result<Page<Incident, IncidentCursor>> {
        self.list(scope, visible, after, limit, open).await
    }

    /// Closed incidents in `scope`, most recently closed first.
    pub async fn list_closed(
        &self,
        scope: Scope,
        after: Option<IncidentCursor>,
        limit: usize,
    ) -> Result<Page<Incident, IncidentCursor>> {
        self.list(scope, &Visible::everything(), after, limit, false)
            .await
    }

    async fn list(
        &self,
        scope: Scope,
        visible: &Visible,
        after: Option<IncidentCursor>,
        limit: usize,
        open: bool,
    ) -> Result<Page<Incident, IncidentCursor>> {
        let (kind, id) = scope.params();
        let (state, order_col) = if open {
            ("i.closed_at IS NULL", "i.opened_at")
        } else {
            ("i.closed_at IS NOT NULL", "i.closed_at")
        };
        let q = format!(
            "WITH RECURSIVE {cte}
             SELECT {COLS} FROM incidents i
             WHERE {state} AND {pred} AND {vis}
               AND ($3::timestamptz IS NULL OR ({order_col}, i.id) < ($3, $4))
             ORDER BY {order_col} DESC, i.id DESC
             LIMIT $5",
            cte = scope_groups_cte("$1", "$2"),
            pred = scope_predicate("i", "$1", "$2"),
            vis = visible_predicate("i", 6),
        );
        let rows = sqlx::query_as::<_, IncidentRow>(&q)
            .bind(kind)
            .bind(id)
            .bind(after.map(|c| c.at))
            .bind(after.map(|c| c.id.0))
            .bind(limit as i64 + 1)
            .bind(visible.all)
            .bind(&visible.probes)
            .bind(&visible.devices)
            .bind(&visible.sensors)
            .fetch_all(self.pool)
            .await?;
        let items: Vec<Incident> = rows.into_iter().map(Into::into).collect();
        Ok(Page::from_overfetch(items, limit, |i: &Incident| {
            IncidentCursor {
                at: if open {
                    i.opened_at
                } else {
                    i.closed_at.unwrap_or(i.opened_at)
                },
                id: i.id,
            }
        }))
    }

    /// All incidents (open or closed) of one sensor, newest first.
    pub async fn history_for_sensor(
        &self,
        sensor: SensorId,
        limit: usize,
    ) -> Result<Vec<Incident>> {
        let rows = sqlx::query_as::<_, IncidentRow>(&format!(
            "SELECT {COLS} FROM incidents i WHERE i.sensor_id = $1
             ORDER BY i.opened_at DESC, i.id DESC LIMIT $2"
        ))
        .bind(sensor.0)
        .bind(limit as i64)
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
