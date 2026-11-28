//! Schedules and maintenance windows. Their rules are validated by the caller (the engine's
//! calendar module); the store keeps them and answers who uses a schedule.

use crate::error::{Error, Result, on_foreign_key, on_unique};
use crate::tree::NodeRef;
use probeward_model::{
    DeviceId, GroupId, MaintenanceAdjustment, MaintenanceWindowId, ProbeId, ScheduleId,
    ScheduleSpec, SensorId, Timestamp, UserId, WindowTiming,
};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    pub id: ScheduleId,
    pub name: String,
    pub spec: ScheduleSpec,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewSchedule {
    pub id: ScheduleId,
    pub name: String,
    pub spec: ScheduleSpec,
}

/// A node whose settings name a schedule, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleUser {
    pub node: NodeRef,
    pub name: String,
    /// As its monitoring schedule.
    pub monitoring: bool,
    /// In one of its notification rules.
    pub notification: bool,
}

#[derive(FromRow)]
struct ScheduleRow {
    id: Uuid,
    name: String,
    spec: Json<ScheduleSpec>,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<ScheduleRow> for Schedule {
    fn from(r: ScheduleRow) -> Self {
        Schedule {
            id: ScheduleId(r.id),
            name: r.name,
            spec: r.spec.0,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

const SCHEDULE_COLS: &str = "id, name, spec, created_at, updated_at, version";

fn name_taken(name: &str) -> String {
    format!("a schedule named {name:?} already exists")
}

pub struct Schedules<'a> {
    pool: &'a PgPool,
}

impl<'a> Schedules<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Schedules { pool }
    }

    pub async fn create(&self, s: &NewSchedule) -> Result<Schedule> {
        Ok(sqlx::query_as::<_, ScheduleRow>(&format!(
            "INSERT INTO schedules (id, name, spec) VALUES ($1, $2, $3) RETURNING {SCHEDULE_COLS}"
        ))
        .bind(s.id.0)
        .bind(&s.name)
        .bind(Json(&s.spec))
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || name_taken(&s.name)))?
        .into())
    }

    pub async fn get(&self, id: ScheduleId) -> Result<Schedule> {
        Ok(sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLS} FROM schedules WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| Error::not_found("schedule", id))?
        .into())
    }

    pub async fn list(&self) -> Result<Vec<Schedule>> {
        Ok(sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLS} FROM schedules ORDER BY lower(name), id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Schedule::from)
        .collect())
    }

    pub async fn update(
        &self,
        id: ScheduleId,
        expected_version: i64,
        name: &str,
        spec: &ScheduleSpec,
    ) -> Result<Schedule> {
        let row = sqlx::query_as::<_, ScheduleRow>(&format!(
            "UPDATE schedules SET name = $3, spec = $4, version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {SCHEDULE_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(name)
        .bind(Json(spec))
        .fetch_optional(self.pool)
        .await
        .map_err(|e| on_unique(e, || name_taken(name)))?;
        match row {
            Some(r) => Ok(r.into()),
            None => {
                self.get(id).await?;
                Err(Error::VersionConflict {
                    entity: "schedule",
                    id: id.to_string(),
                    expected: expected_version,
                })
            }
        }
    }

    /// Delete a schedule. The caller refuses while [`Schedules::users`] lists anyone.
    pub async fn delete(&self, id: ScheduleId) -> Result<()> {
        let n = sqlx::query("DELETE FROM schedules WHERE id = $1")
            .bind(id.0)
            .execute(self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(Error::not_found("schedule", id));
        }
        Ok(())
    }

    /// Every node whose own settings name this schedule, probes first, then by name.
    pub async fn users(&self, id: ScheduleId) -> Result<Vec<ScheduleUser>> {
        let rows: Vec<(String, Uuid, String, bool, bool)> = sqlx::query_as(
            "WITH n AS (
                 SELECT 'probe' AS kind, id, name, settings, 0 AS rank FROM probes
                 UNION ALL SELECT 'group', id, name, settings, 1 FROM groups
                 UNION ALL SELECT 'device', id, name, settings, 2 FROM devices
                 UNION ALL SELECT 'sensor', id, name, settings, 3 FROM sensors)
             SELECT kind, id, name, monitoring, notification FROM (
                 SELECT kind, id, name, rank,
                        coalesce(settings -> 'monitoring_schedule' ->> 'schedule' = $1::text,
                                 false) AS monitoring,
                        jsonb_path_exists(settings, '$.notify[*] ? (@.schedule == $s)',
                                          jsonb_build_object('s', $1::text)) AS notification
                 FROM n) u
             WHERE monitoring OR notification
             ORDER BY rank, lower(name), id",
        )
        .bind(id.0)
        .fetch_all(self.pool)
        .await?;
        rows.into_iter()
            .map(|(kind, id, name, monitoring, notification)| {
                Ok(ScheduleUser {
                    node: node_ref(&kind, id)?,
                    name,
                    monitoring,
                    notification,
                })
            })
            .collect()
    }
}

pub(crate) async fn load_schedules(conn: &mut PgConnection) -> Result<Vec<Schedule>> {
    Ok(sqlx::query_as::<_, ScheduleRow>(&format!(
        "SELECT {SCHEDULE_COLS} FROM schedules ORDER BY lower(name), id"
    ))
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(Schedule::from)
    .collect())
}

pub(crate) async fn load_windows(conn: &mut PgConnection) -> Result<Vec<MaintenanceWindow>> {
    sqlx::query_as::<_, WindowRow>(&format!(
        "SELECT {WINDOW_COLS} FROM maintenance_windows ORDER BY created_at, id"
    ))
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(MaintenanceWindow::try_from)
    .collect()
}

fn node_ref(kind: &str, id: Uuid) -> Result<NodeRef> {
    Ok(match kind {
        "probe" => NodeRef::Probe(ProbeId(id)),
        "group" => NodeRef::Group(GroupId(id)),
        "device" => NodeRef::Device(DeviceId(id)),
        "sensor" => NodeRef::Sensor(SensorId(id)),
        other => return Err(Error::decode("node kind", other)),
    })
}

// ----- maintenance windows ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct MaintenanceWindow {
    pub id: MaintenanceWindowId,
    pub name: String,
    pub reason: String,
    pub node: NodeRef,
    pub timing: WindowTiming,
    pub adjustment: Option<MaintenanceAdjustment>,
    pub stop_polling: bool,
    pub created_by: Option<UserId>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewMaintenanceWindow {
    pub id: MaintenanceWindowId,
    pub name: String,
    pub reason: String,
    pub node: NodeRef,
    pub timing: WindowTiming,
    pub stop_polling: bool,
    pub created_by: Option<UserId>,
}

/// What an edit may change. The node and the creator stay.
#[derive(Clone, Debug, PartialEq)]
pub struct MaintenanceWindowUpdate {
    pub name: String,
    pub reason: String,
    pub timing: WindowTiming,
    pub adjustment: Option<MaintenanceAdjustment>,
    pub stop_polling: bool,
}

#[derive(FromRow)]
struct WindowRow {
    id: Uuid,
    name: String,
    reason: String,
    probe_id: Option<Uuid>,
    group_id: Option<Uuid>,
    device_id: Option<Uuid>,
    sensor_id: Option<Uuid>,
    timing: Json<WindowTiming>,
    adjustment: Option<Json<MaintenanceAdjustment>>,
    stop_polling: bool,
    created_by: Option<Uuid>,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl TryFrom<WindowRow> for MaintenanceWindow {
    type Error = Error;
    fn try_from(r: WindowRow) -> Result<Self> {
        let node = match (r.probe_id, r.group_id, r.device_id, r.sensor_id) {
            (Some(p), None, None, None) => NodeRef::Probe(ProbeId(p)),
            (None, Some(g), None, None) => NodeRef::Group(GroupId(g)),
            (None, None, Some(d), None) => NodeRef::Device(DeviceId(d)),
            (None, None, None, Some(s)) => NodeRef::Sensor(SensorId(s)),
            _ => return Err(Error::decode("maintenance window node", r.id)),
        };
        Ok(MaintenanceWindow {
            id: MaintenanceWindowId(r.id),
            name: r.name,
            reason: r.reason,
            node,
            timing: r.timing.0,
            adjustment: r.adjustment.map(|j| j.0),
            stop_polling: r.stop_polling,
            created_by: r.created_by.map(UserId),
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        })
    }
}

const WINDOW_COLS: &str = "id, name, reason, probe_id, group_id, device_id, sensor_id, timing, \
     adjustment, stop_polling, created_by, created_at, updated_at, version";

fn node_columns(node: NodeRef) -> [Option<Uuid>; 4] {
    match node {
        NodeRef::Probe(p) => [Some(p.0), None, None, None],
        NodeRef::Group(g) => [None, Some(g.0), None, None],
        NodeRef::Device(d) => [None, None, Some(d.0), None],
        NodeRef::Sensor(s) => [None, None, None, Some(s.0)],
    }
}

pub struct MaintenanceWindows<'a> {
    pool: &'a PgPool,
}

impl<'a> MaintenanceWindows<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        MaintenanceWindows { pool }
    }

    pub async fn create(&self, w: &NewMaintenanceWindow) -> Result<MaintenanceWindow> {
        let [p, g, d, s] = node_columns(w.node);
        sqlx::query_as::<_, WindowRow>(&format!(
            "INSERT INTO maintenance_windows (id, name, reason, probe_id, group_id, device_id,
                 sensor_id, timing, stop_polling, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {WINDOW_COLS}"
        ))
        .bind(w.id.0)
        .bind(&w.name)
        .bind(&w.reason)
        .bind(p)
        .bind(g)
        .bind(d)
        .bind(s)
        .bind(Json(&w.timing))
        .bind(w.stop_polling)
        .bind(w.created_by.map(|u| u.0))
        .fetch_one(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| on_foreign_key(e, || "the node does not exist".into()))?
        .try_into()
    }

    pub async fn get(&self, id: MaintenanceWindowId) -> Result<MaintenanceWindow> {
        sqlx::query_as::<_, WindowRow>(&format!(
            "SELECT {WINDOW_COLS} FROM maintenance_windows WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| Error::not_found("maintenance window", id))?
        .try_into()
    }

    /// Every window, by name.
    pub async fn list(&self) -> Result<Vec<MaintenanceWindow>> {
        sqlx::query_as::<_, WindowRow>(&format!(
            "SELECT {WINDOW_COLS} FROM maintenance_windows ORDER BY lower(name), id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(MaintenanceWindow::try_from)
        .collect()
    }

    pub async fn update(
        &self,
        id: MaintenanceWindowId,
        expected_version: i64,
        u: &MaintenanceWindowUpdate,
    ) -> Result<MaintenanceWindow> {
        let row = sqlx::query_as::<_, WindowRow>(&format!(
            "UPDATE maintenance_windows
             SET name = $3, reason = $4, timing = $5, adjustment = $6, stop_polling = $7,
                 version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {WINDOW_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(&u.reason)
        .bind(Json(&u.timing))
        .bind(u.adjustment.as_ref().map(Json))
        .bind(u.stop_polling)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => r.try_into(),
            None => {
                self.get(id).await?;
                Err(Error::VersionConflict {
                    entity: "maintenance window",
                    id: id.to_string(),
                    expected: expected_version,
                })
            }
        }
    }

    pub async fn delete(&self, id: MaintenanceWindowId) -> Result<()> {
        let n = sqlx::query("DELETE FROM maintenance_windows WHERE id = $1")
            .bind(id.0)
            .execute(self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(Error::not_found("maintenance window", id));
        }
        Ok(())
    }
}
