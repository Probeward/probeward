//! Runtime state that must survive restarts: the engine snapshot, and per-sensor status rows
//! that let the UI's tree view be served from SQL without asking the engine.

use crate::convert::{freshness_from_str, freshness_str, health_from_str, health_str};
use crate::error::{Error, Result};
use probeward_model::{
    ChannelValue, DeviceId, Freshness, Health, IncidentId, MaintenanceWindowId, ScheduleId,
    SensorId, Timestamp,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The engine's serialised state.
#[derive(Clone, PartialEq, Eq)]
pub struct EngineSnapshot {
    /// Increases by one on every save.
    pub revision: i64,
    /// The configuration revision the engine was running when it saved.
    pub config_revision: i64,
    /// The engine's own serialisation format version.
    pub format_version: i32,
    pub saved_at: Timestamp,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for EngineSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSnapshot")
            .field("revision", &self.revision)
            .field("config_revision", &self.config_revision)
            .field("format_version", &self.format_version)
            .field("saved_at", &self.saved_at)
            .field("bytes", &self.data.len())
            .finish()
    }
}

pub struct EngineSnapshots<'a> {
    pool: &'a PgPool,
}

impl<'a> EngineSnapshots<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        EngineSnapshots { pool }
    }

    /// Save a snapshot, replacing the previous one, and return its revision.
    ///
    /// With `expected_revision`, the save only happens if the stored revision is still that one
    /// (`None` inside means "no snapshot yet"); otherwise it is a `Conflict`. This keeps a
    /// second process from silently overwriting the state of the first.
    pub async fn save(
        &self,
        data: &[u8],
        format_version: i32,
        config_revision: i64,
        saved_at: Timestamp,
        expected_revision: Option<Option<i64>>,
    ) -> Result<i64> {
        let mut tx = self.pool.begin().await?;
        let current: Option<i64> =
            sqlx::query_scalar("SELECT revision FROM engine_snapshot FOR UPDATE")
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(expected) = expected_revision
            && expected != current
        {
            return Err(Error::Conflict(format!(
                "engine snapshot is at revision {current:?}, expected {expected:?}"
            )));
        }
        let revision = current.unwrap_or(0) + 1;
        sqlx::query(
            "INSERT INTO engine_snapshot (singleton, revision, config_revision, format_version, saved_at, data)
             VALUES (true, $1, $2, $3, $4, $5)
             ON CONFLICT (singleton) DO UPDATE
               SET revision = $1, config_revision = $2, format_version = $3, saved_at = $4, data = $5",
        )
        .bind(revision)
        .bind(config_revision)
        .bind(format_version)
        .bind(saved_at)
        .bind(data)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(revision)
    }

    pub async fn load(&self) -> Result<Option<EngineSnapshot>> {
        let row: Option<(i64, i64, i32, Timestamp, Vec<u8>)> = sqlx::query_as(
            "SELECT revision, config_revision, format_version, saved_at, data FROM engine_snapshot",
        )
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(
            |(revision, config_revision, format_version, saved_at, data)| EngineSnapshot {
                revision,
                config_revision,
                format_version,
                saved_at,
                data,
            },
        ))
    }
}

/// What the tree view shows for one sensor.
#[derive(Clone, Debug, PartialEq)]
pub struct SensorStatus {
    pub sensor_id: SensorId,
    /// `None` until the first successful poll.
    pub health: Option<Health>,
    pub freshness: Freshness,
    pub freshness_reason: Option<String>,
    pub acknowledged: bool,
    pub paused: bool,
    pub suppressed: bool,
    pub simulated: bool,
    pub last_values: Vec<ChannelValue>,
    pub last_good_at: Option<Timestamp>,
    pub last_poll_at: Option<Timestamp>,
    pub consecutive_failures: u32,
    pub message: Option<String>,
    pub open_incident_id: Option<IncidentId>,
    pub missed_intervals: u64,
    pub updated_at: Timestamp,
    /// In a maintenance window: which one, and until when.
    pub maintenance: Option<StatusMaintenance>,
    /// Outside its monitoring schedule: which one, and when it opens.
    pub outside_schedule: Option<StatusOutsideSchedule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusMaintenance {
    pub window: MaintenanceWindowId,
    pub name: String,
    pub until: Timestamp,
    pub stop_polling: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusOutsideSchedule {
    pub schedule: ScheduleId,
    pub name: String,
    pub until: Option<Timestamp>,
}

impl SensorStatus {
    /// A never-sampled sensor.
    pub fn unknown(sensor_id: SensorId, reason: impl Into<String>, at: Timestamp) -> Self {
        SensorStatus {
            sensor_id,
            health: None,
            freshness: Freshness::Unknown,
            freshness_reason: Some(reason.into()),
            acknowledged: false,
            paused: false,
            suppressed: false,
            simulated: false,
            last_values: Vec::new(),
            last_good_at: None,
            last_poll_at: None,
            consecutive_failures: 0,
            message: None,
            open_incident_id: None,
            missed_intervals: 0,
            updated_at: at,
            maintenance: None,
            outside_schedule: None,
        }
    }
}

#[derive(FromRow)]
struct StatusRow {
    sensor_id: Uuid,
    health: Option<String>,
    freshness: String,
    freshness_reason: Option<String>,
    acknowledged: bool,
    paused: bool,
    suppressed: bool,
    simulated: bool,
    last_values: Option<Json<Vec<ChannelValue>>>,
    last_good_at: Option<Timestamp>,
    last_poll_at: Option<Timestamp>,
    consecutive_failures: i32,
    message: Option<String>,
    open_incident_id: Option<Uuid>,
    missed_intervals: i64,
    updated_at: Timestamp,
    maintenance: Option<Json<StatusMaintenance>>,
    outside_schedule: Option<Json<StatusOutsideSchedule>>,
}

impl TryFrom<StatusRow> for SensorStatus {
    type Error = Error;
    fn try_from(r: StatusRow) -> Result<Self> {
        Ok(SensorStatus {
            sensor_id: SensorId(r.sensor_id),
            health: r.health.as_deref().map(health_from_str).transpose()?,
            freshness: freshness_from_str(&r.freshness)?,
            freshness_reason: r.freshness_reason,
            acknowledged: r.acknowledged,
            paused: r.paused,
            suppressed: r.suppressed,
            simulated: r.simulated,
            last_values: r.last_values.map(|j| j.0).unwrap_or_default(),
            last_good_at: r.last_good_at,
            last_poll_at: r.last_poll_at,
            consecutive_failures: r.consecutive_failures.max(0) as u32,
            message: r.message,
            open_incident_id: r.open_incident_id.map(IncidentId),
            missed_intervals: r.missed_intervals.max(0) as u64,
            updated_at: r.updated_at,
            maintenance: r.maintenance.map(|j| j.0),
            outside_schedule: r.outside_schedule.map(|j| j.0),
        })
    }
}

const STATUS_COLS: &str = "sensor_id, health, freshness, freshness_reason, acknowledged, paused, \
     suppressed, simulated, last_values, last_good_at, last_poll_at, consecutive_failures, \
     message, open_incident_id, missed_intervals, updated_at, maintenance, outside_schedule";

pub struct SensorStatuses<'a> {
    pool: &'a PgPool,
}

impl<'a> SensorStatuses<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        SensorStatuses { pool }
    }

    /// Insert or replace status rows in one statement. Rows for sensors that no longer exist
    /// are skipped; the number written is returned.
    pub async fn upsert(&self, rows: &[SensorStatus]) -> Result<u64> {
        if rows.is_empty() {
            return Ok(0);
        }
        let n = rows.len();
        let mut id = Vec::with_capacity(n);
        let mut health = Vec::with_capacity(n);
        let mut freshness = Vec::with_capacity(n);
        let mut reason = Vec::with_capacity(n);
        let mut ack = Vec::with_capacity(n);
        let mut paused = Vec::with_capacity(n);
        let mut suppressed = Vec::with_capacity(n);
        let mut simulated = Vec::with_capacity(n);
        let mut values = Vec::with_capacity(n);
        let mut last_good = Vec::with_capacity(n);
        let mut last_poll = Vec::with_capacity(n);
        let mut failures = Vec::with_capacity(n);
        let mut message = Vec::with_capacity(n);
        let mut incident = Vec::with_capacity(n);
        let mut missed = Vec::with_capacity(n);
        let mut updated = Vec::with_capacity(n);
        let mut maintenance = Vec::with_capacity(n);
        let mut outside = Vec::with_capacity(n);
        for r in rows {
            id.push(r.sensor_id.0);
            health.push(r.health.map(health_str));
            freshness.push(freshness_str(r.freshness));
            reason.push(r.freshness_reason.as_deref());
            ack.push(r.acknowledged);
            paused.push(r.paused);
            suppressed.push(r.suppressed);
            simulated.push(r.simulated);
            values.push(
                serde_json::to_value(&r.last_values)
                    .map_err(|e| Error::Invalid(format!("cannot encode channel values: {e}")))?,
            );
            last_good.push(r.last_good_at);
            last_poll.push(r.last_poll_at);
            failures.push(i32::try_from(r.consecutive_failures).unwrap_or(i32::MAX));
            message.push(r.message.as_deref());
            incident.push(r.open_incident_id.map(|i| i.0));
            missed.push(i64::try_from(r.missed_intervals).unwrap_or(i64::MAX));
            updated.push(r.updated_at);
            maintenance.push(r.maintenance.as_ref().map(Json));
            outside.push(r.outside_schedule.as_ref().map(Json));
        }
        let written = sqlx::query(
            "INSERT INTO sensor_status AS st (sensor_id, health, freshness, freshness_reason,
                 acknowledged, paused, suppressed, simulated, last_values, last_good_at,
                 last_poll_at, consecutive_failures, message, open_incident_id, missed_intervals,
                 updated_at, maintenance, outside_schedule)
             SELECT u.* FROM UNNEST($1::uuid[], $2::text[], $3::text[], $4::text[], $5::bool[],
                                    $6::bool[], $7::bool[], $8::bool[], $9::jsonb[],
                                    $10::timestamptz[], $11::timestamptz[], $12::int4[], $13::text[],
                                    $14::uuid[], $15::int8[], $16::timestamptz[], $17::jsonb[],
                                    $18::jsonb[])
                  AS u(sensor_id, health, freshness, freshness_reason, acknowledged, paused,
                       suppressed, simulated, last_values, last_good_at, last_poll_at,
                       consecutive_failures, message, open_incident_id, missed_intervals,
                       updated_at, maintenance, outside_schedule)
             WHERE EXISTS (SELECT 1 FROM sensors s WHERE s.id = u.sensor_id)
             ON CONFLICT (sensor_id) DO UPDATE SET
                 health = excluded.health, freshness = excluded.freshness,
                 freshness_reason = excluded.freshness_reason, acknowledged = excluded.acknowledged,
                 paused = excluded.paused, suppressed = excluded.suppressed,
                 simulated = excluded.simulated, last_values = excluded.last_values,
                 last_good_at = excluded.last_good_at, last_poll_at = excluded.last_poll_at,
                 consecutive_failures = excluded.consecutive_failures, message = excluded.message,
                 open_incident_id = excluded.open_incident_id,
                 missed_intervals = excluded.missed_intervals, updated_at = excluded.updated_at,
                 maintenance = excluded.maintenance, outside_schedule = excluded.outside_schedule",
        )
        .bind(&id)
        .bind(&health)
        .bind(&freshness)
        .bind(&reason)
        .bind(&ack)
        .bind(&paused)
        .bind(&suppressed)
        .bind(&simulated)
        .bind(&values)
        .bind(&last_good)
        .bind(&last_poll)
        .bind(&failures)
        .bind(&message)
        .bind(&incident)
        .bind(&missed)
        .bind(&updated)
        .bind(&maintenance)
        .bind(&outside)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(written)
    }

    pub async fn get(&self, sensor: SensorId) -> Result<Option<SensorStatus>> {
        sqlx::query_as::<_, StatusRow>(&format!(
            "SELECT {STATUS_COLS} FROM sensor_status WHERE sensor_id = $1"
        ))
        .bind(sensor.0)
        .fetch_optional(self.pool)
        .await?
        .map(SensorStatus::try_from)
        .transpose()
    }

    pub async fn for_device(&self, device: DeviceId) -> Result<Vec<SensorStatus>> {
        sqlx::query_as::<_, StatusRow>(&format!(
            "SELECT {} FROM sensor_status st JOIN sensors s ON s.id = st.sensor_id
             WHERE s.device_id = $1 ORDER BY s.position, s.name, s.id",
            STATUS_COLS
                .split(", ")
                .map(|c| format!("st.{c}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .bind(device.0)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(SensorStatus::try_from)
        .collect()
    }

    /// Every status row, for the tree view.
    pub async fn all(&self) -> Result<Vec<SensorStatus>> {
        sqlx::query_as::<_, StatusRow>(&format!(
            "SELECT {STATUS_COLS} FROM sensor_status ORDER BY sensor_id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(SensorStatus::try_from)
        .collect()
    }
}

/// The opaque state each sensor hands back to itself between polls (counter baselines, the
/// SSH host key learnt on first use). The runtime keeps it in memory and writes it behind.
pub struct SensorPollStates<'a> {
    pool: &'a PgPool,
}

impl<'a> SensorPollStates<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        SensorPollStates { pool }
    }

    /// Every stored state, for the runtime to load when it starts.
    pub async fn all(&self) -> Result<Vec<(SensorId, serde_json::Value)>> {
        let rows: Vec<(Uuid, Json<serde_json::Value>)> =
            sqlx::query_as("SELECT sensor_id, state FROM sensor_poll_state")
                .fetch_all(self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(id, state)| (SensorId(id), state.0))
            .collect())
    }

    pub async fn get(&self, sensor: SensorId) -> Result<Option<serde_json::Value>> {
        let row: Option<Json<serde_json::Value>> =
            sqlx::query_scalar("SELECT state FROM sensor_poll_state WHERE sensor_id = $1")
                .bind(sensor.0)
                .fetch_optional(self.pool)
                .await?;
        Ok(row.map(|j| j.0))
    }

    /// Write states in one transaction. `None` removes a sensor's state. Rows for sensors that
    /// no longer exist are skipped. Returns the number of rows written or removed.
    pub async fn put(
        &self,
        rows: &[(SensorId, Option<serde_json::Value>)],
        at: Timestamp,
    ) -> Result<u64> {
        let clear: Vec<Uuid> = rows
            .iter()
            .filter(|(_, s)| s.is_none())
            .map(|(id, _)| id.0)
            .collect();
        let (ids, states): (Vec<Uuid>, Vec<&serde_json::Value>) = rows
            .iter()
            .filter_map(|(id, s)| s.as_ref().map(|s| (id.0, s)))
            .unzip();
        let mut tx = self.pool.begin().await?;
        let mut n = 0;
        if !clear.is_empty() {
            n += sqlx::query("DELETE FROM sensor_poll_state WHERE sensor_id = ANY($1)")
                .bind(&clear)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
        if !ids.is_empty() {
            n += sqlx::query(
                "INSERT INTO sensor_poll_state (sensor_id, state, updated_at)
                 SELECT u.id, u.state, $3 FROM UNNEST($1::uuid[], $2::jsonb[]) AS u(id, state)
                 WHERE EXISTS (SELECT 1 FROM sensors s WHERE s.id = u.id)
                 ON CONFLICT (sensor_id) DO UPDATE
                   SET state = excluded.state, updated_at = excluded.updated_at",
            )
            .bind(&ids)
            .bind(&states)
            .bind(at)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
        tx.commit().await?;
        Ok(n)
    }

    /// Forget one sensor's state. True if there was any.
    pub async fn clear(&self, sensor: SensorId) -> Result<bool> {
        let n = sqlx::query("DELETE FROM sensor_poll_state WHERE sensor_id = $1")
            .bind(sensor.0)
            .execute(self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }
}
