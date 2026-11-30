//! The messages receiver sensors matched: see migration 0011. Display and audit material for
//! the sensor's page; nothing here feeds alerting.

use crate::convert::{health_from_str, health_str};
use crate::error::Result;
use probeward_model::{MAX_EVENTS_PER_SENSOR, SensorEvent, SensorId, Timestamp};
use sqlx::PgPool;

pub struct SensorEvents<'a> {
    pool: &'a PgPool,
}

/// A stored event, with the position the list pages by.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredEvent {
    pub id: i64,
    pub event: SensorEvent,
}

type Row = (
    i64,
    String,
    Timestamp,
    Option<String>,
    String,
    serde_json::Value,
);

impl<'a> SensorEvents<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        SensorEvents { pool }
    }

    /// Store events of a sensor. An event whose key is already stored is left as it is. A sensor
    /// keeps at most [`MAX_EVENTS_PER_SENSOR`] events, the newest by the time they were
    /// received. A sensor that no longer exists is ignored. Returns how many were new.
    pub async fn record(&self, sensor: SensorId, events: &[SensorEvent]) -> Result<u64> {
        if events.is_empty() {
            return Ok(0);
        }
        let keys: Vec<&str> = events.iter().map(|e| e.key.as_str()).collect();
        let times: Vec<Timestamp> = events.iter().map(|e| e.at).collect();
        let levels: Vec<Option<&str>> = events.iter().map(|e| e.level.map(health_str)).collect();
        let summaries: Vec<&str> = events.iter().map(|e| e.summary.as_str()).collect();
        let details: Vec<&serde_json::Value> = events.iter().map(|e| &e.detail).collect();
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO sensor_events (sensor_id, event_key, occurred_at, level, summary, detail)
             SELECT s.id, d.k, d.t, d.l, d.s, d.d
             FROM sensors s,
                  unnest($2::text[], $3::timestamptz[], $4::text[], $5::text[], $6::jsonb[])
                    AS d(k, t, l, s, d)
             WHERE s.id = $1
             ON CONFLICT (sensor_id, event_key) DO NOTHING",
        )
        .bind(sensor.0)
        .bind(&keys)
        .bind(&times)
        .bind(&levels)
        .bind(&summaries)
        .bind(&details)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted > 0 {
            sqlx::query(
                "DELETE FROM sensor_events e USING (
                     SELECT id, row_number() OVER (ORDER BY occurred_at DESC, id DESC) AS r
                     FROM sensor_events WHERE sensor_id = $1
                 ) ranked
                 WHERE e.id = ranked.id AND ranked.r > $2",
            )
            .bind(sensor.0)
            .bind(MAX_EVENTS_PER_SENSOR as i64)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(inserted)
    }

    /// The newest events of a sensor first, up to `limit`, starting after the event `before`
    /// (an id from an earlier page).
    pub async fn latest(
        &self,
        sensor: SensorId,
        limit: u32,
        before: Option<i64>,
    ) -> Result<Vec<StoredEvent>> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, event_key, occurred_at, level, summary, detail
             FROM sensor_events
             WHERE sensor_id = $1 AND ($2::bigint IS NULL OR id < $2)
             ORDER BY occurred_at DESC, id DESC
             LIMIT $3",
        )
        .bind(sensor.0)
        .bind(before)
        .bind(i64::from(limit))
        .fetch_all(self.pool)
        .await?;
        rows.into_iter().map(stored).collect()
    }

    /// How many events a sensor has stored.
    pub async fn count(&self, sensor: SensorId) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM sensor_events WHERE sensor_id = $1")
                .bind(sensor.0)
                .fetch_one(self.pool)
                .await?,
        )
    }

    /// Delete the events received before `cutoff`; returns how many went.
    pub async fn prune_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM sensor_events WHERE occurred_at < $1")
                .bind(cutoff)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }
}

fn stored((id, key, at, level, summary, detail): Row) -> Result<StoredEvent> {
    let level = level.as_deref().map(health_from_str).transpose()?;
    Ok(StoredEvent {
        id,
        event: SensorEvent {
            key,
            at,
            level,
            summary,
            detail,
        },
    })
}
