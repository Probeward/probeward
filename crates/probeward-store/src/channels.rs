//! The latest known name and unit of the channels a sensor reports without a template: see
//! migration 0007. Display only; the channel key stays the identity of the stored history.

use crate::error::Result;
use probeward_model::{ChannelDescriptor, ChannelKey, MAX_DESCRIPTORS, SensorId, Timestamp};
use sqlx::PgPool;
use std::collections::BTreeMap;
use uuid::Uuid;

pub struct SensorChannels<'a> {
    pool: &'a PgPool,
}

impl<'a> SensorChannels<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        SensorChannels { pool }
    }

    /// Record descriptors seen by the poll that started at `observed_at`. A descriptor replaces
    /// the stored one only if that one was seen at the same time or earlier, so the latest
    /// poll wins however late an older one arrives. A sensor keeps at most
    /// [`MAX_DESCRIPTORS`] descriptors, the most recently seen. A sensor that no longer exists
    /// is ignored.
    pub async fn record(
        &self,
        sensor: SensorId,
        descriptors: &[ChannelDescriptor],
        observed_at: Timestamp,
    ) -> Result<()> {
        if descriptors.is_empty() {
            return Ok(());
        }
        let keys: Vec<&str> = descriptors.iter().map(|d| d.key.as_str()).collect();
        let names: Vec<&str> = descriptors.iter().map(|d| d.name.as_str()).collect();
        let units: Vec<&str> = descriptors.iter().map(|d| d.unit.as_str()).collect();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO sensor_channels (sensor_id, channel_key, name, unit, observed_at)
             SELECT s.id, d.k, d.n, d.u, $5
             FROM sensors s, unnest($2::text[], $3::text[], $4::text[]) AS d(k, n, u)
             WHERE s.id = $1
             ON CONFLICT (sensor_id, channel_key) DO UPDATE
               SET name = EXCLUDED.name, unit = EXCLUDED.unit, observed_at = EXCLUDED.observed_at
               WHERE sensor_channels.observed_at <= EXCLUDED.observed_at",
        )
        .bind(sensor.0)
        .bind(&keys)
        .bind(&names)
        .bind(&units)
        .bind(observed_at)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM sensor_channels c USING (
                 SELECT channel_key,
                        row_number() OVER (ORDER BY observed_at DESC, channel_key) AS r
                 FROM sensor_channels WHERE sensor_id = $1
             ) ranked
             WHERE c.sensor_id = $1 AND c.channel_key = ranked.channel_key AND ranked.r > $2",
        )
        .bind(sensor.0)
        .bind(MAX_DESCRIPTORS as i64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The descriptors of one sensor, by key.
    pub async fn for_sensor(&self, sensor: SensorId) -> Result<Vec<ChannelDescriptor>> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT channel_key, name, unit FROM sensor_channels
             WHERE sensor_id = $1 ORDER BY channel_key",
        )
        .bind(sensor.0)
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(descriptor).collect())
    }

    /// The descriptors of every sensor that has any, for the tree view's value summaries.
    pub async fn all(&self) -> Result<BTreeMap<SensorId, Vec<ChannelDescriptor>>> {
        let rows: Vec<(Uuid, String, String, String)> = sqlx::query_as(
            "SELECT sensor_id, channel_key, name, unit FROM sensor_channels
             ORDER BY sensor_id, channel_key",
        )
        .fetch_all(self.pool)
        .await?;
        let mut out: BTreeMap<SensorId, Vec<ChannelDescriptor>> = BTreeMap::new();
        for (sensor, key, name, unit) in rows {
            out.entry(SensorId(sensor))
                .or_default()
                .push(descriptor((key, name, unit)));
        }
        Ok(out)
    }
}

fn descriptor((key, name, unit): (String, String, String)) -> ChannelDescriptor {
    ChannelDescriptor {
        key: ChannelKey::new(key),
        name,
        unit,
        labels: Vec::new(),
    }
}
