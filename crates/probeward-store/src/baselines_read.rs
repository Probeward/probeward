//! Read access to the learnt usual range of a channel (`channel_baselines`, migration 0014) for
//! the API. The job that computes and writes the rows lives elsewhere.

use crate::error::{Error, Result};
use probeward_model::{BaselineMode, SensorId, Timestamp};
use sqlx::{FromRow, PgPool};

/// The stored profile of one channel: one value per 5-minute slot of the UTC week, or nothing
/// while the channel is still learning.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredBaseline {
    pub mode: BaselineMode,
    pub learned_days: u32,
    pub computed_at: Timestamp,
    pub lower: Vec<f32>,
    pub usual: Vec<f32>,
    pub upper: Vec<f32>,
}

#[derive(FromRow)]
struct Row {
    mode: String,
    learned_days: i32,
    computed_at: Timestamp,
    lower: Vec<f32>,
    usual: Vec<f32>,
    upper: Vec<f32>,
}

pub struct BaselinesRead<'a> {
    pool: &'a PgPool,
}

impl<'a> BaselinesRead<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        BaselinesRead { pool }
    }

    /// The profile of a channel, or `None` when it has not been computed (not watched, or not
    /// yet reached by the job).
    pub async fn get(&self, sensor: SensorId, channel: &str) -> Result<Option<StoredBaseline>> {
        let row = sqlx::query_as::<_, Row>(
            "SELECT mode, learned_days, computed_at, lower, usual, upper
             FROM channel_baselines WHERE sensor_id = $1 AND channel_key = $2",
        )
        .bind(sensor.0)
        .bind(channel)
        .fetch_optional(self.pool)
        .await?;
        let Some(r) = row else { return Ok(None) };
        let mode = match r.mode.as_str() {
            "weekly" => BaselineMode::Weekly,
            "daily" => BaselineMode::Daily,
            "learning" => BaselineMode::Learning,
            _ => return Err(Error::decode("channel baseline", sensor.0)),
        };
        Ok(Some(StoredBaseline {
            mode,
            learned_days: u32::try_from(r.learned_days).unwrap_or(0),
            computed_at: r.computed_at,
            lower: r.lower,
            usual: r.usual,
            upper: r.upper,
        }))
    }
}
