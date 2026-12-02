//! The learnt usual range of watched channels: reading the history it is learnt from and storing
//! the result in `channel_baselines` (migration 0014). See `docs/anomaly-detection.md` and the
//! "Anomaly baselines" part of `docs/storage.md`.

pub mod compute;

use crate::error::{Error, Result};
use crate::metrics::PgMetricsStore;
use crate::metrics::rollup::{Level, RollupStore, SeriesQuery};
use compute::{BUCKET_SECS, Baseline, Bucket, bucket_start, window_start};
use probeward_model::{BandState, BaselineMode, ChannelKey, SLOTS_PER_WEEK, SensorId, Timestamp};
use sqlx::{FromRow, PgPool};
use std::collections::HashMap;
use uuid::Uuid;

/// The 5-minute buckets of one channel that learning may use at `now`: the last eight weeks
/// up to the last complete bucket, with the poll counts of each bucket. Buckets the sensor had
/// no known value of are included without a mean, so the caller sees the whole history.
///
/// Reads through the same code as the graphs, so a bucket not yet folded into the rollups is
/// filled from raw scans and a change of channel set never relabels anything.
pub async fn load_buckets(
    metrics: &PgMetricsStore,
    sensor: SensorId,
    channel: &ChannelKey,
    now: Timestamp,
) -> Result<Vec<Bucket>> {
    let from = window_start(now);
    let to = bucket_start(now);
    if to <= from {
        return Ok(Vec::new());
    }
    let keys = [channel.clone()];
    // One point per 5-minute bucket: exactly the number of buckets in the range.
    let max_points = u32::try_from((to - from).num_seconds() / BUCKET_SECS).unwrap_or(u32::MAX);
    let series = metrics
        .series(&SeriesQuery {
            sensor,
            from,
            to,
            max_points,
            level: Some(Level::Min5),
            channels: Some(&keys),
        })
        .await?;
    let means: HashMap<Timestamp, f64> = series
        .channels
        .iter()
        .filter(|c| &c.key == channel)
        .flat_map(|c| c.points.iter())
        .filter(|p| p.count > 0)
        .map(|p| (p.bucket_start, p.avg))
        .collect();
    Ok(series
        .buckets
        .iter()
        .map(|b| Bucket {
            start: b.bucket_start,
            mean: means.get(&b.bucket_start).copied(),
            polls: b.polls,
            failed: b.failed,
            down: b.down,
        })
        .collect())
}

/// A stored baseline with its bookkeeping.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredBaseline {
    pub baseline: Baseline,
    pub computed_at: Timestamp,
}

/// What the job needs to decide whether a row is due, without the arrays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineMark {
    pub sensor: SensorId,
    pub channel: ChannelKey,
    pub computed_at: Timestamp,
}

/// When a sensor was last edited and when its operator asked to learn afresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorMark {
    pub updated_at: Timestamp,
    pub rebaseline_at: Option<Timestamp>,
}

/// One stored row at one slot of the week, as the runtime hands it to the engine.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotBand {
    pub sensor: SensorId,
    pub channel: ChannelKey,
    pub state: BandState,
}

fn mode_str(m: BaselineMode) -> &'static str {
    match m {
        BaselineMode::Weekly => "weekly",
        BaselineMode::Daily => "daily",
        BaselineMode::Learning => "learning",
    }
}

fn parse_mode(s: &str) -> Result<BaselineMode> {
    match s {
        "weekly" => Ok(BaselineMode::Weekly),
        "daily" => Ok(BaselineMode::Daily),
        "learning" => Ok(BaselineMode::Learning),
        other => Err(Error::Invalid(format!("unknown baseline mode {other:?}"))),
    }
}

#[derive(FromRow)]
struct FullRow {
    mode: String,
    learned_days: i32,
    computed_at: Timestamp,
    lower: Vec<f32>,
    usual: Vec<f32>,
    upper: Vec<f32>,
}

#[derive(FromRow)]
struct SlotRow {
    sensor_id: Uuid,
    channel_key: String,
    mode: String,
    learned_days: i32,
    lower: Option<f32>,
    usual: Option<f32>,
    upper: Option<f32>,
}

pub struct ChannelBaselines<'a> {
    pool: &'a PgPool,
}

impl<'a> ChannelBaselines<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        ChannelBaselines { pool }
    }

    /// Store the baseline of a channel, replacing the one before. A sensor that no longer
    /// exists is ignored.
    pub async fn put(
        &self,
        sensor: SensorId,
        channel: &ChannelKey,
        baseline: &Baseline,
        computed_at: Timestamp,
    ) -> Result<()> {
        let learning = baseline.mode == BaselineMode::Learning;
        if !learning
            && [&baseline.lower, &baseline.usual, &baseline.upper]
                .iter()
                .any(|a| a.len() != SLOTS_PER_WEEK)
        {
            return Err(Error::Invalid(format!(
                "a baseline holds {SLOTS_PER_WEEK} values per array"
            )));
        }
        sqlx::query(
            "INSERT INTO channel_baselines
                 (sensor_id, channel_key, mode, learned_days, computed_at, lower, usual, upper)
             SELECT s.id, $2, $3, $4, $5, $6, $7, $8 FROM sensors s WHERE s.id = $1
             ON CONFLICT (sensor_id, channel_key) DO UPDATE SET
                 mode = EXCLUDED.mode, learned_days = EXCLUDED.learned_days,
                 computed_at = EXCLUDED.computed_at, lower = EXCLUDED.lower,
                 usual = EXCLUDED.usual, upper = EXCLUDED.upper",
        )
        .bind(sensor.0)
        .bind(channel.as_str())
        .bind(mode_str(baseline.mode))
        .bind(i32::try_from(baseline.learned_days).unwrap_or(i32::MAX))
        .bind(computed_at)
        .bind(&baseline.lower)
        .bind(&baseline.usual)
        .bind(&baseline.upper)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// The whole baseline of one channel, for the band over a range.
    pub async fn get(
        &self,
        sensor: SensorId,
        channel: &ChannelKey,
    ) -> Result<Option<StoredBaseline>> {
        let row: Option<FullRow> = sqlx::query_as(
            "SELECT mode, learned_days, computed_at, lower, usual, upper
             FROM channel_baselines WHERE sensor_id = $1 AND channel_key = $2",
        )
        .bind(sensor.0)
        .bind(channel.as_str())
        .fetch_optional(self.pool)
        .await?;
        row.map(|r| {
            Ok(StoredBaseline {
                baseline: Baseline {
                    mode: parse_mode(&r.mode)?,
                    learned_days: u32::try_from(r.learned_days).unwrap_or(0),
                    lower: r.lower,
                    usual: r.usual,
                    upper: r.upper,
                },
                computed_at: r.computed_at,
            })
        })
        .transpose()
    }

    /// Which channels have a row and when it was computed.
    pub async fn marks(&self) -> Result<Vec<BaselineMark>> {
        let rows: Vec<(Uuid, String, Timestamp)> =
            sqlx::query_as("SELECT sensor_id, channel_key, computed_at FROM channel_baselines")
                .fetch_all(self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(s, c, computed_at)| BaselineMark {
                sensor: SensorId(s),
                channel: ChannelKey(c),
                computed_at,
            })
            .collect())
    }

    /// Delete every row whose channel is not in `watched`. Returns how many went.
    pub async fn retain_only(&self, watched: &[(SensorId, ChannelKey)]) -> Result<u64> {
        let sensors: Vec<Uuid> = watched.iter().map(|(s, _)| s.0).collect();
        let channels: Vec<&str> = watched.iter().map(|(_, c)| c.as_str()).collect();
        let done = sqlx::query(
            "DELETE FROM channel_baselines b
             WHERE NOT EXISTS (
                 SELECT 1 FROM unnest($1::uuid[], $2::text[]) AS w(s, c)
                 WHERE w.s = b.sensor_id AND w.c = b.channel_key)",
        )
        .bind(&sensors)
        .bind(&channels)
        .execute(self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    /// Delete the row of one channel.
    pub async fn delete(&self, sensor: SensorId, channel: &ChannelKey) -> Result<bool> {
        let done =
            sqlx::query("DELETE FROM channel_baselines WHERE sensor_id = $1 AND channel_key = $2")
                .bind(sensor.0)
                .bind(channel.as_str())
                .execute(self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The band of every row at one slot of the UTC week (0 is Monday 00:00 UTC). A learning
    /// row gives [`BandState::Learning`]. Only the three values at the slot leave the database,
    /// not the arrays.
    pub async fn at_slot(&self, slot: usize) -> Result<Vec<SlotBand>> {
        if slot >= SLOTS_PER_WEEK {
            return Err(Error::Invalid(format!("slot {slot} is outside the week")));
        }
        // SQL arrays count from one.
        let index = i32::try_from(slot + 1).unwrap_or(1);
        let rows: Vec<SlotRow> = sqlx::query_as(
            "SELECT sensor_id, channel_key, mode, learned_days,
                    lower[$1] AS lower, usual[$1] AS usual, upper[$1] AS upper
             FROM channel_baselines",
        )
        .bind(index)
        .fetch_all(self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                let mode = parse_mode(&r.mode)?;
                let state = match (mode, r.lower, r.usual, r.upper) {
                    (BaselineMode::Learning, ..)
                    | (_, None, _, _)
                    | (_, _, None, _)
                    | (_, _, _, None) => BandState::Learning {
                        learned_days: u16::try_from(r.learned_days).unwrap_or(u16::MAX),
                    },
                    (mode, Some(lower), Some(usual), Some(upper)) => BandState::Band {
                        mode,
                        lower: f64::from(lower),
                        usual: f64::from(usual),
                        upper: f64::from(upper),
                    },
                };
                Ok(SlotBand {
                    sensor: SensorId(r.sensor_id),
                    channel: ChannelKey(r.channel_key),
                    state,
                })
            })
            .collect()
    }

    /// When each of these sensors was last edited and its re-baseline moment. Sensors that no
    /// longer exist are missing from the answer.
    pub async fn sensor_marks(
        &self,
        sensors: &[SensorId],
    ) -> Result<HashMap<SensorId, SensorMark>> {
        let ids: Vec<Uuid> = sensors.iter().map(|s| s.0).collect();
        let rows: Vec<(Uuid, Timestamp, Option<Timestamp>)> = sqlx::query_as(
            "SELECT id, updated_at, anomaly_rebaseline_at FROM sensors WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, updated_at, rebaseline_at)| {
                (
                    SensorId(id),
                    SensorMark {
                        updated_at,
                        rebaseline_at,
                    },
                )
            })
            .collect())
    }
}
