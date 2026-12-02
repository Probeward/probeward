//! The anomaly baselines against real PostgreSQL: reading learning input through the rollups,
//! storing the result and reading one slot of every row.

use crate::{R, db, small_tree, t0};
use chrono::Duration;
use probeward_model::{
    AnomalyDirection, AnomalySettings, BandState, BaselineMode, ChannelKey, ChannelValue,
    FailureKind, Health, SLOTS_PER_WEEK, SensorId, Timestamp,
};
use probeward_store::baselines::compute::{Baseline, bucket_start, compute, slot_of};
use probeward_store::baselines::load_buckets;
use probeward_store::metrics::rollup::{RollupConfig, RollupStore};
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
use probeward_store::{NewSensor, Store};

fn settings() -> AnomalySettings {
    AnomalySettings {
        direction: AnomalyDirection::Both,
        ..AnomalySettings::default()
    }
}

fn learning(days: u32) -> Baseline {
    Baseline {
        mode: BaselineMode::Learning,
        learned_days: days,
        lower: Vec::new(),
        usual: Vec::new(),
        upper: Vec::new(),
    }
}

/// One scan every 5 minutes for `days` days before `now`, valued by `value`; the scans for
/// which `fails` is true are collection failures. The rollups are brought up to date.
async fn seed(
    store: &Store,
    sensor: SensorId,
    now: Timestamp,
    days: i64,
    value: impl Fn(Timestamp) -> f64,
    fails: impl Fn(Timestamp) -> bool,
) {
    let end = bucket_start(now);
    let mut ts = end - Duration::days(days);
    let mut scans = Vec::new();
    while ts < end {
        let failed = fails(ts);
        scans.push(Scan {
            sensor_id: sensor,
            ts: ts + Duration::seconds(30),
            outcome: if failed {
                ScanOutcome::Failed(FailureKind::Timeout)
            } else {
                ScanOutcome::Ok
            },
            health: (!failed).then_some(Health::Up),
            duration_ms: 5,
            channels: if failed {
                Vec::new()
            } else {
                vec![ChannelValue::new("in_bps", value(ts))]
            },
        });
        ts += Duration::minutes(5);
    }
    let metrics = store.metrics();
    for chunk in scans.chunks(1000) {
        metrics.insert(now, chunk).await.expect("insert");
    }
    metrics
        .run_rollups(now, RollupConfig::default(), 2000)
        .await
        .expect("rollups");
}

fn wobble(t: Timestamp) -> f64 {
    1000.0 + [-10.0, 0.0, 10.0][slot_of(t) % 3]
}

#[tokio::test]
async fn learns_from_rollups_and_stores_the_result() -> R {
    let db = db().await;
    let store = db.store().clone();
    let s = small_tree(&store).await;
    let now = t0();
    let failed_at = bucket_start(now) - Duration::days(2);
    seed(&store, s.ping, now, 10, wobble, |t| t == failed_at).await;

    let key = ChannelKey::new("in_bps");
    let metrics = store.metrics();
    let buckets = load_buckets(&metrics, s.ping, &key, now).await?;
    assert_eq!(buckets.len(), 10 * 288, "one bucket per 5 minutes");
    let failed: Vec<_> = buckets.iter().filter(|b| b.failed > 0).collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].start, failed_at);
    assert_eq!(failed[0].mean, None);
    let ok = buckets.iter().find(|b| b.failed == 0).expect("a bucket");
    assert!(ok.mean.is_some_and(|m| (990.0..=1010.0).contains(&m)));

    let baseline = compute(&buckets, &[], now, None, &settings());
    assert_eq!(baseline.mode, BaselineMode::Daily);
    // Ten days from noon touch eleven UTC days, both ends half full.
    assert_eq!(baseline.learned_days, 11);

    let repo = store.baselines();
    repo.put(s.ping, &key, &baseline, now).await?;
    let stored = repo.get(s.ping, &key).await?.expect("row");
    assert_eq!(stored.baseline, baseline);
    assert_eq!(stored.computed_at, now);
    assert_eq!(repo.get(s.ping, &ChannelKey::new("other")).await?, None);

    // Every slot of the week reads back what was stored at that index.
    for slot in [0, 1, 287, 288, 1000, SLOTS_PER_WEEK - 1] {
        let rows = repo.at_slot(slot).await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].sensor, s.ping);
        assert_eq!(rows[0].channel, key);
        let BandState::Band {
            mode,
            lower,
            usual,
            upper,
        } = rows[0].state
        else {
            panic!("a band at slot {slot}");
        };
        assert_eq!(mode, BaselineMode::Daily);
        assert_eq!(lower, f64::from(baseline.lower[slot]));
        assert_eq!(usual, f64::from(baseline.usual[slot]));
        assert_eq!(upper, f64::from(baseline.upper[slot]));
        assert!(lower <= usual && usual <= upper);
    }
    assert!(repo.at_slot(SLOTS_PER_WEEK).await.is_err());
    Ok(())
}

#[tokio::test]
async fn put_replaces_the_row_and_a_learning_row_reads_as_learning() -> R {
    let db = db().await;
    let store = db.store().clone();
    let s = small_tree(&store).await;
    let key = ChannelKey::new("in_bps");
    let repo = store.baselines();
    let full = Baseline {
        mode: BaselineMode::Weekly,
        learned_days: 40,
        lower: vec![1.0; SLOTS_PER_WEEK],
        usual: vec![2.0; SLOTS_PER_WEEK],
        upper: vec![3.0; SLOTS_PER_WEEK],
    };
    repo.put(s.ping, &key, &full, t0()).await?;
    repo.put(s.ping, &key, &learning(3), t0() + Duration::hours(1))
        .await?;
    let rows = repo.at_slot(5).await?;
    assert_eq!(rows.len(), 1, "one row per channel");
    assert_eq!(rows[0].state, BandState::Learning { learned_days: 3 });
    let marks = repo.marks().await?;
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0].computed_at, t0() + Duration::hours(1));

    // A wrong length is refused before it reaches the table's own check.
    let short = Baseline {
        lower: vec![1.0; 10],
        ..full
    };
    assert!(repo.put(s.ping, &key, &short, t0()).await.is_err());
    Ok(())
}

#[tokio::test]
async fn rows_of_unwatched_channels_and_deleted_sensors_go() -> R {
    let db = db().await;
    let store = db.store().clone();
    let s = small_tree(&store).await;
    let other = store
        .tree()
        .create_sensor(&NewSensor::new(s.device, "ping", "Other"))
        .await?;
    let repo = store.baselines();
    let a = ChannelKey::new("in_bps");
    let b = ChannelKey::new("out_bps");
    for (sensor, key) in [(s.ping, &a), (s.ping, &b), (other.id, &a)] {
        repo.put(sensor, key, &learning(0), t0()).await?;
    }
    assert_eq!(repo.marks().await?.len(), 3);

    let removed = repo
        .retain_only(&[(s.ping, a.clone()), (other.id, a.clone())])
        .await?;
    assert_eq!(removed, 1);
    let left: Vec<_> = repo
        .marks()
        .await?
        .into_iter()
        .map(|m| (m.sensor, m.channel))
        .collect();
    assert!(left.contains(&(s.ping, a.clone())));
    assert!(left.contains(&(other.id, a.clone())));
    assert!(!left.contains(&(s.ping, b.clone())));

    // Watching nothing deletes everything.
    assert_eq!(repo.retain_only(&[]).await?, 2);
    repo.put(s.ping, &a, &learning(0), t0()).await?;
    assert!(repo.delete(s.ping, &a).await?);
    assert!(!repo.delete(s.ping, &a).await?);

    // A sensor that goes takes its rows with it; one that never existed gets none.
    repo.put(other.id, &a, &learning(0), t0()).await?;
    sqlx::query("DELETE FROM sensors WHERE id = $1")
        .bind(other.id.0)
        .execute(db.pool())
        .await?;
    assert!(repo.marks().await?.is_empty());
    repo.put(SensorId::new(), &a, &learning(0), t0()).await?;
    assert!(repo.marks().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sensor_marks_carry_the_rebaseline_moment() -> R {
    let db = db().await;
    let store = db.store().clone();
    let s = small_tree(&store).await;
    let repo = store.baselines();
    let marks = repo.sensor_marks(&[s.ping, SensorId::new()]).await?;
    assert_eq!(marks.len(), 1, "an unknown sensor is missing");
    assert_eq!(marks[&s.ping].rebaseline_at, None);

    sqlx::query("UPDATE sensors SET anomaly_rebaseline_at = $2 WHERE id = $1")
        .bind(s.ping.0)
        .bind(t0())
        .execute(db.pool())
        .await?;
    let marks = repo.sensor_marks(&[s.ping]).await?;
    assert_eq!(marks[&s.ping].rebaseline_at, Some(t0()));
    Ok(())
}
