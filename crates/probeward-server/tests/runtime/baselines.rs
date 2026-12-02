//! Anomaly baselines in the runtime: the job learns watched channels from the rollups and hands
//! the engine the band of every 5-minute slot. The engine is replaced by a receiver that records
//! what it is sent, because the resolved configuration does not carry anomaly settings yet; the
//! engine's own handling of bands is covered by `probeward-engine/tests/anomaly.rs`.

use crate::harness::Rt;
use chrono::{DateTime, Duration, TimeZone, Utc};
use probeward_engine::Input;
use probeward_model::{
    AnomalyDirection, AnomalySettings, BandState, BaselineMode, ChannelKey, ChannelValue, Health,
    MaintenanceWindowId, SensorId, Timestamp, WindowTiming,
};
use probeward_server::runtime::baselines;
use probeward_server::runtime::bundle::Bundle;
use probeward_server::runtime::engine_loop::Command;
use probeward_server::runtime::health::LoopHealth;
use probeward_store::baselines::compute::bucket_start;
use probeward_store::metrics::rollup::{RollupConfig, RollupStore};
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
use probeward_store::{NewMaintenanceWindow, NodeRef};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};

type Fed = Arc<Mutex<Vec<(Timestamp, Vec<(SensorId, ChannelKey, BandState)>)>>>;

/// Wednesday 2 December 2026, 09:02 UTC.
fn start_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 2, 9, 2, 0).unwrap()
}

fn channel() -> ChannelKey {
    ChannelKey::new("in_bps")
}

fn settings(min_deviation: f64) -> AnomalySettings {
    AnomalySettings {
        direction: AnomalyDirection::Both,
        min_deviation,
        ..AnomalySettings::default()
    }
}

struct Job {
    t: Rt,
    sensor: SensorId,
    device: String,
    bundle: watch::Sender<Arc<Bundle>>,
    fed: Fed,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    health: Arc<LoopHealth>,
}

impl Job {
    async fn bundle_with(&self, anomaly: Option<AnomalySettings>) -> Arc<Bundle> {
        let state = &self.t.app.state;
        let tree = state.store.tree().load().await.expect("tree");
        let mut b = Bundle::build(&tree, &*state.catalog, state.now());
        b.revision += 1;
        for s in &mut b.config.sensors {
            if s.id == self.sensor {
                s.anomaly.clear();
                if let Some(a) = anomaly {
                    s.anomaly.insert(channel(), a);
                }
            }
        }
        Arc::new(b)
    }

    async fn set_settings(&self, anomaly: Option<AnomalySettings>) {
        let b = self.bundle_with(anomaly).await;
        self.bundle.send_replace(b);
    }

    async fn advance(&self, secs: i64) {
        for _ in 0..secs / 5 {
            self.t.app.clock.advance(Duration::seconds(5));
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    async fn until_fed(&self, what: &str, f: impl Fn(&[(Timestamp, usize)]) -> bool) {
        for _ in 0..400 {
            let seen: Vec<(Timestamp, usize)> = self
                .fed
                .lock()
                .expect("lock")
                .iter()
                .map(|(t, b)| (*t, b.len()))
                .collect();
            if f(&seen) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    fn last_band(&self) -> Option<BandState> {
        self.fed
            .lock()
            .expect("lock")
            .last()
            .and_then(|(_, b)| {
                b.iter()
                    .find(|(s, k, _)| *s == self.sensor && *k == channel())
            })
            .map(|(_, _, st)| *st)
    }

    async fn rows(&self) -> usize {
        self.t
            .app
            .state
            .store
            .baselines()
            .marks()
            .await
            .expect("marks")
            .len()
    }
}

/// A sensor with `days` of 5-minute history on `in_bps`, a job watching it and a receiver in
/// place of the engine. `value` gives the channel at a bucket start.
async fn start(days: i64, value: impl Fn(Timestamp) -> f64) -> Job {
    let mut t = Rt::new().await;
    t.app.clock.set(start_time());
    let g = t.group("Servers").await;
    let d = t
        .device(json!({"type": "group", "id": g}), "sw1", "192.0.2.20")
        .await;
    let s = t.sensor(&d, "tcp_port", "Port", json!({"port": 80})).await;
    let sensor = SensorId(s.parse().expect("sensor id"));

    let now = t.app.state.now();
    let end = bucket_start(now);
    let mut ts = end - Duration::days(days);
    let mut scans = Vec::new();
    while ts < end {
        scans.push(Scan {
            sensor_id: sensor,
            ts: ts + Duration::seconds(30),
            outcome: ScanOutcome::Ok,
            health: Some(Health::Up),
            duration_ms: 5,
            channels: vec![ChannelValue::new("in_bps", value(ts))],
        });
        ts += Duration::minutes(5);
    }
    for chunk in scans.chunks(1000) {
        t.app
            .state
            .metrics
            .insert(now, chunk)
            .await
            .expect("insert");
    }
    t.app
        .state
        .metrics
        .run_rollups(now, RollupConfig::default(), 2000)
        .await
        .expect("rollups");

    let (bundle_tx, bundle_rx) = watch::channel(Arc::new(Bundle::empty(now)));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(16);
    let fed: Fed = Arc::default();
    let recorded = fed.clone();
    tokio::spawn(async move {
        while let Some(c) = cmd_rx.recv().await {
            if let Command::Control {
                input: Input::Bands { slot_start, bands },
                reply,
            } = c
            {
                recorded.lock().expect("lock").push((slot_start, bands));
                let _ = reply.send(Ok(()));
            }
        }
    });
    let health = Arc::new(LoopHealth::default());
    let (stop, stop_rx) = watch::channel(false);
    let task = tokio::spawn(baselines::run(
        t.app.state.clone(),
        bundle_rx,
        cmd_tx,
        health.clone(),
        stop_rx,
    ));
    Job {
        t,
        sensor,
        device: d,
        bundle: bundle_tx,
        fed,
        stop,
        task,
        health,
    }
}

impl Job {
    async fn finish(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

fn wobble(t: Timestamp) -> f64 {
    1000.0 + [-10.0, 0.0, 10.0][(t.timestamp() / 300 % 3) as usize]
}

#[tokio::test]
async fn the_engine_gets_the_band_of_the_current_slot() {
    let job = start(10, wobble).await;
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("the first bands", |seen| seen.iter().any(|(_, n)| *n == 1))
        .await;
    let now = job.t.app.state.now();
    let slot = bucket_start(now);
    let Some(BandState::Band {
        mode,
        lower,
        usual,
        upper,
    }) = job.last_band()
    else {
        panic!("a band, got {:?}", job.last_band());
    };
    assert_eq!(mode, BaselineMode::Daily);
    assert!(lower < usual && usual < upper, "{lower} {usual} {upper}");
    assert!((990.0..=1010.0).contains(&usual), "{usual}");
    assert_eq!(
        job.fed.lock().expect("lock").last().map(|(s, _)| *s),
        Some(slot)
    );

    // The next slot boundary hands over the next slot's band, with no other change.
    job.advance(300).await;
    job.until_fed("the next slot", |seen| {
        seen.last()
            .is_some_and(|(s, n)| *s == slot + Duration::minutes(5) && *n == 1)
    })
    .await;
    assert!(
        job.health
            .bands_sent
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2
    );
    job.finish().await;
}

#[tokio::test]
async fn a_channel_with_too_little_history_is_sent_as_learning() {
    let job = start(3, wobble).await;
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("a band entry", |seen| seen.iter().any(|(_, n)| *n == 1))
        .await;
    assert!(matches!(
        job.last_band(),
        Some(BandState::Learning { learned_days }) if learned_days >= 3
    ));
    job.finish().await;
}

#[tokio::test]
async fn a_changed_setting_is_learnt_again_within_a_minute() {
    let job = start(10, wobble).await;
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("the first bands", |seen| seen.iter().any(|(_, n)| *n == 1))
        .await;
    let before = job.last_band();
    // A minimum deviation of 500 widens every band to at least that either side.
    job.set_settings(Some(settings(500.0))).await;
    job.advance(30).await;
    job.until_fed("a wider band", |_| {
        matches!(job.last_band(), Some(BandState::Band { usual, upper, .. }) if upper >= usual + 499.0)
    })
    .await;
    assert_ne!(before, job.last_band());
    job.finish().await;
}

#[tokio::test]
async fn a_rebaseline_sends_the_channel_back_to_learning() {
    let job = start(10, wobble).await;
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("the first bands", |seen| seen.iter().any(|(_, n)| *n == 1))
        .await;
    assert!(matches!(job.last_band(), Some(BandState::Band { .. })));
    let at = job.t.app.state.now() + Duration::seconds(5);
    sqlx::query("UPDATE sensors SET anomaly_rebaseline_at = $2 WHERE id = $1")
        .bind(job.sensor.0)
        .bind(at)
        .execute(job.t.app.db.pool())
        .await
        .expect("rebaseline");
    job.advance(40).await;
    job.until_fed("learning again", |_| {
        matches!(job.last_band(), Some(BandState::Learning { .. }))
    })
    .await;
    job.finish().await;
}

#[tokio::test]
async fn rows_of_channels_no_longer_watched_are_deleted_and_the_engine_told() {
    let job = start(10, wobble).await;
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("the first bands", |seen| seen.iter().any(|(_, n)| *n == 1))
        .await;
    assert_eq!(job.rows().await, 1);
    job.set_settings(None).await;
    job.advance(30).await;
    job.until_fed("an empty feed", |seen| {
        seen.last().is_some_and(|(_, n)| *n == 0)
    })
    .await;
    assert_eq!(job.rows().await, 0);
    job.finish().await;
}

#[tokio::test]
async fn a_maintenance_window_keeps_its_hours_out_of_the_band() {
    // The last 11 of 20 days read a million, as a long migration would, so unless a window over
    // the device keeps them out the median itself would be a million.
    let day = Utc.with_ymd_and_hms(2026, 11, 21, 0, 0, 0).unwrap();
    let job = start(20, move |t| if t >= day { 1_000_000.0 } else { wobble(t) }).await;
    let device = probeward_model::DeviceId(job.device.parse().expect("device id"));
    job.t
        .app
        .state
        .store
        .maintenance_windows()
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name: "Backups".into(),
            reason: "Nightly".into(),
            node: NodeRef::Device(device),
            timing: WindowTiming::Once {
                start: day,
                end: start_time(),
            },
            stop_polling: false,
            created_by: None,
        })
        .await
        .expect("window");
    job.set_settings(Some(settings(0.0))).await;
    job.until_fed("a band", |_| {
        matches!(job.last_band(), Some(BandState::Band { .. }))
    })
    .await;
    let stored = job
        .t
        .app
        .state
        .store
        .baselines()
        .get(job.sensor, &channel())
        .await
        .expect("get")
        .expect("row");
    assert!(
        stored.baseline.upper.iter().all(|u| *u < 100_000.0),
        "the maintenance day leaked into the band"
    );
    job.finish().await;
}
