//! How many sensors one runtime keeps on schedule.
//!
//! Runs the real runtime (engine loop, poller, writers, snapshots) on a scratch database with
//! N simulated sensors polled every 60 s, for a few minutes of real time, and reports:
//! the share of polls started within 10% of their interval (from the second gap on; see
//! below), missed intervals, samples written per second, snapshot size and save time, loop
//! lag and memory.
//!
//! ```text
//! cargo run --release -p probeward-server --example capacity -- 10000 240
//! ```
//!
//! The arguments are the sensor count (default 1000) and the run time in seconds (default
//! 240). The database comes from `PROBEWARD_TEST_DATABASE_URL`, as for the tests, and is
//! dropped at the end. A simulated poll takes 5 to 45 ms and yields two channels, so the
//! figures measure the core, not the network.

use async_trait::async_trait;
use probeward_model::{ChannelValue, PollOutcome};
use probeward_sensors::registry::CredentialRequirement;
use probeward_sensors::{PollContext, PollOutput, Sensor};
use probeward_server::AppState;
use probeward_server::config::ServerConfig;
use probeward_server::runtime::poller::SensorFactory;
use probeward_server::runtime::{Runtime, RuntimeOptions};
use probeward_store::testkit::TestDatabase;
use probeward_store::{NewDevice, NewGroup, NewSensor, ParentRef};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(60);
const SENSORS_PER_DEVICE: usize = 10;
const DEVICES_PER_GROUP: usize = 100;

/// When each simulated sensor's polls started, by its index.
type Starts = Arc<Vec<Mutex<Vec<Instant>>>>;

struct Sim {
    n: usize,
    starts: Starts,
}

#[async_trait]
impl Sensor for Sim {
    async fn poll(&self, _ctx: &PollContext, _previous: Option<Value>) -> PollOutput {
        if let Some(m) = self.starts.get(self.n)
            && let Ok(mut v) = m.lock()
        {
            v.push(Instant::now());
        }
        // A spread of network-like latencies, fixed per sensor.
        let ms = 5 + (self.n as u64 * 7919) % 41;
        tokio::time::sleep(Duration::from_millis(ms)).await;
        PollOutput {
            outcome: PollOutcome::Ok {
                channels: vec![
                    ChannelValue::new("response_time", ms as f64),
                    ChannelValue::new("value", (self.n % 100) as f64),
                ],
                verdict: None,
                message: None,
                descriptors: Box::default(),
                events: Box::default(),
            },
            state: None,
        }
    }
}

struct SimFactory {
    starts: Starts,
}

impl SensorFactory for SimFactory {
    fn build(&self, _kind: &str, params: &Value) -> Result<Arc<dyn Sensor>, String> {
        let n = params
            .get("sim")
            .and_then(Value::as_u64)
            .ok_or("no sim index")? as usize;
        Ok(Arc::new(Sim {
            n,
            starts: self.starts.clone(),
        }))
    }
    fn requirement(&self, _kind: &str) -> CredentialRequirement {
        CredentialRequirement::None
    }
}

fn memory_kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let n: usize = args
        .next()
        .map(|a| a.parse().map_err(|e| format!("sensor count: {e}")))
        .transpose()?
        .unwrap_or(1000);
    let secs: u64 = args
        .next()
        .map(|a| a.parse().map_err(|e| format!("seconds: {e}")))
        .transpose()?
        .unwrap_or(240);

    // Telemetry export is measured the way the server runs it: from the standard variables,
    // with the same layers. Without them nothing is installed, as in every earlier run.
    let telemetry = match probeward_server::telemetry::core_config()? {
        Some(config) => {
            use tracing_subscriber::Layer;
            use tracing_subscriber::layer::SubscriberExt;
            use tracing_subscriber::util::SubscriberInitExt;
            let (layer, t) = probeward_server::telemetry::init(Some(config)).ok_or("off")?;
            let filter = "info,sqlx::postgres::notice=warn";
            tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(std::io::stderr)
                        .with_filter(probeward_server::telemetry::console_filter(filter)),
                )
                .with(layer.with_filter(probeward_server::telemetry::export_filter(filter)))
                .try_init()
                .map_err(|e| e.to_string())?;
            println!("{}", t.describe());
            Some(t)
        }
        None => None,
    };

    let db = TestDatabase::migrated()
        .await
        .map_err(|e| format!("database: {e}"))?;
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let store = db.store().clone();
    let vault = store
        .open_vault(&dir.path().join("vault.key"), chrono::Utc::now())
        .await
        .map_err(|e| e.to_string())?;
    let probe = store
        .tree()
        .ensure_local_probe("Local probe")
        .await
        .map_err(|e| e.to_string())?;

    let built = Instant::now();
    let tree = store.tree();
    let devices = n.div_ceil(SENSORS_PER_DEVICE);
    let mut group = None;
    let mut made = 0usize;
    for d in 0..devices {
        if d % DEVICES_PER_GROUP == 0 {
            let mut g = NewGroup::new(ParentRef::Probe(probe.id), format!("Group {}", d / 100));
            g.settings.interval_secs = Some(INTERVAL.as_secs() as u32);
            group = Some(tree.create_group(&g).await.map_err(|e| e.to_string())?.id);
        }
        let parent = ParentRef::Group(group.ok_or("no group")?);
        let address = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + d as u32 + 1));
        let dev = tree
            .create_device(&NewDevice::new(parent, format!("sim{d}"), address))
            .await
            .map_err(|e| e.to_string())?;
        for _ in 0..SENSORS_PER_DEVICE {
            if made == n {
                break;
            }
            let mut s = NewSensor::new(dev.id, "ping", format!("Sim {made}"));
            s.params = json!({ "sim": made });
            tree.create_sensor(&s).await.map_err(|e| e.to_string())?;
            made += 1;
        }
    }
    println!(
        "{n} sensors on {devices} devices created in {:.1} s",
        built.elapsed().as_secs_f64()
    );

    let config = ServerConfig::with_database_url(db.url());
    let state = AppState::new(store.clone(), vault, config)?;
    let starts: Starts = Arc::new((0..n).map(|_| Mutex::new(Vec::new())).collect());
    let opts = RuntimeOptions {
        factory: Some(Arc::new(SimFactory {
            starts: starts.clone(),
        })),
        ..RuntimeOptions::default()
    };
    let rss_before = memory_kib("VmRSS:");
    let began = Instant::now();
    let rt = Runtime::start(state.clone(), opts).await?;
    let control = rt.control();
    if let Some(t) = &telemetry {
        probeward_server::telemetry::add_source(Arc::new(
            probeward_server::telemetry::sources::CoreSource { state },
        ));
        t.start()?;
    }
    let cpu_start = probeward_server::telemetry::process::read();

    let mut max_lag = 0i64;
    let mut written_at_warm = None;
    let warm = INTERVAL + Duration::from_secs(5);
    while began.elapsed() < Duration::from_secs(secs) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let h = control.health();
        if let Some(e) = &h.engine
            && began.elapsed() > warm
        {
            max_lag = max_lag.max(e.lag_ms);
            if written_at_warm.is_none() {
                written_at_warm = Some((Instant::now(), e.samples_written));
            }
        }
    }
    let h = control.health();
    let e = h.engine.clone().ok_or("no engine health")?;
    let elapsed_after_warm = written_at_warm.map(|(t, w)| (t.elapsed().as_secs_f64(), w));
    let rss = memory_kib("VmRSS:");
    let hwm = memory_kib("VmHWM:");
    let cpu_end = probeward_server::telemetry::process::read();
    let run_secs = began.elapsed().as_secs_f64();
    let telemetry_status = probeward_server::telemetry::status();
    let pipeline = telemetry.as_ref().map(|t| t.pipeline().clone());
    let shutdown_began = Instant::now();
    rt.shutdown().await;
    if let Some(t) = &telemetry {
        t.shutdown().await;
    }
    let shutdown_took = shutdown_began.elapsed();

    // Poll starts against the 60 s interval. The first gap of each sensor is left out: a new
    // sensor is polled within 30 s of start-up and then moves to its own slot in the interval,
    // so that gap is short by design.
    let mut gaps = 0u64;
    let mut on_time = 0u64;
    let mut late = 0u64;
    let mut worst = 0f64;
    let mut polled = 0usize;
    for m in starts.iter() {
        let v = m.lock().map(|v| v.clone()).unwrap_or_default();
        if !v.is_empty() {
            polled += 1;
        }
        for w in v.windows(2).skip(1) {
            let gap = w[1].duration_since(w[0]).as_secs_f64();
            gaps += 1;
            let off = (gap - INTERVAL.as_secs_f64()).abs();
            worst = worst.max(off);
            if off <= INTERVAL.as_secs_f64() * 0.1 {
                on_time += 1;
            }
            if gap > INTERVAL.as_secs_f64() * 1.5 {
                late += 1;
            }
        }
    }
    let missed: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(missed_intervals), 0)::bigint FROM sensor_status")
            .fetch_one(store.pool())
            .await
            .map_err(|e| e.to_string())?;
    let scans: i64 = sqlx::query_scalar("SELECT count(*) FROM scans")
        .fetch_one(store.pool())
        .await
        .map_err(|e| e.to_string())?;

    println!("run: {secs} s, {n} sensors at {} s", INTERVAL.as_secs());
    println!("sensors polled at least once: {polled} of {n}");
    println!(
        "polls started within 10% of the interval: {on_time} of {gaps} gaps ({:.2}%); worst {:.2} s off",
        if gaps == 0 {
            0.0
        } else {
            on_time as f64 * 100.0 / gaps as f64
        },
        worst
    );
    println!("gaps over 1.5 intervals: {late}; missed intervals recorded: {missed}");
    println!(
        "polls started: {}; samples written: {} ({} rows in scans), dropped: {}",
        e.polls_started, e.samples_written, scans, e.samples_dropped
    );
    if let Some((t, w)) = elapsed_after_warm {
        println!(
            "samples/s after the first interval: {:.1}",
            (e.samples_written - w) as f64 / t
        );
    }
    println!(
        "snapshot: {} bytes, last save {} ms",
        e.snapshot_bytes, e.snapshot_save_ms
    );
    println!("loop lag after warm-up: max {max_lag} ms");
    println!(
        "memory: RSS {} MiB before the runtime, {} MiB at the end, peak {} MiB",
        rss_before / 1024,
        rss / 1024,
        hwm / 1024
    );
    println!("write errors: {:?}", e.last_write_error);
    if let (Some(a), Some(b)) = (cpu_start, cpu_end) {
        let cpu = (b.user_secs + b.system_secs) - (a.user_secs + a.system_secs);
        println!(
            "CPU: {cpu:.1} s over the {:.0} s run (user {:.1} s, system {:.1} s): {:.1}% of one core",
            run_secs,
            b.user_secs - a.user_secs,
            b.system_secs - a.system_secs,
            cpu * 100.0 / run_secs
        );
    }
    if let Some(p) = pipeline {
        println!(
            "telemetry: {} (state {}, {} dropped, spans queued {}, logs queued {}); \
             shutdown took {:.2} s",
            telemetry_status.endpoint.unwrap_or_default(),
            telemetry_status.state,
            telemetry_status.dropped,
            p.spans.len(),
            p.logs.len(),
            shutdown_took.as_secs_f64()
        );
    }
    db.drop_database().await.map_err(|e| e.to_string())?;
    Ok(())
}
