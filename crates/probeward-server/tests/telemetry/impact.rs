//! A collector that is down, black-holed or failing must not slow polling, grow memory or fill
//! the log. These tests run the real runtime on the system clock with simulated sensors and
//! compare how well polls keep to their schedule with export off, with a collector that never
//! answers, and with one that answers 500.

use crate::collector::{Collector, Mode};
use crate::support::{Session, serial};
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

const SENSORS: usize = 240;
const INTERVAL: Duration = Duration::from_secs(2);
const RUN: Duration = Duration::from_secs(14);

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
        tokio::time::sleep(Duration::from_millis(5 + (self.n as u64 * 7919) % 41)).await;
        PollOutput {
            outcome: PollOutcome::Ok {
                channels: vec![ChannelValue::new("response_time", 5.0)],
                verdict: None,
                message: None,
                descriptors: Box::default(),
                events: Box::default(),
            },
            state: None,
        }
    }
}

struct SimFactory(Starts);

impl SensorFactory for SimFactory {
    fn build(&self, _kind: &str, params: &Value) -> Result<Arc<dyn Sensor>, String> {
        let n = params.get("sim").and_then(Value::as_u64).ok_or("no sim")? as usize;
        Ok(Arc::new(Sim {
            n,
            starts: self.0.clone(),
        }))
    }
    fn requirement(&self, _kind: &str) -> CredentialRequirement {
        CredentialRequirement::None
    }
}

pub struct Outcome {
    pub on_time: f64,
    pub gaps: usize,
    pub max_lag_ms: i64,
    pub polls_started: u64,
}

/// Run the estate for [`RUN`] and report how well it kept its schedule.
async fn estate() -> Outcome {
    let db = TestDatabase::migrated().await.expect("database");
    let dir = tempfile::tempdir().expect("dir");
    let store = db.store().clone();
    let vault = store
        .open_vault(&dir.path().join("vault.key"), chrono::Utc::now())
        .await
        .expect("vault");
    let probe = store
        .tree()
        .ensure_local_probe("Local probe")
        .await
        .expect("probe");
    let tree = store.tree();
    let mut g = NewGroup::new(ParentRef::Probe(probe.id), "Sim");
    g.settings.interval_secs = Some(INTERVAL.as_secs() as u32);
    let group = tree.create_group(&g).await.expect("group").id;
    let mut made = 0;
    for d in 0..SENSORS / 10 {
        let address = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + d as u32 + 1));
        let dev = tree
            .create_device(&NewDevice::new(
                ParentRef::Group(group),
                format!("sim{d}"),
                address,
            ))
            .await
            .expect("device");
        for _ in 0..10 {
            let mut s = NewSensor::new(dev.id, "ping", format!("Sim {made}"));
            s.params = json!({ "sim": made });
            tree.create_sensor(&s).await.expect("sensor");
            made += 1;
        }
    }
    let state = AppState::new(
        store.clone(),
        vault,
        ServerConfig::with_database_url(db.url()),
    )
    .expect("state");
    let starts: Starts = Arc::new((0..SENSORS).map(|_| Mutex::new(Vec::new())).collect());
    let rt = Runtime::start(
        state.clone(),
        RuntimeOptions {
            factory: Some(Arc::new(SimFactory(starts.clone()))),
            heartbeat: false,
            housekeeping: false,
            ..RuntimeOptions::default()
        },
    )
    .await
    .expect("runtime");
    probeward_server::telemetry::add_source(Arc::new(
        probeward_server::telemetry::sources::CoreSource {
            state: state.clone(),
        },
    ));
    let control = rt.control();
    let began = Instant::now();
    let mut max_lag = 0;
    while began.elapsed() < RUN {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if began.elapsed() > Duration::from_secs(3)
            && let Some(e) = control.health().engine
        {
            max_lag = max_lag.max(e.lag_ms);
        }
    }
    let polls_started = control.health().engine.map_or(0, |e| e.polls_started);
    rt.shutdown().await;
    let (mut gaps, mut on_time) = (0usize, 0usize);
    for m in starts.iter() {
        let v = m.lock().map(|v| v.clone()).unwrap_or_default();
        // The first gap is short by design: a new sensor moves to its own slot.
        for w in v.windows(2).skip(1) {
            gaps += 1;
            let off = (w[1].duration_since(w[0]).as_secs_f64() - INTERVAL.as_secs_f64()).abs();
            if off <= INTERVAL.as_secs_f64() * 0.1 {
                on_time += 1;
            }
        }
    }
    db.drop_database().await.expect("drop");
    Outcome {
        on_time: on_time as f64 / gaps.max(1) as f64,
        gaps,
        max_lag_ms: max_lag,
        polls_started,
    }
}

/// Small queues so that a collector that is away fills them within the run.
fn pressure(endpoint: &str) -> Vec<(&str, &str)> {
    vec![
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint),
        ("OTEL_TRACES_SAMPLER", "always_on"),
        ("OTEL_BSP_SCHEDULE_DELAY", "50"),
        ("OTEL_BSP_MAX_QUEUE_SIZE", "128"),
        ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "64"),
        ("OTEL_BLRP_MAX_QUEUE_SIZE", "128"),
        ("OTEL_METRIC_EXPORT_INTERVAL", "300"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "1000"),
    ]
}

fn assert_on_schedule(what: &str, base: &Outcome, o: &Outcome) {
    eprintln!(
        "{what}: {} gaps, {:.1}% on time, max lag {} ms, {} polls (baseline {:.1}%, lag {} ms)",
        o.gaps,
        o.on_time * 100.0,
        o.max_lag_ms,
        o.polls_started,
        base.on_time * 100.0,
        base.max_lag_ms
    );
    assert!(o.gaps > 500, "{what}: too few polls to judge: {}", o.gaps);
    assert!(
        o.on_time >= (base.on_time - 0.05).min(0.95),
        "{what}: {:.1}% of polls on time against {:.1}% without export",
        o.on_time * 100.0,
        base.on_time * 100.0
    );
    assert!(
        o.max_lag_ms < 500.max(base.max_lag_ms * 3),
        "{what}: loop lag {} ms against {} ms without export",
        o.max_lag_ms,
        base.max_lag_ms
    );
}

#[tokio::test]
async fn a_collector_that_never_answers_or_answers_500_does_not_touch_the_schedule() {
    let _serial = serial().await;
    crate::support::verbose(false);
    let base = estate().await;

    // A black hole: connects, reads the request, says nothing.
    let hole = Collector::start(Mode::BlackHole).await;
    let endpoint = hole.endpoint();
    let session = Session::start(&pressure(&endpoint)).expect("telemetry starts");
    let pipeline = session.telemetry.pipeline().clone();
    let o = estate().await;
    assert_on_schedule("black hole", &base, &o);
    assert!(hole.hits() > 0, "the exporter never tried");
    // Memory is bounded and what did not fit is counted.
    assert!(pipeline.spans.len() <= 128, "{}", pipeline.spans.len());
    assert!(pipeline.logs.len() <= 128, "{}", pipeline.logs.len());
    assert!(pipeline.dropped() > 100, "dropped {}", pipeline.dropped());
    let st = probeward_server::telemetry::status();
    assert_eq!(st.state, "failing", "{st:?}");
    assert!(
        st.failure
            .as_deref()
            .is_some_and(|f| f.contains("no answer")),
        "{st:?}"
    );
    assert!(st.failing_since.is_some() && st.dropped > 100);
    // Shutdown is held up only by the bounded flush.
    let t = Instant::now();
    session.finish().await;
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    drop(hole);

    // A collector that answers 500 to everything.
    crate::support::clear_export_lines();
    let broken = Collector::start(Mode::Status(500)).await;
    let endpoint = broken.endpoint();
    let session = Session::start(&pressure(&endpoint)).expect("telemetry starts");
    let o = estate().await;
    assert_on_schedule("500", &base, &o);
    assert!(broken.hits() > 5, "{}", broken.hits());
    let st = probeward_server::telemetry::status();
    assert_eq!(st.state, "failing", "{st:?}");
    assert_eq!(st.failure.as_deref(), Some("HTTP 500"));
    assert!(
        st.dropped > 0,
        "refused batches are counted as dropped: {st:?}"
    );
    // One line per signal when it starts failing, and none while it keeps failing.
    let said = crate::support::export_lines();
    let failing = said.iter().filter(|l| l.contains("is failing")).count();
    assert!((1..=3).contains(&failing), "{failing} lines: {said:?}");
    assert_eq!(
        said.len(),
        failing,
        "nothing else is said while failing: {said:?}"
    );
    // It comes back: the collector recovers and the status says so.
    broken.set_mode(Mode::Ok);
    let mut recovered = false;
    for _ in 0..450 {
        if probeward_server::telemetry::status().state == "ok" {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "{:?}", probeward_server::telemetry::status());
    let said = crate::support::export_lines();
    let back = said.iter().filter(|l| l.contains("recovered")).count();
    assert_eq!(back, failing, "one line per signal on recovery: {said:?}");
    session.finish().await;
}
