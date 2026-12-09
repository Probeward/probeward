//! Optional export of the process's own logs, metrics and traces over OTLP/HTTP.
//!
//! Off unless an endpoint is configured (see [`config`]). When it is off nothing here runs: no
//! layer is installed, no task is spawned, no socket is opened, and the helpers the rest of the
//! code calls return after one atomic load. See `docs/telemetry.md`.
//!
//! ```text
//!   spans, events ──▶ TelemetryLayer ──▶ bounded queues ──▶ exporter tasks ──▶ collector
//!   poll, HTTP, delivery figures ──▶ Instruments ─┐
//!   health counters, probe rows ──▶ MetricSource ─┴▶ metrics task ───────────▶ collector
//! ```
//!
//! Producers only ever touch a bounded queue or a short-held mutex. The tasks do the network
//! work, so a collector that is slow or down cannot hold up polling, alerting or the API.

pub mod config;
pub mod export;
pub mod http;
pub mod layer;
pub mod metrics;
pub mod process;
pub mod proto;
pub mod queue;
pub mod sources;
pub mod status;

use async_trait::async_trait;
use config::{Role, Signal, TelemetryConfig};
pub use layer::{SPAN_TARGET, TelemetryLayer, TraceParent};
use proto::KeyValue;
use queue::BoundedQueue;
pub use status::TelemetryStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;

/// How long shutdown waits for the last data to go out before it gives up on it.
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Create a span that is exported when telemetry is on, and costs one cached check when it is
/// off. The span's target is fixed; see [`SPAN_TARGET`].
#[macro_export]
macro_rules! otel_span {
    ($name:expr $(, $($rest:tt)*)?) => {
        ::tracing::info_span!(target: $crate::telemetry::SPAN_TARGET, $name $(, $($rest)*)?)
    };
}

/// A source of gauges and counters read at export time from figures that exist anyway.
#[async_trait]
pub trait MetricSource: Send + Sync + 'static {
    async fn gather(&self, out: &mut metrics::Batch);
}

/// Everything the layer, the exporters and the helpers share.
pub struct Pipeline {
    pub config: TelemetryConfig,
    resource: Mutex<proto::Resource>,
    pub spans: BoundedQueue<proto::Span>,
    pub logs: BoundedQueue<proto::LogRecord>,
    pub instruments: metrics::Instruments,
    pub health: status::Health,
    pub started_nanos: u64,
    /// Where gauges and counters come from at export time; the process adds its own once it
    /// has what they read.
    sources: Mutex<Vec<Arc<dyn MetricSource>>>,
}

impl Pipeline {
    pub fn new(config: TelemetryConfig) -> Pipeline {
        let started_nanos = layer::now_nanos();
        let health = status::Health::new(&config.signals());
        Pipeline {
            resource: Mutex::new(resource(&config)),
            spans: BoundedQueue::new(config.span_queue, config.batch_size),
            logs: BoundedQueue::new(config.log_queue, config.batch_size),
            instruments: metrics::Instruments::new(started_nanos),
            health,
            started_nanos,
            sources: Mutex::new(Vec::new()),
            config,
        }
    }

    /// The resource attributes as they stand now.
    pub fn resource(&self) -> proto::Resource {
        self.resource
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn sources(&self) -> Vec<Arc<dyn MetricSource>> {
        self.sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Spans and log records lost since start.
    pub fn dropped(&self) -> u64 {
        self.spans.dropped() + self.logs.dropped()
    }

    pub fn dropped_for(&self, s: Signal) -> u64 {
        match s {
            Signal::Traces => self.spans.dropped(),
            Signal::Logs => self.logs.dropped(),
            Signal::Metrics => 0,
        }
    }
}

fn hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            return Some(h.to_owned());
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|h| !h.is_empty())
}

/// Who is exporting: the service, its version, this instance and host, and whatever the
/// administrator added.
fn resource(c: &TelemetryConfig) -> proto::Resource {
    let mut a = vec![
        KeyValue::string("service.name", c.service_name.clone()),
        KeyValue::string("service.version", crate::VERSION),
        KeyValue::string("service.instance.id", uuid::Uuid::now_v7().to_string()),
        KeyValue::string("probeward.role", c.role.as_str()),
        KeyValue::string("os.type", std::env::consts::OS),
        KeyValue::int("process.pid", i64::from(std::process::id())),
    ];
    if let Some(h) = hostname() {
        a.push(KeyValue::string("host.name", h));
    }
    for (k, v) in &c.resource {
        a.retain(|e| e.key != *k);
        a.push(KeyValue::string(k, v.clone()));
    }
    proto::Resource { attributes: a }
}

// ---- the process-wide handle ---------------------------------------------------------------

static CURRENT: RwLock<Option<Arc<Pipeline>>> = RwLock::new(None);
static METRICS_ON: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether anything is being exported. One atomic load: what code on a hot path asks first.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

fn install(p: Option<Arc<Pipeline>>) {
    ACTIVE.store(p.is_some(), Ordering::Relaxed);
    METRICS_ON.store(
        p.as_ref().is_some_and(|p| p.config.wants(Signal::Metrics)),
        Ordering::Relaxed,
    );
    if let Ok(mut g) = CURRENT.write() {
        *g = p;
    }
}

fn current() -> Option<Arc<Pipeline>> {
    CURRENT.read().ok().and_then(|g| g.clone())
}

/// The instruments, while metrics are being exported; `None` (after one atomic load) otherwise.
fn instruments() -> Option<Arc<Pipeline>> {
    if METRICS_ON.load(Ordering::Relaxed) {
        current()
    } else {
        None
    }
}

/// Add a source of metrics. Does nothing when telemetry is off.
pub fn add_source(s: Arc<dyn MetricSource>) {
    if let Some(p) = current() {
        p.sources.lock().unwrap_or_else(|e| e.into_inner()).push(s);
    }
}

/// Add a resource attribute that is only known once the process is under way (a probe's id,
/// once it has paired). Does nothing when telemetry is off.
pub fn set_resource_attribute(key: &str, value: &str) {
    if let Some(p) = current() {
        let mut r = p.resource.lock().unwrap_or_else(|e| e.into_inner());
        r.attributes.retain(|a| a.key != key);
        r.attributes.push(KeyValue::string(key, value));
    }
}

/// What the status page shows.
pub fn status() -> TelemetryStatus {
    match current() {
        Some(p) => TelemetryStatus::of(&p),
        None => TelemetryStatus::off(),
    }
}

/// A poll finished. `kind` is the sensor kind, `outcome` `ok` or the failure kind.
pub fn poll_finished(kind: &str, outcome: &str, seconds: f64) {
    if let Some(p) = instruments() {
        let attrs = [("probeward.sensor.kind", kind)];
        p.instruments
            .record(&metrics::POLL_DURATION, &attrs, seconds);
        p.instruments.add(
            &metrics::POLLS_FINISHED,
            &[
                ("probeward.sensor.kind", kind),
                ("probeward.poll.outcome", outcome),
            ],
            1,
        );
    }
}

/// `ok`, or the failure kind: the fixed words a poll's outcome is reported by.
pub fn outcome_label(o: &probeward_model::PollOutcome) -> &'static str {
    use probeward_model::{FailureKind, PollOutcome};
    match o {
        PollOutcome::Ok { .. } => "ok",
        PollOutcome::Failed { kind, .. } => match kind {
            FailureKind::Timeout => "timeout",
            FailureKind::Unreachable => "unreachable",
            FailureKind::AuthFailed => "auth_failed",
            FailureKind::Protocol => "protocol",
            FailureKind::Config => "config",
            FailureKind::Internal => "internal",
            FailureKind::CredentialUnavailable => "credential_unavailable",
        },
    }
}

/// An HTTP request was answered. `route` is the route template, `None` when none matched.
pub fn http_request(method: &str, route: Option<&str>, status: u16, seconds: f64) {
    if let Some(p) = instruments() {
        let code = status.to_string();
        let mut attrs = vec![
            ("http.request.method", method),
            ("http.response.status_code", code.as_str()),
        ];
        if let Some(r) = route {
            attrs.push(("http.route", r));
        }
        p.instruments
            .record(&metrics::HTTP_DURATION, &attrs, seconds);
    }
}

/// A notification delivery attempt ended. `outcome` is `delivered`, `retry` or `failed`.
pub fn notification_attempt(kind: &str, outcome: &str, seconds: f64) {
    if let Some(p) = instruments() {
        p.instruments.record(
            &metrics::NOTIFY_DURATION,
            &[("probeward.channel.kind", kind)],
            seconds,
        );
        p.instruments.add(
            &metrics::NOTIFY_ATTEMPTS,
            &[
                ("probeward.channel.kind", kind),
                ("probeward.delivery.outcome", outcome),
            ],
            1,
        );
    }
}

/// The engine loop handled one wake-up.
pub fn loop_iteration(seconds: f64) {
    if let Some(p) = instruments() {
        p.instruments.record(&metrics::LOOP_ITERATION, &[], seconds);
    }
}

// ---- start-up ------------------------------------------------------------------------------

/// Filter for the ordinary log output. Exported spans are not logs, so their target is silenced
/// here whatever the administrator's filter says.
pub fn console_filter(log_filter: &str) -> EnvFilter {
    let base = EnvFilter::try_new(log_filter)
        .map(|_| log_filter)
        .unwrap_or("info");
    EnvFilter::try_new(format!("{base},{SPAN_TARGET}=off"))
        .unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Filter for the telemetry layer: the same events as the console, the exported spans, and
/// nothing from the exporter's own machinery.
pub fn export_filter(log_filter: &str) -> EnvFilter {
    let base = EnvFilter::try_new(log_filter)
        .map(|_| log_filter)
        .unwrap_or("info");
    EnvFilter::try_new(format!(
        "{base},{SPAN_TARGET}=trace,probeward_server::telemetry=off,hyper=off,hyper_util=off,\
         reqwest=off,h2=off,rustls=off,tokio_rustls=off"
    ))
    .unwrap_or_else(|_| EnvFilter::new("info"))
}

/// A configured, not yet running, export: the layer to install, and the handle that starts the
/// tasks once the async runtime exists.
pub struct Telemetry {
    pipeline: Arc<Pipeline>,
    stop: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Prepare export. `None` for no configuration: nothing is created and the process behaves as if
/// this module did not exist.
pub fn init(config: Option<TelemetryConfig>) -> Option<(TelemetryLayer, Telemetry)> {
    let config = config?;
    let traces = config.wants(Signal::Traces);
    let logs = config.wants(Signal::Logs);
    let pipeline = Arc::new(Pipeline::new(config));
    install(Some(pipeline.clone()));
    let (stop, _) = watch::channel(false);
    Some((
        TelemetryLayer::new(pipeline.clone(), traces, logs),
        Telemetry {
            pipeline,
            stop,
            tasks: Mutex::new(Vec::new()),
        },
    ))
}

impl Telemetry {
    pub fn pipeline(&self) -> &Arc<Pipeline> {
        &self.pipeline
    }

    /// One line for the log at start: where it goes and what, never a header.
    pub fn describe(&self) -> String {
        let c = &self.pipeline.config;
        let signals: Vec<&str> = c.signals().iter().map(|s| s.as_str()).collect();
        format!(
            "telemetry export is on: {} to {} as service {}",
            signals.join(", "),
            c.host_label(),
            c.service_name
        )
    }

    /// Spawn the exporter tasks. Needs the async runtime.
    pub fn start(&self) -> Result<(), String> {
        let exporter = Arc::new(export::Exporter::new(self.pipeline.clone())?);
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        tasks.extend(exporter.spawn(&self.stop));
        Ok(())
    }

    /// Send what is queued, within [`FLUSH_TIMEOUT`], and stop. Whatever has not gone by then is
    /// abandoned: shutting down is not held up by a collector.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let tasks: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        let aborts: Vec<_> = tasks.iter().map(JoinHandle::abort_handle).collect();
        let all = async {
            for t in tasks {
                let _ = t.await;
            }
        };
        if tokio::time::timeout(FLUSH_TIMEOUT, all).await.is_err() {
            for a in aborts {
                a.abort();
            }
        }
        install(None);
    }
}

/// Settings of the core, from the environment.
pub fn core_config() -> Result<Option<TelemetryConfig>, String> {
    TelemetryConfig::parse(Role::Core, &|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_means_nothing_is_created() {
        assert!(init(None).is_none());
        // The helpers are no-ops and the status says so.
        poll_finished("ping", "ok", 0.01);
        http_request("GET", Some("/x"), 200, 0.01);
        assert!(!status().enabled);
        assert_eq!(status().state, "off");
    }

    #[test]
    fn filters_keep_exported_spans_out_of_the_console_and_the_exporter_out_of_the_logs() {
        // An invalid administrator filter falls back to `info`, as the console always did.
        let _ = console_filter("[[[");
        let f = export_filter("debug").to_string();
        assert!(
            f.contains("probeward_otel=trace") && f.contains("probeward_server::telemetry=off"),
            "{f}"
        );
        let c = console_filter("debug").to_string();
        assert!(c.contains("probeward_otel=off"), "{c}");
    }
}
