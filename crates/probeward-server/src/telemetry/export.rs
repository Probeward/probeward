//! The tasks that send telemetry to the collector.
//!
//! One task per signal, so a collector that only stalls one of them (a black-holed traces path,
//! say) does not hold up the others. Each task wakes on a timer or when a full batch is
//! waiting, posts the batch as OTLP/HTTP protobuf, and on failure backs off. A batch that could
//! not be sent goes back at the front of its bounded queue, where newer data pushes it out
//! again if the collector stays away: memory stays fixed and the loss is counted.
//!
//! Failures are reported twice, and no more often: one log line when a signal starts failing
//! and one when it recovers, with the number of items lost between.

use super::config::{Signal, Target};
use super::status::Transition;
use super::{Pipeline, layer, metrics, process, proto};
use chrono::Utc;
use prost::Message;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// How long one source may take to read its figures.
const SOURCE_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a request failed, in a phrase that is safe to show.
enum Failure {
    /// Worth trying again with the same data.
    Retry(String),
    /// The collector will not take this data; trying again changes nothing.
    Refused(String),
}

pub struct Exporter {
    pipeline: Arc<Pipeline>,
    client: reqwest::Client,
}

impl Exporter {
    pub fn new(pipeline: Arc<Pipeline>) -> Result<Exporter, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let c = &pipeline.config;
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(c.timeout)
            .connect_timeout(c.timeout.min(Duration::from_secs(5)))
            .pool_max_idle_per_host(1)
            .user_agent(concat!("Probeward/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = &c.ca_file {
            let pem = std::fs::read(path).map_err(|e| {
                format!(
                    "OTEL_EXPORTER_OTLP_CERTIFICATE: cannot read {}: {e}",
                    path.display()
                )
            })?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|_| {
                "OTEL_EXPORTER_OTLP_CERTIFICATE: the file is not a PEM certificate".to_owned()
            })?;
            b = b.add_root_certificate(cert);
        }
        let client = b
            .build()
            .map_err(|e| format!("cannot build the telemetry HTTP client: {e}"))?;
        Ok(Exporter { pipeline, client })
    }

    /// Start one task per configured signal.
    pub fn spawn(self: &Arc<Self>, stop: &watch::Sender<bool>) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        let c = &self.pipeline.config;
        if c.wants(Signal::Traces) {
            let me = self.clone();
            let stop = stop.subscribe();
            tasks.push(tokio::spawn(me.run_queue(
                Signal::Traces,
                |p| &p.spans,
                |p, spans| {
                    proto::ExportTraceServiceRequest {
                        resource_spans: vec![proto::ResourceSpans {
                            resource: Some(p.resource()),
                            scope_spans: vec![proto::ScopeSpans {
                                scope: Some(scope()),
                                spans: spans.to_vec(),
                            }],
                        }],
                    }
                    .encode_to_vec()
                },
                stop,
            )));
        }
        if c.wants(Signal::Logs) {
            let me = self.clone();
            let stop = stop.subscribe();
            tasks.push(tokio::spawn(me.run_queue(
                Signal::Logs,
                |p| &p.logs,
                |p, records| {
                    proto::ExportLogsServiceRequest {
                        resource_logs: vec![proto::ResourceLogs {
                            resource: Some(p.resource()),
                            scope_logs: vec![proto::ScopeLogs {
                                scope: Some(scope()),
                                log_records: records.to_vec(),
                            }],
                        }],
                    }
                    .encode_to_vec()
                },
                stop,
            )));
        }
        if c.wants(Signal::Metrics) {
            let me = self.clone();
            let stop = stop.subscribe();
            tasks.push(tokio::spawn(me.run_metrics(stop)));
        }
        tasks
    }

    async fn post(&self, signal: Signal, body: Vec<u8>) -> Result<(), Failure> {
        let Some(Target { url, headers }) = self.pipeline.config.targets.get(&signal) else {
            return Ok(());
        };
        let mut req = self
            .client
            .post(url.clone())
            .header("content-type", "application/x-protobuf");
        for (k, v) in headers.iter() {
            req = req.header(k, v);
        }
        let timeout_s = self.pipeline.config.timeout.as_secs_f64();
        match req.body(body).send().await {
            Err(e) if e.is_timeout() => {
                Err(Failure::Retry(format!("no answer within {timeout_s:.0} s")))
            }
            Err(e) if e.is_connect() => Err(Failure::Retry("cannot connect".into())),
            Err(_) => Err(Failure::Retry("the request failed".into())),
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) => {
                let code = r.status().as_u16();
                let why = format!("HTTP {code}");
                // The collector's own advice for a busy or restarting service.
                if matches!(code, 429 | 502 | 503 | 504) {
                    Err(Failure::Retry(why))
                } else {
                    Err(Failure::Refused(why))
                }
            }
        }
    }

    fn succeeded(&self, signal: Signal) {
        let p = &self.pipeline;
        if let Transition::Recovered { since, lost } =
            p.health.ok(signal, Utc::now(), p.dropped_for(signal))
        {
            tracing::info!(
                signal = signal.as_str(),
                host = %p.config.host_label(),
                failing_for_secs = (Utc::now() - since).num_seconds(),
                lost,
                "telemetry export recovered"
            );
        }
    }

    fn failed(&self, signal: Signal, why: &str) {
        let p = &self.pipeline;
        if let Transition::Failing = p
            .health
            .failed(signal, Utc::now(), why, p.dropped_for(signal))
        {
            tracing::warn!(
                signal = signal.as_str(),
                host = %p.config.host_label(),
                reason = why,
                "telemetry export is failing; the oldest data is dropped when the queue is full \
                 (one more line follows when it recovers)"
            );
        }
    }

    async fn run_queue<T: Send + 'static>(
        self: Arc<Self>,
        signal: Signal,
        queue: fn(&Pipeline) -> &super::queue::BoundedQueue<T>,
        encode: fn(&Pipeline, &[T]) -> Vec<u8>,
        mut stop: watch::Receiver<bool>,
    ) {
        let p = self.pipeline.clone();
        let q = queue(&p);
        let mut backoff = Duration::ZERO;
        loop {
            let wait = p.config.batch_delay.max(backoff);
            let stopping = tokio::select! {
                () = tokio::time::sleep(wait) => false,
                // A full batch need not wait out the timer, unless the collector is failing.
                () = q.ready.notified(), if backoff.is_zero() => false,
                _ = stop.changed() => true,
            };
            while !(q.is_empty()) {
                let batch = q.take(p.config.batch_size);
                let n = batch.len();
                match self.post(signal, encode(&p, &batch)).await {
                    Ok(()) => {
                        backoff = Duration::ZERO;
                        self.succeeded(signal);
                    }
                    Err(f) => {
                        backoff = (backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
                        match f {
                            Failure::Retry(why) => {
                                q.requeue_front(batch);
                                self.failed(signal, &why);
                            }
                            Failure::Refused(why) => {
                                q.count_dropped(n);
                                self.failed(signal, &why);
                            }
                        }
                        break;
                    }
                }
                if stopping && *stop.borrow() {
                    // One batch at shutdown is the flush; the rest is not worth the wait.
                    break;
                }
            }
            // A signal that is failing and has nothing queued (a quiet one, or one whose batches
            // were refused) would otherwise never learn that the collector is back: an empty
            // request, which every collector accepts, finds out.
            if !stopping && !backoff.is_zero() && q.is_empty() {
                match self.post(signal, encode(&p, &[])).await {
                    Ok(()) => {
                        backoff = Duration::ZERO;
                        self.succeeded(signal);
                    }
                    Err(Failure::Retry(why) | Failure::Refused(why)) => {
                        backoff = (backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
                        self.failed(signal, &why);
                    }
                }
            }
            if stopping {
                return;
            }
        }
    }

    async fn gather(&self) -> Vec<proto::Metric> {
        let p = &self.pipeline;
        let mut batch = metrics::Batch::new(layer::now_nanos(), p.started_nanos);
        p.instruments.collect(&mut batch);
        for s in p.sources() {
            // A source that hangs (a database that does not answer) costs its own figures only.
            let _ = tokio::time::timeout(SOURCE_TIMEOUT, s.gather(&mut batch)).await;
        }
        process::gather(&mut batch);
        sources_own(p, &mut batch);
        batch.finish()
    }

    async fn export_metrics(&self) {
        let p = &self.pipeline;
        let body = proto::ExportMetricsServiceRequest {
            resource_metrics: vec![proto::ResourceMetrics {
                resource: Some(p.resource()),
                scope_metrics: vec![proto::ScopeMetrics {
                    scope: Some(scope()),
                    metrics: self.gather().await,
                }],
            }],
        }
        .encode_to_vec();
        match self.post(Signal::Metrics, body).await {
            Ok(()) => self.succeeded(Signal::Metrics),
            Err(Failure::Retry(w) | Failure::Refused(w)) => self.failed(Signal::Metrics, &w),
        }
    }

    async fn run_metrics(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(self.pipeline.config.metric_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate: the collector learns of the process at once.
        loop {
            tokio::select! {
                _ = tick.tick() => self.export_metrics().await,
                _ = stop.changed() => {
                    self.export_metrics().await;
                    return;
                }
            }
        }
    }
}

fn scope() -> proto::InstrumentationScope {
    proto::InstrumentationScope {
        name: "probeward".to_owned(),
        version: crate::VERSION.to_owned(),
    }
}

/// The export machinery's own figures, and the build.
fn sources_own(p: &Pipeline, b: &mut metrics::Batch) {
    for s in [Signal::Traces, Signal::Logs] {
        b.sum(
            &DROPPED,
            vec![metrics::kv("probeward.telemetry.signal", s.as_str())],
            p.dropped_for(s),
        );
    }
    for s in p.config.signals() {
        b.sum(
            &FAILURES,
            vec![metrics::kv("probeward.telemetry.signal", s.as_str())],
            p.health.failures(s),
        );
    }
    b.gauge(
        &BUILD,
        vec![metrics::kv("probeward.version", crate::VERSION)],
        1_i64,
    );
}

const DROPPED: metrics::Def = metrics::Def {
    name: "probeward.telemetry.dropped",
    unit: "{item}",
    description: "Spans and log records discarded because the queue was full or the collector refused them",
};
const FAILURES: metrics::Def = metrics::Def {
    name: "probeward.telemetry.export.failures",
    unit: "{request}",
    description: "Export requests that failed, by signal",
};
const BUILD: metrics::Def = metrics::Def {
    name: "probeward.build.info",
    unit: "1",
    description: "Always 1; the version is an attribute",
};
