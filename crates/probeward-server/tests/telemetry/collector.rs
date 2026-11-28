//! A collector for tests: an HTTP server on a free local port that decodes what the exporter
//! posts with the same message types the exporter encodes with, and can be told to misbehave.

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::any;
use probeward_server::telemetry::proto::{
    ExportLogsServiceRequest, ExportMetricsServiceRequest, ExportTraceServiceRequest, KeyValue,
    LogRecord, Metric, Resource, Span, any_value,
};
use prost::Message;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Accept everything.
    Ok,
    /// Answer every request with this status.
    Status(u16),
    /// Accept the connection and the request, and never answer.
    BlackHole,
}

#[derive(Clone, Debug)]
pub struct Received {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

struct Inner {
    mode: Mutex<Mode>,
    received: Mutex<Vec<Received>>,
    hits: AtomicU64,
}

pub struct Collector {
    pub addr: std::net::SocketAddr,
    inner: Arc<Inner>,
    task: tokio::task::JoinHandle<()>,
}

async fn handle(State(inner): State<Arc<Inner>>, req: Request) -> Response {
    inner.hits.fetch_add(1, Ordering::Relaxed);
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 64 << 20)
        .await
        .unwrap_or_default();
    let mode = *inner.mode.lock().expect("lock");
    if mode == Mode::BlackHole {
        std::future::pending::<()>().await;
    }
    if let Ok(mut r) = inner.received.lock() {
        r.push(Received {
            path: parts.uri.path().to_owned(),
            headers: parts
                .headers
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_owned(),
                        v.to_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect(),
            body: bytes.to_vec(),
        });
    }
    let status = match mode {
        Mode::Status(s) => StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        _ => StatusCode::OK,
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/x-protobuf")
        .body(Body::empty())
        .expect("response")
}

impl Collector {
    pub async fn start(mode: Mode) -> Collector {
        let inner = Arc::new(Inner {
            mode: Mutex::new(mode),
            received: Mutex::new(Vec::new()),
            hits: AtomicU64::new(0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = Router::new()
            .fallback(any(handle))
            .with_state(inner.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Collector { addr, inner, task }
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn set_mode(&self, m: Mode) {
        *self.inner.mode.lock().expect("lock") = m;
    }

    /// Requests that reached the server, answered or not.
    pub fn hits(&self) -> u64 {
        self.inner.hits.load(Ordering::Relaxed)
    }

    pub fn requests(&self) -> Vec<Received> {
        self.inner.received.lock().expect("lock").clone()
    }

    pub fn spans(&self) -> Vec<Span> {
        self.requests()
            .iter()
            .filter(|r| r.path == "/v1/traces")
            .filter_map(|r| ExportTraceServiceRequest::decode(r.body.as_slice()).ok())
            .flat_map(|r| r.resource_spans)
            .flat_map(|r| r.scope_spans)
            .flat_map(|s| s.spans)
            .collect()
    }

    pub fn logs(&self) -> Vec<LogRecord> {
        self.requests()
            .iter()
            .filter(|r| r.path == "/v1/logs")
            .filter_map(|r| ExportLogsServiceRequest::decode(r.body.as_slice()).ok())
            .flat_map(|r| r.resource_logs)
            .flat_map(|r| r.scope_logs)
            .flat_map(|s| s.log_records)
            .collect()
    }

    /// The metrics of the latest export that carried any.
    pub fn latest_metrics(&self) -> Vec<Metric> {
        self.requests()
            .iter()
            .rev()
            .filter(|r| r.path == "/v1/metrics")
            .filter_map(|r| ExportMetricsServiceRequest::decode(r.body.as_slice()).ok())
            .map(|r| {
                r.resource_metrics
                    .into_iter()
                    .flat_map(|r| r.scope_metrics)
                    .flat_map(|s| s.metrics)
                    .collect::<Vec<_>>()
            })
            .find(|m| !m.is_empty())
            .unwrap_or_default()
    }

    pub fn resources(&self) -> Vec<Resource> {
        let mut out = Vec::new();
        for r in self.requests() {
            match r.path.as_str() {
                "/v1/traces" => {
                    if let Ok(m) = ExportTraceServiceRequest::decode(r.body.as_slice()) {
                        out.extend(m.resource_spans.into_iter().filter_map(|r| r.resource));
                    }
                }
                "/v1/metrics" => {
                    if let Ok(m) = ExportMetricsServiceRequest::decode(r.body.as_slice()) {
                        out.extend(m.resource_metrics.into_iter().filter_map(|r| r.resource));
                    }
                }
                "/v1/logs" => {
                    if let Ok(m) = ExportLogsServiceRequest::decode(r.body.as_slice()) {
                        out.extend(m.resource_logs.into_iter().filter_map(|r| r.resource));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Every body and path received, as text, for searching for what must not be there.
    /// (Request headers are left out: the exporter's own authorisation header is meant to be
    /// there.)
    pub fn everything_exported(&self) -> String {
        self.requests()
            .iter()
            .map(|r| format!("{}\n{}", r.path, String::from_utf8_lossy(&r.body)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Poll until `f` holds, for at most `secs`.
    pub async fn wait_for(&self, secs: u64, mut f: impl FnMut(&Collector) -> bool) -> bool {
        let end = std::time::Instant::now() + Duration::from_secs(secs);
        while std::time::Instant::now() < end {
            if f(self) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        f(self)
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The string value of an attribute.
pub fn attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.key == key)
        .and_then(|a| match &a.value {
            Some(v) => match &v.value {
                Some(any_value::Value::String(s)) => Some(s.as_str()),
                _ => None,
            },
            None => None,
        })
}
