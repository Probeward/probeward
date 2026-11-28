//! A process-wide subscriber whose telemetry layer can be swapped per test, and a way to start
//! export against a test collector. Tests that export hold [`serial`] for their whole length:
//! the exporter is one per process, as in production.

use probeward_server::telemetry::config::{Role, TelemetryConfig};
use probeward_server::telemetry::{self, Telemetry, TelemetryLayer};
use std::sync::{Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry, reload};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Handle = reload::Handle<Option<TelemetryLayer>, Registry>;
static HANDLE: OnceLock<Handle> = OnceLock::new();

pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().await;
    verbose(true);
    g
}

static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Log at `trace` (everything an administrator could ask for) or only at `info`, which is what
/// a test of timing wants.
pub fn verbose(on: bool) {
    VERBOSE.store(on, std::sync::atomic::Ordering::Relaxed);
}

static EXPORT_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What the exporter said about itself, one line per event.
pub fn export_lines() -> Vec<String> {
    EXPORT_LINES.lock().map(|l| l.clone()).unwrap_or_default()
}

pub fn clear_export_lines() {
    if let Ok(mut l) = EXPORT_LINES.lock() {
        l.clear();
    }
}

struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?} ", f.name()));
    }
}

struct CaptureExporterLog;

impl<S: tracing::Subscriber> Layer<S> for CaptureExporterLog {
    fn on_event(&self, e: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let mut t = Text(String::new());
        e.record(&mut t);
        if let Ok(mut l) = EXPORT_LINES.lock() {
            l.push(t.0);
        }
    }
}

fn handle() -> &'static Handle {
    HANDLE.get_or_init(|| {
        let (layer, handle) = reload::Layer::new(None::<TelemetryLayer>);
        tracing_subscriber::registry()
            .with(layer.with_filter(filter_fn(|m| {
                m.target() == telemetry::SPAN_TARGET
                    || VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
                    || *m.level() <= tracing::Level::INFO
            })))
            .with(CaptureExporterLog.with_filter(filter_fn(|m| {
                m.target().starts_with("probeward_server::telemetry")
            })))
            .init();
        handle
    })
}

/// Start export from `pairs`, as the environment would give them. The layer is live for
/// whatever runs next; call [`Session::finish`] to flush and uninstall it.
pub struct Session {
    pub telemetry: Telemetry,
}

impl Session {
    pub fn start(pairs: &[(&str, &str)]) -> Result<Session, String> {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let config = TelemetryConfig::parse(Role::Core, &|k| m.get(k).cloned())?;
        let (layer, telemetry) = telemetry::init(config).ok_or("telemetry is off")?;
        let h = handle();
        h.reload(Some(layer)).map_err(|e| e.to_string())?;
        telemetry.start()?;
        Ok(Session { telemetry })
    }

    pub async fn finish(self) {
        self.telemetry.shutdown().await;
        let _ = handle().reload(None);
    }
}

/// Make sure the subscriber is installed even in a test that exports nothing.
pub fn install() {
    let _ = handle();
}
