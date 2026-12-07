//! Notification delivery on PostgreSQL: the worker against a fake transport and a manual
//! clock, and the real channels against Mailpit and in-process receivers.

#[allow(dead_code, unused_macros)]
#[path = "../api/common.rs"]
mod common;

#[allow(dead_code)]
#[path = "../runtime/harness.rs"]
mod harness;

mod channels;
mod delivery;
mod grouping;
mod teams;

use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut b) = self.0.lock() {
            b.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

static LOGS: OnceLock<Captured> = OnceLock::new();

/// Capture every log line of this test binary, from the first call on. Global rather than
/// per test: callsites cache their interest, and every test's lines are worth searching.
pub fn capture_logs() {
    LOGS.get_or_init(|| {
        let c = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(c.clone())
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        c
    });
}

/// Everything logged so far.
pub fn logs() -> String {
    capture_logs();
    LOGS.get()
        .and_then(|c| {
            c.0.lock()
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        })
        .unwrap_or_default()
}

/// The published payload schema, with formats checked.
pub fn schema() -> jsonschema::Validator {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/webhook-payload.schema.json"
    );
    let text = std::fs::read_to_string(path).expect("the schema file");
    let v: serde_json::Value = serde_json::from_str(&text).expect("the schema is JSON");
    jsonschema::options()
        .should_validate_formats(true)
        .build(&v)
        .expect("the schema compiles")
}

/// Panic with every violation if `payload` does not match the published schema.
pub fn assert_valid(payload: &serde_json::Value) {
    let s = schema();
    let errors: Vec<String> = s
        .iter_errors(payload)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}\n{payload:#}");
}
