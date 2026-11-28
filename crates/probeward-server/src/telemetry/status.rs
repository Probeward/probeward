//! What the exporters report about themselves: for the log (one line when export starts failing,
//! one when it recovers) and for `GET /api/v1/system/status`.
//!
//! Nothing here keeps an error text from the network or from the collector: a failure is one of
//! a few fixed phrases, so a response body or a header can never reach the status page.

use super::config::Signal;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Mutex;
use utoipa::ToSchema;

#[derive(Default, Clone)]
struct SignalHealth {
    last_ok: Option<DateTime<Utc>>,
    failing_since: Option<DateTime<Utc>>,
    reason: Option<String>,
    /// Items lost to this signal's failures when it began to fail, to report the difference on
    /// recovery.
    dropped_at_failure: u64,
    failures: u64,
}

/// Per-signal outcome of the last exports.
pub struct Health {
    inner: Mutex<BTreeMap<Signal, SignalHealth>>,
}

/// A change worth a log line.
pub enum Transition {
    None,
    /// The signal began to fail.
    Failing,
    /// The signal works again; this many items were lost while it did not.
    Recovered {
        since: DateTime<Utc>,
        lost: u64,
    },
}

impl Health {
    pub fn new(signals: &[Signal]) -> Self {
        Health {
            inner: Mutex::new(
                signals
                    .iter()
                    .map(|s| (*s, SignalHealth::default()))
                    .collect(),
            ),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut BTreeMap<Signal, SignalHealth>) -> R) -> R {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    pub fn ok(&self, s: Signal, at: DateTime<Utc>, dropped_now: u64) -> Transition {
        self.with(|m| {
            let h = m.entry(s).or_default();
            h.last_ok = Some(at);
            h.reason = None;
            match h.failing_since.take() {
                Some(since) => Transition::Recovered {
                    since,
                    lost: dropped_now.saturating_sub(h.dropped_at_failure),
                },
                None => Transition::None,
            }
        })
    }

    pub fn failed(
        &self,
        s: Signal,
        at: DateTime<Utc>,
        reason: &str,
        dropped_now: u64,
    ) -> Transition {
        self.with(|m| {
            let h = m.entry(s).or_default();
            h.failures += 1;
            h.reason = Some(reason.to_owned());
            if h.failing_since.is_none() {
                h.failing_since = Some(at);
                h.dropped_at_failure = dropped_now;
                Transition::Failing
            } else {
                Transition::None
            }
        })
    }

    pub fn failures(&self, s: Signal) -> u64 {
        self.with(|m| m.get(&s).map_or(0, |h| h.failures))
    }

    fn summary(&self) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<String>) {
        self.with(|m| {
            let last_ok = m.values().filter_map(|h| h.last_ok).max();
            let failing = m
                .values()
                .filter(|h| h.failing_since.is_some())
                .min_by_key(|h| h.failing_since);
            (
                last_ok,
                failing.and_then(|h| h.failing_since),
                failing.and_then(|h| h.reason.clone()),
            )
        })
    }
}

/// The state of telemetry export, as the system status reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct TelemetryStatus {
    /// False unless an endpoint is configured; then nothing below is filled in.
    pub enabled: bool,
    /// `host` or `host:port` of the collector, never the path, a query or a header.
    pub endpoint: Option<String>,
    /// `traces`, `metrics` and `logs`, the ones that are sent.
    pub signals: Vec<String>,
    /// `off`, `starting` (nothing sent yet), `ok` or `failing`.
    #[schema(example = "ok")]
    pub state: String,
    /// When something was last delivered to the collector.
    pub last_export_at: Option<DateTime<Utc>>,
    /// Since when export has been failing, while it is.
    pub failing_since: Option<DateTime<Utc>>,
    /// Why, in a few words: `cannot connect`, `no answer in time`, `HTTP 500` and the like.
    pub failure: Option<String>,
    /// Spans and log records thrown away since start, because the queue was full or the
    /// collector refused them.
    pub dropped: u64,
}

impl TelemetryStatus {
    pub fn off() -> Self {
        TelemetryStatus {
            enabled: false,
            state: "off".into(),
            ..TelemetryStatus::default()
        }
    }

    pub(super) fn of(p: &super::Pipeline) -> Self {
        let (last_export_at, failing_since, failure) = p.health.summary();
        let state = if failing_since.is_some() {
            "failing"
        } else if last_export_at.is_some() {
            "ok"
        } else {
            "starting"
        };
        TelemetryStatus {
            enabled: true,
            endpoint: Some(p.config.host_label()),
            signals: p
                .config
                .signals()
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            state: state.into(),
            last_export_at,
            failing_since,
            failure,
            dropped: p.dropped(),
        }
    }
}
