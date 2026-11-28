//! The `tracing` layer that turns spans and events into OTLP spans and log records.
//!
//! Only spans created with the target [`SPAN_TARGET`] are exported, so the traces are exactly
//! the ones this crate chose to make: ordinary `tracing` spans elsewhere never leak into them.
//! Every event the log filter lets through becomes a log record, tagged with the trace and span
//! it happened in.
//!
//! The layer does no I/O and takes no long lock: it builds a protobuf message and pushes it on a
//! bounded queue (see [`super::queue`]).

use super::Pipeline;
use super::config::RootSampler;
use super::proto::{self, AnyValue, KeyValue, any_value};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

/// The target of every span that is exported. When telemetry is off nothing enables this
/// target, so creating such a span costs one cached check.
pub const SPAN_TARGET: &str = "probeward_otel";

/// Targets whose events are never exported as logs: our own exporter and the HTTP stack it
/// uses, so that exporting cannot produce telemetry about itself.
const NO_LOGS: &[&str] = &[
    "probeward_server::telemetry",
    "hyper",
    "hyper_util",
    "reqwest",
    "h2",
    "rustls",
    "tokio_rustls",
];

pub fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Without randomness ids repeat; that harms the traces, not the product.
    if getrandom::fill(&mut b).is_err() {
        b = [1; N];
    }
    if b.iter().all(|x| *x == 0) {
        b[N - 1] = 1;
    }
    b
}

/// A W3C `traceparent` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceParent {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub sampled: bool,
}

impl TraceParent {
    pub fn parse(s: &str) -> Option<TraceParent> {
        let mut parts = s.trim().split('-');
        let version = parts.next()?;
        let trace = parts.next()?;
        let span = parts.next()?;
        let flags = parts.next()?;
        if version.len() != 2 || version == "ff" || trace.len() != 32 || span.len() != 16 {
            return None;
        }
        // Version 00 has exactly four fields; later versions may add more.
        if version == "00" && parts.next().is_some() {
            return None;
        }
        let mut t = [0u8; 16];
        let mut sp = [0u8; 8];
        decode_hex(trace, &mut t)?;
        decode_hex(span, &mut sp)?;
        let mut f = [0u8; 1];
        decode_hex(flags, &mut f)?;
        if t == [0; 16] || sp == [0; 8] {
            return None;
        }
        Some(TraceParent {
            trace_id: t,
            span_id: sp,
            sampled: f[0] & 1 == 1,
        })
    }

    pub fn header(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            hex(&self.trace_id),
            hex(&self.span_id),
            u8::from(self.sampled)
        )
    }
}

fn decode_hex(s: &str, out: &mut [u8]) -> Option<()> {
    if s.len() != out.len() * 2 || !s.is_ascii() {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(())
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// What a child needs of its parent.
#[derive(Clone, Copy)]
struct Ids {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    sampled: bool,
}

struct Recording {
    name: String,
    kind: i32,
    parent: Option<[u8; 8]>,
    start_nanos: u64,
    started: Instant,
    attrs: Vec<KeyValue>,
    error: Option<String>,
}

struct SpanData {
    ids: Ids,
    /// Present only for a sampled span.
    rec: Option<Recording>,
}

/// Collects a span's or event's fields, taking the ones with a meaning of their own aside.
#[derive(Default)]
struct Fields {
    attrs: Vec<KeyValue>,
    message: Option<String>,
    name: Option<String>,
    traceparent: Option<String>,
    error: Option<String>,
    kind: Option<String>,
}

impl Fields {
    fn text(&mut self, f: &Field, v: String) {
        match f.name() {
            "message" => self.message = Some(v),
            "otel.name" => self.name = Some(v),
            "otel.error" => self.error = Some(v),
            "otel.kind" => self.kind = Some(v),
            "traceparent" => self.traceparent = Some(v),
            // Fields the `log` crate's bridge adds describe the bridge, not the event.
            n if n.starts_with("log.") => {}
            n => self.attrs.push(KeyValue::string(n, v)),
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, f: &Field, v: &str) {
        self.text(f, v.to_owned());
    }
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        self.text(f, format!("{v:?}"));
    }
    fn record_i64(&mut self, f: &Field, v: i64) {
        self.attrs.push(KeyValue::int(f.name(), v));
    }
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.attrs.push(KeyValue::int(
            f.name(),
            i64::try_from(v).unwrap_or(i64::MAX),
        ));
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.attrs.push(KeyValue::boolean(f.name(), v));
    }
    fn record_f64(&mut self, f: &Field, v: f64) {
        self.attrs.push(KeyValue::double(f.name(), v));
    }
}

pub struct TelemetryLayer {
    pipeline: Arc<Pipeline>,
    traces: bool,
    logs: bool,
}

impl TelemetryLayer {
    pub fn new(pipeline: Arc<Pipeline>, traces: bool, logs: bool) -> Self {
        TelemetryLayer {
            pipeline,
            traces,
            logs,
        }
    }
}

/// The head sampler's decision for a trace id, following the specification's rule for ratios:
/// the low 63 bits of the trace id against the ratio.
fn root_decision(root: RootSampler, trace_id: &[u8; 16]) -> bool {
    match root {
        RootSampler::On => true,
        RootSampler::Off => false,
        RootSampler::Ratio(r) if r >= 1.0 => true,
        RootSampler::Ratio(r) if r <= 0.0 => false,
        RootSampler::Ratio(r) => {
            let mut low = [0u8; 8];
            low.copy_from_slice(&trace_id[8..]);
            let x = u64::from_be_bytes(low) >> 1;
            (x as f64) < r * (1u64 << 63) as f64
        }
    }
}

impl<S> Layer<S> for TelemetryLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if !self.traces || attrs.metadata().target() != SPAN_TARGET {
            return;
        }
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut f = Fields::default();
        attrs.record(&mut f);
        let local = span
            .scope()
            .skip(1)
            .find_map(|s| s.extensions().get::<SpanData>().map(|d| d.ids));
        let sampler = self.pipeline.config.sampler;
        let (trace_id, parent, sampled) =
            match (local, f.traceparent.as_deref().and_then(TraceParent::parse)) {
                (Some(p), _) => (p.trace_id, Some(p.span_id), p.sampled),
                (None, Some(remote)) => {
                    let sampled = if sampler.parent_based {
                        remote.sampled
                    } else {
                        root_decision(sampler.root, &remote.trace_id)
                    };
                    (remote.trace_id, Some(remote.span_id), sampled)
                }
                (None, None) => {
                    let t = random::<16>();
                    (t, None, root_decision(sampler.root, &t))
                }
            };
        let ids = Ids {
            trace_id,
            span_id: random::<8>(),
            sampled,
        };
        let rec = sampled.then(|| Recording {
            name: f
                .name
                .take()
                .unwrap_or_else(|| attrs.metadata().name().to_owned()),
            kind: if f.kind.as_deref() == Some("server") {
                proto::span_kind::SERVER
            } else {
                proto::span_kind::INTERNAL
            },
            parent,
            start_nanos: now_nanos(),
            started: Instant::now(),
            attrs: std::mem::take(&mut f.attrs),
            error: f.error.take(),
        });
        span.extensions_mut().insert(SpanData { ids, rec });
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut ext = span.extensions_mut();
        let Some(SpanData { rec: Some(rec), .. }) = ext.get_mut::<SpanData>() else {
            return;
        };
        let mut f = Fields::default();
        values.record(&mut f);
        if let Some(n) = f.name {
            rec.name = n;
        }
        if f.error.is_some() {
            rec.error = f.error;
        }
        rec.attrs.append(&mut f.attrs);
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let Some(data) = span.extensions_mut().remove::<SpanData>() else {
            return;
        };
        let Some(rec) = data.rec else {
            return;
        };
        let end =
            rec.start_nanos + u64::try_from(rec.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.pipeline.spans.push(proto::Span {
            trace_id: data.ids.trace_id.to_vec(),
            span_id: data.ids.span_id.to_vec(),
            parent_span_id: rec.parent.map(|p| p.to_vec()).unwrap_or_default(),
            name: rec.name,
            kind: rec.kind,
            start_time_unix_nano: rec.start_nanos,
            end_time_unix_nano: end,
            attributes: rec.attrs,
            status: rec.error.map(|message| proto::SpanStatus {
                message,
                code: proto::status_code::ERROR,
            }),
        });
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !self.logs || NO_LOGS.iter().any(|p| meta.target().starts_with(p)) {
            return;
        }
        let mut f = Fields::default();
        event.record(&mut f);
        let ids = ctx.event_scope(event).and_then(|scope| {
            scope
                .into_iter()
                .find_map(|s| s.extensions().get::<SpanData>().map(|d| d.ids))
        });
        let (severity_number, severity_text) = match *meta.level() {
            Level::TRACE => (1, "TRACE"),
            Level::DEBUG => (5, "DEBUG"),
            Level::INFO => (9, "INFO"),
            Level::WARN => (13, "WARN"),
            Level::ERROR => (17, "ERROR"),
        };
        let mut attributes = f.attrs;
        attributes.push(KeyValue::string("code.namespace", meta.target()));
        let now = now_nanos();
        self.pipeline.logs.push(proto::LogRecord {
            time_unix_nano: now,
            observed_time_unix_nano: now,
            severity_number,
            severity_text: severity_text.to_owned(),
            body: Some(AnyValue {
                value: Some(any_value::Value::String(f.message.unwrap_or_default())),
            }),
            attributes,
            flags: ids.map_or(0, |i| u32::from(i.sampled)),
            trace_id: ids.map(|i| i.trace_id.to_vec()).unwrap_or_default(),
            span_id: ids.map(|i| i.span_id.to_vec()).unwrap_or_default(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parses_and_formats() {
        let h = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let p = TraceParent::parse(h).expect("valid");
        assert!(p.sampled);
        assert_eq!(p.header(), h);
        assert!(
            !TraceParent::parse(&h.replace("-01", "-00"))
                .expect("valid")
                .sampled
        );
        for bad in [
            "",
            "garbage",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        ] {
            assert!(TraceParent::parse(bad).is_none(), "{bad}");
        }
        // A later version may add fields; the first four still count.
        assert!(
            TraceParent::parse("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x")
                .is_some()
        );
    }

    #[test]
    fn the_ratio_sampler_keeps_about_the_right_share() {
        let mut kept = 0;
        for _ in 0..20_000 {
            if root_decision(RootSampler::Ratio(0.1), &random::<16>()) {
                kept += 1;
            }
        }
        assert!((1_500..2_500).contains(&kept), "kept {kept} of 20000");
        assert!(root_decision(RootSampler::Ratio(1.0), &random::<16>()));
        assert!(!root_decision(RootSampler::Ratio(0.0), &random::<16>()));
        assert!(!root_decision(RootSampler::Off, &random::<16>()));
    }
}
