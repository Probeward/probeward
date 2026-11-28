//! The `prometheus` sensor: scrape a `/metrics` endpoint and map chosen series to channels.

use super::web_common::{
    Header, Scheme, SecretUse, apply_tls, auth_header, header_pairs, request_for, require_ok, send,
    validate_fingerprint, validate_path, validate_plain_headers, validate_secret_use,
};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health};
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Series read from one scrape, at most. A target that exposes more is refused rather than
/// partly read.
pub const MAX_SERIES: usize = 100_000;
const DEFAULT_MAX_BODY: u32 = 4 * 1024 * 1024;
const MAX_BODY: u32 = 16 * 1024 * 1024;
const MAX_SELECTIONS: usize = 50;
const RESERVED: &[&str] = &["scrape_ms", "series_total"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    /// Equal to the value.
    Eq,
    /// Not equal.
    Ne,
    /// Matches the regular expression (anchored, as in PromQL).
    Re,
    /// Does not match the regular expression.
    Nre,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabelMatcher {
    pub label: String,
    pub op: MatchOp,
    pub value: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    /// Exactly one series must match; more is an error, so a label that changes meaning is noticed.
    #[default]
    Single,
    Sum,
    Min,
    Max,
    Avg,
    /// The number of matching series.
    Count,
}

fn default_true() -> bool {
    true
}
fn default_scale() -> f64 {
    1.0
}

/// One channel: which series, and how to turn them into a number.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters. History is
    /// stored under it, so do not change it.
    pub key: String,
    /// The metric name, for example `node_load1` or `http_requests_total`.
    pub metric: String,
    /// Label matchers; all must hold.
    #[serde(default)]
    pub labels: Vec<LabelMatcher>,
    /// What to do when several series match.
    #[serde(default)]
    pub aggregate: Aggregate,
    /// Report the increase per second of a counter, from the previous scrape, instead of its
    /// value. The first scrape, and a scrape after the counter went down, give an unknown
    /// value.
    #[serde(default)]
    pub rate: bool,
    /// Multiply the value by this (for example `1000` to turn seconds into milliseconds).
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// A missing series makes the sensor Down. With `false` the channel is just unknown.
    #[serde(default = "default_true")]
    pub required: bool,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `ms`, `B`, `%` or `s`. Without it, the
    /// unit a Prometheus base-unit suffix of the metric name implies (`_bytes`, `_seconds`,
    /// `_celsius`) is used when `scale` is 1; otherwise the channel has no unit.
    #[serde(default)]
    pub unit: Option<String>,
}

fn default_path() -> String {
    "/metrics".into()
}
fn default_scheme() -> Scheme {
    Scheme::Http
}
fn default_max_body() -> u32 {
    DEFAULT_MAX_BODY
}

/// Parameters of the `prometheus` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrometheusParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port of the exporter. Defaults to 80 for http and 443 for https; most exporters
    /// listen on their own port, so set it.
    #[serde(default)]
    pub port: Option<u16>,
    /// Request path and query, starting with `/`.
    #[serde(default = "default_path")]
    pub path: String,
    /// Verify the server certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. See `openssl x509 -noout -fingerprint -sha256`.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Extra request headers. Not for credentials.
    #[serde(default)]
    pub headers: Vec<Header>,
    /// How to send the `secret` credential, for example `{"type": "bearer"}`.
    #[serde(default)]
    pub auth: Option<SecretUse>,
    /// The series to turn into channels (1 to 50).
    pub select: Vec<Selection>,
    /// The most response body to read, in bytes. A bigger response fails the poll.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u32,
}

pub struct Prometheus;

fn compile_anchored(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(&format!("^(?:{pattern})$"))
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .nest_limit(50)
        .build()
}

fn valid_metric_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 200
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        && !n.starts_with(|c: char| c.is_ascii_digit())
}

pub(crate) fn valid_channel_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 40
        && k.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl KindSpec for Prometheus {
    const KIND: &'static str = "prometheus";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    type Params = PrometheusParams;
    const DECLARES_CHANNELS: bool = true;

    fn validate(p: &PrometheusParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_path("path", &p.path)?;
        validate_plain_headers("headers", &p.headers)?;
        if let Some(a) = &p.auth {
            validate_secret_use("auth", a)?;
        }
        if !(1024..=MAX_BODY).contains(&p.max_body_bytes) {
            return Err(ParamError::field(
                "max_body_bytes",
                format!("must be between 1024 and {MAX_BODY}"),
            ));
        }
        if p.select.is_empty() || p.select.len() > MAX_SELECTIONS {
            return Err(ParamError::field(
                "select",
                format!("needs 1 to {MAX_SELECTIONS} entries"),
            ));
        }
        let mut keys = BTreeSet::new();
        for s in &p.select {
            if !valid_channel_key(&s.key) {
                return Err(ParamError::field(
                    "select",
                    format!(
                        "channel key {:?} must be 1 to 40 characters of a-z, 0-9 and `_`",
                        s.key
                    ),
                ));
            }
            if RESERVED.contains(&s.key.as_str()) {
                return Err(ParamError::field(
                    "select",
                    format!("channel key `{}` is reserved", s.key),
                ));
            }
            if !keys.insert(&s.key) {
                return Err(ParamError::field(
                    "select",
                    format!("channel key `{}` is used twice", s.key),
                ));
            }
            if !valid_metric_name(&s.metric) {
                return Err(ParamError::field(
                    "select",
                    format!("{:?} is not a metric name", s.metric),
                ));
            }
            if !s.scale.is_finite() || s.scale == 0.0 {
                return Err(ParamError::field(
                    "select",
                    format!("channel {}: `scale` must be a non-zero number", s.key),
                ));
            }
            if s.labels.len() > 8 {
                return Err(ParamError::field(
                    "select",
                    format!("channel {}: at most 8 label matchers", s.key),
                ));
            }
            if s.rate && s.aggregate == Aggregate::Count {
                return Err(ParamError::field(
                    "select",
                    format!("channel {}: a count has no rate", s.key),
                ));
            }
            for m in &s.labels {
                if m.label.is_empty()
                    || !m
                        .label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    || m.value.len() > 500
                {
                    return Err(ParamError::field(
                        "select",
                        format!("channel {}: bad label matcher on {:?}", s.key, m.label),
                    ));
                }
                if matches!(m.op, MatchOp::Re | MatchOp::Nre) {
                    compile_anchored(&m.value).map_err(|e| {
                        ParamError::field(
                            "select",
                            format!("channel {}: label {:?}: {e}", s.key, m.label),
                        )
                    })?;
                }
            }
        }
        Ok(())
    }

    fn declared_channels(p: &PrometheusParams) -> Vec<ChannelDescriptor> {
        p.select.iter().map(descriptor_of).collect()
    }

    fn identity(p: &PrometheusParams) -> String {
        let first = p.select.first().map(|s| s.metric.as_str()).unwrap_or("");
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        format!("prometheus:{port}{}:{first}:{}", p.path, p.select.len())
    }

    fn build(p: PrometheusParams) -> Box<dyn Sensor> {
        Box::new(PrometheusSensor(p))
    }
}

struct PrometheusSensor(PrometheusParams);

/// The unit Prometheus' naming conventions imply for a metric, when the value is reported as
/// it is. A counter's rate of bytes is bytes per second; other rates and counts have no unit
/// the name can vouch for.
fn implied_unit(sel: &Selection) -> &'static str {
    if sel.scale != 1.0 || sel.aggregate == Aggregate::Count {
        return "";
    }
    let m = sel.metric.as_str();
    if sel.rate {
        return if m.ends_with("_bytes_total") || m.ends_with("_bytes") {
            "B/s"
        } else {
            ""
        };
    }
    if m.ends_with("_bytes") {
        "B"
    } else if m.ends_with("_seconds") {
        "s"
    } else if m.ends_with("_celsius") {
        "°C"
    } else if m.ends_with("_percent") {
        "%"
    } else {
        ""
    }
}

fn descriptor_of(sel: &Selection) -> ChannelDescriptor {
    let unit = sel.unit.as_deref().unwrap_or_else(|| implied_unit(sel));
    ChannelDescriptor::new(
        sel.key.as_str(),
        sel.name.as_deref().unwrap_or_default(),
        unit,
    )
}

// --------------------------------------------------------------------------------- parser

#[derive(Clone, PartialEq, Debug)]
pub struct Sample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

#[derive(Debug, PartialEq)]
pub struct Exposition {
    pub samples: Vec<Sample>,
    /// Lines that were neither comments nor samples.
    pub unreadable: usize,
}

fn parse_value(t: &str) -> Option<f64> {
    match t {
        "NaN" | "nan" => Some(f64::NAN),
        "+Inf" | "Inf" | "inf" | "+inf" => Some(f64::INFINITY),
        "-Inf" | "-inf" => Some(f64::NEG_INFINITY),
        _ => t.parse::<f64>().ok(),
    }
}

/// `name{a="b",c="d"} value [timestamp]`. Returns `None` for a line that is not a sample.
fn parse_line(line: &str) -> Option<Sample> {
    let line = line.trim();
    let name_end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(line.len());
    if name_end == 0 {
        return None;
    }
    let name = line[..name_end].to_owned();
    let mut rest = &line[name_end..];
    let mut labels = Vec::new();
    if let Some(r) = rest.strip_prefix('{') {
        let mut chars = r.char_indices().peekable();
        let mut end = None;
        loop {
            // label name
            while matches!(chars.peek(), Some((_, c)) if c.is_whitespace() || *c == ',') {
                chars.next();
            }
            match chars.peek() {
                Some((i, '}')) => {
                    end = Some(*i + 1);
                    break;
                }
                None => break,
                _ => {}
            }
            let mut lname = String::new();
            while let Some((_, c)) = chars.peek().copied() {
                if c == '=' {
                    break;
                }
                lname.push(c);
                chars.next();
            }
            chars.next()?; // '='
            while matches!(chars.peek(), Some((_, c)) if c.is_whitespace()) {
                chars.next();
            }
            if chars.next()?.1 != '"' {
                return None;
            }
            let mut value = String::new();
            loop {
                let (_, c) = chars.next()?;
                match c {
                    '"' => break,
                    '\\' => match chars.next()?.1 {
                        'n' => value.push('\n'),
                        '\\' => value.push('\\'),
                        '"' => value.push('"'),
                        other => {
                            value.push('\\');
                            value.push(other);
                        }
                    },
                    c => value.push(c),
                }
            }
            labels.push((lname.trim().to_owned(), value));
        }
        rest = &r[end?..];
    }
    let mut fields = rest.split_whitespace();
    let value = parse_value(fields.next()?)?;
    // An optional timestamp, then possibly an exemplar (`# {...} v`), which is ignored.
    if let Some(ts) = fields.next()
        && ts != "#"
        && ts.parse::<f64>().is_err()
    {
        return None;
    }
    Some(Sample {
        name,
        labels,
        value,
    })
}

/// Parse the text exposition format (and the text form of OpenMetrics). Fails when more than
/// [`MAX_SERIES`] series are present.
pub fn parse_exposition(text: &str) -> Result<Exposition, String> {
    let mut samples = Vec::new();
    let mut unreadable = 0;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match parse_line(t) {
            Some(s) => {
                if samples.len() >= MAX_SERIES {
                    return Err(format!(
                        "more than {MAX_SERIES} series: the endpoint is too large to scrape; \
                         select a narrower exporter or path"
                    ));
                }
                samples.push(s);
            }
            None => unreadable += 1,
        }
    }
    Ok(Exposition {
        samples,
        unreadable,
    })
}

fn label_of<'a>(s: &'a Sample, name: &str) -> &'a str {
    s.labels
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

fn matches_all(s: &Sample, matchers: &[(LabelMatcher, Option<Regex>)]) -> bool {
    matchers.iter().all(|(m, re)| {
        let have = label_of(s, &m.label);
        match m.op {
            MatchOp::Eq => have == m.value,
            MatchOp::Ne => have != m.value,
            MatchOp::Re => re.as_ref().is_some_and(|r| r.is_match(have)),
            MatchOp::Nre => re.as_ref().is_none_or(|r| !r.is_match(have)),
        }
    })
}

/// A name matches itself, and a counter's `_total` form matches the bare name too, because
/// the OpenMetrics text format writes `foo_total` for the counter `foo`.
fn name_matches(have: &str, want: &str) -> bool {
    have == want
}

#[async_trait]
impl Sensor for PrometheusSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let auth = match auth_header(ctx, p.auth.as_ref()) {
            Ok(a) => a,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut req = match request_for(
            ctx,
            p.scheme,
            p.port,
            &p.path,
            step_timeout(ctx),
            p.max_body_bytes as usize,
        ) {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        apply_tls(&mut req, p.verify_tls, &p.tls_fingerprint);
        req.headers = header_pairs(&p.headers);
        req.headers.push((
            "Accept".into(),
            "text/plain;version=0.0.4;q=1,*/*;q=0.1".into(),
        ));
        req.headers.extend(auth);
        let resp = match send(ctx.clients.web.as_ref(), &req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        if let Err(e) = require_ok(&resp, "the exporter") {
            return PollOutput::from_error(e, previous);
        }
        if resp.truncated {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the response is larger than {} bytes; raise `max_body_bytes` or scrape a smaller endpoint",
                    p.max_body_bytes
                ),
                previous,
            );
        }
        let exposition = match parse_exposition(&resp.text()) {
            Ok(e) => e,
            Err(m) => return PollOutput::failed(FailureKind::Protocol, m, previous),
        };
        if exposition.samples.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the response holds no metrics (is this a Prometheus endpoint?)",
                previous,
            );
        }

        let prev_counters: BTreeMap<String, (f64, i64)> = previous
            .as_ref()
            .and_then(|s| s.get("counters"))
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| {
                        Some((
                            k.clone(),
                            (v.get("v")?.as_f64()?, v.get("at_ms")?.as_i64()?),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut counters = serde_json::Map::new();
        let now_ms = ctx.now.timestamp_millis();

        let mut channels = vec![
            ChannelValue::new("scrape_ms", ms(resp.elapsed)),
            ChannelValue::new("series_total", exposition.samples.len() as f64),
        ];
        let mut problems: Vec<String> = Vec::new();
        let mut shown: Vec<String> = Vec::new();
        for sel in &p.select {
            let matchers: Vec<(LabelMatcher, Option<Regex>)> = sel
                .labels
                .iter()
                .map(|m| {
                    let re = matches!(m.op, MatchOp::Re | MatchOp::Nre)
                        .then(|| compile_anchored(&m.value).ok())
                        .flatten();
                    (m.clone(), re)
                })
                .collect();
            let found: Vec<f64> = exposition
                .samples
                .iter()
                .filter(|s| name_matches(&s.name, &sel.metric) && matches_all(s, &matchers))
                .map(|s| s.value)
                .collect();
            if found.is_empty() {
                if sel.required {
                    problems.push(format!("no series matches {}", sel.metric));
                }
                channels.push(ChannelValue::unknown(sel.key.as_str()));
                continue;
            }
            let finite: Vec<f64> = found.iter().copied().filter(|v| v.is_finite()).collect();
            let value = match sel.aggregate {
                Aggregate::Single => {
                    if found.len() > 1 {
                        problems.push(format!(
                            "{} series match {}; narrow the label matchers or choose an aggregate",
                            found.len(),
                            sel.metric
                        ));
                        None
                    } else {
                        finite.first().copied()
                    }
                }
                Aggregate::Count => Some(found.len() as f64),
                _ if finite.is_empty() => None,
                Aggregate::Sum => Some(finite.iter().sum()),
                Aggregate::Min => finite.iter().copied().reduce(f64::min),
                Aggregate::Max => finite.iter().copied().reduce(f64::max),
                Aggregate::Avg => Some(finite.iter().sum::<f64>() / finite.len() as f64),
            };
            let value = if sel.rate {
                match value {
                    Some(v) => {
                        counters.insert(sel.key.clone(), json!({"v": v, "at_ms": now_ms}));
                        prev_counters.get(&sel.key).and_then(|(pv, pat)| {
                            let dt = now_ms - pat;
                            (v >= *pv && dt > 0).then(|| (v - pv) * 1000.0 / dt as f64)
                        })
                    }
                    None => None,
                }
            } else {
                value
            };
            let value = value.map(|v| v * sel.scale);
            if shown.len() < 4
                && let Some(v) = value
            {
                shown.push(format!("{}={}", sel.key, round(v)));
            }
            channels.push(match value {
                Some(v) => ChannelValue::new(sel.key.as_str(), v),
                None => ChannelValue::unknown(sel.key.as_str()),
            });
        }
        let note = if exposition.unreadable > 0 {
            format!(" ({} unreadable lines ignored)", exposition.unreadable)
        } else {
            String::new()
        };
        let state = Some(json!({"counters": counters}));
        if problems.is_empty() {
            PollOutput::ok(
                channels,
                None,
                Some(format!(
                    "{} series; {}{note}",
                    exposition.samples.len(),
                    shown.join(", ")
                )),
                state,
            )
        } else {
            PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(problems.join("; ")),
                state,
            )
        }
    }
}

fn round(v: f64) -> String {
    if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"# HELP node_load1 1m load average.
# TYPE node_load1 gauge
node_load1 0.52
# TYPE node_filesystem_avail_bytes gauge
node_filesystem_avail_bytes{device="/dev/sda1",mountpoint="/"} 1.5e+10
node_filesystem_avail_bytes{device="/dev/sdb1",mountpoint="/data"} 2.0e+11
# TYPE http_requests_total counter
http_requests_total{code="200",path="a\"b\\c"} 1027 1395066363000
http_requests_total{code="500"} 3
weird_value NaN
big +Inf
this is not a metric
# EOF
"#;

    #[test]
    fn parses_exposition_text() {
        let e = parse_exposition(SAMPLE).unwrap();
        assert_eq!(e.samples.len(), 7);
        assert_eq!(e.unreadable, 1);
        assert_eq!(e.samples[0].name, "node_load1");
        assert_eq!(e.samples[1].labels[1], ("mountpoint".into(), "/".into()));
        assert_eq!(e.samples[3].labels[1].1, "a\"b\\c");
        assert!(e.samples[5].value.is_nan());
        assert!(e.samples[6].value.is_infinite());
    }

    #[test]
    fn exemplars_and_timestamps_are_tolerated() {
        let s =
            parse_line(r#"req_total{a="b"} 5 1700000000 # {trace_id="x"} 1 1700000000"#).unwrap();
        assert_eq!(s.value, 5.0);
        assert!(parse_line("name{broken 1").is_none());
        assert!(parse_line("{a=\"b\"} 1").is_none());
    }

    fn selection(metric: &str) -> Selection {
        Selection {
            key: "k".into(),
            metric: metric.into(),
            labels: Vec::new(),
            aggregate: Aggregate::Single,
            rate: false,
            scale: 1.0,
            required: true,
            name: None,
            unit: None,
        }
    }

    #[test]
    fn declared_name_and_unit_win_and_base_unit_suffixes_are_implied() {
        let mut s = selection("node_filesystem_avail_bytes");
        let d = descriptor_of(&s);
        assert_eq!((d.name.as_str(), d.unit.as_str()), ("k", "B"));
        s.name = Some("Free space".into());
        s.unit = Some("GB".into());
        let d = descriptor_of(&s);
        assert_eq!((d.name.as_str(), d.unit.as_str()), ("Free space", "GB"));
        // A rate of bytes is bytes per second; a rate of anything else has no implied unit.
        let mut r = selection("net_receive_bytes_total");
        r.rate = true;
        assert_eq!(descriptor_of(&r).unit, "B/s");
        r.metric = "http_requests_total".into();
        assert_eq!(descriptor_of(&r).unit, "");
        // A scale means the value is no longer in the base unit, so nothing is implied.
        let mut t = selection("request_duration_seconds");
        assert_eq!(descriptor_of(&t).unit, "s");
        t.scale = 1000.0;
        assert_eq!(descriptor_of(&t).unit, "");
        t.unit = Some("milliseconds".into());
        assert_eq!(descriptor_of(&t).unit, "ms");
        assert_eq!(descriptor_of(&selection("node_load1")).unit, "");
        let mut c = selection("up_bytes");
        c.aggregate = Aggregate::Count;
        assert_eq!(descriptor_of(&c).unit, "");
    }

    #[test]
    fn hostile_names_are_cleaned() {
        let mut s = selection("m");
        s.name = Some("<b>Load</b>\u{7}\n".into());
        assert_eq!(descriptor_of(&s).name, "<b>Load</b>");
    }

    #[test]
    fn series_cap_is_enforced() {
        let text = "m 1\n".repeat(MAX_SERIES + 1);
        assert!(parse_exposition(&text).unwrap_err().contains("series"));
    }
}
