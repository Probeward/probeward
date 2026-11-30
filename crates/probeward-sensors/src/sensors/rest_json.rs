//! The `rest_json` sensor: GET a JSON document and map values in it to channels.

use super::prometheus::valid_channel_key;
use super::web_common::{
    Header, Scheme, SecretUse, apply_tls, auth_header, header_pairs, request_for, require_ok, send,
    validate_fingerprint, validate_path, validate_plain_headers, validate_secret_use,
};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health, ValueLabel};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_CHANNELS: usize = 50;
const MAX_BODY: u32 = 8 * 1024 * 1024;
const RESERVED: &[&str] = &["response_ms"];

/// Turns a text or boolean value into a number, for states such as `"running"`.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValueMapping {
    /// The value in the document: a string, a number or `true`/`false`.
    #[schemars(with = "serde_json::Value")]
    pub from: Value,
    /// The number the channel reports for it.
    pub to: f64,
}

fn default_scale() -> f64 {
    1.0
}
fn default_true() -> bool {
    true
}

/// One channel and where its value is in the document.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JsonChannel {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// Where the value is: a JSON Pointer (`/status/cpu/0`) or a simple path
    /// (`status.cpu[0]`). Use a pointer for names that contain dots.
    pub path: String,
    /// Multiply a numeric value by this.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Turns other values into numbers. Checked before numeric conversion. A text or boolean
    /// `from` also becomes the label shown for the number it maps to.
    #[serde(default)]
    pub value_map: Vec<ValueMapping>,
    /// The raw value must equal this (a string, a number or a boolean); anything else makes
    /// the sensor Down.
    #[serde(default)]
    #[schemars(with = "Option<serde_json::Value>")]
    pub expected: Option<Value>,
    /// A missing value makes the sensor Down. With `false` the channel is just unknown.
    #[serde(default = "default_true")]
    pub required: bool,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `ms`, `B`, `%` or `s`. Without one the
    /// channel is a plain number.
    #[serde(default)]
    pub unit: Option<String>,
}

fn default_scheme() -> Scheme {
    Scheme::Https
}
fn default_max_body() -> u32 {
    1024 * 1024
}

/// Parameters of the `rest_json` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestJsonParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// Request path and query, starting with `/`.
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
    /// How to send the `secret` credential.
    #[serde(default)]
    pub auth: Option<SecretUse>,
    /// The values to read (1 to 50).
    pub channels: Vec<JsonChannel>,
    /// The most response body to read, in bytes. A bigger response fails the poll.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u32,
}

pub struct RestJson;

/// The label a value map entry gives the number it maps to: its text. Entries that map a
/// number, or to a number that is not whole, say nothing a label could use.
pub(super) fn label_of(m: &ValueMapping) -> Option<ValueLabel> {
    let text = match &m.from {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    (m.to.fract() == 0.0 && m.to.abs() < 9e15).then_some(ValueLabel {
        value: m.to as i64,
        label: text,
        health: None,
    })
}

#[derive(Debug, PartialEq)]
pub(super) enum Step {
    Key(String),
    Index(usize),
}

/// A JSON Pointer or a dotted path with `[n]` indexes, as steps.
pub(super) fn parse_path(path: &str) -> Result<Vec<Step>, String> {
    if path.is_empty() {
        return Err("must not be empty".into());
    }
    if let Some(ptr) = path.strip_prefix('/') {
        return Ok(ptr
            .split('/')
            .map(|seg| {
                let seg = seg.replace("~1", "/").replace("~0", "~");
                match seg.parse::<usize>() {
                    // A pointer segment of digits is an index in an array and a key in an
                    // object; both are tried when resolving.
                    Ok(n) => Step::Index(n),
                    Err(_) => Step::Key(seg),
                }
            })
            .collect());
    }
    let mut steps = Vec::new();
    for part in path.split('.') {
        let (name, mut idx) = match part.find('[') {
            Some(i) => (&part[..i], &part[i..]),
            None => (part, ""),
        };
        if name.is_empty() && idx.is_empty() {
            return Err("has an empty segment".into());
        }
        if !name.is_empty() {
            steps.push(Step::Key(name.to_owned()));
        }
        while let Some(r) = idx.strip_prefix('[') {
            let end = r.find(']').ok_or("has an unclosed `[`")?;
            let n = r[..end]
                .parse::<usize>()
                .map_err(|_| format!("`[{}]` is not an array index", &r[..end]))?;
            steps.push(Step::Index(n));
            idx = &r[end + 1..];
        }
        if !idx.is_empty() {
            return Err("has text after an index".into());
        }
    }
    Ok(steps)
}

pub(super) fn resolve<'a>(doc: &'a Value, steps: &[Step]) -> Option<&'a Value> {
    let mut cur = doc;
    for s in steps {
        cur = match (s, cur) {
            (Step::Key(k), Value::Object(o)) => o.get(k)?,
            (Step::Index(i), Value::Array(a)) => a.get(*i)?,
            (Step::Index(i), Value::Object(o)) => o.get(&i.to_string())?,
            _ => return None,
        };
    }
    Some(cur)
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::String(x), Value::Number(y)) | (Value::Number(y), Value::String(x)) => {
            x.trim().parse::<f64>().ok() == y.as_f64()
        }
        _ => a == b,
    }
}

pub(super) fn to_number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn shown(v: &Value) -> String {
    let t = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    t.chars().take(60).collect()
}

impl KindSpec for RestJson {
    const KIND: &'static str = "rest_json";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    type Params = RestJsonParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &RestJsonParams) -> Vec<ChannelDescriptor> {
        p.channels
            .iter()
            .map(|c| {
                ChannelDescriptor::new(
                    c.key.as_str(),
                    c.name.as_deref().unwrap_or_default(),
                    c.unit.as_deref().unwrap_or_default(),
                )
                .with_labels(c.value_map.iter().filter_map(label_of))
            })
            .collect()
    }

    fn validate(p: &RestJsonParams) -> Result<(), ParamError> {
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
        if p.channels.is_empty() || p.channels.len() > MAX_CHANNELS {
            return Err(ParamError::field(
                "channels",
                format!("needs 1 to {MAX_CHANNELS} entries"),
            ));
        }
        let mut keys = BTreeSet::new();
        for c in &p.channels {
            let bad =
                |m: String| ParamError::field("channels", format!("channel {:?}: {m}", c.key));
            if !valid_channel_key(&c.key) {
                return Err(bad(
                    "the key must be 1 to 40 characters of a-z, 0-9 and `_`".into(),
                ));
            }
            if RESERVED.contains(&c.key.as_str()) {
                return Err(bad("the key is reserved".into()));
            }
            if !keys.insert(&c.key) {
                return Err(bad("the key is used twice".into()));
            }
            parse_path(&c.path).map_err(|m| bad(format!("path {:?} {m}", c.path)))?;
            if !c.scale.is_finite() || c.scale == 0.0 {
                return Err(bad("`scale` must be a non-zero number".into()));
            }
            if c.value_map.len() > 50 {
                return Err(bad("at most 50 value map entries".into()));
            }
            for m in &c.value_map {
                if !matches!(m.from, Value::String(_) | Value::Number(_) | Value::Bool(_))
                    || !m.to.is_finite()
                {
                    return Err(bad(
                        "value map entries map a string, number or boolean to a number".into(),
                    ));
                }
            }
            if let Some(e) = &c.expected
                && !matches!(e, Value::String(_) | Value::Number(_) | Value::Bool(_))
            {
                return Err(bad(
                    "`expected` must be a string, a number or a boolean".into()
                ));
            }
        }
        Ok(())
    }

    fn identity(p: &RestJsonParams) -> String {
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        format!("rest_json:{port}{}", p.path)
    }

    fn build(p: RestJsonParams) -> Box<dyn Sensor> {
        Box::new(RestJsonSensor(p))
    }
}

struct RestJsonSensor(RestJsonParams);

#[async_trait]
impl Sensor for RestJsonSensor {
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
        req.headers
            .push(("Accept".into(), "application/json".into()));
        req.headers.extend(auth);
        let resp = match send(ctx.clients.web.as_ref(), &req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        if let Err(e) = require_ok(&resp, "the endpoint") {
            return PollOutput::from_error(e, previous);
        }
        if resp.truncated {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the response is larger than {} bytes; raise `max_body_bytes`",
                    p.max_body_bytes
                ),
                previous,
            );
        }
        let doc: Value = match serde_json::from_slice(&resp.body) {
            Ok(d) => d,
            Err(e) => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("the response is not valid JSON: {e}"),
                    previous,
                );
            }
        };
        let mut channels = vec![ChannelValue::new("response_ms", ms(resp.elapsed))];
        let mut problems = Vec::new();
        let mut summary = Vec::new();
        for c in &p.channels {
            let steps = parse_path(&c.path).unwrap_or_default();
            let Some(raw) = resolve(&doc, &steps) else {
                if c.required {
                    problems.push(format!("{} not found in the response", c.path));
                }
                channels.push(ChannelValue::unknown(c.key.as_str()));
                continue;
            };
            if let Some(exp) = &c.expected
                && !same(raw, exp)
            {
                problems.push(format!(
                    "{} is {} but {} was expected",
                    c.path,
                    shown(raw),
                    shown(exp)
                ));
            }
            let mapped = c
                .value_map
                .iter()
                .find(|m| same(&m.from, raw))
                .map(|m| m.to);
            let number = mapped.or_else(|| to_number(raw).map(|v| v * c.scale));
            if number.is_none() && c.expected.is_none() {
                problems.push(format!(
                    "{} is {}, which is not a number; add a value map entry for it",
                    c.path,
                    shown(raw)
                ));
            }
            if summary.len() < 4 {
                summary.push(format!("{}={}", c.key, shown(raw)));
            }
            channels.push(match number {
                Some(v) => ChannelValue::new(c.key.as_str(), v),
                None => ChannelValue::unknown(c.key.as_str()),
            });
        }
        if problems.is_empty() {
            PollOutput::ok(channels, None, Some(summary.join(", ")), previous)
        } else {
            PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(problems.join("; ")),
                previous,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_pointer_and_dotted() {
        let doc = json!({"status": {"cpu": [0.5, 0.7], "a.b": 1}, "list": [{"n": "x"}]});
        let at = |p: &str| resolve(&doc, &parse_path(p).unwrap()).cloned();
        assert_eq!(at("/status/cpu/1"), Some(json!(0.7)));
        assert_eq!(at("status.cpu[0]"), Some(json!(0.5)));
        assert_eq!(at("/status/a.b"), Some(json!(1)));
        assert_eq!(at("list[0].n"), Some(json!("x")));
        assert_eq!(at("status.missing"), None);
        assert_eq!(at("/status/cpu/9"), None);
        for bad in ["", "a..b", "a[x]", "a[1", "a[1]b"] {
            assert!(parse_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_path("/a~1b/c~0d").unwrap()[0],
            Step::Key("a/b".into())
        );
    }

    #[test]
    fn comparisons_treat_numbers_and_numeric_strings_alike() {
        assert!(same(&json!("5"), &json!(5)));
        assert!(same(&json!(5.0), &json!(5)));
        assert!(!same(&json!("ok"), &json!("OK")));
        assert_eq!(to_number(&json!(true)), Some(1.0));
        assert_eq!(to_number(&json!("2.5")), Some(2.5));
        assert_eq!(to_number(&json!("up")), None);
    }
}
