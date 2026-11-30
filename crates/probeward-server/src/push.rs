//! Push sensors: what a report may contain, how the two accepted JSON formats and the query
//! form are read, the ingest tokens, and the per-token rate limit. Pure; the handlers in
//! [`crate::api::push`] do the I/O.
//!
//! # Formats
//!
//! 1. **Probeward's own**: `{"status": "ok" | "warning" | "down", "message": "...", "values":
//!    {"rows": 120, "duration_s": 3.4}}`. Every member is optional; `status` defaults to `ok`.
//!    Unknown members are refused, so a typo is an error instead of a value that is silently lost.
//!    A value is a number, or an object `{"value": 3.4, "name": "Duration", "unit": "s"}` when the
//!    sender wants the channel shown with a name and a unit.
//! 2. **The incumbent's custom sensor result format**, so existing scripts can post unchanged:
//!    one top-level member, whatever it is called, holding an object with `result` (an array of
//!    `{"channel": name, "value": number}`), `text` and `error`. A non-zero `error` is Down,
//!    a channel with `"warning": 1` is Warning. The channel's `unit` (or `customunit`) is kept as
//!    its unit and the channel name as its name; limits, decimals, charts and every other member
//!    are ignored: limits are set in Probeward, per channel.
//! 3. **Query parameters** (`GET`): `status`, `message`, and every other parameter is a value.
//!
//! Channel keys are stable: the name as sent in format 1 and 3 (letters, digits, `_`, `.` and `-`,
//! at most 64), and in format 2 the channel name lowercased with every run of other characters
//! replaced by one `_`.

use crate::error::FieldError;
use probeward_model::{ChannelDescriptor, ChannelValue, Health, PollOutcome};
use probeward_sensors::sensors::script_result;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const TOKEN_PREFIX: &str = "pwp_";
const RANDOM_LEN: usize = 43;
/// Largest report body. A report is a few numbers; anything bigger is a mistake or an attack.
pub const MAX_BODY: usize = 16 * 1024;
pub const MAX_VALUES: usize = 50;
pub const MAX_KEY_LEN: usize = 64;
pub const MAX_MESSAGE_LEN: usize = 1000;
/// Failed token guesses from one address before it must wait.
pub const FREE_FAILURES: u32 = 20;

/// What a sender reported.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub status: Status,
    pub message: Option<String>,
    /// Sorted by key.
    pub values: Vec<(String, f64)>,
    /// The names and units the sender gave its values, if any. Display only.
    pub descriptors: Vec<ChannelDescriptor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warning,
    Down,
}

impl Report {
    /// The poll result the engine takes. `Down` and `Warning` are verdicts on a successful
    /// report, like a polled sensor's own judgement; limits on the values apply on top.
    pub fn into_outcome(self) -> PollOutcome {
        PollOutcome::Ok {
            channels: self
                .values
                .into_iter()
                .map(|(k, v)| ChannelValue::new(k.as_str(), v))
                .collect(),
            verdict: match self.status {
                Status::Ok => None,
                Status::Warning => Some(Health::Warning),
                Status::Down => Some(Health::Down),
            },
            message: self.message,
            descriptors: self.descriptors.into_boxed_slice(),
            events: Box::default(),
        }
    }
}

fn err(field: &str, message: impl Into<String>) -> Vec<FieldError> {
    vec![FieldError::new(field, message)]
}

fn parse_status(s: &str) -> Option<Status> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ok" | "up" => Some(Status::Ok),
        "warning" | "warn" => Some(Status::Warning),
        "down" | "error" | "fail" | "failed" => Some(Status::Down),
        _ => None,
    }
}

/// A key as sent: letters, digits, `_`, `.`, `-`; starts with a letter or digit.
pub fn valid_key(k: &str) -> bool {
    let mut chars = k.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    first_ok
        && k.len() <= MAX_KEY_LEN
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// A channel name of the incumbent's format as a key.
pub fn key_from_name(name: &str) -> String {
    let mut out = String::new();
    let mut pending = false;
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            if pending && !out.is_empty() {
                out.push('_');
            }
            pending = false;
            out.push(c);
        } else {
            pending = true;
        }
    }
    if out.is_empty() {
        out.push_str("channel");
    }
    out.truncate(MAX_KEY_LEN);
    out
}

fn message(v: &str, field: &str) -> Result<Option<String>, Vec<FieldError>> {
    let m = v.trim();
    if m.chars().count() > MAX_MESSAGE_LEN {
        return Err(err(
            field,
            format!("must be at most {MAX_MESSAGE_LEN} characters"),
        ));
    }
    if m.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(err(field, "must not contain control characters"));
    }
    Ok((!m.is_empty()).then(|| m.to_owned()))
}

fn finite(v: f64, field: &str) -> Result<f64, Vec<FieldError>> {
    if v.is_finite() {
        Ok(v)
    } else {
        Err(err(field, "must be a finite number"))
    }
}

/// A JSON body in either format.
pub fn parse_json(body: &[u8]) -> Result<Report, Vec<FieldError>> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| err("body", "is not valid JSON; send an object"))?;
    let Value::Object(map) = &v else {
        return Err(err("body", "must be a JSON object"));
    };
    if map.is_empty() {
        return Ok(Report {
            status: Status::Ok,
            message: None,
            values: Vec::new(),
            descriptors: Vec::new(),
        });
    }
    let own = ["status", "message", "values"];
    if map.keys().any(|k| own.contains(&k.as_str())) {
        return parse_own(map);
    }
    // The incumbent's format has one member holding the result object.
    if map.len() == 1
        && let Some(Value::Object(inner)) = map.values().next()
        && ["result", "text", "error"]
            .iter()
            .any(|k| inner.contains_key(*k))
    {
        return parse_incumbent(inner);
    }
    let unknown: Vec<&str> = map.keys().map(String::as_str).collect();
    Err(err(
        "body",
        format!(
            "is neither the push format (status, message, values) nor the incumbent's custom sensor result format; members found: {}",
            unknown.join(", ")
        ),
    ))
}

fn parse_own(map: &serde_json::Map<String, Value>) -> Result<Report, Vec<FieldError>> {
    let mut errors = Vec::new();
    for k in map.keys() {
        if !["status", "message", "values"].contains(&k.as_str()) {
            errors.push(FieldError::new(k.clone(), "is not a known member"));
        }
    }
    let status = match map.get("status") {
        None | Some(Value::Null) => Status::Ok,
        Some(Value::String(s)) => parse_status(s).unwrap_or_else(|| {
            errors.push(FieldError::new("status", "must be ok, warning or down"));
            Status::Ok
        }),
        Some(_) => {
            errors.push(FieldError::new("status", "must be ok, warning or down"));
            Status::Ok
        }
    };
    let msg = match map.get("message") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => message(s, "message").unwrap_or_else(|e| {
            errors.extend(e);
            None
        }),
        Some(_) => {
            errors.push(FieldError::new("message", "must be a string"));
            None
        }
    };
    let mut values: BTreeMap<String, f64> = BTreeMap::new();
    let mut descriptors: Vec<ChannelDescriptor> = Vec::new();
    match map.get("values") {
        None | Some(Value::Null) => {}
        Some(Value::Object(o)) => {
            if o.len() > MAX_VALUES {
                errors.push(FieldError::new(
                    "values",
                    format!("at most {MAX_VALUES} values per report"),
                ));
            }
            for (k, v) in o.iter().take(MAX_VALUES) {
                let field = format!("values.{k}");
                if !valid_key(k) {
                    errors.push(FieldError::new(
                        field,
                        format!("the name must be letters, digits, _ . - and at most {MAX_KEY_LEN} characters"),
                    ));
                    continue;
                }
                // A bare number, or an object that also names the value and gives its unit.
                let (number, name, unit) = match v {
                    Value::Object(d) => {
                        for m in d.keys() {
                            if !["value", "name", "unit"].contains(&m.as_str()) {
                                errors.push(FieldError::new(
                                    format!("{field}.{m}"),
                                    "is not a known member (use value, name, unit)",
                                ));
                            }
                        }
                        let text = |m: &str, errors: &mut Vec<FieldError>| match d.get(m) {
                            None | Some(Value::Null) => String::new(),
                            Some(Value::String(t)) => t.clone(),
                            Some(_) => {
                                errors.push(FieldError::new(
                                    format!("{field}.{m}"),
                                    "must be a string",
                                ));
                                String::new()
                            }
                        };
                        let name = text("name", &mut errors);
                        let unit = text("unit", &mut errors);
                        (d.get("value").and_then(Value::as_f64), name, unit)
                    }
                    other => (other.as_f64(), String::new(), String::new()),
                };
                match number {
                    Some(n) => match finite(n, &field) {
                        Ok(n) => {
                            values.insert(k.clone(), n);
                            if !name.is_empty() || !unit.is_empty() {
                                descriptors.push(ChannelDescriptor::new(k.as_str(), &name, &unit));
                            }
                        }
                        Err(e) => errors.extend(e),
                    },
                    None => errors.push(FieldError::new(field, "must be a number")),
                }
            }
        }
        Some(_) => errors.push(FieldError::new(
            "values",
            "must be an object of names and numbers",
        )),
    }
    if errors.is_empty() {
        Ok(Report {
            status,
            message: msg,
            values: values.into_iter().collect(),
            descriptors,
        })
    } else {
        Err(errors)
    }
}

fn parse_incumbent(inner: &serde_json::Map<String, Value>) -> Result<Report, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut status = Status::Ok;
    let msg = match inner.get("text") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => message(s, "text").unwrap_or_else(|e| {
            errors.extend(e);
            None
        }),
        Some(_) => {
            errors.push(FieldError::new("text", "must be a string"));
            None
        }
    };
    let is_set = |v: &Value| match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => s.trim().parse::<f64>().map(|x| x != 0.0).unwrap_or(false),
        _ => false,
    };
    if inner.get("error").is_some_and(is_set) {
        status = Status::Down;
    }
    let mut values: BTreeMap<String, f64> = BTreeMap::new();
    let mut descriptors: Vec<ChannelDescriptor> = Vec::new();
    match inner.get("result") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            if list.len() > MAX_VALUES {
                errors.push(FieldError::new(
                    "result",
                    format!("at most {MAX_VALUES} channels per report"),
                ));
            }
            for (i, item) in list.iter().take(MAX_VALUES).enumerate() {
                let at = format!("result[{i}]");
                let Value::Object(c) = item else {
                    errors.push(FieldError::new(at, "must be an object"));
                    continue;
                };
                let Some(name) = c.get("channel").and_then(Value::as_str) else {
                    errors.push(FieldError::new(format!("{at}.channel"), "is required"));
                    continue;
                };
                if c.get("warning").is_some_and(is_set) && status == Status::Ok {
                    status = Status::Warning;
                }
                let n = match c.get("value") {
                    Some(Value::Number(n)) => n.as_f64(),
                    Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
                    _ => None,
                };
                let Some(n) = n else {
                    errors.push(FieldError::new(
                        format!("{at}.value"),
                        "must be a number or a string holding one",
                    ));
                    continue;
                };
                let n = match finite(n, &format!("{at}.value")) {
                    Ok(n) => n,
                    Err(e) => {
                        errors.extend(e);
                        continue;
                    }
                };
                let key = key_from_name(name);
                let text = |m: &str| match c.get(m) {
                    Some(Value::String(t)) => t.clone(),
                    _ => String::new(),
                };
                let unit = script_result::unit_text(&text("unit"), &text("customunit"));
                descriptors.push(ChannelDescriptor::new(key.as_str(), name, &unit));
                if values.insert(key.clone(), n).is_some() {
                    errors.push(FieldError::new(
                        format!("{at}.channel"),
                        format!("is a second channel that becomes the key {key}"),
                    ));
                }
            }
        }
        Some(_) => errors.push(FieldError::new("result", "must be an array")),
    }
    if errors.is_empty() {
        Ok(Report {
            status,
            message: msg,
            values: values.into_iter().collect(),
            descriptors,
        })
    } else {
        Err(errors)
    }
}

/// The query form: `status`, `message`, and every other parameter is a value.
pub fn parse_query(query: &str) -> Result<Report, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut status = Status::Ok;
    let mut msg = None;
    let mut values: BTreeMap<String, f64> = BTreeMap::new();
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut total = 0;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        total += 1;
        if total > MAX_VALUES + 2 {
            errors.push(FieldError::new(
                "query",
                format!("at most {MAX_VALUES} values per report"),
            ));
            break;
        }
        let k = k.into_owned();
        if seen.insert(k.clone(), ()).is_some() {
            errors.push(FieldError::new(k, "is given twice"));
            continue;
        }
        match k.as_str() {
            "status" => match parse_status(&v) {
                Some(s) => status = s,
                None => errors.push(FieldError::new("status", "must be ok, warning or down")),
            },
            "message" => match message(&v, "message") {
                Ok(m) => msg = m,
                Err(e) => errors.extend(e),
            },
            _ if !valid_key(&k) => errors.push(FieldError::new(
                k,
                format!(
                    "the name must be letters, digits, _ . - and at most {MAX_KEY_LEN} characters"
                ),
            )),
            _ => match v.trim().parse::<f64>() {
                Ok(n) if n.is_finite() => {
                    values.insert(k, n);
                }
                _ => errors.push(FieldError::new(k, "must be a number")),
            },
        }
    }
    if errors.is_empty() {
        Ok(Report {
            status,
            message: msg,
            values: values.into_iter().collect(),
            descriptors: Vec::new(),
        })
    } else {
        Err(errors)
    }
}

// ---- Tokens -------------------------------------------------------------------------------

/// A new ingest token: `pwp_` and 43 base64url characters (256 random bits). Stored only as
/// its SHA-256, for the same reasons as an API token (see [`crate::auth::api_token`]).
pub fn generate_token() -> Result<(String, [u8; 32]), String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    let secret = format!(
        "{TOKEN_PREFIX}{}",
        data_encoding::BASE64URL_NOPAD.encode(&b)
    );
    let hash = hash_token(&secret);
    Ok((secret, hash))
}

pub fn hash_token(secret: &str) -> [u8; 32] {
    crate::auth::api_token::hash(secret)
}

/// True for strings that could be an ingest token. Anything else is refused without a
/// database lookup, the same way an unknown token is.
pub fn well_formed(secret: &str) -> bool {
    secret.len() == TOKEN_PREFIX.len() + RANDOM_LEN
        && secret.starts_with(TOKEN_PREFIX)
        && secret[TOKEN_PREFIX.len()..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

// ---- Rate limit ---------------------------------------------------------------------------

/// A token bucket per push sensor: a burst, then a steady rate. Time is the injected clock's
/// in the API tests, so it is passed in rather than read.
pub struct PushLimiter {
    capacity: f64,
    per_second: f64,
    buckets: Mutex<HashMap<uuid::Uuid, (f64, Instant)>>,
}

impl PushLimiter {
    /// 30 reports in a burst, then one a second.
    pub fn new() -> Self {
        Self::with(30.0, 1.0)
    }

    pub fn with(capacity: f64, per_second: f64) -> Self {
        PushLimiter {
            capacity,
            per_second,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// `Ok` and one report taken, or how long to wait.
    pub fn take(&self, key: uuid::Uuid, at: Instant) -> Result<(), Duration> {
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 20_000 {
            // Buckets that have refilled completely are the same as no bucket.
            let (cap, rate) = (self.capacity, self.per_second);
            m.retain(|_, (tokens, last)| {
                *tokens + at.saturating_duration_since(*last).as_secs_f64() * rate < cap
            });
        }
        let (tokens, last) = m.entry(key).or_insert((self.capacity, at));
        let refill = at.saturating_duration_since(*last).as_secs_f64() * self.per_second;
        *tokens = (*tokens + refill).min(self.capacity);
        *last = at;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - *tokens) / self.per_second;
            Err(Duration::from_secs_f64(wait.max(0.001)))
        }
    }
}

impl Default for PushLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(r: &Report) -> Vec<(&str, f64)> {
        r.values.iter().map(|(k, v)| (k.as_str(), *v)).collect()
    }

    #[test]
    fn the_own_format() {
        let r = parse_json(
            br#"{"status":"warning","message":"slow","values":{"rows":120,"duration_s":3.5}}"#,
        )
        .unwrap();
        assert_eq!(r.status, Status::Warning);
        assert_eq!(r.message.as_deref(), Some("slow"));
        assert_eq!(values(&r), [("duration_s", 3.5), ("rows", 120.0)]);
        let ok = parse_json(b"{}").unwrap();
        assert_eq!((ok.status, ok.values.len()), (Status::Ok, 0));
        let down = parse_json(br#"{"status":"DOWN"}"#).unwrap();
        assert_eq!(down.status, Status::Down);
        match r.into_outcome() {
            PollOutcome::Ok {
                channels,
                verdict,
                message,
                descriptors,
                ..
            } => {
                assert!(descriptors.is_empty());
                assert_eq!(channels.len(), 2);
                assert_eq!(verdict, Some(Health::Warning));
                assert_eq!(message.as_deref(), Some("slow"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_value_may_carry_a_name_and_a_unit() {
        let r = parse_json(
            br#"{"values":{"rows":120,"duration":{"value":3.5,"name":"Export time","unit":"seconds"},
                "bare":{"value":1}}}"#,
        )
        .unwrap();
        assert_eq!(
            values(&r),
            [("bare", 1.0), ("duration", 3.5), ("rows", 120.0)]
        );
        let d: Vec<(&str, &str, &str)> = r
            .descriptors
            .iter()
            .map(|d| (d.key.as_str(), d.name.as_str(), d.unit.as_str()))
            .collect();
        // A value with neither name nor unit says nothing; the unit is mapped for the UI.
        assert_eq!(d, [("duration", "Export time", "s")]);
        let long = "n".repeat(500);
        let body = format!(
            r#"{{"values":{{"a":{{"value":1,"name":"{long}\u0007x","unit":"u\u001b"}}}}}}"#
        );
        let r = parse_json(body.as_bytes()).unwrap();
        assert!(r.descriptors[0].name.chars().count() <= 80);
        assert!(!r.descriptors[0].name.chars().any(char::is_control));
        assert_eq!(r.descriptors[0].unit, "u");
        match r.into_outcome() {
            PollOutcome::Ok { descriptors, .. } => assert_eq!(descriptors.len(), 1),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_described_value_is_checked_like_a_bare_one() {
        for (body, field) in [
            (r#"{"values":{"a":{"value":"x"}}}"#, "values.a"),
            (r#"{"values":{"a":{"value":1,"name":5}}}"#, "values.a.name"),
            (
                r#"{"values":{"a":{"value":1,"colour":"red"}}}"#,
                "values.a.colour",
            ),
            (r#"{"values":{"a":{"name":"no value"}}}"#, "values.a"),
        ] {
            let e = parse_json(body.as_bytes()).unwrap_err();
            assert!(e.iter().any(|f| f.field == field), "{body}: {e:?}");
        }
    }

    #[test]
    fn the_incumbents_channel_names_and_units_are_kept() {
        let doc = format!(
            r#"{{"{}":{{"result":[
                {{"channel":"Free space","value":12.5,"unit":"Percent"}},
                {{"channel":"Jobs","value":7,"unit":"Custom","customunit":"jobs"}},
                {{"channel":"Plain","value":1}}]}}}}"#,
            ["pr", "tg"].concat()
        );
        let r = parse_json(doc.as_bytes()).unwrap();
        let d: Vec<(&str, &str, &str)> = r
            .descriptors
            .iter()
            .map(|d| (d.key.as_str(), d.name.as_str(), d.unit.as_str()))
            .collect();
        assert_eq!(
            d,
            [
                ("free_space", "Free space", "%"),
                ("jobs", "Jobs", "jobs"),
                ("plain", "Plain", ""),
            ]
        );
    }

    #[test]
    fn the_own_format_is_strict_and_never_echoes_input() {
        for (body, field) in [
            (r#"{"status":"fine"}"#, "status"),
            (r#"{"status":3}"#, "status"),
            (r#"{"values":{"a b":1}}"#, "values.a b"),
            (r#"{"values":{"rows":"12"}}"#, "values.rows"),
            (r#"{"values":[1,2]}"#, "values"),
            (r#"{"valus":{"a":1},"status":"ok"}"#, "valus"),
            (r#"{"message":7}"#, "message"),
        ] {
            let e = parse_json(body.as_bytes()).unwrap_err();
            assert!(e.iter().any(|f| f.field == field), "{body}: {e:?}");
        }
        let e = parse_json(br#"{"values":{"rows":"SECRET-MARKER"}}"#).unwrap_err();
        assert!(!format!("{e:?}").contains("SECRET-MARKER"));
        assert!(parse_json(b"[1]").is_err());
        assert!(parse_json(b"not json").is_err());
        let many: BTreeMap<String, u32> = (0..=MAX_VALUES).map(|i| (format!("k{i}"), 1)).collect();
        let body = serde_json::json!({"values": many}).to_string();
        assert!(parse_json(body.as_bytes()).is_err());
    }

    #[test]
    fn the_incumbents_format_is_read_without_naming_its_root() {
        let doc = |root: &str| {
            format!(
                r#"{{"{root}":{{"result":[
                    {{"channel":"Response time","value":12.5,"unit":"TimeResponse","float":1,"limitmaxerror":100,"limitmode":1}},
                    {{"channel":"Rows (total)","value":"700"}}],
                  "text":"all fine"}}}}"#
            )
        };
        for root in ["root", "anything_at_all"] {
            let r = parse_json(doc(root).as_bytes()).unwrap();
            assert_eq!(r.status, Status::Ok);
            assert_eq!(r.message.as_deref(), Some("all fine"));
            assert_eq!(values(&r), [("response_time", 12.5), ("rows_total", 700.0)]);
        }
        let down = parse_json(br#"{"x":{"error":1,"text":"disk full"}}"#).unwrap();
        assert_eq!(down.status, Status::Down);
        assert_eq!(down.message.as_deref(), Some("disk full"));
        let warn = parse_json(
            br#"{"x":{"result":[{"channel":"a","value":1,"warning":1},{"channel":"b","value":2}]}}"#,
        )
        .unwrap();
        assert_eq!(warn.status, Status::Warning);
        // Two names that become one key are refused rather than merged.
        let e = parse_json(
            br#"{"x":{"result":[{"channel":"A b","value":1},{"channel":"a_b","value":2}]}}"#,
        )
        .unwrap_err();
        assert!(e[0].message.contains("a_b"), "{e:?}");
        // A body that is neither format says so.
        let e = parse_json(br#"{"foo":1}"#).unwrap_err();
        assert!(e[0].message.contains("neither"), "{e:?}");
    }

    #[test]
    fn channel_names_become_stable_keys() {
        assert_eq!(key_from_name("Response time"), "response_time");
        assert_eq!(key_from_name("  CPU %  (avg) "), "cpu_avg");
        assert_eq!(key_from_name("###"), "channel");
        assert_eq!(key_from_name("Größe"), "gr_e");
        assert_eq!(key_from_name(&"x".repeat(100)).len(), MAX_KEY_LEN);
        assert!(valid_key("rows"));
        assert!(valid_key("a.b-c_d9"));
        assert!(!valid_key("_a"));
        assert!(!valid_key(""));
        assert!(!valid_key("a b"));
    }

    #[test]
    fn the_query_form() {
        let r = parse_query("status=down&message=backup%20failed&rows=12&duration_s=1.5").unwrap();
        assert_eq!(r.status, Status::Down);
        assert_eq!(r.message.as_deref(), Some("backup failed"));
        assert_eq!(values(&r), [("duration_s", 1.5), ("rows", 12.0)]);
        let empty = parse_query("").unwrap();
        assert_eq!(empty.status, Status::Ok);
        assert!(parse_query("rows=abc").is_err());
        assert!(parse_query("rows=1&rows=2").is_err());
        assert!(parse_query("bad%20key=1").is_err());
        assert!(parse_query("rows=NaN").is_err());
        assert!(parse_query("status=maybe").is_err());
    }

    #[test]
    fn tokens_are_random_and_hash_alike() {
        let (a, ha) = generate_token().unwrap();
        let (b, _) = generate_token().unwrap();
        assert_ne!(a, b);
        assert!(well_formed(&a));
        assert_eq!(ha, hash_token(&a));
        assert!(!well_formed("pwp_short"));
        assert!(!well_formed(&a.replace("pwp_", "pwt_")));
    }

    #[test]
    fn the_limiter_allows_a_burst_then_a_steady_rate() {
        let l = PushLimiter::with(3.0, 1.0);
        let k = uuid::Uuid::from_u128(1);
        let t = Instant::now();
        for _ in 0..3 {
            assert!(l.take(k, t).is_ok());
        }
        let wait = l.take(k, t).unwrap_err();
        assert!(wait <= Duration::from_secs(1));
        assert!(l.take(k, t + Duration::from_millis(1100)).is_ok());
        assert!(l.take(k, t + Duration::from_millis(1100)).is_err());
        // Another token has its own bucket.
        assert!(l.take(uuid::Uuid::from_u128(2), t).is_ok());
    }
}
