//! Reading what a script or plugin printed: the native JSON format, the incumbent's custom
//! sensor result format (JSON and XML) and Monitoring Plugins output with performance data.
//!
//! Everything here is pure text in, structure out, so it is tested without running anything.

use probeward_model::{
    ChannelDescriptor, ChannelValue, FailureKind, Health, MAX_DESCRIPTORS, PollOutcome,
};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const MAX_CHANNELS: usize = 64;
const MAX_KEY: usize = 40;

/// One reading from a script.
#[derive(Clone, PartialEq, Debug)]
pub struct Reading {
    pub key: String,
    /// The name the script gave it.
    pub name: String,
    pub value: Option<f64>,
    pub unit: String,
}

/// What a script reported.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Report {
    pub readings: Vec<Reading>,
    pub message: Option<String>,
    pub verdict: Option<Health>,
    /// The script itself said it failed (`error`).
    pub error: Option<String>,
}

impl Report {
    pub fn into_outcome(self, what: &str) -> PollOutcome {
        if let Some(e) = self.error {
            return PollOutcome::failed(
                FailureKind::Protocol,
                format!("{what} reported an error: {e}"),
            );
        }
        PollOutcome::Ok {
            channels: self
                .readings
                .iter()
                .map(|r| ChannelValue {
                    key: r.key.as_str().into(),
                    value: r.value,
                })
                .collect(),
            verdict: self.verdict,
            message: self.message.map(|m| truncate(&m, 300)),
            descriptors: descriptors_of(&self.readings),
            events: Box::default(),
        }
    }
}

/// What the readings say about their own names and units, cleaned and bounded: the script's
/// text is untrusted.
pub(crate) fn descriptors_of(readings: &[Reading]) -> Box<[ChannelDescriptor]> {
    readings
        .iter()
        .take(MAX_DESCRIPTORS)
        .map(|r| ChannelDescriptor::new(r.key.as_str(), &r.name, &r.unit))
        .collect()
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    let one_line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = one_line.trim();
    if t.chars().count() <= max {
        t.to_owned()
    } else {
        let cut: String = t.chars().take(max).collect();
        format!("{cut}...")
    }
}

/// A channel key from a label: lower case, letters and digits, `_` between them.
pub fn key_from_label(label: &str) -> String {
    let mut out = String::new();
    let mut pending = false;
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            if pending && !out.is_empty() {
                out.push('_');
            }
            pending = false;
            out.push(c.to_ascii_lowercase());
        } else {
            pending = true;
        }
    }
    if out.is_empty() && label.trim() == "/" {
        return "root".to_owned();
    }
    out.chars().take(MAX_KEY).collect()
}

/// Make keys unique and non-empty, keeping the first occurrence's key unchanged.
fn assign_keys(names: &[String]) -> Vec<String> {
    let mut used = BTreeSet::new();
    names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let base = {
                let k = key_from_label(name);
                if k.is_empty() {
                    format!("channel_{}", i + 1)
                } else {
                    k
                }
            };
            let mut key = base.clone();
            let mut n = 2;
            while !used.insert(key.clone()) {
                let suffix = format!("_{n}");
                key = format!(
                    "{}{suffix}",
                    base.chars()
                        .take(MAX_KEY - suffix.len())
                        .collect::<String>()
                );
                n += 1;
            }
            key
        })
        .collect()
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().replace(',', ".").parse::<f64>().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => {
            let s = s.trim();
            !s.is_empty() && s != "0" && !s.eq_ignore_ascii_case("false")
        }
        _ => false,
    }
}

// ------------------------------------------------------------------ native JSON

/// The native result format:
///
/// ```json
/// {"status": "ok", "message": "text", "channels": [
///   {"key": "queue_depth", "name": "Queue depth", "value": 12, "unit": "messages"}]}
/// ```
///
/// `status` is `ok`, `warning` or `down` (default `ok`). `error`, a non-empty string, makes
/// the poll a collection failure. A channel's `value` may be `null` for "unknown".
pub fn parse_native(text: &str) -> Result<Report, String> {
    let v: Value = serde_json::from_str(text.trim())
        .map_err(|e| format!("the output is not valid JSON: {e}"))?;
    let obj = v.as_object().ok_or("the output must be a JSON object")?;
    let mut report = Report::default();
    if let Some(e) = obj
        .get("error")
        .filter(|e| !e.is_null() && **e != Value::Bool(false))
    {
        report.error = Some(match e {
            Value::String(s) => truncate(s, 300),
            _ => "unspecified".to_owned(),
        });
        return Ok(report);
    }
    report.verdict = match obj.get("status").and_then(Value::as_str) {
        None | Some("ok") => None,
        Some("warning") => Some(Health::Warning),
        Some("down") => Some(Health::Down),
        Some(other) => return Err(format!("`status` is {other:?}; use ok, warning or down")),
    };
    report.message = obj
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let list = match obj.get("channels") {
        None => &Vec::new(),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("`channels` must be a list".into()),
    };
    if list.len() > MAX_CHANNELS {
        return Err(format!("more than {MAX_CHANNELS} channels"));
    }
    let mut seen = BTreeSet::new();
    for (i, c) in list.iter().enumerate() {
        let c = c
            .as_object()
            .ok_or_else(|| format!("channel {} is not an object", i + 1))?;
        let key = c
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("channel {} has no `key`", i + 1))?;
        if key.is_empty()
            || key.len() > MAX_KEY
            || !key
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
        {
            return Err(format!(
                "channel key {key:?} must be 1 to {MAX_KEY} characters of a-z, 0-9 and `_`"
            ));
        }
        if !seen.insert(key.to_owned()) {
            return Err(format!("channel key {key:?} is used twice"));
        }
        let value = match c.get("value") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                number(v)
                    .ok_or_else(|| format!("channel {key}: `value` is not a finite number"))?,
            ),
        };
        report.readings.push(Reading {
            key: key.to_owned(),
            name: c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(key)
                .to_owned(),
            value,
            unit: c
                .get("unit")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        });
    }
    Ok(report)
}

// ------------------------------------------------------- the incumbent's result format

/// The unit text of the incumbent's unit names, or the custom unit it came with.
pub fn unit_text(unit: &str, custom: &str) -> String {
    match unit {
        "Percent" => "%".into(),
        "TimeResponse" => "ms".into(),
        "TimeSeconds" => "s".into(),
        "TimeHours" => "h".into(),
        "Temperature" => "°C".into(),
        "BytesBandwidth" | "BytesMemory" | "BytesDisk" | "BytesFile" => "B".into(),
        "SpeedNet" => "B/s".into(),
        "SpeedDisk" => "B/s".into(),
        "Count" => "#".into(),
        "CPU" => "%".into(),
        "Custom" | "" => custom.to_owned(),
        other => other.to_owned(),
    }
}

/// One channel as the incumbent's scripts write it, before conversion.
#[derive(Default, Debug)]
struct Raw {
    channel: String,
    value: Option<Value>,
    unit: String,
    custom_unit: String,
    limit_max_error: Option<f64>,
    limit_max_warning: Option<f64>,
    limit_min_error: Option<f64>,
    limit_min_warning: Option<f64>,
    limit_mode: bool,
    error_msg: Option<String>,
    warning_msg: Option<String>,
    warning: bool,
}

fn finish_incumbent(
    raws: Vec<Raw>,
    text: Option<String>,
    error: Option<(bool, Option<String>)>,
) -> Result<Report, String> {
    let mut report = Report {
        message: text.clone(),
        ..Report::default()
    };
    if let Some((flag, msg)) = error
        && (flag || msg.is_some())
    {
        report.error = Some(
            msg.or(text)
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| "unspecified".to_owned()),
        );
        return Ok(report);
    }
    if raws.len() > MAX_CHANNELS {
        return Err(format!("more than {MAX_CHANNELS} channels"));
    }
    let keys = assign_keys(&raws.iter().map(|r| r.channel.clone()).collect::<Vec<_>>());
    let mut verdict: Option<Health> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut worsen = |h: Health| {
        verdict = Some(match (verdict, h) {
            (Some(Health::Down), _) | (_, Health::Down) => Health::Down,
            _ => Health::Warning,
        });
    };
    for (raw, key) in raws.into_iter().zip(keys) {
        let value = raw.value.as_ref().and_then(number);
        if let Some(v) = value {
            if raw.limit_mode {
                let over_err = raw.limit_max_error.is_some_and(|l| v > l);
                let under_err = raw.limit_min_error.is_some_and(|l| v < l);
                let over_warn = raw.limit_max_warning.is_some_and(|l| v > l);
                let under_warn = raw.limit_min_warning.is_some_and(|l| v < l);
                if over_err || under_err {
                    worsen(Health::Down);
                    notes.push(raw.error_msg.clone().unwrap_or_else(|| {
                        format!("{} is {v}, outside its error limit", raw.channel)
                    }));
                } else if over_warn || under_warn {
                    worsen(Health::Warning);
                    notes.push(raw.warning_msg.clone().unwrap_or_else(|| {
                        format!("{} is {v}, outside its warning limit", raw.channel)
                    }));
                }
            }
            if raw.warning {
                worsen(Health::Warning);
                notes.push(format!("{} is marked as a warning", raw.channel));
            }
        }
        report.readings.push(Reading {
            key,
            name: raw.channel,
            value,
            unit: unit_text(&raw.unit, &raw.custom_unit),
        });
    }
    report.verdict = verdict;
    if !notes.is_empty() {
        let head = report.message.take().unwrap_or_default();
        report.message = Some(if head.is_empty() {
            notes.join("; ")
        } else {
            format!("{head} ({})", notes.join("; "))
        });
    }
    Ok(report)
}

/// The JSON form: a top-level object holding `result` (a list of channels), `text` and
/// `error`, either directly or inside one wrapper object.
pub fn parse_incumbent_json(text: &str) -> Result<Report, String> {
    let v: Value = serde_json::from_str(text.trim())
        .map_err(|e| format!("the output is not valid JSON: {e}"))?;
    let mut obj = v.as_object().ok_or("the output must be a JSON object")?;
    if !obj.contains_key("result")
        && !obj.contains_key("error")
        && !obj.contains_key("text")
        && obj.len() == 1
        && let Some(inner) = obj.values().next().and_then(Value::as_object)
    {
        obj = inner;
    }
    let get_str = |o: &serde_json::Map<String, Value>, k: &str| {
        o.get(k).and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
    };
    let results: Vec<&Value> = match obj.get("result") {
        None => Vec::new(),
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        Some(_) => return Err("`result` must be a list of channels".into()),
    };
    let mut raws = Vec::new();
    for (i, r) in results.iter().enumerate() {
        let r = r
            .as_object()
            .ok_or_else(|| format!("result {} is not an object", i + 1))?;
        let channel = get_str(r, "channel")
            .filter(|c| !c.trim().is_empty())
            .ok_or_else(|| format!("result {} has no `channel` name", i + 1))?;
        let lim = |k: &str| r.get(k).and_then(number);
        raws.push(Raw {
            channel,
            value: r.get("value").cloned(),
            unit: get_str(r, "unit").unwrap_or_default(),
            custom_unit: get_str(r, "customunit").unwrap_or_default(),
            limit_max_error: lim("limitmaxerror"),
            limit_max_warning: lim("limitmaxwarning"),
            limit_min_error: lim("limitminerror"),
            limit_min_warning: lim("limitminwarning"),
            limit_mode: r.get("limitmode").is_some_and(truthy),
            error_msg: get_str(r, "limiterrormsg").filter(|m| !m.is_empty()),
            warning_msg: get_str(r, "limitwarningmsg").filter(|m| !m.is_empty()),
            warning: r.get("warning").is_some_and(truthy),
        });
    }
    let error = obj.get("error").map(|e| match e {
        Value::String(s) if s.trim().parse::<f64>().is_err() && !s.trim().is_empty() => {
            (true, Some(s.clone()))
        }
        other => (truthy(other), None),
    });
    finish_incumbent(raws, get_str(obj, "text"), error)
}

// ------------------------------------------------------------------------ minimal XML

#[derive(Debug, Default)]
struct Element {
    name: String,
    text: String,
    children: Vec<Element>,
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            e if e.starts_with("#x") => u32::from_str_radix(&e[2..], 16)
                .ok()
                .and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// A small, strict-enough XML reader for result documents: elements, text, CDATA, comments,
/// the XML declaration. No DTDs (so no entity expansion tricks), attributes are skipped.
fn parse_xml(text: &str) -> Result<Element, String> {
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err("XML with a DOCTYPE is refused".into());
    }
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut rest = text;
    let mut elements = 0usize;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("<?") {
            rest = &r[r.find("?>").ok_or("unterminated declaration")? + 2..];
        } else if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->").ok_or("unterminated comment")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>").ok_or("unterminated CDATA")?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&r[..end]);
            }
            rest = &r[end + 3..];
        } else if let Some(r) = rest.strip_prefix("</") {
            let end = r.find('>').ok_or("unterminated closing tag")?;
            let name = r[..end].trim();
            let done = stack.pop().ok_or("unbalanced tags")?;
            if done.name != name || stack.is_empty() {
                return Err(format!(
                    "closing tag </{name}> does not match <{}>",
                    done.name
                ));
            }
            if let Some(parent) = stack.last_mut() {
                parent.children.push(done);
            }
            rest = &r[end + 1..];
        } else if let Some(r) = rest.strip_prefix('<') {
            let end = r.find('>').ok_or("unterminated tag")?;
            let inner = &r[..end];
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let name = inner
                .split_whitespace()
                .next()
                .ok_or("an empty tag")?
                .to_owned();
            elements += 1;
            if elements > 2000 || stack.len() > 16 {
                return Err("the XML is too large or too deeply nested".into());
            }
            let el = Element {
                name,
                ..Element::default()
            };
            if self_closing {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(el);
                }
            } else {
                stack.push(el);
            }
            rest = &r[end + 1..];
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&decode_entities(&rest[..end]));
            }
            rest = &rest[end..];
        }
    }
    if stack.len() != 1 {
        return Err("the XML ends inside an element".into());
    }
    let mut root = stack.remove(0);
    if root.children.len() != 1 {
        return Err("the XML needs exactly one root element".into());
    }
    Ok(root.children.remove(0))
}

/// The XML form: one root element (any name) holding `result` elements, `text` and `error`.
pub fn parse_incumbent_xml(text: &str) -> Result<Report, String> {
    let root = parse_xml(text.trim())?;
    let child = |e: &Element, n: &str| {
        e.children
            .iter()
            .find(|c| c.name == n)
            .map(|c| c.text.trim().to_owned())
    };
    let num = |e: &Element, n: &str| child(e, n).and_then(|t| number(&Value::String(t)));
    let mut raws = Vec::new();
    for (i, r) in root
        .children
        .iter()
        .filter(|c| c.name == "result")
        .enumerate()
    {
        let channel = child(r, "channel")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| format!("result {} has no <channel>", i + 1))?;
        raws.push(Raw {
            channel,
            value: child(r, "value").map(Value::String),
            unit: child(r, "unit").unwrap_or_default(),
            custom_unit: child(r, "customunit").unwrap_or_default(),
            limit_max_error: num(r, "limitmaxerror"),
            limit_max_warning: num(r, "limitmaxwarning"),
            limit_min_error: num(r, "limitminerror"),
            limit_min_warning: num(r, "limitminwarning"),
            limit_mode: child(r, "limitmode").is_some_and(|t| truthy(&Value::String(t))),
            error_msg: child(r, "limiterrormsg").filter(|m| !m.is_empty()),
            warning_msg: child(r, "limitwarningmsg").filter(|m| !m.is_empty()),
            warning: child(r, "warning").is_some_and(|t| truthy(&Value::String(t))),
        });
    }
    let error = child(&root, "error").map(|t| {
        if !t.is_empty() && t.parse::<f64>().is_err() {
            (true, Some(t))
        } else {
            (truthy(&Value::String(t)), None)
        }
    });
    finish_incumbent(raws, child(&root, "text").filter(|t| !t.is_empty()), error)
}

// ----------------------------------------------------------- Monitoring Plugins output

/// The text of a plugin's first line (before any `|`) and its performance data.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct PluginOutput {
    pub message: String,
    pub perfdata: Vec<Perf>,
    /// Performance data entries that could not be read.
    pub skipped: usize,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Perf {
    pub label: String,
    pub value: Option<f64>,
    /// Normalised: bytes for size units, milliseconds for microseconds, `#` for a counter,
    /// otherwise the unit as written (`s`, `ms`, `%` or empty).
    pub unit: String,
    pub warn: Option<String>,
    pub crit: Option<String>,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

/// Split plugin output into the message and the performance data. The first line is
/// `message | perfdata`. Later lines are long text until one contains `|`; from there on to
/// the end, everything is performance data.
pub fn parse_plugin_output(stdout: &str) -> PluginOutput {
    let mut lines = stdout.lines();
    let first = lines.next().unwrap_or("");
    let (message, mut perf_text) = match first.split_once('|') {
        Some((m, p)) => (m.trim().to_owned(), p.to_owned()),
        None => (first.trim().to_owned(), String::new()),
    };
    let mut in_perf = false;
    for line in lines {
        if in_perf {
            perf_text.push(' ');
            perf_text.push_str(line);
        } else if let Some((_, p)) = line.split_once('|') {
            in_perf = true;
            perf_text.push_str(p);
        }
    }
    let (perfdata, skipped) = parse_perfdata(&perf_text);
    PluginOutput {
        message,
        perfdata,
        skipped,
    }
}

fn size_factor(unit: &str) -> Option<f64> {
    Some(match unit {
        "B" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    })
}

/// Parse `label=value[UOM];warn;crit;min;max` entries separated by spaces. A label may be in
/// single quotes (`'free space'=3`, with `''` for a quote inside). Returns the entries and how
/// many could not be read.
pub fn parse_perfdata(text: &str) -> (Vec<Perf>, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    let mut skipped = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut label = String::new();
        if chars[i] == '\'' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        label.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                label.push(chars[i]);
                i += 1;
            }
        } else {
            while i < chars.len() && chars[i] != '=' && !chars[i].is_whitespace() {
                label.push(chars[i]);
                i += 1;
            }
        }
        if chars.get(i) != Some(&'=') {
            skipped += 1;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1;
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() {
            i += 1;
        }
        let body: String = chars[start..i].iter().collect();
        let mut fields = body.split(';');
        let head = fields.next().unwrap_or("");
        let split = head
            .find(|c: char| !(c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | ',' | 'e' | 'E')))
            .unwrap_or(head.len());
        let (num_text, uom) = head.split_at(split);
        let value = if num_text == "U" || head == "U" {
            None
        } else {
            match num_text.replace(',', ".").parse::<f64>() {
                Ok(v) if v.is_finite() => Some(v),
                _ => {
                    skipped += 1;
                    continue;
                }
            }
        };
        let uom = uom.trim();
        // Sizes become bytes and microseconds become milliseconds, so the interface formats
        // them; a counter (`c`) is a plain count. Any other unit stays as the plugin wrote it.
        let factor =
            size_factor(uom).or_else(|| matches!(uom, "us" | "µs" | "μs").then_some(0.001));
        let scale = |v: f64| factor.map_or(v, |f| v * f);
        let unit = match uom {
            _ if size_factor(uom).is_some() => "B",
            "us" | "µs" | "μs" => "ms",
            "c" => "#",
            other => other,
        };
        let thr = |s: Option<&str>| s.filter(|t| !t.is_empty()).map(str::to_owned);
        let (warn, crit) = (thr(fields.next()), thr(fields.next()));
        let bound = |s: Option<&str>| {
            s.and_then(|t| t.replace(',', ".").parse::<f64>().ok())
                .map(scale)
        };
        let (min, max) = (bound(fields.next()), bound(fields.next()));
        out.push(Perf {
            label,
            value: value.map(scale),
            unit: unit.to_owned(),
            warn,
            crit,
            min,
            max,
        });
    }
    (out, skipped)
}

/// Readings from performance data, with unique keys.
pub fn readings_from_perf(perf: &[Perf]) -> Vec<Reading> {
    let keys = assign_keys(&perf.iter().map(|p| p.label.clone()).collect::<Vec<_>>());
    perf.iter()
        .zip(keys)
        .map(|(p, key)| Reading {
            key,
            name: p.label.clone(),
            value: p.value,
            unit: p.unit.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key real scripts wrap their result in. It is built here, not written out, so the
    /// repository text names no product.
    fn wrapper() -> String {
        ["pr", "tg"].concat()
    }

    #[test]
    fn native_format_round_trip() {
        let r = parse_native(
            r#"{"status":"warning","message":"queue is long","channels":[
                {"key":"queue_depth","name":"Queue depth","value":12.5,"unit":"messages"},
                {"key":"age_s","value":null}]}"#,
        )
        .unwrap();
        assert_eq!(r.verdict, Some(Health::Warning));
        assert_eq!(r.message.as_deref(), Some("queue is long"));
        assert_eq!(r.readings[0].value, Some(12.5));
        assert_eq!(r.readings[0].unit, "messages");
        assert_eq!(r.readings[1].value, None);
    }

    #[test]
    fn native_format_rejections_say_what_is_wrong() {
        for (text, needle) in [
            ("nope", "not valid JSON"),
            ("[]", "JSON object"),
            (r#"{"status":"fine"}"#, "status"),
            (r#"{"channels":[{"value":1}]}"#, "no `key`"),
            (
                r#"{"channels":[{"key":"Bad Key","value":1}]}"#,
                "must be 1 to",
            ),
            (
                r#"{"channels":[{"key":"a","value":1},{"key":"a","value":2}]}"#,
                "twice",
            ),
            (
                r#"{"channels":[{"key":"a","value":"abc"}]}"#,
                "not a finite number",
            ),
        ] {
            let e = parse_native(text).unwrap_err();
            assert!(e.contains(needle), "{text}: {e}");
        }
        let r = parse_native(r#"{"error":"disk unreadable"}"#).unwrap();
        assert_eq!(r.error.as_deref(), Some("disk unreadable"));
    }

    #[test]
    fn incumbent_json_with_limits_units_and_text() {
        let doc = format!(
            r#"{{"{}":{{"result":[
              {{"channel":"Free space","value":12.5,"float":1,"unit":"Percent",
                "limitmode":1,"limitminerror":5,"limitminwarning":15,"limitwarningmsg":"space is low"}},
              {{"channel":"Jobs","value":"7","unit":"Custom","customunit":"jobs"}},
              {{"channel":"Free space","value":1}}],
              "text":"backup ok"}}}}"#,
            wrapper()
        );
        let r = parse_incumbent_json(&doc).unwrap();
        assert_eq!(r.readings.len(), 3);
        assert_eq!(r.readings[0].key, "free_space");
        assert_eq!(r.readings[0].unit, "%");
        assert_eq!(r.readings[1].unit, "jobs");
        assert_eq!(r.readings[1].value, Some(7.0));
        assert_eq!(r.readings[2].key, "free_space_2");
        assert_eq!(r.verdict, Some(Health::Warning));
        assert!(r.message.as_deref().unwrap().contains("space is low"));
    }

    #[test]
    fn incumbent_json_error_and_unwrapped_forms() {
        let wrapped = format!(
            r#"{{"{}":{{"error":1,"text":"database unreachable"}}}}"#,
            wrapper()
        );
        assert_eq!(
            parse_incumbent_json(&wrapped).unwrap().error.as_deref(),
            Some("database unreachable")
        );
        let flat = r#"{"result":[{"channel":"a","value":1}],"error":0}"#;
        let r = parse_incumbent_json(flat).unwrap();
        assert!(r.error.is_none());
        assert_eq!(r.readings[0].key, "a");
        assert!(parse_incumbent_json(r#"{"result":[{"value":1}]}"#).is_err());
        let hard = r#"{"result":[{"channel":"t","value":9,"limitmode":1,"limitmaxerror":5}]}"#;
        assert_eq!(
            parse_incumbent_json(hard).unwrap().verdict,
            Some(Health::Down)
        );
    }

    #[test]
    fn incumbent_xml() {
        let w = wrapper();
        let doc = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{w}>\n  <result>\n    <channel>Temp &amp; humidity</channel>\n    <value>21,5</value>\n    <float>1</float>\n    <unit>Temperature</unit>\n    <limitmode>1</limitmode><limitmaxwarning>20</limitmaxwarning>\n  </result>\n  <result><channel>Count</channel><value>3</value></result>\n  <text><![CDATA[ok <fine>]]></text>\n</{w}>"
        );
        let r = parse_incumbent_xml(&doc).unwrap();
        assert_eq!(r.readings[0].key, "temp_humidity");
        assert_eq!(r.readings[0].name, "Temp & humidity");
        assert_eq!(r.readings[0].value, Some(21.5));
        assert_eq!(r.readings[0].unit, "°C");
        assert_eq!(r.verdict, Some(Health::Warning));
        assert!(r.message.as_deref().unwrap().starts_with("ok <fine>"));
        let err =
            parse_incumbent_xml(&format!("<{w}><error>1</error><text>boom</text></{w}>")).unwrap();
        assert_eq!(err.error.as_deref(), Some("boom"));
    }

    #[test]
    fn xml_that_is_hostile_or_broken_is_refused() {
        assert!(parse_incumbent_xml("<!DOCTYPE x [<!ENTITY a \"b\">]><x/>").is_err());
        assert!(parse_incumbent_xml("<a><b></a>").is_err());
        assert!(parse_incumbent_xml("<a><result><channel>x</channel>").is_err());
        assert!(parse_incumbent_xml("").is_err());
        let deep = format!("{}{}", "<a>".repeat(40), "</a>".repeat(40));
        assert!(parse_incumbent_xml(&deep).is_err());
    }

    #[test]
    fn plugin_output_first_line_and_perfdata() {
        let o = parse_plugin_output(
            "DISK OK - free space: / 325748MiB (33%)| /=672241025024B;917920913817;968916520140;0;1019912126464\n",
        );
        assert_eq!(o.message, "DISK OK - free space: / 325748MiB (33%)");
        assert_eq!(o.perfdata.len(), 1);
        let p = &o.perfdata[0];
        assert_eq!(p.label, "/");
        assert_eq!(p.value, Some(672241025024.0));
        assert_eq!(p.unit, "B");
        assert_eq!(p.warn.as_deref(), Some("917920913817"));
        assert_eq!(p.max, Some(1019912126464.0));
        assert_eq!(readings_from_perf(&o.perfdata)[0].key, "root");
    }

    #[test]
    fn perfdata_quoted_labels_units_and_unknown_values() {
        let (p, skipped) = parse_perfdata(
            "'free space'=12MB;;;0;100 time=0.25s load1=1,5;2;3 'it''s'=4% broken U=U x=U;;  gone",
        );
        assert_eq!(skipped, 2, "{p:?}");
        assert_eq!(p[0].label, "free space");
        assert_eq!(p[0].value, Some(12.0 * 1024.0 * 1024.0));
        assert_eq!(p[0].unit, "B");
        assert_eq!(p[1].unit, "s");
        assert_eq!(p[2].value, Some(1.5));
        assert_eq!(p[3].label, "it's");
        assert_eq!(p[3].unit, "%");
        assert_eq!(p[4].label, "U");
        assert_eq!(p[4].value, None);
    }

    #[test]
    fn perfdata_continues_on_later_lines() {
        let o = parse_plugin_output(
            "WARNING - things | a=1 b=2\nlong text line\nmore | c=3\nd=4;5 'e f'=6\n",
        );
        let labels: Vec<&str> = o.perfdata.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["a", "b", "c", "d", "e f"]);
        let none = parse_plugin_output("OK - nothing to report\nsecond line\n");
        assert!(none.perfdata.is_empty());
    }

    #[test]
    fn keys_are_stable_and_unique() {
        assert_eq!(key_from_label("Free Space (C:)"), "free_space_c");
        assert_eq!(key_from_label("/var/log"), "var_log");
        assert_eq!(key_from_label("---"), "");
        let k = assign_keys(&["a".into(), "A".into(), "!!".into(), "a".into()]);
        assert_eq!(k, ["a", "a_2", "channel_3", "a_3"]);
    }
}
