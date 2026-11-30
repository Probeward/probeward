//! The `win_wql` sensor: an administrator's own WQL `SELECT`, with numeric properties of one
//! row mapped to channels.
//!
//! The query is checked before it is stored and again before every poll. Only a single
//! `SELECT` of the form `SELECT <properties or *> FROM <class> [WHERE <condition>]` passes:
//! nothing else is sent to the target, so the sensor can read and nothing more. The WinRM
//! client builds enumerations only and has no way to call a method, which is the second
//! barrier.

use super::prometheus::valid_channel_key;
use super::rest_json::{ValueMapping, label_of};
use super::win_common::{self as common, Conn};
use crate::proto::winrm::{DEFAULT_NAMESPACE, WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_CHANNELS: usize = 30;
const MAX_QUERY: usize = 2000;
const MAX_NAMESPACE_DEPTH: usize = 8;
/// The channel every poll reports, so the sensor has at least one channel the template knows.
const READ_CHANNEL: &str = "values_read";
/// How much of a text value from the target a message repeats.
const SHOWN: usize = 60;

fn default_scale() -> f64 {
    1.0
}
fn default_true() -> bool {
    true
}

/// One channel and the property of the chosen row it reads.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WqlChannel {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The property to read, for example `FreeSpace`. Letters, digits and underscores only.
    /// With a property list in the query it must be one of them.
    pub property: String,
    /// Multiply a numeric value by this.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Turns other values into numbers, for states such as `OK` or `Degraded`. Checked before
    /// numeric conversion. A text or boolean `from` also becomes the label shown for the
    /// number it maps to.
    #[serde(default)]
    pub value_map: Vec<ValueMapping>,
    /// The raw value must equal this (a string, a number or a boolean); anything else makes
    /// the sensor Down. Text is compared without regard to case.
    #[serde(default)]
    #[schemars(with = "Option<serde_json::Value>")]
    pub expected: Option<Value>,
    /// A missing value makes the sensor Down. With `false` the channel is just unknown.
    #[serde(default = "default_true")]
    pub required: bool,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `B`, `%` or `s`.
    #[serde(default)]
    pub unit: Option<String>,
}

/// Parameters of the `win_wql` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinWqlParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// A single WQL `SELECT <properties or *> FROM <class> [WHERE <condition>]`. Nothing else
    /// is accepted: no second statement, no semicolon, no `ASSOCIATORS OF`, `REFERENCES OF`
    /// or event query. Select only the properties you need, and filter in the `WHERE`
    /// clause, so the target does the least work.
    pub query: String,
    /// The WMI namespace, `root\cimv2` (the default) or another such as `root\wmi` or
    /// `root\microsoft\windows\storage`. Slashes work as well as backslashes.
    #[serde(default)]
    pub namespace: Option<String>,
    /// With `key_value`: the property that tells the rows apart (for example `Name`). The
    /// sensor reads the row whose property equals `key_value`. Without them it reads the
    /// first row the query returns.
    #[serde(default)]
    pub key_property: Option<String>,
    /// The value `key_property` must have, compared without regard to case.
    #[serde(default)]
    pub key_value: Option<String>,
    /// The values to read (1 to 30).
    pub channels: Vec<WqlChannel>,
}

pub struct WinWql;

/// What a checked query selects and from which class.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedQuery {
    /// `None` for `*`.
    pub properties: Option<Vec<String>>,
    pub class: String,
}

/// Words that, outside a string literal, turn a `SELECT` into something else or mean a
/// second statement. WQL has none of the statement kinds, so none of them is ever right.
const REFUSED_WORDS: &[&str] = &[
    "ASSOCIATORS",
    "REFERENCES",
    "WITHIN",
    "GROUP",
    "HAVING",
    "ORDER",
    "UNION",
    "JOIN",
    "INTO",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "EXEC",
    "EXECUTE",
    "CALL",
    "SELECT",
    "FROM",
];

/// Punctuation WQL needs outside string literals; everything else is refused.
const PUNCTUATION: &str = "*,.=<>!()+-";

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Punct(char),
    Literal,
}

/// Split the query into words, punctuation and string literals, refusing every character a
/// plain `SELECT` has no use for. A literal is `'...'` or `"..."` with `\` escaping the next
/// character, as WQL reads them; what is inside one is data and is not looked at further than
/// for control characters.
fn tokenise(query: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = query.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' || c == '"' {
            loop {
                match chars.next() {
                    None => return Err("a quoted string is not closed".into()),
                    Some('\\') => match chars.next() {
                        Some(e) if !e.is_control() => {}
                        _ => return Err("a quoted string ends in a bad escape".into()),
                    },
                    Some(q) if q == c => break,
                    Some(x) if x.is_control() => {
                        return Err("a quoted string holds a control character".into());
                    }
                    Some(_) => {}
                }
            }
            tokens.push(Token::Literal);
        } else if c.is_ascii_alphanumeric() || c == '_' {
            let mut word = String::from(c);
            while let Some(n) = chars.next_if(|n| n.is_ascii_alphanumeric() || *n == '_') {
                word.push(n);
            }
            tokens.push(Token::Word(word));
        } else if matches!(c, ' ' | '\t' | '\n' | '\r') {
        } else if PUNCTUATION.contains(c) {
            tokens.push(Token::Punct(c));
        } else if c == ';' {
            return Err(
                "contains `;`: only one statement is allowed, and WQL does not end one with a \
                 semicolon"
                    .into(),
            );
        } else {
            return Err(format!("contains {c:?}, which a SELECT never needs"));
        }
    }
    Ok(tokens)
}

/// Accept exactly `SELECT <* | name, name...> FROM <class> [WHERE ...]` and say why anything
/// else is refused.
pub(crate) fn parse_query(query: &str) -> Result<ParsedQuery, String> {
    let query = query.trim();
    if query.is_empty() {
        return Err("must not be empty".into());
    }
    if query.len() > MAX_QUERY {
        return Err(format!("must be at most {MAX_QUERY} characters"));
    }
    let tokens = tokenise(query)?;
    let is = |t: Option<&Token>, word: &str| matches!(t, Some(Token::Word(w)) if w.eq_ignore_ascii_case(word));
    if !is(tokens.first(), "SELECT") {
        return Err("must be a single SELECT statement and start with SELECT".into());
    }
    let mut at = 1;
    let properties = if tokens.get(at) == Some(&Token::Punct('*')) {
        at += 1;
        None
    } else {
        let mut names = Vec::new();
        loop {
            match tokens.get(at) {
                Some(Token::Word(w)) if common::is_identifier(w) => names.push(w.clone()),
                _ => {
                    return Err("the property list must be `*` or property names separated \
                                by commas"
                        .into());
                }
            }
            at += 1;
            if tokens.get(at) == Some(&Token::Punct(',')) {
                at += 1;
            } else {
                break;
            }
        }
        Some(names)
    };
    if !is(tokens.get(at), "FROM") {
        return Err("needs `FROM <class>` after the property list".into());
    }
    at += 1;
    let class = match tokens.get(at) {
        Some(Token::Word(w)) if common::is_identifier(w) => w.clone(),
        _ => return Err("needs a class name after FROM".into()),
    };
    at += 1;
    if class.starts_with("__") {
        return Err("system classes (names starting with `__`) are not read".into());
    }
    match tokens.get(at) {
        None => {}
        Some(_) if is(tokens.get(at), "WHERE") => {
            at += 1;
            if at >= tokens.len() {
                return Err("needs a condition after WHERE".into());
            }
        }
        Some(_) => {
            return Err("only an optional `WHERE <condition>` may follow the class name".into());
        }
    }
    for t in &tokens[at..] {
        if let Token::Word(w) = t
            && let Some(bad) = REFUSED_WORDS.iter().find(|r| w.eq_ignore_ascii_case(r))
        {
            return Err(format!(
                "the word {bad} is not allowed here: only a single SELECT is accepted"
            ));
        }
    }
    Ok(ParsedQuery { properties, class })
}

/// `root\cimv2` or `root/cimv2`, in any case, as the `root/cimv2` form the clients take.
pub(crate) fn normalise_namespace(ns: &str) -> Result<String, String> {
    let segments: Vec<&str> = ns
        .trim()
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    let Some(first) = segments.first() else {
        return Err("must not be empty".into());
    };
    if !first.eq_ignore_ascii_case("root") {
        return Err("must start with `root`, such as `root\\cimv2`".into());
    }
    if segments.len() > MAX_NAMESPACE_DEPTH {
        return Err(format!("is at most {MAX_NAMESPACE_DEPTH} levels deep"));
    }
    if let Some(bad) = segments.iter().find(|s| !common::is_identifier(s)) {
        return Err(format!(
            "level {bad:?} must be letters, digits and underscores"
        ));
    }
    Ok(segments.join("/"))
}

fn namespace_of(p: &WinWqlParams) -> String {
    p.namespace
        .as_deref()
        .and_then(|n| normalise_namespace(n).ok())
        .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned())
}

/// Whether a value from the target is the one a parameter names. Numbers compare as numbers,
/// text without regard to case.
fn same(text: &str, want: &Value) -> bool {
    let text = text.trim();
    match want {
        Value::String(w) => text.eq_ignore_ascii_case(w.trim()),
        Value::Number(n) => text
            .parse::<f64>()
            .ok()
            .is_some_and(|t| Some(t) == n.as_f64()),
        Value::Bool(b) => text.eq_ignore_ascii_case(if *b { "true" } else { "false" }),
        _ => false,
    }
}

/// A value from the target, made safe to repeat in a message.
fn shown(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > SHOWN {
        format!("{}...", clean.chars().take(SHOWN).collect::<String>())
    } else {
        clean
    }
}

impl KindSpec for WinWql {
    const KIND: &'static str = "win_wql";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    // An arbitrary query can be expensive for the target and can read anything the stored
    // account may, which an operator of one branch must not be able to do with a credential
    // they cannot see. See docs/sensors/win-wql.md.
    const ADMIN_ONLY: bool = true;
    type Params = WinWqlParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &WinWqlParams) -> Vec<ChannelDescriptor> {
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

    fn validate(p: &WinWqlParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        let parsed = parse_query(&p.query).map_err(|m| ParamError::field("query", m))?;
        if let Some(ns) = &p.namespace {
            normalise_namespace(ns).map_err(|m| ParamError::field("namespace", m))?;
        }
        let selected = |property: &str| {
            parsed
                .properties
                .as_ref()
                .is_none_or(|list| list.iter().any(|s| s.eq_ignore_ascii_case(property)))
        };
        match (&p.key_property, &p.key_value) {
            (None, None) => {}
            (Some(k), Some(v)) => {
                common::validate_identifier("key_property", k, "the key property")?;
                if !selected(k) {
                    return Err(ParamError::field(
                        "key_property",
                        "must be one of the properties in the query",
                    ));
                }
                common::validate_name("key_value", v, "the key value")?;
            }
            _ => {
                return Err(ParamError::field(
                    "key_value",
                    "`key_property` and `key_value` go together; give both or neither",
                ));
            }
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
            if c.key == READ_CHANNEL {
                return Err(bad("the key is reserved".into()));
            }
            if !keys.insert(&c.key) {
                return Err(bad("the key is used twice".into()));
            }
            common::validate_identifier("channels", &c.property, "the property name")
                .map_err(|e| bad(e.message))?;
            if !selected(&c.property) {
                return Err(bad(format!(
                    "the property {} is not in the query's property list",
                    c.property
                )));
            }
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
            if c.name.as_deref().is_some_and(|n| n.len() > 80) {
                return Err(bad("`name` is at most 80 characters".into()));
            }
            if c.unit.as_deref().is_some_and(|u| u.len() > 20) {
                return Err(bad("`unit` is at most 20 characters".into()));
            }
        }
        Ok(())
    }

    fn identity(p: &WinWqlParams) -> String {
        let query = p
            .query
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        format!(
            "win_wql:{}:{query}:{}",
            namespace_of(p).to_lowercase(),
            p.key_value.as_deref().unwrap_or("").trim().to_lowercase()
        )
    }

    fn build(p: WinWqlParams) -> Box<dyn Sensor> {
        Box::new(WqlSensor(p))
    }
}

struct WqlSensor(WinWqlParams);

/// The row the sensor reads, or the failed poll that says why there is none.
fn choose_row<'a>(
    p: &WinWqlParams,
    rows: &'a [WmiObject],
    previous: &Option<Value>,
) -> Result<&'a WmiObject, PollOutput> {
    let (Some(key), Some(want)) = (&p.key_property, &p.key_value) else {
        return rows.first().ok_or_else(|| {
            PollOutput::failed(
                FailureKind::Config,
                "the query returned no rows",
                previous.clone(),
            )
        });
    };
    let want = Value::String(want.clone());
    let hits: Vec<&WmiObject> = rows
        .iter()
        .filter(|r| common::text(r, key).is_some_and(|t| same(t, &want)))
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(PollOutput::failed(
            FailureKind::Config,
            format!(
                "none of the {} row(s) the query returned has {key} equal to {}",
                rows.len(),
                shown(p.key_value.as_deref().unwrap_or_default())
            ),
            previous.clone(),
        )),
        _ => Err(PollOutput::failed(
            FailureKind::Protocol,
            format!(
                "{} rows have {key} equal to {}; the sensor cannot tell which one it monitors",
                hits.len(),
                shown(p.key_value.as_deref().unwrap_or_default())
            ),
            previous.clone(),
        )),
    }
}

#[async_trait]
impl Sensor for WqlSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        // Checked again here: the parameters may have come from an older version or a file.
        if let Err(m) = parse_query(&p.query) {
            return PollOutput::failed(
                FailureKind::Config,
                format!("the query is refused: {m}"),
                previous,
            );
        }
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let mut query = WqlQuery {
            namespace: namespace_of(p),
            wql: p.query.trim().to_owned(),
            limit: None,
        };
        // Without a key the first row is the answer, so the rest is never read.
        if p.key_property.is_none() {
            query = query.limit(1);
        }
        let results = match common::run(ctx, &conn, &[query], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let row = match choose_row(p, &results[0], &previous) {
            Ok(r) => r,
            Err(out) => return out,
        };

        let mut channels = Vec::new();
        let mut problems = Vec::new();
        let mut summary = Vec::new();
        let mut read = 0u32;
        for c in &p.channels {
            let Some(text) = common::text(row, &c.property).map(str::trim) else {
                if c.required {
                    problems.push(format!("{} has no value", c.property));
                }
                channels.push(ChannelValue::unknown(c.key.as_str()));
                continue;
            };
            if let Some(exp) = &c.expected
                && !same(text, exp)
            {
                problems.push(format!(
                    "{} is {} but {} was expected",
                    c.property,
                    shown(text),
                    shown(&exp.as_str().map_or_else(|| exp.to_string(), str::to_owned))
                ));
            }
            let mapped = c
                .value_map
                .iter()
                .find(|m| same(text, &m.from))
                .map(|m| m.to);
            let number = mapped.or_else(|| {
                text.parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| v * c.scale)
            });
            if number.is_none() && c.expected.is_none() {
                problems.push(format!(
                    "{} is {}, which is not a number; add a value map entry for it",
                    c.property,
                    shown(text)
                ));
            }
            if summary.len() < 4 {
                summary.push(format!("{}={}", c.key, shown(text)));
            }
            channels.push(match number {
                Some(v) => {
                    read += 1;
                    ChannelValue::new(c.key.as_str(), v)
                }
                None => ChannelValue::unknown(c.key.as_str()),
            });
        }
        channels.push(ChannelValue::new(READ_CHANNEL, f64::from(read)));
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

    #[test]
    fn accepts_plain_selects() {
        let q = parse_query("select Name, FreeSpace from Win32_LogicalDisk where DeviceID = 'C:'")
            .expect("valid");
        assert_eq!(q.class, "Win32_LogicalDisk");
        assert_eq!(
            q.properties,
            Some(vec!["Name".to_owned(), "FreeSpace".to_owned()])
        );
        assert_eq!(
            parse_query("SELECT * FROM Win32_OperatingSystem")
                .expect("valid")
                .properties,
            None
        );
        // What is inside a literal is data: the words and the semicolon are not statements.
        parse_query(
            r"SELECT * FROM Win32_Service WHERE Name = 'a;b DELETE' AND PathName LIKE '%\'x%'",
        )
        .expect("valid");
    }

    #[test]
    fn refuses_everything_that_is_not_one_select() {
        for bad in [
            "",
            "   ",
            "DELETE FROM Win32_Service",
            "SELECT * FROM Win32_Service; SELECT * FROM Win32_Process",
            "SELECT * FROM Win32_Service;",
            "SELECT * FROM A DELETE FROM B",
            "SELECT * FROM Win32_Service WHERE Name='x' SELECT * FROM Win32_Process",
            "SELECT * FROM Win32_Service WHERE Name IN (SELECT Name FROM Win32_Process)",
            "ASSOCIATORS OF {Win32_Service.Name='x'}",
            "REFERENCES OF {Win32_Service.Name='x'}",
            "SELECT * FROM __InstanceModificationEvent WITHIN 5",
            "SELECT * FROM Win32_Process WITHIN 5",
            "SELECT * FROM __Namespace",
            "SELECT * FROM Win32_Service ORDER BY Name",
            "SELECT * FROM Win32_Service GROUP BY Name",
            "SELECT COUNT(*) FROM Win32_Service",
            "SELECT Name FROM",
            "SELECT FROM Win32_Service",
            "SELECT Name,, FROM Win32_Service",
            "SELECT * Win32_Service",
            "SELECT * FROM Win32_Service WHERE",
            "SELECT * FROM Win32_Service WHERE Name='unclosed",
            "SELECT * FROM Win32_Service WHERE Name='x\\",
            "SELECT * FROM Win32_Service -- comment",
            "SELECT * FROM Win32_Service /* c */",
            "SELECT * FROM Win32_Service WHERE Name = 'a\u{0}b'",
            "SELECT * FROM Win32_Service WHERE Name = $x",
            "SELECT * FROM Win32_Service\u{0}",
            "SELECT * FROM Win32_Service, Win32_Process",
            "SELECT * FROM Win32_Service Win32_Process",
            "SELECT * FROM {Win32_Service}",
            "SELECT * FROM Win32_Service WHERE\u{b}Name='x'",
        ] {
            assert!(parse_query(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(
            parse_query(&format!(
                "SELECT * FROM A WHERE B='{}'",
                "x".repeat(MAX_QUERY)
            ))
            .is_err()
        );
    }

    #[test]
    fn namespaces_take_either_slash() {
        assert_eq!(
            normalise_namespace(r"root\cimv2").as_deref(),
            Ok("root/cimv2")
        );
        assert_eq!(normalise_namespace("ROOT/WMI/").as_deref(), Ok("ROOT/WMI"));
        assert_eq!(
            normalise_namespace(r"\root\Microsoft\Windows\Storage").as_deref(),
            Ok("root/Microsoft/Windows/Storage")
        );
        for bad in [
            "",
            "cimv2",
            r"root\cimv2'",
            r"root\..\x",
            "root/a b",
            "root//\u{0}",
        ] {
            assert!(normalise_namespace(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn text_from_the_target_is_cleaned_before_it_is_repeated() {
        assert_eq!(shown("a\u{7}b\n"), "ab");
        assert_eq!(shown(&"x".repeat(100)).chars().count(), SHOWN + 3);
    }
}
