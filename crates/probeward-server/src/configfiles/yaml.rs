//! The YAML subset the configuration files use, read and written by code we control.
//!
//! Reading is strict on purpose. A configuration file is declarative data, so anchors, aliases,
//! tags, merge keys, duplicate keys and more than one document per file are refused with a
//! line and column. That also closes the alias-expansion attack: nothing is ever replayed.
//! Scalars follow the YAML 1.2 core schema (`yes` and `on` are text, not booleans).
//!
//! Writing is deterministic: block style, two-space indentation, keys in a fixed order (see
//! [`KEY_ORDER`]) and then alphabetically, quoting decided by one function, and no line folding,
//! so the same value always gives the same bytes and one changed value changes one line.

use saphyr_parser::{Event, Parser, ScalarStyle};
use serde_json::{Map, Number, Value};
use std::fmt::Write as _;

/// Bounds on what one file may ask of the parser.
#[derive(Clone, Copy, Debug)]
pub struct YamlLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for YamlLimits {
    fn default() -> Self {
        YamlLimits {
            max_bytes: 32 * 1024 * 1024,
            max_depth: 64,
            max_nodes: 2_000_000,
        }
    }
}

/// Line and column, both starting at 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pos {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    pub pos: Pos,
    pub message: String,
}

impl YamlError {
    fn at(pos: Pos, message: impl Into<String>) -> Self {
        YamlError {
            pos,
            message: message.into(),
        }
    }
}

/// A parsed node with where it started, kept so that an error found later in the typed layer
/// can still be reported with a line.
#[derive(Debug)]
pub struct Located {
    pos: Pos,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Scalar(Value),
    Seq(Vec<Located>),
    Map(Vec<(String, Pos, Located)>),
}

/// A parsed document: the value, and a way to find the line of any path in it.
#[derive(Debug)]
pub struct Parsed {
    pub value: Value,
    root: Located,
}

/// One step of a path into a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Key(String),
    Index(usize),
}

impl Parsed {
    /// The position of the deepest node on `path` that exists. For a key, the position of the
    /// key itself.
    pub fn locate(&self, path: &[Step]) -> Pos {
        let mut node = &self.root;
        let mut at = node.pos;
        for step in path {
            match (&node.kind, step) {
                (Kind::Map(entries), Step::Key(k)) => {
                    match entries.iter().find(|(name, _, _)| name == k) {
                        Some((_, key_pos, child)) => {
                            at = *key_pos;
                            node = child;
                        }
                        None => return at,
                    }
                }
                (Kind::Seq(items), Step::Index(i)) => match items.get(*i) {
                    Some(child) => {
                        at = child.pos;
                        node = child;
                    }
                    None => return at,
                },
                _ => return at,
            }
        }
        at
    }
}

enum Frame {
    Seq(Pos, Vec<Located>),
    Map(Pos, Vec<(String, Pos, Located)>, Option<(String, Pos)>),
}

/// Parse one YAML document into a JSON value, refusing everything the format does not use.
pub fn parse(text: &str, limits: &YamlLimits) -> Result<Parsed, YamlError> {
    if text.len() > limits.max_bytes {
        return Err(YamlError::at(
            Pos::default(),
            format!(
                "the file is larger than the limit of {} bytes",
                limits.max_bytes
            ),
        ));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Located> = None;
    let mut documents = 0usize;
    let mut nodes = 0usize;

    while let Some(next) = parser.next_event() {
        let (event, span) = next.map_err(|e| {
            YamlError::at(
                Pos {
                    line: e.marker().line(),
                    column: e.marker().col() + 1,
                },
                e.info().to_owned(),
            )
        })?;
        let pos = Pos {
            line: span.start.line(),
            column: span.start.col() + 1,
        };
        nodes += 1;
        if nodes > limits.max_nodes {
            return Err(YamlError::at(
                pos,
                format!("more than {} nodes in one file", limits.max_nodes),
            ));
        }
        let finished: Option<Located> = match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => None,
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    return Err(YamlError::at(
                        pos,
                        "more than one YAML document in a file; use one document per file",
                    ));
                }
                None
            }
            Event::Alias(_) => {
                return Err(YamlError::at(
                    pos,
                    "YAML aliases are not supported; write the value out",
                ));
            }
            Event::Scalar(text, style, anchor, tag) => {
                if anchor != 0 {
                    return Err(YamlError::at(pos, "YAML anchors are not supported"));
                }
                if tag.is_some() {
                    return Err(YamlError::at(pos, "YAML tags are not supported"));
                }
                match stack.last_mut() {
                    Some(Frame::Map(_, _, pending @ None)) => {
                        if style == ScalarStyle::Plain && text == "<<" {
                            return Err(YamlError::at(pos, "YAML merge keys are not supported"));
                        }
                        *pending = Some((text.into_owned(), pos));
                        None
                    }
                    _ => Some(Located {
                        pos,
                        kind: Kind::Scalar(resolve_scalar(&text, style, pos)?),
                    }),
                }
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag)
                if anchor != 0 || tag.is_some() =>
            {
                return Err(YamlError::at(
                    pos,
                    if anchor != 0 {
                        "YAML anchors are not supported"
                    } else {
                        "YAML tags are not supported"
                    },
                ));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                if matches!(stack.last(), Some(Frame::Map(_, _, None))) {
                    return Err(YamlError::at(pos, "a key must be plain text"));
                }
                if stack.len() >= limits.max_depth {
                    return Err(YamlError::at(
                        pos,
                        format!("nested more than {} levels deep", limits.max_depth),
                    ));
                }
                stack.push(if matches!(event, Event::SequenceStart(..)) {
                    Frame::Seq(pos, Vec::new())
                } else {
                    Frame::Map(pos, Vec::new(), None)
                });
                None
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq(pos, items)) => Some(Located {
                    pos,
                    kind: Kind::Seq(items),
                }),
                _ => return Err(YamlError::at(pos, "malformed document")),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map(pos, entries, None)) => Some(Located {
                    pos,
                    kind: Kind::Map(entries),
                }),
                _ => return Err(YamlError::at(pos, "a key has no value")),
            },
        };
        if let Some(node) = finished {
            match stack.last_mut() {
                None => {
                    if root.is_some() {
                        return Err(YamlError::at(pos, "more than one value at the top level"));
                    }
                    root = Some(node);
                }
                Some(Frame::Seq(_, items)) => items.push(node),
                Some(Frame::Map(_, entries, pending)) => {
                    let Some((key, key_pos)) = pending.take() else {
                        return Err(YamlError::at(pos, "malformed mapping"));
                    };
                    if entries.iter().any(|(k, _, _)| *k == key) {
                        return Err(YamlError::at(
                            key_pos,
                            format!("the key `{key}` appears twice in the same mapping"),
                        ));
                    }
                    entries.push((key, key_pos, node));
                }
            }
        }
    }
    let root =
        root.ok_or_else(|| YamlError::at(Pos { line: 1, column: 1 }, "the file is empty"))?;
    Ok(Parsed {
        value: to_value(&root),
        root,
    })
}

fn to_value(n: &Located) -> Value {
    match &n.kind {
        Kind::Scalar(v) => v.clone(),
        Kind::Seq(items) => Value::Array(items.iter().map(to_value).collect()),
        Kind::Map(entries) => {
            let mut m = Map::new();
            for (k, _, v) in entries {
                m.insert(k.clone(), to_value(v));
            }
            Value::Object(m)
        }
    }
}

/// YAML 1.2 core schema for plain scalars; everything quoted or in a block is text.
fn resolve_scalar(text: &str, style: ScalarStyle, pos: Pos) -> Result<Value, YamlError> {
    if style != ScalarStyle::Plain {
        return Ok(Value::String(text.to_owned()));
    }
    match resolve_plain(text) {
        Plain::Text => Ok(Value::String(text.to_owned())),
        Plain::Null => Ok(Value::Null),
        Plain::Bool(b) => Ok(Value::Bool(b)),
        Plain::Number(n) => Ok(Value::Number(n)),
        Plain::NotFinite => Err(YamlError::at(
            pos,
            "infinite and not-a-number values are not supported",
        )),
    }
}

enum Plain {
    Text,
    Null,
    Bool(bool),
    Number(Number),
    NotFinite,
}

fn resolve_plain(s: &str) -> Plain {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Plain::Null,
        "true" | "True" | "TRUE" => return Plain::Bool(true),
        "false" | "False" | "FALSE" => return Plain::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
        | ".nan" | ".NaN" | ".NAN" => return Plain::NotFinite,
        _ => {}
    }
    let b = s.as_bytes();
    let digits = |t: &[u8]| !t.is_empty() && t.iter().all(u8::is_ascii_digit);
    let unsigned = match b.first() {
        Some(b'+' | b'-') => &b[1..],
        _ => b,
    };
    if digits(unsigned) {
        let t = s.strip_prefix('+').unwrap_or(s);
        if let Ok(i) = t.parse::<i64>() {
            return Plain::Number(i.into());
        }
        if let Ok(u) = t.parse::<u64>() {
            return Plain::Number(u.into());
        }
        return t
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map_or(Plain::NotFinite, Plain::Number);
    }
    if let Some(h) = s.strip_prefix("0x")
        && !h.is_empty()
        && h.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return i64::from_str_radix(h, 16).map_or(Plain::Text, |i| Plain::Number(i.into()));
    }
    if let Some(o) = s.strip_prefix("0o")
        && !o.is_empty()
        && o.bytes().all(|c| (b'0'..=b'7').contains(&c))
    {
        return i64::from_str_radix(o, 8).map_or(Plain::Text, |i| Plain::Number(i.into()));
    }
    if is_core_float(unsigned) {
        let t = s.strip_prefix('+').unwrap_or(s);
        return t
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map_or(Plain::NotFinite, Plain::Number);
    }
    Plain::Text
}

/// `( [0-9]+ ( \. [0-9]* )? | \. [0-9]+ ) ( [eE] [-+]? [0-9]+ )?`
fn is_core_float(b: &[u8]) -> bool {
    let mut i = 0;
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    let mut frac_digits = 0;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let f = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        frac_digits = i - f;
        if int_digits == 0 && frac_digits == 0 {
            return false;
        }
    } else if int_digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let e = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e {
            return false;
        }
    }
    i == b.len() && (int_digits > 0 || frac_digits > 0)
}

// Writing ------------------------------------------------------------------------------------

/// Keys that come first, in this order, wherever they occur. Everything else follows
/// alphabetically. The table only affects readability; any order would be deterministic.
const KEY_ORDER: &[&str] = &[
    "format",
    "format_version",
    "layout",
    "scope",
    "id",
    "local",
    "name",
    "kind",
    "address",
    "hostname",
    "protocol",
    "windows_transport",
    "template",
    "enabled",
    "master",
    "discovery_key",
    "position",
    "time_zone",
    "type",
    "days",
    "start",
    "end",
    "duration_minutes",
    "to",
    "params",
    "limits",
    "channel_anomaly",
    "settings",
    "ranges",
    "exceptions",
    "depends_on",
    "maintenance_windows",
    "credentials",
    "destinations",
    "schedules",
    "sites",
    "groups",
    "devices",
    "sensors",
];

fn key_rank(k: &str) -> (usize, &str) {
    (
        KEY_ORDER
            .iter()
            .position(|x| *x == k)
            .unwrap_or(KEY_ORDER.len()),
        k,
    )
}

/// The canonical text of `v` (a mapping at the top level), ending in a newline.
pub fn emit(v: &Value) -> String {
    let mut out = String::new();
    match v {
        Value::Object(m) if !m.is_empty() => write_map(&mut out, m, 0),
        other => {
            write_scalar(&mut out, other);
            out.push('\n');
        }
    }
    out
}

fn indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn write_map(out: &mut String, m: &Map<String, Value>, level: usize) {
    let mut keys: Vec<&String> = m.keys().collect();
    keys.sort_by(|a, b| key_rank(a).cmp(&key_rank(b)));
    for k in keys {
        indent(out, level);
        write_entry(out, k, &m[k], level);
    }
}

/// `key: value` or `key:` followed by the nested block, starting where `out` is now.
fn write_entry(out: &mut String, key: &str, v: &Value, level: usize) {
    write_key(out, key);
    out.push(':');
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push('\n');
            write_map(out, m, level + 2);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push('\n');
            write_seq(out, a, level + 2);
        }
        other => {
            out.push(' ');
            write_scalar(out, other);
            out.push('\n');
        }
    }
}

fn write_seq(out: &mut String, a: &[Value], level: usize) {
    for item in a {
        indent(out, level);
        match item {
            Value::Object(m) if !m.is_empty() => {
                out.push_str("- ");
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort_by(|a, b| key_rank(a).cmp(&key_rank(b)));
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        indent(out, level + 2);
                    }
                    write_entry(out, k, &m[k], level + 2);
                }
            }
            Value::Array(inner) if !inner.is_empty() => {
                out.push_str("-\n");
                write_seq(out, inner, level + 2);
            }
            other => {
                out.push_str("- ");
                write_scalar(out, other);
                out.push('\n');
            }
        }
    }
}

fn write_key(out: &mut String, k: &str) {
    let simple = !k.is_empty()
        && k.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.');
    if simple && matches!(resolve_plain(k), Plain::Text) && !is_yaml11_word(k) {
        out.push_str(k);
    } else {
        write_quoted(out, k);
    }
}

fn write_scalar(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => {
            if plain_ok(s) {
                out.push_str(s);
            } else {
                write_quoted(out, s);
            }
        }
        Value::Array(_) => out.push_str("[]"),
        Value::Object(_) => out.push_str("{}"),
    }
}

/// Words other YAML tools read as booleans or null; quoted so every reader agrees.
fn is_yaml11_word(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "y" | "n" | "yes" | "no" | "on" | "off" | "null" | "true" | "false"
    )
}

/// Whether `s` can be written without quotes and read back as the same text.
fn plain_ok(s: &str) -> bool {
    let Some(first) = s.chars().next() else {
        return false;
    };
    if !(first.is_alphanumeric() || matches!(first, '_' | '/' | '.' | '(')) {
        return false;
    }
    if s.ends_with(' ') || s.ends_with(':') || s.ends_with('.') && s.len() == 1 {
        return false;
    }
    let mut prev = ' ';
    for (i, c) in s.char_indices() {
        let ok = c.is_alphanumeric()
            || matches!(
                c,
                '_' | '-' | '.' | '/' | '@' | '+' | '(' | ')' | '=' | '%' | ',' | ' ' | ':'
            );
        if !ok {
            return false;
        }
        // `: ` would start a mapping and a lone space run is fine, but a colon before a space
        // is not; a double space is kept quoted so it survives editors that trim.
        if c == ':' && s[i + 1..].starts_with(' ') {
            return false;
        }
        if c == ' ' && prev == ' ' {
            return false;
        }
        prev = c;
    }
    !matches!(
        resolve_plain(s),
        Plain::Null | Plain::Bool(_) | Plain::Number(_) | Plain::NotFinite
    ) && !is_yaml11_word(s)
}

fn write_quoted(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{85}' => out.push_str("\\N"),
            '\u{a0}' => out.push_str("\\_"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c) => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            '\u{feff}' | '\u{fffe}' | '\u{ffff}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn lim() -> YamlLimits {
        YamlLimits::default()
    }

    fn round(v: Value) -> Value {
        let text = emit(&v);
        parse(&text, &lim())
            .unwrap_or_else(|e| panic!("{e:?}\n{text}"))
            .value
    }

    #[test]
    fn awkward_strings_survive_a_round_trip() {
        let words = [
            "plain",
            "",
            " ",
            " lead",
            "trail ",
            "a  b",
            "yes",
            "No",
            "on",
            "Off",
            "y",
            "n",
            "null",
            "Null",
            "~",
            "true",
            "True",
            "1",
            "-1",
            "+1",
            "1.5",
            "1e3",
            ".5",
            "5.",
            ".inf",
            ".nan",
            "0x1F",
            "0o17",
            "0b11",
            "1_000",
            "12:30",
            "2024-01-01",
            "a: b",
            "a:b",
            "a:",
            ":a",
            "a #b",
            "a#b",
            "- x",
            "-",
            "? x",
            "*alias",
            "x *alias",
            "&anchor",
            "!tag",
            "!!str",
            "<<",
            "|",
            ">",
            "{a}",
            "[a]",
            "a, b",
            "'single'",
            "\"double\"",
            "back\\slash",
            "line\nbreak",
            "tab\there",
            "cr\rhere",
            "nul\u{0}here",
            "bell\u{7}",
            "nel\u{85}x",
            "nbsp\u{a0}x",
            "ls\u{2028}x",
            "ps\u{2029}x",
            "bom\u{feff}x",
            "ünïcödé",
            "日本語のセンサー",
            "emoji 🚀 here",
            "Ωmega — dash",
            "%percent",
            "@at",
            "`tick",
            "=",
            "---",
            "...",
            "https://example.org:8080/p?q=1&r=2",
            "C:\\Windows\\System32",
            "a/b/c",
            "(parenthesised)",
            "/leading/slash",
        ];
        for w in words {
            let v = json!({"name": w, "list": [w], "nested": {"k": w}, w: 1});
            assert_eq!(round(v.clone()), v, "word {w:?}");
        }
    }

    #[test]
    fn scalars_of_every_type_round_trip() {
        let v = json!({
            "a": 1, "b": -7, "c": 0.5, "d": 1.0, "e": 1e21, "f": true, "g": false, "h": null,
            "i": 18446744073709551615u64, "j": -9223372036854775808i64, "k": [], "l": {},
            "m": [[1, 2], [3]], "n": [{"x": 1, "y": [true]}, {}], "o": 1.5e-7
        });
        assert_eq!(round(v.clone()), v);
    }

    #[test]
    fn output_is_deterministic_and_ordered() {
        let v =
            json!({"zeta": 1, "name": "node", "id": "i", "alpha": 2, "settings": {"b": 1, "a": 2}});
        let text = emit(&v);
        assert_eq!(
            text,
            "id: i\nname: node\nsettings:\n  a: 2\n  b: 1\nalpha: 2\nzeta: 1\n"
        );
        assert_eq!(text, emit(&parse(&text, &lim()).unwrap().value));
    }

    #[test]
    fn hand_written_yaml_reads_as_expected() {
        let p = parse(
            "# comment\nname: x   # trailing\nlist:\n- a\n- b\nnum: 0x10\nflag: yes\nq: 'it''s'\nblock: |\n  one\n  two\n",
            &lim(),
        )
        .unwrap();
        assert_eq!(
            p.value,
            json!({"name": "x", "list": ["a", "b"], "num": 16, "flag": "yes", "q": "it's", "block": "one\ntwo\n"})
        );
    }

    fn refuses(text: &str, needle: &str) {
        let e = parse(text, &lim()).unwrap_err();
        assert!(
            e.message.contains(needle),
            "{} for {:?}",
            e.message,
            text.chars().take(60).collect::<String>()
        );
    }

    #[test]
    fn refuses_what_the_format_does_not_use() {
        refuses("a: &x 1\nb: *x\n", "anchors");
        refuses("a: *x\n", "anchor");
        refuses("a: !!str 1\n", "tags");
        refuses("a: 1\na: 2\n", "appears twice");
        refuses("base: {a: 1}\nx:\n  <<: {a: 1}\n", "merge keys");
        refuses("a: 1\n---\nb: 2\n", "more than one YAML document");
        refuses("", "empty");
        refuses("a: .inf\n", "not-a-number");
        refuses("? [a, b]\n: c\n", "plain text");
        refuses("a: [unclosed\n", "");
    }

    #[test]
    fn alias_bombs_are_refused_before_anything_expands() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            text.push_str(&format!(
                "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n",
                p = i - 1
            ));
        }
        let started = std::time::Instant::now();
        refuses(&text, "anchors");
        assert!(started.elapsed().as_secs() < 2);
    }

    #[test]
    fn depth_and_size_are_bounded() {
        let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
        assert!(parse(&format!("a: {deep}\n"), &lim()).is_err());
        let nested: String = (0..200).map(|i| format!("{}k:\n", " ".repeat(i))).collect();
        refuses(&nested, "levels deep");
        let small = YamlLimits {
            max_bytes: 10,
            ..lim()
        };
        assert!(
            parse("a: 1111111111111\n", &small)
                .unwrap_err()
                .message
                .contains("larger")
        );
        let few = YamlLimits {
            max_nodes: 5,
            ..lim()
        };
        assert!(
            parse("a: [1, 2, 3, 4, 5, 6]\n", &few)
                .unwrap_err()
                .message
                .contains("nodes")
        );
    }

    #[test]
    fn errors_carry_line_and_column() {
        let e = parse("a: 1\nb: 2\nb: 3\n", &lim()).unwrap_err();
        assert_eq!(e.pos.line, 3);
        let p = parse("a: 1\nlist:\n  - x: 1\n  - y: 2\n", &lim()).unwrap();
        let at = p.locate(&[
            Step::Key("list".into()),
            Step::Index(1),
            Step::Key("y".into()),
        ]);
        assert_eq!(at.line, 4);
    }
}
