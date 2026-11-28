//! Comparing a value read from a device with the values a template gives.
//!
//! The rules follow the loose comparison that device definitions written for other tools
//! (LibreNMS above all) were tested with: when either side looks like a number both are
//! compared as numbers, otherwise as text, and a missing object compares like empty text.

use crate::templates::{CompareOp, compile_bounded};

/// A number written the way a definition or an agent writes one: optional sign, digits, an
/// optional fraction and exponent, surrounding white space allowed. `inf`, `nan` and hex are
/// not numbers.
pub fn number(text: &str) -> Option<f64> {
    let t = text.trim();
    if t.is_empty()
        || !t.chars().any(|c| c.is_ascii_digit())
        || !t
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E'))
    {
        return None;
    }
    t.parse::<f64>().ok().filter(|f| f.is_finite())
}

/// The first number in a text such as `23.5 C` or `Temp: -4`, the way definitions expect a
/// reading with a unit to be understood.
pub fn first_number(text: &str) -> Option<f64> {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let mut j = i;
        if b[j] == b'-' {
            j += 1;
        }
        let digits_from = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let mut end = j;
        if j < b.len() && b[j] == b'.' {
            let mut k = j + 1;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            if k > j + 1 {
                end = k;
            }
        }
        if end > digits_from {
            return text[start..end].parse::<f64>().ok();
        }
        i = start + 1;
    }
    None
}

/// The numeric reading of a value when the other side of a comparison is a number: the
/// number itself, else a leading number (`12abc` is 12), else zero.
fn cast(text: Option<&str>) -> f64 {
    let t = text.unwrap_or("");
    if let Some(n) = number(t) {
        return n;
    }
    let s = t.trim_start();
    let b = s.as_bytes();
    let mut end = usize::from(b.first() == Some(&b'-'));
    let digits = end;
    while end < b.len() && b[end].is_ascii_digit() {
        end += 1;
    }
    if end == digits {
        return 0.0;
    }
    if end < b.len() && b[end] == b'.' {
        let mut k = end + 1;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k > end + 1 {
            end = k;
        }
    }
    s[..end].parse().unwrap_or(0.0)
}

fn numeric(a: Option<&str>, b: &str) -> bool {
    a.and_then(number).is_some() || number(b).is_some()
}

fn loose_eq(a: Option<&str>, b: &str) -> bool {
    if numeric(a, b) {
        cast(a) == cast(Some(b))
    } else {
        a.unwrap_or("") == b
    }
}

/// Membership, as PHP's `in_array` decides it: numbers when both sides are numbers, otherwise
/// the exact text. Unlike the ordering operators nothing is cast, so `abc` is not `0`.
fn member(a: Option<&str>, b: &str) -> bool {
    match (a.and_then(number), number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a.unwrap_or("") == b,
    }
}

fn ordered(a: Option<&str>, b: &str) -> Option<std::cmp::Ordering> {
    if numeric(a, b) {
        cast(a).partial_cmp(&cast(Some(b)))
    } else {
        Some(a.unwrap_or("").cmp(b))
    }
}

/// Does `have` (the object's value as text, `None` when the agent has no such object) pass
/// the test? Operators that take one value use the first; the text operators pass when any of
/// the values does.
pub fn compare(have: Option<&str>, op: CompareOp, values: &[String]) -> bool {
    let Some(first) = values.first() else {
        return false;
    };
    let text = have.unwrap_or("");
    let any = |f: &dyn Fn(&str) -> bool| values.iter().any(|v| !v.is_empty() && f(v));
    use std::cmp::Ordering::*;
    match op {
        CompareOp::Eq => loose_eq(have, first),
        CompareOp::Ne => !loose_eq(have, first),
        CompareOp::Lt => ordered(have, first) == Some(Less),
        CompareOp::Le => matches!(ordered(have, first), Some(Less | Equal)),
        CompareOp::Gt => ordered(have, first) == Some(Greater),
        CompareOp::Ge => matches!(ordered(have, first), Some(Greater | Equal)),
        CompareOp::Contains => any(&|v| text.contains(v)),
        CompareOp::NotContains => !any(&|v| text.contains(v)),
        CompareOp::Starts => any(&|v| text.starts_with(v)),
        CompareOp::NotStarts => !any(&|v| text.starts_with(v)),
        CompareOp::Ends => any(&|v| text.ends_with(v)),
        CompareOp::NotEnds => !any(&|v| text.ends_with(v)),
        CompareOp::Regex => values
            .iter()
            .any(|p| compile_bounded(p).is_ok_and(|r| r.is_match(text))),
        CompareOp::NotRegex => !values
            .iter()
            .any(|p| compile_bounded(p).is_ok_and(|r| r.is_match(text))),
        CompareOp::In => values.iter().any(|v| member(have, v)),
        CompareOp::NotIn => !values.iter().any(|v| member(have, v)),
        CompareOp::Exists => have.is_some() == (first == "true"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn numbers() {
        assert_eq!(number(" 12 "), Some(12.0));
        assert_eq!(number("-1.5e2"), Some(-150.0));
        assert_eq!(number("12 C"), None);
        assert_eq!(number("inf"), None);
        assert_eq!(number(""), None);
        assert_eq!(number("."), None);
        assert_eq!(first_number("23.5 C"), Some(23.5));
        assert_eq!(first_number("Temp: -4 degrees"), Some(-4.0));
        assert_eq!(first_number("v.12"), Some(0.12));
        assert_eq!(first_number("none"), None);
    }

    #[test]
    fn loose_comparison() {
        assert!(compare(Some("5"), CompareOp::Eq, &v(&["5.0"])));
        assert!(compare(Some("abc"), CompareOp::Eq, &v(&["abc"])));
        // Against a number, text without a leading number reads as zero.
        assert!(compare(Some("abc"), CompareOp::Eq, &v(&["0"])));
        assert!(!compare(Some("abc"), CompareOp::Eq, &v(&["5"])));
        assert!(compare(Some("12abc"), CompareOp::Eq, &v(&["12"])));
        assert!(compare(None, CompareOp::Eq, &v(&[""])));
        assert!(compare(None, CompareOp::Ne, &v(&["x"])));
        assert!(compare(Some("10"), CompareOp::Gt, &v(&["9"])));
        assert!(compare(Some("b"), CompareOp::Gt, &v(&["a"])));
        assert!(compare(
            Some("Cisco IOS"),
            CompareOp::Contains,
            &v(&["x", "IOS"])
        ));
        assert!(!compare(None, CompareOp::Contains, &v(&["IOS"])));
        assert!(compare(Some("Cisco"), CompareOp::Starts, &v(&["Cis"])));
        assert!(!compare(Some("Cisco"), CompareOp::Starts, &v(&[""])));
        assert!(compare(Some("v2.1"), CompareOp::Regex, &v(&[r"^v\d"])));
        assert!(compare(Some("3"), CompareOp::In, &v(&["1", "3.0"])));
        // Membership casts nothing: text is not the number zero.
        assert!(!compare(Some(".v1.1"), CompareOp::In, &v(&["", "0"])));
        assert!(compare(None, CompareOp::In, &v(&["", "0"])));
        assert!(compare(Some("0"), CompareOp::In, &v(&["", "0"])));
        assert!(compare(None, CompareOp::Exists, &v(&["false"])));
        assert!(compare(Some(""), CompareOp::Exists, &v(&["true"])));
        assert!(!compare(Some("x"), CompareOp::Eq, &[]));
    }
}
