//! What the WinRM sensors share: connection parameters, running a batch of WQL queries,
//! and reading WMI dates.

use crate::error::ProtoError;
use crate::proto::winrm::{
    DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT, WinrmTarget, WmiObject, WmiValue, WqlQuery,
};
use crate::registry::ParamError;
use crate::sensor::{PollContext, PollOutput, step_timeout};
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Utc};
use probeward_model::{Credential, FailureKind};
use serde_json::Value;

/// Connection settings every WinRM sensor takes. Repeated in each parameter struct (rather
/// than flattened) so unknown fields are still rejected.
pub(crate) struct Conn {
    pub port: Option<u16>,
    pub https: bool,
    pub accept_self_signed: bool,
}

pub(crate) fn validate_conn(port: Option<u16>) -> Result<(), ParamError> {
    if port == Some(0) {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    Ok(())
}

/// Text that goes inside a single-quoted WQL string: backslash and quote escaped.
pub(crate) fn wql_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

/// A name that may appear in a WQL literal. Control characters are refused outright.
pub(crate) fn validate_name(field: &str, value: &str, what: &str) -> Result<(), ParamError> {
    if value.trim().is_empty() {
        return Err(ParamError::field(
            field,
            format!("{what} must not be empty"),
        ));
    }
    if value.len() > 256 || value.chars().any(char::is_control) {
        return Err(ParamError::field(
            field,
            format!("{what} must be at most 256 characters with no control characters"),
        ));
    }
    Ok(())
}

/// A WMI class, property or namespace segment: letters, digits and underscores, not
/// starting with a digit. Nothing else may reach a query we build, which is what keeps a
/// parameter from carrying WQL of its own.
pub(crate) fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    s.len() <= 128
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn validate_identifier(field: &str, value: &str, what: &str) -> Result<(), ParamError> {
    if is_identifier(value) {
        Ok(())
    } else {
        Err(ParamError::field(
            field,
            format!(
                "{what} must be 1 to 128 letters, digits and underscores, not starting with a digit"
            ),
        ))
    }
}

/// A property of an object by name. WMI names are case-insensitive, and the two transports
/// do not agree on the case they return.
pub(crate) fn prop<'a>(o: &'a WmiObject, name: &str) -> Option<&'a WmiValue> {
    o.props.get(name).or_else(|| {
        o.props
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    })
}

/// The text of a property, case-insensitively by name; the first element of an array.
pub(crate) fn text<'a>(o: &'a WmiObject, name: &str) -> Option<&'a str> {
    match prop(o, name)? {
        WmiValue::Text(t) => Some(t.as_str()),
        WmiValue::Array(a) => a.first().map(String::as_str),
        WmiValue::Null => None,
    }
}

pub(crate) fn target(ctx: &PollContext, conn: &Conn) -> Result<WinrmTarget, ProtoError> {
    let credential = match &ctx.credential {
        Some(c @ Credential::Windows { .. }) => c.clone(),
        Some(other) => {
            return Err(ProtoError::config(format!(
                "this sensor needs a Windows credential but the one assigned is {}",
                other.kind()
            )));
        }
        None => {
            return Err(ProtoError::config(
                "this sensor needs a Windows credential and none is assigned to it or inherited",
            ));
        }
    };
    let port = conn.port.unwrap_or(if conn.https {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    });
    Ok(WinrmTarget {
        addr: ctx.socket(port),
        host: ctx.target.hostname.clone(),
        https: conn.https,
        accept_self_signed: conn.accept_self_signed,
        credential,
        timeout: step_timeout(ctx),
    })
}

/// Run the queries and return the answer to each on its own, or the failed poll to report
/// when the connection or the login failed. For a sensor that can still say something useful
/// when one of its queries fails.
pub(crate) async fn run_each(
    ctx: &PollContext,
    conn: &Conn,
    queries: &[WqlQuery],
    previous: &Option<Value>,
) -> Result<Vec<Result<Vec<WmiObject>, ProtoError>>, PollOutput> {
    let fail = |e: ProtoError| PollOutput::from_error(e, previous.clone());
    let target = target(ctx, conn).map_err(fail)?;
    let results = ctx
        .clients
        .winrm
        .query(&target, queries)
        .await
        .map_err(fail)?;
    if results.len() != queries.len() {
        return Err(PollOutput::failed(
            FailureKind::Internal,
            "the WinRM client returned a different number of answers than queries",
            previous.clone(),
        ));
    }
    Ok(results)
}

/// Run the queries and return one object list per query, or the failed poll to report.
/// Any query that fails fails the poll: a sensor reads only what it needs.
pub(crate) async fn run(
    ctx: &PollContext,
    conn: &Conn,
    queries: &[WqlQuery],
    previous: &Option<Value>,
) -> Result<Vec<Vec<WmiObject>>, PollOutput> {
    run_each(ctx, conn, queries, previous)
        .await?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PollOutput::from_error(e, previous.clone()))
}

/// The single object a query for one instance should return.
pub(crate) fn one<'a>(
    objects: &'a [WmiObject],
    what: &str,
    previous: &Option<Value>,
) -> Result<&'a WmiObject, PollOutput> {
    objects.first().ok_or_else(|| {
        PollOutput::failed(
            FailureKind::Protocol,
            format!("WMI returned no {what}"),
            previous.clone(),
        )
    })
}

/// A WMI date as WS-Man delivers it (`2026-11-28T00:30:23.658564Z`, with or without an
/// offset) or in DMTF form (`20261128003023.658564+060`, the offset in minutes).
pub fn parse_datetime(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&t));
    }
    // DMTF: yyyymmddHHMMSS.mmmmmmsUUU
    if s.len() == 25 && s.as_bytes().get(14) == Some(&b'.') {
        let (base, offset) = s.split_at(21);
        let minutes: i32 = offset.parse().ok()?;
        let local = NaiveDateTime::parse_from_str(base, "%Y%m%d%H%M%S%.f").ok()?;
        let tz = FixedOffset::east_opt(minutes * 60)?;
        return tz
            .from_local_datetime(&local)
            .single()
            .map(|t| t.with_timezone(&Utc));
    }
    None
}

/// `Win32_QuickFixEngineering.InstalledOn` is free text: usually `M/D/YYYY`, sometimes
/// `YYYYMMDD`, and on old systems a hexadecimal FILETIME.
pub fn parse_install_date(s: &str) -> Option<NaiveDate> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mdy = |t: &str| NaiveDate::parse_from_str(t, "%m/%d/%Y").ok();
    if let Some(d) = mdy(s) {
        return Some(d);
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y%m%d") {
        return Some(d);
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(d);
    }
    if s.len() == 16
        && let Ok(ft) = u64::from_str_radix(s, 16)
    {
        let secs = (ft / 10_000_000).checked_sub(11_644_473_600)?;
        return DateTime::from_timestamp(i64::try_from(secs).ok()?, 0).map(|t| t.date_naive());
    }
    None
}

pub(crate) fn duration_text(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    let (d, h, m) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wsman_and_dmtf_dates() {
        let a = parse_datetime("2026-11-28T00:30:23.658564Z").unwrap();
        let b = parse_datetime("20261128013023.658564+060").unwrap();
        assert_eq!(a, b);
        assert_eq!(
            parse_datetime("2026-11-28T01:30:23+01:00")
                .unwrap()
                .timestamp(),
            a.timestamp()
        );
        assert!(parse_datetime("yesterday").is_none());
    }

    #[test]
    fn parses_install_dates() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 27).unwrap();
        assert_eq!(parse_install_date("11/27/2026"), Some(d));
        assert_eq!(parse_install_date("20261127"), Some(d));
        assert_eq!(
            parse_install_date("01dd5e0a1f6e8000").map(|x| x.year() > 2000),
            Some(true)
        );
        assert_eq!(parse_install_date(""), None);
        assert_eq!(parse_install_date("soon"), None);
    }

    use chrono::Datelike;

    #[test]
    fn only_identifiers_pass_as_names() {
        for good in ["Win32_Service", "_x", "A1", "a"] {
            assert!(is_identifier(good), "{good}");
        }
        let long = "a".repeat(129);
        for bad in [
            "", "1a", "a b", "a,b", "a'b", "a;b", "a.b", "a-b", "a*", "a\\b", "a\n", "é", &long,
        ] {
            assert!(!is_identifier(bad), "{bad:?}");
        }
    }

    #[test]
    fn properties_are_found_without_regard_to_case() {
        let o = crate::testing::wmi("X", &[("DiskReadBytesPersec", "7")]);
        assert_eq!(text(&o, "diskreadbytespersec"), Some("7"));
        assert_eq!(text(&o, "DiskReadBytesPersec"), Some("7"));
        assert_eq!(text(&o, "Other"), None);
    }

    #[test]
    fn escapes_wql_strings() {
        assert_eq!(wql_string(r"it's C:\x"), r"it\'s C:\\x");
    }
}
