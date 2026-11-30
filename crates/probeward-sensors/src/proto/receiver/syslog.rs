//! Reading syslog messages: RFC 5424 (versioned header, structured data) and RFC 3164 (the
//! older BSD format, which in practice is whatever a device sends after the priority).
//!
//! Pure functions over bytes. Devices are loose about both formats, so the reader is generous:
//! a message with no priority is taken as `user.notice`, a header it cannot read leaves the
//! whole text as the message, and nothing here refuses a datagram that has any text in it.
//! Everything kept is bounded and free of control characters, because the text comes from the
//! network.

use serde::{Deserialize, Serialize};

/// The longest message text kept, in characters. Longer lines are cut, not refused.
pub const MAX_MESSAGE_CHARS: usize = 2048;
const MAX_FIELD_CHARS: usize = 64;

/// The facility names of RFC 5424 table 1, by number.
pub const FACILITIES: [&str; 24] = [
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "security",
    "console",
    "solaris-cron",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
];

/// The severity names, by number: 0 is the most severe.
pub const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// One syslog message, as read.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SyslogMessage {
    pub facility: u8,
    pub severity: u8,
    /// `3164` or `5424`: which reading succeeded.
    pub rfc: u16,
    /// The timestamp the sender wrote, as written. The receiver's own time is on the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// The host name the sender wrote, which is not always the address it came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The program: RFC 5424 APP-NAME, or the RFC 3164 tag without its process id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msgid: Option<String>,
    pub message: String,
}

impl SyslogMessage {
    pub fn facility_name(&self) -> &'static str {
        FACILITIES
            .get(usize::from(self.facility))
            .copied()
            .unwrap_or("unknown")
    }
    pub fn severity_name(&self) -> &'static str {
        SEVERITIES
            .get(usize::from(self.severity))
            .copied()
            .unwrap_or("unknown")
    }
}

/// The facility number of a name (`auth`, `local3`) or of a number written in digits.
pub fn facility_number(s: &str) -> Option<u8> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u8>() {
        return (n < 24).then_some(n);
    }
    // Spellings seen in the wild for the same numbers.
    let s = match s.as_str() {
        "kernel" => "kern",
        "daemons" => "daemon",
        "authorization" => "auth",
        "printer" => "lpr",
        "log_audit" | "audit" => "security",
        "log_alert" => "console",
        "clock" => "solaris-cron",
        other => other,
    };
    FACILITIES
        .iter()
        .position(|f| *f == s)
        .and_then(|n| u8::try_from(n).ok())
}

/// The severity number of a name (`err`, `warning`) or of a number written in digits.
pub fn severity_number(s: &str) -> Option<u8> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u8>() {
        return (n < 8).then_some(n);
    }
    let s = match s.as_str() {
        "emergency" | "panic" => "emerg",
        "critical" => "crit",
        "error" => "err",
        "warn" => "warning",
        "information" | "informational" => "info",
        other => other,
    };
    SEVERITIES
        .iter()
        .position(|f| *f == s)
        .and_then(|n| u8::try_from(n).ok())
}

/// Read one datagram or one framed line. `None` only for an empty message.
pub fn parse(data: &[u8]) -> Option<SyslogMessage> {
    let text = String::from_utf8_lossy(data);
    let text = text.trim_matches(|c: char| c == '\0' || c == '\n' || c == '\r');
    if text.trim().is_empty() {
        return None;
    }
    let (pri, rest) = split_priority(text);
    let (facility, severity) = match pri {
        Some(p) => (p / 8, p % 8),
        // No priority: what a sender that forgot it most likely meant.
        None => (1, 5),
    };
    if let Some(m) = parse_5424(facility, severity, rest) {
        return Some(m);
    }
    Some(parse_3164(facility, severity, rest))
}

fn split_priority(text: &str) -> (Option<u8>, &str) {
    let Some(rest) = text.strip_prefix('<') else {
        return (None, text);
    };
    let Some(end) = rest.find('>') else {
        return (None, text);
    };
    let digits = &rest[..end];
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (None, text);
    }
    match digits.parse::<u16>() {
        // 191 is local7.debug, the largest priority the formats allow.
        Ok(p) if p <= 191 => (u8::try_from(p).ok(), &rest[end + 1..]),
        _ => (None, text),
    }
}

fn nil(s: &str) -> Option<String> {
    if s == "-" || s.is_empty() {
        None
    } else {
        Some(clean(s, MAX_FIELD_CHARS))
    }
}

fn clean(s: &str, max: usize) -> String {
    probeward_model::clean_text(&s.replace(['\n', '\r', '\t'], " "), max)
}

fn parse_5424(facility: u8, severity: u8, rest: &str) -> Option<SyslogMessage> {
    // VERSION is `1`, then a space.
    let (version, rest) = rest.split_once(' ')?;
    if version != "1" {
        return None;
    }
    let mut it = rest.splitn(6, ' ');
    let timestamp = it.next()?;
    let hostname = it.next()?;
    let app = it.next()?;
    let procid = it.next()?;
    let msgid = it.next()?;
    let tail = it.next().unwrap_or("-");
    // A real 5424 timestamp is a date: a header made of something else is not this format.
    if timestamp != "-" && !(timestamp.len() >= 10 && timestamp.as_bytes()[4] == b'-') {
        return None;
    }
    let message = skip_structured_data(tail)?;
    let message = message.strip_prefix('\u{feff}').unwrap_or(message);
    Some(SyslogMessage {
        facility,
        severity,
        rfc: 5424,
        timestamp: nil(timestamp),
        hostname: nil(hostname),
        app: nil(app),
        procid: nil(procid),
        msgid: nil(msgid),
        message: clean(message, MAX_MESSAGE_CHARS),
    })
}

/// The message that follows the structured data. `-` is none; otherwise one or more `[...]`
/// elements, in which `\]`, `\"` and `\\` are escaped.
fn skip_structured_data(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix('-') {
        return Some(rest.strip_prefix(' ').unwrap_or(rest));
    }
    if !s.starts_with('[') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
        let mut in_quotes = false;
        loop {
            match bytes.get(i)? {
                b'\\' => i += 2,
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b']' if !in_quotes => {
                    i += 1;
                    break;
                }
                _ => i += 1,
            }
        }
    }
    let rest = s.get(i..)?;
    Some(rest.strip_prefix(' ').unwrap_or(rest))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn parse_3164(facility: u8, severity: u8, rest: &str) -> SyslogMessage {
    let mut m = SyslogMessage {
        facility,
        severity,
        rfc: 3164,
        timestamp: None,
        hostname: None,
        app: None,
        procid: None,
        msgid: None,
        message: String::new(),
    };
    let mut body = rest;
    // "Mmm dd hh:mm:ss ", with the day padded by a space or a zero.
    if let Some((stamp, after)) = take_bsd_timestamp(body) {
        m.timestamp = Some(stamp.to_owned());
        body = after;
        // The host name follows a timestamp. A tag such as `sshd[1]:` can too (a sender
        // that leaves the host out), so a word ending in a colon is not taken for a host.
        if let Some((host, after)) = body.split_once(' ')
            && !host.is_empty()
            && !host.ends_with(':')
            && !host.contains('[')
        {
            m.hostname = nil(host);
            body = after;
        }
    }
    let (tag, message) = split_tag(body);
    if let Some(tag) = tag {
        let (app, pid) = match tag.split_once('[') {
            Some((a, p)) => (a, p.strip_suffix(']').map(str::to_owned)),
            None => (tag, None),
        };
        m.app = nil(app);
        m.procid = pid.and_then(|p| nil(&p));
    }
    m.message = clean(message, MAX_MESSAGE_CHARS);
    m
}

fn take_bsd_timestamp(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    if b.len() < 16 || !s.is_char_boundary(3) || !MONTHS.contains(&&s[..3]) || b[3] != b' ' {
        return None;
    }
    // "dd" or " d", a space, then hh:mm:ss.
    let day_ok = (b[4] == b' ' || b[4].is_ascii_digit()) && b[5].is_ascii_digit() && b[6] == b' ';
    let time_ok = b[7..15].iter().enumerate().all(|(i, c)| match i {
        2 | 5 => *c == b':',
        _ => c.is_ascii_digit(),
    });
    if !(day_ok && time_ok && b[15] == b' ') {
        return None;
    }
    Some((&s[..15], &s[16..]))
}

/// A tag is the word before the first colon, when that word is short and has no spaces
/// (`sshd[512]: ...`). Without one the whole text is the message.
fn split_tag(s: &str) -> (Option<&str>, &str) {
    if let Some(i) = s.find(':') {
        let tag = &s[..i];
        if !tag.is_empty() && tag.len() <= 48 && !tag.contains(' ') {
            let rest = &s[i + 1..];
            return (Some(tag), rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    (None, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> SyslogMessage {
        parse(s.as_bytes()).expect("a message")
    }

    #[test]
    fn rfc_5424_with_structured_data() {
        let m = p(
            "<165>1 2026-11-30T10:00:00.003Z router1 sshd 4321 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App]\"] \u{feff}login failed for admin",
        );
        assert_eq!((m.facility, m.severity, m.rfc), (20, 5, 5424));
        assert_eq!(m.facility_name(), "local4");
        assert_eq!(m.severity_name(), "notice");
        assert_eq!(m.hostname.as_deref(), Some("router1"));
        assert_eq!(m.app.as_deref(), Some("sshd"));
        assert_eq!(m.procid.as_deref(), Some("4321"));
        assert_eq!(m.msgid.as_deref(), Some("ID47"));
        assert_eq!(m.message, "login failed for admin");
    }

    #[test]
    fn rfc_5424_with_nil_fields_and_no_message() {
        let m = p("<34>1 - - - - - -");
        assert_eq!((m.facility, m.severity), (4, 2));
        assert_eq!(m.hostname, None);
        assert_eq!(m.app, None);
        assert_eq!(m.message, "");
    }

    #[test]
    fn rfc_3164_with_host_tag_and_process_id() {
        let m = p("<34>Oct 11 22:14:15 mymachine su[77]: 'su root' failed on /dev/pts/8");
        assert_eq!((m.facility, m.severity, m.rfc), (4, 2, 3164));
        assert_eq!(m.timestamp.as_deref(), Some("Oct 11 22:14:15"));
        assert_eq!(m.hostname.as_deref(), Some("mymachine"));
        assert_eq!(m.app.as_deref(), Some("su"));
        assert_eq!(m.procid.as_deref(), Some("77"));
        assert_eq!(m.message, "'su root' failed on /dev/pts/8");
    }

    #[test]
    fn rfc_3164_with_a_space_padded_day_and_no_host() {
        let m = p("<13>Nov  3 01:02:03 cron[9]: job done");
        assert_eq!(m.timestamp.as_deref(), Some("Nov  3 01:02:03"));
        assert_eq!(m.hostname, None);
        assert_eq!(m.app.as_deref(), Some("cron"));
        assert_eq!(m.message, "job done");
    }

    #[test]
    fn a_message_with_no_priority_or_header_is_still_kept() {
        let m = p("interface ether2 link down");
        assert_eq!((m.facility, m.severity), (1, 5));
        assert_eq!(m.app, None);
        assert_eq!(m.message, "interface ether2 link down");
        // A bracket that is not a priority is part of the text.
        assert_eq!(p("<x>hello").message, "<x>hello");
        assert_eq!(p("<999>hello").message, "<999>hello");
    }

    #[test]
    fn router_topics_without_a_tag_stay_in_the_message() {
        let m = p(
            "<14>Nov 30 10:00:00 host1 system,info,account user admin logged in from 192.0.2.5 via ssh",
        );
        assert_eq!(m.hostname.as_deref(), Some("host1"));
        assert_eq!(m.app, None);
        assert!(m.message.starts_with("system,info,account user admin"));
    }

    #[test]
    fn empty_input_is_nothing_and_control_characters_are_removed() {
        assert!(parse(b"").is_none());
        assert!(parse(b"\n\r\0").is_none());
        let m = p("<14>1 - h a - - - one\ttwo\u{1b}[31m three\nfour");
        assert_eq!(m.message, "one two[31m three four");
    }

    #[test]
    fn long_messages_are_cut_and_bad_utf8_is_shown() {
        let long = format!("<14>x {}", "a".repeat(5000));
        assert_eq!(p(&long).message.chars().count(), MAX_MESSAGE_CHARS);
        let m = parse(b"<14>host \xff\xfe broken").expect("a message");
        assert!(m.message.contains("broken"));
    }

    #[test]
    fn names_and_numbers_map_both_ways() {
        assert_eq!(facility_number("AUTH"), Some(4));
        assert_eq!(facility_number("local7"), Some(23));
        assert_eq!(facility_number("17"), Some(17));
        assert_eq!(facility_number("24"), None);
        assert_eq!(facility_number("nope"), None);
        assert_eq!(severity_number("Warning"), Some(4));
        assert_eq!(severity_number("error"), Some(3));
        assert_eq!(severity_number("8"), None);
    }
}
