//! What the trap and syslog sensors share: asking the receiver, counting what matched in the
//! window, keeping the new matches as events, and the poll's message.
//!
//! A receiver sensor is polled like any other. Its poll reads what the process's receiver
//! stored for the device since `now - window`, counts it, and reports the counts as channels, so
//! the ordinary limits, failure counts and incidents apply; the receiver only supplies the
//! numbers. Because the window is a sliding one, a message counts at every poll until it is older
//! than the window: a sensor that goes Down on a `linkDown` trap stays Down for the window and
//! then recovers by itself, and a poll interval longer than the window can miss messages.

use crate::proto::receiver::{Received, ReceiverBatch, ReceiverKind, ReceiverQuery};
use crate::registry::ParamError;
use crate::sensor::{PollContext, PollOutput};
use probeward_model::{ChannelValue, Credential, Health, MAX_EVENTS_PER_POLL, SensorEvent};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

/// The shortest and longest window, in seconds.
pub const MIN_WINDOW_SECS: u32 = 10;
pub const MAX_WINDOW_SECS: u32 = 86_400;
pub const DEFAULT_WINDOW_SECS: u32 = 300;
/// Addresses a sensor may add to its device's own.
pub const MAX_EXTRA_SOURCES: usize = 16;
/// The longest filter pattern, and the most memory its compiled form may use.
pub const MAX_PATTERN_CHARS: usize = 256;
const PATTERN_SIZE_LIMIT: usize = 256 * 1024;

pub fn default_window() -> u32 {
    DEFAULT_WINDOW_SECS
}

/// What a match does to the sensor's own state, on top of the counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnMatch {
    /// Only count: the channel limits decide.
    #[default]
    Count,
    /// Warning while a message matched in the window.
    Warning,
    /// Down while a message matched in the window.
    Down,
}

pub fn validate_window(secs: u32) -> Result<(), ParamError> {
    if (MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(ParamError::field(
            "window_secs",
            format!("must be between {MIN_WINDOW_SECS} and {MAX_WINDOW_SECS} (one day)"),
        ))
    }
}

pub fn validate_sources(sources: &[IpAddr]) -> Result<(), ParamError> {
    if sources.len() > MAX_EXTRA_SOURCES {
        return Err(ParamError::field(
            "extra_sources",
            format!("at most {MAX_EXTRA_SOURCES} addresses"),
        ));
    }
    Ok(())
}

/// Compile a filter pattern with a bounded size, so a pattern cannot cost much to hold or run.
pub fn compile(field: &str, pattern: &str) -> Result<regex::Regex, ParamError> {
    if pattern.is_empty() || pattern.chars().count() > MAX_PATTERN_CHARS {
        return Err(ParamError::field(
            field,
            format!("must be 1 to {MAX_PATTERN_CHARS} characters"),
        ));
    }
    regex::RegexBuilder::new(pattern)
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|e| ParamError::field(field, format!("not a valid regular expression: {e}")))
}

/// The dotted OID `s` as arcs, or `None` when it is not one.
pub fn parse_oid(s: &str) -> Option<Vec<u32>> {
    let s = s.trim().trim_start_matches('.');
    if s.is_empty() {
        return None;
    }
    s.split('.').map(|p| p.parse::<u32>().ok()).collect()
}

/// `oid` is `prefix` or lies below it, arc by arc (so `1.3.6.1.2` is not a prefix of
/// `1.3.6.1.21`).
pub fn under(prefix: &[u32], oid: &str) -> bool {
    parse_oid(oid).is_some_and(|o| o.starts_with(prefix))
}

/// Turns a match into what is kept of it: the level the sender gives, one line, the parsed
/// message.
pub type Describe = dyn Fn(&Received) -> (Option<Health>, String, Value) + Sync;

pub struct Spec<'a> {
    pub kind: ReceiverKind,
    pub window_secs: u32,
    pub extra_sources: &'a [IpAddr],
    pub on_match: OnMatch,
    /// `trap` or `message`, for the sentences.
    pub noun: &'a str,
}

/// Where the sensor got to: the run of the receiver and the newest message it has seen, so that
/// each message becomes an event once.
#[derive(Default, Serialize, Deserialize)]
struct Cursor {
    boot: u64,
    last_seq: u64,
}

pub fn human_secs(secs: i64) -> String {
    let secs = secs.max(0);
    match secs {
        0..=89 => format!("{secs} s"),
        90..=5399 => format!("{} min", (secs + 30) / 60),
        5400..=172_799 => format!("{} h", (secs + 1800) / 3600),
        _ => format!("{} days", (secs + 43_200) / 86_400),
    }
}

pub async fn poll(
    spec: &Spec<'_>,
    ctx: &PollContext,
    previous: Option<Value>,
    is_match: &(dyn Fn(&Received) -> bool + Sync),
    describe: &Describe,
) -> PollOutput {
    let mut sources = vec![ctx.target.address];
    sources.extend(
        spec.extra_sources
            .iter()
            .filter(|a| **a != ctx.target.address),
    );
    // Only a v3 credential is of use: v1 and v2c messages are matched by their source.
    let credential: Option<Credential> = ctx
        .credential
        .clone()
        .filter(|c| matches!(c, Credential::SnmpV3 { .. }));
    let query = ReceiverQuery {
        kind: spec.kind,
        sources,
        now: ctx.now,
        window_secs: spec.window_secs,
        credential: if spec.kind == ReceiverKind::Trap {
            credential
        } else {
            None
        },
    };
    let batch = match ctx.clients.receivers.fetch(&query).await {
        Ok(b) => b,
        Err(e) => return PollOutput::from_error(e, previous),
    };
    let cursor: Cursor = previous
        .as_ref()
        .and_then(|p| serde_json::from_value(p.clone()).ok())
        .unwrap_or_default();
    summarise(spec, ctx, &cursor, batch, is_match, describe)
}

fn summarise(
    spec: &Spec<'_>,
    ctx: &PollContext,
    cursor: &Cursor,
    batch: ReceiverBatch,
    is_match: &(dyn Fn(&Received) -> bool + Sync),
    describe: &Describe,
) -> PollOutput {
    let received = batch.messages.len();
    let matched: Vec<&Received> = batch.messages.iter().filter(|m| is_match(m)).collect();
    let newest_seq = batch.messages.iter().map(|m| m.seq).max().unwrap_or(0);
    let same_run = cursor.boot == batch.boot;
    // Newest last; a flood of new matches keeps the newest few.
    let fresh: Vec<&Received> = matched
        .iter()
        .copied()
        .filter(|m| !same_run || m.seq > cursor.last_seq)
        .collect();
    let skip = fresh.len().saturating_sub(MAX_EVENTS_PER_POLL);
    let events: Vec<SensorEvent> = fresh
        .iter()
        .skip(skip)
        .map(|m| {
            let key = format!("{:016x}-{}", batch.boot, m.seq);
            let (level, summary, detail) = describe(m);
            SensorEvent::new(&key, m.at, level, &summary, detail)
        })
        .collect();

    let since_last = matched
        .last()
        .map(|m| (ctx.now - m.at).num_milliseconds().max(0) as f64 / 1000.0);
    let channels = vec![
        ChannelValue::new("matched", matched.len() as f64),
        ChannelValue::new("received", received as f64),
        ChannelValue::new("dropped", f64::from(batch.rate_limited)),
        ChannelValue::new("unreadable", f64::from(batch.rejected)),
        match since_last {
            Some(s) => ChannelValue::new("since_last_match_s", s),
            None => ChannelValue::unknown("since_last_match_s"),
        },
    ];

    let window = human_secs(i64::from(spec.window_secs));
    let mut message = if matched.is_empty() {
        format!(
            "No matching {}s in the last {window}; {received} received",
            spec.noun
        )
    } else {
        let latest = matched.last().map_or_else(String::new, |m| {
            let (_, summary, _) = describe(m);
            format!(
                "; latest {} ago: {}",
                human_secs((ctx.now - m.at).num_seconds()),
                summary
            )
        });
        format!(
            "{} of {received} {}s matched in the last {window}{latest}",
            matched.len(),
            spec.noun
        )
    };
    if batch.rate_limited > 0 {
        message.push_str(&format!(
            "; {} dropped by the rate limit (the device sends too fast)",
            batch.rate_limited
        ));
    }
    if batch.rejected > 0 {
        message.push_str(&format!(
            "; {} could not be read or failed authentication",
            batch.rejected
        ));
    }
    if batch.incomplete {
        message.push_str(&format!(
            "; the counts are a minimum: the receiver keeps messages for {} and a limited number per device",
            human_secs(i64::from(batch.retention_secs))
        ));
    }
    if let Some(n) = &batch.notice {
        message.push_str("; ");
        message.push_str(n);
    }
    let message = probeward_model::clean_text(&message, 600);

    let verdict = if matched.is_empty() {
        None
    } else {
        match spec.on_match {
            OnMatch::Count => None,
            OnMatch::Warning => Some(Health::Warning),
            OnMatch::Down => Some(Health::Down),
        }
    };
    let state = json!({ "boot": batch.boot, "last_seq": if same_run { newest_seq.max(cursor.last_seq) } else { newest_seq } });
    let mut out = PollOutput::ok(channels, verdict, Some(message), Some(state));
    if let probeward_model::PollOutcome::Ok { events: e, .. } = &mut out.outcome {
        *e = events.into_boxed_slice();
    }
    out
}
