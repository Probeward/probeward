//! The `win_perf` sensor: named properties of one performance counter instance, read from a
//! `Win32_PerfFormattedData_*` or `Win32_PerfRawData_*` class.

use super::prometheus::valid_channel_key;
use super::win_common::{self as common, Conn};
use crate::proto::winrm::WqlQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_COUNTERS: usize = 30;
/// Instances named in a message when a class has several and none was chosen.
const NAMED: usize = 10;
const FORMATTED_PREFIX: &str = "win32_perfformatteddata_";
const RAW_PREFIX: &str = "win32_perfrawdata_";
/// The channel every poll reports, so the sensor has at least one channel the template knows.
const READ_CHANNEL: &str = "counters_read";
/// 100 ns ticks in a second: the clock of `Timestamp_Sys100NS`.
const TICKS_PER_SECOND: f64 = 10_000_000.0;

/// How a counter property becomes a number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CounterMode {
    /// The property as it is. For every formatted class, and for raw counters that are not
    /// cumulative (a queue length, a byte count of something that is in use now).
    #[default]
    Value,
    /// A cumulative raw counter as a rate: the increase since the previous poll, per second.
    /// Raw classes only.
    Rate,
    /// A cumulative 100 ns timer as a percentage: the increase since the previous poll as a
    /// share of the time that passed. Raw classes only. A timer summed over several
    /// processors can read above 100.
    Percent,
}

fn default_scale() -> f64 {
    1.0
}

/// One property to report as a channel.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfCounter {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The property of the class, for example `PercentProcessorTime`. Letters, digits and
    /// underscores only.
    pub property: String,
    /// How the property becomes a number. See the sensor page.
    #[serde(default)]
    pub mode: CounterMode,
    /// Multiply the number by this.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Added after scaling, so that `value * scale + offset` can turn an idle percentage into
    /// a busy one (`scale: -1`, `offset: 100`).
    #[serde(default)]
    pub offset: f64,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `%`, `B` or `ops/s`.
    #[serde(default)]
    pub unit: Option<String>,
}

/// Parameters of the `win_perf` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinPerfParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The performance class, such as `Win32_PerfFormattedData_PerfOS_Memory` or
    /// `Win32_PerfRawData_PerfDisk_PhysicalDisk`. Only classes whose name starts with
    /// `Win32_PerfFormattedData_` or `Win32_PerfRawData_` are accepted.
    pub class: String,
    /// The instance, as the class's `Name` shows it (`_Total`, `C:`, `0 C:`). Leave it out
    /// for a class that has a single instance, such as the memory counters.
    #[serde(default)]
    pub instance: Option<String>,
    /// The properties to report (1 to 30).
    pub counters: Vec<PerfCounter>,
}

pub struct WinPerf;

fn is_raw(class: &str) -> bool {
    class.to_ascii_lowercase().starts_with(RAW_PREFIX)
}

fn needs_clock(p: &WinPerfParams) -> bool {
    p.counters.iter().any(|c| c.mode != CounterMode::Value)
}

impl KindSpec for WinPerf {
    const KIND: &'static str = "win_perf";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinPerfParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &WinPerfParams) -> Vec<ChannelDescriptor> {
        p.counters
            .iter()
            .map(|c| {
                ChannelDescriptor::new(
                    c.key.as_str(),
                    c.name.as_deref().unwrap_or_default(),
                    c.unit.as_deref().unwrap_or_default(),
                )
            })
            .collect()
    }

    fn validate(p: &WinPerfParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_identifier("class", &p.class, "the class name")?;
        let lower = p.class.to_ascii_lowercase();
        let prefixed = [FORMATTED_PREFIX, RAW_PREFIX]
            .iter()
            .any(|prefix| lower.len() > prefix.len() && lower.starts_with(prefix));
        if !prefixed {
            return Err(ParamError::field(
                "class",
                "must be a performance class: its name starts with `Win32_PerfFormattedData_` or \
                 `Win32_PerfRawData_`. For any other class, use the `win_wql` sensor",
            ));
        }
        if let Some(i) = &p.instance {
            common::validate_name("instance", i, "the instance name")?;
        }
        if p.counters.is_empty() || p.counters.len() > MAX_COUNTERS {
            return Err(ParamError::field(
                "counters",
                format!("needs 1 to {MAX_COUNTERS} entries"),
            ));
        }
        let raw = is_raw(&p.class);
        let mut keys = BTreeSet::new();
        for c in &p.counters {
            let bad =
                |m: String| ParamError::field("counters", format!("counter {:?}: {m}", c.key));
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
            common::validate_identifier("counters", &c.property, "the property name")
                .map_err(|e| bad(e.message))?;
            if c.mode != CounterMode::Value && !raw {
                return Err(bad(
                    "`rate` and `percent` need a `Win32_PerfRawData_` class; a formatted class \
                     already holds the computed value"
                        .into(),
                ));
            }
            if !c.scale.is_finite() || c.scale == 0.0 {
                return Err(bad("`scale` must be a non-zero number".into()));
            }
            if !c.offset.is_finite() {
                return Err(bad("`offset` must be a number".into()));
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

    fn identity(p: &WinPerfParams) -> String {
        let mut props: Vec<String> = p
            .counters
            .iter()
            .map(|c| c.property.to_ascii_lowercase())
            .collect();
        props.sort();
        props.dedup();
        format!(
            "win_perf:{}:{}:{}",
            p.class.to_ascii_lowercase(),
            p.instance.as_deref().unwrap_or("").trim().to_lowercase(),
            props.join(",")
        )
    }

    fn build(p: WinPerfParams) -> Box<dyn Sensor> {
        Box::new(PerfSensor(p))
    }
}

struct PerfSensor(WinPerfParams);

/// What one counter property gave in this poll.
enum Reading {
    Number(f64),
    /// A cumulative counter that has its first sample and needs a second.
    Waiting,
    /// No value, or one that is not a number.
    Missing,
}

/// What one poll leaves for the next: the clock and each cumulative counter's raw reading.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    at: u64,
    raw: BTreeMap<String, u64>,
}

impl PerfSensor {
    fn query(&self) -> WqlQuery {
        let p = &self.0;
        let mut select: Vec<&str> = vec!["Name"];
        if needs_clock(p) {
            select.push("Timestamp_Sys100NS");
        }
        for c in &p.counters {
            if !select.iter().any(|s| s.eq_ignore_ascii_case(&c.property)) {
                select.push(&c.property);
            }
        }
        let mut wql = format!("SELECT {} FROM {}", select.join(","), p.class);
        match &p.instance {
            Some(i) => {
                wql.push_str(&format!(" WHERE Name='{}'", common::wql_string(i.trim())));
                WqlQuery::cimv2(wql).limit(1)
            }
            // One more than is named, so that "several" is known without reading the class.
            None => WqlQuery::cimv2(wql).limit(NAMED + 1),
        }
    }
}

/// Increase of a cumulative counter, or `None` when it went backwards (a reset) or no time
/// passed.
fn increase(prev: &Saved, key: &str, now: u64, at: u64) -> Option<(f64, f64)> {
    let before = *prev.raw.get(key)?;
    let dt = at.checked_sub(prev.at).filter(|d| *d > 0)?;
    let dv = now.checked_sub(before)?;
    Some((dv as f64, dt as f64))
}

fn shown(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

#[async_trait]
impl Sensor for PerfSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let results = match common::run(ctx, &conn, &[self.query()], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let rows = &results[0];
        let what = p.instance.as_deref().map_or_else(
            || p.class.clone(),
            |i| format!("{} instance {}", p.class, i.trim()),
        );
        let row = match (&p.instance, rows.as_slice()) {
            (Some(_), []) => {
                return PollOutput::failed(
                    FailureKind::Config,
                    format!("{what} does not exist on the target"),
                    previous,
                );
            }
            (None, []) => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("{} returned no instance", p.class),
                    previous,
                );
            }
            (None, [_, _, ..]) => {
                let names: Vec<&str> = rows
                    .iter()
                    .take(NAMED)
                    .filter_map(|r| common::text(r, "Name"))
                    .collect();
                return PollOutput::failed(
                    FailureKind::Config,
                    format!(
                        "{} has several instances ({}{}); set `instance` to the one to read",
                        p.class,
                        names.join(", "),
                        if rows.len() > NAMED { ", ..." } else { "" }
                    ),
                    previous,
                );
            }
            (_, [row, ..]) => row,
        };

        let clock = if needs_clock(p) {
            let Some(at) =
                common::text(row, "Timestamp_Sys100NS").and_then(|t| t.trim().parse().ok())
            else {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("{what} has no Timestamp_Sys100NS, so a rate cannot be worked out"),
                    previous,
                );
            };
            at
        } else {
            0
        };
        let saved: Saved = previous
            .as_ref()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let mut next = Saved {
            at: clock,
            raw: BTreeMap::new(),
        };
        let mut channels = Vec::new();
        let mut parts = Vec::new();
        let mut missing = Vec::new();
        let mut waiting = false;
        let mut read = 0u32;
        for c in &p.counters {
            let text = common::text(row, &c.property).map(str::trim);
            let reading = match c.mode {
                CounterMode::Value => text
                    .and_then(|t| t.parse::<f64>().ok())
                    .filter(|v| v.is_finite())
                    .map_or(Reading::Missing, Reading::Number),
                CounterMode::Rate | CounterMode::Percent => {
                    match text.and_then(|t| t.parse::<u64>().ok()) {
                        None => Reading::Missing,
                        Some(raw) => {
                            next.raw.insert(c.key.clone(), raw);
                            match increase(&saved, &c.key, raw, clock) {
                                None => Reading::Waiting,
                                Some((dv, dt)) if c.mode == CounterMode::Rate => {
                                    Reading::Number(dv / (dt / TICKS_PER_SECOND))
                                }
                                Some((dv, dt)) => Reading::Number(dv / dt * 100.0),
                            }
                        }
                    }
                }
            };
            match reading {
                Reading::Number(v) => {
                    read += 1;
                    let v = v * c.scale + c.offset;
                    let unit = c.unit.as_deref().unwrap_or("");
                    parts.push(format!(
                        "{}={}{}{unit}",
                        c.key,
                        shown(v),
                        if unit.is_empty() { "" } else { " " }
                    ));
                    channels.push(ChannelValue::new(c.key.as_str(), v));
                }
                Reading::Waiting => {
                    waiting = true;
                    channels.push(ChannelValue::unknown(c.key.as_str()));
                }
                Reading::Missing => {
                    missing.push(c.property.as_str());
                    channels.push(ChannelValue::unknown(c.key.as_str()));
                }
            }
        }
        // A counter that never reads as a number is a mistake or a missing counter library,
        // not something the next poll will fix. A rate waiting for its first sample is not.
        if read == 0 && !waiting {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "{what} has no numeric value for {}; check the property names and that the \
                     account may read performance counters",
                    missing.join(", ")
                ),
                previous,
            );
        }
        channels.push(ChannelValue::new(READ_CHANNEL, f64::from(read)));
        let mut message = format!("{what}: {}", parts.join(", "));
        if parts.is_empty() {
            message =
                format!("{what}: first reading taken; the rates are known from the next poll");
        } else if waiting {
            message.push_str("; some rates are known from the next poll");
        }
        if !missing.is_empty() {
            message.push_str(&format!("; no number for {}", missing.join(", ")));
        }
        let state = (!next.raw.is_empty()).then(|| json!(next));
        PollOutput::ok(channels, None, Some(message), state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_that_went_backwards_has_no_increase() {
        let saved = Saved {
            at: 100,
            raw: BTreeMap::from([("k".to_owned(), 50)]),
        };
        assert_eq!(increase(&saved, "k", 80, 200), Some((30.0, 100.0)));
        assert_eq!(increase(&saved, "k", 10, 200), None);
        assert_eq!(increase(&saved, "k", 80, 100), None);
        assert_eq!(increase(&saved, "k", 80, 50), None);
        assert_eq!(increase(&saved, "other", 80, 200), None);
    }

    #[test]
    fn numbers_are_shown_without_trailing_zeros() {
        assert_eq!(shown(3.0), "3");
        assert_eq!(shown(2.5), "2.5");
        assert_eq!(shown(0.12345), "0.123");
    }
}
