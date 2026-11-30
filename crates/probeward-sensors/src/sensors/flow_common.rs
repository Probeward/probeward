//! What the NetFlow/IPFIX and sFlow sensors share: asking the collector for the finished
//! intervals of the window, summing them into channels, and the summary event of the intervals
//! that finished since the last poll.
//!
//! A flow sensor is polled like any other. Its poll sums what the process's collector
//! aggregated for the device (see [`crate::proto::flow`]); the collector only supplies the
//! tables. The channels are the ordinary ones, so limits, failure counts and incidents apply.
//! Silence is a reading (`since_last_flow_s`), not a failure: a poll fails only when the port
//! cannot be opened.

use crate::proto::flow::names::{protocol_name, service_label};
use crate::proto::flow::store::{
    CLASS_NAMES, Conversation, Count, Direction, Interval, Scope, Service,
};
use crate::proto::flow::{FlowBatch, FlowKind, FlowQuery, InterfaceDirection};
use crate::registry::ParamError;
use crate::sensor::{PollContext, PollOutput};
use probeward_model::{ChannelValue, MAX_EVENTS_PER_POLL, PollOutcome, SensorEvent};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;

pub const MIN_WINDOW_SECS: u32 = 60;
pub const MAX_WINDOW_SECS: u32 = 86_400;
pub const DEFAULT_WINDOW_SECS: u32 = 300;
/// Addresses a sensor may add to its device's own.
pub const MAX_EXTRA_SOURCES: usize = 16;
/// The most entries of each list a poll's message and event carry.
pub const MAX_TOP_N: u32 = 10;
pub const DEFAULT_TOP_N: u32 = 5;
/// The largest interface index (the top bits of an sFlow value say what kind it is).
pub const MAX_INTERFACE: u32 = 0x3fff_ffff;

pub fn default_window() -> u32 {
    DEFAULT_WINDOW_SECS
}

pub fn default_top_n() -> u32 {
    DEFAULT_TOP_N
}

/// Parameters of the `netflow` and `sflow` sensors.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowParams {
    /// How far back the poll sums, in seconds. Only whole intervals (one minute by default)
    /// that have finished count, and the rates are over the part of the window the probe has
    /// watched the device for.
    #[serde(default = "default_window")]
    pub window_secs: u32,
    /// Count only the traffic that entered or left by this interface, by its SNMP interface
    /// index (`ifIndex`). Without one, the whole device.
    #[serde(default)]
    pub interface: Option<u32>,
    /// With an interface: traffic that entered by it (`in`), left by it (`out`) or either.
    #[serde(default)]
    pub direction: InterfaceDirection,
    /// More addresses the device sends flows from, besides the one the sensor's device has.
    #[serde(default)]
    pub extra_sources: Vec<IpAddr>,
    /// The sampling interval to assume for a device that samples (sends one packet in N) without
    /// saying so in its flows. Counts are multiplied by it. Leave it out for a device that
    /// announces its own.
    #[serde(default)]
    pub sampling_rate: Option<u32>,
    /// How many of the biggest sources, destinations, conversations and services the poll's
    /// message and the summary events list.
    #[serde(default = "default_top_n")]
    pub top_n: u32,
}

pub fn validate(p: &FlowParams) -> Result<(), ParamError> {
    if !(MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&p.window_secs) {
        return Err(ParamError::field(
            "window_secs",
            format!("must be between {MIN_WINDOW_SECS} and {MAX_WINDOW_SECS} (one day)"),
        ));
    }
    if p.extra_sources.len() > MAX_EXTRA_SOURCES {
        return Err(ParamError::field(
            "extra_sources",
            format!("at most {MAX_EXTRA_SOURCES} addresses"),
        ));
    }
    if let Some(i) = p.interface
        && !(1..=MAX_INTERFACE).contains(&i)
    {
        return Err(ParamError::field(
            "interface",
            "must be an SNMP interface index (1 or more)",
        ));
    }
    if p.interface.is_none() && p.direction != InterfaceDirection::Either {
        return Err(ParamError::field(
            "direction",
            "needs an interface to apply to",
        ));
    }
    if let Some(s) = p.sampling_rate
        && !(1..=crate::proto::flow::MAX_SAMPLING).contains(&s)
    {
        return Err(ParamError::field(
            "sampling_rate",
            format!("must be between 1 and {}", crate::proto::flow::MAX_SAMPLING),
        ));
    }
    if !(1..=MAX_TOP_N).contains(&p.top_n) {
        return Err(ParamError::field(
            "top_n",
            format!("must be between 1 and {MAX_TOP_N}"),
        ));
    }
    Ok(())
}

/// Where the sensor got to: the run of the collector and the start of the newest interval it
/// has made an event of, so that each interval is in one event.
#[derive(Default, Serialize, Deserialize)]
struct Cursor {
    boot: u64,
    last_start: i64,
}

/// A table merged over intervals and exporters: the biggest entries of each interval, added up.
fn merge<K: Copy + Eq + std::hash::Hash + Ord>(
    lists: impl Iterator<Item = (K, Count)>,
    n: usize,
) -> Vec<(K, Count)> {
    let mut m: HashMap<K, Count> = HashMap::new();
    for (k, c) in lists {
        let e = m.entry(k).or_default();
        e.bytes = e.bytes.saturating_add(c.bytes);
        e.packets = e.packets.saturating_add(c.packets);
    }
    let mut v: Vec<(K, Count)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// What a set of intervals adds up to.
struct Summary {
    bytes: u64,
    packets: u64,
    flows: u64,
    class_bytes: [u64; 4],
    in_octets: u64,
    out_octets: u64,
    active_sources: u32,
    approximate: bool,
    sources: Vec<(IpAddr, Count)>,
    destinations: Vec<(IpAddr, Count)>,
    conversations: Vec<(Conversation, Count)>,
    services: Vec<(Service, Count)>,
}

fn summarise<'a>(intervals: impl Iterator<Item = &'a Interval> + Clone, n: usize) -> Summary {
    let mut s = Summary {
        bytes: 0,
        packets: 0,
        flows: 0,
        class_bytes: [0; 4],
        in_octets: 0,
        out_octets: 0,
        active_sources: 0,
        approximate: false,
        sources: Vec::new(),
        destinations: Vec::new(),
        conversations: Vec::new(),
        services: Vec::new(),
    };
    for iv in intervals.clone() {
        s.bytes = s.bytes.saturating_add(iv.totals.bytes);
        s.packets = s.packets.saturating_add(iv.totals.packets);
        s.flows = s.flows.saturating_add(iv.flows);
        for (a, b) in s.class_bytes.iter_mut().zip(iv.class_bytes) {
            *a = a.saturating_add(b);
        }
        s.in_octets = s.in_octets.saturating_add(iv.in_octets);
        s.out_octets = s.out_octets.saturating_add(iv.out_octets);
        s.active_sources = s.active_sources.max(iv.active_sources);
        s.approximate |= iv.approximate;
    }
    s.sources = merge(intervals.clone().flat_map(|i| i.sources.iter().copied()), n);
    s.destinations = merge(
        intervals
            .clone()
            .flat_map(|i| i.destinations.iter().copied()),
        n,
    );
    s.conversations = merge(
        intervals
            .clone()
            .flat_map(|i| i.conversations.iter().copied()),
        n,
    );
    s.services = merge(intervals.flat_map(|i| i.services.iter().copied()), n);
    s
}

fn pct(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| part as f64 * 100.0 / whole as f64)
}

/// A rate in bits per second, written for people.
pub fn human_bits(bps: f64) -> String {
    let (v, unit) = match bps {
        x if x >= 1e9 => (x / 1e9, "Gbit/s"),
        x if x >= 1e6 => (x / 1e6, "Mbit/s"),
        x if x >= 1e3 => (x / 1e3, "kbit/s"),
        x => (x, "bit/s"),
    };
    if v >= 100.0 || unit == "bit/s" {
        format!("{v:.0} {unit}")
    } else {
        format!("{v:.1} {unit}")
    }
}

fn conversation_label(c: &Conversation) -> String {
    format!(
        "{} to {} {}",
        c.src,
        c.dst,
        service_label(c.protocol, c.port)
    )
}

fn entry_json<K>(key: K, count: Count, total: u64, describe: impl Fn(K) -> Value) -> Value {
    let mut v = describe(key);
    if let Some(o) = v.as_object_mut() {
        o.insert("bytes".into(), json!(count.bytes));
        o.insert("packets".into(), json!(count.packets));
        o.insert(
            "share_pct".into(),
            json!(pct(count.bytes, total).map(|p| (p * 10.0).round() / 10.0)),
        );
    }
    v
}

/// The tables of a summary as JSON, for the event.
fn tables_json(s: &Summary) -> Value {
    let host = |h: IpAddr| json!({ "host": h.to_string() });
    json!({
        "sources": s.sources.iter().map(|(k, c)| entry_json(*k, *c, s.bytes, host)).collect::<Vec<_>>(),
        "destinations": s.destinations.iter().map(|(k, c)| entry_json(*k, *c, s.bytes, host)).collect::<Vec<_>>(),
        "conversations": s.conversations.iter().map(|(k, c)| entry_json(*k, *c, s.bytes, |c: Conversation| json!({
            "source": c.src.to_string(),
            "destination": c.dst.to_string(),
            "protocol": protocol_name(c.protocol),
            "port": c.port,
            "service": service_label(c.protocol, c.port),
        }))).collect::<Vec<_>>(),
        "services": s.services.iter().map(|(k, c)| entry_json(*k, *c, s.bytes, |v: Service| json!({
            "protocol": protocol_name(v.protocol),
            "port": v.port,
            "service": service_label(v.protocol, v.port),
        }))).collect::<Vec<_>>(),
        "protocols": CLASS_NAMES.iter().zip(s.class_bytes).map(|(n, b)| json!({"protocol": n, "bytes": b})).collect::<Vec<_>>(),
    })
}

pub struct Spec<'a> {
    pub kind: FlowKind,
    pub params: &'a FlowParams,
}

pub async fn poll(spec: &Spec<'_>, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
    let p = spec.params;
    let mut exporters = vec![ctx.target.address];
    exporters.extend(p.extra_sources.iter().filter(|a| **a != ctx.target.address));
    let query = FlowQuery {
        kind: spec.kind,
        exporters,
        scope: match p.interface {
            Some(i) => Scope::interface(i, Direction::from(p.direction)),
            None => Scope::ALL,
        },
        now: ctx.now,
        window_secs: p.window_secs,
        sampling: p.sampling_rate,
    };
    let batch = match ctx.clients.flows.fetch(&query).await {
        Ok(b) => b,
        Err(e) => return PollOutput::from_error(e, previous),
    };
    let cursor: Cursor = previous
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    summarise_poll(spec, ctx, &cursor, &batch)
}

fn summarise_poll(
    spec: &Spec<'_>,
    ctx: &PollContext,
    cursor: &Cursor,
    batch: &FlowBatch,
) -> PollOutput {
    let p = spec.params;
    let sflow = spec.kind == FlowKind::Sflow;
    let n = p.top_n as usize;
    let intervals: Vec<&Interval> = batch.exporters.iter().flat_map(|e| &e.intervals).collect();
    let covered = batch
        .exporters
        .iter()
        .map(|e| e.covered_secs)
        .max()
        .unwrap_or(0);
    let s = summarise(intervals.iter().copied(), n);
    let sum = |f: fn(&crate::proto::flow::ExporterView) -> u32| -> u32 {
        batch
            .exporters
            .iter()
            .map(f)
            .fold(0u32, u32::saturating_add)
    };
    let (dropped, unreadable, undecoded, lost) = (
        sum(|e| e.dropped),
        sum(|e| e.unreadable),
        sum(|e| e.undecoded),
        sum(|e| e.lost),
    );
    let last_flow = batch.exporters.iter().filter_map(|e| e.last_flow).max();
    let sampling = batch.exporters.iter().filter_map(|e| e.sampling).max();

    let mut channels: Vec<ChannelValue> = Vec::new();
    let rate = |v: u64, mult: f64| (covered > 0).then(|| v as f64 * mult / f64::from(covered));
    let mut put = |key: &str, v: Option<f64>| {
        channels.push(match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        });
    };
    put("bits_per_s", rate(s.bytes, 8.0));
    put("packets_per_s", rate(s.packets, 1.0));
    if !sflow {
        put("flows_per_s", rate(s.flows, 1.0));
    }
    let top_bytes = |c: Option<&Count>| c.map_or(0, |c| c.bytes);
    let tops = [
        ("top_source", top_bytes(s.sources.first().map(|(_, c)| c))),
        (
            "top_destination",
            top_bytes(s.destinations.first().map(|(_, c)| c)),
        ),
        (
            "top_conversation",
            top_bytes(s.conversations.first().map(|(_, c)| c)),
        ),
        ("top_service", top_bytes(s.services.first().map(|(_, c)| c))),
    ];
    for (name, bytes) in tops {
        put(&format!("{name}_bps"), rate(bytes, 8.0));
        put(
            &format!("{name}_share_pct"),
            if covered > 0 {
                pct(bytes, s.bytes)
            } else {
                None
            },
        );
    }
    for (name, bytes) in CLASS_NAMES.iter().zip(s.class_bytes) {
        put(&format!("{name}_bps"), rate(bytes, 8.0));
    }
    put(
        "active_sources",
        (covered > 0).then(|| f64::from(s.active_sources)),
    );
    if sflow && p.interface.is_some() {
        put("interface_in_bps", rate(s.in_octets, 8.0));
        put("interface_out_bps", rate(s.out_octets, 8.0));
    }
    put(
        "since_last_flow_s",
        last_flow.map(|t| (ctx.now - t).num_milliseconds().max(0) as f64 / 1000.0),
    );
    put("dropped", Some(f64::from(dropped)));
    put("lost", Some(f64::from(lost)));
    put("unreadable", Some(f64::from(unreadable)));
    if !sflow {
        put("undecoded", Some(f64::from(undecoded)));
    }

    let window = super::receiver_common::human_secs(i64::from(p.window_secs));
    let what = match p.interface {
        Some(i) => format!("interface {i}"),
        None => "the device".to_owned(),
    };
    let mut message = if covered == 0 {
        format!(
            "Collecting: no complete {}-second interval of {what} yet, listening on {}",
            batch.interval_secs,
            batch.listening.join(", ")
        )
    } else if s.bytes == 0 {
        let silent = last_flow.map_or_else(
            || "nothing has been received from it".to_owned(),
            |t| {
                format!(
                    "the last flow came {} ago",
                    super::receiver_common::human_secs((ctx.now - t).num_seconds())
                )
            },
        );
        format!("No traffic from {what} in the last {window}; {silent}")
    } else {
        let mut m = format!(
            "{} over the last {}",
            human_bits(s.bytes as f64 * 8.0 / f64::from(covered)),
            super::receiver_common::human_secs(i64::from(covered)),
        );
        if let Some((h, c)) = s.sources.first() {
            m.push_str(&format!(
                "; top source {h} ({:.0}%)",
                pct(c.bytes, s.bytes).unwrap_or(0.0)
            ));
        }
        if let Some((h, c)) = s.destinations.first() {
            m.push_str(&format!(
                ", top destination {h} ({:.0}%)",
                pct(c.bytes, s.bytes).unwrap_or(0.0)
            ));
        }
        if let Some((c, k)) = s.conversations.first() {
            m.push_str(&format!(
                ", top conversation {} ({:.0}%)",
                conversation_label(c),
                pct(k.bytes, s.bytes).unwrap_or(0.0)
            ));
        }
        m
    };
    if let Some(r) = sampling.filter(|r| *r > 1) {
        message.push_str(&format!("; sampled 1 in {r}, so the counts are estimates"));
    }
    if dropped > 0 {
        message.push_str(&format!(
            "; {dropped} datagrams dropped by the rate limit (the device sends too fast)"
        ));
    }
    if lost > 0 {
        message.push_str(&format!(
            "; {lost} {} missing from the exporter's sequence",
            if sflow {
                "datagrams"
            } else {
                "datagrams or flows"
            }
        ));
    }
    if unreadable > 0 {
        message.push_str(&format!("; {unreadable} datagrams could not be read"));
    }
    if undecoded > 0 {
        message.push_str(&format!(
            "; {undecoded} data sets had no template yet (the exporter has not sent it since the probe started or it expired)"
        ));
    }
    if s.approximate {
        message.push_str("; the tables filled up, so the top lists are a minimum");
    }
    if batch.window_cut {
        message.push_str(&format!(
            "; the probe keeps {} of intervals, less than the window",
            super::receiver_common::human_secs(i64::from(batch.retention_secs))
        ));
    }
    let message = probeward_model::clean_text(&message, 600);

    // One event for the intervals that finished since the last poll.
    let same_run = cursor.boot == batch.boot;
    let floor = if same_run {
        cursor.last_start
    } else {
        i64::MIN
    };
    let fresh: Vec<&Interval> = intervals
        .iter()
        .copied()
        .filter(|iv| iv.start.timestamp() > floor)
        .collect();
    let newest = fresh.iter().map(|iv| iv.start.timestamp()).max();
    let mut events: Vec<SensorEvent> = Vec::new();
    if let Some(newest) = newest {
        let fs = summarise(fresh.iter().copied(), n);
        let first = fresh.iter().map(|iv| iv.start).min();
        let end = fresh
            .iter()
            .map(|iv| iv.start + chrono::TimeDelta::seconds(i64::from(iv.secs)))
            .max();
        if let (Some(first), Some(end)) = (first, end) {
            let secs = (end - first).num_seconds().max(1);
            let mut line = format!(
                "{} over {}",
                human_bits(fs.bytes as f64 * 8.0 / secs as f64),
                super::receiver_common::human_secs(secs),
            );
            if let Some((h, c)) = fs.sources.first() {
                line.push_str(&format!(
                    "; top source {h} ({:.0}%)",
                    pct(c.bytes, fs.bytes).unwrap_or(0.0)
                ));
            }
            if let Some((c, k)) = fs.conversations.first() {
                line.push_str(&format!(
                    ", top conversation {} ({:.0}%)",
                    conversation_label(c),
                    pct(k.bytes, fs.bytes).unwrap_or(0.0)
                ));
            }
            let mut detail = tables_json(&fs);
            if let Some(o) = detail.as_object_mut() {
                o.insert("from".into(), json!(first));
                o.insert("to".into(), json!(end));
                o.insert("seconds".into(), json!(secs));
                o.insert("bytes".into(), json!(fs.bytes));
                o.insert("packets".into(), json!(fs.packets));
                // sFlow has samples and no flows: the figure would be the packets again.
                if !sflow {
                    o.insert("flows".into(), json!(fs.flows));
                }
                o.insert(
                    "bits_per_s".into(),
                    json!((fs.bytes as f64 * 8.0 / secs as f64).round()),
                );
                o.insert("active_sources".into(), json!(fs.active_sources));
                o.insert("approximate".into(), json!(fs.approximate));
                o.insert("sampling".into(), json!(sampling));
                if let Some(i) = p.interface {
                    o.insert("interface".into(), json!(i));
                }
            }
            let key = format!("{:016x}-{newest}", batch.boot);
            events.push(SensorEvent::new(&key, end, None, &line, detail));
        }
    }
    events.truncate(MAX_EVENTS_PER_POLL);

    let state = json!({
        "boot": batch.boot,
        "last_start": if same_run { newest.unwrap_or(0).max(cursor.last_start) } else { newest.unwrap_or(0) },
    });
    let mut out = PollOutput::ok(channels, None, Some(message), Some(state));
    if let PollOutcome::Ok { events: e, .. } = &mut out.outcome {
        *e = events.into_boxed_slice();
    }
    out
}
