//! What a flow collector keeps, and how it protects itself: per exporter, bounded tables of the
//! interval being filled, a ring of finished intervals, and a token bucket for datagrams.
//!
//! Pure and synchronous. Every function that depends on the time takes it as an argument, so
//! the tests drive intervals, retention and a flood with a scripted clock and no socket.
//!
//! Bounds, from the outside in:
//!
//! - A datagram from an exporter nobody watches is counted and dropped before it is decoded.
//! - A watched exporter gets a token bucket in datagrams: a sustained rate and a burst. A
//!   datagram that finds it empty is dropped and counted against the exporter.
//! - A datagram is read into at most a fixed number of records; templates are bounded in
//!   number, fields and domains (see [`super::netflow`]).
//! - The interval being filled holds a bounded number of keys per table. A full table replaces
//!   its smallest sampled key by a bigger new one and otherwise drops the new key, so the
//!   totals stay exact while the tables stay a fixed size.
//! - A finished interval keeps the biggest entries of each table only.
//! - Finished intervals are kept for the retention time, and all together within a byte budget
//!   (a scope that would exceed it gives up its own oldest intervals).
//! - At most a fixed number of exporters are watched, with a fixed number of scopes each.

use super::netflow::NetflowDecoder;
use super::{
    DecodeError, Decoded, ExporterView, FlowKind, FlowRecord, InterfaceCounters, MAX_SAMPLING,
    sflow,
};
use chrono::{DateTime, TimeDelta, Utc};
use probeward_model::Timestamp;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Scopes (interfaces some sensor asked about) one exporter may have besides the whole exporter.
pub const MAX_SCOPES: usize = 16;
/// Interfaces whose sFlow counters are followed per exporter.
pub const MAX_COUNTER_INTERFACES: usize = 256;
/// Sequences (domains, sub-agents) followed per exporter for lost datagrams.
const MAX_STREAMS: usize = 16;
/// Keys the services table holds, whatever the other tables hold.
const MAX_SERVICE_KEYS: usize = 512;
/// What a finished interval costs besides its entries, and per entry, about.
const INTERVAL_BASE_BYTES: usize = 256;
const ENTRY_BYTES: usize = 72;

/// The limits of the collector. Each can be changed with an environment variable (see
/// [`FlowLimits::from_env`]).
#[derive(Clone, Debug, PartialEq)]
pub struct FlowLimits {
    /// Datagrams per second one exporter may send, sustained.
    pub rate_per_sec: f64,
    /// Datagrams one exporter may send at once before the rate applies.
    pub burst: u32,
    /// Exporters watched at once, over both kinds.
    pub max_exporters: usize,
    /// Length of an interval, in seconds.
    pub interval_secs: u32,
    /// Keys per table in the interval being filled.
    pub keys: usize,
    /// Entries kept per table in a finished interval.
    pub top: usize,
    /// How long finished intervals are kept.
    pub retention: TimeDelta,
    /// Approximate bytes kept in finished intervals, over everything.
    pub byte_budget: usize,
    /// How long an exporter stays watched after the last sensor asked for it.
    pub watch_for: TimeDelta,
    /// How long a template is kept without being sent again.
    pub template_ttl: TimeDelta,
}

impl Default for FlowLimits {
    fn default() -> Self {
        FlowLimits {
            rate_per_sec: 2000.0,
            burst: 4000,
            max_exporters: 256,
            interval_secs: 60,
            keys: 1024,
            top: 20,
            retention: TimeDelta::hours(1),
            byte_budget: 64 * 1024 * 1024,
            watch_for: TimeDelta::hours(6),
            template_ttl: TimeDelta::minutes(30),
        }
    }
}

impl FlowLimits {
    /// The defaults, changed by `PROBEWARD_FLOW_RATE`, `_BURST`, `_EXPORTERS`, `_INTERVAL_SECS`,
    /// `_KEYS`, `_TOP`, `_RETENTION_SECS`, `_BYTES`, `_WATCH_SECS` and `_TEMPLATE_SECS`. A value
    /// that does not parse or is out of range is ignored, so a typo cannot switch the protection
    /// off.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut l = FlowLimits::default();
        let num = |name: &str, lo: u64, hi: u64| {
            get(name)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|v| (lo..=hi).contains(v))
        };
        if let Some(v) = get("PROBEWARD_FLOW_RATE")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 1.0 && *v <= 1_000_000.0)
        {
            l.rate_per_sec = v;
        }
        if let Some(v) = num("PROBEWARD_FLOW_BURST", 1, 1_000_000) {
            l.burst = u32::try_from(v).unwrap_or(l.burst);
        }
        if let Some(v) = num("PROBEWARD_FLOW_EXPORTERS", 1, 100_000) {
            l.max_exporters = usize::try_from(v).unwrap_or(l.max_exporters);
        }
        if let Some(v) = num("PROBEWARD_FLOW_INTERVAL_SECS", 5, 300).filter(|v| 3600 % v == 0) {
            l.interval_secs = u32::try_from(v).unwrap_or(l.interval_secs);
        }
        if let Some(v) = num("PROBEWARD_FLOW_KEYS", 64, 65_536) {
            l.keys = usize::try_from(v).unwrap_or(l.keys);
        }
        if let Some(v) = num("PROBEWARD_FLOW_TOP", 5, 100) {
            l.top = usize::try_from(v).unwrap_or(l.top);
        }
        if let Some(v) = num("PROBEWARD_FLOW_RETENTION_SECS", 600, 86_400) {
            l.retention = TimeDelta::seconds(i64::try_from(v).unwrap_or(3600));
        }
        if let Some(v) = num("PROBEWARD_FLOW_BYTES", 1 << 20, 16 << 30) {
            l.byte_budget = usize::try_from(v).unwrap_or(l.byte_budget);
        }
        if let Some(v) = num("PROBEWARD_FLOW_WATCH_SECS", 60, 30 * 86_400) {
            l.watch_for = TimeDelta::seconds(i64::try_from(v).unwrap_or(21_600));
        }
        if let Some(v) = num("PROBEWARD_FLOW_TEMPLATE_SECS", 60, 86_400) {
            l.template_ttl = TimeDelta::seconds(i64::try_from(v).unwrap_or(1800));
        }
        l
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Direction {
    In,
    Out,
    Either,
}

/// What the tables are kept for: the whole exporter, or the traffic of one interface.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Scope {
    interface: Option<(u32, Direction)>,
}

impl Scope {
    /// Everything the exporter sends.
    pub const ALL: Scope = Scope { interface: None };

    pub fn interface(index: u32, direction: Direction) -> Scope {
        Scope {
            interface: Some((index, direction)),
        }
    }

    pub fn interface_index(&self) -> Option<u32> {
        self.interface.map(|(i, _)| i)
    }

    fn matches(&self, r: &FlowRecord) -> bool {
        match self.interface {
            None => true,
            Some((i, Direction::In)) => r.in_if == i,
            Some((i, Direction::Out)) => r.out_if == i,
            Some((i, Direction::Either)) => r.in_if == i || r.out_if == i,
        }
    }
}

/// Bytes and packets, as estimated (scaled by the sampling rate where there is one).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Count {
    pub bytes: u64,
    pub packets: u64,
}

impl Count {
    fn add(&mut self, o: Count) {
        self.bytes = self.bytes.saturating_add(o.bytes);
        self.packets = self.packets.saturating_add(o.packets);
    }
}

/// A conversation: one direction between two hosts, for one transport service.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Conversation {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    /// The service port (see [`service_port`]); 0 for protocols without ports.
    pub port: u16,
}

/// A service: an IP protocol and its port.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Service {
    pub protocol: u8,
    pub port: u16,
}

/// The server side of a conversation, without knowing which side it is: the lower port, when
/// it is below the ephemeral range, else 0.
pub fn service_port(protocol: u8, src_port: u16, dst_port: u16) -> u16 {
    if !matches!(protocol, 6 | 17 | 132) {
        return 0;
    }
    let low = match (src_port, dst_port) {
        (0, p) | (p, 0) => p,
        (a, b) => a.min(b),
    };
    if low <= 49_151 { low } else { 0 }
}

/// The classes of the protocol mix, in the order of [`Interval::class_bytes`].
pub const CLASS_NAMES: [&str; 4] = ["tcp", "udp", "icmp", "other"];

fn class_of(protocol: u8) -> usize {
    match protocol {
        6 => 0,
        17 => 1,
        1 | 58 => 2,
        _ => 3,
    }
}

/// A table of counts with a fixed number of keys.
struct Table<K> {
    map: HashMap<K, Count>,
    cap: usize,
    /// A key was dropped or replaced, so the entries are a lower bound.
    lossy: bool,
    rng: u64,
}

impl<K: Copy + Eq + std::hash::Hash + Ord> Table<K> {
    fn new(cap: usize, seed: u64) -> Self {
        Table {
            map: HashMap::new(),
            cap,
            lossy: false,
            rng: seed | 1,
        }
    }

    fn next(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    fn add(&mut self, k: K, c: Count) {
        if let Some(e) = self.map.get_mut(&k) {
            e.add(c);
            return;
        }
        if self.map.len() < self.cap {
            self.map.insert(k, c);
            return;
        }
        // Full: the smallest of a few sampled keys makes room for a bigger newcomer; a smaller
        // newcomer is dropped. Either way the table is a lower bound from now on.
        self.lossy = true;
        let skip = (self.next() % 64) as usize;
        let victim = self
            .map
            .iter()
            .skip(skip)
            .chain(self.map.iter())
            .take(8)
            .min_by_key(|(_, v)| v.bytes)
            .map(|(k, v)| (*k, v.bytes));
        if let Some((vk, vb)) = victim
            && vb < c.bytes
        {
            self.map.remove(&vk);
            self.map.insert(k, c);
        }
    }

    /// The biggest `n` entries, biggest first; ties by key, so the result does not depend on
    /// the order of the map.
    fn top(&self, n: usize) -> Vec<(K, Count)> {
        let mut v: Vec<(K, Count)> = self.map.iter().map(|(k, c)| (*k, *c)).collect();
        v.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

/// The interval being filled.
struct Bucket {
    start: Timestamp,
    totals: Count,
    flows: u64,
    class_bytes: [u64; 4],
    sources: Table<IpAddr>,
    destinations: Table<IpAddr>,
    conversations: Table<Conversation>,
    services: Table<Service>,
    in_octets: u64,
    out_octets: u64,
}

impl Bucket {
    fn new(start: Timestamp, keys: usize) -> Self {
        let seed = u64::try_from(start.timestamp()).unwrap_or(1);
        Bucket {
            start,
            totals: Count::default(),
            flows: 0,
            class_bytes: [0; 4],
            sources: Table::new(keys, seed),
            destinations: Table::new(keys, seed.rotate_left(7)),
            conversations: Table::new(keys, seed.rotate_left(13)),
            services: Table::new(keys.min(MAX_SERVICE_KEYS), seed.rotate_left(29)),
            in_octets: 0,
            out_octets: 0,
        }
    }

    fn add(&mut self, r: &FlowRecord, sampling: u32) {
        let n = u64::from(sampling.max(1));
        let c = Count {
            bytes: r.bytes.saturating_mul(n),
            packets: r.packets.saturating_mul(n),
        };
        self.totals.add(c);
        self.flows = self.flows.saturating_add(n);
        let class = class_of(r.protocol);
        self.class_bytes[class] = self.class_bytes[class].saturating_add(c.bytes);
        let port = service_port(r.protocol, r.src_port, r.dst_port);
        self.sources.add(r.src, c);
        self.destinations.add(r.dst, c);
        self.conversations.add(
            Conversation {
                src: r.src,
                dst: r.dst,
                protocol: r.protocol,
                port,
            },
            c,
        );
        self.services.add(
            Service {
                protocol: r.protocol,
                port,
            },
            c,
        );
    }

    fn finish(self, secs: u32, top: usize) -> Interval {
        Interval {
            start: self.start,
            secs,
            totals: self.totals,
            flows: self.flows,
            class_bytes: self.class_bytes,
            active_sources: u32::try_from(self.sources.map.len()).unwrap_or(u32::MAX),
            active_conversations: u32::try_from(self.conversations.map.len()).unwrap_or(u32::MAX),
            approximate: self.sources.lossy
                || self.destinations.lossy
                || self.conversations.lossy
                || self.services.lossy,
            sources: self.sources.top(top),
            destinations: self.destinations.top(top),
            conversations: self.conversations.top(top),
            services: self.services.top(top),
            in_octets: self.in_octets,
            out_octets: self.out_octets,
        }
    }
}

/// One finished interval: the totals, and the biggest entries of each table.
#[derive(Clone, PartialEq, Debug)]
pub struct Interval {
    pub start: Timestamp,
    pub secs: u32,
    pub totals: Count,
    /// Flows, or for sFlow sampled packets, as estimated.
    pub flows: u64,
    /// Bytes of TCP, UDP, ICMP and everything else ([`CLASS_NAMES`]).
    pub class_bytes: [u64; 4],
    /// Distinct hosts and conversations the tables held: a lower bound when `approximate`.
    pub active_sources: u32,
    pub active_conversations: u32,
    /// A table was full and dropped or replaced keys: the entries are a lower bound.
    pub approximate: bool,
    pub sources: Vec<(IpAddr, Count)>,
    pub destinations: Vec<(IpAddr, Count)>,
    pub conversations: Vec<(Conversation, Count)>,
    pub services: Vec<(Service, Count)>,
    /// From sFlow counter samples, for a scope that names an interface: the octets the
    /// interface counted in the interval. Exact, not sampled.
    pub in_octets: u64,
    pub out_octets: u64,
}

impl Interval {
    pub fn approx_bytes(&self) -> usize {
        INTERVAL_BASE_BYTES
            + ENTRY_BYTES
                * (self.sources.len()
                    + self.destinations.len()
                    + self.conversations.len()
                    + self.services.len())
    }
}

struct ScopeAgg {
    watched_until: Timestamp,
    created: Timestamp,
    bucket: Option<Bucket>,
    done: VecDeque<Interval>,
    bytes: usize,
}

impl ScopeAgg {
    fn new(now: Timestamp, until: Timestamp) -> Self {
        ScopeAgg {
            watched_until: until,
            created: now,
            bucket: None,
            done: VecDeque::new(),
            bytes: 0,
        }
    }

    /// Finish the bucket if its interval is over at `now`. Returns the bytes added.
    fn finish_ended(&mut self, now: Timestamp, limits: &FlowLimits) -> usize {
        let secs = limits.interval_secs;
        let ended = self
            .bucket
            .as_ref()
            .is_some_and(|b| b.start + TimeDelta::seconds(i64::from(secs)) <= now);
        if !ended {
            return 0;
        }
        let Some(b) = self.bucket.take() else {
            return 0;
        };
        let iv = b.finish(secs, limits.top);
        let size = iv.approx_bytes();
        self.bytes += size;
        self.done.push_back(iv);
        size
    }

    /// Drop intervals older than the retention. Returns the bytes freed.
    fn trim(&mut self, now: Timestamp, retention: TimeDelta) -> usize {
        let mut freed = 0;
        while self
            .done
            .front()
            .is_some_and(|iv| iv.start + TimeDelta::seconds(i64::from(iv.secs)) < now - retention)
        {
            if let Some(iv) = self.done.pop_front() {
                let n = iv.approx_bytes();
                self.bytes -= n.min(self.bytes);
                freed += n;
            }
        }
        freed
    }

    fn bucket_for(&mut self, now: Timestamp, limits: &FlowLimits) -> &mut Bucket {
        let secs = i64::from(limits.interval_secs);
        let start = floor_to(now, secs);
        if self.bucket.as_ref().is_some_and(|b| b.start != start) {
            // The bucket is from another interval: finish it first. (If the clock went back,
            // the old interval is still finished, in the order it was filled.)
            let mut old = self.bucket.take();
            if let Some(b) = old.take() {
                let iv = b.finish(limits.interval_secs, limits.top);
                self.bytes += iv.approx_bytes();
                self.done.push_back(iv);
            }
        }
        self.bucket
            .get_or_insert_with(|| Bucket::new(start, limits.keys))
    }
}

fn floor_to(t: Timestamp, secs: i64) -> Timestamp {
    let s = t.timestamp().div_euclid(secs) * secs;
    DateTime::<Utc>::from_timestamp(s, 0).unwrap_or(t)
}

fn ceil_to(t: Timestamp, secs: i64) -> Timestamp {
    let f = floor_to(t, secs);
    if f == t {
        t
    } else {
        f + TimeDelta::seconds(secs)
    }
}

/// A count per minute, kept for the retention time.
#[derive(Default, Debug)]
struct Tally(VecDeque<(i64, u32)>);

impl Tally {
    fn add(&mut self, now: Timestamp, n: u32) {
        if n == 0 {
            return;
        }
        let minute = now.timestamp().div_euclid(60);
        match self.0.back_mut() {
            Some((m, c)) if *m == minute => *c = c.saturating_add(n),
            _ => self.0.push_back((minute, n)),
        }
    }
    fn since(&self, since: Timestamp) -> u32 {
        let from = since.timestamp().div_euclid(60);
        self.0
            .iter()
            .filter(|(m, _)| *m >= from)
            .fold(0u32, |a, (_, n)| a.saturating_add(*n))
    }
    fn trim(&mut self, before: Timestamp) {
        let from = before.timestamp().div_euclid(60);
        while self.0.front().is_some_and(|(m, _)| *m < from) {
            self.0.pop_front();
        }
    }
}

struct Exporter {
    watched_until: Timestamp,
    tokens: f64,
    refilled: Timestamp,
    scopes: HashMap<Scope, ScopeAgg>,
    limited: Tally,
    rejected: Tally,
    undecoded: Tally,
    lost: Tally,
    last_flow: Option<Timestamp>,
    decoder: NetflowDecoder,
    /// The sampling interval the exporter announced, and the one a sensor set for it.
    sampling: Option<u32>,
    sampling_override: Option<u32>,
    /// The next sequence number expected, by sequence.
    expected: HashMap<u32, u32>,
    /// The last octet counters of each interface, from sFlow counter samples.
    counters: HashMap<u32, (u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WatchError {
    TooManyExporters { limit: usize },
    TooManyScopes { limit: usize },
}

/// What happened to a datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ingest {
    /// Nobody watches this exporter.
    NotWatched,
    /// The exporter is over its rate; the drop is counted against it.
    RateLimited,
    /// It could not be read.
    Unreadable(DecodeError),
    /// Read: this many flow records were added to the tables.
    Accepted { records: usize },
}

/// The store. One per process; sensors reach it through the collector's client.
pub struct Store {
    limits: FlowLimits,
    boot: u64,
    exporters: HashMap<(FlowKind, IpAddr), Exporter>,
    bytes: usize,
    unmatched: u64,
}

impl Store {
    pub fn new(limits: FlowLimits, boot: u64) -> Self {
        Store {
            limits,
            boot,
            exporters: HashMap::new(),
            bytes: 0,
            unmatched: 0,
        }
    }

    pub fn limits(&self) -> &FlowLimits {
        &self.limits
    }

    pub fn boot(&self) -> u64 {
        self.boot
    }

    pub fn bytes_kept(&self) -> usize {
        self.bytes
    }

    pub fn exporters_kept(&self) -> usize {
        self.exporters.len()
    }

    /// Datagrams from exporters nobody watches, since the start.
    pub fn unmatched(&self) -> u64 {
        self.unmatched
    }

    pub fn is_watched(&self, kind: FlowKind, ip: IpAddr, now: Timestamp) -> bool {
        self.exporters
            .get(&(kind, ip))
            .is_some_and(|e| e.watched_until > now)
    }

    /// Start or keep watching an exporter and one scope of it. An exporter stays watched for
    /// [`FlowLimits::watch_for`] after the last time this was called for it.
    pub fn watch(
        &mut self,
        kind: FlowKind,
        ip: IpAddr,
        scope: Scope,
        sampling_override: Option<u32>,
        now: Timestamp,
    ) -> Result<(), WatchError> {
        let until = now + self.limits.watch_for;
        if !self.exporters.contains_key(&(kind, ip)) {
            let watched = self
                .exporters
                .values()
                .filter(|e| e.watched_until > now)
                .count();
            if watched >= self.limits.max_exporters {
                return Err(WatchError::TooManyExporters {
                    limit: self.limits.max_exporters,
                });
            }
            self.exporters.insert(
                (kind, ip),
                Exporter {
                    watched_until: until,
                    tokens: f64::from(self.limits.burst),
                    refilled: now,
                    scopes: HashMap::new(),
                    limited: Tally::default(),
                    rejected: Tally::default(),
                    undecoded: Tally::default(),
                    lost: Tally::default(),
                    last_flow: None,
                    decoder: NetflowDecoder::new(self.limits.template_ttl),
                    sampling: None,
                    sampling_override: None,
                    expected: HashMap::new(),
                    counters: HashMap::new(),
                },
            );
        }
        let Some(ex) = self.exporters.get_mut(&(kind, ip)) else {
            return Ok(());
        };
        ex.watched_until = ex.watched_until.max(until);
        if sampling_override.is_some() || ex.sampling_override.is_none() {
            ex.sampling_override = sampling_override.map(|s| s.clamp(1, MAX_SAMPLING));
        }
        let has_scope = ex.scopes.contains_key(&scope);
        if !has_scope {
            let others = ex.scopes.keys().filter(|s| **s != Scope::ALL).count();
            if scope != Scope::ALL && others >= MAX_SCOPES {
                return Err(WatchError::TooManyScopes { limit: MAX_SCOPES });
            }
            ex.scopes.insert(scope, ScopeAgg::new(now, until));
        }
        if let Some(s) = ex.scopes.get_mut(&scope) {
            s.watched_until = s.watched_until.max(until);
        }
        // The whole-exporter scope is what the other scopes' bookkeeping hangs on, so it exists
        // as soon as any scope does.
        ex.scopes
            .entry(Scope::ALL)
            .or_insert_with(|| ScopeAgg::new(now, until))
            .watched_until = until;
        Ok(())
    }

    /// Handle one datagram from `ip`.
    pub fn ingest(&mut self, kind: FlowKind, ip: IpAddr, data: &[u8], now: Timestamp) -> Ingest {
        let (rate, burst) = (self.limits.rate_per_sec, f64::from(self.limits.burst));
        let Some(ex) = self
            .exporters
            .get_mut(&(kind, ip))
            .filter(|e| e.watched_until > now)
        else {
            self.unmatched = self.unmatched.saturating_add(1);
            return Ingest::NotWatched;
        };
        let elapsed = (now - ex.refilled).num_milliseconds().max(0) as f64 / 1000.0;
        ex.tokens = (ex.tokens + elapsed * rate).min(burst);
        ex.refilled = now;
        if ex.tokens < 1.0 {
            ex.limited.add(now, 1);
            return Ingest::RateLimited;
        }
        ex.tokens -= 1.0;

        let decoded = match kind {
            FlowKind::Netflow => ex.decoder.decode(data, now),
            FlowKind::Sflow => sflow::decode(data),
        };
        let decoded = match decoded {
            Ok(d) => d,
            Err(e) => {
                ex.rejected.add(now, 1);
                return Ingest::Unreadable(e);
            }
        };
        let records = decoded.records.len();
        let budget = self.limits.byte_budget;
        let before = exporter_bytes(ex);
        apply(ex, &self.limits, decoded, now);
        self.bytes = (self.bytes + exporter_bytes(ex)).saturating_sub(before);
        if self.bytes > budget {
            self.evict_for_budget(kind, ip);
        }
        Ingest::Accepted { records }
    }

    /// Give back the oldest intervals of one exporter until the store is within its budget.
    fn evict_for_budget(&mut self, kind: FlowKind, ip: IpAddr) {
        let budget = self.limits.byte_budget;
        let Some(ex) = self.exporters.get_mut(&(kind, ip)) else {
            return;
        };
        while self.bytes > budget {
            // The scope whose oldest interval is the oldest.
            let Some(scope) = ex
                .scopes
                .iter()
                .filter_map(|(k, s)| s.done.front().map(|iv| (iv.start, *k)))
                .min_by_key(|(start, _)| *start)
                .map(|(_, k)| k)
            else {
                return;
            };
            let Some(s) = ex.scopes.get_mut(&scope) else {
                return;
            };
            if let Some(iv) = s.done.pop_front() {
                let n = iv.approx_bytes();
                s.bytes -= n.min(s.bytes);
                self.bytes = self.bytes.saturating_sub(n);
            }
        }
    }

    /// What the watched `ips` have in the window, for one scope. Also keeps the exporter and
    /// the scope watched.
    pub fn fetch(
        &mut self,
        kind: FlowKind,
        ips: &[IpAddr],
        scope: Scope,
        now: Timestamp,
        window_secs: u32,
    ) -> Vec<ExporterView> {
        let limits = self.limits.clone();
        let interval = i64::from(limits.interval_secs);
        let window_end = floor_to(now, interval);
        let window_start = window_end - TimeDelta::seconds(i64::from(window_secs));
        let retention_start = window_end - limits.retention;
        let mut out = Vec::new();
        let mut added = 0usize;
        for ip in ips {
            let Some(ex) = self.exporters.get_mut(&(kind, *ip)) else {
                continue;
            };
            let before = exporter_bytes(ex);
            for s in ex.scopes.values_mut() {
                s.finish_ended(now, &limits);
            }
            added += exporter_bytes(ex).saturating_sub(before);
            let Some(s) = ex.scopes.get(&scope) else {
                continue;
            };
            let first = ceil_to(s.created, interval)
                .max(window_start)
                .max(retention_start);
            let covered_secs =
                u32::try_from((window_end - first).num_seconds().max(0)).unwrap_or(0);
            let intervals: Vec<Interval> = s
                .done
                .iter()
                .filter(|iv| {
                    iv.start >= first
                        && iv.start + TimeDelta::seconds(i64::from(iv.secs)) <= window_end
                })
                .cloned()
                .collect();
            out.push(ExporterView {
                source: *ip,
                intervals,
                covered_secs,
                dropped: ex.limited.since(window_start),
                unreadable: ex.rejected.since(window_start),
                undecoded: ex.undecoded.since(window_start),
                lost: ex.lost.since(window_start),
                last_flow: ex.last_flow,
                sampling: ex.sampling_override.or(ex.sampling),
            });
        }
        self.bytes += added;
        out
    }

    /// Forget what is older than the retention, finish intervals that are over, and drop the
    /// scopes and exporters nobody watches any more.
    pub fn prune(&mut self, now: Timestamp) {
        let limits = self.limits.clone();
        let cutoff = now - limits.retention;
        for ex in self.exporters.values_mut() {
            for s in ex.scopes.values_mut() {
                s.finish_ended(now, &limits);
                s.trim(now, limits.retention);
            }
            ex.limited.trim(cutoff);
            ex.rejected.trim(cutoff);
            ex.undecoded.trim(cutoff);
            ex.lost.trim(cutoff);
            ex.scopes
                .retain(|_, s| s.watched_until > now || !s.done.is_empty());
        }
        self.exporters
            .retain(|_, e| e.watched_until > now || !e.scopes.is_empty());
        // Recounted, so that whatever the incremental sums missed cannot accumulate.
        self.bytes = self.exporters.values().map(exporter_bytes).sum();
    }
}

fn exporter_bytes(ex: &Exporter) -> usize {
    ex.scopes.values().map(|s| s.bytes).sum()
}

/// Add what a datagram held to the exporter's tables.
fn apply(ex: &mut Exporter, limits: &FlowLimits, d: Decoded, now: Timestamp) {
    if let Some(s) = d.sampling {
        ex.sampling = Some(s);
    }
    ex.undecoded.add(now, d.undecoded);
    if let Some(seq) = d.sequence {
        if let Some(expected) = ex.expected.get(&seq.stream).copied() {
            let gap = seq.number.wrapping_sub(expected);
            // A small forward step is a loss; a backward one is a restart or a late datagram.
            if gap != 0 && gap < 1 << 20 {
                ex.lost.add(now, gap);
            }
        }
        if ex.expected.contains_key(&seq.stream) || ex.expected.len() < MAX_STREAMS {
            ex.expected
                .insert(seq.stream, seq.number.wrapping_add(seq.advance));
        }
    }
    if !d.records.is_empty() || !d.counters.is_empty() {
        ex.last_flow = Some(now);
    }
    for c in &d.counters {
        counter(ex, c, limits, now);
    }
    let sampling_override = ex.sampling_override;
    for s in ex.scopes.values_mut() {
        s.finish_ended(now, limits);
    }
    for r in &d.records {
        let sampling = sampling_override.unwrap_or(r.sampling);
        for (scope, agg) in &mut ex.scopes {
            if scope.matches(r) {
                agg.bucket_for(now, limits).add(r, sampling);
            }
        }
    }
    for s in ex.scopes.values_mut() {
        s.trim(now, limits.retention);
    }
}

/// An interface's counters moved on: the difference goes to the scopes that name the interface.
fn counter(ex: &mut Exporter, c: &InterfaceCounters, limits: &FlowLimits, now: Timestamp) {
    let previous = ex.counters.get(&c.interface).copied();
    if previous.is_some() || ex.counters.len() < MAX_COUNTER_INTERFACES {
        ex.counters.insert(c.interface, (c.in_octets, c.out_octets));
    }
    // A counter that went down was reset: no difference to report.
    let Some((pin, pout)) = previous else { return };
    if c.in_octets < pin || c.out_octets < pout {
        return;
    }
    let (din, dout) = (c.in_octets - pin, c.out_octets - pout);
    for (scope, agg) in &mut ex.scopes {
        if scope.interface_index() == Some(c.interface) {
            let b = agg.bucket_for(now, limits);
            b.in_octets = b.in_octets.saturating_add(din);
            b.out_octets = b.out_octets.saturating_add(dout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::flow::netflow::tests as nf;
    use crate::proto::flow::sflow::tests as sf;
    use chrono::TimeZone;
    use std::net::Ipv4Addr;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const N: FlowKind = FlowKind::Netflow;

    fn t(secs: i64) -> Timestamp {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    fn rec(src: IpAddr, dst: IpAddr, proto: u8, sport: u16, dport: u16, bytes: u64) -> FlowRecord {
        FlowRecord {
            src,
            dst,
            protocol: proto,
            src_port: sport,
            dst_port: dport,
            bytes,
            packets: 1,
            in_if: 1,
            out_if: 2,
            sampling: 1,
        }
    }

    /// Feed records through `apply`, as a datagram would.
    fn feed(ex: &mut Exporter, limits: &FlowLimits, records: Vec<FlowRecord>, now: Timestamp) {
        apply(
            ex,
            limits,
            Decoded {
                records,
                ..Decoded::default()
            },
            now,
        );
    }

    fn store() -> Store {
        Store::new(FlowLimits::default(), 1)
    }

    fn v5_datagram(bytes: u32, seq: u32) -> Vec<u8> {
        nf::v5(
            &[([10, 0, 0, 1], [10, 0, 0, 2], 3, 4, 10, bytes, 40000, 443, 6)],
            0,
            seq,
        )
    }

    #[test]
    fn service_port_names_the_server_side() {
        assert_eq!(service_port(6, 51000, 443), 443);
        assert_eq!(service_port(6, 443, 51000), 443);
        assert_eq!(service_port(17, 123, 123), 123);
        assert_eq!(service_port(6, 55000, 60000), 0);
        assert_eq!(service_port(1, 8, 0), 0);
        assert_eq!(service_port(6, 0, 22), 22);
    }

    #[test]
    fn unwatched_exporters_are_dropped_before_decoding() {
        let mut s = store();
        assert_eq!(
            s.ingest(N, A, &v5_datagram(100, 1), t(0)),
            Ingest::NotWatched
        );
        assert_eq!(s.unmatched(), 1);
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        assert_eq!(
            s.ingest(N, B, &v5_datagram(100, 1), t(0)),
            Ingest::NotWatched
        );
        assert!(matches!(
            s.ingest(N, A, &v5_datagram(100, 1), t(1)),
            Ingest::Accepted { records: 1 }
        ));
        // Watching ends after the time the limits say.
        let after = t(0) + s.limits().watch_for + TimeDelta::seconds(1);
        assert_eq!(
            s.ingest(N, A, &v5_datagram(100, 2), after),
            Ingest::NotWatched
        );
    }

    #[test]
    fn an_interval_is_aggregated_and_kept_when_it_ends() {
        let mut s = store();
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        // Created at t(0); intervals are aligned to 60 s, so the first complete one is the next.
        let base = 1_800_000_000 / 60 * 60 + 60 - 1_800_000_000; // seconds from t(0) to a boundary
        let at = |x: i64| t(base + x);
        for i in 0..3 {
            s.ingest(N, A, &v5_datagram(1000, i), at(5 + i64::from(i)));
        }
        let got = s.fetch(N, &[A], Scope::ALL, at(30), 300);
        assert!(got[0].intervals.is_empty(), "the interval has not ended");
        let got = s.fetch(N, &[A], Scope::ALL, at(61), 300);
        let iv = &got[0].intervals[0];
        assert_eq!(
            iv.totals,
            Count {
                bytes: 3000,
                packets: 30
            }
        );
        assert_eq!(iv.flows, 3);
        assert_eq!(iv.class_bytes, [3000, 0, 0, 0]);
        assert_eq!(iv.sources[0].0, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(iv.conversations[0].0.port, 443);
        assert_eq!(
            iv.services[0].0,
            Service {
                protocol: 6,
                port: 443
            }
        );
        assert_eq!(
            got[0].covered_secs, 120,
            "watched since the start of the interval before"
        );
        assert_eq!(got[0].last_flow, Some(at(7)));
        assert!(!iv.approximate);
    }

    #[test]
    fn what_was_not_watched_for_a_whole_interval_is_not_covered() {
        let mut s = store();
        let first = floor_to(t(0), 60) + TimeDelta::seconds(60);
        s.watch(N, A, Scope::ALL, None, first + TimeDelta::seconds(20))
            .unwrap();
        // 20 s into an interval: that interval is not covered, the ones after it are.
        let got = s.fetch(N, &[A], Scope::ALL, first + TimeDelta::seconds(100), 300);
        assert_eq!(got[0].covered_secs, 0);
        let got = s.fetch(N, &[A], Scope::ALL, first + TimeDelta::seconds(190), 300);
        assert_eq!(got[0].covered_secs, 120);
    }

    #[test]
    fn sampling_scales_and_a_sensors_rate_overrides() {
        let limits = FlowLimits::default();
        let mut s = Store::new(limits, 1);
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        let p = nf::v5(
            &[([10, 0, 0, 1], [10, 0, 0, 2], 3, 4, 10, 1000, 1, 2, 17)],
            0x4000 | 10,
            1,
        );
        s.ingest(N, A, &p, t(1));
        let got = s.fetch(N, &[A], Scope::ALL, t(300), 3600);
        let iv = &got[0].intervals[0];
        assert_eq!(
            iv.totals,
            Count {
                bytes: 10_000,
                packets: 100
            }
        );
        assert_eq!(iv.flows, 10);
        assert_eq!(got[0].sampling, Some(10));
        // A sensor that knows better.
        let mut s = Store::new(FlowLimits::default(), 1);
        s.watch(N, A, Scope::ALL, Some(100), t(0)).unwrap();
        s.ingest(N, A, &v5_datagram(1000, 1), t(1));
        let got = s.fetch(N, &[A], Scope::ALL, t(300), 3600);
        assert_eq!(got[0].intervals[0].totals.bytes, 100_000);
        assert_eq!(got[0].sampling, Some(100));
    }

    #[test]
    fn a_scope_sees_only_its_interface() {
        let mut s = store();
        let ifc = Scope::interface(4, Direction::Out);
        s.watch(N, A, ifc, None, t(0)).unwrap();
        s.watch(N, A, Scope::interface(3, Direction::In), None, t(0))
            .unwrap();
        // v5: in 3, out 4.
        s.ingest(N, A, &v5_datagram(500, 1), t(1));
        let other = nf::v5(
            &[([10, 0, 0, 9], [10, 0, 0, 8], 7, 8, 1, 77, 1, 2, 6)],
            0,
            2,
        );
        s.ingest(N, A, &other, t(2));
        let out = s.fetch(N, &[A], ifc, t(300), 3600);
        assert_eq!(out[0].intervals[0].totals.bytes, 500);
        let ins = s.fetch(N, &[A], Scope::interface(3, Direction::In), t(300), 3600);
        assert_eq!(ins[0].intervals[0].totals.bytes, 500);
        let all = s.fetch(N, &[A], Scope::ALL, t(300), 3600);
        assert_eq!(all[0].intervals[0].totals.bytes, 577);
        let wrong = s.fetch(N, &[A], Scope::interface(4, Direction::In), t(300), 3600);
        assert!(wrong.is_empty(), "a scope nobody asked for is not kept");
    }

    #[test]
    fn scopes_are_bounded() {
        let mut s = store();
        for i in 0..MAX_SCOPES as u32 {
            s.watch(N, A, Scope::interface(i, Direction::Either), None, t(0))
                .unwrap();
        }
        assert_eq!(
            s.watch(N, A, Scope::interface(99, Direction::Either), None, t(0)),
            Err(WatchError::TooManyScopes { limit: MAX_SCOPES })
        );
        s.watch(N, A, Scope::interface(1, Direction::Either), None, t(0))
            .unwrap();
    }

    #[test]
    fn exporters_are_bounded() {
        let mut s = Store::new(
            FlowLimits {
                max_exporters: 2,
                ..FlowLimits::default()
            },
            1,
        );
        s.watch(N, ip(1), Scope::ALL, None, t(0)).unwrap();
        s.watch(N, ip(2), Scope::ALL, None, t(0)).unwrap();
        assert_eq!(
            s.watch(N, ip(3), Scope::ALL, None, t(0)),
            Err(WatchError::TooManyExporters { limit: 2 })
        );
        s.watch(FlowKind::Sflow, ip(1), Scope::ALL, None, t(0))
            .unwrap_err();
        s.watch(N, ip(1), Scope::ALL, None, t(10)).unwrap();
    }

    #[test]
    fn a_flood_of_datagrams_is_rate_limited_and_counted() {
        let mut s = Store::new(
            FlowLimits {
                rate_per_sec: 10.0,
                burst: 20,
                ..FlowLimits::default()
            },
            1,
        );
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        let mut limited = 0;
        for i in 0..100 {
            if s.ingest(N, A, &v5_datagram(1, i), t(1)) == Ingest::RateLimited {
                limited += 1;
            }
        }
        assert_eq!(limited, 80);
        // A second later 10 more get in.
        assert!(matches!(
            s.ingest(N, A, &v5_datagram(1, 200), t(2)),
            Ingest::Accepted { .. }
        ));
        let got = s.fetch(N, &[A], Scope::ALL, t(400), 3600);
        assert_eq!(got[0].dropped, 80);
    }

    #[test]
    fn unreadable_datagrams_are_counted() {
        let mut s = store();
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        assert!(matches!(
            s.ingest(N, A, &[0, 5, 1], t(1)),
            Ingest::Unreadable(_)
        ));
        assert!(matches!(
            s.ingest(N, A, b"hello, world", t(1)),
            Ingest::Unreadable(_)
        ));
        assert_eq!(s.fetch(N, &[A], Scope::ALL, t(400), 3600)[0].unreadable, 2);
    }

    #[test]
    fn missing_datagrams_are_found_in_the_sequence() {
        let mut s = store();
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        // v5 counts flows: 1, 2 (+1 each), then 5 means 2 flows never arrived.
        for (i, seq) in [1u32, 2, 5, 6].iter().enumerate() {
            s.ingest(N, A, &v5_datagram(1, *seq), t(1 + i as i64));
        }
        assert_eq!(s.fetch(N, &[A], Scope::ALL, t(400), 3600)[0].lost, 2);
        // A restart of the exporter (the number goes back) is not a loss.
        s.ingest(N, A, &v5_datagram(1, 1), t(10));
        assert_eq!(s.fetch(N, &[A], Scope::ALL, t(400), 3600)[0].lost, 2);
    }

    #[test]
    fn templates_work_through_the_store_and_data_without_one_is_counted() {
        let mut s = store();
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        let data = {
            let body = nf::basic_record([10, 1, 1, 1], [10, 1, 1, 2], 6, 1234, 25, 400, 4, 1, 2);
            let mut set = vec![1, 0];
            set.extend(((body.len() + 4) as u16).to_be_bytes());
            set.extend(body);
            set
        };
        let p = nf::v9(5, 1, std::slice::from_ref(&data));
        assert!(matches!(
            s.ingest(N, A, &p, t(1)),
            Ingest::Accepted { records: 0 }
        ));
        let p = nf::v9(5, 2, &[nf::basic_template_v9(256), data]);
        assert!(matches!(
            s.ingest(N, A, &p, t(2)),
            Ingest::Accepted { records: 1 }
        ));
        let got = s.fetch(N, &[A], Scope::ALL, t(300), 3600);
        assert_eq!(got[0].undecoded, 1);
        assert_eq!(got[0].intervals[0].totals.bytes, 400);
    }

    #[test]
    fn sflow_samples_are_scaled_and_counters_become_interface_octets() {
        let mut s = store();
        let ifc = Scope::interface(3, Direction::Either);
        s.watch(FlowKind::Sflow, A, ifc, None, t(0)).unwrap();
        let h = sf::eth_ipv4([192, 0, 2, 10], [198, 51, 100, 7], 6, 51000, 443, false);
        let sample = sf::flow_sample(100, 3, 4, &[sf::raw_header_record(1000, &h)]);
        let counters = |i, o| sf::counter_sample(&[sf::counter_record(3, i, o)]);
        s.ingest(
            FlowKind::Sflow,
            A,
            &sf::datagram(0, 1, &[sample.clone(), counters(1000, 5000)]),
            t(1),
        );
        s.ingest(
            FlowKind::Sflow,
            A,
            &sf::datagram(0, 2, &[sample, counters(3500, 9000)]),
            t(20),
        );
        let got = s.fetch(FlowKind::Sflow, &[A], ifc, t(300), 3600);
        let iv = &got[0].intervals[0];
        assert_eq!(
            iv.totals,
            Count {
                bytes: 200_000,
                packets: 200
            }
        );
        assert_eq!((iv.in_octets, iv.out_octets), (2500, 4000));
        // A reset counter yields no difference.
        s.ingest(
            FlowKind::Sflow,
            A,
            &sf::datagram(0, 3, &[counters(10, 10)]),
            t(400),
        );
        let got = s.fetch(FlowKind::Sflow, &[A], ifc, t(700), 3600);
        assert_eq!(
            got[0].intervals.iter().map(|i| i.in_octets).sum::<u64>(),
            2500
        );
    }

    #[test]
    fn tables_are_bounded_and_totals_stay_exact() {
        let limits = FlowLimits {
            keys: 64,
            top: 5,
            ..FlowLimits::default()
        };
        let mut s = Store::new(limits.clone(), 1);
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        let ex = s.exporters.get_mut(&(N, A)).unwrap();
        // One heavy talker arrives in the middle of a scan of 20,000 sources.
        let victim = ip(5_000_000);
        let mut total = 0u64;
        for i in 0..20_000u32 {
            let r = rec(ip(i), victim, 6, 40000, 80, 10);
            total += 10;
            feed(ex, &limits, vec![r], t(10));
            if i % 100 == 0 {
                let heavy = rec(ip(900_000), victim, 6, 40000, 80, 100_000);
                total += 100_000;
                feed(ex, &limits, vec![heavy], t(10));
            }
        }
        let b = ex.scopes.get(&Scope::ALL).unwrap().bucket.as_ref().unwrap();
        assert!(b.sources.map.len() <= 64);
        assert!(b.conversations.map.len() <= 64);
        assert_eq!(
            b.totals.bytes, total,
            "the totals do not depend on the tables"
        );
        let ScopeAgg { bucket, .. } = ex.scopes.remove(&Scope::ALL).unwrap();
        let iv = bucket.unwrap().finish(60, 5);
        assert!(iv.approximate);
        assert_eq!(iv.sources.len(), 5);
        assert_eq!(iv.sources[0].0, ip(900_000), "the heavy talker is first");
        assert_eq!(iv.destinations[0].0, victim);
        assert_eq!(
            iv.destinations[0].1.bytes, total,
            "one destination is never evicted"
        );
    }

    #[test]
    fn retention_and_the_byte_budget_bound_the_ring() {
        let mut s = Store::new(
            FlowLimits {
                retention: TimeDelta::seconds(600),
                ..FlowLimits::default()
            },
            1,
        );
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        for m in 0..30i64 {
            s.ingest(N, A, &v5_datagram(1000, m as u32), t(m * 60 + 1));
        }
        s.prune(t(30 * 60 + 5));
        let got = s.fetch(N, &[A], Scope::ALL, t(30 * 60 + 5), 3600);
        assert!(
            got[0].intervals.len() <= 11,
            "{} kept",
            got[0].intervals.len()
        );
        assert!(got[0].intervals.len() >= 9);
        assert!(s.bytes_kept() > 0);

        // A tiny budget keeps the ring small, whatever the retention.
        let mut s = Store::new(
            FlowLimits {
                byte_budget: 2000,
                ..FlowLimits::default()
            },
            1,
        );
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        for m in 0..30i64 {
            s.ingest(N, A, &v5_datagram(1000, m as u32), t(m * 60 + 1));
        }
        assert!(s.bytes_kept() <= 2000 + 400, "{} bytes", s.bytes_kept());
    }

    #[test]
    fn prune_forgets_exporters_nobody_watches() {
        let mut s = store();
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        s.ingest(N, A, &v5_datagram(1, 1), t(1));
        s.prune(t(10));
        assert_eq!(s.exporters_kept(), 1);
        let late = t(0) + s.limits().watch_for + s.limits().retention + TimeDelta::seconds(200);
        s.prune(late);
        assert_eq!(s.exporters_kept(), 0);
        assert_eq!(s.bytes_kept(), 0);
    }

    #[test]
    fn the_environment_changes_limits_and_ignores_nonsense() {
        let env = |k: &str| match k {
            "PROBEWARD_FLOW_RATE" => Some("50".to_owned()),
            "PROBEWARD_FLOW_KEYS" => Some("128".to_owned()),
            "PROBEWARD_FLOW_INTERVAL_SECS" => Some("10".to_owned()),
            "PROBEWARD_FLOW_TOP" => Some("0".to_owned()),
            "PROBEWARD_FLOW_BURST" => Some("many".to_owned()),
            "PROBEWARD_FLOW_RETENTION_SECS" => Some("999999999".to_owned()),
            _ => None,
        };
        let l = FlowLimits::from_env(env);
        assert_eq!(l.rate_per_sec, 50.0);
        assert_eq!(l.keys, 128);
        assert_eq!(l.interval_secs, 10);
        let d = FlowLimits::default();
        assert_eq!(l.top, d.top);
        assert_eq!(l.burst, d.burst);
        assert_eq!(l.retention, d.retention);
        let odd =
            FlowLimits::from_env(|k| (k == "PROBEWARD_FLOW_INTERVAL_SECS").then(|| "7".to_owned()));
        assert_eq!(odd.interval_secs, 60, "an interval must divide an hour");
    }

    /// What the collector costs per flow, for the capacity section of the sensor page. Prints the
    /// rate (run with `--release -- --nocapture` for the figure that matters) and asserts only a
    /// floor that even a debug build clears, so a change that made it crawl is noticed.
    #[test]
    fn the_cost_of_a_flow_is_small() {
        let limits = FlowLimits {
            rate_per_sec: 1_000_000.0,
            burst: 1_000_000,
            ..FlowLimits::default()
        };
        let mut s = Store::new(limits, 1);
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        s.watch(N, A, Scope::interface(3, Direction::Either), None, t(0))
            .unwrap();
        // 30 flows to a datagram, every flow a new conversation: the worst case for the tables.
        let datagrams: Vec<Vec<u8>> = (0..2000u32)
            .map(|d| {
                let flows: Vec<_> = (0..30u32)
                    .map(|f| {
                        let n = d * 30 + f;
                        let src = [10, (n >> 16) as u8, (n >> 8) as u8, n as u8];
                        let dst = [10, 200, (n >> 8) as u8, 1];
                        (src, dst, 3, 4, 10, 1000, 40000, (n % 1000) as u16, 6)
                    })
                    .collect();
                nf::v5(&flows, 0, d * 30)
            })
            .collect();
        let started = std::time::Instant::now();
        for (i, p) in datagrams.iter().enumerate() {
            s.ingest(N, A, p, t(i as i64 / 100));
        }
        let secs = started.elapsed().as_secs_f64();
        let flows = 2000.0 * 30.0;
        eprintln!(
            "{:.0} flows/s ({:.2} us per flow, two scopes, every flow a new conversation)",
            flows / secs,
            secs * 1e6 / flows
        );
        assert!(flows / secs > 20_000.0, "{} flows/s", flows / secs);
        assert!(s.bytes_kept() < 64 * 1024 * 1024);
    }

    #[test]
    fn hostile_traffic_through_the_store_never_panics() {
        use crate::proto::flow::netflow::tests::Rng;
        let mut s = Store::new(
            FlowLimits {
                rate_per_sec: 1_000_000.0,
                burst: 1_000_000,
                ..FlowLimits::default()
            },
            1,
        );
        s.watch(N, A, Scope::ALL, None, t(0)).unwrap();
        s.watch(FlowKind::Sflow, A, Scope::ALL, None, t(0)).unwrap();
        let mut rng = Rng(42);
        for i in 0..20_000 {
            let n = (rng.next() % 200) as usize;
            let p: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            let kind = if i % 2 == 0 { N } else { FlowKind::Sflow };
            let _ = s.ingest(kind, A, &p, t(i64::from(i) / 50));
        }
        s.prune(t(1000));
    }
}
