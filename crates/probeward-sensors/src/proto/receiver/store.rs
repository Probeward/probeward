//! What a receiver keeps, and how it protects itself: a bounded in-memory store of the messages
//! of the sources somebody watches, with a token bucket per source.
//!
//! Pure and synchronous. Every function that depends on the time takes it as an argument, so
//! the tests drive a flood, a quiet spell and retention with a scripted clock and no socket.
//!
//! Bounds, from the outside in:
//!
//! - A datagram from a source nobody watches is counted and dropped before it is read.
//! - A watched source gets a token bucket: a sustained rate and a burst. A message that finds
//!   the bucket empty is dropped and counted against the source, so the sensor can report the
//!   flood instead of hiding in it.
//! - Each source keeps its newest messages up to a count and for a retention time.
//! - All sources together keep at most a byte budget; a source that would exceed it loses its
//!   own oldest messages first, so one chatty device cannot push out the others.
//! - At most a fixed number of sources are watched at once.

use super::{Body, Received, ReceiverKind};
use chrono::TimeDelta;
use probeward_model::Timestamp;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// The limits of a receiver. The defaults suit a few hundred devices; each can be changed with an
/// environment variable (see [`ReceiverLimits::from_env`]).
#[derive(Clone, Debug, PartialEq)]
pub struct ReceiverLimits {
    /// Messages per second one source may send, sustained.
    pub rate_per_sec: f64,
    /// Messages one source may send at once before the rate applies.
    pub burst: u32,
    /// Messages kept per source and kind.
    pub per_source_messages: usize,
    /// How long a message is kept.
    pub retention: TimeDelta,
    /// Approximate bytes kept in all, over all sources.
    pub byte_budget: usize,
    /// Sources watched at once, over both kinds.
    pub max_sources: usize,
    /// How long a source stays watched after the last sensor asked for it.
    pub watch_for: TimeDelta,
}

impl Default for ReceiverLimits {
    fn default() -> Self {
        ReceiverLimits {
            rate_per_sec: 100.0,
            burst: 500,
            per_source_messages: 1000,
            retention: TimeDelta::hours(1),
            byte_budget: 64 * 1024 * 1024,
            max_sources: 1024,
            watch_for: TimeDelta::hours(6),
        }
    }
}

impl ReceiverLimits {
    /// The defaults, changed by `PROBEWARD_RECEIVER_RATE`, `_BURST`, `_MESSAGES`,
    /// `_RETENTION_SECS`, `_BYTES`, `_SOURCES` and `_WATCH_SECS`. A value that does not parse
    /// or is out of range is ignored, so a typo cannot switch the protection off.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut l = ReceiverLimits::default();
        let num = |name: &str| get(name).and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(v) = get("PROBEWARD_RECEIVER_RATE")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 1.0 && *v <= 1_000_000.0)
        {
            l.rate_per_sec = v;
        }
        if let Some(v) = num("PROBEWARD_RECEIVER_BURST").filter(|v| (1..=1_000_000).contains(v)) {
            l.burst = u32::try_from(v).unwrap_or(l.burst);
        }
        if let Some(v) = num("PROBEWARD_RECEIVER_MESSAGES").filter(|v| (10..=100_000).contains(v)) {
            l.per_source_messages = usize::try_from(v).unwrap_or(l.per_source_messages);
        }
        if let Some(v) =
            num("PROBEWARD_RECEIVER_RETENTION_SECS").filter(|v| (60..=7 * 86_400).contains(v))
        {
            l.retention = TimeDelta::seconds(i64::try_from(v).unwrap_or(3600));
        }
        if let Some(v) =
            num("PROBEWARD_RECEIVER_BYTES").filter(|v| (1 << 20..=16 << 30).contains(v))
        {
            l.byte_budget = usize::try_from(v).unwrap_or(l.byte_budget);
        }
        if let Some(v) = num("PROBEWARD_RECEIVER_SOURCES").filter(|v| (1..=100_000).contains(v)) {
            l.max_sources = usize::try_from(v).unwrap_or(l.max_sources);
        }
        if let Some(v) =
            num("PROBEWARD_RECEIVER_WATCH_SECS").filter(|v| (60..=30 * 86_400).contains(v))
        {
            l.watch_for = TimeDelta::seconds(i64::try_from(v).unwrap_or(21_600));
        }
        l
    }
}

/// What to do with a datagram, decided before it is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admit {
    Yes,
    /// Nobody watches this source.
    NotWatched,
    /// The source is over its rate; the drop is counted against it.
    RateLimited,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TooManySources {
    pub limit: usize,
}

/// What a fetch found for the sources asked about.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Fetched {
    /// Oldest first.
    pub messages: Vec<Received>,
    /// Messages dropped for the rate or the byte budget, to the minute.
    pub rate_limited: u32,
    /// Datagrams that could not be read or failed authentication, to the minute.
    pub rejected: u32,
    /// Messages inside the window were evicted for want of room, so the count is a minimum.
    pub truncated: bool,
}

/// A count per minute, kept for the retention time.
#[derive(Default, Debug)]
struct Tally(VecDeque<(i64, u32)>);

impl Tally {
    fn add(&mut self, now: Timestamp) {
        let minute = now.timestamp().div_euclid(60);
        match self.0.back_mut() {
            Some((m, n)) if *m == minute => *n = n.saturating_add(1),
            _ => self.0.push_back((minute, 1)),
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

struct Source {
    watched_until: Timestamp,
    ring: VecDeque<(Received, usize)>,
    bytes: usize,
    tokens: f64,
    refilled: Timestamp,
    limited: Tally,
    rejected: Tally,
    /// The newest message that was evicted for want of room (not for age).
    evicted: Option<Timestamp>,
}

/// The store. One per process; sensors reach it through the receiver client.
pub struct Store {
    limits: ReceiverLimits,
    boot: u64,
    next_seq: u64,
    sources: HashMap<(ReceiverKind, IpAddr), Source>,
    bytes: usize,
    unmatched: u64,
    unmatched_last: Option<(IpAddr, Timestamp)>,
}

impl Store {
    pub fn new(limits: ReceiverLimits, boot: u64) -> Self {
        Store {
            limits,
            boot,
            next_seq: 1,
            sources: HashMap::new(),
            bytes: 0,
            unmatched: 0,
            unmatched_last: None,
        }
    }

    pub fn limits(&self) -> &ReceiverLimits {
        &self.limits
    }

    /// Identifies this run of the receiver. A sequence number means something only together
    /// with it, because numbers start again after a restart.
    pub fn boot(&self) -> u64 {
        self.boot
    }

    /// Start or keep watching a source. A source stays watched for
    /// [`ReceiverLimits::watch_for`] after the last time this was called for it.
    pub fn watch(
        &mut self,
        kind: ReceiverKind,
        ip: IpAddr,
        now: Timestamp,
    ) -> Result<(), TooManySources> {
        let until = now + self.limits.watch_for;
        if let Some(s) = self.sources.get_mut(&(kind, ip)) {
            s.watched_until = s.watched_until.max(until);
            return Ok(());
        }
        let watched = self
            .sources
            .values()
            .filter(|s| s.watched_until > now)
            .count();
        if watched >= self.limits.max_sources {
            return Err(TooManySources {
                limit: self.limits.max_sources,
            });
        }
        self.sources.insert(
            (kind, ip),
            Source {
                watched_until: until,
                ring: VecDeque::new(),
                bytes: 0,
                tokens: f64::from(self.limits.burst),
                refilled: now,
                limited: Tally::default(),
                rejected: Tally::default(),
                evicted: None,
            },
        );
        Ok(())
    }

    pub fn is_watched(&self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) -> bool {
        self.sources
            .get(&(kind, ip))
            .is_some_and(|s| s.watched_until > now)
    }

    /// Decide about a datagram from `ip`, and take a token for it when it is let in.
    pub fn admit(&mut self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) -> Admit {
        let (rate, burst) = (self.limits.rate_per_sec, f64::from(self.limits.burst));
        let Some(s) = self
            .sources
            .get_mut(&(kind, ip))
            .filter(|s| s.watched_until > now)
        else {
            self.unmatched = self.unmatched.saturating_add(1);
            self.unmatched_last = Some((ip, now));
            return Admit::NotWatched;
        };
        let elapsed = (now - s.refilled).num_milliseconds().max(0) as f64 / 1000.0;
        s.tokens = (s.tokens + elapsed * rate).min(burst);
        s.refilled = now;
        if s.tokens >= 1.0 {
            s.tokens -= 1.0;
            Admit::Yes
        } else {
            s.limited.add(now);
            Admit::RateLimited
        }
    }

    /// A datagram that was let in but could not be used: not readable, or not authentic.
    pub fn reject(&mut self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) {
        if let Some(s) = self.sources.get_mut(&(kind, ip)) {
            s.rejected.add(now);
        }
    }

    /// Keep a message. Returns its sequence number, or `None` when the byte budget left no room
    /// even after the source gave up its older messages (counted as a drop).
    pub fn push(
        &mut self,
        kind: ReceiverKind,
        ip: IpAddr,
        now: Timestamp,
        body: Body,
    ) -> Option<u64> {
        let size = body.approx_bytes();
        let seq = self.next_seq;
        let (per_source, budget) = (self.limits.per_source_messages, self.limits.byte_budget);
        let s = self.sources.get_mut(&(kind, ip))?;
        let evict = |s: &mut Source, total: &mut usize| {
            if let Some((old, n)) = s.ring.pop_front() {
                s.bytes -= n;
                *total -= n;
                s.evicted = Some(s.evicted.map_or(old.at, |e| e.max(old.at)));
                true
            } else {
                false
            }
        };
        while s.ring.len() >= per_source {
            if !evict(s, &mut self.bytes) {
                break;
            }
        }
        while self.bytes + size > budget {
            if !evict(s, &mut self.bytes) {
                s.limited.add(now);
                return None;
            }
        }
        self.next_seq += 1;
        s.bytes += size;
        self.bytes += size;
        s.ring.push_back((
            Received {
                seq,
                at: now,
                source: ip,
                body,
            },
            size,
        ));
        Some(seq)
    }

    /// What the watched `ips` have received since `since`. Also keeps them watched.
    pub fn fetch(&mut self, kind: ReceiverKind, ips: &[IpAddr], since: Timestamp) -> Fetched {
        let mut out = Fetched::default();
        for ip in ips {
            let Some(s) = self.sources.get(&(kind, *ip)) else {
                continue;
            };
            out.messages.extend(
                s.ring
                    .iter()
                    .filter(|(m, _)| m.at >= since)
                    .map(|(m, _)| m.clone()),
            );
            out.rate_limited = out.rate_limited.saturating_add(s.limited.since(since));
            out.rejected = out.rejected.saturating_add(s.rejected.since(since));
            out.truncated |= s.evicted.is_some_and(|e| e >= since);
        }
        out.messages.sort_by_key(|m| (m.at, m.seq));
        out
    }

    /// Forget what is older than the retention and the sources nobody watches any more.
    pub fn prune(&mut self, now: Timestamp) {
        let cutoff = now - self.limits.retention;
        let mut freed = 0usize;
        for s in self.sources.values_mut() {
            while s.ring.front().is_some_and(|(m, _)| m.at < cutoff) {
                if let Some((_, n)) = s.ring.pop_front() {
                    s.bytes -= n;
                    freed += n;
                }
            }
            s.limited.trim(cutoff);
            s.rejected.trim(cutoff);
            if s.evicted.is_some_and(|e| e < cutoff) {
                s.evicted = None;
            }
        }
        self.bytes -= freed;
        let mut freed = 0usize;
        self.sources.retain(|_, s| {
            let keep = s.watched_until > now || !s.ring.is_empty();
            if !keep {
                freed += s.bytes;
            }
            keep
        });
        self.bytes -= freed;
    }

    /// Datagrams from sources nobody watches since the last call, and the latest such source.
    /// For one line in the log now and then, so an operator can see a device that sends to the
    /// probe without a sensor.
    pub fn take_unmatched(&mut self) -> (u64, Option<IpAddr>) {
        let n = std::mem::take(&mut self.unmatched);
        (n, self.unmatched_last.take().map(|(ip, _)| ip))
    }

    pub fn bytes_kept(&self) -> usize {
        self.bytes
    }

    pub fn sources_kept(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::receiver::syslog::SyslogMessage;
    use chrono::{TimeZone, Utc};

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));
    const K: ReceiverKind = ReceiverKind::Syslog;

    fn t(secs: i64) -> Timestamp {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    fn body(text: &str) -> Body {
        Body::Syslog(SyslogMessage {
            facility: 1,
            severity: 5,
            rfc: 5424,
            timestamp: None,
            hostname: None,
            app: None,
            procid: None,
            msgid: None,
            message: text.to_owned(),
        })
    }

    fn small() -> ReceiverLimits {
        ReceiverLimits {
            rate_per_sec: 2.0,
            burst: 5,
            per_source_messages: 4,
            retention: TimeDelta::seconds(600),
            byte_budget: 1 << 20,
            max_sources: 2,
            watch_for: TimeDelta::seconds(300),
        }
    }

    #[test]
    fn a_source_nobody_watches_is_counted_and_dropped() {
        let mut s = Store::new(small(), 1);
        assert_eq!(s.admit(K, A, t(0)), Admit::NotWatched);
        assert_eq!(s.admit(K, A, t(1)), Admit::NotWatched);
        assert_eq!(s.take_unmatched(), (2, Some(A)));
        assert_eq!(s.take_unmatched(), (0, None));
        assert_eq!(s.sources_kept(), 0);
    }

    #[test]
    fn a_burst_passes_then_the_rate_applies_and_the_tokens_come_back() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        let admitted = (0..8).filter(|_| s.admit(K, A, t(0)) == Admit::Yes).count();
        assert_eq!(admitted, 5, "the burst");
        assert_eq!(s.admit(K, A, t(0)), Admit::RateLimited);
        // Half a second at two a second is one token.
        let late = t(0) + TimeDelta::milliseconds(500);
        assert_eq!(s.admit(K, A, late), Admit::Yes);
        assert_eq!(s.admit(K, A, late), Admit::RateLimited);
        // The drops are on the source's record: 3 + 1 + 1.
        let f = s.fetch(K, &[A], t(-60));
        assert_eq!(f.rate_limited, 5);
    }

    #[test]
    fn one_noisy_source_does_not_use_up_anothers_tokens() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        s.watch(K, B, t(0)).unwrap();
        for _ in 0..50 {
            s.admit(K, A, t(0));
        }
        assert_eq!(s.admit(K, B, t(0)), Admit::Yes);
    }

    #[test]
    fn a_source_keeps_its_newest_messages_and_says_when_it_lost_some() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        for i in 0..6 {
            s.push(K, A, t(i), body(&format!("m{i}"))).unwrap();
        }
        let f = s.fetch(K, &[A], t(0));
        let texts: Vec<_> = f
            .messages
            .iter()
            .map(|m| match &m.body {
                Body::Syslog(x) => x.message.clone(),
                Body::Trap(_) => String::new(),
            })
            .collect();
        assert_eq!(texts, ["m2", "m3", "m4", "m5"]);
        assert!(f.truncated, "messages inside the window were evicted");
        // A window that starts after the evicted ones is complete.
        assert!(!s.fetch(K, &[A], t(2)).truncated);
    }

    #[test]
    fn sequence_numbers_only_grow_and_the_window_selects_by_time() {
        let mut s = Store::new(small(), 7);
        s.watch(K, A, t(0)).unwrap();
        let a = s.push(K, A, t(0), body("old")).unwrap();
        let b = s.push(K, A, t(100), body("new")).unwrap();
        assert!(b > a);
        assert_eq!(s.boot(), 7);
        assert_eq!(s.fetch(K, &[A], t(50)).messages.len(), 1);
        assert_eq!(s.fetch(K, &[A], t(0)).messages.len(), 2);
    }

    #[test]
    fn retention_drops_old_messages_and_forgets_idle_sources() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        s.push(K, A, t(0), body("kept a while")).unwrap();
        s.prune(t(500));
        assert_eq!(s.fetch(K, &[A], t(0)).messages.len(), 1);
        // Past retention the message goes; the watch (300 s) has lapsed too, so the source goes.
        s.prune(t(700));
        assert_eq!(s.fetch(K, &[A], t(0)).messages.len(), 0);
        assert_eq!(s.sources_kept(), 0);
        assert_eq!(s.bytes_kept(), 0);
        // Not watched any more, so its datagrams are not let in.
        assert_eq!(s.admit(K, A, t(700)), Admit::NotWatched);
    }

    #[test]
    fn watching_is_bounded_and_renewed_by_asking_again() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        s.watch(K, B, t(0)).unwrap();
        let c = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 3));
        assert_eq!(s.watch(K, c, t(0)), Err(TooManySources { limit: 2 }));
        // Asking again for one already watched is always fine, and renews it.
        s.watch(K, A, t(250)).unwrap();
        assert!(s.is_watched(K, A, t(400)));
        assert!(!s.is_watched(K, B, t(400)));
        // B's watch lapsed, so a third source can take its place.
        s.watch(K, c, t(400)).unwrap();
    }

    #[test]
    fn the_byte_budget_makes_a_chatty_source_give_up_its_own_oldest_first() {
        let mut limits = small();
        limits.per_source_messages = 1000;
        limits.byte_budget = 4000;
        let mut s = Store::new(limits, 1);
        s.watch(K, A, t(0)).unwrap();
        s.watch(K, B, t(0)).unwrap();
        s.push(K, B, t(0), body("quiet")).unwrap();
        for i in 0..200 {
            s.push(
                K,
                A,
                t(i),
                body("a longer message to use up the budget quickly"),
            );
        }
        assert!(s.bytes_kept() <= 4000);
        assert_eq!(
            s.fetch(K, &[B], t(0)).messages.len(),
            1,
            "the quiet source kept its message"
        );
        assert!(s.fetch(K, &[A], t(0)).truncated);
    }

    #[test]
    fn rejected_datagrams_are_counted_per_source() {
        let mut s = Store::new(small(), 1);
        s.watch(K, A, t(0)).unwrap();
        s.reject(K, A, t(5));
        s.reject(K, A, t(6));
        s.reject(K, B, t(6));
        assert_eq!(s.fetch(K, &[A], t(0)).rejected, 2);
        assert_eq!(s.fetch(K, &[A, B], t(0)).rejected, 2, "B is not watched");
    }

    #[test]
    fn limits_come_from_the_environment_and_bad_values_are_ignored() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let l = ReceiverLimits::from_env(env(&[
            ("PROBEWARD_RECEIVER_RATE", "25.5"),
            ("PROBEWARD_RECEIVER_BURST", "40"),
            ("PROBEWARD_RECEIVER_RETENTION_SECS", "7200"),
        ]));
        assert_eq!((l.rate_per_sec, l.burst), (25.5, 40));
        assert_eq!(l.retention, TimeDelta::seconds(7200));
        let d = ReceiverLimits::default();
        let l = ReceiverLimits::from_env(env(&[
            ("PROBEWARD_RECEIVER_RATE", "0"),
            ("PROBEWARD_RECEIVER_BURST", "lots"),
            ("PROBEWARD_RECEIVER_MESSAGES", "1"),
            ("PROBEWARD_RECEIVER_RETENTION_SECS", "5"),
        ]));
        assert_eq!(
            l, d,
            "values that do not parse or are out of range change nothing"
        );
    }
}
