//! Flow collectors: NetFlow (v5, v9), IPFIX and sFlow (v5) over UDP, aggregated in memory.
//!
//! The same shape as the trap and syslog receivers (see [`super::receiver`]): one collector per
//! process, opened by the first poll of a flow sensor, watching only the exporters some sensor
//! asked about, with a token bucket per exporter. What differs is what is kept. A flow is read,
//! added to a few bounded tables and forgotten; the store holds finished intervals of top-N
//! tables, never flows. The design and every limit are in `docs/architecture.md`.
//!
//! The decoders ([`netflow`], [`sflow`]) and the store ([`store`]) are pure functions of the
//! bytes and the time. The sockets in [`listen`] only read datagrams and hand them over, and
//! sensors reach the collector through [`FlowClient`], which tests script.

pub mod listen;
pub mod names;
pub mod netflow;
pub mod sflow;
pub mod store;

pub use listen::{FlowListenConfig, SystemFlows};

use crate::error::ProtoError;
use async_trait::async_trait;
use probeward_model::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use store::{Direction, Interval, Scope};

/// Which collector a flow came through. They differ in port, protocol and sensor kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FlowKind {
    /// NetFlow v5, NetFlow v9 and IPFIX, told apart by the version in the header.
    Netflow,
    Sflow,
}

impl FlowKind {
    pub fn label(self) -> &'static str {
        match self {
            FlowKind::Netflow => "NetFlow and IPFIX",
            FlowKind::Sflow => "sFlow",
        }
    }
}

/// Most flow records read from one datagram; the rest of it is counted as undecoded.
pub const MAX_RECORDS_PER_DATAGRAM: usize = 4096;
/// Largest sampling rate accepted, from a datagram or a sensor.
pub const MAX_SAMPLING: u32 = 1_000_000;

/// One flow, or one sampled packet, as read from a datagram. Counts are as the exporter sent
/// them; `sampling` says how many packets one stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowRecord {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub bytes: u64,
    pub packets: u64,
    /// SNMP interface indexes the flow entered and left by; 0 when the exporter does not say.
    pub in_if: u32,
    pub out_if: u32,
    /// One in this many packets was sampled; 1 for an exporter that sends everything.
    pub sampling: u32,
}

/// The byte counters of one interface, from an sFlow counter sample. Not sampled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InterfaceCounters {
    pub interface: u32,
    pub in_octets: u64,
    pub out_octets: u64,
}

/// A position in an exporter's sequence, to find datagrams that never arrived.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sequence {
    /// Which sequence: the source id, observation domain or sub-agent.
    pub stream: u32,
    pub number: u32,
    /// How far the number moves with this datagram.
    pub advance: u32,
}

/// What one datagram held.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Decoded {
    pub records: Vec<FlowRecord>,
    pub counters: Vec<InterfaceCounters>,
    /// Data records or sets that could not be read because the exporter's template has not been
    /// seen (or has expired), and records beyond the limit per datagram.
    pub undecoded: u32,
    /// The exporter's sampling interval, when the datagram or an earlier one says.
    pub sampling: Option<u32>,
    pub sequence: Option<Sequence>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// A length points past the end of the datagram.
    Truncated,
    /// Not a version this collector reads.
    Version,
    /// A structure that breaks its own rules, or exceeds a limit.
    Malformed(&'static str),
}

/// What a sensor asks of the collector.
#[derive(Clone, Debug)]
pub struct FlowQuery {
    pub kind: FlowKind,
    /// The addresses of the device: the sensor's target and any it names besides.
    pub exporters: Vec<IpAddr>,
    /// The whole exporter, or one interface of it.
    pub scope: Scope,
    /// The time of the poll.
    pub now: Timestamp,
    /// How far back to sum, in seconds.
    pub window_secs: u32,
    /// The sampling rate to use for an exporter that samples without saying so.
    pub sampling: Option<u32>,
}

/// What the collector knows of one exporter for a query.
#[derive(Clone, PartialEq, Debug)]
pub struct ExporterView {
    pub source: IpAddr,
    /// Finished intervals inside the window, oldest first.
    pub intervals: Vec<Interval>,
    /// Seconds of the window the collector has watched this exporter for, a whole number of
    /// intervals; the rates divide by it.
    pub covered_secs: u32,
    /// Datagrams dropped by the rate limit, and those that could not be read, in the window.
    pub dropped: u32,
    pub unreadable: u32,
    /// Flow records that had no template, in the window.
    pub undecoded: u32,
    /// Datagrams missing from the exporter's sequence, in the window.
    pub lost: u32,
    /// When this exporter last sent anything the collector read.
    pub last_flow: Option<Timestamp>,
    /// The sampling interval in use (from the exporter, or the sensor's setting).
    pub sampling: Option<u32>,
}

/// What the collector has for a query.
#[derive(Clone, PartialEq, Debug)]
pub struct FlowBatch {
    /// Identifies this run of the collector; the sensor's cursor belongs to it.
    pub boot: u64,
    pub exporters: Vec<ExporterView>,
    pub interval_secs: u32,
    /// How long the store keeps finished intervals, in seconds.
    pub retention_secs: u32,
    /// Where the collector listens, for the sensor's message: `udp 0.0.0.0:2055`.
    pub listening: Vec<String>,
    /// The window reaches back further than the store keeps.
    pub window_cut: bool,
}

#[async_trait]
pub trait FlowClient: Send + Sync {
    /// Open the listener the first time, watch the exporters, and answer what they sent in the
    /// window. Fails with a configuration failure that says what to do when the port cannot be
    /// opened.
    async fn fetch(&self, q: &FlowQuery) -> Result<FlowBatch, ProtoError>;
}

/// The direction of a sensor's interface filter, as the sensor's parameter says it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceDirection {
    /// Traffic that entered or left by the interface.
    #[default]
    Either,
    /// Traffic that entered by the interface.
    In,
    /// Traffic that left by the interface.
    Out,
}

impl From<InterfaceDirection> for Direction {
    fn from(d: InterfaceDirection) -> Direction {
        match d {
            InterfaceDirection::Either => Direction::Either,
            InterfaceDirection::In => Direction::In,
            InterfaceDirection::Out => Direction::Out,
        }
    }
}

/// A big-endian reader that never reads past the end.
pub(crate) struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }
    pub fn remaining(&self) -> usize {
        self.b.len()
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        Some(head)
    }
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|s| s.first().copied())
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }
}

/// An unsigned integer of one to eight bytes, as exporters send counters of any width.
pub(crate) fn uint(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    Some(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

pub(crate) fn ipv4(b: &[u8]) -> Option<IpAddr> {
    let a: [u8; 4] = b.try_into().ok()?;
    Some(IpAddr::from(a))
}

pub(crate) fn ipv6(b: &[u8]) -> Option<IpAddr> {
    let a: [u8; 16] = b.try_into().ok()?;
    Some(IpAddr::from(a).to_canonical())
}

/// Clamp a sampling interval from outside to something usable: 0 means unsampled.
pub(crate) fn sampling_of(n: u64) -> u32 {
    u32::try_from(n)
        .unwrap_or(MAX_SAMPLING)
        .clamp(1, MAX_SAMPLING)
}
