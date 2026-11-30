//! Receivers: the SNMP trap and syslog listeners, and the shared store behind them.
//!
//! A receiver is the one sensor shape that listens instead of polling. The process that runs
//! the sensors (the core's local probe, or a remote probe) owns one [`SystemReceivers`]. The
//! first poll of a trap or syslog sensor opens the UDP port its kind needs (and TCP for
//! syslog), so a probe that has no such sensor listens on nothing. The port stays open for
//! the life of the process.
//!
//! Each poll asks the store what the sensor's device sent in the sensor's window, and the
//! asking is also what makes the receiver watch that device: a datagram from an address no
//! sensor watches is dropped before it is read (see [`store`]). That is the whole matching
//! rule: a message belongs to the device whose address it came from, or to a sensor that
//! names more addresses for the device (a router that sends from a loopback address).
//!
//! The listening code takes no part in the sensors' tests: they use [`ReceiverClient`], which
//! tests script, and the store and the readers are pure. The sockets are tested on the
//! loopback address with real datagrams.

mod listen;
pub mod store;
pub mod syslog;
pub mod trap;

pub use listen::{FrameError, Framer, ListenConfig, SystemReceivers};

use crate::error::ProtoError;
use async_trait::async_trait;
use probeward_model::{Credential, Timestamp};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use syslog::SyslogMessage;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ReceiverKind {
    Trap,
    Syslog,
}

impl ReceiverKind {
    pub fn label(self) -> &'static str {
        match self {
            ReceiverKind::Trap => "SNMP trap",
            ReceiverKind::Syslog => "syslog",
        }
    }
}

/// One variable binding of a notification, with its value as text.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Varbind {
    pub oid: String,
    /// The object's name and instance (`ifOperStatus.7`), for the objects the readers know: the
    /// interface and system groups every device has. Absent for any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The SNMP type: `integer`, `octet_string`, `object_identifier`, `time_ticks`, ...
    pub kind: String,
    pub value: String,
}

/// An SNMP notification, as read. The community of a v1 or v2c message is not kept.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TrapMessage {
    /// `1`, `2c` or `3`.
    pub version: String,
    /// An inform, which the receiver acknowledged, and not a trap.
    pub confirmed: bool,
    /// The trap's OID: `snmpTrapOID.0` for v2c and v3, the v1 enterprise and trap numbers
    /// mapped to it (RFC 3584) for v1.
    pub trap_oid: String,
    /// The name of a standard trap, such as `linkDown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trap_name: Option<String>,
    pub uptime_ticks: u32,
    /// The USM user, for v3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The security level the message arrived at, for v3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    pub varbinds: Vec<Varbind>,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Body {
    Trap(TrapMessage),
    Syslog(SyslogMessage),
}

impl Body {
    /// What the message costs to keep, about: the texts and a fixed overhead.
    pub fn approx_bytes(&self) -> usize {
        const OVERHEAD: usize = 160;
        match self {
            Body::Trap(t) => {
                OVERHEAD
                    + t.trap_oid.len()
                    + t.varbinds
                        .iter()
                        .map(|v| 48 + v.oid.len() + v.value.len())
                        .sum::<usize>()
            }
            Body::Syslog(s) => {
                OVERHEAD
                    + s.message.len()
                    + [&s.hostname, &s.app, &s.procid, &s.msgid, &s.timestamp]
                        .iter()
                        .map(|f| f.as_ref().map_or(0, String::len))
                        .sum::<usize>()
            }
        }
    }
}

/// A message the receiver kept.
#[derive(Clone, PartialEq, Debug)]
pub struct Received {
    /// Grows with every message kept in this run of the receiver.
    pub seq: u64,
    /// When the receiver got it.
    pub at: Timestamp,
    pub source: IpAddr,
    pub body: Body,
}

/// What a sensor asks of the receiver.
#[derive(Clone, Debug)]
pub struct ReceiverQuery {
    pub kind: ReceiverKind,
    /// The addresses of the device: the sensor's target and any it names besides.
    pub sources: Vec<IpAddr>,
    /// The time of the poll.
    pub now: Timestamp,
    /// How far back to look, in seconds.
    pub window_secs: u32,
    /// For traps: the SNMPv3 credential to read the sources' v3 messages with. Without one,
    /// v3 messages are counted as unreadable.
    pub credential: Option<Credential>,
}

/// What the receiver has for a query.
#[derive(Clone, PartialEq, Debug)]
pub struct ReceiverBatch {
    /// Identifies this run of the receiver; sequence numbers belong to it.
    pub boot: u64,
    /// Oldest first.
    pub messages: Vec<Received>,
    /// Messages dropped because a source sent faster than its rate, or for want of room.
    pub rate_limited: u32,
    /// Datagrams that could not be read, or that failed authentication.
    pub rejected: u32,
    /// The window reaches back further than the store keeps, or messages inside it were
    /// evicted: the count is a minimum.
    pub incomplete: bool,
    /// How long the store keeps messages, in seconds.
    pub retention_secs: u32,
    /// Where the receiver listens, for the sensor's message: `udp 0.0.0.0:162`.
    pub listening: Vec<String>,
    /// Something the sensor should tell the operator even though the poll worked, such as a
    /// TCP port that could not be opened.
    pub notice: Option<String>,
}

#[async_trait]
pub trait ReceiverClient: Send + Sync {
    /// Open the listener the first time, watch the sources, and answer what they sent in the
    /// window. Fails with a configuration failure that says what to do when the port cannot
    /// be opened.
    async fn fetch(&self, q: &ReceiverQuery) -> Result<ReceiverBatch, ProtoError>;
}
