//! A stream of numbered UDP packets sent to a responder, and the responder itself.
//!
//! Two kinds of responder work. A plain UDP echo (RFC 862, or anything that sends the datagram
//! back unchanged) gives the round trip. The Probeward reflector also stamps each packet with
//! the time it received it and the time it sent it back, which is what the one-way figures
//! need, and numbers the packets it has seen from the sender.
//!
//! The packet, all numbers big-endian, at least [`HEADER_LEN`] bytes and padded with zeros up to
//! the size the sensor asks for:
//!
//! | Bytes | Field |
//! | :--- | :--- |
//! | 0 to 3 | the ASCII text `PWQ1` |
//! | 4 | type: 1 for a request, 2 for a reflected answer |
//! | 5 to 7 | zero |
//! | 8 to 11 | session: a number the sender picks for one poll |
//! | 12 to 15 | sequence number of the packet within the session, from 0 |
//! | 16 to 23 | time the sender sent it, nanoseconds since the Unix epoch |
//! | 24 to 31 | time the reflector received it (zero in a request) |
//! | 32 to 39 | time the reflector sent it back (zero in a request) |
//! | 40 to 43 | how many packets of this session the reflector has received, counting this one |
//! | 44 to 47 | zero |

use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::time::Instant;

pub const MAGIC: [u8; 4] = *b"PWQ1";
pub const HEADER_LEN: usize = 48;
pub const MAX_PACKET: usize = 1400;
const REQUEST: u8 = 1;
const ANSWER: u8 = 2;

/// The port the reflector listens on unless told otherwise, and the sensor's default.
pub const DEFAULT_PORT: u16 = 8620;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QosRequest {
    pub server: SocketAddr,
    /// Packets to send.
    pub count: u16,
    /// Delay between the starts of consecutive packets.
    pub interval: Duration,
    /// Size of each datagram's payload, at least [`HEADER_LEN`].
    pub packet_size: usize,
    /// How long to keep listening after the last packet went out.
    pub reply_wait: Duration,
}

/// What the reflector wrote into an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reflected {
    /// When the reflector received the packet, by its clock, in nanoseconds since the epoch.
    pub received_ns: u64,
    /// When it sent the answer, by its clock.
    pub sent_ns: u64,
    /// Packets of the session the reflector had received when this one arrived.
    pub counter: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QosReply {
    pub seq: u32,
    /// Round trip by the sender's monotonic clock, so a wrong clock cannot change it.
    pub rtt: Duration,
    /// When the sender sent the packet and when it got the answer, by its wall clock.
    pub sent_ns: u64,
    pub received_ns: u64,
    /// `None` when the responder sent the packet back unchanged.
    pub reflected: Option<Reflected>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QosResult {
    pub sent: u32,
    /// Answers in the order they arrived, each packet at most once.
    pub replies: Vec<QosReply>,
}

#[async_trait]
pub trait QosClient: Send + Sync {
    /// `Err` means the exchange could not take place at all (no socket, no route, nothing
    /// listening on the port). Lost packets are not an error: they are missing from `replies`.
    async fn run(&self, req: &QosRequest) -> Result<QosResult, ProtoError>;
}

pub struct SystemQos;

pub fn wall_clock_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn build_request(session: u32, seq: u32, size: usize, sent_ns: u64) -> Vec<u8> {
    let mut p = vec![0u8; size.clamp(HEADER_LEN, MAX_PACKET)];
    p[0..4].copy_from_slice(&MAGIC);
    p[4] = REQUEST;
    p[8..12].copy_from_slice(&session.to_be_bytes());
    p[12..16].copy_from_slice(&seq.to_be_bytes());
    p[16..24].copy_from_slice(&sent_ns.to_be_bytes());
    p
}

fn u32_at(p: &[u8], at: usize) -> u32 {
    p.get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_be_bytes)
}

fn u64_at(p: &[u8], at: usize) -> u64 {
    p.get(at..at + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map_or(0, u64::from_be_bytes)
}

/// What came back for a packet we sent: the session and sequence it carries, and the
/// reflector's stamps when it has them.
#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    session: u32,
    seq: u32,
    sent_ns: u64,
    reflected: Option<Reflected>,
}

fn parse_answer(p: &[u8]) -> Option<Parsed> {
    if p.len() < HEADER_LEN || p[0..4] != MAGIC {
        return None;
    }
    let reflected = match p[4] {
        // A plain echo returns the request as it was.
        REQUEST => None,
        ANSWER => Some(Reflected {
            received_ns: u64_at(p, 24),
            sent_ns: u64_at(p, 32),
            counter: u32_at(p, 40),
        }),
        _ => return None,
    };
    Some(Parsed {
        session: u32_at(p, 8),
        seq: u32_at(p, 12),
        sent_ns: u64_at(p, 16),
        reflected,
    })
}

fn random_session() -> u32 {
    let mut b = [0u8; 4];
    match getrandom::fill(&mut b) {
        Ok(()) => u32::from_be_bytes(b),
        // Only used to tell this poll's packets from stray ones, so a clock-derived number
        // is good enough when the system has no random source.
        Err(_) => u32::try_from(wall_clock_ns() % u64::from(u32::MAX)).unwrap_or(1),
    }
}

#[async_trait]
impl QosClient for SystemQos {
    async fn run(&self, req: &QosRequest) -> Result<QosResult, ProtoError> {
        let bind: SocketAddr = if req.server.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let sock = UdpSocket::bind(bind)
            .await
            .map_err(|e| io_error("open a UDP socket", &e))?;
        sock.connect(req.server)
            .await
            .map_err(|e| io_error(&format!("route to {}", req.server), &e))?;

        let session = random_session();
        let count = u32::from(req.count);
        let start = Instant::now();
        let end = start + req.interval * count.saturating_sub(1) + req.reply_wait;
        let mut sent_at: Vec<Option<(Instant, u64)>> = vec![None; req.count as usize];
        let mut answered = vec![false; req.count as usize];
        let mut replies = Vec::new();
        let mut next = 0u32;
        let mut buf = [0u8; 2048];
        loop {
            let send_at = (next < count).then(|| start + req.interval * next);
            tokio::select! {
                () = tokio::time::sleep_until(send_at.unwrap_or(end)), if send_at.is_some() => {
                    let ns = wall_clock_ns();
                    let packet = build_request(session, next, req.packet_size, ns);
                    let at = Instant::now();
                    match sock.send(&packet).await {
                        Ok(_) => {
                            if let Some(slot) = sent_at.get_mut(next as usize) {
                                *slot = Some((at, ns));
                            }
                        }
                        Err(e) => return Err(send_error(req.server, &e)),
                    }
                    next += 1;
                }
                got = sock.recv(&mut buf) => {
                    let at = Instant::now();
                    let received_ns = wall_clock_ns();
                    let n = match got {
                        Ok(n) => n,
                        Err(e) => return Err(send_error(req.server, &e)),
                    };
                    let Some(p) = parse_answer(&buf[..n]) else { continue };
                    if p.session != session {
                        continue;
                    }
                    let i = p.seq as usize;
                    let (Some(Some((sent, sent_ns))), Some(done)) = (sent_at.get(i), answered.get_mut(i)) else {
                        continue;
                    };
                    // A copy of an answer already counted (a duplicating network) is not a
                    // second packet.
                    if *done {
                        continue;
                    }
                    *done = true;
                    replies.push(QosReply {
                        seq: p.seq,
                        rtt: at.saturating_duration_since(*sent),
                        sent_ns: *sent_ns,
                        received_ns,
                        reflected: p.reflected,
                    });
                    if next >= count && replies.len() == req.count as usize {
                        break;
                    }
                }
                () = tokio::time::sleep_until(end), if next >= count => break,
            }
        }
        Ok(QosResult {
            sent: next,
            replies,
        })
    }
}

fn send_error(server: SocketAddr, e: &std::io::Error) -> ProtoError {
    if e.kind() == std::io::ErrorKind::ConnectionRefused {
        // The kernel reports the ICMP "port unreachable" of an earlier packet this way.
        return ProtoError::unreachable(format!(
            "{server} refused the packets: nothing is listening on that UDP port"
        ));
    }
    io_error(&format!("exchange packets with {server}"), e)
}

/// Where the reflector remembers a session, so its counter survives from packet to packet.
struct Sessions {
    seen: HashMap<(SocketAddr, u32), (u32, Instant)>,
}

/// More sessions than this are forgotten oldest first, so a flood of made-up senders cannot
/// grow the reflector without bound.
const MAX_SESSIONS: usize = 4096;
const SESSION_IDLE: Duration = Duration::from_secs(120);

impl Sessions {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    fn count(&mut self, peer: SocketAddr, session: u32, now: Instant) -> u32 {
        if self.seen.len() >= MAX_SESSIONS && !self.seen.contains_key(&(peer, session)) {
            self.seen
                .retain(|_, (_, last)| now.saturating_duration_since(*last) < SESSION_IDLE);
            if self.seen.len() >= MAX_SESSIONS {
                self.seen.clear();
            }
        }
        let e = self.seen.entry((peer, session)).or_insert((0, now));
        e.0 = e.0.saturating_add(1);
        e.1 = now;
        e.0
    }
}

/// Answer requests on `sock` until it fails. Every answer is exactly as long as the request, so
/// the reflector cannot be used to amplify traffic towards a forged source address.
pub async fn serve_reflector(sock: UdpSocket) -> std::io::Result<()> {
    let mut sessions = Sessions::new();
    let mut buf = [0u8; 2048];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let received_ns = wall_clock_ns();
        let now = Instant::now();
        let packet = &mut buf[..n];
        if !(HEADER_LEN..=MAX_PACKET).contains(&n) || packet[0..4] != MAGIC || packet[4] != REQUEST
        {
            continue;
        }
        let counter = sessions.count(peer, u32_at(packet, 8), now);
        packet[4] = ANSWER;
        packet[24..32].copy_from_slice(&received_ns.to_be_bytes());
        packet[40..44].copy_from_slice(&counter.to_be_bytes());
        packet[32..40].copy_from_slice(&wall_clock_ns().to_be_bytes());
        // A send that fails (the peer vanished) costs one packet and nothing else.
        let _ = sock.send_to(packet, peer).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_parses_as_an_unstamped_echo() {
        let p = build_request(7, 3, 100, 1234);
        assert_eq!(p.len(), 100);
        let parsed = parse_answer(&p).expect("a packet");
        assert_eq!(
            parsed,
            Parsed {
                session: 7,
                seq: 3,
                sent_ns: 1234,
                reflected: None
            }
        );
    }

    #[test]
    fn packets_are_never_smaller_than_the_header_or_larger_than_the_limit() {
        assert_eq!(build_request(1, 1, 0, 0).len(), HEADER_LEN);
        assert_eq!(build_request(1, 1, 9000, 0).len(), MAX_PACKET);
    }

    #[test]
    fn strangers_and_short_packets_are_ignored() {
        assert_eq!(parse_answer(b"hello"), None);
        let mut p = build_request(1, 1, 64, 0);
        p[0] = b'X';
        assert_eq!(parse_answer(&p), None);
        let mut p = build_request(1, 1, 64, 0);
        p[4] = 9;
        assert_eq!(parse_answer(&p), None);
    }

    #[test]
    fn the_reflector_counts_per_sender_and_session() {
        let mut s = Sessions::new();
        let a: SocketAddr = "192.0.2.1:1000".parse().expect("address");
        let b: SocketAddr = "192.0.2.2:1000".parse().expect("address");
        let now = Instant::now();
        assert_eq!(s.count(a, 1, now), 1);
        assert_eq!(s.count(a, 1, now), 2);
        assert_eq!(s.count(a, 2, now), 1);
        assert_eq!(s.count(b, 1, now), 1);
    }
}
