//! The sockets: UDP for traps and syslog, TCP for syslog, and the process-wide receiver the
//! sensors reach through [`ReceiverClient`].
//!
//! Ingest is a plain function of (peer, bytes, time) so that the rules (watched sources only,
//! the rate limit, the byte budget) are tested without a socket; the loops here only read
//! datagrams and hand them over.

use super::store::{Admit, Fetched, ReceiverLimits, Store};
use super::trap::{Decoded, TrapDecoder};
use super::{Body, ReceiverBatch, ReceiverClient, ReceiverKind, ReceiverQuery, syslog};
use crate::error::ProtoError;
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{TimeDelta, Utc};
use probeward_model::Timestamp;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

/// Where the receivers listen, and their limits.
#[derive(Clone, Debug)]
pub struct ListenConfig {
    pub trap: SocketAddr,
    /// UDP, and TCP on the same port while `syslog_tcp` is set.
    pub syslog: SocketAddr,
    pub syslog_tcp: bool,
    pub limits: ReceiverLimits,
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            trap: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 162),
            syslog: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 514),
            syslog_tcp: true,
            limits: ReceiverLimits::default(),
        }
    }
}

impl ListenConfig {
    /// `PROBEWARD_TRAP_LISTEN` and `PROBEWARD_SYSLOG_LISTEN` (an address and port),
    /// `PROBEWARD_SYSLOG_TCP` (`off` stops the TCP listener) and the limits' variables. A
    /// value that does not parse is ignored and the default stays.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut c = ListenConfig {
            limits: ReceiverLimits::from_env(&get),
            ..ListenConfig::default()
        };
        if let Some(a) = get("PROBEWARD_TRAP_LISTEN").and_then(|v| v.trim().parse().ok()) {
            c.trap = a;
        }
        if let Some(a) = get("PROBEWARD_SYSLOG_LISTEN").and_then(|v| v.trim().parse().ok()) {
            c.syslog = a;
        }
        if let Some(v) = get("PROBEWARD_SYSLOG_TCP") {
            c.syslog_tcp = !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "false" | "0" | "no"
            );
        }
        c
    }
}

#[derive(Clone)]
enum Slot {
    Idle,
    Up {
        listening: Vec<String>,
        notice: Option<String>,
    },
    Failed {
        message: String,
        at: Instant,
    },
}

struct Inner {
    cfg: ListenConfig,
    store: Mutex<Store>,
    decoder: OnceLock<Result<TrapDecoder, String>>,
    slots: tokio::sync::Mutex<[Slot; 2]>,
    maintenance: OnceLock<()>,
    /// Open syslog TCP connections, bounded.
    connections: Arc<Semaphore>,
}

/// The receivers of one process. Cheap to clone; clones share everything.
#[derive(Clone)]
pub struct SystemReceivers {
    inner: Arc<Inner>,
}

const RETRY_BIND_AFTER: Duration = Duration::from_secs(10);
const MAX_TCP_CONNECTIONS: usize = 256;
const TCP_IDLE: Duration = Duration::from_secs(300);
/// The largest syslog frame accepted over TCP.
const MAX_FRAME: usize = 16 * 1024;

fn slot_index(k: ReceiverKind) -> usize {
    match k {
        ReceiverKind::Trap => 0,
        ReceiverKind::Syslog => 1,
    }
}

impl SystemReceivers {
    pub fn new(cfg: ListenConfig) -> Self {
        let boot = u64::from_le_bytes(boot_id());
        SystemReceivers {
            inner: Arc::new(Inner {
                store: Mutex::new(Store::new(cfg.limits.clone(), boot)),
                cfg,
                decoder: OnceLock::new(),
                slots: tokio::sync::Mutex::new([Slot::Idle, Slot::Idle]),
                maintenance: OnceLock::new(),
                connections: Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS)),
            }),
        }
    }

    pub fn from_env() -> Self {
        Self::new(ListenConfig::from_env(|k| std::env::var(k).ok()))
    }

    fn decoder(&self) -> Result<&TrapDecoder, ProtoError> {
        self.inner
            .decoder
            .get_or_init(TrapDecoder::new)
            .as_ref()
            .map_err(|e| ProtoError::internal(e.clone()))
    }

    /// Handle one trap datagram. Returns what to send back to the sender, if anything (the
    /// acknowledgement of an inform, or a v3 report).
    pub fn ingest_trap(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        data: &[u8],
        now: Timestamp,
    ) -> Option<Bytes> {
        let ip = peer.ip().to_canonical();
        if self.admit(ReceiverKind::Trap, ip, now) != Admit::Yes {
            return None;
        }
        let decoded = self.decoder().ok()?.decode(local, peer, data);
        match decoded {
            Decoded::Message { body, reply } => {
                self.keep(ReceiverKind::Trap, ip, now, body);
                reply
            }
            Decoded::Nothing { reply, rejected } => {
                if rejected {
                    self.reject(ReceiverKind::Trap, ip, now);
                }
                reply
            }
        }
    }

    /// Handle one syslog message, from a datagram or a TCP frame.
    pub fn ingest_syslog(&self, peer: IpAddr, data: &[u8], now: Timestamp) {
        let ip = peer.to_canonical();
        if self.admit(ReceiverKind::Syslog, ip, now) != Admit::Yes {
            return;
        }
        match syslog::parse(data) {
            Some(m) => self.keep(ReceiverKind::Syslog, ip, now, Body::Syslog(m)),
            None => self.reject(ReceiverKind::Syslog, ip, now),
        }
    }

    fn admit(&self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) -> Admit {
        match self.inner.store.lock() {
            Ok(mut s) => s.admit(kind, ip, now),
            Err(_) => Admit::NotWatched,
        }
    }

    fn keep(&self, kind: ReceiverKind, ip: IpAddr, now: Timestamp, body: Body) {
        if let Ok(mut s) = self.inner.store.lock() {
            s.push(kind, ip, now, body);
        }
    }

    fn reject(&self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) {
        if let Ok(mut s) = self.inner.store.lock() {
            s.reject(kind, ip, now);
        }
    }

    /// Whether a TCP peer is worth reading from at all.
    fn watched(&self, kind: ReceiverKind, ip: IpAddr, now: Timestamp) -> bool {
        self.inner
            .store
            .lock()
            .is_ok_and(|s| s.is_watched(kind, ip.to_canonical(), now))
    }

    /// Open the listener for `kind` if it is not open, and say where it listens.
    async fn ensure(
        &self,
        kind: ReceiverKind,
    ) -> Result<(Vec<String>, Option<String>), ProtoError> {
        let mut slots = self.inner.slots.lock().await;
        let i = slot_index(kind);
        match &slots[i] {
            Slot::Up { listening, notice } => return Ok((listening.clone(), notice.clone())),
            Slot::Failed { message, at } if at.elapsed() < RETRY_BIND_AFTER => {
                return Err(ProtoError::config(message.clone()));
            }
            _ => {}
        }
        let started = match kind {
            ReceiverKind::Trap => self.start_trap().await,
            ReceiverKind::Syslog => self.start_syslog().await,
        };
        match started {
            Ok((listening, notice)) => {
                slots[i] = Slot::Up {
                    listening: listening.clone(),
                    notice: notice.clone(),
                };
                self.start_maintenance();
                Ok((listening, notice))
            }
            Err(e) => {
                slots[i] = Slot::Failed {
                    message: e.message.clone(),
                    at: Instant::now(),
                };
                Err(e)
            }
        }
    }

    async fn start_trap(&self) -> Result<(Vec<String>, Option<String>), ProtoError> {
        self.decoder()?;
        let socket = bind_udp(
            self.inner.cfg.trap,
            "SNMP trap",
            "PROBEWARD_TRAP_LISTEN",
            162,
        )?;
        let local = socket
            .local_addr()
            .map_err(|e| crate::error::io_error("SNMP trap socket", &e))?;
        let me = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    // A receive error on UDP is a refused ICMP echo of an earlier reply or a
                    // dying socket; pause so a dead one cannot spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if let Some(reply) = me.ingest_trap(local, peer, &buf[..n], Utc::now()) {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        });
        Ok((vec![format!("udp {local}")], None))
    }

    async fn start_syslog(&self) -> Result<(Vec<String>, Option<String>), ProtoError> {
        let cfg = &self.inner.cfg;
        let socket = bind_udp(cfg.syslog, "syslog", "PROBEWARD_SYSLOG_LISTEN", 514)?;
        let local = socket
            .local_addr()
            .map_err(|e| crate::error::io_error("syslog socket", &e))?;
        let me = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                me.ingest_syslog(peer.ip(), &buf[..n], Utc::now());
            }
        });
        let mut listening = vec![format!("udp {local}")];
        let mut notice = None;
        if cfg.syslog_tcp {
            // The same port as the datagrams, unless that was left to the system to choose.
            let want = SocketAddr::new(local.ip(), local.port());
            match TcpListener::bind(want).await {
                Ok(l) => {
                    let tcp_local = l.local_addr().unwrap_or(want);
                    listening.push(format!("tcp {tcp_local}"));
                    let me = self.clone();
                    tokio::spawn(async move { me.accept_loop(l).await });
                }
                // UDP works, so the poll does; the sensor says what is missing.
                Err(e) => {
                    notice = Some(format!(
                        "syslog over TCP is not listening on port {}: {e}. UDP is.",
                        want.port()
                    ));
                }
            }
        }
        Ok((listening, notice))
    }

    async fn accept_loop(self, listener: TcpListener) {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = self.inner.connections.clone().try_acquire_owned() else {
                // Too many open: refuse by closing, so a flood of connections costs little.
                drop(stream);
                continue;
            };
            if !self.watched(ReceiverKind::Syslog, peer.ip(), Utc::now()) {
                // Counted as an unmatched datagram would be; nobody wants this source.
                self.admit(ReceiverKind::Syslog, peer.ip().to_canonical(), Utc::now());
                drop(stream);
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                me.read_connection(stream, peer).await;
                drop(permit);
            });
        }
    }

    async fn read_connection(&self, mut stream: TcpStream, peer: SocketAddr) {
        let mut framer = Framer::new(MAX_FRAME);
        let mut buf = [0u8; 4096];
        loop {
            let n = match tokio::time::timeout(TCP_IDLE, stream.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            match framer.push(&buf[..n]) {
                Ok(frames) => {
                    for f in frames {
                        self.ingest_syslog(peer.ip(), &f, Utc::now());
                    }
                }
                // A frame that cannot be right: the stream is out of step, so close it.
                Err(FrameError) => {
                    self.reject(ReceiverKind::Syslog, peer.ip().to_canonical(), Utc::now());
                    return;
                }
            }
        }
    }

    fn start_maintenance(&self) {
        if self.inner.maintenance.set(()).is_err() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                if let Ok(mut s) = me.inner.store.lock() {
                    s.prune(Utc::now());
                }
            }
        });
    }

    /// What the store holds, for tests and diagnostics.
    pub fn bytes_kept(&self) -> usize {
        self.inner.store.lock().map_or(0, |s| s.bytes_kept())
    }
}

#[async_trait]
impl ReceiverClient for SystemReceivers {
    async fn fetch(&self, q: &ReceiverQuery) -> Result<ReceiverBatch, ProtoError> {
        let (listening, notice) = self.ensure(q.kind).await?;
        if q.kind == ReceiverKind::Trap {
            let decoder = self.decoder()?;
            for ip in &q.sources {
                decoder
                    .set_v3(*ip, q.credential.as_ref())
                    .map_err(ProtoError::config)?;
            }
        }
        let mut store = self
            .inner
            .store
            .lock()
            .map_err(|_| ProtoError::internal("the receiver's store is unusable"))?;
        for ip in &q.sources {
            store.watch(q.kind, ip.to_canonical(), q.now).map_err(|e| {
                ProtoError::config(format!(
                    "this probe already watches {} devices for {} messages, the most it keeps \
                     (PROBEWARD_RECEIVER_SOURCES)",
                    e.limit,
                    q.kind.label()
                ))
            })?;
        }
        let retention = store.limits().retention;
        let window = TimeDelta::seconds(i64::from(q.window_secs));
        let sources: Vec<IpAddr> = q.sources.iter().map(|ip| ip.to_canonical()).collect();
        let Fetched {
            messages,
            rate_limited,
            rejected,
            truncated,
        } = store.fetch(q.kind, &sources, q.now - window.min(retention));
        Ok(ReceiverBatch {
            boot: store.boot(),
            messages,
            rate_limited,
            rejected,
            incomplete: truncated || window > retention,
            retention_secs: u32::try_from(retention.num_seconds()).unwrap_or(u32::MAX),
            listening,
            notice,
        })
    }
}

fn boot_id() -> [u8; 8] {
    let mut b = [0u8; 8];
    // A failure leaves zeros, which only makes sequence numbers from two runs compare equal.
    let _ = getrandom::fill(&mut b);
    b
}

fn bind_udp(
    addr: SocketAddr,
    what: &str,
    var: &str,
    standard: u16,
) -> Result<UdpSocket, ProtoError> {
    let fail = |e: &std::io::Error| {
        let port = addr.port();
        let hint = match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!(
                "Port {port} is privileged: give the probe the CAP_NET_BIND_SERVICE capability \
                 (systemd: AmbientCapabilities=CAP_NET_BIND_SERVICE) or run it as root, or set \
                 {var} to a port above 1023 (for example 1{standard:04}) and send the devices \
                 there"
            ),
            std::io::ErrorKind::AddrInUse => format!(
                "another program on this host holds it (a trap daemon or a log daemon, \
                 perhaps); stop it or set {var} to another port"
            ),
            _ => format!("check {var}"),
        };
        ProtoError::config(format!(
            "cannot listen for {what} on UDP {addr}: {e}. {hint}"
        ))
    };
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| fail(&e))?;
    // A burst should wait in the kernel's queue and not be lost before the loop reads it.
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    socket.set_nonblocking(true).map_err(|e| fail(&e))?;
    socket.bind(&addr.into()).map_err(|e| fail(&e))?;
    UdpSocket::from_std(socket.into()).map_err(|e| fail(&e))
}

/// The stream makes no sense, or a message in it is larger than allowed: close the connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FrameError;

/// Cuts a TCP byte stream into syslog messages (RFC 6587): octet counting (`123 <msg>`) or
/// one message per line, told apart by whether the stream starts with a number and a space.
pub struct Framer {
    buf: Vec<u8>,
    max: usize,
}

impl Framer {
    pub fn new(max: usize) -> Self {
        Framer {
            buf: Vec::new(),
            max,
        }
    }

    /// Add bytes and take the messages now complete. `Err` means the stream makes no sense or
    /// a message is larger than allowed; the connection should be closed.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            // Leading line ends between messages carry nothing.
            let skip = self
                .buf
                .iter()
                .take_while(|b| matches!(**b, b'\n' | b'\r'))
                .count();
            self.buf.drain(..skip);
            let Some(first) = self.buf.first().copied() else {
                return Ok(out);
            };
            if first.is_ascii_digit() {
                let digits = self.buf.iter().take_while(|b| b.is_ascii_digit()).count();
                match self.buf.get(digits) {
                    Some(b' ') if digits <= 5 => {
                        let len: usize = std::str::from_utf8(&self.buf[..digits])
                            .ok()
                            .and_then(|s| s.parse().ok())
                            .ok_or(FrameError)?;
                        if len == 0 || len > self.max {
                            return Err(FrameError);
                        }
                        let start = digits + 1;
                        if self.buf.len() < start + len {
                            return Ok(out);
                        }
                        out.push(self.buf[start..start + len].to_vec());
                        self.buf.drain(..start + len);
                        continue;
                    }
                    // Only digits so far: wait for the byte that says what this is.
                    None if digits <= 5 => return Ok(out),
                    _ => {}
                }
            }
            match self.buf.iter().position(|b| *b == b'\n') {
                Some(end) => {
                    let line: Vec<u8> = self.buf.drain(..=end).collect();
                    let line = &line[..line.len() - 1];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    out.push(line.to_vec());
                }
                None if self.buf.len() > self.max => return Err(FrameError),
                None => return Ok(out),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_cut_whatever_the_chunking() {
        let mut f = Framer::new(1024);
        assert!(f.push(b"<14>one\n<14>tw").unwrap() == vec![b"<14>one".to_vec()]);
        assert_eq!(f.push(b"o\r\n\n<14>three\n").unwrap().len(), 2);
        assert!(f.push(b"<14>unfinished").unwrap().is_empty());
    }

    #[test]
    fn octet_counted_frames_may_hold_newlines() {
        let mut f = Framer::new(1024);
        let got = f.push(b"9 <14>a\nb c5 <14>").unwrap();
        assert_eq!(got, vec![b"<14>a\nb c".to_vec()]);
        let got = f.push(b"x").unwrap();
        assert_eq!(got, vec![b"<14>x".to_vec()]);
    }

    #[test]
    fn a_message_that_starts_with_a_number_but_not_a_count_is_a_line() {
        let mut f = Framer::new(1024);
        let got = f.push(b"2026-11-30 host sshd: hello\n").unwrap();
        assert_eq!(got, vec![b"2026-11-30 host sshd: hello".to_vec()]);
    }

    #[test]
    fn nonsense_and_oversize_close_the_stream() {
        let mut f = Framer::new(16);
        assert!(f.push(b"99 whatever").is_err(), "a count above the limit");
        let mut f = Framer::new(16);
        assert!(f.push(&[b'x'; 40]).is_err(), "a line that never ends");
        let mut f = Framer::new(16);
        assert!(f.push(b"0 x").is_err(), "a count of nothing");
    }

    #[test]
    fn the_environment_changes_ports_and_tcp() {
        let env = |k: &str| match k {
            "PROBEWARD_TRAP_LISTEN" => Some("127.0.0.1:1162".to_owned()),
            "PROBEWARD_SYSLOG_LISTEN" => Some("[::]:5514".to_owned()),
            "PROBEWARD_SYSLOG_TCP" => Some("off".to_owned()),
            _ => None,
        };
        let c = ListenConfig::from_env(env);
        assert_eq!(c.trap.port(), 1162);
        assert_eq!(c.syslog.port(), 5514);
        assert!(!c.syslog_tcp);
        let d = ListenConfig::from_env(|k| {
            (k == "PROBEWARD_TRAP_LISTEN").then(|| "nonsense".to_owned())
        });
        assert_eq!(d.trap.port(), 162, "a value that does not parse is ignored");
        assert!(d.syslog_tcp);
    }
}
