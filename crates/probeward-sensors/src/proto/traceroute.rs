//! The path to a target, found the way `traceroute` and `tracepath` find it: probes with a
//! growing time to live, each answered by the router where it ran out.
//!
//! On Linux this needs no raw socket. The probe goes out on an ordinary datagram socket (UDP, or
//! the unprivileged ICMP echo socket that `ping` uses) with `IP_RECVERR` set, and the kernel
//! hands the ICMP errors that come back to the socket's error queue together with the address
//! of the router that sent them.

use crate::error::ProtoError;
use async_trait::async_trait;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceMethod {
    /// UDP datagrams to a port nothing listens on; the target answers "port unreachable".
    Udp,
    /// ICMP echo requests; the target answers with an echo reply.
    Icmp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceRequest {
    pub addr: IpAddr,
    pub method: TraceMethod,
    /// The largest time to live to try.
    pub max_hops: u8,
    /// How long to wait for the answer to one probe.
    pub hop_timeout: Duration,
    /// Stop after this many hops in a row that did not answer.
    pub max_silent: u8,
    /// The whole trace gives up after this long, keeping what it has.
    pub deadline: Duration,
    /// Destination port of the UDP probes.
    pub udp_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceHop {
    /// The time to live the probe was sent with, which is the hop's number.
    pub ttl: u8,
    /// The router that answered, or `None` when nothing did.
    pub addr: Option<IpAddr>,
    pub rtt: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceStop {
    /// The target itself answered.
    Reached,
    MaxHops,
    /// `max_silent` hops in a row did not answer.
    Silent,
    /// The deadline passed.
    Deadline,
    /// A router (or the target) said the probe cannot be delivered: no route, administratively
    /// prohibited, or a destination port that something other than the target answered for.
    Blocked {
        by: IpAddr,
        why: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceResult {
    /// One entry per time to live tried, in order, the last being the one that ended the trace.
    pub hops: Vec<TraceHop>,
    pub stop: TraceStop,
}

#[async_trait]
pub trait TracerouteClient: Send + Sync {
    /// `Err` means the probe itself could not run (no socket, no route to start with).
    async fn trace(&self, req: &TraceRequest) -> Result<TraceResult, ProtoError>;
}

pub struct SystemTraceroute;

#[cfg(not(unix))]
#[async_trait]
impl TracerouteClient for SystemTraceroute {
    async fn trace(&self, _req: &TraceRequest) -> Result<TraceResult, ProtoError> {
        Err(ProtoError::config(
            "traceroute is only available on a Linux probe",
        ))
    }
}

#[cfg(unix)]
#[async_trait]
impl TracerouteClient for SystemTraceroute {
    async fn trace(&self, req: &TraceRequest) -> Result<TraceResult, ProtoError> {
        let req = req.clone();
        tokio::task::spawn_blocking(move || unix::trace(&req))
            .await
            .map_err(|e| ProtoError::internal(format!("the traceroute task failed: {e}")))?
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use nix::libc;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg,
        sockopt::{Ipv4RecvErr, Ipv6RecvErr},
    };
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::io::IoSliceMut;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsFd, AsRawFd};
    use std::time::Instant;

    /// `ee_origin` of an error the kernel raised itself, and of ICMP and ICMPv6 errors.
    const ORIGIN_LOCAL: u8 = 1;
    const ORIGIN_ICMP: u8 = 2;
    const ORIGIN_ICMP6: u8 = 3;

    enum Answer {
        Silent,
        /// A router where the time to live ran out.
        Passed(IpAddr, Duration),
        /// The target answered.
        Reached(Duration),
        /// An answer that ends the trace short of the target.
        Blocked(IpAddr, String, Duration),
    }

    pub(super) fn trace(req: &TraceRequest) -> Result<TraceResult, ProtoError> {
        let started = Instant::now();
        let mut hops: Vec<TraceHop> = Vec::new();
        let mut silent = 0u8;
        for ttl in 1..=req.max_hops {
            let left = req.deadline.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Ok(TraceResult {
                    hops,
                    stop: TraceStop::Deadline,
                });
            }
            let answer = probe(req, ttl, req.hop_timeout.min(left))?;
            let (addr, rtt, stop) = match answer {
                Answer::Silent => {
                    silent += 1;
                    (
                        None,
                        None,
                        (silent >= req.max_silent).then_some(TraceStop::Silent),
                    )
                }
                Answer::Passed(a, rtt) => {
                    silent = 0;
                    (Some(a), Some(rtt), None)
                }
                Answer::Reached(rtt) => (Some(req.addr), Some(rtt), Some(TraceStop::Reached)),
                Answer::Blocked(by, why, rtt) => {
                    (Some(by), Some(rtt), Some(TraceStop::Blocked { by, why }))
                }
            };
            hops.push(TraceHop { ttl, addr, rtt });
            if let Some(stop) = stop {
                return Ok(TraceResult { hops, stop });
            }
        }
        Ok(TraceResult {
            hops,
            stop: TraceStop::MaxHops,
        })
    }

    fn open(req: &TraceRequest, ttl: u8) -> Result<Socket, ProtoError> {
        let v4 = req.addr.is_ipv4();
        let (domain, protocol) = match (v4, req.method) {
            (true, TraceMethod::Udp) => (Domain::IPV4, Protocol::UDP),
            (true, TraceMethod::Icmp) => (Domain::IPV4, Protocol::ICMPV4),
            (false, TraceMethod::Udp) => (Domain::IPV6, Protocol::UDP),
            (false, TraceMethod::Icmp) => (Domain::IPV6, Protocol::ICMPV6),
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(|e| {
            let help = match req.method {
                TraceMethod::Icmp => {
                    "allow unprivileged ping with `sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"`, \
                     or use the UDP method, which needs no privilege"
                }
                TraceMethod::Udp => "this is a problem on the Probeward side",
            };
            ProtoError::unreachable(format!("cannot open a socket for the trace ({e}); {help}"))
        })?;
        let configured = if v4 {
            sock.set_ttl_v4(u32::from(ttl))
        } else {
            sock.set_unicast_hops_v6(u32::from(ttl))
        };
        configured
            .map_err(|e| ProtoError::internal(format!("cannot set the time to live: {e}")))?;
        let recverr = if v4 {
            nix::sys::socket::setsockopt(&sock, Ipv4RecvErr, &true)
        } else {
            nix::sys::socket::setsockopt(&sock, Ipv6RecvErr, &true)
        };
        recverr.map_err(|e| {
            ProtoError::internal(format!("cannot ask the kernel for ICMP errors: {e}"))
        })?;
        let port = match req.method {
            TraceMethod::Udp => req.udp_port,
            TraceMethod::Icmp => 0,
        };
        sock.connect(&SockAddr::from(SocketAddr::new(req.addr, port)))
            .map_err(|e| ProtoError::unreachable(format!("no route to {}: {e}", req.addr)))?;
        Ok(sock)
    }

    fn payload(req: &TraceRequest, ttl: u8) -> Vec<u8> {
        match (req.method, req.addr.is_ipv4()) {
            (TraceMethod::Udp, _) => vec![0x50; 32],
            // Echo request, code 0. The kernel fills in the checksum and the identifier of its
            // ping socket; the sequence number is the time to live.
            (TraceMethod::Icmp, true) => vec![8, 0, 0, 0, 0, 0, 0, ttl, 0x50, 0x50, 0x50, 0x50],
            (TraceMethod::Icmp, false) => vec![128, 0, 0, 0, 0, 0, 0, ttl, 0x50, 0x50, 0x50, 0x50],
        }
    }

    fn probe(req: &TraceRequest, ttl: u8, wait: Duration) -> Result<Answer, ProtoError> {
        let sock = open(req, ttl)?;
        let sent = Instant::now();
        if let Err(e) = sock.send(&payload(req, ttl)) {
            return Err(ProtoError::unreachable(format!(
                "cannot send to {}: {e}",
                req.addr
            )));
        }
        loop {
            let left = wait.saturating_sub(sent.elapsed());
            if left.is_zero() {
                return Ok(Answer::Silent);
            }
            let mut fds = [PollFd::new(sock.as_fd(), PollFlags::POLLIN)];
            let timeout = PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX);
            match poll(&mut fds, timeout) {
                Ok(0) => return Ok(Answer::Silent),
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(ProtoError::internal(format!("poll failed: {e}"))),
            }
            let revents = fds[0].revents().unwrap_or(PollFlags::empty());
            if revents.contains(PollFlags::POLLERR) {
                if let Some(answer) = read_error(&sock, req, sent.elapsed())? {
                    return Ok(answer);
                }
                continue;
            }
            if revents.contains(PollFlags::POLLIN) {
                let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
                // Only the target can answer on a connected socket: an echo reply or, for the
                // UDP method, an actual UDP answer.
                if sock.recv(&mut buf).is_ok() {
                    return Ok(Answer::Reached(sent.elapsed()));
                }
            }
        }
    }

    /// Take one error off the socket's queue. `None` when there was nothing to say about the
    /// path, so the caller keeps waiting.
    fn read_error(
        sock: &Socket,
        req: &TraceRequest,
        rtt: Duration,
    ) -> Result<Option<Answer>, ProtoError> {
        let mut data = [0u8; 512];
        let mut iov = [IoSliceMut::new(&mut data)];
        let mut space = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in6);
        let msg = match recvmsg::<SockaddrStorage>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(m) => m,
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return Ok(None),
            Err(e) => return Err(ProtoError::internal(format!("cannot read the error: {e}"))),
        };
        let cmsgs = msg
            .cmsgs()
            .map_err(|e| ProtoError::internal(format!("cannot read the error: {e}")))?;
        for c in cmsgs {
            let (err, from) = match c {
                ControlMessageOwned::Ipv4RecvErr(err, a) => (
                    err,
                    a.map(|a| IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)))),
                ),
                ControlMessageOwned::Ipv6RecvErr(err, a) => (
                    err,
                    a.map(|a| IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr))),
                ),
                _ => continue,
            };
            let wire = Wire {
                origin: err.ee_origin,
                icmp_type: err.ee_type,
                code: err.ee_code,
                errno: err.ee_errno,
                from,
            };
            return classify(req, &wire, rtt).map(Some);
        }
        Ok(None)
    }

    struct Wire {
        origin: u8,
        icmp_type: u8,
        code: u8,
        errno: u32,
        from: Option<IpAddr>,
    }

    fn classify(req: &TraceRequest, w: &Wire, rtt: Duration) -> Result<Answer, ProtoError> {
        if w.origin == ORIGIN_LOCAL {
            let e = std::io::Error::from_raw_os_error(i32::try_from(w.errno).unwrap_or(0));
            return Err(ProtoError::unreachable(format!(
                "cannot send to {}: {e}",
                req.addr
            )));
        }
        let Some(from) = w.from else {
            return Ok(Answer::Silent);
        };
        let (time_exceeded, unreachable, port_unreachable) = match w.origin {
            ORIGIN_ICMP => (11, 3, 3),
            ORIGIN_ICMP6 => (3, 1, 4),
            _ => return Ok(Answer::Silent),
        };
        if w.icmp_type == time_exceeded {
            return Ok(Answer::Passed(from, rtt));
        }
        if w.icmp_type != unreachable {
            return Ok(Answer::Silent);
        }
        if w.code == port_unreachable {
            // The UDP method's expected end. Another host answering for the port (a firewall,
            // a NAT) is the end of what can be seen, not the target.
            return Ok(if from == req.addr {
                Answer::Reached(rtt)
            } else {
                Answer::Blocked(
                    from,
                    "answered for the port in the target's place".into(),
                    rtt,
                )
            });
        }
        let why = if w.origin == ORIGIN_ICMP {
            match w.code {
                0 => "network unreachable",
                1 => "host unreachable",
                2 => "protocol unreachable",
                9 | 10 | 13 => "administratively prohibited",
                _ => "destination unreachable",
            }
        } else {
            match w.code {
                0 => "no route",
                1 => "administratively prohibited",
                3 => "address unreachable",
                _ => "destination unreachable",
            }
        };
        Ok(Answer::Blocked(from, why.into(), rtt))
    }
}
