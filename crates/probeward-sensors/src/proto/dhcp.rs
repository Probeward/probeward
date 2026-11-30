//! DHCP discovery (RFC 2131): broadcast a DISCOVER and read the OFFERs that come back.
//!
//! This client never sends a REQUEST. A server that has made an offer holds the address for a short
//! while and then takes it back, so a poll leaves no lease behind; sending a REQUEST would turn
//! every poll into a lease. The client port 68 has to be bound to hear the answers, which needs
//! the privilege described in the sensor's page; the failure says so.

use crate::error::{ProtoError, io_error};
use crate::proto::winrm::random_bytes;
use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;
const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
/// After the first offer, how long to listen for more, so that a second server answering the
/// same network (a rogue one, or a forgotten one) is noticed.
const GRACE: Duration = Duration::from_millis(300);

#[derive(Clone, Debug)]
pub struct DhcpDiscover {
    /// Send and listen on this network interface only (Linux). Without it the system chooses.
    pub interface: Option<String>,
    /// Option 60. Some servers answer only clients that present one.
    pub vendor_class: Option<String>,
    /// The hardware address to present. Kept the same from poll to poll, so a server that
    /// reserves the offered address for a while reserves one address and not one per poll.
    pub mac: [u8; 6],
    /// An offer from this server is waited for to the end of `timeout`; without it the first
    /// offer, and a short grace period for others, is enough.
    pub expected_server: Option<Ipv4Addr>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpOffer {
    /// The server identifier (option 54), or the sender's address when the offer has none.
    pub server: Ipv4Addr,
    /// The address the offer is for.
    pub address: Ipv4Addr,
    pub lease_secs: Option<u32>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    /// From the DISCOVER to this offer.
    pub elapsed: Duration,
}

#[async_trait]
pub trait DhcpClient: Send + Sync {
    /// Every offer heard, in the order they arrived; empty when none came in time.
    async fn discover(&self, d: &DhcpDiscover) -> Result<Vec<DhcpOffer>, ProtoError>;
}

pub struct SystemDhcp;

/// The DISCOVER, with the broadcast flag set so that servers answer to the broadcast address,
/// which a client without an address can hear.
pub(crate) fn build_discover(d: &DhcpDiscover, xid: u32) -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    p[28..34].copy_from_slice(&d.mac);
    p.extend_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    p.extend_from_slice(&[61, 7, 1]);
    p.extend_from_slice(&d.mac);
    // Ask for what a client would: mask, router, DNS, domain, lease time, server identifier.
    p.extend_from_slice(&[55, 6, 1, 3, 6, 15, 51, 54]);
    if let Some(v) = &d.vendor_class {
        let bytes = v.as_bytes();
        // Validated to fit; the clamp keeps the length byte honest whatever the caller did.
        let bytes = &bytes[..bytes.len().min(255)];
        p.push(60);
        p.push(u8::try_from(bytes.len()).unwrap_or(255));
        p.extend_from_slice(bytes);
    }
    p.push(255);
    // Some relay agents and old servers drop anything shorter than a BOOTP packet.
    if p.len() < 300 {
        p.resize(300, 0);
    }
    p
}

fn ip(b: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(b).ok().map(Ipv4Addr::from)
}

/// Read a datagram as an offer to the DISCOVER with this `xid` and `mac`; `None` when it is
/// anything else (another client's exchange, an ACK, a NAK, noise).
pub(crate) fn parse_offer(
    p: &[u8],
    xid: u32,
    mac: &[u8; 6],
    from: Ipv4Addr,
    elapsed: Duration,
) -> Option<DhcpOffer> {
    if p.len() < 241 || p[0] != 2 || p[4..8] != xid.to_be_bytes() || p[28..34] != mac[..] {
        return None;
    }
    if p[236..240] != MAGIC {
        return None;
    }
    let (mut kind, mut server, mut lease, mut mask, mut router) = (None, None, None, None, None);
    let mut i = 240;
    while i < p.len() {
        match p[i] {
            0 => {
                i += 1;
                continue;
            }
            255 => break,
            code => {
                let len = usize::from(*p.get(i + 1)?);
                let v = p.get(i + 2..i + 2 + len)?;
                match code {
                    53 => kind = v.first().copied(),
                    54 => server = ip(v),
                    51 => lease = <[u8; 4]>::try_from(v).ok().map(u32::from_be_bytes),
                    1 => mask = ip(v),
                    3 => router = v.get(..4).and_then(ip),
                    _ => {}
                }
                i += 2 + len;
            }
        }
    }
    if kind != Some(2) {
        return None;
    }
    Some(DhcpOffer {
        server: server.unwrap_or(from),
        address: ip(&p[16..20])?,
        lease_secs: lease,
        subnet_mask: mask,
        router,
        elapsed,
    })
}

fn bind_failure(e: &std::io::Error) -> ProtoError {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::PermissionDenied => ProtoError::config(format!(
            "cannot bind UDP port {CLIENT_PORT}, which a DHCP client must listen on: permission \
             denied. Port {CLIENT_PORT} is privileged: give the probe the CAP_NET_BIND_SERVICE \
             capability (systemd: AmbientCapabilities=CAP_NET_BIND_SERVICE) or run it as root"
        )),
        K::AddrInUse => ProtoError::config(format!(
            "cannot bind UDP port {CLIENT_PORT}: another program on this host holds it and does \
             not share it, probably a DHCP client; stop that program or run the probe elsewhere"
        )),
        _ => ProtoError::config(format!("cannot bind UDP port {CLIENT_PORT}: {e}")),
    }
}

fn open_socket(d: &DhcpDiscover) -> Result<tokio::net::UdpSocket, ProtoError> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| io_error("open a UDP socket", &e))?;
    // Several programs may listen on 68 at once: a DHCP client on this host, and this sensor.
    s.set_reuse_address(true)
        .map_err(|e| io_error("set SO_REUSEADDR", &e))?;
    s.set_broadcast(true)
        .map_err(|e| io_error("allow broadcast", &e))?;
    if let Some(name) = &d.interface {
        #[cfg(target_os = "linux")]
        s.bind_device(Some(name.as_bytes())).map_err(|e| {
            ProtoError::config(format!("cannot use the network interface {name:?}: {e}"))
        })?;
        #[cfg(not(target_os = "linux"))]
        return Err(ProtoError::config(format!(
            "the sensor cannot be tied to the interface {name:?} on this system; leave `interface` \
             out"
        )));
    }
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT)).into())
        .map_err(|e| bind_failure(&e))?;
    s.set_nonblocking(true)
        .map_err(|e| io_error("make the socket non-blocking", &e))?;
    tokio::net::UdpSocket::from_std(s.into()).map_err(|e| io_error("register the socket", &e))
}

#[async_trait]
impl DhcpClient for SystemDhcp {
    async fn discover(&self, d: &DhcpDiscover) -> Result<Vec<DhcpOffer>, ProtoError> {
        let sock = open_socket(d)?;
        let xid = u32::from_be_bytes(random_bytes::<4>()?);
        let packet = build_discover(d, xid);
        let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, SERVER_PORT));
        let started = Instant::now();
        sock.send_to(&packet, target).await.map_err(|e| {
            io_error(
                "broadcast a DHCP DISCOVER (is there a network route or an interface up?)",
                &e,
            )
        })?;
        let mut offers: Vec<DhcpOffer> = Vec::new();
        let mut deadline = d.timeout;
        let mut buf = vec![0u8; 2048];
        loop {
            let left = deadline.saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            let (n, from) = match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
                Err(_) => break,
                Ok(Err(e)) => return Err(io_error("receive DHCP offers", &e)),
                Ok(Ok(x)) => x,
            };
            let SocketAddr::V4(from) = from else { continue };
            let Some(offer) = parse_offer(&buf[..n], xid, &d.mac, *from.ip(), started.elapsed())
            else {
                continue;
            };
            offers.push(offer);
            let wanted = d
                .expected_server
                .is_none_or(|s| offers.iter().any(|o| o.server == s));
            if wanted {
                // Enough to answer; what is left only looks for company.
                deadline = deadline.min(started.elapsed() + GRACE);
            }
        }
        Ok(offers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x02, 0x50, 0x57, 1, 2, 3];

    fn discover(vendor: Option<&str>) -> DhcpDiscover {
        DhcpDiscover {
            interface: None,
            vendor_class: vendor.map(str::to_owned),
            mac: MAC,
            expected_server: None,
            timeout: Duration::from_secs(1),
        }
    }

    /// An offer, as a server builds it.
    fn offer(xid: u32, yiaddr: [u8; 4], options: &[&[u8]]) -> Vec<u8> {
        let mut p = vec![0u8; 236];
        p[0] = 2;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&yiaddr);
        p[28..34].copy_from_slice(&MAC);
        p.extend_from_slice(&MAGIC);
        for o in options {
            p.extend_from_slice(o);
        }
        p.push(255);
        p
    }

    #[test]
    fn the_discover_is_a_broadcast_discover_and_never_a_request() {
        let p = build_discover(&discover(Some("probeward-test")), 0xdead_beef);
        assert_eq!(p[0], 1);
        assert_eq!(&p[4..8], &0xdead_beefu32.to_be_bytes());
        assert_eq!(&p[10..12], &[0x80, 0]);
        assert_eq!(&p[28..34], &MAC);
        assert_eq!(&p[236..240], &MAGIC);
        // Message type 1 is DISCOVER; no option 53 with value 3 (REQUEST) is anywhere.
        assert_eq!(&p[240..243], &[53, 1, 1]);
        assert!(!p[240..].windows(3).any(|w| w == [53, 1, 3]));
        assert!(
            p.windows(16)
                .any(|w| w[0] == 60 && w[1] == 14 && &w[2..] == b"probeward-test")
        );
        assert!(p.len() >= 300);
        // Without a vendor class there is no option 60.
        let plain = build_discover(&discover(None), 1);
        assert!(!plain[240..].windows(2).any(|w| w == [60, 14]));
    }

    #[test]
    fn an_offer_is_read_with_its_server_address_and_lease() {
        let p = offer(
            7,
            [192, 0, 2, 77],
            &[
                &[53, 1, 2],
                &[54, 4, 192, 0, 2, 1],
                &[51, 4, 0, 0, 0x0e, 0x10],
                &[1, 4, 255, 255, 255, 0],
                &[3, 4, 192, 0, 2, 254],
            ],
        );
        let o = parse_offer(
            &p,
            7,
            &MAC,
            Ipv4Addr::new(192, 0, 2, 9),
            Duration::from_millis(12),
        )
        .expect("an offer");
        assert_eq!(o.server, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(o.address, Ipv4Addr::new(192, 0, 2, 77));
        assert_eq!(o.lease_secs, Some(3600));
        assert_eq!(o.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(o.router, Some(Ipv4Addr::new(192, 0, 2, 254)));
        assert_eq!(o.elapsed, Duration::from_millis(12));
    }

    #[test]
    fn without_a_server_identifier_the_sender_stands_in() {
        let p = offer(7, [192, 0, 2, 77], &[&[53, 1, 2]]);
        let o = parse_offer(&p, 7, &MAC, Ipv4Addr::new(192, 0, 2, 9), Duration::ZERO)
            .expect("an offer");
        assert_eq!(o.server, Ipv4Addr::new(192, 0, 2, 9));
    }

    #[test]
    fn other_exchanges_and_other_messages_are_ignored() {
        let good = offer(7, [192, 0, 2, 77], &[&[53, 1, 2]]);
        let from = Ipv4Addr::new(192, 0, 2, 9);
        let t = Duration::ZERO;
        // Another transaction.
        assert!(parse_offer(&good, 8, &MAC, from, t).is_none());
        // Another client's hardware address.
        assert!(parse_offer(&good, 7, &[1, 2, 3, 4, 5, 6], from, t).is_none());
        // An ACK (5) and a NAK (6) are not offers.
        for kind in [5u8, 6] {
            let p = offer(7, [192, 0, 2, 77], &[&[53, 1, kind]]);
            assert!(parse_offer(&p, 7, &MAC, from, t).is_none());
        }
        // A request from a client (op 1), a short datagram and a damaged option list.
        let mut op1 = good.clone();
        op1[0] = 1;
        assert!(parse_offer(&op1, 7, &MAC, from, t).is_none());
        assert!(parse_offer(&good[..100], 7, &MAC, from, t).is_none());
        let mut cut = offer(7, [192, 0, 2, 77], &[]);
        cut.truncate(240);
        cut.extend_from_slice(&[53, 9, 2]);
        assert!(parse_offer(&cut, 7, &MAC, from, t).is_none());
        let mut cookie = good.clone();
        cookie[236] = 0;
        assert!(parse_offer(&cookie, 7, &MAC, from, t).is_none());
    }

    #[test]
    fn a_bind_failure_names_the_privilege() {
        let e = bind_failure(&std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(
            e.message.contains("CAP_NET_BIND_SERVICE") && e.message.contains("port 68"),
            "{e}"
        );
        let e = bind_failure(&std::io::Error::from(std::io::ErrorKind::AddrInUse));
        assert!(e.message.contains("another program"), "{e}");
    }
}
