//! SNTP (RFC 4330) client: one request in client mode, and the arithmetic that turns the four
//! timestamps into an offset and a round-trip delay. The probe's own clock is the reference, which
//! is the point: the sensor says how far a server is from the machine that asks.

use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Seconds between 1900-01-01 (the NTP epoch) and 1970-01-01.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
const PACKET_LEN: usize = 48;

/// An NTP timestamp: 32 bits of seconds since 1900 and 32 bits of fraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpTime(pub u64);

impl NtpTime {
    pub fn from_system(t: SystemTime) -> NtpTime {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        let secs = d.as_secs().wrapping_add(NTP_UNIX_OFFSET) & 0xffff_ffff;
        let frac = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
        NtpTime((secs << 32) | frac)
    }

    /// `self - other` in seconds, positive when `self` is later.
    pub fn minus(self, other: NtpTime) -> f64 {
        (i128::from(self.0) - i128::from(other.0)) as f64 / 4_294_967_296.0
    }

    fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// What a server answered, with the arithmetic done.
#[derive(Clone, Debug, PartialEq)]
pub struct NtpReply {
    /// Leap indicator: 0 none, 1 a second will be added at the end of the day, 2 a second will be
    /// removed, 3 the server's clock is not synchronised.
    pub leap: u8,
    pub version: u8,
    /// 1 is a primary server, 2 to 15 count the hops to one, 16 is unsynchronised.
    pub stratum: u8,
    /// How far the server's clock is ahead of the probe's, in seconds. Negative when it is behind.
    pub offset_s: f64,
    /// Network round trip, not counting the time the server held the request, in seconds.
    pub delay_s: f64,
    pub root_dispersion_s: f64,
    /// For a primary server the source's four letters (`GPS`, `PPS`), otherwise the address of
    /// its own source when that is IPv4.
    pub reference: String,
}

#[derive(Clone, Copy, Debug)]
pub struct NtpQuery {
    pub server: SocketAddr,
    pub timeout: Duration,
}

#[async_trait]
pub trait NtpClient: Send + Sync {
    async fn query(&self, q: &NtpQuery) -> Result<NtpReply, ProtoError>;
}

pub struct SystemNtp;

/// The request: client mode, version 4, our transmit time in the last field so that the reply
/// can be matched to it.
pub(crate) fn build_request(t1: NtpTime) -> [u8; PACKET_LEN] {
    let mut p = [0u8; PACKET_LEN];
    p[0] = (4 << 3) | 3;
    p[40..48].copy_from_slice(&t1.0.to_be_bytes());
    p
}

fn ts(p: &[u8], at: usize) -> NtpTime {
    let mut b = [0u8; 8];
    b.copy_from_slice(&p[at..at + 8]);
    NtpTime(u64::from_be_bytes(b))
}

fn fixed_16_16(p: &[u8], at: usize) -> f64 {
    f64::from(u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])) / 65_536.0
}

/// Read a reply to the request sent at `t1` and received at `t4`.
pub(crate) fn parse_reply(p: &[u8], t1: NtpTime, t4: NtpTime) -> Result<NtpReply, ProtoError> {
    if p.len() < PACKET_LEN {
        return Err(ProtoError::protocol(format!(
            "the NTP answer is {} bytes; a packet is at least {PACKET_LEN}",
            p.len()
        )));
    }
    let leap = p[0] >> 6;
    let version = (p[0] >> 3) & 7;
    let mode = p[0] & 7;
    let stratum = p[1];
    if mode != 4 {
        return Err(ProtoError::protocol(format!(
            "the answer is NTP mode {mode}, not a server reply (mode 4)"
        )));
    }
    if !(1..=4).contains(&version) {
        return Err(ProtoError::protocol(format!(
            "the answer claims NTP version {version}"
        )));
    }
    let id = &p[12..16];
    if stratum == 0 {
        // Kiss-of-death: the reference identifier is a code, not an address.
        let code: String = id
            .iter()
            .filter(|b| b.is_ascii_graphic())
            .map(|b| char::from(*b))
            .collect();
        return Err(ProtoError::protocol(format!(
            "the server refused to answer with the kiss-of-death code {code:?} \
             (RATE means too many requests, DENY or RSTR that this host is not allowed)"
        )));
    }
    if ts(p, 24) != t1 {
        return Err(ProtoError::protocol(
            "the answer does not echo the request's timestamp; it is not a reply to this request",
        ));
    }
    let (t2, t3) = (ts(p, 32), ts(p, 40));
    if t3.is_zero() {
        return Err(ProtoError::protocol(
            "the server's answer carries no transmit time; its clock has never been set",
        ));
    }
    let offset_s = (t2.minus(t1) + t3.minus(t4)) / 2.0;
    let delay_s = t4.minus(t1) - t3.minus(t2);
    let reference = if stratum == 1 {
        String::from_utf8_lossy(id)
            .trim_end_matches('\0')
            .chars()
            .filter(|c| c.is_ascii_graphic())
            .collect()
    } else {
        format!("{}.{}.{}.{}", id[0], id[1], id[2], id[3])
    };
    Ok(NtpReply {
        leap,
        version,
        stratum,
        offset_s,
        delay_s,
        root_dispersion_s: fixed_16_16(p, 8),
        reference,
    })
}

#[async_trait]
impl NtpClient for SystemNtp {
    async fn query(&self, q: &NtpQuery) -> Result<NtpReply, ProtoError> {
        let bind = if q.server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|e| io_error("open a UDP socket", &e))?;
        // A connected socket drops datagrams from anyone else, and reports an ICMP refusal.
        sock.connect(q.server)
            .await
            .map_err(|e| io_error(&format!("connect to {}", q.server), &e))?;
        let t1 = NtpTime::from_system(SystemTime::now());
        let started = Instant::now();
        sock.send(&build_request(t1))
            .await
            .map_err(|e| io_error(&format!("send to {}", q.server), &e))?;
        let mut buf = [0u8; 512];
        // Datagrams that are not an answer to this request are ignored until the time is up.
        loop {
            let left = q.timeout.saturating_sub(started.elapsed());
            let n = match tokio::time::timeout(left, sock.recv(&mut buf)).await {
                Err(_) => {
                    return Err(ProtoError::timeout(format!(
                        "{} did not answer within {} ms",
                        q.server,
                        q.timeout.as_millis()
                    )));
                }
                Ok(Err(e)) => return Err(io_error(&format!("receive from {}", q.server), &e)),
                Ok(Ok(n)) => n,
            };
            let t4 = NtpTime::from_system(SystemTime::now());
            // A stray or late datagram does not echo our timestamp: keep waiting for the real one.
            if buf[..n].get(24..32) != Some(&t1.0.to_be_bytes()[..]) {
                continue;
            }
            return parse_reply(&buf[..n], t1, t4);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: f64) -> NtpTime {
        let whole = secs.trunc() as u64;
        let frac = ((secs - secs.trunc()) * 4_294_967_296.0) as u64;
        NtpTime((whole << 32) | frac)
    }

    /// A reply from a server at `stratum`, answering a request sent at `t1`, that received it at
    /// `t2` and replied at `t3`.
    fn reply(t1: NtpTime, t2: NtpTime, t3: NtpTime, stratum: u8, leap: u8) -> Vec<u8> {
        let mut p = vec![0u8; PACKET_LEN];
        p[0] = (leap << 6) | (4 << 3) | 4;
        p[1] = stratum;
        p[8..12].copy_from_slice(&(0x0000_0800u32).to_be_bytes());
        p[12..16].copy_from_slice(&[192, 0, 2, 1]);
        p[24..32].copy_from_slice(&t1.0.to_be_bytes());
        p[32..40].copy_from_slice(&t2.0.to_be_bytes());
        p[40..48].copy_from_slice(&t3.0.to_be_bytes());
        p
    }

    #[test]
    fn offset_and_delay_follow_the_four_timestamps() {
        // The server's clock is 2 s ahead; 10 ms each way, 1 ms held in the server.
        let base = 3_900_000_000.0;
        let (t1, t4) = (t(base), t(base + 0.021));
        let (t2, t3) = (t(base + 2.010), t(base + 2.011));
        let r = parse_reply(&reply(t1, t2, t3, 2, 0), t1, t4).unwrap();
        assert!((r.offset_s - 2.0).abs() < 1e-6, "{}", r.offset_s);
        assert!((r.delay_s - 0.020).abs() < 1e-6, "{}", r.delay_s);
        assert_eq!(r.stratum, 2);
        assert_eq!(r.reference, "192.0.2.1");
        assert!((r.root_dispersion_s - 0.03125).abs() < 1e-9);
    }

    #[test]
    fn a_server_behind_the_probe_has_a_negative_offset() {
        let base = 3_900_000_000.0;
        let (t1, t4) = (t(base), t(base + 0.004));
        let (t2, t3) = (t(base - 0.498), t(base - 0.498));
        let r = parse_reply(&reply(t1, t2, t3, 3, 0), t1, t4).unwrap();
        assert!((r.offset_s + 0.5).abs() < 1e-6, "{}", r.offset_s);
    }

    #[test]
    fn the_leap_indicator_and_a_primary_reference_are_read() {
        let base = 3_900_000_000.0;
        let (t1, t4) = (t(base), t(base + 0.002));
        let mut p = reply(t1, t(base + 0.001), t(base + 0.001), 1, 3);
        p[12..16].copy_from_slice(b"GPS\0");
        let r = parse_reply(&p, t1, t4).unwrap();
        assert_eq!((r.leap, r.stratum, r.reference.as_str()), (3, 1, "GPS"));
    }

    #[test]
    fn kiss_of_death_and_foreign_packets_are_refused() {
        let base = 3_900_000_000.0;
        let (t1, t4) = (t(base), t(base + 0.002));
        let mut kod = reply(t1, t1, t1, 0, 3);
        kod[12..16].copy_from_slice(b"RATE");
        let e = parse_reply(&kod, t1, t4).unwrap_err();
        assert!(e.message.contains("RATE"), "{e}");

        let other = reply(t(base + 5.0), t1, t1, 2, 0);
        let e = parse_reply(&other, t1, t4).unwrap_err();
        assert!(e.message.contains("does not echo"), "{e}");

        let mut client_mode = reply(t1, t1, t1, 2, 0);
        client_mode[0] = (4 << 3) | 3;
        assert!(parse_reply(&client_mode, t1, t4).is_err());
        assert!(parse_reply(&[0u8; 20], t1, t4).is_err());

        let mut unset = reply(t1, t1, NtpTime(0), 2, 0);
        unset[40..48].fill(0);
        assert!(
            parse_reply(&unset, t1, t4)
                .unwrap_err()
                .message
                .contains("transmit")
        );
    }

    #[test]
    fn the_request_is_client_mode_version_four() {
        let t1 = t(3_900_000_000.25);
        let p = build_request(t1);
        assert_eq!(p[0], 0x23);
        assert_eq!(&p[40..48], &t1.0.to_be_bytes());
        assert!(p[..40].iter().skip(1).all(|b| *b == 0));
    }

    #[test]
    fn system_time_converts_to_the_ntp_epoch() {
        let unix_zero = NtpTime::from_system(UNIX_EPOCH);
        assert_eq!(unix_zero.0 >> 32, NTP_UNIX_OFFSET);
        let half = NtpTime::from_system(UNIX_EPOCH + Duration::from_millis(500));
        assert!((half.minus(unix_zero) - 0.5).abs() < 1e-9);
    }

    /// A server on the loopback that answers one request with the given clock error and
    /// stratum, and then goes quiet.
    async fn loopback(
        skew: f64,
        stratum: u8,
        stray_first: bool,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = sock.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if n < PACKET_LEN {
                return;
            }
            let mut t1 = [0u8; 8];
            t1.copy_from_slice(&buf[40..48]);
            let now = SystemTime::now() + Duration::from_secs_f64(skew.max(0.0));
            let theirs = NtpTime::from_system(now);
            let mut p = vec![0u8; PACKET_LEN];
            p[0] = (4 << 3) | 4;
            p[1] = stratum;
            p[12..16].copy_from_slice(&[10, 0, 0, 1]);
            p[24..32].copy_from_slice(&t1);
            p[32..40].copy_from_slice(&theirs.0.to_be_bytes());
            p[40..48].copy_from_slice(&theirs.0.to_be_bytes());
            if stray_first {
                // A datagram that does not echo the request is ignored by the client.
                let mut stray = p.clone();
                stray[24..32].copy_from_slice(&[9u8; 8]);
                let _ = sock.send_to(&stray, from).await;
            }
            let _ = sock.send_to(&p, from).await;
        });
        (addr, task)
    }

    #[tokio::test]
    async fn a_real_exchange_over_the_loopback_measures_the_skew() {
        let (server, task) = loopback(2.0, 2, false).await;
        let r = SystemNtp
            .query(&NtpQuery {
                server,
                timeout: Duration::from_secs(2),
            })
            .await
            .expect("answered");
        assert!((r.offset_s - 2.0).abs() < 0.2, "{}", r.offset_s);
        assert!(r.delay_s >= 0.0 && r.delay_s < 0.2, "{}", r.delay_s);
        assert_eq!((r.stratum, r.leap), (2, 0));
        task.await.expect("server");
    }

    #[tokio::test]
    async fn a_datagram_that_is_not_our_answer_is_ignored() {
        let (server, task) = loopback(0.0, 3, true).await;
        let r = SystemNtp
            .query(&NtpQuery {
                server,
                timeout: Duration::from_secs(2),
            })
            .await
            .expect("answered");
        assert_eq!(r.stratum, 3);
        task.await.expect("server");
    }

    #[tokio::test]
    async fn silence_is_a_timeout() {
        let quiet = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let e = SystemNtp
            .query(&NtpQuery {
                server: quiet.local_addr().expect("addr"),
                timeout: Duration::from_millis(200),
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Timeout);
    }
}
