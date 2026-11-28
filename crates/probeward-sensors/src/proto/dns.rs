//! DNS queries over UDP with a TCP retry, written against RFC 1035 so the sensor can tell
//! NXDOMAIN, SERVFAIL, REFUSED and a silent server apart, which a system resolver call hides.

use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Ptr,
    Soa,
    Srv,
    Txt,
}

impl RecordType {
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Soa => 6,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Srv => 33,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Cname => "CNAME",
            RecordType::Mx => "MX",
            RecordType::Ns => "NS",
            RecordType::Ptr => "PTR",
            RecordType::Soa => "SOA",
            RecordType::Srv => "SRV",
            RecordType::Txt => "TXT",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsQuery {
    /// Fully qualified or relative name, without a trailing dot requirement.
    pub name: String,
    pub rtype: RecordType,
    pub server: SocketAddr,
    pub timeout: Duration,
}

/// The response code of a DNS answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    Other(u8),
}

impl Rcode {
    fn from_code(c: u8) -> Rcode {
        match c {
            0 => Rcode::NoError,
            1 => Rcode::FormErr,
            2 => Rcode::ServFail,
            3 => Rcode::NxDomain,
            4 => Rcode::NotImp,
            5 => Rcode::Refused,
            n => Rcode::Other(n),
        }
    }
    pub fn name(self) -> String {
        match self {
            Rcode::NoError => "NOERROR".into(),
            Rcode::FormErr => "FORMERR".into(),
            Rcode::ServFail => "SERVFAIL".into(),
            Rcode::NxDomain => "NXDOMAIN".into(),
            Rcode::NotImp => "NOTIMP".into(),
            Rcode::Refused => "REFUSED".into(),
            Rcode::Other(n) => format!("rcode {n}"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsRecord {
    /// `A`, `AAAA`, `MX` ... or `TYPE<n>` for one this client does not decode.
    pub rtype: String,
    pub ttl: u32,
    /// The record data in presentation form: an address, a name, `10 mail.example.org`, the
    /// text of a TXT record.
    pub data: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsAnswer {
    pub rcode: Rcode,
    pub records: Vec<DnsRecord>,
    pub elapsed: Duration,
}

#[async_trait]
pub trait DnsClient: Send + Sync {
    /// Ask one server one question.
    async fn query(&self, q: &DnsQuery) -> Result<DnsAnswer, ProtoError>;
    /// The resolvers this host is configured with, in order. Empty when there are none.
    fn system_resolvers(&self) -> Vec<SocketAddr>;
}

pub struct SystemDns;

#[async_trait]
impl DnsClient for SystemDns {
    async fn query(&self, q: &DnsQuery) -> Result<DnsAnswer, ProtoError> {
        let id = random_id();
        let packet = encode_query(id, &q.name, q.rtype)?;
        let started = Instant::now();
        let udp = tokio::time::timeout(q.timeout, udp_exchange(q.server, &packet)).await;
        let (reply, over_tcp) = match udp {
            Err(_) => return Err(no_answer(q)),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(r)) => {
                if truncated(&r) {
                    let left = q.timeout.saturating_sub(started.elapsed());
                    match tokio::time::timeout(left, tcp_exchange(q.server, &packet)).await {
                        Err(_) => return Err(no_answer(q)),
                        Ok(Err(e)) => return Err(e),
                        Ok(Ok(t)) => (t, true),
                    }
                } else {
                    (r, false)
                }
            }
        };
        let elapsed = started.elapsed();
        let mut answer = decode_response(&reply, id, &q.name, q.rtype)?;
        answer.elapsed = elapsed;
        let _ = over_tcp;
        Ok(answer)
    }

    fn system_resolvers(&self) -> Vec<SocketAddr> {
        std::fs::read_to_string("/etc/resolv.conf")
            .map(|t| parse_resolv_conf(&t))
            .unwrap_or_default()
    }
}

fn no_answer(q: &DnsQuery) -> ProtoError {
    ProtoError::timeout(format!(
        "{} did not answer within {} ms",
        q.server,
        q.timeout.as_millis()
    ))
}

/// The `nameserver` lines of a `resolv.conf`.
pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("nameserver")?;
            let addr = rest.trim().split('%').next()?;
            addr.parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        })
        .collect()
}

fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    (h.finish() & 0xffff) as u16
}

async fn udp_exchange(server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| io_error("DNS socket", &e))?;
    sock.connect(server)
        .await
        .map_err(|e| io_error(&format!("DNS server {server}"), &e))?;
    sock.send(packet)
        .await
        .map_err(|e| io_error(&format!("DNS server {server}"), &e))?;
    let mut buf = vec![0u8; 4096];
    let n = sock
        .recv(&mut buf)
        .await
        .map_err(|e| io_error(&format!("DNS server {server}"), &e))?;
    buf.truncate(n);
    Ok(buf)
}

async fn tcp_exchange(server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>, ProtoError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(server)
        .await
        .map_err(|e| io_error(&format!("DNS server {server} over TCP"), &e))?;
    let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(packet);
    s.write_all(&framed)
        .await
        .map_err(|e| io_error(&format!("DNS server {server} over TCP"), &e))?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len)
        .await
        .map_err(|e| io_error(&format!("DNS server {server} over TCP"), &e))?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf)
        .await
        .map_err(|e| io_error(&format!("DNS server {server} over TCP"), &e))?;
    Ok(buf)
}

fn truncated(reply: &[u8]) -> bool {
    reply.len() >= 4 && reply[2] & 0x02 != 0
}

/// Build a query with recursion desired.
pub fn encode_query(id: u16, name: &str, rtype: RecordType) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // standard query, RD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ProtoError::config(format!(
            "{name:?} is not a valid DNS name"
        )));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(ProtoError::config(format!(
                "{name:?} is not a valid DNS name"
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&rtype.code().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    Ok(out)
}

fn bad(what: &str) -> ProtoError {
    ProtoError::protocol(format!("malformed DNS response: {what}"))
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, ProtoError> {
    b.get(i..i + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or_else(|| bad("short packet"))
}

fn u32_at(b: &[u8], i: usize) -> Result<u32, ProtoError> {
    b.get(i..i + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| bad("short packet"))
}

/// Read a possibly compressed name starting at `pos`. Returns the name and the position of
/// the first byte after it in the original stream.
fn read_name(b: &[u8], pos: usize) -> Result<(String, usize), ProtoError> {
    let mut labels: Vec<String> = Vec::new();
    let mut i = pos;
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *b.get(i).ok_or_else(|| bad("name runs past the packet"))?;
        match len {
            0 => {
                i += 1;
                break;
            }
            l if l & 0xc0 == 0xc0 => {
                let low = *b.get(i + 1).ok_or_else(|| bad("short pointer"))?;
                if end.is_none() {
                    end = Some(i + 2);
                }
                i = (usize::from(l & 0x3f) << 8) | usize::from(low);
                jumps += 1;
                if jumps > 32 {
                    return Err(bad("compression loop"));
                }
            }
            l if l & 0xc0 != 0 => return Err(bad("unsupported label type")),
            l => {
                let l = usize::from(l);
                let label = b
                    .get(i + 1..i + 1 + l)
                    .ok_or_else(|| bad("label runs past the packet"))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                i += 1 + l;
            }
        }
    }
    let name = if labels.is_empty() {
        ".".to_owned()
    } else {
        labels.join(".")
    };
    Ok((name, end.unwrap_or(i)))
}

fn type_name(code: u16) -> String {
    [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Ns,
        RecordType::Ptr,
        RecordType::Soa,
        RecordType::Srv,
        RecordType::Txt,
    ]
    .iter()
    .find(|t| t.code() == code)
    .map_or_else(|| format!("TYPE{code}"), |t| t.name().to_owned())
}

fn rdata_text(b: &[u8], code: u16, start: usize, len: usize) -> Result<String, ProtoError> {
    let data = b
        .get(start..start + len)
        .ok_or_else(|| bad("record data runs past the packet"))?;
    Ok(match code {
        1 if len == 4 => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        28 if len == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(data);
            Ipv6Addr::from(o).to_string()
        }
        2 | 5 | 12 => read_name(b, start)?.0,
        15 => format!("{} {}", u16_at(b, start)?, read_name(b, start + 2)?.0),
        33 => format!(
            "{} {} {} {}",
            u16_at(b, start)?,
            u16_at(b, start + 2)?,
            u16_at(b, start + 4)?,
            read_name(b, start + 6)?.0
        ),
        6 => {
            let (mname, p) = read_name(b, start)?;
            let (rname, p) = read_name(b, p)?;
            format!(
                "{mname} {rname} {} {} {} {} {}",
                u32_at(b, p)?,
                u32_at(b, p + 4)?,
                u32_at(b, p + 8)?,
                u32_at(b, p + 12)?,
                u32_at(b, p + 16)?
            )
        }
        16 => {
            let mut text = String::new();
            let mut i = 0;
            while i < data.len() {
                let l = usize::from(data[i]);
                let part = data
                    .get(i + 1..i + 1 + l)
                    .ok_or_else(|| bad("TXT string runs past its record"))?;
                text.push_str(&String::from_utf8_lossy(part));
                i += 1 + l;
            }
            text
        }
        _ => data.iter().map(|x| format!("{x:02x}")).collect(),
    })
}

/// Check and decode a response to the query with this `id`, name and type.
pub fn decode_response(
    b: &[u8],
    id: u16,
    name: &str,
    rtype: RecordType,
) -> Result<DnsAnswer, ProtoError> {
    if b.len() < 12 {
        return Err(bad("shorter than a header"));
    }
    if u16_at(b, 0)? != id {
        return Err(bad("the answer is for a different query"));
    }
    if b[2] & 0x80 == 0 {
        return Err(bad("not a response"));
    }
    let rcode = Rcode::from_code(b[3] & 0x0f);
    let (qd, an) = (usize::from(u16_at(b, 4)?), usize::from(u16_at(b, 6)?));
    let mut pos = 12;
    for _ in 0..qd {
        let (qname, p) = read_name(b, pos)?;
        if !qname.eq_ignore_ascii_case(name.trim_end_matches('.')) {
            return Err(bad("the question was altered"));
        }
        pos = p + 4;
    }
    let mut records = Vec::new();
    for _ in 0..an {
        let (_, p) = read_name(b, pos)?;
        let code = u16_at(b, p)?;
        let ttl = u32_at(b, p + 4)?;
        let rdlen = usize::from(u16_at(b, p + 8)?);
        let data = rdata_text(b, code, p + 10, rdlen)?;
        pos = p + 10 + rdlen;
        records.push(DnsRecord {
            rtype: type_name(code),
            ttl,
            data,
        });
    }
    // A CNAME chain comes back with the final records; keep the ones of the asked type, or the
    // CNAMEs themselves when the asked type is CNAME.
    let want = rtype.name();
    let records = records.into_iter().filter(|r| r.rtype == want).collect();
    Ok(DnsAnswer {
        rcode,
        records,
        elapsed: Duration::ZERO,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response built by hand: `example.org A 192.0.2.7`, the answer name compressed.
    fn a_response(id: u16, rcode: u8, with_answer: bool) -> Vec<u8> {
        let mut q = encode_query(id, "example.org", RecordType::A).unwrap();
        q[2] = 0x81;
        q[3] = 0x80 | rcode;
        if with_answer {
            q[7] = 1;
            q.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 192, 0, 2, 7]);
        }
        q
    }

    #[test]
    fn decodes_an_a_record_with_a_compressed_name() {
        let r = decode_response(&a_response(7, 0, true), 7, "example.org", RecordType::A).unwrap();
        assert_eq!(r.rcode, Rcode::NoError);
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].data, "192.0.2.7");
        assert_eq!(r.records[0].ttl, 300);
    }

    #[test]
    fn response_codes_are_told_apart() {
        for (code, want) in [
            (3, Rcode::NxDomain),
            (2, Rcode::ServFail),
            (5, Rcode::Refused),
        ] {
            let r = decode_response(&a_response(1, code, false), 1, "example.org", RecordType::A)
                .unwrap();
            assert_eq!(r.rcode, want);
            assert!(r.records.is_empty());
        }
    }

    #[test]
    fn a_wrong_id_or_a_garbled_packet_is_a_protocol_error() {
        assert!(decode_response(&a_response(1, 0, true), 2, "example.org", RecordType::A).is_err());
        assert!(decode_response(&[1, 2, 3], 1, "example.org", RecordType::A).is_err());
        let mut cut = a_response(1, 0, true);
        cut.truncate(cut.len() - 3);
        assert!(decode_response(&cut, 1, "example.org", RecordType::A).is_err());
    }

    #[test]
    fn a_compression_loop_is_refused() {
        let mut p = a_response(1, 0, true);
        // Point the answer name at itself.
        let at = p.len() - 16;
        p[at] = 0xc0;
        p[at + 1] = at as u8;
        assert!(decode_response(&p, 1, "example.org", RecordType::A).is_err());
    }

    #[test]
    fn invalid_names_are_refused() {
        for bad in ["", "a..b", &"a".repeat(64), "ü.example"] {
            assert!(encode_query(1, bad, RecordType::A).is_err(), "{bad}");
        }
        assert!(encode_query(1, "example.org.", RecordType::Mx).is_ok());
    }

    #[test]
    fn resolv_conf_nameservers() {
        let t = "# comment\nsearch lan\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver bogus\n";
        let r = parse_resolv_conf(t);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].to_string(), "192.0.2.53:53");
    }
}
