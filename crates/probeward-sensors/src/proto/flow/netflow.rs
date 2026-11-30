//! NetFlow v5, NetFlow v9 and IPFIX (RFC 7011) decoders, written from the specifications.
//!
//! One [`NetflowDecoder`] belongs to one exporter and holds its template cache. A datagram is
//! decoded whole or not at all: every length is checked against the bytes that are there before
//! it is used, nothing is allocated from a number in the datagram (templates and records are
//! bounded by fixed limits), and a datagram that breaks a rule is an error and changes nothing
//! except templates it announced before the break.
//!
//! Only what the aggregator needs is read: addresses, protocol, ports, byte and packet counts,
//! the interfaces and the sampling interval. Every other field is skipped by its length, which
//! is how a template with fields this code has never heard of still works.

use super::{
    DecodeError, Decoded, FlowRecord, MAX_RECORDS_PER_DATAGRAM, Reader, Sequence, ipv4, ipv6,
    sampling_of, uint,
};
use chrono::TimeDelta;
use probeward_model::Timestamp;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Fields one template may have.
pub const MAX_TEMPLATE_FIELDS: usize = 256;
/// Templates one exporter may have, over all its observation domains.
pub const MAX_TEMPLATES: usize = 64;
/// Observation domains (v9 source ids) one exporter may use.
pub const MAX_DOMAINS: usize = 8;

// Field numbers shared by NetFlow v9 and IPFIX (the IPFIX information elements 1 to 127 are the
// v9 field types).
const IN_BYTES: u16 = 1;
const IN_PKTS: u16 = 2;
const PROTOCOL: u16 = 4;
const SRC_PORT: u16 = 7;
const SRC_V4: u16 = 8;
const INPUT_IF: u16 = 10;
const DST_PORT: u16 = 11;
const DST_V4: u16 = 12;
const OUTPUT_IF: u16 = 14;
const SRC_V6: u16 = 27;
const DST_V6: u16 = 28;
const SAMPLING_INTERVAL: u16 = 34;
const OUT_BYTES: u16 = 23;
const OUT_PKTS: u16 = 24;
const SAMPLER_RANDOM_INTERVAL: u16 = 50;
const OCTET_TOTAL: u16 = 85;
const PACKET_TOTAL: u16 = 86;
const INGRESS_PHYSICAL: u16 = 252;
const EGRESS_PHYSICAL: u16 = 253;
const SAMPLING_PACKET_INTERVAL: u16 = 305;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Field {
    id: u16,
    /// `0xFFFF` is a variable length (IPFIX).
    len: u16,
    /// An enterprise-specific element: its number means nothing here and it is skipped.
    enterprise: bool,
}

#[derive(Clone, PartialEq, Debug)]
struct Template {
    fields: Vec<Field>,
    /// The fewest bytes one record can take, so a data set is never read in a loop that does
    /// not advance.
    min_len: usize,
    /// An options template: its records describe the exporter and are not flows.
    options: bool,
    seen: Timestamp,
}

/// The decoder of one exporter: its templates and the sampling interval it announced.
#[derive(Debug)]
pub struct NetflowDecoder {
    templates: HashMap<(u32, u16), Template>,
    ttl: TimeDelta,
    sampling: Option<u32>,
}

impl NetflowDecoder {
    pub fn new(template_ttl: TimeDelta) -> Self {
        NetflowDecoder {
            templates: HashMap::new(),
            ttl: template_ttl,
            sampling: None,
        }
    }

    /// Templates held right now, for tests and diagnostics.
    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    pub fn decode(&mut self, data: &[u8], now: Timestamp) -> Result<Decoded, DecodeError> {
        let mut r = Reader::new(data);
        match r.u16().ok_or(DecodeError::Truncated)? {
            5 => self.decode_v5(r),
            9 => self.decode_v9(r, now),
            10 => self.decode_ipfix(r, now),
            _ => Err(DecodeError::Version),
        }
    }

    fn decode_v5(&mut self, mut r: Reader<'_>) -> Result<Decoded, DecodeError> {
        // Header after the version: count, uptime, seconds, nanoseconds, sequence, engine type
        // and id, sampling.
        let count = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
        r.skip(12).ok_or(DecodeError::Truncated)?;
        let sequence = r.u32().ok_or(DecodeError::Truncated)?;
        r.skip(2).ok_or(DecodeError::Truncated)?;
        let sampling_field = r.u16().ok_or(DecodeError::Truncated)?;
        if count > 30 {
            return Err(DecodeError::Malformed(
                "a v5 datagram holds at most 30 records",
            ));
        }
        // The two high bits are the mode (0: not sampled); the rest is the interval.
        let interval = u32::from(sampling_field & 0x3fff);
        let sampling = if sampling_field >> 14 != 0 && interval > 1 {
            interval
        } else {
            1
        };
        let mut out = Decoded {
            sampling: Some(sampling),
            sequence: Some(Sequence {
                stream: 0,
                number: sequence,
                advance: u32::try_from(count).unwrap_or(0),
            }),
            ..Decoded::default()
        };
        for _ in 0..count {
            let rec = r.take(48).ok_or(DecodeError::Truncated)?;
            let mut f = Reader::new(rec);
            let src = f.take(4).and_then(ipv4);
            let dst = f.take(4).and_then(ipv4);
            f.skip(4).ok_or(DecodeError::Truncated)?; // next hop
            let in_if = f.u16().ok_or(DecodeError::Truncated)?;
            let out_if = f.u16().ok_or(DecodeError::Truncated)?;
            let packets = f.u32().ok_or(DecodeError::Truncated)?;
            let bytes = f.u32().ok_or(DecodeError::Truncated)?;
            f.skip(8).ok_or(DecodeError::Truncated)?; // first, last
            let src_port = f.u16().ok_or(DecodeError::Truncated)?;
            let dst_port = f.u16().ok_or(DecodeError::Truncated)?;
            f.skip(2).ok_or(DecodeError::Truncated)?; // pad, tcp flags
            let protocol = f.u8().ok_or(DecodeError::Truncated)?;
            if let (Some(src), Some(dst)) = (src, dst) {
                out.records.push(FlowRecord {
                    src,
                    dst,
                    protocol,
                    src_port,
                    dst_port,
                    bytes: u64::from(bytes),
                    packets: u64::from(packets),
                    in_if: u32::from(in_if),
                    out_if: u32::from(out_if),
                    sampling,
                });
            }
        }
        Ok(out)
    }

    fn decode_v9(&mut self, mut r: Reader<'_>, now: Timestamp) -> Result<Decoded, DecodeError> {
        // After the version: count, uptime, seconds, sequence, source id.
        r.skip(2 + 4 + 4).ok_or(DecodeError::Truncated)?;
        let sequence = r.u32().ok_or(DecodeError::Truncated)?;
        let domain = r.u32().ok_or(DecodeError::Truncated)?;
        let mut out = Decoded {
            sequence: Some(Sequence {
                stream: domain,
                number: sequence,
                advance: 1,
            }),
            ..Decoded::default()
        };
        self.expire(now);
        self.sets(&mut r, false, domain, now, &mut out)?;
        out.sampling = self.sampling;
        Ok(out)
    }

    fn decode_ipfix(&mut self, mut r: Reader<'_>, now: Timestamp) -> Result<Decoded, DecodeError> {
        let length = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
        r.skip(4).ok_or(DecodeError::Truncated)?; // export time
        let sequence = r.u32().ok_or(DecodeError::Truncated)?;
        let domain = r.u32().ok_or(DecodeError::Truncated)?;
        // The length covers the header (16 bytes, of which 4 are read) and may be shorter than
        // the datagram when the sender padded it; it may never be longer.
        let body_len = length
            .checked_sub(16)
            .ok_or(DecodeError::Malformed("IPFIX length"))?;
        let body = r.take(body_len).ok_or(DecodeError::Truncated)?;
        let mut body = Reader::new(body);
        let mut out = Decoded {
            // IPFIX counts data records, which cannot be known for sets without a template, so
            // a gap is not looked for.
            sequence: None,
            ..Decoded::default()
        };
        let _ = sequence;
        self.expire(now);
        self.sets(&mut body, true, domain, now, &mut out)?;
        out.sampling = self.sampling;
        Ok(out)
    }

    fn expire(&mut self, now: Timestamp) {
        let ttl = self.ttl;
        self.templates.retain(|_, t| now - t.seen < ttl);
    }

    fn sets(
        &mut self,
        r: &mut Reader<'_>,
        ipfix: bool,
        domain: u32,
        now: Timestamp,
        out: &mut Decoded,
    ) -> Result<(), DecodeError> {
        while r.remaining() >= 4 {
            let id = r.u16().ok_or(DecodeError::Truncated)?;
            let len = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
            let body_len = len
                .checked_sub(4)
                .ok_or(DecodeError::Malformed("a set shorter than its header"))?;
            let body = r.take(body_len).ok_or(DecodeError::Truncated)?;
            let mut body = Reader::new(body);
            match (ipfix, id) {
                (false, 0) | (true, 2) => {
                    self.templates_set(&mut body, ipfix, false, domain, now)?
                }
                (false, 1) | (true, 3) => {
                    self.templates_set(&mut body, ipfix, true, domain, now)?
                }
                (_, 256..) => self.data_set(id, &mut body, domain, out),
                // Sets 4 to 255 are reserved: nothing to read.
                _ => {}
            }
        }
        Ok(())
    }

    fn templates_set(
        &mut self,
        r: &mut Reader<'_>,
        ipfix: bool,
        options: bool,
        domain: u32,
        now: Timestamp,
    ) -> Result<(), DecodeError> {
        // What is left after the last record is padding, which is shorter than a record header.
        while r.remaining() >= 4 {
            let id = r.u16().ok_or(DecodeError::Truncated)?;
            let (fields, is_options) = if options {
                if ipfix {
                    let count = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
                    let _scope_count = r.u16().ok_or(DecodeError::Truncated)?;
                    if count == 0 {
                        self.withdraw(domain, id, true);
                        continue;
                    }
                    (self.read_fields(r, count, true)?, true)
                } else {
                    let scope_len = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
                    let option_len = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
                    if scope_len % 4 != 0 || option_len % 4 != 0 {
                        return Err(DecodeError::Malformed("options template lengths"));
                    }
                    let count = (scope_len + option_len) / 4;
                    (self.read_fields(r, count, false)?, true)
                }
            } else {
                let count = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
                if ipfix && count == 0 {
                    self.withdraw(domain, id, false);
                    continue;
                }
                (self.read_fields(r, count, ipfix)?, false)
            };
            // v9 pads a set with zeros: a record that says "template 0, no fields" is padding.
            if id < 256 {
                continue;
            }
            self.insert(domain, id, fields, is_options, now)?;
        }
        Ok(())
    }

    fn read_fields(
        &self,
        r: &mut Reader<'_>,
        count: usize,
        ipfix: bool,
    ) -> Result<Vec<Field>, DecodeError> {
        if count > MAX_TEMPLATE_FIELDS {
            return Err(DecodeError::Malformed("a template with too many fields"));
        }
        let mut fields = Vec::with_capacity(count);
        for _ in 0..count {
            let raw = r.u16().ok_or(DecodeError::Truncated)?;
            let len = r.u16().ok_or(DecodeError::Truncated)?;
            let enterprise = ipfix && raw & 0x8000 != 0;
            if enterprise {
                r.skip(4).ok_or(DecodeError::Truncated)?;
            }
            fields.push(Field {
                id: raw & 0x7fff,
                len,
                enterprise,
            });
        }
        Ok(fields)
    }

    fn withdraw(&mut self, domain: u32, id: u16, options: bool) {
        // Template id 2 (or 3 for options) with no fields withdraws every template of that kind.
        if id == 2 || id == 3 {
            self.templates
                .retain(|(d, _), t| !(*d == domain && t.options == options));
        } else {
            self.templates.remove(&(domain, id));
        }
    }

    fn insert(
        &mut self,
        domain: u32,
        id: u16,
        fields: Vec<Field>,
        options: bool,
        now: Timestamp,
    ) -> Result<(), DecodeError> {
        let min_len: usize = fields
            .iter()
            .map(|f| {
                if f.len == 0xFFFF {
                    1
                } else {
                    usize::from(f.len)
                }
            })
            .sum();
        if min_len == 0 {
            // A record that takes no bytes cannot be told apart in a set.
            return Err(DecodeError::Malformed(
                "a template whose records take no bytes",
            ));
        }
        if !self.templates.contains_key(&(domain, id)) {
            if self.templates.len() >= MAX_TEMPLATES {
                return Err(DecodeError::Malformed("too many templates"));
            }
            let domains: HashSet<u32> = self.templates.keys().map(|(d, _)| *d).collect();
            if !domains.contains(&domain) && domains.len() >= MAX_DOMAINS {
                return Err(DecodeError::Malformed("too many observation domains"));
            }
        }
        self.templates.insert(
            (domain, id),
            Template {
                fields,
                min_len,
                options,
                seen: now,
            },
        );
        Ok(())
    }

    fn data_set(&mut self, id: u16, body: &mut Reader<'_>, domain: u32, out: &mut Decoded) {
        let Some(t) = self.templates.get(&(domain, id)) else {
            out.undecoded = out.undecoded.saturating_add(1);
            return;
        };
        let template = t.clone();
        while body.remaining() >= template.min_len {
            if out.records.len() >= MAX_RECORDS_PER_DATAGRAM {
                out.undecoded = out.undecoded.saturating_add(1);
                return;
            }
            let Some(rec) = read_record(&template, body) else {
                return;
            };
            if template.options {
                if let Some(s) = rec.sampling {
                    self.sampling = Some(s);
                }
            } else if let Some(mut flow) = rec.flow(self.sampling.unwrap_or(1)) {
                flow.sampling = self.sampling.unwrap_or(1);
                out.records.push(flow);
            }
        }
    }
}

/// The fields of one record that matter.
#[derive(Default)]
struct Rec {
    src4: Option<IpAddr>,
    dst4: Option<IpAddr>,
    src6: Option<IpAddr>,
    dst6: Option<IpAddr>,
    protocol: Option<u8>,
    src_port: u16,
    dst_port: u16,
    bytes: Option<u64>,
    packets: Option<u64>,
    in_if: Option<u32>,
    out_if: Option<u32>,
    sampling: Option<u32>,
}

impl Rec {
    fn flow(&self, sampling: u32) -> Option<FlowRecord> {
        let (src, dst) = match (self.src4, self.dst4, self.src6, self.dst6) {
            (Some(s), Some(d), _, _) | (_, _, Some(s), Some(d)) => (s, d),
            _ => return None,
        };
        Some(FlowRecord {
            src,
            dst,
            protocol: self.protocol.unwrap_or(0),
            src_port: self.src_port,
            dst_port: self.dst_port,
            bytes: self.bytes.unwrap_or(0),
            packets: self.packets.unwrap_or(0),
            in_if: self.in_if.unwrap_or(0),
            out_if: self.out_if.unwrap_or(0),
            sampling,
        })
    }
}

/// Read one record by its template. `None` when the bytes run out in the middle of it.
fn read_record(t: &Template, r: &mut Reader<'_>) -> Option<Rec> {
    let mut rec = Rec::default();
    // Total counters (85, 86) and the egress counters (23, 24) are fallbacks for 1 and 2.
    let (mut bytes_alt, mut packets_alt) = (None, None);
    let mut in_phys = None;
    let mut out_phys = None;
    for f in &t.fields {
        let len = if f.len == 0xFFFF {
            // IPFIX variable length: one byte, or 255 and two more.
            let first = r.u8()?;
            if first == 255 {
                usize::from(r.u16()?)
            } else {
                usize::from(first)
            }
        } else {
            usize::from(f.len)
        };
        let v = r.take(len)?;
        if f.enterprise {
            continue;
        }
        match f.id {
            SRC_V4 => rec.src4 = ipv4(v),
            DST_V4 => rec.dst4 = ipv4(v),
            SRC_V6 => rec.src6 = ipv6(v),
            DST_V6 => rec.dst6 = ipv6(v),
            PROTOCOL => rec.protocol = uint(v).and_then(|n| u8::try_from(n).ok()),
            SRC_PORT => rec.src_port = uint(v).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
            DST_PORT => rec.dst_port = uint(v).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
            IN_BYTES => rec.bytes = uint(v),
            OCTET_TOTAL | OUT_BYTES => bytes_alt = bytes_alt.or(uint(v)),
            IN_PKTS => rec.packets = uint(v),
            PACKET_TOTAL | OUT_PKTS => packets_alt = packets_alt.or(uint(v)),
            INPUT_IF => rec.in_if = uint(v).and_then(|n| u32::try_from(n).ok()),
            OUTPUT_IF => rec.out_if = uint(v).and_then(|n| u32::try_from(n).ok()),
            INGRESS_PHYSICAL => in_phys = uint(v).and_then(|n| u32::try_from(n).ok()),
            EGRESS_PHYSICAL => out_phys = uint(v).and_then(|n| u32::try_from(n).ok()),
            SAMPLING_INTERVAL | SAMPLER_RANDOM_INTERVAL | SAMPLING_PACKET_INTERVAL => {
                if let Some(n) = uint(v) {
                    // 0 and 1 both mean every packet.
                    rec.sampling = Some(sampling_of(n));
                }
            }
            _ => {}
        }
    }
    rec.bytes = rec.bytes.or(bytes_alt);
    rec.packets = rec.packets.or(packets_alt);
    rec.in_if = rec.in_if.or(in_phys);
    rec.out_if = rec.out_if.or(out_phys);
    Some(rec)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use std::net::Ipv4Addr;

    pub(crate) fn t(secs: i64) -> Timestamp {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    fn ttl() -> TimeDelta {
        TimeDelta::minutes(30)
    }

    fn be16(v: u16) -> [u8; 2] {
        v.to_be_bytes()
    }
    fn be32(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    /// A NetFlow v5 datagram of the given flows: (src, dst, in_if, out_if, packets, bytes,
    /// sport, dport, protocol).
    #[allow(clippy::type_complexity)]
    pub(crate) fn v5(
        flows: &[([u8; 4], [u8; 4], u16, u16, u32, u32, u16, u16, u8)],
        sampling: u16,
        seq: u32,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(be16(5));
        p.extend(be16(flows.len() as u16));
        p.extend(be32(1000)); // uptime
        p.extend(be32(1_800_000_000));
        p.extend(be32(0));
        p.extend(be32(seq));
        p.extend([0, 0]); // engine
        p.extend(be16(sampling));
        for f in flows {
            p.extend(f.0);
            p.extend(f.1);
            p.extend([0, 0, 0, 0]); // next hop
            p.extend(be16(f.2));
            p.extend(be16(f.3));
            p.extend(be32(f.4));
            p.extend(be32(f.5));
            p.extend(be32(0));
            p.extend(be32(0));
            p.extend(be16(f.6));
            p.extend(be16(f.7));
            p.extend([0, 0x10]); // pad, tcp flags
            p.push(f.8);
            p.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        p
    }

    /// Field specifiers as (id, length).
    const BASIC: [(u16, u16); 9] = [
        (SRC_V4, 4),
        (DST_V4, 4),
        (PROTOCOL, 1),
        (SRC_PORT, 2),
        (DST_PORT, 2),
        (IN_BYTES, 4),
        (IN_PKTS, 4),
        (INPUT_IF, 2),
        (OUTPUT_IF, 2),
    ];

    pub(crate) fn set(id: u16, body: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend(be16(id));
        s.extend(be16((body.len() + 4) as u16));
        s.extend(body);
        s
    }

    fn template_record(id: u16, fields: &[(u16, u16)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be16(id));
        b.extend(be16(fields.len() as u16));
        for (f, l) in fields {
            b.extend(be16(*f));
            b.extend(be16(*l));
        }
        b
    }

    /// One data record for `BASIC`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn basic_record(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        sport: u16,
        dport: u16,
        bytes: u32,
        pkts: u32,
        in_if: u16,
        out_if: u16,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(src);
        b.extend(dst);
        b.push(proto);
        b.extend(be16(sport));
        b.extend(be16(dport));
        b.extend(be32(bytes));
        b.extend(be32(pkts));
        b.extend(be16(in_if));
        b.extend(be16(out_if));
        b
    }

    pub(crate) fn v9(domain: u32, seq: u32, sets: &[Vec<u8>]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(be16(9));
        p.extend(be16(sets.len() as u16));
        p.extend(be32(5000));
        p.extend(be32(1_800_000_000));
        p.extend(be32(seq));
        p.extend(be32(domain));
        for s in sets {
            p.extend(s);
        }
        p
    }

    pub(crate) fn ipfix(domain: u32, seq: u32, sets: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = sets.concat();
        let mut p = Vec::new();
        p.extend(be16(10));
        p.extend(be16((16 + body.len()) as u16));
        p.extend(be32(1_800_000_000));
        p.extend(be32(seq));
        p.extend(be32(domain));
        p.extend(body);
        p
    }

    pub(crate) fn basic_template_v9(id: u16) -> Vec<u8> {
        set(0, &template_record(id, &BASIC))
    }

    #[test]
    fn v5_flows_are_read_and_scaled_by_the_header() {
        let mut d = NetflowDecoder::new(ttl());
        let p = v5(
            &[
                (
                    [192, 0, 2, 1],
                    [198, 51, 100, 7],
                    3,
                    4,
                    10,
                    1500,
                    51000,
                    443,
                    6,
                ),
                ([192, 0, 2, 2], [198, 51, 100, 9], 3, 4, 1, 80, 5353, 53, 17),
            ],
            0x4000 | 100,
            77,
        );
        let got = d.decode(&p, t(0)).unwrap();
        assert_eq!(got.records.len(), 2);
        let r = got.records[0];
        assert_eq!(r.src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!((r.protocol, r.src_port, r.dst_port), (6, 51000, 443));
        assert_eq!((r.bytes, r.packets, r.in_if, r.out_if), (1500, 10, 3, 4));
        assert_eq!(r.sampling, 100);
        assert_eq!(
            got.sequence,
            Some(Sequence {
                stream: 0,
                number: 77,
                advance: 2
            })
        );
        // Mode 0 means unsampled whatever the interval says.
        let p = v5(
            &[([192, 0, 2, 1], [192, 0, 2, 2], 1, 2, 1, 1, 1, 1, 1)],
            100,
            1,
        );
        assert_eq!(d.decode(&p, t(0)).unwrap().records[0].sampling, 1);
    }

    #[test]
    fn v5_rejects_a_count_the_datagram_cannot_hold() {
        let mut d = NetflowDecoder::new(ttl());
        let mut p = v5(&[([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 1, 1, 1, 1, 6)], 0, 1);
        p[3] = 5; // five records announced, one present
        assert_eq!(d.decode(&p, t(0)), Err(DecodeError::Truncated));
        p[3] = 31;
        assert!(matches!(d.decode(&p, t(0)), Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn v9_needs_the_template_and_reads_data_once_it_has_it() {
        let mut d = NetflowDecoder::new(ttl());
        let data = set(
            256,
            &[
                basic_record([10, 0, 0, 1], [10, 0, 0, 2], 6, 40000, 22, 900, 9, 1, 2),
                basic_record([10, 0, 0, 3], [10, 0, 0, 2], 17, 40001, 53, 100, 1, 1, 2),
            ]
            .concat(),
        );
        // Data before its template is counted, not read.
        let got = d
            .decode(&v9(1, 1, std::slice::from_ref(&data)), t(0))
            .unwrap();
        assert!(got.records.is_empty());
        assert_eq!(got.undecoded, 1);
        // The template and data in one datagram.
        let got = d
            .decode(&v9(1, 2, &[basic_template_v9(256), data.clone()]), t(1))
            .unwrap();
        assert_eq!(got.records.len(), 2);
        assert_eq!(got.records[0].dst_port, 22);
        assert_eq!(got.records[1].protocol, 17);
        // And later without it.
        let got = d.decode(&v9(1, 3, &[data]), t(2)).unwrap();
        assert_eq!(got.records.len(), 2);
        assert_eq!(
            got.sequence,
            Some(Sequence {
                stream: 1,
                number: 3,
                advance: 1
            })
        );
    }

    #[test]
    fn templates_are_per_domain_and_expire() {
        let mut d = NetflowDecoder::new(TimeDelta::seconds(100));
        let data = set(
            256,
            &basic_record([10, 0, 0, 1], [10, 0, 0, 2], 6, 1, 2, 3, 4, 5, 6),
        );
        d.decode(&v9(1, 1, &[basic_template_v9(256)]), t(0))
            .unwrap();
        assert_eq!(
            d.decode(&v9(1, 2, std::slice::from_ref(&data)), t(50))
                .unwrap()
                .records
                .len(),
            1
        );
        assert_eq!(
            d.decode(&v9(2, 3, std::slice::from_ref(&data)), t(50))
                .unwrap()
                .undecoded,
            1,
            "another domain has its own templates"
        );
        // Using a template does not refresh it; only sending it again does.
        let got = d
            .decode(&v9(1, 4, std::slice::from_ref(&data)), t(101))
            .unwrap();
        assert_eq!((got.records.len(), got.undecoded), (0, 1));
        assert_eq!(d.template_count(), 0, "the expired template is gone");
        d.decode(&v9(1, 5, &[basic_template_v9(256)]), t(200))
            .unwrap();
        d.decode(&v9(1, 6, &[basic_template_v9(256)]), t(280))
            .unwrap();
        assert_eq!(
            d.decode(&v9(1, 7, &[data]), t(350)).unwrap().records.len(),
            1
        );
    }

    #[test]
    fn a_resent_template_replaces_the_old_one() {
        let mut d = NetflowDecoder::new(ttl());
        d.decode(&v9(1, 1, &[basic_template_v9(300)]), t(0))
            .unwrap();
        // Same id, now only the addresses and bytes.
        let short = set(
            0,
            &template_record(300, &[(SRC_V4, 4), (DST_V4, 4), (IN_BYTES, 4)]),
        );
        d.decode(&v9(1, 2, &[short]), t(1)).unwrap();
        let mut rec = Vec::new();
        rec.extend([1, 2, 3, 4]);
        rec.extend([5, 6, 7, 8]);
        rec.extend(be32(1234));
        let got = d.decode(&v9(1, 3, &[set(300, &rec)]), t(2)).unwrap();
        assert_eq!(got.records.len(), 1);
        assert_eq!(got.records[0].bytes, 1234);
        assert_eq!(got.records[0].protocol, 0);
    }

    #[test]
    fn ipfix_reads_variable_length_and_enterprise_fields() {
        let mut d = NetflowDecoder::new(ttl());
        // src, dst, an enterprise field, a variable-length field, bytes (8 bytes), packets, proto
        let mut tmpl = Vec::new();
        tmpl.extend(be16(400));
        tmpl.extend(be16(7));
        for (id, len) in [(SRC_V4, 4), (DST_V4, 4)] {
            tmpl.extend(be16(id));
            tmpl.extend(be16(len));
        }
        tmpl.extend(be16(0x8000 | 100)); // enterprise element
        tmpl.extend(be16(2));
        tmpl.extend(be32(29305));
        tmpl.extend(be16(82)); // interfaceName, variable
        tmpl.extend(be16(0xFFFF));
        for (id, len) in [(OCTET_TOTAL, 8), (PACKET_TOTAL, 8), (PROTOCOL, 1)] {
            tmpl.extend(be16(id));
            tmpl.extend(be16(len));
        }
        let mut rec = Vec::new();
        rec.extend([203, 0, 113, 1]);
        rec.extend([203, 0, 113, 2]);
        rec.extend([0xAA, 0xBB]);
        rec.push(4);
        rec.extend(b"eth0");
        rec.extend(5_000_000_000u64.to_be_bytes());
        rec.extend(3_000_000u64.to_be_bytes());
        rec.push(17);
        // A second record with a long-form length (255 then 16 bit).
        let mut rec2 = Vec::new();
        rec2.extend([203, 0, 113, 3]);
        rec2.extend([203, 0, 113, 4]);
        rec2.extend([0, 0]);
        rec2.push(255);
        rec2.extend(be16(3));
        rec2.extend(b"abc");
        rec2.extend(1u64.to_be_bytes());
        rec2.extend(1u64.to_be_bytes());
        rec2.push(1);
        let p = ipfix(7, 1, &[set(2, &tmpl), set(400, &[rec, rec2].concat())]);
        let got = d.decode(&p, t(0)).unwrap();
        assert_eq!(got.records.len(), 2);
        assert_eq!(got.records[0].bytes, 5_000_000_000);
        assert_eq!(got.records[0].packets, 3_000_000);
        assert_eq!(got.records[0].protocol, 17);
        assert_eq!(got.records[1].protocol, 1);
        assert_eq!(got.sequence, None);
    }

    #[test]
    fn ipfix_ipv6_and_withdrawal() {
        let mut d = NetflowDecoder::new(ttl());
        let tmpl = template_record(
            500,
            &[
                (SRC_V6, 16),
                (DST_V6, 16),
                (IN_BYTES, 8),
                (IN_PKTS, 8),
                (PROTOCOL, 1),
            ],
        );
        let mut rec = Vec::new();
        rec.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        rec.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        rec.extend(100u64.to_be_bytes());
        rec.extend(2u64.to_be_bytes());
        rec.push(58);
        let got = d
            .decode(&ipfix(1, 1, &[set(2, &tmpl), set(500, &rec)]), t(0))
            .unwrap();
        assert_eq!(got.records.len(), 1);
        assert_eq!(got.records[0].src.to_string(), "2001:db8::1");
        // A template record with no fields withdraws the template.
        let mut w = Vec::new();
        w.extend(be16(500));
        w.extend(be16(0));
        d.decode(&ipfix(1, 2, &[set(2, &w)]), t(1)).unwrap();
        let got = d.decode(&ipfix(1, 3, &[set(500, &rec)]), t(2)).unwrap();
        assert_eq!((got.records.len(), got.undecoded), (0, 1));
    }

    #[test]
    fn options_data_sets_the_sampling_interval() {
        let mut d = NetflowDecoder::new(ttl());
        // v9 options template: scope (system, 4 bytes), option field sampling interval (4).
        let mut ot = Vec::new();
        ot.extend(be16(260));
        ot.extend(be16(4)); // scope length in bytes
        ot.extend(be16(4)); // option length in bytes
        ot.extend(be16(1)); // scope type system
        ot.extend(be16(4));
        ot.extend(be16(SAMPLING_INTERVAL));
        ot.extend(be16(4));
        let mut data = Vec::new();
        data.extend(be32(0));
        data.extend(be32(512));
        let p = v9(
            1,
            1,
            &[set(1, &ot), set(260, &data), basic_template_v9(256)],
        );
        let got = d.decode(&p, t(0)).unwrap();
        assert!(got.records.is_empty(), "an options record is not a flow");
        assert_eq!(got.sampling, Some(512));
        let flow = set(
            256,
            &basic_record([1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2, 100, 1, 1, 2),
        );
        let got = d.decode(&v9(1, 2, &[flow]), t(1)).unwrap();
        assert_eq!(got.records[0].sampling, 512);
    }

    #[test]
    fn template_limits_hold() {
        let mut d = NetflowDecoder::new(ttl());
        // Too many fields.
        let many: Vec<(u16, u16)> = (0..300).map(|_| (SRC_V4, 4)).collect();
        let r = d.decode(&v9(1, 1, &[set(0, &template_record(256, &many))]), t(0));
        assert!(matches!(r, Err(DecodeError::Malformed(_))));
        // Too many templates.
        for i in 0..MAX_TEMPLATES as u16 {
            d.decode(&v9(1, 1, &[basic_template_v9(256 + i)]), t(0))
                .unwrap();
        }
        assert!(
            d.decode(&v9(1, 1, &[basic_template_v9(999)]), t(0))
                .is_err()
        );
        assert_eq!(d.template_count(), MAX_TEMPLATES);
        // Replacing one is still allowed.
        d.decode(&v9(1, 1, &[basic_template_v9(256)]), t(1))
            .unwrap();
        // Too many domains.
        let mut d = NetflowDecoder::new(ttl());
        for dom in 0..MAX_DOMAINS as u32 {
            d.decode(&v9(dom, 1, &[basic_template_v9(256)]), t(0))
                .unwrap();
        }
        assert!(
            d.decode(&v9(100, 1, &[basic_template_v9(256)]), t(0))
                .is_err()
        );
    }

    #[test]
    fn a_template_of_zero_length_records_is_refused() {
        let mut d = NetflowDecoder::new(ttl());
        let r = d.decode(
            &v9(1, 1, &[set(0, &template_record(256, &[(SRC_V4, 0)]))]),
            t(0),
        );
        assert!(matches!(r, Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn records_per_datagram_are_capped() {
        let mut d = NetflowDecoder::new(ttl());
        d.decode(
            &v9(
                1,
                1,
                &[set(0, &template_record(256, &[(SRC_V4, 4), (DST_V4, 4)]))],
            ),
            t(0),
        )
        .unwrap();
        // 8,000 two-address records do not fit a datagram's 16 bit length, so use several sets.
        let rec: Vec<u8> = [1, 1, 1, 1, 2, 2, 2, 2].to_vec();
        let one_set = set(256, &rec.repeat(1000));
        let sets: Vec<Vec<u8>> = (0..5).map(|_| one_set.clone()).collect();
        let got = d.decode(&v9(1, 2, &sets), t(1)).unwrap();
        assert_eq!(got.records.len(), MAX_RECORDS_PER_DATAGRAM);
        assert!(got.undecoded >= 1);
    }

    #[test]
    fn wrong_versions_and_short_datagrams_are_errors() {
        let mut d = NetflowDecoder::new(ttl());
        assert_eq!(d.decode(&[], t(0)), Err(DecodeError::Truncated));
        assert_eq!(d.decode(&[0], t(0)), Err(DecodeError::Truncated));
        assert_eq!(d.decode(&[0, 7, 0, 0], t(0)), Err(DecodeError::Version));
    }

    /// A small deterministic generator, so a failure can be replayed.
    pub(crate) struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn valid_packets() -> Vec<Vec<u8>> {
        let data = set(
            256,
            &[
                basic_record([10, 0, 0, 1], [10, 0, 0, 2], 6, 40000, 22, 900, 9, 1, 2),
                basic_record([10, 0, 0, 3], [10, 0, 0, 2], 17, 40001, 53, 100, 1, 1, 2),
            ]
            .concat(),
        );
        let mut ot = Vec::new();
        ot.extend(be16(260));
        ot.extend(be16(4));
        ot.extend(be16(4));
        ot.extend(be16(1));
        ot.extend(be16(4));
        ot.extend(be16(SAMPLING_INTERVAL));
        ot.extend(be16(4));
        vec![
            v5(
                &[([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 3, 4, 5, 6, 6)],
                0x4001,
                1,
            ),
            v9(
                1,
                1,
                &[
                    basic_template_v9(256),
                    data.clone(),
                    set(1, &ot),
                    set(260, &[0, 0, 0, 0, 0, 0, 2, 0]),
                ],
            ),
            ipfix(1, 1, &[set(2, &template_record(256, &BASIC)), data]),
        ]
    }

    #[test]
    fn every_truncation_of_a_valid_datagram_is_handled() {
        for p in valid_packets() {
            for cut in 0..p.len() {
                let mut d = NetflowDecoder::new(ttl());
                // Prime the templates so data sets are read, not just counted.
                for q in valid_packets() {
                    let _ = d.decode(&q, t(0));
                }
                let _ = d.decode(&p[..cut], t(1));
            }
        }
    }

    #[test]
    fn mutated_and_random_datagrams_never_panic() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let seeds = valid_packets();
        let mut d = NetflowDecoder::new(ttl());
        for _ in 0..30_000 {
            let mut p = seeds[(rng.next() % seeds.len() as u64) as usize].clone();
            for _ in 0..=(rng.next() % 6) {
                if p.is_empty() {
                    break;
                }
                let i = (rng.next() % p.len() as u64) as usize;
                match rng.next() % 4 {
                    0 => p[i] = rng.next() as u8,
                    1 => p[i] ^= 1 << (rng.next() % 8),
                    2 => p.truncate(i),
                    _ => p.insert(i, rng.next() as u8),
                }
            }
            let _ = d.decode(&p, t(0));
            assert!(d.template_count() <= MAX_TEMPLATES);
        }
        for _ in 0..30_000 {
            let n = (rng.next() % 300) as usize;
            let mut p: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            // Give half of them a plausible version so they get past the first check.
            if rng.next().is_multiple_of(2) && p.len() >= 2 {
                p[0] = 0;
                p[1] = [5, 9, 10][(rng.next() % 3) as usize];
            }
            let _ = d.decode(&p, t(0));
        }
    }

    /// The field list of the IPv4 template a RouterOS 7 router exports over IPFIX: many fields
    /// this decoder does not use, which it must step over by their lengths.
    const ROUTER_V4: [(u16, u16); 37] = [
        (60, 1),
        (22, 4),
        (21, 4),
        (160, 8),
        (2, 8),
        (1, 8),
        (7, 2),
        (11, 2),
        (10, 4),
        (14, 4),
        (4, 1),
        (5, 1),
        (6, 1),
        (57, 6),
        (80, 6),
        (81, 6),
        (56, 6),
        (8, 4),
        (12, 4),
        (15, 4),
        (9, 1),
        (13, 1),
        (192, 1),
        (206, 1),
        (189, 1),
        (224, 8),
        (205, 2),
        (184, 4),
        (185, 4),
        (186, 2),
        (33, 1),
        (176, 1),
        (177, 1),
        (225, 4),
        (226, 4),
        (227, 2),
        (228, 2),
    ];

    #[test]
    fn a_template_with_many_unused_fields_is_stepped_over_by_length() {
        let mut d = NetflowDecoder::new(ttl());
        let mut rec = Vec::new();
        for (id, len) in ROUTER_V4 {
            let v: Vec<u8> = match id {
                8 => vec![192, 0, 2, 10],
                12 => vec![198, 51, 100, 20],
                7 => 40_000u16.to_be_bytes().to_vec(),
                11 => 443u16.to_be_bytes().to_vec(),
                1 => 123_456u64.to_be_bytes().to_vec(),
                2 => 90u64.to_be_bytes().to_vec(),
                10 => 3u32.to_be_bytes().to_vec(),
                14 => 4u32.to_be_bytes().to_vec(),
                4 => vec![6],
                _ => vec![0xEE; usize::from(len)],
            };
            assert_eq!(v.len(), usize::from(len), "field {id}");
            rec.extend(v);
        }
        let p = ipfix(
            1,
            1,
            &[
                set(2, &template_record(258, &ROUTER_V4)),
                set(258, &[rec.clone(), rec].concat()),
            ],
        );
        let got = d.decode(&p, t(0)).unwrap();
        assert_eq!(got.records.len(), 2);
        let r = got.records[1];
        assert_eq!(r.src.to_string(), "192.0.2.10");
        assert_eq!(r.dst.to_string(), "198.51.100.20");
        assert_eq!((r.src_port, r.dst_port, r.protocol), (40_000, 443, 6));
        assert_eq!((r.bytes, r.packets, r.in_if, r.out_if), (123_456, 90, 3, 4));
    }

    #[test]
    fn hostile_lengths_do_not_allocate_or_loop() {
        let mut d = NetflowDecoder::new(ttl());
        // A set that claims the maximum length in a tiny datagram.
        let mut p = v9(1, 1, &[]);
        p.extend([0, 0, 0xff, 0xff]);
        assert!(d.decode(&p, t(0)).is_err());
        // A template that claims 65,535 fields.
        let mut body = Vec::new();
        body.extend(be16(256));
        body.extend(be16(0xffff));
        assert!(d.decode(&v9(1, 1, &[set(0, &body)]), t(0)).is_err());
        // An options template with absurd lengths.
        let mut body = Vec::new();
        body.extend(be16(256));
        body.extend(be16(0xfffc));
        body.extend(be16(0xfffc));
        assert!(d.decode(&v9(1, 1, &[set(1, &body)]), t(0)).is_err());
        // IPFIX length shorter than its header.
        assert!(
            d.decode(&[0, 10, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], t(0))
                .is_err()
        );
    }
}
