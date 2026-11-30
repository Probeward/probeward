//! sFlow version 5 decoder, written from the specification (sFlow Version 5, July 2004).
//!
//! A datagram carries samples. A flow sample is one packet in `sampling_rate` that crossed the
//! exporter: its header (or the fields the exporter already extracted from it) tell the
//! addresses, protocol and ports, and `frame_length` is its size on the wire. A counter sample
//! carries an interface's counters. Both come in a compact and an expanded form.
//!
//! The same rules as the NetFlow decoder: every length is checked against the bytes that are
//! there, loops are bounded by the bytes left, and a datagram that breaks a rule is an error.

use super::{
    DecodeError, Decoded, FlowRecord, InterfaceCounters, MAX_RECORDS_PER_DATAGRAM, Reader,
    Sequence, ipv4, ipv6, sampling_of,
};
use std::net::IpAddr;

/// The one record of a counter sample that is read: the generic interface counters.
const GENERIC_INTERFACE: u32 = 1;
const RAW_PACKET_HEADER: u32 = 1;
const SAMPLED_IPV4: u32 = 3;
const SAMPLED_IPV6: u32 = 4;

pub fn decode(data: &[u8]) -> Result<Decoded, DecodeError> {
    let mut r = Reader::new(data);
    if r.u32().ok_or(DecodeError::Truncated)? != 5 {
        return Err(DecodeError::Version);
    }
    match r.u32().ok_or(DecodeError::Truncated)? {
        1 => r.skip(4),
        2 => r.skip(16),
        _ => return Err(DecodeError::Malformed("agent address type")),
    }
    .ok_or(DecodeError::Truncated)?;
    let sub_agent = r.u32().ok_or(DecodeError::Truncated)?;
    let sequence = r.u32().ok_or(DecodeError::Truncated)?;
    r.skip(4).ok_or(DecodeError::Truncated)?; // uptime
    let samples = r.u32().ok_or(DecodeError::Truncated)?;
    let mut out = Decoded {
        sequence: Some(Sequence {
            stream: sub_agent,
            number: sequence,
            advance: 1,
        }),
        ..Decoded::default()
    };
    for _ in 0..samples {
        // A sample takes at least its header, so a count larger than the bytes allow ends the
        // loop instead of being trusted.
        let Some(kind) = r.u32() else { break };
        let len = r.u32().ok_or(DecodeError::Truncated)?;
        let body = r
            .take(usize::try_from(len).map_err(|_| DecodeError::Truncated)?)
            .ok_or(DecodeError::Truncated)?;
        let mut body = Reader::new(body);
        // Enterprise in the high 20 bits, format in the low 12. Only enterprise 0 is read.
        match kind {
            1 => flow_sample(&mut body, false, &mut out)?,
            3 => flow_sample(&mut body, true, &mut out)?,
            2 => counter_sample(&mut body, false, &mut out)?,
            4 => counter_sample(&mut body, true, &mut out)?,
            _ => {}
        }
    }
    Ok(out)
}

/// An interface value: the top two bits say what kind of value it is, and only an interface
/// index (0) is of use.
fn interface(value: u32) -> u32 {
    if value >> 30 == 0 {
        value & 0x3fff_ffff
    } else {
        0
    }
}

fn flow_sample(r: &mut Reader<'_>, expanded: bool, out: &mut Decoded) -> Result<(), DecodeError> {
    r.skip(4).ok_or(DecodeError::Truncated)?; // sequence number
    r.skip(if expanded { 8 } else { 4 })
        .ok_or(DecodeError::Truncated)?; // source id
    let rate = r.u32().ok_or(DecodeError::Truncated)?;
    r.skip(8).ok_or(DecodeError::Truncated)?; // sample pool, drops
    let (input, output) = if expanded {
        // Each is a format (0: an interface index) and a value.
        let fi = r.u32().ok_or(DecodeError::Truncated)?;
        let i = r.u32().ok_or(DecodeError::Truncated)?;
        let fo = r.u32().ok_or(DecodeError::Truncated)?;
        let o = r.u32().ok_or(DecodeError::Truncated)?;
        (
            if fi == 0 { interface(i) } else { 0 },
            if fo == 0 { interface(o) } else { 0 },
        )
    } else {
        let i = r.u32().ok_or(DecodeError::Truncated)?;
        let o = r.u32().ok_or(DecodeError::Truncated)?;
        (interface(i), interface(o))
    };
    let records = r.u32().ok_or(DecodeError::Truncated)?;
    let sampling = sampling_of(u64::from(rate));
    let mut flow: Option<FlowRecord> = None;
    for _ in 0..records {
        let Some(kind) = r.u32() else { break };
        let len = r.u32().ok_or(DecodeError::Truncated)?;
        let body = r
            .take(usize::try_from(len).map_err(|_| DecodeError::Truncated)?)
            .ok_or(DecodeError::Truncated)?;
        if flow.is_some() {
            continue;
        }
        let mut body = Reader::new(body);
        flow = match kind {
            RAW_PACKET_HEADER => raw_header(&mut body),
            SAMPLED_IPV4 => sampled_ip(&mut body, false),
            SAMPLED_IPV6 => sampled_ip(&mut body, true),
            _ => None,
        };
    }
    if let Some(mut f) = flow {
        if out.records.len() >= MAX_RECORDS_PER_DATAGRAM {
            out.undecoded = out.undecoded.saturating_add(1);
            return Ok(());
        }
        f.in_if = input;
        f.out_if = output;
        f.sampling = sampling;
        out.records.push(f);
        out.sampling = Some(sampling);
    }
    Ok(())
}

/// A sampled packet whose addresses the exporter already extracted.
fn sampled_ip(r: &mut Reader<'_>, v6: bool) -> Option<FlowRecord> {
    let length = r.u32()?;
    let protocol = r.u32()?;
    let (src, dst) = if v6 {
        (ipv6(r.take(16)?)?, ipv6(r.take(16)?)?)
    } else {
        (ipv4(r.take(4)?)?, ipv4(r.take(4)?)?)
    };
    let src_port = r.u32()?;
    let dst_port = r.u32()?;
    Some(FlowRecord {
        src,
        dst,
        protocol: u8::try_from(protocol).ok()?,
        src_port: u16::try_from(src_port).unwrap_or(0),
        dst_port: u16::try_from(dst_port).unwrap_or(0),
        bytes: u64::from(length),
        packets: 1,
        in_if: 0,
        out_if: 0,
        sampling: 1,
    })
}

/// A sampled packet header: read the Ethernet, VLAN, IPv4 or IPv6 and TCP or UDP headers that
/// were captured. A header that is cut short loses the ports, not the flow.
fn raw_header(r: &mut Reader<'_>) -> Option<FlowRecord> {
    let header_protocol = r.u32()?;
    let frame_length = r.u32()?;
    r.skip(4)?; // bytes stripped
    let header_len = usize::try_from(r.u32()?).ok()?;
    let header = r.take(header_len)?;
    let mut h = Reader::new(header);
    let ethertype = match header_protocol {
        1 => {
            h.skip(12)?;
            let mut t = h.u16()?;
            // Up to two VLAN tags.
            for _ in 0..2 {
                if t == 0x8100 || t == 0x88a8 {
                    h.skip(2)?;
                    t = h.u16()?;
                }
            }
            t
        }
        11 => 0x0800,
        12 => 0x86dd,
        _ => return None,
    };
    let (src, dst, protocol, l4) = match ethertype {
        0x0800 => {
            let first = h.u8()?;
            if first >> 4 != 4 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            h.skip(1 + 2 + 2)?; // tos, total length, identification
            let frag = h.u16()?;
            h.skip(1)?; // ttl
            let protocol = h.u8()?;
            h.skip(2)?; // checksum
            let src = ipv4(h.take(4)?)?;
            let dst = ipv4(h.take(4)?)?;
            h.skip(ihl.checked_sub(20)?)?;
            // Only the first fragment has the transport header.
            let has_ports = frag & 0x1fff == 0;
            (src, dst, protocol, has_ports)
        }
        0x86dd => {
            let first = h.u32()?;
            if first >> 28 != 6 {
                return None;
            }
            h.skip(2)?; // payload length
            let mut next = h.u8()?;
            h.skip(1)?; // hop limit
            let src = ipv6(h.take(16)?)?;
            let dst = ipv6(h.take(16)?)?;
            // Skip a few extension headers that have the common layout.
            let mut ok = true;
            for _ in 0..4 {
                if matches!(next, 0 | 43 | 60) {
                    let n = h.u8();
                    let len = h.u8();
                    match (n, len) {
                        (Some(n), Some(len)) if h.skip(usize::from(len) * 8 + 6).is_some() => {
                            next = n;
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            (src, dst, next, ok)
        }
        _ => return None,
    };
    let (src_port, dst_port) = if l4 && matches!(protocol, 6 | 17 | 132) {
        match (h.u16(), h.u16()) {
            (Some(s), Some(d)) => (s, d),
            _ => (0, 0),
        }
    } else {
        (0, 0)
    };
    Some(FlowRecord {
        src,
        dst,
        protocol,
        src_port,
        dst_port,
        bytes: u64::from(frame_length),
        packets: 1,
        in_if: 0,
        out_if: 0,
        sampling: 1,
    })
}

fn counter_sample(
    r: &mut Reader<'_>,
    expanded: bool,
    out: &mut Decoded,
) -> Result<(), DecodeError> {
    r.skip(4).ok_or(DecodeError::Truncated)?; // sequence number
    r.skip(if expanded { 8 } else { 4 })
        .ok_or(DecodeError::Truncated)?;
    let records = r.u32().ok_or(DecodeError::Truncated)?;
    for _ in 0..records {
        let Some(kind) = r.u32() else { break };
        let len = r.u32().ok_or(DecodeError::Truncated)?;
        let body = r
            .take(usize::try_from(len).map_err(|_| DecodeError::Truncated)?)
            .ok_or(DecodeError::Truncated)?;
        if kind != GENERIC_INTERFACE {
            continue;
        }
        let mut b = Reader::new(body);
        // ifIndex, ifType, ifSpeed, ifDirection, ifStatus, then ifInOctets and, after the in
        // packet and error counters, ifOutOctets.
        let counters = (|| {
            let index = b.u32()?;
            b.skip(4 + 8 + 4 + 4)?;
            let in_octets = b.u64()?;
            b.skip(4 * 6)?;
            let out_octets = b.u64()?;
            Some(InterfaceCounters {
                interface: index,
                in_octets,
                out_octets,
            })
        })();
        if let Some(c) = counters
            && out.counters.len() < MAX_RECORDS_PER_DATAGRAM
        {
            out.counters.push(c);
        }
    }
    Ok(())
}

/// The address an sFlow datagram names as its agent, for tests and diagnostics.
pub fn agent_address(data: &[u8]) -> Option<IpAddr> {
    let mut r = Reader::new(data);
    if r.u32()? != 5 {
        return None;
    }
    match r.u32()? {
        1 => ipv4(r.take(4)?),
        2 => ipv6(r.take(16)?),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::proto::flow::netflow::tests::Rng;

    fn be32(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    pub(crate) fn record(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be32(kind));
        b.extend(be32(body.len() as u32));
        b.extend(body);
        b
    }

    /// An Ethernet frame header with an IPv4 and TCP or UDP header.
    pub(crate) fn eth_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        sport: u16,
        dport: u16,
        vlan: bool,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 12];
        if vlan {
            h.extend([0x81, 0x00, 0x00, 0x64]);
        }
        h.extend([0x08, 0x00]);
        h.extend([0x45, 0, 0, 100, 0, 1, 0, 0, 64, proto, 0, 0]);
        h.extend(src);
        h.extend(dst);
        h.extend(sport.to_be_bytes());
        h.extend(dport.to_be_bytes());
        h.extend([0u8; 16]);
        h
    }

    pub(crate) fn raw_header_record(frame_len: u32, header: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be32(1)); // ethernet
        b.extend(be32(frame_len));
        b.extend(be32(0));
        b.extend(be32(header.len() as u32));
        b.extend(header);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        record(RAW_PACKET_HEADER, &b)
    }

    pub(crate) fn flow_sample(rate: u32, input: u32, output: u32, records: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be32(1)); // sequence
        b.extend(be32(7)); // source id
        b.extend(be32(rate));
        b.extend(be32(1000));
        b.extend(be32(0));
        b.extend(be32(input));
        b.extend(be32(output));
        b.extend(be32(records.len() as u32));
        for r in records {
            b.extend(r);
        }
        record(1, &b)
    }

    pub(crate) fn counter_record(index: u32, in_octets: u64, out_octets: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be32(index));
        b.extend(be32(6));
        b.extend(1_000_000_000u64.to_be_bytes());
        b.extend(be32(1));
        b.extend(be32(3));
        b.extend(in_octets.to_be_bytes());
        for _ in 0..6 {
            b.extend(be32(0));
        }
        b.extend(out_octets.to_be_bytes());
        for _ in 0..6 {
            b.extend(be32(0));
        }
        record(GENERIC_INTERFACE, &b)
    }

    pub(crate) fn counter_sample(records: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(be32(1));
        b.extend(be32(7));
        b.extend(be32(records.len() as u32));
        for r in records {
            b.extend(r);
        }
        record(2, &b)
    }

    pub(crate) fn datagram(sub_agent: u32, seq: u32, samples: &[Vec<u8>]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(be32(5));
        p.extend(be32(1));
        p.extend([192, 0, 2, 254]);
        p.extend(be32(sub_agent));
        p.extend(be32(seq));
        p.extend(be32(123_456));
        p.extend(be32(samples.len() as u32));
        for s in samples {
            p.extend(s);
        }
        p
    }

    #[test]
    fn a_flow_sample_from_a_packet_header_is_read_with_its_rate() {
        let h = eth_ipv4([192, 0, 2, 1], [198, 51, 100, 7], 6, 51000, 443, false);
        let p = datagram(
            0,
            9,
            &[flow_sample(512, 3, 4, &[raw_header_record(1514, &h)])],
        );
        let got = decode(&p).unwrap();
        assert_eq!(got.records.len(), 1);
        let r = got.records[0];
        assert_eq!(r.src.to_string(), "192.0.2.1");
        assert_eq!((r.protocol, r.src_port, r.dst_port), (6, 51000, 443));
        assert_eq!((r.bytes, r.packets, r.sampling), (1514, 1, 512));
        assert_eq!((r.in_if, r.out_if), (3, 4));
        assert_eq!(
            got.sequence,
            Some(Sequence {
                stream: 0,
                number: 9,
                advance: 1
            })
        );
        assert_eq!(agent_address(&p).unwrap().to_string(), "192.0.2.254");
    }

    #[test]
    fn vlan_tags_and_udp_are_read() {
        let h = eth_ipv4([10, 1, 1, 1], [10, 1, 1, 2], 17, 5353, 53, true);
        let got = decode(&datagram(
            0,
            1,
            &[flow_sample(1, 0, 0, &[raw_header_record(90, &h)])],
        ))
        .unwrap();
        assert_eq!((got.records[0].protocol, got.records[0].dst_port), (17, 53));
    }

    #[test]
    fn a_sampled_ipv4_record_is_read_and_a_cut_header_keeps_the_flow() {
        let mut b = Vec::new();
        b.extend(be32(700));
        b.extend(be32(6));
        b.extend([192, 0, 2, 1]);
        b.extend([192, 0, 2, 2]);
        b.extend(be32(1234));
        b.extend(be32(80));
        b.extend(be32(0));
        b.extend(be32(0));
        let got = decode(&datagram(
            0,
            1,
            &[flow_sample(100, 1, 2, &[record(SAMPLED_IPV4, &b)])],
        ))
        .unwrap();
        assert_eq!((got.records[0].bytes, got.records[0].dst_port), (700, 80));
        // The captured header ends after the IP header: no ports, still a flow.
        let h = eth_ipv4([1, 2, 3, 4], [5, 6, 7, 8], 6, 1, 2, false);
        let cut = &h[..14 + 20];
        let got = decode(&datagram(
            0,
            1,
            &[flow_sample(1, 0, 0, &[raw_header_record(64, cut)])],
        ))
        .unwrap();
        assert_eq!((got.records[0].src_port, got.records[0].dst_port), (0, 0));
        assert_eq!(got.records[0].protocol, 6);
    }

    #[test]
    fn sampled_ipv6_is_read() {
        let mut b = Vec::new();
        b.extend(be32(120));
        b.extend(be32(17));
        b.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        b.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        b.extend(be32(5000));
        b.extend(be32(53));
        b.extend(be32(0));
        b.extend(be32(0));
        let got = decode(&datagram(
            0,
            1,
            &[flow_sample(8, 1, 2, &[record(SAMPLED_IPV6, &b)])],
        ))
        .unwrap();
        assert_eq!(got.records[0].dst.to_string(), "2001:db8::2");
    }

    #[test]
    fn counter_samples_give_the_interface_octets() {
        let p = datagram(
            0,
            2,
            &[counter_sample(&[counter_record(
                3,
                123_456_789_012,
                987_654_321,
            )])],
        );
        let got = decode(&p).unwrap();
        assert_eq!(
            got.counters,
            vec![InterfaceCounters {
                interface: 3,
                in_octets: 123_456_789_012,
                out_octets: 987_654_321
            }]
        );
        assert!(got.records.is_empty());
    }

    #[test]
    fn expanded_samples_and_unknown_samples() {
        // Expanded flow sample: source id has a type and an index, interfaces a format and value.
        let h = eth_ipv4([1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2, false);
        let rec = raw_header_record(100, &h);
        let mut b = Vec::new();
        b.extend(be32(1));
        b.extend(be32(0));
        b.extend(be32(7));
        b.extend(be32(64));
        b.extend(be32(0));
        b.extend(be32(0));
        b.extend(be32(0)); // input format
        b.extend(be32(11));
        b.extend(be32(1)); // output format: a vlan, so unknown
        b.extend(be32(22));
        b.extend(be32(1));
        b.extend(&rec);
        let unknown = record(9999, &[1, 2, 3, 4]);
        let got = decode(&datagram(0, 1, &[record(3, &b), unknown])).unwrap();
        assert_eq!((got.records[0].in_if, got.records[0].out_if), (11, 0));
        assert_eq!(got.records[0].sampling, 64);
    }

    #[test]
    fn a_sample_count_larger_than_the_data_ends_quietly_or_errors() {
        let mut p = datagram(0, 1, &[]);
        p[27] = 50; // fifty samples announced, none present
        assert!(decode(&p).is_ok());
        let mut p = datagram(0, 1, &[]);
        p[27] = 1;
        p.extend(be32(1));
        p.extend(be32(1_000_000));
        assert_eq!(decode(&p), Err(DecodeError::Truncated));
    }

    #[test]
    fn wrong_versions_and_addresses_are_errors() {
        assert_eq!(decode(&[]), Err(DecodeError::Truncated));
        assert_eq!(decode(&be32(4)), Err(DecodeError::Version));
        let mut p = datagram(0, 1, &[]);
        p[7] = 9;
        assert!(matches!(decode(&p), Err(DecodeError::Malformed(_))));
    }

    fn seeds() -> Vec<Vec<u8>> {
        let h = eth_ipv4([192, 0, 2, 1], [198, 51, 100, 7], 6, 51000, 443, true);
        vec![
            datagram(
                0,
                9,
                &[
                    flow_sample(512, 3, 4, &[raw_header_record(1514, &h)]),
                    counter_sample(&[counter_record(3, 1, 2)]),
                ],
            ),
            datagram(1, 1, &[flow_sample(1, 0, 0, &[])]),
        ]
    }

    #[test]
    fn every_truncation_of_a_valid_datagram_is_handled() {
        for p in seeds() {
            for cut in 0..p.len() {
                let _ = decode(&p[..cut]);
            }
        }
    }

    #[test]
    fn mutated_and_random_datagrams_never_panic() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let seeds = seeds();
        for _ in 0..40_000 {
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
            let _ = decode(&p);
        }
        for _ in 0..40_000 {
            let n = (rng.next() % 400) as usize;
            let mut p: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            if rng.next().is_multiple_of(2) && p.len() >= 8 {
                p[..4].copy_from_slice(&be32(5));
                p[4..8].copy_from_slice(&be32(1 + (rng.next() % 2) as u32));
            }
            let _ = decode(&p);
        }
    }
}
