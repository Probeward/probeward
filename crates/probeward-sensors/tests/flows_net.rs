//! The flow collectors on real sockets: NetFlow v5, v9, IPFIX and sFlow datagrams sent to the
//! loopback address, read by the same code that listens on UDP 2055 and 6343 in production.
//! The datagrams are built by hand here, byte by byte.

use chrono::Utc;
use probeward_sensors::proto::flow::store::{FlowLimits, Scope};
use probeward_sensors::proto::flow::{
    FlowBatch, FlowClient, FlowKind, FlowListenConfig, FlowQuery, SystemFlows,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn limits() -> FlowLimits {
    FlowLimits {
        // Intervals of one second, so a test waits for one to end and not for a minute.
        interval_secs: 1,
        ..FlowLimits::default()
    }
}

fn config(limits: FlowLimits) -> FlowListenConfig {
    FlowListenConfig {
        netflow: SocketAddr::new(LOOPBACK, 0),
        sflow: SocketAddr::new(LOOPBACK, 0),
        limits,
    }
}

fn query(kind: FlowKind) -> FlowQuery {
    FlowQuery {
        kind,
        exporters: vec![LOOPBACK],
        scope: Scope::ALL,
        now: Utc::now(),
        window_secs: 60,
        sampling: None,
    }
}

fn port_of(b: &FlowBatch) -> SocketAddr {
    b.listening
        .iter()
        .find_map(|l| l.strip_prefix("udp "))
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| panic!("no listener in {:?}", b.listening))
}

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// NetFlow v5 with one flow: 10.1.1.1:51000 to 10.1.1.2:443 over TCP.
fn v5(bytes: u32, seq: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(be16(5));
    p.extend(be16(1));
    p.extend(be32(1000));
    p.extend(be32(1_800_000_000));
    p.extend(be32(0));
    p.extend(be32(seq));
    p.extend([0, 0, 0, 0]);
    p.extend([10, 1, 1, 1]);
    p.extend([10, 1, 1, 2]);
    p.extend([0, 0, 0, 0]);
    p.extend(be16(3));
    p.extend(be16(4));
    p.extend(be32(7));
    p.extend(be32(bytes));
    p.extend(be32(0));
    p.extend(be32(0));
    p.extend(be16(51000));
    p.extend(be16(443));
    p.extend([0, 0x18]);
    p.push(6);
    p.extend([0; 10]);
    p
}

/// IPFIX: a template (id 256) and a data set in one message, or only the data set.
fn ipfix(with_template: bool, bytes: u32) -> Vec<u8> {
    let mut sets = Vec::new();
    if with_template {
        let mut t = Vec::new();
        t.extend(be16(256));
        t.extend(be16(4));
        for (id, len) in [(8u16, 4u16), (12, 4), (1, 4), (4, 1)] {
            t.extend(be16(id));
            t.extend(be16(len));
        }
        sets.extend(be16(2));
        sets.extend(be16(4 + t.len() as u16));
        sets.extend(t);
    }
    let mut d = Vec::new();
    d.extend([10, 2, 2, 1]);
    d.extend([10, 2, 2, 2]);
    d.extend(be32(bytes));
    d.push(17);
    sets.extend(be16(256));
    sets.extend(be16(4 + d.len() as u16));
    sets.extend(d);
    let mut p = Vec::new();
    p.extend(be16(10));
    p.extend(be16(16 + sets.len() as u16));
    p.extend(be32(1_800_000_000));
    p.extend(be32(1));
    p.extend(be32(0));
    p.extend(sets);
    p
}

/// An sFlow datagram with one flow sample (rate 1 in 100) of a 1,000 byte frame, and one
/// counter sample for interface 3.
fn sflow(seq: u32, in_octets: u64) -> Vec<u8> {
    let mut hdr = vec![0u8; 12];
    hdr.extend([0x08, 0x00]);
    hdr.extend([0x45, 0, 0, 100, 0, 1, 0, 0, 64, 6, 0, 0]);
    hdr.extend([10, 3, 3, 1]);
    hdr.extend([10, 3, 3, 2]);
    hdr.extend(be16(40000));
    hdr.extend(be16(22));
    hdr.extend([0u8; 16]);
    let mut raw = Vec::new();
    raw.extend(be32(1));
    raw.extend(be32(1000));
    raw.extend(be32(0));
    raw.extend(be32(hdr.len() as u32));
    raw.extend(&hdr);
    let mut rec = Vec::new();
    rec.extend(be32(1));
    rec.extend(be32(raw.len() as u32));
    rec.extend(raw);
    let mut fs = Vec::new();
    for v in [1u32, 7, 100, 5000, 0, 3, 4, 1] {
        fs.extend(be32(v));
    }
    fs.extend(rec);
    let mut counters = Vec::new();
    counters.extend(be32(3));
    counters.extend(be32(6));
    counters.extend(1_000_000_000u64.to_be_bytes());
    counters.extend(be32(1));
    counters.extend(be32(3));
    counters.extend(in_octets.to_be_bytes());
    counters.extend([0u8; 24]);
    counters.extend(0u64.to_be_bytes());
    counters.extend([0u8; 24]);
    let mut crec = Vec::new();
    crec.extend(be32(1));
    crec.extend(be32(counters.len() as u32));
    crec.extend(counters);
    let mut cs = Vec::new();
    for v in [1u32, 7, 1] {
        cs.extend(be32(v));
    }
    cs.extend(crec);
    let mut p = Vec::new();
    for v in [5u32, 1] {
        p.extend(be32(v));
    }
    p.extend([192, 0, 2, 1]);
    for v in [0u32, seq, 1000, 2] {
        p.extend(be32(v));
    }
    p.extend(be32(1));
    p.extend(be32(fs.len() as u32));
    p.extend(fs);
    p.extend(be32(2));
    p.extend(be32(cs.len() as u32));
    p.extend(cs);
    p
}

/// Wait until just after the next second begins, so what is sent next lands in one interval.
async fn align() {
    let ms = 1000 - u64::from(Utc::now().timestamp_subsec_millis());
    tokio::time::sleep(Duration::from_millis(ms + 100)).await;
}

async fn sender() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(LOOPBACK, 0))
        .await
        .expect("bind a sender")
}

/// Fetch until the finished intervals hold `want` bytes or a few seconds pass.
async fn until_bytes(r: &SystemFlows, kind: FlowKind, want: u64) -> FlowBatch {
    let mut last = None;
    for _ in 0..80 {
        let b = r.fetch(&query(kind)).await.expect("fetch");
        let got: u64 = b
            .exporters
            .iter()
            .flat_map(|e| &e.intervals)
            .map(|i| i.totals.bytes)
            .sum();
        if got >= want {
            return b;
        }
        last = Some(b);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("wanted {want} bytes, have {last:?}");
}

#[tokio::test]
async fn netflow_v5_and_ipfix_arrive_on_one_port_from_watched_exporters_only() {
    let r = SystemFlows::new(config(limits()));
    // The first fetch opens the port and starts watching the loopback address.
    let b = r.fetch(&query(FlowKind::Netflow)).await.expect("listen");
    let to = port_of(&b);
    let s = sender().await;
    align().await;
    for i in 0..3 {
        s.send_to(&v5(1000, i), to).await.expect("send");
    }
    // IPFIX data before its template is counted, not read; with the template it is.
    s.send_to(&ipfix(false, 500), to).await.expect("send");
    s.send_to(&ipfix(true, 500), to).await.expect("send");
    s.send_to(&ipfix(false, 500), to).await.expect("send");
    s.send_to(b"not a flow datagram", to).await.expect("send");
    let b = until_bytes(&r, FlowKind::Netflow, 4000).await;
    let e = &b.exporters[0];
    let total: u64 = e.intervals.iter().map(|i| i.totals.bytes).sum();
    assert_eq!(total, 4000, "3 v5 flows of 1000 and 2 IPFIX flows of 500");
    let flows: u64 = e.intervals.iter().map(|i| i.flows).sum();
    assert_eq!(flows, 5);
    assert_eq!(e.undecoded, 1);
    assert_eq!(e.unreadable, 1);
    assert!(e.last_flow.is_some());
    let iv = e
        .intervals
        .iter()
        .find(|i| i.totals.bytes >= 3000)
        .expect("the v5 interval");
    assert_eq!(iv.sources[0].0.to_string(), "10.1.1.1");
    assert_eq!(iv.conversations[0].0.port, 443);
}

#[tokio::test]
async fn sflow_samples_are_scaled_and_counters_are_followed() {
    let r = SystemFlows::new(config(limits()));
    let mut q = query(FlowKind::Sflow);
    q.scope = Scope::interface(3, probeward_sensors::proto::flow::store::Direction::Either);
    let b = r.fetch(&q).await.expect("listen");
    let to = port_of(&b);
    let s = sender().await;
    align().await;
    s.send_to(&sflow(1, 1_000), to).await.expect("send");
    s.send_to(&sflow(2, 9_000), to).await.expect("send");
    // A gap in the sequence is a loss.
    s.send_to(&sflow(5, 9_500), to).await.expect("send");
    let mut got = None;
    let mut last = None;
    for _ in 0..80 {
        // The query carries the time of the poll, so each poll is a new one.
        let b = r
            .fetch(&FlowQuery {
                now: Utc::now(),
                ..q.clone()
            })
            .await
            .expect("fetch");
        last = Some(b.clone());
        let bytes: u64 = b.exporters[0]
            .intervals
            .iter()
            .map(|i| i.totals.bytes)
            .sum();
        if b.exporters[0].lost >= 2 && bytes >= 300_000 {
            got = Some(b);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let b = got.unwrap_or_else(|| panic!("three datagrams read: {:?}", last));
    let e = &b.exporters[0];
    let bytes: u64 = e.intervals.iter().map(|i| i.totals.bytes).sum();
    assert_eq!(
        bytes,
        3 * 1000 * 100,
        "three samples of 1,000 bytes at 1 in 100"
    );
    let octets: u64 = e.intervals.iter().map(|i| i.in_octets).sum();
    assert_eq!(octets, 8_500, "the counters moved from 1,000 to 9,500");
    assert_eq!(e.lost, 2);
    assert_eq!(e.sampling, Some(100));
}

#[tokio::test]
async fn an_exporter_nobody_watches_is_ignored() {
    let r = SystemFlows::new(config(limits()));
    // Ask about another address only: the sender's own is not watched.
    let mut q = query(FlowKind::Netflow);
    q.exporters = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))];
    let b = r.fetch(&q).await.expect("listen");
    let to = port_of(&b);
    let s = sender().await;
    for i in 0..5 {
        s.send_to(&v5(1000, i), to).await.expect("send");
    }
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let b = r.fetch(&query(FlowKind::Netflow)).await.expect("fetch");
    assert!(b.exporters[0].intervals.is_empty());
    assert!(b.exporters[0].last_flow.is_none());
    assert!(!b.exporters[0].intervals.iter().any(|i| i.flows > 0));
}

#[tokio::test]
async fn a_flood_is_cut_by_the_rate_limit_and_counted() {
    let r = SystemFlows::new(config(FlowLimits {
        rate_per_sec: 1.0,
        burst: 10,
        ..limits()
    }));
    let b = r.fetch(&query(FlowKind::Netflow)).await.expect("listen");
    let to = port_of(&b);
    let s = sender().await;
    for i in 0..100 {
        s.send_to(&v5(10, i), to).await.expect("send");
    }
    let mut dropped = 0;
    for _ in 0..80 {
        let b = r.fetch(&query(FlowKind::Netflow)).await.expect("fetch");
        dropped = b.exporters[0].dropped;
        if dropped >= 80 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!((80..=90).contains(&dropped), "{dropped} dropped");
}

#[tokio::test]
async fn a_port_another_program_holds_is_a_configuration_failure_that_says_so() {
    let first = SystemFlows::new(config(limits()));
    let b = first
        .fetch(&query(FlowKind::Netflow))
        .await
        .expect("listen");
    let taken = port_of(&b);
    let second = SystemFlows::new(FlowListenConfig {
        netflow: taken,
        ..config(limits())
    });
    let e = second
        .fetch(&query(FlowKind::Netflow))
        .await
        .expect_err("the port is taken");
    assert!(e.message.contains("PROBEWARD_FLOW_LISTEN"), "{}", e.message);
    assert!(e.message.contains("another program"), "{}", e.message);
    // The other kind is not affected.
    second
        .fetch(&query(FlowKind::Sflow))
        .await
        .expect("sflow listens");
}

#[tokio::test]
async fn too_many_exporters_is_a_configuration_failure() {
    let r = SystemFlows::new(config(FlowLimits {
        max_exporters: 1,
        ..limits()
    }));
    r.fetch(&query(FlowKind::Netflow)).await.expect("one");
    let mut q = query(FlowKind::Netflow);
    q.exporters = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))];
    let e = r.fetch(&q).await.expect_err("a second exporter");
    assert!(
        e.message.contains("PROBEWARD_FLOW_EXPORTERS"),
        "{}",
        e.message
    );
}
