//! The traceroute, TCP port range and QoS sensors over the real clients, on the loopback
//! interface: real sockets, the real reflector, a UDP echo and a lossy one.
//!
//! The traceroute tests need the same permission the ping sensor needs for ICMP (the
//! `net.ipv4.ping_group_range` setting); where the system does not allow it they say so and
//! return, because that is the host and not the code.

mod common;

use common::*;
use probeward_model::{FailureKind, PollOutcome, PollTarget};
use probeward_sensors::proto::qos::serve_reflector;
use probeward_sensors::{Clients, PollContext};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;

fn ctx() -> PollContext {
    PollContext {
        target: PollTarget {
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            hostname: None,
        },
        credential: None,
        timeout: Duration::from_secs(8),
        now: chrono::Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value) -> probeward_sensors::PollOutput {
    build(kind, params).poll(&ctx(), None).await
}

// ----------------------------------------------------------------------------- traceroute

/// `None` with a line of explanation when this host does not let an unprivileged process use
/// the ICMP datagram socket.
fn icmp_allowed(test: &str) -> bool {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ping_group_range").unwrap_or_default();
    let mut it = range
        .split_whitespace()
        .filter_map(|n| n.parse::<u32>().ok());
    let (lo, hi) = (it.next().unwrap_or(1), it.next().unwrap_or(0));
    let gid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Gid:"))
                .and_then(|l| l.split_whitespace().next().map(str::to_owned))
        })
        .and_then(|g| g.parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    let ok = lo <= gid && gid <= hi;
    if !ok {
        println!("{test}: ping_group_range does not include this process, ICMP test not run");
    }
    ok
}

#[tokio::test]
async fn traceroute_over_udp_reaches_the_loopback_in_one_hop() {
    let out = poll("traceroute", json!({"method": "udp"})).await;
    assert_eq!(value(&out, "reached"), 1.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "hop_count"), 1.0);
    assert_eq!(value(&out, "silent_hops"), 0.0);
    assert_eq!(verdict(&out), None);
    assert!(value(&out, "rtt_ms") < 500.0);
}

#[tokio::test]
async fn traceroute_over_icmp_reaches_the_loopback_in_one_hop() {
    if !icmp_allowed("traceroute_over_icmp") {
        return;
    }
    let out = poll("traceroute", json!({"method": "icmp"})).await;
    assert_eq!(value(&out, "reached"), 1.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "hop_count"), 1.0);
}

#[tokio::test]
async fn traceroute_expected_hop_on_the_loopback_path() {
    // The only hop is the target itself, so it is on the path.
    let out = poll(
        "traceroute",
        json!({"method": "udp", "expected_hop": "127.0.0.1"}),
    )
    .await;
    assert_eq!(value(&out, "expected_hop_in_path"), 1.0);
    let out = poll(
        "traceroute",
        json!({"method": "udp", "expected_hop": "192.0.2.1"}),
    )
    .await;
    assert_eq!(value(&out, "expected_hop_in_path"), 0.0);
    assert_eq!(verdict(&out), Some(probeward_model::Health::Down));
}

// ---------------------------------------------------------------------- TCP port range

#[tokio::test]
async fn the_port_range_tells_listening_ports_from_closed_ones() {
    // Two listeners, and two ports that were open a moment ago and are not now.
    let a = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let b = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gone1 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gone2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let ports: Vec<u16> = [&a, &b, &gone1, &gone2]
        .iter()
        .map(|l| l.local_addr().expect("address").port())
        .collect();
    drop(gone1);
    drop(gone2);
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let out = poll(
        "tcp_port_range",
        json!({
            "ports": list,
            "expected_open": format!("{},{}", ports[0], ports[1]),
            "expected_closed": format!("{},{}", ports[2], ports[3]),
        }),
    )
    .await;
    assert_eq!(value(&out, "open_count"), 2.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "closed_count"), 2.0);
    assert_eq!(value(&out, "filtered_count"), 0.0);
    assert_eq!(value(&out, "unexpected_count"), 0.0);
    assert_eq!(verdict(&out), None);

    // With one listener gone, one port is open.
    drop(b);
    let out = poll(
        "tcp_port_range",
        json!({"ports": list, "expected_open": ports[0].to_string()}),
    )
    .await;
    assert_eq!(value(&out, "open_count"), 1.0);
    drop(a);
}

// ------------------------------------------------------------------------------------ QoS

async fn spawn_reflector() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = sock.local_addr().expect("address").port();
    tokio::spawn(serve_reflector(sock));
    port
}

/// A UDP echo that drops every `drop_every`th datagram (0 for none) and returns the rest
/// unchanged.
async fn spawn_echo(drop_every: u32) -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = sock.local_addr().expect("address").port();
    let seen = Arc::new(AtomicU32::new(0));
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let k = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if drop_every != 0 && k.is_multiple_of(drop_every) {
                continue;
            }
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    port
}

#[tokio::test]
async fn qos_against_the_reflector_measures_both_directions_on_one_clock() {
    let port = spawn_reflector().await;
    let out = poll(
        "qos",
        json!({"port": port, "count": 30, "interval_ms": 5, "one_way": true}),
    )
    .await;
    assert_eq!(value(&out, "loss_pct"), 0.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "out_of_order"), 0.0);
    assert!(value(&out, "rtt_avg_ms") < 50.0);
    assert_eq!(value(&out, "forward_loss_pct"), 0.0);
    assert_eq!(value(&out, "return_loss_pct"), 0.0);
    // Both ends read the same clock, so the offset is nothing and the two delays add up to
    // the round trip, give or take the time the reflector held the packet.
    assert!(value(&out, "clock_offset_ms").abs() < 5.0);
    let sum = value(&out, "forward_delay_ms") + value(&out, "return_delay_ms");
    assert!((sum - value(&out, "rtt_avg_ms")).abs() < 5.0, "{sum}");
    assert!(value(&out, "forward_delay_ms") >= 0.0);
}

#[tokio::test]
async fn qos_against_a_plain_echo_measures_loss_and_refuses_one_way() {
    let port = spawn_echo(4).await;
    let out = poll(
        "qos",
        json!({"port": port, "count": 40, "interval_ms": 2, "reply_wait_ms": 300}),
    )
    .await;
    assert_eq!(value(&out, "loss_pct"), 25.0, "{:?}", out.outcome);
    assert!(value(&out, "rtt_avg_ms") < 50.0);

    let port = spawn_echo(0).await;
    let out = poll(
        "qos",
        json!({"port": port, "count": 10, "interval_ms": 2, "one_way": true}),
    )
    .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("plain UDP echo"), "{m}");
}

#[tokio::test]
async fn qos_with_nothing_listening_says_so() {
    // Bind and drop to find a UDP port nothing uses.
    let port = {
        let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        s.local_addr().expect("address").port()
    };
    let out = poll(
        "qos",
        json!({"port": port, "count": 5, "interval_ms": 5, "reply_wait_ms": 300}),
    )
    .await;
    match out.outcome {
        PollOutcome::Failed { kind, message } => {
            assert_eq!(kind, FailureKind::Unreachable, "{message}");
            assert!(message.contains("nothing is listening"), "{message}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[tokio::test]
async fn the_reflector_ignores_strangers_and_never_answers_with_more_than_it_was_sent() {
    let port = spawn_reflector().await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    sock.connect(("127.0.0.1", port)).await.expect("connect");
    // Not our packet, and too short: no answer.
    sock.send(b"hello").await.expect("send");
    let mut buf = [0u8; 2048];
    let r = tokio::time::timeout(Duration::from_millis(200), sock.recv(&mut buf)).await;
    assert!(r.is_err(), "a stranger's datagram got an answer");
    // A real request of 200 bytes gets an answer of 200 bytes.
    let mut p = vec![0u8; 200];
    p[0..4].copy_from_slice(b"PWQ1");
    p[4] = 1;
    sock.send(&p).await.expect("send");
    let n = tokio::time::timeout(Duration::from_secs(1), sock.recv(&mut buf))
        .await
        .expect("an answer")
        .expect("recv");
    assert_eq!(n, 200);
    assert_eq!(buf[4], 2, "marked as an answer");
}
