//! The traceroute, TCP port range and QoS sensors against scripted protocol fakes.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::qos::{QosReply, QosResult, Reflected};
use probeward_sensors::proto::tcp::{PortState, TcpClient, TcpConnection};
use probeward_sensors::proto::traceroute::{TraceHop, TraceMethod, TraceResult, TraceStop};
use probeward_sensors::testing::{FakeQos, FakeTcp, Fakes};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("address")
}

const TARGET: &str = "192.0.2.10";

fn hop(ttl: u8, addr: Option<&str>, rtt_ms: u64) -> TraceHop {
    TraceHop {
        ttl,
        addr: addr.map(ip),
        rtt: addr.map(|_| Duration::from_millis(rtt_ms)),
    }
}

// ----------------------------------------------------------------------------- traceroute

fn path(hops: &[Option<&str>], stop: TraceStop) -> TraceResult {
    TraceResult {
        hops: hops
            .iter()
            .enumerate()
            .map(|(i, a)| hop(u8::try_from(i + 1).expect("small"), *a, 2 * (i as u64 + 1)))
            .collect(),
        stop,
    }
}

fn traced(f: &mut Fakes, r: TraceResult) {
    f.traceroute = Arc::new(probeward_sensors::testing::FakeTraceroute::new(Ok(r)));
}

#[tokio::test]
async fn traceroute_reports_the_hop_count_and_where_the_target_answered() {
    let mut f = Fakes::new();
    traced(
        &mut f,
        path(
            &[Some("192.0.2.1"), None, Some("198.51.100.7"), Some(TARGET)],
            TraceStop::Reached,
        ),
    );
    let out = build("traceroute", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "hop_count"), 4.0);
    assert_eq!(value(&out, "reached"), 1.0);
    assert_eq!(value(&out, "silent_hops"), 1.0);
    assert_eq!(value(&out, "rtt_ms"), 8.0);
    assert_eq!(value(&out, "path_changed"), 0.0, "nothing to compare with");
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("4 hops away"), "{}", message(&out));
    assert_channels_declared("traceroute", &out);
}

#[tokio::test]
async fn traceroute_passes_the_parameters_to_the_client_and_stays_inside_the_poll_timeout() {
    let mut f = Fakes::new();
    traced(&mut f, path(&[Some(TARGET)], TraceStop::Reached));
    let ctx = f.ctx(None, t0());
    build(
        "traceroute",
        json!({"method": "udp", "max_hops": 12, "hop_timeout_ms": 400, "max_silent_hops": 3, "udp_port": 40000}),
    )
    .poll(&ctx, None)
    .await;
    let seen = f.traceroute.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, TraceMethod::Udp);
    assert_eq!(seen[0].max_hops, 12);
    assert_eq!(seen[0].hop_timeout, Duration::from_millis(400));
    assert_eq!(seen[0].max_silent, 3);
    assert_eq!(seen[0].udp_port, 40000);
    assert!(
        seen[0].deadline < ctx.timeout,
        "room is left for the answer"
    );
    assert_eq!(seen[0].addr, ip(TARGET));
}

#[tokio::test]
async fn traceroute_notices_a_changed_path_once() {
    let mut f = Fakes::new();
    let s = build("traceroute", json!({}));
    traced(
        &mut f,
        path(&[Some("192.0.2.1"), Some(TARGET)], TraceStop::Reached),
    );
    let first = s.poll(&f.ctx(None, t0()), None).await;
    assert_eq!(value(&first, "path_changed"), 0.0);

    traced(
        &mut f,
        path(&[Some("192.0.2.200"), Some(TARGET)], TraceStop::Reached),
    );
    let second = s.poll(&f.ctx(None, at(60)), first.state.clone()).await;
    assert_eq!(value(&second, "path_changed"), 1.0);
    assert!(message(&second).contains("path changed"));
    assert_eq!(verdict(&second), None, "a changed path is not a failure");

    let third = s.poll(&f.ctx(None, at(120)), second.state.clone()).await;
    assert_eq!(
        value(&third, "path_changed"),
        0.0,
        "the new path is the baseline"
    );
}

#[tokio::test]
async fn a_hop_that_goes_silent_is_not_a_changed_path_but_a_different_length_is() {
    let mut f = Fakes::new();
    let s = build("traceroute", json!({}));
    traced(
        &mut f,
        path(
            &[Some("192.0.2.1"), Some("192.0.2.2"), Some(TARGET)],
            TraceStop::Reached,
        ),
    );
    let first = s.poll(&f.ctx(None, t0()), None).await;
    traced(
        &mut f,
        path(&[Some("192.0.2.1"), None, Some(TARGET)], TraceStop::Reached),
    );
    let second = s.poll(&f.ctx(None, at(60)), first.state.clone()).await;
    assert_eq!(value(&second, "path_changed"), 0.0);
    traced(
        &mut f,
        path(&[Some("192.0.2.1"), Some(TARGET)], TraceStop::Reached),
    );
    let third = s.poll(&f.ctx(None, at(120)), second.state.clone()).await;
    assert_eq!(value(&third, "path_changed"), 1.0);
}

#[tokio::test]
async fn an_unreached_target_is_down_with_the_farthest_answer_in_the_message() {
    let mut f = Fakes::new();
    traced(
        &mut f,
        path(
            &[Some("192.0.2.1"), Some("198.51.100.7"), None, None, None],
            TraceStop::Silent,
        ),
    );
    let out = build("traceroute", json!({"max_silent_hops": 3}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "reached"), 0.0);
    assert_eq!(
        value(&out, "hop_count"),
        2.0,
        "the farthest hop that answered"
    );
    assert_eq!(value(&out, "silent_hops"), 3.0);
    let m = message(&out);
    assert!(m.contains("was not reached"), "{m}");
    assert!(m.contains("3 hops in a row did not answer"), "{m}");
    assert!(m.contains("198.51.100.7"), "{m}");
}

#[tokio::test]
async fn a_router_that_refuses_the_probe_is_named() {
    let mut f = Fakes::new();
    traced(
        &mut f,
        path(
            &[Some("192.0.2.1")],
            TraceStop::Blocked {
                by: ip("192.0.2.1"),
                why: "administratively prohibited".into(),
            },
        ),
    );
    let out = build("traceroute", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("192.0.2.1 said administratively prohibited"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn an_expected_hop_must_be_on_the_path() {
    let mut f = Fakes::new();
    traced(
        &mut f,
        path(&[Some("192.0.2.1"), Some(TARGET)], TraceStop::Reached),
    );
    let present = build("traceroute", json!({"expected_hop": "192.0.2.1"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&present, "expected_hop_in_path"), 1.0);
    assert_eq!(verdict(&present), None);

    let missing = build("traceroute", json!({"expected_hop": "203.0.113.9"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&missing, "expected_hop_in_path"), 0.0);
    assert_eq!(verdict(&missing), Some(Health::Down));
    assert!(
        message(&missing).contains("203.0.113.9 is not on the path"),
        "{}",
        message(&missing)
    );
    assert_eq!(value(&missing, "reached"), 1.0, "it still got there");

    let none = build("traceroute", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert!(!channels(&none).contains_key("expected_hop_in_path"));
}

#[tokio::test]
async fn traceroute_errors_are_passed_on_and_keep_the_previous_path() {
    let mut f = Fakes::new();
    traced(&mut f, path(&[Some(TARGET)], TraceStop::Reached));
    let s = build("traceroute", json!({}));
    let first = s.poll(&f.ctx(None, t0()), None).await;
    f.traceroute.set(Err(ProtoError::unreachable("no socket")));
    let failed = s.poll(&f.ctx(None, at(60)), first.state.clone()).await;
    assert_eq!(failure(&failed).0, FailureKind::Unreachable);
    assert_eq!(failed.state, first.state);
}

// ------------------------------------------------------------------------ TCP port range

/// Answers by port and counts how many connections are in flight at once.
struct Slow {
    in_flight: AtomicUsize,
    most: AtomicUsize,
    open: Vec<u16>,
}

#[async_trait::async_trait]
impl TcpClient for Slow {
    async fn connect(
        &self,
        _: SocketAddr,
        _: Duration,
        _: Option<probeward_sensors::proto::tcp::BannerRead>,
    ) -> Result<TcpConnection, ProtoError> {
        Err(ProtoError::internal("only probe is used"))
    }

    async fn probe(&self, addr: SocketAddr, _: Duration) -> PortState {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(15)).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        if self.open.contains(&addr.port()) {
            PortState::Open(Duration::from_millis(1))
        } else {
            PortState::Closed
        }
    }
}

fn fake_tcp(open: &[u16], filtered: &[u16]) -> FakeTcp {
    let mut t = FakeTcp::default();
    for p in open {
        t = t.open(*p, Duration::from_millis(4), None);
    }
    for p in filtered {
        t = t.fail(
            *p,
            ProtoError::timeout(format!("connect to {p}: timed out")),
        );
    }
    t
}

#[tokio::test]
async fn the_port_range_is_counted_as_open_closed_and_filtered() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(fake_tcp(&[22, 80], &[443]));
    let out = build("tcp_port_range", json!({"ports": "20-25,80,443"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "open_count"), 2.0);
    assert_eq!(value(&out, "closed_count"), 5.0, "20, 21, 23, 24 and 25");
    assert_eq!(value(&out, "filtered_count"), 1.0);
    assert_eq!(value(&out, "connect_avg_ms"), 4.0);
    assert!(!channels(&out).contains_key("unexpected_count"));
    assert_eq!(verdict(&out), None, "without expectations it only counts");
    let m = message(&out);
    assert!(m.starts_with("2 of 8 ports open (22, 80)"), "{m}");
    assert_channels_declared("tcp_port_range", &out);
}

#[tokio::test]
async fn ports_that_must_be_open_are_checked_and_named() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(fake_tcp(&[22, 80], &[443]));
    let ok = build(
        "tcp_port_range",
        json!({"ports": "22,80,443,3389", "expected_open": "22,80"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&ok), None);
    assert_eq!(value(&ok, "unexpected_count"), 0.0);

    let bad = build(
        "tcp_port_range",
        json!({"ports": "22,80,443,3389", "expected_open": "22,443,3389"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    assert_eq!(value(&bad, "unexpected_count"), 2.0);
    let m = message(&bad);
    assert!(
        m.contains("expected open but not: 443 filtered, 3389 closed"),
        "{m}"
    );
}

#[tokio::test]
async fn ports_that_must_not_be_open_are_checked_and_closed_or_filtered_both_pass() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(fake_tcp(&[22, 23], &[445]));
    let out = build(
        "tcp_port_range",
        json!({"ports": "22,23,445", "expected_open": "22", "expected_closed": "23,445"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "unexpected_count"), 1.0);
    assert!(
        message(&out).contains("open but should not be: 23"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn others_closed_means_only_the_expected_ports_may_be_open() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(fake_tcp(&[22, 8080], &[]));
    let strict = json!({"ports": "20-25,8080", "expected_open": "22", "others_closed": true});
    let out = build("tcp_port_range", strict)
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("open but should not be: 8080"),
        "{}",
        message(&out)
    );

    f.tcp = Arc::new(fake_tcp(&[22], &[]));
    let strict = json!({"ports": "20-25,8080", "expected_open": "22", "others_closed": true});
    let out = build("tcp_port_range", strict)
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "unexpected_count"), 0.0);
}

#[tokio::test]
async fn the_number_of_connections_in_flight_never_exceeds_the_concurrency() {
    let f = Fakes::new();
    let slow = Arc::new(Slow {
        in_flight: AtomicUsize::new(0),
        most: AtomicUsize::new(0),
        open: vec![5, 6],
    });
    let mut ctx = f.ctx(None, t0());
    ctx.clients.tcp = slow.clone();
    let out = build("tcp_port_range", json!({"ports": "1-40", "concurrency": 8}))
        .poll(&ctx, None)
        .await;
    assert_eq!(value(&out, "open_count"), 2.0);
    assert_eq!(value(&out, "closed_count"), 38.0);
    let most = slow.most.load(Ordering::SeqCst);
    assert_eq!(most, 8, "all the slots are used and none is exceeded");
}

#[tokio::test]
async fn too_many_ports_for_the_poll_timeout_is_a_configuration_failure() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(fake_tcp(&[], &[]));
    let mut ctx = f.ctx(None, t0());
    ctx.timeout = Duration::from_millis(500);
    let out = build(
        "tcp_port_range",
        json!({"ports": "1-1000", "concurrency": 2}),
    )
    .poll(&ctx, None)
    .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("1000 ports"), "{m}");
}

// ------------------------------------------------------------------------------------ QoS

fn reply(seq: u32, rtt_ms: u64) -> QosReply {
    QosReply {
        seq,
        rtt: Duration::from_millis(rtt_ms),
        sent_ns: 1_000_000_000 + u64::from(seq) * 20_000_000,
        received_ns: 1_000_000_000 + u64::from(seq) * 20_000_000 + rtt_ms * 1_000_000,
        reflected: None,
    }
}

fn run(f: &mut Fakes, sent: u32, replies: Vec<QosReply>) {
    f.qos = Arc::new(FakeQos::new(Ok(QosResult { sent, replies })));
}

#[tokio::test]
async fn qos_reports_round_trip_jitter_loss_and_order() {
    let mut f = Fakes::new();
    // Ten sent; seq 4 and 9 never came back; seq 2 arrived after seq 3.
    run(
        &mut f,
        10,
        vec![
            reply(0, 10),
            reply(1, 14),
            reply(3, 12),
            reply(2, 20),
            reply(5, 10),
            reply(6, 16),
            reply(7, 10),
            reply(8, 10),
        ],
    );
    let out = build("qos", json!({"count": 10}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "loss_pct"), 20.0);
    assert_eq!(value(&out, "out_of_order"), 1.0);
    assert_eq!(value(&out, "rtt_min_ms"), 10.0);
    assert_eq!(value(&out, "rtt_max_ms"), 20.0);
    assert_eq!(value(&out, "rtt_avg_ms"), 102.0 / 8.0);
    // By sequence number: 10, 14, 20, 12, 10, 16, 10, 10: 4 + 6 + 8 + 2 + 6 + 6 + 0 over 7.
    assert_eq!(value(&out, "jitter_ms"), 32.0 / 7.0);
    assert_eq!(verdict(&out), None);
    assert!(!channels(&out).contains_key("forward_delay_ms"));
    assert_channels_declared("qos", &out);
}

#[tokio::test]
async fn qos_sends_what_it_was_asked_to_and_leaves_room_to_listen() {
    let mut f = Fakes::new();
    run(&mut f, 5, vec![reply(0, 10), reply(1, 10)]);
    let ctx = f.ctx(None, t0());
    build(
        "qos",
        json!({"port": 9000, "count": 5, "interval_ms": 40, "packet_size": 300, "reply_wait_ms": 500}),
    )
    .poll(&ctx, None)
    .await;
    let seen = f.qos.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].server, SocketAddr::new(ip(TARGET), 9000));
    assert_eq!(seen[0].count, 5);
    assert_eq!(seen[0].interval, Duration::from_millis(40));
    assert_eq!(seen[0].packet_size, 300);
    assert_eq!(seen[0].reply_wait, Duration::from_millis(500));
}

#[tokio::test]
async fn qos_total_loss_is_a_failed_poll() {
    let mut f = Fakes::new();
    run(&mut f, 20, vec![]);
    let out = build("qos", json!({})).poll(&f.ctx(None, t0()), None).await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Timeout);
    assert!(m.contains("100% packet loss"), "{m}");
}

#[tokio::test]
async fn a_stream_that_cannot_finish_inside_the_poll_timeout_is_refused() {
    let f = Fakes::new();
    let mut ctx = f.ctx(None, t0());
    ctx.timeout = Duration::from_secs(2);
    let out = build("qos", json!({"count": 200, "interval_ms": 100}))
        .poll(&ctx, None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    assert!(f.qos.requests().is_empty(), "nothing was sent");
}

fn stamped(seq: u32, counter: u32, forward_ms: i64, back_ms: i64) -> QosReply {
    // The reflector's clock is 5 ms ahead of the sender's.
    let offset = 5_000_000i64;
    let sent_ns = 1_000_000_000 + u64::from(seq) * 20_000_000;
    let received = i64::try_from(sent_ns).expect("small") + forward_ms * 1_000_000 + offset;
    let returned = received + 100_000;
    let arrived = returned - offset + back_ms * 1_000_000;
    QosReply {
        seq,
        rtt: Duration::from_millis(u64::try_from(forward_ms + back_ms).expect("positive")),
        sent_ns,
        received_ns: u64::try_from(arrived).expect("positive"),
        reflected: Some(Reflected {
            received_ns: u64::try_from(received).expect("positive"),
            sent_ns: u64::try_from(returned).expect("positive"),
            counter,
        }),
    }
}

#[tokio::test]
async fn one_way_figures_come_from_the_reflectors_stamps_and_reveal_the_clock_offset() {
    let mut f = Fakes::new();
    // Real delays of 10 ms there and 10 ms back, then 14 and 10, then 10 and 12.
    run(
        &mut f,
        3,
        vec![
            stamped(0, 1, 10, 10),
            stamped(1, 2, 14, 10),
            stamped(2, 3, 10, 12),
        ],
    );
    let out = build("qos", json!({"count": 3, "one_way": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    // The forward delays read 5 ms too long and the return delays 5 ms too short.
    let fwd = (15.0 + 19.0 + 15.0) / 3.0;
    let back = (5.0 + 5.0 + 7.0) / 3.0;
    assert!((value(&out, "forward_delay_ms") - fwd).abs() < 1e-6);
    assert!((value(&out, "return_delay_ms") - back).abs() < 1e-6);
    assert!((value(&out, "clock_offset_ms") - (fwd - back) / 2.0).abs() < 1e-6);
    // Jitter does not depend on the offset: |19 - 15| and |15 - 19|, and |5 - 5| and |7 - 5|.
    assert!((value(&out, "forward_jitter_ms") - 4.0).abs() < 1e-6);
    assert!((value(&out, "return_jitter_ms") - 1.0).abs() < 1e-6);
    assert_eq!(value(&out, "forward_loss_pct"), 0.0);
    assert_eq!(value(&out, "return_loss_pct"), 0.0);
    assert_eq!(value(&out, "loss_pct"), 0.0);
    assert_channels_declared("qos", &out);
}

#[tokio::test]
async fn one_way_loss_is_told_apart_by_the_reflectors_counter() {
    let mut f = Fakes::new();
    // Ten sent. Packet 3 never reached the reflector, so from packet 4 on its counter is one
    // behind the sequence number. The answer to packet 6 was lost on the way back.
    let replies = vec![
        stamped(0, 1, 10, 10),
        stamped(1, 2, 10, 10),
        stamped(2, 3, 10, 10),
        stamped(4, 4, 10, 10),
        stamped(5, 5, 10, 10),
        stamped(7, 7, 10, 10),
        stamped(8, 8, 10, 10),
        stamped(9, 9, 10, 10),
    ];
    run(&mut f, 10, replies);
    let out = build("qos", json!({"count": 10, "one_way": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "loss_pct"), 20.0);
    assert_eq!(
        value(&out, "forward_loss_pct"),
        10.0,
        "1 of 10 never arrived"
    );
    assert!(
        (value(&out, "return_loss_pct") - 100.0 / 9.0).abs() < 1e-6,
        "1 of the 9 that arrived did not come back"
    );
}

#[tokio::test]
async fn one_way_against_a_plain_echo_is_a_configuration_failure() {
    let mut f = Fakes::new();
    run(&mut f, 3, vec![reply(0, 10), reply(1, 10), reply(2, 10)]);
    let out = build("qos", json!({"count": 3, "one_way": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("plain UDP echo"), "{m}");

    // Without one_way the same answers are fine.
    let out = build("qos", json!({"count": 3}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn qos_errors_are_passed_on() {
    let f = Fakes::new();
    f.qos
        .set(Err(ProtoError::unreachable("nothing is listening")));
    let out = build("qos", json!({})).poll(&f.ctx(None, t0()), None).await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}
