//! The NetFlow/IPFIX and sFlow sensors against a scripted collector: the channels they derive
//! from finished intervals, the message, the one summary event per set of new intervals, and how
//! a failure to listen is reported. The collector itself (decoders, store, limits, sockets) is
//! tested in `flows_net.rs` and in its own modules.

mod common;

use common::*;
use probeward_model::{FailureKind, PollOutcome, SensorEvent};
use probeward_sensors::proto::flow::store::{
    Conversation, Count, Direction, Interval, Scope, Service,
};
use probeward_sensors::proto::flow::{ExporterView, FlowBatch};
use probeward_sensors::testing::Fakes;
use probeward_sensors::{PollOutput, ProtoError, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

const DEVICE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const H1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const H2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const H3: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

fn count(bytes: u64) -> Count {
    Count {
        bytes,
        packets: bytes / 100,
    }
}

/// A minute: H1 sends to H2 on https, H3 sends to H2 on dns.
fn interval(start: i64, https: u64, dns: u64) -> Interval {
    Interval {
        start: at(start),
        secs: 60,
        totals: count(https + dns),
        flows: 10,
        class_bytes: [https, dns, 0, 0],
        active_sources: 2,
        active_conversations: 2,
        approximate: false,
        sources: vec![(H1, count(https)), (H3, count(dns))],
        destinations: vec![(H2, count(https + dns))],
        conversations: vec![
            (
                Conversation {
                    src: H1,
                    dst: H2,
                    protocol: 6,
                    port: 443,
                },
                count(https),
            ),
            (
                Conversation {
                    src: H3,
                    dst: H2,
                    protocol: 17,
                    port: 53,
                },
                count(dns),
            ),
        ],
        services: vec![
            (
                Service {
                    protocol: 6,
                    port: 443,
                },
                count(https),
            ),
            (
                Service {
                    protocol: 17,
                    port: 53,
                },
                count(dns),
            ),
        ],
        in_octets: 6000,
        out_octets: 3000,
    }
}

fn view(intervals: Vec<Interval>, covered: u32) -> ExporterView {
    ExporterView {
        source: DEVICE,
        intervals,
        covered_secs: covered,
        dropped: 0,
        unreadable: 0,
        undecoded: 0,
        lost: 0,
        last_flow: Some(at(115)),
        sampling: None,
    }
}

fn batch(boot: u64, exporters: Vec<ExporterView>) -> FlowBatch {
    FlowBatch {
        boot,
        exporters,
        interval_secs: 60,
        retention_secs: 3600,
        listening: vec!["udp 0.0.0.0:2055".to_owned()],
        window_cut: false,
    }
}

fn events(out: &PollOutput) -> Vec<SensorEvent> {
    match &out.outcome {
        PollOutcome::Ok { events, .. } => events.to_vec(),
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

fn two_minutes() -> FlowBatch {
    batch(
        1,
        vec![view(
            vec![interval(0, 600_000, 300_000), interval(60, 1_200_000, 0)],
            120,
        )],
    )
}

#[tokio::test]
async fn the_channels_are_sums_over_the_covered_window() {
    let f = Fakes::new();
    f.flows.set(two_minutes());
    let out = build("netflow", json!({}))
        .poll(&f.ctx(None, at(125)), None)
        .await;
    // 2.1 MB in 120 s.
    assert!((value(&out, "bits_per_s") - 140_000.0).abs() < 1e-6);
    assert!((value(&out, "packets_per_s") - 175.0).abs() < 1e-6);
    assert!((value(&out, "flows_per_s") - 20.0 / 120.0).abs() < 1e-6);
    // H1: 1.8 MB of 2.1 MB.
    assert!((value(&out, "top_source_bps") - 120_000.0).abs() < 1e-6);
    assert!((value(&out, "top_source_share_pct") - 600.0 / 7.0).abs() < 1e-6);
    assert!((value(&out, "top_destination_share_pct") - 100.0).abs() < 1e-6);
    assert!((value(&out, "top_conversation_bps") - 120_000.0).abs() < 1e-6);
    assert!((value(&out, "top_service_share_pct") - 600.0 / 7.0).abs() < 1e-6);
    assert!((value(&out, "tcp_bps") - 120_000.0).abs() < 1e-6);
    assert!((value(&out, "udp_bps") - 20_000.0).abs() < 1e-6);
    assert_eq!(value(&out, "icmp_bps"), 0.0);
    assert_eq!(value(&out, "active_sources"), 2.0);
    assert!((value(&out, "since_last_flow_s") - 10.0).abs() < 1e-9);
    for k in ["dropped", "lost", "unreadable", "undecoded"] {
        assert_eq!(value(&out, k), 0.0, "{k}");
    }
    assert_channels_declared("netflow", &out);
    assert_eq!(verdict(&out), None, "the limits judge, not the sensor");
    let m = message(&out);
    assert!(m.contains("140 kbit/s over the last 2 min"), "{m}");
    assert!(m.contains("top source 10.0.0.1 (86%)"), "{m}");
    assert!(
        m.contains("top conversation 10.0.0.1 to 10.0.0.2 tcp/443 (https)"),
        "{m}"
    );
}

#[tokio::test]
async fn the_sensor_asks_for_its_device_its_interface_and_its_window() {
    let f = Fakes::new();
    f.flows.set(two_minutes());
    let extra = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    build(
        "netflow",
        json!({"window_secs": 900, "interface": 7, "direction": "in", "extra_sources": [extra, DEVICE], "sampling_rate": 64}),
    )
    .poll(&f.ctx(None, at(125)), None)
    .await;
    let q = f.flows.requests().pop().expect("a request");
    assert_eq!(q.exporters, vec![DEVICE, extra]);
    assert_eq!(q.scope, Scope::interface(7, Direction::In));
    assert_eq!(q.window_secs, 900);
    assert_eq!(q.sampling, Some(64));
    build("netflow", json!({}))
        .poll(&f.ctx(None, at(125)), None)
        .await;
    let q = f.flows.requests().pop().expect("a request");
    assert_eq!(q.scope, Scope::ALL);
    assert_eq!(q.window_secs, 300);
}

#[tokio::test]
async fn before_the_first_complete_interval_nothing_is_measured() {
    let f = Fakes::new();
    let mut v = view(vec![], 0);
    v.last_flow = None;
    f.flows.set(batch(1, vec![v]));
    let out = build("netflow", json!({}))
        .poll(&f.ctx(None, at(10)), None)
        .await;
    for k in [
        "bits_per_s",
        "top_source_bps",
        "top_source_share_pct",
        "active_sources",
        "since_last_flow_s",
    ] {
        assert!(is_unknown(&out, k), "{k}");
    }
    assert_eq!(value(&out, "dropped"), 0.0);
    assert!(message(&out).starts_with("Collecting"), "{}", message(&out));
    assert!(events(&out).is_empty());
}

#[tokio::test]
async fn a_silent_device_is_zero_traffic_and_the_age_of_its_last_flow() {
    let f = Fakes::new();
    let mut v = view(vec![], 300);
    v.last_flow = Some(at(-100));
    f.flows.set(batch(1, vec![v]));
    let out = build("netflow", json!({}))
        .poll(&f.ctx(None, at(400)), None)
        .await;
    assert_eq!(value(&out, "bits_per_s"), 0.0);
    assert_eq!(value(&out, "top_source_bps"), 0.0);
    assert!(
        is_unknown(&out, "top_source_share_pct"),
        "no traffic has no shares"
    );
    assert_eq!(value(&out, "since_last_flow_s"), 500.0);
    assert!(
        message(&out).contains("last flow came 8 min ago"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn trouble_is_counted_and_said() {
    let f = Fakes::new();
    let mut v = view(vec![interval(0, 1000, 0)], 60);
    v.dropped = 5;
    v.lost = 3;
    v.unreadable = 2;
    v.undecoded = 4;
    v.sampling = Some(100);
    f.flows.set(batch(1, vec![v]));
    let out = build("netflow", json!({}))
        .poll(&f.ctx(None, at(65)), None)
        .await;
    assert_eq!(value(&out, "dropped"), 5.0);
    assert_eq!(value(&out, "lost"), 3.0);
    assert_eq!(value(&out, "unreadable"), 2.0);
    assert_eq!(value(&out, "undecoded"), 4.0);
    let m = message(&out);
    for part in [
        "sampled 1 in 100",
        "5 datagrams dropped by the rate limit",
        "3 datagrams or flows missing",
        "2 datagrams could not be read",
        "4 data sets had no template",
    ] {
        assert!(m.contains(part), "{part} in {m}");
    }
}

#[tokio::test]
async fn an_approximate_interval_and_a_short_retention_are_reported_as_minimums() {
    let f = Fakes::new();
    let mut iv = interval(0, 1000, 0);
    iv.approximate = true;
    let mut b = batch(1, vec![view(vec![iv], 60)]);
    b.window_cut = true;
    b.retention_secs = 600;
    f.flows.set(b);
    let out = build("netflow", json!({"window_secs": 7200}))
        .poll(&f.ctx(None, at(65)), None)
        .await;
    let m = message(&out);
    assert!(m.contains("top lists are a minimum"), "{m}");
    assert!(m.contains("keeps 10 min of intervals"), "{m}");
}

#[tokio::test]
async fn each_interval_is_in_one_summary_event() {
    let f = Fakes::new();
    f.flows.set(two_minutes());
    let sensor = build("netflow", json!({"top_n": 1}));
    let first = sensor.poll(&f.ctx(None, at(125)), None).await;
    let ev = events(&first);
    assert_eq!(ev.len(), 1);
    assert!(
        ev[0].summary.contains("top source 10.0.0.1"),
        "{}",
        ev[0].summary
    );
    let d = &ev[0].detail;
    assert_eq!(d["bytes"], 2_100_000);
    assert_eq!(d["seconds"], 120);
    assert_eq!(d["flows"], 20, "NetFlow has flows to count");
    assert_eq!(
        d["sources"].as_array().map(Vec::len),
        Some(1),
        "top_n cuts the lists"
    );
    assert_eq!(d["sources"][0]["host"], "10.0.0.1");
    assert_eq!(d["conversations"][0]["service"], "tcp/443 (https)");
    assert_eq!(d["protocols"][0]["protocol"], "tcp");

    // The same intervals again: nothing new.
    let second = sensor
        .poll(&f.ctx(None, at(130)), first.state.clone())
        .await;
    assert!(events(&second).is_empty());

    // A new interval joins: one more event, only for it.
    let mut b = two_minutes();
    b.exporters[0].intervals.push(interval(120, 100, 0));
    b.exporters[0].covered_secs = 180;
    f.flows.set(b);
    let third = sensor
        .poll(&f.ctx(None, at(185)), second.state.clone())
        .await;
    let ev = events(&third);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].detail["bytes"], 100);
    assert_ne!(ev[0].key, events(&first)[0].key);

    // A restarted collector numbers its intervals afresh: its events are new.
    let mut b = two_minutes();
    b.boot = 2;
    f.flows.set(b);
    let fourth = sensor
        .poll(&f.ctx(None, at(190)), third.state.clone())
        .await;
    assert_eq!(events(&fourth).len(), 1);
}

#[tokio::test]
async fn a_failure_to_listen_is_a_failed_poll_with_the_collectors_words() {
    let f = Fakes::new();
    *f.flows.error.lock().expect("lock") = Some(ProtoError::config(
        "cannot listen for NetFlow and IPFIX on UDP 0.0.0.0:2055: address in use",
    ));
    let state = json!({"boot": 1, "last_start": 5});
    let out = build("netflow", json!({}))
        .poll(&f.ctx(None, at(5)), Some(state.clone()))
        .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("address in use"), "{m}");
    assert_eq!(out.state, Some(state), "the cursor survives a failed poll");
}

#[tokio::test]
async fn sflow_has_no_flow_count_and_reports_interface_counters() {
    let f = Fakes::new();
    f.flows.set(two_minutes());
    let out = build("sflow", json!({"interface": 3}))
        .poll(&f.ctx(None, at(125)), None)
        .await;
    assert!(!channels(&out).contains_key("flows_per_s"));
    assert!(!channels(&out).contains_key("undecoded"));
    // 12,000 B in 120 s.
    assert!((value(&out, "interface_in_bps") - 800.0).abs() < 1e-9);
    assert!((value(&out, "interface_out_bps") - 400.0).abs() < 1e-9);
    assert_channels_declared("sflow", &out);
    let ev = events(&out);
    assert!(
        ev[0].detail.get("flows").is_none(),
        "sFlow has samples and no flows to count"
    );
    // Without an interface there are no counters to report.
    let out = build("sflow", json!({}))
        .poll(&f.ctx(None, at(125)), None)
        .await;
    assert!(!channels(&out).contains_key("interface_in_bps"));
    assert_channels_declared("sflow", &out);
}

#[tokio::test]
async fn several_addresses_of_one_device_are_added_up() {
    let f = Fakes::new();
    let mut second = view(vec![interval(0, 1000, 0)], 60);
    second.source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    second.last_flow = Some(at(100));
    f.flows
        .set(batch(1, vec![view(vec![interval(0, 1000, 0)], 60), second]));
    let out = build("netflow", json!({"extra_sources": ["192.0.2.11"]}))
        .poll(&f.ctx(None, at(125)), None)
        .await;
    assert!((value(&out, "bits_per_s") - 2.0 * 8000.0 / 60.0).abs() < 1e-6);
    assert!(
        (value(&out, "since_last_flow_s") - 10.0).abs() < 1e-9,
        "the newest of the two"
    );
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    for kind in ["netflow", "sflow"] {
        for bad in [
            json!({"window_secs": 10}),
            json!({"window_secs": 90_000}),
            json!({"interface": 0}),
            json!({"interface": 4_000_000_000u32}),
            json!({"direction": "in"}),
            json!({"sampling_rate": 0}),
            json!({"sampling_rate": 2_000_000}),
            json!({"top_n": 0}),
            json!({"top_n": 11}),
            json!({"extra_sources": (0..17).map(|i| format!("192.0.2.{i}")).collect::<Vec<_>>()}),
            json!({"nonsense": 1}),
        ] {
            assert!(r.build(kind, &bad).is_err(), "{kind} accepted {bad}");
        }
        for good in [
            json!({}),
            json!({"interface": 1, "direction": "out", "window_secs": 60, "top_n": 10}),
        ] {
            assert!(r.build(kind, &good).is_ok(), "{kind} refused {good}");
        }
    }
    // The same interface on one device is the same sensor; another interface is another.
    let id = |p: Value| r.identity_key("netflow", &p).expect("identity");
    assert_eq!(
        id(json!({"interface": 3})),
        id(json!({"interface": 3, "top_n": 2}))
    );
    assert_ne!(id(json!({"interface": 3})), id(json!({"interface": 4})));
    assert_ne!(id(json!({})), id(json!({"interface": 3})));
}
