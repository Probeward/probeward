//! The Windows network adapter and disk activity sensors, which turn raw performance counters
//! into rates between two polls.
//!
//! The recorded responses (`fixtures/winrm/net-*.xml`, `disk-*-raw-*.xml`) come from a real
//! Windows Server 2022 machine, scrubbed, read about seven seconds apart. Its virtual Intel
//! adapter reports packet counters but leaves the byte counters at zero, so the traffic
//! figures that need bytes are checked against counters written by hand, and the tests say so.

mod common;

use common::*;
use probeward_model::FailureKind;
use probeward_sensors::proto::winrm::{WmiObject, parse_recording};
use probeward_sensors::testing::{FakeWinrm, Fakes, snmp_v2c, windows_ntlm, wmi};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn rec(name: &str) -> String {
    fixture(&format!("winrm/{name}"))
}

fn fakes(w: FakeWinrm) -> Fakes {
    let mut f = Fakes::new();
    f.winrm = Arc::new(w);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes, secs: i64, prev: Option<Value>) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(windows_ntlm()), at(secs)), prev)
        .await
}

fn objects(name: &str) -> Vec<WmiObject> {
    parse_recording(&rec(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn close(got: f64, want: f64) {
    assert!(
        (got - want).abs() <= want.abs() * 1e-9 + 1e-9,
        "got {got}, wanted {want}"
    );
}

const NET: &str = "FROM Win32_PerfRawData_Tcpip_NetworkInterface";
const RECORDED_ADAPTER: &str = "Intel[R] PRO_1000 MT Network Connection";

/// One counter instance with the clock Windows stamps on it. `secs` is the time on the
/// target and `up` the seconds since it started, both in the 100 ns units the target uses.
fn stamped(name: &str, secs: u64, up: u64, props: &[(&str, &str)]) -> WmiObject {
    let sys = (134_405_000_000_000_000 + secs * 10_000_000).to_string();
    let perf = (up * 10_000_000).to_string();
    let mut all = vec![
        ("Name", name),
        ("Timestamp_Sys100NS", sys.as_str()),
        ("Timestamp_PerfTime", perf.as_str()),
        ("Frequency_PerfTime", "10000000"),
    ];
    all.extend_from_slice(props);
    wmi("Win32_PerfRawData_Tcpip_NetworkInterface", &all)
}

struct Counters<'a> {
    bytes_in: &'a str,
    bytes_out: &'a str,
    errors_in: &'a str,
    speed: &'a str,
}

fn nic(name: &str, secs: u64, up: u64, c: &Counters) -> WmiObject {
    stamped(
        name,
        secs,
        up,
        &[
            ("CurrentBandwidth", c.speed),
            ("BytesReceivedPersec", c.bytes_in),
            ("BytesSentPersec", c.bytes_out),
            ("PacketsReceivedPersec", "1000"),
            ("PacketsSentPersec", "500"),
            ("PacketsReceivedErrors", c.errors_in),
            ("PacketsOutboundErrors", "0"),
            ("PacketsReceivedDiscarded", "0"),
            ("PacketsOutboundDiscarded", "0"),
        ],
    )
}

const GIGABIT: &str = "1000000000";

fn counters<'a>(bytes_in: &'a str, bytes_out: &'a str) -> Counters<'a> {
    Counters {
        bytes_in,
        bytes_out,
        errors_in: "0",
        speed: GIGABIT,
    }
}

#[tokio::test]
async fn adapter_rates_between_two_recorded_samples() {
    let f = fakes(FakeWinrm::default().on_fixture(NET, &rec("net-raw-1.xml")));
    let p = json!({"adapter": RECORDED_ADAPTER});
    let first = run("win_net", p.clone(), &f, 0, None).await;
    for key in [
        "in_bps",
        "out_bps",
        "in_errors_ps",
        "out_errors_ps",
        "in_discards_ps",
        "out_discards_ps",
        "in_packets_ps",
        "out_packets_ps",
        "utilisation_pct",
    ] {
        assert!(is_unknown(&first, key), "{key}");
    }
    // The link speed does not need an earlier sample.
    close(value(&first, "speed_bps"), 1e9);
    assert!(
        message(&first).contains("first reading of"),
        "{}",
        message(&first)
    );
    assert!(message(&first).contains("1 Gbit/s"), "{}", message(&first));

    f.winrm.set(NET, objects("net-raw-2.xml"));
    let second = run("win_net", p, &f, 60, first.state.clone()).await;
    // The two readings are 7.047 s apart on the target's own clock.
    close(
        value(&second, "in_packets_ps"),
        (373_928.0 - 373_860.0) / 7.047,
    );
    close(
        value(&second, "out_packets_ps"),
        (130_636.0 - 130_593.0) / 7.047,
    );
    // This adapter's driver reports no byte counts: zero growth is zero traffic, not unknown.
    assert_eq!(value(&second, "in_bps"), 0.0);
    assert_eq!(value(&second, "out_bps"), 0.0);
    assert_eq!(value(&second, "utilisation_pct"), 0.0);
    assert_eq!(value(&second, "in_errors_ps"), 0.0);
    assert_eq!(value(&second, "out_discards_ps"), 0.0);
    close(value(&second, "speed_bps"), 1e9);
    assert!(
        message(&second).starts_with(RECORDED_ADAPTER),
        "{}",
        message(&second)
    );
    assert_channels_declared("win_net", &second);
    assert_eq!(verdict(&second), None);
    // One query, in the default namespace, with no parameter in it.
    let q = f.winrm.queries();
    assert_eq!(q.len(), 2);
    assert!(q[0].contains("FROM Win32_PerfRawData_Tcpip_NetworkInterface"));
    assert!(!q[0].contains("WHERE"), "{}", q[0]);
}

#[tokio::test]
async fn adapter_traffic_utilisation_and_errors_from_written_counters() {
    // Counters written by hand: the recorded adapter has no byte counts.
    let f = fakes(FakeWinrm::default().on(
        NET,
        vec![nic("Ethernet", 0, 1000, &counters("1000000", "2000000"))],
    ));
    let p = json!({"adapter": "Ethernet"});
    let first = run("win_net", p.clone(), &f, 0, None).await;

    let mut c = counters("126000000", "14500000");
    c.errors_in = "5";
    f.winrm.set(NET, vec![nic("Ethernet", 10, 1010, &c)]);
    let second = run("win_net", p, &f, 60, first.state).await;
    // 125 MB in 10 s in, 12.5 MB out, as bits per second.
    close(value(&second, "in_bps"), 1e8);
    close(value(&second, "out_bps"), 1e7);
    // The busier direction against the link: 100 Mbit/s of 1 Gbit/s.
    close(value(&second, "utilisation_pct"), 10.0);
    close(value(&second, "in_errors_ps"), 0.5);
    assert_eq!(value(&second, "out_errors_ps"), 0.0);
    close(value(&second, "in_packets_ps"), 0.0);
    let m = message(&second);
    assert!(
        m.contains("in 100 Mbit/s") && m.contains("out 10 Mbit/s"),
        "{m}"
    );
    assert!(m.contains("10.0% used"), "{m}");
    assert_channels_declared("win_net", &second);
}

#[tokio::test]
async fn a_busy_link_is_capped_at_one_hundred_percent() {
    let f =
        fakes(FakeWinrm::default().on(NET, vec![nic("Ethernet", 0, 1000, &counters("0", "0"))]));
    let first = run("win_net", json!({"adapter": "Ethernet"}), &f, 0, None).await;
    // A stale speed makes the traffic look faster than the link.
    let mut c = counters("2500000000", "0");
    c.speed = "100000000";
    f.winrm.set(NET, vec![nic("Ethernet", 10, 1010, &c)]);
    let out = run(
        "win_net",
        json!({"adapter": "Ethernet"}),
        &f,
        60,
        first.state,
    )
    .await;
    assert_eq!(value(&out, "utilisation_pct"), 100.0);
}

#[tokio::test]
async fn an_unknown_link_speed_leaves_utilisation_unknown() {
    for speed in ["0", "18446744073709551615"] {
        let mut c = counters("0", "0");
        c.speed = speed;
        let f = fakes(FakeWinrm::default().on(NET, vec![nic("Ethernet", 0, 1000, &c)]));
        let first = run("win_net", json!({"adapter": "Ethernet"}), &f, 0, None).await;
        c.bytes_in = "1250000";
        f.winrm.set(NET, vec![nic("Ethernet", 10, 1010, &c)]);
        let out = run(
            "win_net",
            json!({"adapter": "Ethernet"}),
            &f,
            60,
            first.state,
        )
        .await;
        close(value(&out, "in_bps"), 1e6);
        assert!(is_unknown(&out, "speed_bps"), "{speed}");
        assert!(is_unknown(&out, "utilisation_pct"), "{speed}");
        assert!(
            message(&out).contains("link speed not reported"),
            "{}",
            message(&out)
        );
    }
}

#[tokio::test]
async fn a_counter_that_goes_backwards_gives_an_unknown_rate_until_the_next_poll() {
    let f = fakes(FakeWinrm::default().on(
        NET,
        vec![nic(
            "Ethernet",
            0,
            1000,
            &counters("5000000000", "5000000000"),
        )],
    ));
    let p = json!({"adapter": "Ethernet"});
    let first = run("win_net", p.clone(), &f, 0, None).await;
    // The adapter was disabled and enabled: its counters start again, the machine did not.
    f.winrm.set(
        NET,
        vec![nic("Ethernet", 10, 1010, &counters("1000", "2000"))],
    );
    let reset = run("win_net", p.clone(), &f, 60, first.state).await;
    assert!(is_unknown(&reset, "in_bps") && is_unknown(&reset, "out_bps"));
    assert!(is_unknown(&reset, "utilisation_pct"));
    assert!(
        message(&reset).contains("were reset"),
        "{}",
        message(&reset)
    );
    // The new counts are the starting point of the next interval.
    f.winrm.set(
        NET,
        vec![nic("Ethernet", 20, 1020, &counters("12501000", "2000"))],
    );
    let next = run("win_net", p, &f, 120, reset.state).await;
    close(value(&next, "in_bps"), 1e7);
    assert_eq!(value(&next, "out_bps"), 0.0);
}

#[tokio::test]
async fn one_wrapped_counter_does_not_hide_the_others() {
    let mut before = counters("0", "0");
    before.errors_in = "4294967000";
    let f = fakes(FakeWinrm::default().on(NET, vec![nic("Ethernet", 0, 1000, &before)]));
    let p = json!({"adapter": "Ethernet"});
    let first = run("win_net", p.clone(), &f, 0, None).await;
    let mut after = counters("1250000", "0");
    after.errors_in = "300";
    f.winrm.set(NET, vec![nic("Ethernet", 10, 1010, &after)]);
    let out = run("win_net", p, &f, 60, first.state).await;
    close(value(&out, "in_bps"), 1e6);
    // A 32-bit counter that wrapped looks like a reset and is not guessed at.
    assert!(is_unknown(&out, "in_errors_ps"));
    assert_eq!(value(&out, "out_errors_ps"), 0.0);
}

#[tokio::test]
async fn a_restart_between_polls_is_not_mistaken_for_traffic() {
    let f = fakes(FakeWinrm::default().on(
        NET,
        vec![nic("Ethernet", 0, 500_000, &counters("100", "100"))],
    ));
    let p = json!({"adapter": "Ethernet"});
    let first = run("win_net", p.clone(), &f, 0, None).await;
    // The machine started again and has since counted more than before; only its own
    // uptime clock going backwards shows it.
    f.winrm.set(
        NET,
        vec![nic("Ethernet", 600, 30, &counters("900000000000", "100"))],
    );
    let out = run("win_net", p, &f, 600, first.state).await;
    assert!(is_unknown(&out, "in_bps"));
}

#[tokio::test]
async fn the_adapter_is_found_under_either_spelling_and_in_any_case() {
    let f = fakes(FakeWinrm::default().on_fixture(NET, &rec("net-raw-1.xml")));
    for name in [
        "Intel(R) PRO/1000 MT Network Connection",
        "intel[r] pro_1000 mt network connection",
        "  Intel[R] PRO_1000 MT Network Connection ",
    ] {
        let out = run("win_net", json!({"adapter": name}), &f, 0, None).await;
        assert!(is_unknown(&out, "in_bps"), "{name}");
        close(value(&out, "speed_bps"), 1e9);
    }
    // A second adapter of the model is written with a hash, and the counters with an underscore.
    let f = fakes(FakeWinrm::default().on(
        NET,
        vec![
            nic("Ethernet", 0, 1000, &counters("0", "0")),
            nic("Ethernet _2", 0, 1000, &counters("0", "0")),
        ],
    ));
    let out = run("win_net", json!({"adapter": "Ethernet #2"}), &f, 0, None).await;
    assert!(
        message(&out).starts_with("first reading of Ethernet _2"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_missing_adapter_is_a_configuration_failure_that_names_the_ones_there() {
    let f = fakes(FakeWinrm::default().on_fixture(NET, &rec("net-raw-1.xml")));
    let prev = Some(json!({"samples": {}}));
    let out = run(
        "win_net",
        json!({"adapter": "Ethernet 3"}),
        &f,
        0,
        prev.clone(),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(
        msg.contains("network adapter Ethernet 3 does not exist"),
        "{msg}"
    );
    assert!(msg.contains(RECORDED_ADAPTER), "{msg}");
    assert_eq!(out.state, prev);

    let f = fakes(FakeWinrm::default().on(NET, vec![]));
    let out = run("win_net", json!({"adapter": "Ethernet"}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("it lists none"), "{msg}");
}

#[tokio::test]
async fn hostile_adapter_names_never_reach_the_query() {
    let f = fakes(FakeWinrm::default().on_fixture(NET, &rec("net-raw-1.xml")));
    for name in [
        "x' OR Name LIKE '%",
        "'; DROP",
        r"a\' OR 1=1 --",
        "\" OR \"\"=\"",
        "%",
        "Intel[R] PRO_1000 MT Network Connection' OR Name='x",
    ] {
        let out = run("win_net", json!({"adapter": name}), &f, 0, None).await;
        assert_eq!(failure(&out).0, FailureKind::Config, "{name}");
    }
    for q in f.winrm.queries() {
        assert!(
            !q.contains("OR") && !q.contains('%') && !q.contains("DROP"),
            "{q}"
        );
        assert!(!q.contains("WHERE"), "{q}");
    }
}

#[tokio::test]
async fn adapter_failures_keep_their_kind_and_state() {
    let prev = Some(json!({"keep": 1}));
    for (e, want) in [
        (
            ProtoError::auth("rejected the Windows credential"),
            FailureKind::AuthFailed,
        ),
        (ProtoError::timeout("no answer"), FailureKind::Timeout),
        (ProtoError::unreachable("refused"), FailureKind::Unreachable),
        (ProtoError::protocol("garbled"), FailureKind::Protocol),
    ] {
        let f = fakes(FakeWinrm::default());
        f.winrm.fail_with(Some(e));
        let out = run(
            "win_net",
            json!({"adapter": "Ethernet"}),
            &f,
            0,
            prev.clone(),
        )
        .await;
        assert_eq!(failure(&out).0, want);
        assert_eq!(out.state, prev);
    }
    // A target without the counter class answers with a fault, which is a configuration failure.
    let f = fakes(FakeWinrm::default());
    let out = run(
        "win_net",
        json!({"adapter": "Ethernet"}),
        &f,
        0,
        prev.clone(),
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    assert_eq!(out.state, prev);
    // An instance without a timestamp cannot be turned into a rate.
    let f = fakes(FakeWinrm::default().on(
        NET,
        vec![wmi(
            "X",
            &[("Name", "Ethernet"), ("CurrentBandwidth", GIGABIT)],
        )],
    ));
    let out = run(
        "win_net",
        json!({"adapter": "Ethernet"}),
        &f,
        0,
        prev.clone(),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("no timestamp"), "{msg}");
    assert_eq!(out.state, prev);
}

#[tokio::test]
async fn a_wrong_credential_kind_or_none_is_a_configuration_failure() {
    for kind in ["win_net", "win_disk_io"] {
        let f = fakes(FakeWinrm::default().on(NET, vec![]));
        let params = if kind == "win_net" {
            json!({"adapter": "Ethernet"})
        } else {
            json!({"disk": "C:"})
        };
        let s = build(kind, params);
        let (k, msg) = failure(&s.poll(&f.ctx(None, at(0)), None).await);
        assert_eq!(k, FailureKind::Config);
        assert!(msg.contains("needs a Windows credential"), "{msg}");
        let (k, msg) = failure(&s.poll(&f.ctx(Some(snmp_v2c()), at(0)), None).await);
        assert_eq!(k, FailureKind::Config);
        assert!(msg.contains("snmp_v2c"), "{msg}");
        assert!(f.winrm.queries().is_empty());
    }
}

#[tokio::test]
async fn https_and_a_port_reach_the_client() {
    let f = fakes(FakeWinrm::default().on_fixture(NET, &rec("net-raw-1.xml")));
    run(
        "win_net",
        json!({"adapter": RECORDED_ADAPTER, "https": true, "accept_self_signed": true}),
        &f,
        0,
        None,
    )
    .await;
    run(
        "win_net",
        json!({"adapter": RECORDED_ADAPTER, "port": 15985}),
        &f,
        0,
        None,
    )
    .await;
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen[0].0.addr.port(), 5986);
    assert!(seen[0].0.https && seen[0].0.accept_self_signed);
    assert_eq!(seen[1].0.addr.port(), 15985);
}

#[test]
fn the_adapter_template_declares_its_channels_and_limits() {
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    let utilisation = t.channel("win_net", "utilisation_pct").expect("channel");
    assert_eq!(utilisation.unit, "%");
    assert_eq!(utilisation.limits.warn_max, Some(90.0));
    assert_eq!(utilisation.limits.error_max, None);
    for (key, unit) in [
        ("in_bps", "bit/s"),
        ("out_bps", "bit/s"),
        ("speed_bps", "bit/s"),
        ("in_errors_ps", "errors/s"),
        ("out_discards_ps", "packets/s"),
    ] {
        assert_eq!(t.channel("win_net", key).expect(key).unit, unit);
    }
    assert_eq!(
        t.channel("win_net", "in_errors_ps")
            .and_then(|c| c.limits.warn_max),
        Some(1.0)
    );
}

// ---- disk activity ----

const LOGICAL: &str = "FROM Win32_PerfRawData_PerfDisk_LogicalDisk";
const PHYSICAL: &str = "FROM Win32_PerfRawData_PerfDisk_PhysicalDisk";

#[tokio::test]
async fn logical_disk_activity_between_two_recorded_samples() {
    let f = fakes(FakeWinrm::default().on_fixture(LOGICAL, &rec("disk-logical-raw-1.xml")));
    let p = json!({"disk": "c:"});
    let first = run("win_disk_io", p.clone(), &f, 0, None).await;
    for key in [
        "read_bytes_ps",
        "write_bytes_ps",
        "reads_ps",
        "writes_ps",
        "queue_length",
        "busy_pct",
    ] {
        assert!(is_unknown(&first, key), "{key}");
    }
    assert!(
        message(&first).contains("first reading of logical disk C:"),
        "{}",
        message(&first)
    );

    f.winrm.set(LOGICAL, objects("disk-logical-raw-2.xml"));
    let second = run("win_disk_io", p, &f, 60, first.state.clone()).await;
    // The readings are 7.046 s apart on the target's own clock.
    let dt = 7.046;
    close(
        value(&second, "read_bytes_ps"),
        (4_727_380_480.0 - 2_686_763_008.0) / dt,
    );
    close(
        value(&second, "write_bytes_ps"),
        (6_268_847_616.0 - 4_228_410_368.0) / dt,
    );
    close(value(&second, "reads_ps"), (101_985.0 - 95_536.0) / dt);
    close(value(&second, "writes_ps"), (23_067.0 - 17_062.0) / dt);
    close(
        value(&second, "queue_length"),
        (847_427_117.0 - 576_158_530.0) / dt / 1e7,
    );
    // Idle for 210,474 of the 70,468,716 ticks of the interval.
    close(
        value(&second, "busy_pct"),
        100.0 - (3_078_848_069.0 - 3_078_637_595.0) / dt / 1e7 * 100.0,
    );
    assert!(value(&second, "busy_pct") > 99.0);
    assert!(
        message(&second).starts_with("logical disk C: read "),
        "{}",
        message(&second)
    );
    assert_channels_declared("win_disk_io", &second);
    // The drive letter is not part of the query.
    assert!(!f.winrm.queries()[0].contains("C:"));
}

#[tokio::test]
async fn physical_disk_activity_between_two_recorded_samples() {
    let f = fakes(FakeWinrm::default().on_fixture(PHYSICAL, &rec("disk-physical-raw-1.xml")));
    let p = json!({"disk": "0 C:", "class": "physical"});
    let first = run("win_disk_io", p.clone(), &f, 0, None).await;
    assert!(is_unknown(&first, "busy_pct"));
    f.winrm.set(PHYSICAL, objects("disk-physical-raw-2.xml"));
    let second = run("win_disk_io", p, &f, 60, first.state).await;
    let dt = 7.031;
    close(
        value(&second, "read_bytes_ps"),
        (5_549_140_480.0 - 3_527_365_120.0) / dt,
    );
    close(value(&second, "reads_ps"), (141_135.0 - 134_629.0) / dt);
    close(value(&second, "writes_ps"), (33_321.0 - 27_330.0) / dt);
    close(
        value(&second, "queue_length"),
        (1_051_456_425.0 - 781_287_158.0) / dt / 1e7,
    );
    close(
        value(&second, "busy_pct"),
        100.0 - (7_409_710_562.0 - 7_409_173_898.0) / dt / 1e7 * 100.0,
    );
    assert!(
        message(&second).starts_with("physical disk 0 C: read "),
        "{}",
        message(&second)
    );
    assert!(f.winrm.queries()[0].contains("PhysicalDisk"));
}

fn disk(name: &str, secs: u64, up: u64, props: &[(&str, &str)]) -> WmiObject {
    let sys = (134_405_000_000_000_000 + secs * 10_000_000).to_string();
    let perf = (up * 10_000_000).to_string();
    let mut all = vec![
        ("Name", name),
        ("Timestamp_Sys100NS", sys.as_str()),
        ("Timestamp_PerfTime", perf.as_str()),
        ("Frequency_PerfTime", "10000000"),
    ];
    all.extend_from_slice(props);
    wmi("Win32_PerfRawData_PerfDisk_LogicalDisk", &all)
}

#[allow(clippy::too_many_arguments)]
fn counts(
    read: &str,
    write: &str,
    reads: &str,
    writes: &str,
    queue: &str,
    idle: &str,
) -> Vec<(&'static str, String)> {
    vec![
        ("DiskReadBytesPersec", read.into()),
        ("DiskWriteBytesPersec", write.into()),
        ("DiskReadsPersec", reads.into()),
        ("DiskWritesPersec", writes.into()),
        ("AvgDiskQueueLength", queue.into()),
        ("PercentIdleTime", idle.into()),
    ]
}

fn d(name: &str, secs: u64, up: u64, c: &[(&'static str, String)]) -> WmiObject {
    let props: Vec<(&str, &str)> = c.iter().map(|(k, v)| (*k, v.as_str())).collect();
    disk(name, secs, up, &props)
}

#[tokio::test]
async fn disk_rates_from_written_counters() {
    // Hand-written so the numbers come out round: 10 s, half of it idle, a queue of 2.
    let f = fakes(FakeWinrm::default().on(
        LOGICAL,
        vec![d("D:", 0, 1000, &counts("0", "0", "0", "0", "0", "0"))],
    ));
    let p = json!({"disk": "D:"});
    let first = run("win_disk_io", p.clone(), &f, 0, None).await;
    f.winrm.set(
        LOGICAL,
        vec![d(
            "D:",
            10,
            1010,
            &counts(
                "104857600",
                "52428800",
                "2000",
                "500",
                "200000000",
                "50000000",
            ),
        )],
    );
    let out = run("win_disk_io", p, &f, 60, first.state).await;
    close(value(&out, "read_bytes_ps"), 10_485_760.0);
    close(value(&out, "write_bytes_ps"), 5_242_880.0);
    close(value(&out, "reads_ps"), 200.0);
    close(value(&out, "writes_ps"), 50.0);
    close(value(&out, "queue_length"), 2.0);
    close(value(&out, "busy_pct"), 50.0);
    let m = message(&out);
    assert!(
        m.contains("read 10.0 MiB/s") && m.contains("write 5.0 MiB/s"),
        "{m}"
    );
    assert!(m.contains("50.0% busy"), "{m}");
}

#[tokio::test]
async fn an_idle_counter_that_runs_ahead_of_the_clock_is_not_a_negative_busy_time() {
    let f = fakes(FakeWinrm::default().on(
        LOGICAL,
        vec![d("C:", 0, 1000, &counts("0", "0", "0", "0", "0", "0"))],
    ));
    let first = run("win_disk_io", json!({"disk": "C:"}), &f, 0, None).await;
    // More idle time than elapsed time, from rounding in the counter.
    f.winrm.set(
        LOGICAL,
        vec![d(
            "C:",
            10,
            1010,
            &counts("0", "0", "0", "0", "0", "100000500"),
        )],
    );
    let out = run("win_disk_io", json!({"disk": "C:"}), &f, 60, first.state).await;
    assert_eq!(value(&out, "busy_pct"), 0.0);
}

#[tokio::test]
async fn disk_counters_going_backwards_or_a_restart_give_unknown_rates() {
    let f = fakes(FakeWinrm::default().on(
        LOGICAL,
        vec![d(
            "C:",
            0,
            500_000,
            &counts("900", "900", "900", "900", "900", "900"),
        )],
    ));
    let p = json!({"disk": "C:"});
    let first = run("win_disk_io", p.clone(), &f, 0, None).await;
    // The volume was dismounted and mounted again.
    f.winrm.set(
        LOGICAL,
        vec![d("C:", 10, 500_010, &counts("1", "1", "1", "1", "1", "1"))],
    );
    let reset = run("win_disk_io", p.clone(), &f, 60, first.state.clone()).await;
    for key in ["read_bytes_ps", "reads_ps", "queue_length", "busy_pct"] {
        assert!(is_unknown(&reset, key), "{key}");
    }
    assert!(
        message(&reset).contains("were reset"),
        "{}",
        message(&reset)
    );
    // The machine started again and the counters passed their old values.
    f.winrm.set(
        LOGICAL,
        vec![d(
            "C:",
            600,
            30,
            &counts("90000", "900", "900", "900", "900", "900"),
        )],
    );
    let restarted = run("win_disk_io", p.clone(), &f, 120, first.state).await;
    assert!(is_unknown(&restarted, "read_bytes_ps"));
    // And the poll after that has rates again.
    f.winrm.set(
        LOGICAL,
        vec![d(
            "C:",
            610,
            40,
            &counts("190000", "900", "1900", "900", "900", "900"),
        )],
    );
    let next = run("win_disk_io", p, &f, 180, restarted.state).await;
    close(value(&next, "read_bytes_ps"), 10_000.0);
    close(value(&next, "reads_ps"), 100.0);
}

#[tokio::test]
async fn a_disk_that_is_not_there_is_a_configuration_failure_that_names_the_ones_there() {
    let f = fakes(
        FakeWinrm::default()
            .on_fixture(LOGICAL, &rec("disk-logical-raw-1.xml"))
            .on_fixture(PHYSICAL, &rec("disk-physical-raw-1.xml")),
    );
    let out = run("win_disk_io", json!({"disk": "E:"}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("logical disk E: does not exist"), "{msg}");
    assert!(
        msg.contains("C:") && msg.contains("HarddiskVolume1"),
        "{msg}"
    );

    // A volume letter is not a physical disk, and the answer says what the physical ones are called.
    let out = run(
        "win_disk_io",
        json!({"disk": "C:", "class": "physical"}),
        &f,
        0,
        None,
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("physical disk C: does not exist"), "{msg}");
    assert!(msg.contains("0 C:"), "{msg}");

    // The totals and volumes without a letter can be watched too.
    for name in ["_Total", "HarddiskVolume4", "harddiskvolume1"] {
        let out = run("win_disk_io", json!({"disk": name}), &f, 0, None).await;
        assert!(out.outcome.is_ok(), "{name}: {:?}", out.outcome);
    }
}

#[tokio::test]
async fn hostile_disk_names_never_reach_the_query() {
    let f = fakes(FakeWinrm::default().on_fixture(LOGICAL, &rec("disk-logical-raw-1.xml")));
    for name in ["C:' OR Name LIKE '%", "x'; DROP", r"C:\' OR 1=1", "\"", "%"] {
        let out = run("win_disk_io", json!({"disk": name}), &f, 0, None).await;
        assert_eq!(failure(&out).0, FailureKind::Config, "{name}");
    }
    for q in f.winrm.queries() {
        assert!(
            !q.contains("OR") && !q.contains('%') && !q.contains("DROP"),
            "{q}"
        );
        assert!(!q.contains("WHERE"), "{q}");
    }
}

#[tokio::test]
async fn disk_failures_keep_their_kind_and_state() {
    let prev = Some(json!({"keep": 1}));
    for (e, want) in [
        (
            ProtoError::auth("rejected the Windows credential"),
            FailureKind::AuthFailed,
        ),
        (ProtoError::timeout("no answer"), FailureKind::Timeout),
        (ProtoError::unreachable("refused"), FailureKind::Unreachable),
        (ProtoError::protocol("garbled"), FailureKind::Protocol),
    ] {
        let f = fakes(FakeWinrm::default());
        f.winrm.fail_with(Some(e));
        let out = run("win_disk_io", json!({"disk": "C:"}), &f, 0, prev.clone()).await;
        assert_eq!(failure(&out).0, want);
        assert_eq!(out.state, prev);
    }
    let f = fakes(FakeWinrm::default());
    let out = run("win_disk_io", json!({"disk": "C:"}), &f, 0, prev.clone()).await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    let f = fakes(FakeWinrm::default().on(LOGICAL, vec![wmi("X", &[("Name", "C:")])]));
    let out = run("win_disk_io", json!({"disk": "C:"}), &f, 0, prev.clone()).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("no timestamp"), "{msg}");
    assert_eq!(out.state, prev);
}

#[test]
fn the_disk_template_declares_its_channels_and_limits() {
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    for (key, unit) in [
        ("read_bytes_ps", "B/s"),
        ("write_bytes_ps", "B/s"),
        ("reads_ps", "ops/s"),
        ("writes_ps", "ops/s"),
        ("queue_length", ""),
        ("busy_pct", "%"),
    ] {
        assert_eq!(t.channel("win_disk_io", key).expect(key).unit, unit);
    }
    let warn = |key: &str| {
        t.channel("win_disk_io", key)
            .and_then(|c| c.limits.warn_max)
    };
    assert_eq!(warn("busy_pct"), Some(90.0));
    assert_eq!(warn("queue_length"), Some(5.0));
    assert_eq!(warn("read_bytes_ps"), None);
}
