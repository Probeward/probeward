//! The `win_perf` and `win_wql` sensors against WS-Man responses recorded from a Windows Server
//! 2022 domain controller (scrubbed, see `fixtures/README.md`), plus scripted failures. Both
//! transports are covered: the sensors cannot tell WinRM from native WMI, so each is also run
//! against the client that stands in for DCOM.

mod common;

use common::*;
use probeward_model::{FailureKind, Health, WindowsTransport};
use probeward_sensors::proto::winrm::{WmiObject, parse_recording};
use probeward_sensors::testing::{FakeWinrm, Fakes, snmp_v2c, windows_ntlm, wmi};
use probeward_sensors::{CredentialRequirement, PollOutput, ProtoError, Registry};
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

const MEMORY: &str = "Win32_PerfFormattedData_PerfOS_Memory";
const DISK: &str = "Win32_PerfRawData_PerfDisk_PhysicalDisk";
const PROCESSOR: &str = "Win32_PerfFormattedData_PerfOS_Processor";
const RAW_PROCESSOR: &str = "Win32_PerfRawData_PerfOS_Processor";

fn memory_params() -> Value {
    json!({
        "class": MEMORY,
        "counters": [
            {"key": "available_mb", "property": "AvailableMBytes", "name": "Available memory", "unit": "MB"},
            {"key": "committed", "property": "CommittedBytes", "unit": "B"},
        ]
    })
}

fn disk_params(mode: &str) -> Value {
    json!({
        "class": DISK,
        "instance": "_Total",
        "counters": [
            {"key": "read_bps", "property": "DiskReadBytesPerSec", "mode": mode, "unit": "B/s"},
        ]
    })
}

/// Seconds between the two recorded disk samples, from their `Timestamp_Sys100NS`.
fn recorded_seconds() -> f64 {
    (134_405_290_542_356_640_u64 - 134_405_290_510_950_161_u64) as f64 / 10_000_000.0
}

/// A disk sample as native WMI or WinRM would return it: the counter and the clock.
fn disk_sample(read: u64, clock: u64) -> Vec<WmiObject> {
    vec![wmi(
        "XmlFragment",
        &[
            ("Name", "_Total"),
            ("DiskReadBytesPersec", &read.to_string()),
            ("Timestamp_Sys100NS", &clock.to_string()),
        ],
    )]
}

// ----------------------------------------------------------------------------- win_perf

#[tokio::test]
async fn a_formatted_class_is_read_directly() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("perf-memory.xml")));
    let out = run("win_perf", memory_params(), &f, 0, None).await;
    assert_eq!(value(&out, "available_mb"), 4239.0);
    assert_eq!(value(&out, "committed"), 1_747_877_888.0);
    assert_eq!(value(&out, "counters_read"), 2.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(
        message(&out),
        format!("{MEMORY}: available_mb=4239 MB, committed=1747877888 B")
    );
    // A formatted read needs no clock and keeps no state.
    assert_eq!(out.state, None);
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].1.wql,
        format!("SELECT Name,AvailableMBytes,CommittedBytes FROM {MEMORY}")
    );
    assert_eq!(seen[0].1.namespace, "root/cimv2");
    assert_eq!(seen[0].0.addr.port(), 5985);
    assert!(!seen[0].0.https);
}

#[tokio::test]
async fn property_names_are_matched_without_regard_to_case() {
    // The target answers `PagesPersec`, whatever case the parameters use.
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("perf-memory.xml")));
    let params = json!({"class": MEMORY.to_uppercase(), "counters": [
        {"key": "pages", "property": "PagesPerSec"},
        {"key": "avail", "property": "availablembytes"},
    ]});
    let out = run("win_perf", params, &f, 0, None).await;
    assert_eq!(value(&out, "pages"), 0.0);
    assert_eq!(value(&out, "avail"), 4239.0);
}

#[tokio::test]
async fn an_instance_is_chosen_by_name_and_asked_for_alone() {
    let f = fakes(FakeWinrm::default().on(
        PROCESSOR,
        vec![wmi(
            "XmlFragment",
            &[("Name", "_Total"), ("PercentProcessorTime", "3")],
        )],
    ));
    let params = json!({"class": PROCESSOR, "instance": "_Total",
        "counters": [{"key": "busy", "property": "PercentProcessorTime"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    assert_eq!(value(&out, "busy"), 3.0);
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(
        seen[0].1.wql,
        format!("SELECT Name,PercentProcessorTime FROM {PROCESSOR} WHERE Name='_Total'")
    );
    assert_eq!(seen[0].1.limit, Some(1));
    assert!(message(&out).starts_with(&format!("{PROCESSOR} instance _Total:")));
}

#[tokio::test]
async fn a_hostile_instance_cannot_leave_its_string() {
    let f = fakes(FakeWinrm::default().on(PROCESSOR, vec![]));
    for (instance, tail) in [
        ("x' OR Name LIKE '%", r"WHERE Name='x\' OR Name LIKE \'%'"),
        (r"x\", r"WHERE Name='x\\'"),
        (r"x\' OR 1=1 --", r"WHERE Name='x\\\' OR 1=1 --'"),
        (
            "a; DELETE FROM Win32_Service",
            "WHERE Name='a; DELETE FROM Win32_Service'",
        ),
    ] {
        let params = json!({"class": PROCESSOR, "instance": instance,
            "counters": [{"key": "busy", "property": "PercentProcessorTime"}]});
        run("win_perf", params, &f, 0, None).await;
        let wql = f.winrm.queries().pop().unwrap();
        assert!(wql.ends_with(tail), "{wql}");
    }
}

#[tokio::test]
async fn an_instance_that_is_not_there_is_a_configuration_failure() {
    let f = fakes(FakeWinrm::default().on_fixture(PROCESSOR, &rec("perf-no-instance.xml")));
    let params = json!({"class": PROCESSOR, "instance": "99",
        "counters": [{"key": "busy", "property": "PercentProcessorTime"}]});
    let prev = Some(json!({"keep": 1}));
    let out = run("win_perf", params, &f, 0, prev.clone()).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("instance 99 does not exist"), "{msg}");
    assert_eq!(out.state, prev);
}

#[tokio::test]
async fn a_class_with_several_instances_needs_one_chosen() {
    let f = fakes(FakeWinrm::default().on_fixture(PROCESSOR, &rec("perf-processor-instances.xml")));
    let params = json!({"class": PROCESSOR,
        "counters": [{"key": "busy", "property": "PercentProcessorTime"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("several instances (0, 1, _Total)"), "{msg}");
    assert!(msg.contains("set `instance`"), "{msg}");
    // Never more than eleven asked for, however many instances the class has.
    assert_eq!(f.winrm.seen.lock().unwrap()[0].1.limit, Some(11));
}

#[tokio::test]
async fn a_class_that_returns_nothing_is_a_protocol_failure() {
    let f = fakes(FakeWinrm::default().on(MEMORY, vec![]));
    let out = run("win_perf", memory_params(), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("returned no instance"), "{msg}");
}

#[tokio::test]
async fn a_rate_is_the_increase_per_second_between_two_polls() {
    let f = fakes(FakeWinrm::default().on_fixture(DISK, &rec("perf-disk-raw-1.xml")));
    let params = json!({"class": DISK, "instance": "_Total", "counters": [
        {"key": "read_bps", "property": "DiskReadBytesPerSec", "mode": "rate", "unit": "B/s"},
        {"key": "disk_busy", "property": "PercentDiskTime", "mode": "percent", "unit": "%"},
        {"key": "write_total", "property": "DiskWriteBytesPerSec"},
    ]});
    // The first poll takes the starting reading and is not a failure.
    let first = run("win_perf", params.clone(), &f, 0, None).await;
    assert!(is_unknown(&first, "read_bps"));
    assert!(is_unknown(&first, "disk_busy"));
    // A plain value of a raw class needs no second sample.
    assert_eq!(value(&first, "write_total"), 3_142_288_896.0);
    assert_eq!(value(&first, "counters_read"), 1.0);
    assert_eq!(verdict(&first), None);
    assert!(
        message(&first).contains("some rates are known from the next poll"),
        "{}",
        message(&first)
    );
    assert!(first.state.is_some());
    // A raw class also asks for the clock.
    assert!(
        f.winrm.queries()[0].starts_with("SELECT Name,Timestamp_Sys100NS,DiskReadBytesPerSec,"),
        "{}",
        f.winrm.queries()[0]
    );

    f.winrm
        .set(DISK, parse_recording(&rec("perf-disk-raw-2.xml")).unwrap());
    let second = run("win_perf", params, &f, 3, first.state.clone()).await;
    let secs = recorded_seconds();
    let rate = 32_768.0 / secs;
    assert!(
        (value(&second, "read_bps") - rate).abs() < 1e-6,
        "{}",
        message(&second)
    );
    let busy = (453_242_503.0 - 452_075_240.0) / (secs * 10_000_000.0) * 100.0;
    assert!((value(&second, "disk_busy") - busy).abs() < 1e-9);
    assert_eq!(value(&second, "counters_read"), 3.0);
}

#[tokio::test]
async fn a_first_poll_with_only_rates_is_not_a_failure() {
    let f = fakes(FakeWinrm::default().on_fixture(DISK, &rec("perf-disk-raw-1.xml")));
    let out = run("win_perf", disk_params("rate"), &f, 0, None).await;
    assert!(is_unknown(&out, "read_bps"));
    assert_eq!(value(&out, "counters_read"), 0.0);
    assert!(
        message(&out).contains("first reading taken"),
        "{}",
        message(&out)
    );
    assert!(out.state.is_some());
}

#[tokio::test]
async fn a_counter_reset_gives_an_unknown_rate_and_a_new_baseline() {
    let f = fakes(FakeWinrm::default().on_fixture(DISK, &rec("perf-disk-raw-2.xml")));
    let later = run("win_perf", disk_params("rate"), &f, 0, None).await;
    // The machine restarted: the counter and the clock are lower than the saved ones.
    f.winrm
        .set(DISK, parse_recording(&rec("perf-disk-raw-1.xml")).unwrap());
    let reset = run("win_perf", disk_params("rate"), &f, 3, later.state).await;
    assert!(is_unknown(&reset, "read_bps"));
    assert_eq!(verdict(&reset), None);
    // The poll after it works from the new baseline.
    f.winrm
        .set(DISK, parse_recording(&rec("perf-disk-raw-2.xml")).unwrap());
    let next = run("win_perf", disk_params("rate"), &f, 6, reset.state).await;
    assert!((value(&next, "read_bps") - 32_768.0 / recorded_seconds()).abs() < 1e-6);
}

#[tokio::test]
async fn a_counter_that_went_backwards_or_a_clock_that_stood_still_is_unknown() {
    let f = fakes(FakeWinrm::default().on(DISK, disk_sample(1000, 100_000_000)));
    let base = run("win_perf", disk_params("rate"), &f, 0, None)
        .await
        .state;

    // The counter is lower and the clock has moved on: a reset, never a negative rate.
    f.winrm.set(DISK, disk_sample(400, 200_000_000));
    let out = run("win_perf", disk_params("rate"), &f, 10, base.clone()).await;
    assert!(is_unknown(&out, "read_bps"));
    // The same clock twice: no time passed, so no rate.
    f.winrm.set(DISK, disk_sample(5000, 100_000_000));
    let out = run("win_perf", disk_params("rate"), &f, 10, base.clone()).await;
    assert!(is_unknown(&out, "read_bps"));
    // A clock that went backwards.
    f.winrm.set(DISK, disk_sample(5000, 50_000_000));
    let out = run("win_perf", disk_params("rate"), &f, 10, base.clone()).await;
    assert!(is_unknown(&out, "read_bps"));
    // And a proper increase: 4000 in 10 s.
    f.winrm.set(DISK, disk_sample(5000, 200_000_000));
    let out = run("win_perf", disk_params("rate"), &f, 20, base).await;
    assert_eq!(value(&out, "read_bps"), 400.0);
}

#[tokio::test]
async fn a_counter_the_state_does_not_know_waits_for_its_own_first_sample() {
    // The sensor was edited: a second rate counter appears after the state was saved.
    let f = fakes(FakeWinrm::default().on(
        DISK,
        vec![wmi(
            "XmlFragment",
            &[
                ("Name", "_Total"),
                ("DiskReadBytesPersec", "1000"),
                ("DiskWriteBytesPersec", "50"),
                ("Timestamp_Sys100NS", "100000000"),
            ],
        )],
    ));
    let base = run("win_perf", disk_params("rate"), &f, 0, None)
        .await
        .state;
    f.winrm.set(
        DISK,
        vec![wmi(
            "XmlFragment",
            &[
                ("Name", "_Total"),
                ("DiskReadBytesPersec", "2000"),
                ("DiskWriteBytesPersec", "150"),
                ("Timestamp_Sys100NS", "200000000"),
            ],
        )],
    );
    let params = json!({"class": DISK, "instance": "_Total", "counters": [
        {"key": "read_bps", "property": "DiskReadBytesPerSec", "mode": "rate"},
        {"key": "write_bps", "property": "DiskWriteBytesPerSec", "mode": "rate"},
    ]});
    let out = run("win_perf", params, &f, 10, base).await;
    assert_eq!(value(&out, "read_bps"), 100.0);
    assert!(is_unknown(&out, "write_bps"));
}

#[tokio::test]
async fn scale_and_offset_turn_an_idle_share_into_a_busy_one() {
    let sample = |idle: &str, at: &str| {
        vec![wmi(
            "XmlFragment",
            &[
                ("Name", "_Total"),
                ("PercentProcessorTime", idle),
                ("Timestamp_Sys100NS", at),
            ],
        )]
    };
    let f = fakes(FakeWinrm::default().on(RAW_PROCESSOR, sample("0", "0")));
    let params = json!({"class": RAW_PROCESSOR, "instance": "_Total",
        "counters": [{"key": "busy", "property": "PercentProcessorTime",
                      "mode": "percent", "scale": -1.0, "offset": 100.0, "unit": "%"}]});
    let first = run("win_perf", params.clone(), &f, 0, None).await;
    f.winrm.set(RAW_PROCESSOR, sample("7500000", "10000000"));
    let out = run("win_perf", params, &f, 1, first.state).await;
    // 75% idle is 25% busy.
    assert!(
        (value(&out, "busy") - 25.0).abs() < 1e-9,
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_property_that_is_not_a_number_is_a_protocol_failure() {
    let f = fakes(FakeWinrm::default().on(
        MEMORY,
        vec![wmi("XmlFragment", &[("AvailableMBytes", "lots")])],
    ));
    let params =
        json!({"class": MEMORY, "counters": [{"key": "a", "property": "AvailableMBytes"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("no numeric value for AvailableMBytes"),
        "{msg}"
    );
    assert!(!msg.contains("lots"));

    // One readable counter is enough for a poll; the other is named as missing.
    f.winrm.set(
        MEMORY,
        vec![wmi(
            "XmlFragment",
            &[("AvailableMBytes", "7"), ("CommittedBytes", "")],
        )],
    );
    let params = json!({"class": MEMORY, "counters": [
        {"key": "a", "property": "AvailableMBytes"},
        {"key": "c", "property": "CommittedBytes"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    assert_eq!(value(&out, "a"), 7.0);
    assert!(is_unknown(&out, "c"));
    assert!(
        message(&out).contains("no number for CommittedBytes"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_raw_class_without_a_clock_cannot_give_a_rate() {
    let f = fakes(FakeWinrm::default().on(
        DISK,
        vec![wmi(
            "XmlFragment",
            &[("Name", "_Total"), ("DiskReadBytesPersec", "1")],
        )],
    ));
    let out = run("win_perf", disk_params("rate"), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("Timestamp_Sys100NS"), "{msg}");
}

#[tokio::test]
async fn a_property_the_class_does_not_have_is_a_configuration_failure() {
    let fault = parse_recording(&rec("fault-bad-wql.xml")).unwrap_err();
    let f = fakes(FakeWinrm::default().on_error(MEMORY, fault));
    let params = json!({"class": MEMORY, "counters": [{"key": "x", "property": "NoSuchProperty"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("WQL"), "{msg}");
}

#[tokio::test]
async fn a_class_the_target_does_not_have_is_a_configuration_failure() {
    let fault = parse_recording(&rec("fault-no-such-class.xml")).unwrap_err();
    let f = fakes(FakeWinrm::default().on_error("Win32_PerfRawData_NoSuch", fault));
    let params = json!({"class": "Win32_PerfRawData_NoSuch_Thing",
        "counters": [{"key": "x", "property": "Y"}]});
    let out = run("win_perf", params, &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("class does not exist"), "{msg}");
}

#[tokio::test]
async fn transport_failures_keep_their_kind_and_the_saved_state() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("perf-memory.xml")));
    let prev = Some(json!({"at": 1, "raw": {"k": 2}}));
    for (error, expected) in [
        (
            ProtoError::auth("rejected the Windows credential for monitor (NTLM)"),
            FailureKind::AuthFailed,
        ),
        (
            ProtoError::timeout("WinRM exchange did not finish"),
            FailureKind::Timeout,
        ),
        (
            ProtoError::unreachable("connection refused"),
            FailureKind::Unreachable,
        ),
    ] {
        f.winrm.fail_with(Some(error));
        let out = run("win_perf", memory_params(), &f, 0, prev.clone()).await;
        assert_eq!(failure(&out).0, expected);
        assert_eq!(out.state, prev);
    }
}

#[tokio::test]
async fn a_missing_or_wrong_credential_is_a_configuration_failure() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("perf-memory.xml")));
    let s = build("win_perf", memory_params());
    let (kind, msg) = failure(&s.poll(&f.ctx(None, at(0)), None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("needs a Windows credential"), "{msg}");
    let (kind, msg) = failure(&s.poll(&f.ctx(Some(snmp_v2c()), at(0)), None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("snmp_v2c"), "{msg}");
    assert!(f.winrm.queries().is_empty());
}

#[tokio::test]
async fn https_and_a_custom_port_reach_the_client() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("perf-memory.xml")));
    let mut p = memory_params();
    p["https"] = json!(true);
    p["accept_self_signed"] = json!(true);
    run("win_perf", p, &f, 0, None).await;
    let mut p = memory_params();
    p["port"] = json!(15985);
    run("win_perf", p, &f, 0, None).await;
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen[0].0.addr.port(), 5986);
    assert!(seen[0].0.https && seen[0].0.accept_self_signed);
    assert_eq!(seen[1].0.addr.port(), 15985);
}

#[tokio::test]
async fn native_wmi_answers_win_perf_in_place_of_winrm() {
    // Native WMI names properties as the class does, in the case the class uses.
    let mut f = Fakes::new();
    f.wmi = Arc::new(FakeWinrm::default().on(DISK, disk_sample(1000, 100_000_000)));
    let ctx = |secs| {
        let mut c = f.ctx(Some(windows_ntlm()), at(secs));
        c.clients = c.clients.for_windows(WindowsTransport::Wmi);
        c
    };
    let sensor = build("win_perf", disk_params("rate"));
    let first = sensor.poll(&ctx(0), None).await;
    assert!(is_unknown(&first, "read_bps"));
    f.wmi.set(DISK, disk_sample(6000, 200_000_000));
    let second = sensor.poll(&ctx(10), first.state).await;
    assert_eq!(value(&second, "read_bps"), 500.0);
    assert!(f.winrm.queries().is_empty(), "WinRM must not be used");
    assert_eq!(f.wmi.queries().len(), 2);
}

#[test]
fn win_perf_parameters_are_checked_strictly() {
    let r = Registry::new();
    let counter = json!({"key": "a", "property": "AvailableMBytes"});
    let base = |class: &str| json!({"class": class, "counters": [counter.clone()]});
    for class in [
        MEMORY,
        DISK,
        "win32_perfformatteddata_perfos_memory",
        "Win32_PerfFormattedData_Counters_ProcessorInformation",
    ] {
        r.validate("win_perf", &base(class))
            .unwrap_or_else(|e| panic!("{class}: {e}"));
    }
    let hostile_classes = [
        "",
        "Win32_OperatingSystem",
        "Win32_PerfFormattedData_",
        "Win32_PerfRawData_",
        "Win32_PerfFormattedData_PerfOS_Memory WHERE 1=1",
        "Win32_PerfFormattedData_PerfOS_Memory;",
        "Win32_PerfFormattedData_PerfOS_Memory'",
        "Win32_PerfFormattedData_Perf-OS",
        "Win32_PerfFormattedData_\u{0}",
        "Win32_PerfFormattedData_PerfOS_Memory,Win32_Process",
        "Win32_PerfFormattedData_Perf OS",
        "Win32_PerfFormattedData_a.b",
        "root\\cimv2:Win32_PerfFormattedData_x",
        "x Win32_PerfFormattedData_x",
    ];
    for class in hostile_classes {
        let e = r.validate("win_perf", &base(class)).expect_err(class);
        assert_eq!(e.field.as_deref(), Some("class"), "{class:?}: {e}");
    }
    let hostile_props = [
        "",
        "A B",
        "A,B",
        "A'",
        "A;",
        "A FROM Win32_Process",
        "*",
        "A-B",
        "1A",
        "A\nB",
        "A)",
        "A=1",
    ];
    for prop in hostile_props {
        let p = json!({"class": MEMORY, "counters": [{"key": "a", "property": prop}]});
        let e = r.validate("win_perf", &p).expect_err(prop);
        assert_eq!(e.field.as_deref(), Some("counters"), "{prop:?}: {e}");
    }
    let many: Vec<Value> = (0..31)
        .map(|i| json!({"key": format!("k{i}"), "property": "P"}))
        .collect();
    let one = |c: Value| json!({"class": MEMORY, "counters": [c]});
    let bad: Vec<(Value, &str)> = vec![
        (json!({"class": MEMORY}), "counters"),
        (json!({"class": MEMORY, "counters": []}), "counters"),
        (json!({"counters": [counter.clone()]}), "class"),
        (json!({"class": MEMORY, "counters": many}), "counters"),
        (
            json!({"class": MEMORY, "instance": "", "counters": [counter.clone()]}),
            "instance",
        ),
        (
            json!({"class": MEMORY, "instance": "a\nb", "counters": [counter.clone()]}),
            "instance",
        ),
        (
            json!({"class": MEMORY, "instance": "a".repeat(300), "counters": [counter.clone()]}),
            "instance",
        ),
        (
            json!({"class": MEMORY, "port": 0, "counters": [counter.clone()]}),
            "port",
        ),
        (
            json!({"class": MEMORY, "counters": [counter.clone()], "extra": 1}),
            "extra",
        ),
        (one(json!({"key": "A", "property": "P"})), "counters"),
        (one(json!({"key": "a b", "property": "P"})), "counters"),
        (one(json!({"key": "", "property": "P"})), "counters"),
        (
            one(json!({"key": "counters_read", "property": "P"})),
            "counters",
        ),
        (
            json!({"class": MEMORY, "counters": [
                {"key": "a", "property": "P"}, {"key": "a", "property": "Q"}]}),
            "counters",
        ),
        (
            one(json!({"key": "a", "property": "P", "scale": 0})),
            "counters",
        ),
        (
            one(json!({"key": "a", "property": "P", "unit": "x".repeat(21)})),
            "counters",
        ),
        (
            one(json!({"key": "a", "property": "P", "name": "x".repeat(81)})),
            "counters",
        ),
        // Rates and percentages are for raw classes only.
        (
            one(json!({"key": "a", "property": "P", "mode": "rate"})),
            "counters",
        ),
        (
            one(json!({"key": "a", "property": "P", "mode": "percent"})),
            "counters",
        ),
        (
            one(json!({"key": "a", "property": "P", "mode": "average"})),
            "counters[0].mode",
        ),
    ];
    for (params, field) in bad {
        let e = r
            .validate("win_perf", &params)
            .expect_err(&params.to_string());
        assert_eq!(e.field.as_deref(), Some(field), "{params}: {e}");
    }
    // Thirty counters is the limit, not a mistake.
    let thirty: Vec<Value> = (0..30)
        .map(|i| json!({"key": format!("k{i}"), "property": "P"}))
        .collect();
    r.validate("win_perf", &json!({"class": MEMORY, "counters": thirty}))
        .expect("30 counters");
}

#[test]
fn win_perf_declares_its_channels_and_has_a_template() {
    let r = Registry::new();
    let declared = r.declared_channels("win_perf", &memory_params());
    assert_eq!(declared.len(), 2);
    assert_eq!(declared[0].key.to_string(), "available_mb");
    assert_eq!(declared[0].name, "Available memory");
    assert!(!declared[0].unit.is_empty());
    assert_eq!(declared[1].name, "committed");
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    let template = t.sensor_for_kind("win_perf").expect("template");
    assert_eq!(template.suggested_interval_secs, 60);
    assert!(t.channel("win_perf", "counters_read").is_some());
    assert!(!r.requires_admin("win_perf"));
    assert_eq!(
        r.required_credential("win_perf"),
        Some(CredentialRequirement::Windows)
    );
}

#[test]
fn win_perf_identity_ignores_case_and_counter_order() {
    let r = Registry::new();
    let a = json!({"class": MEMORY, "instance": "_Total", "counters": [
        {"key": "a", "property": "AvailableMBytes"}, {"key": "b", "property": "PagesPerSec"}]});
    let b = json!({"class": MEMORY.to_lowercase(), "instance": "_TOTAL", "counters": [
        {"key": "x", "property": "pagespersec"}, {"key": "y", "property": "availablembytes"}]});
    let c = json!({"class": MEMORY, "instance": "_Total", "counters": [
        {"key": "a", "property": "AvailableMBytes"}]});
    assert_eq!(
        r.identity_key("win_perf", &a),
        r.identity_key("win_perf", &b)
    );
    assert_ne!(
        r.identity_key("win_perf", &a),
        r.identity_key("win_perf", &c)
    );
}

// ------------------------------------------------------------------------------ win_wql

const DISKS: &str = "FROM Win32_LogicalDisk";
const SERVICES: &str = "FROM Win32_Service";
const STORAGE: &str = "FROM MSFT_Disk";
const DISKS_QUERY: &str =
    "SELECT DeviceID,DriveType,FileSystem,FreeSpace,Size,Status FROM Win32_LogicalDisk";
const SERVICES_QUERY: &str = "SELECT Name,State,ExitCode,ProcessId FROM Win32_Service WHERE Name='NTDS' OR Name='DNS' OR Name='Spooler'";
const STORAGE_QUERY: &str =
    "SELECT Number,Size,HealthStatus,OperationalStatus,IsOffline FROM MSFT_Disk";

fn disk_c_params() -> Value {
    json!({
        "query": DISKS_QUERY,
        "key_property": "DeviceID",
        "key_value": "c:",
        "channels": [
            {"key": "free", "property": "FreeSpace", "name": "Free space", "unit": "B"},
            {"key": "size", "property": "Size", "unit": "B"},
            {"key": "type", "property": "DriveType"},
        ]
    })
}

#[tokio::test]
async fn the_row_named_by_the_key_property_is_read() {
    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let out = run("win_wql", disk_c_params(), &f, 0, None).await;
    assert_eq!(value(&out, "free"), 37_424_132_096.0);
    assert_eq!(value(&out, "size"), 50_865_369_088.0);
    assert_eq!(value(&out, "type"), 3.0);
    assert_eq!(value(&out, "values_read"), 3.0);
    assert_eq!(verdict(&out), None);
    assert_eq!(message(&out), "free=37424132096, size=50865369088, type=3");
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    // The query goes out as written, to the default namespace, and every row is read to find
    // the key.
    assert_eq!(seen[0].1.wql, DISKS_QUERY);
    assert_eq!(seen[0].1.namespace, "root/cimv2");
    assert_eq!(seen[0].1.limit, None);
    assert_eq!(seen[0].0.addr.port(), 5985);
    // The row with another key is another row.
    let mut p = disk_c_params();
    p["key_value"] = json!("D:");
    let out = run("win_wql", p, &f, 0, None).await;
    assert_eq!(value(&out, "type"), 5.0);
    assert_eq!(value(&out, "size"), 789_645_312.0);
}

#[tokio::test]
async fn without_a_key_the_first_row_is_read_and_only_one_is_asked_for() {
    let f = fakes(FakeWinrm::default().on_fixture(SERVICES, &rec("wql-services.xml")));
    let params = json!({
        "query": SERVICES_QUERY,
        "channels": [
            {"key": "state", "property": "State",
             "value_map": [{"from": "Stopped", "to": 1}, {"from": "Running", "to": 4}]},
            {"key": "pid", "property": "ProcessId"},
        ]
    });
    let out = run("win_wql", params.clone(), &f, 0, None).await;
    assert_eq!(value(&out, "state"), 4.0);
    assert_eq!(value(&out, "pid"), 2216.0);
    assert_eq!(f.winrm.seen.lock().unwrap()[0].1.limit, Some(1));
    // The map also gives the number its label, known before the first poll.
    let declared = Registry::new().declared_channels("win_wql", &params);
    assert_eq!(declared[0].labels.len(), 2);
}

#[tokio::test]
async fn another_namespace_booleans_and_an_expected_value() {
    let f = fakes(FakeWinrm::default().on_fixture(STORAGE, &rec("wql-storage-disk.xml")));
    let params = json!({
        "query": STORAGE_QUERY,
        "namespace": r"root\Microsoft\Windows\Storage",
        "channels": [
            {"key": "health", "property": "HealthStatus", "expected": 0},
            {"key": "offline", "property": "IsOffline", "expected": false,
             "value_map": [{"from": false, "to": 0}, {"from": true, "to": 1}]},
            {"key": "size_gb", "property": "Size", "scale": 1e-9, "unit": "GB"},
        ]
    });
    let out = run("win_wql", params.clone(), &f, 0, None).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "health"), 0.0);
    assert_eq!(value(&out, "offline"), 0.0);
    assert!((value(&out, "size_gb") - 51.539607552).abs() < 1e-9);
    assert_eq!(
        f.winrm.seen.lock().unwrap()[0].1.namespace,
        "root/Microsoft/Windows/Storage"
    );

    // The disk goes offline and unhealthy: Down, saying which expectation failed.
    f.winrm.set(
        STORAGE,
        vec![wmi(
            "XmlFragment",
            &[
                ("Number", "0"),
                ("HealthStatus", "2"),
                ("IsOffline", "true"),
                ("Size", "1"),
            ],
        )],
    );
    let out = run("win_wql", params, &f, 1, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "health"), 2.0);
    assert_eq!(value(&out, "offline"), 1.0);
    let msg = message(&out);
    assert!(
        msg.contains("HealthStatus is 2 but 0 was expected"),
        "{msg}"
    );
    assert!(
        msg.contains("IsOffline is true but false was expected"),
        "{msg}"
    );
}

#[tokio::test]
async fn text_and_names_are_compared_without_regard_to_case() {
    let f = fakes(FakeWinrm::default().on_fixture(SERVICES, &rec("wql-services.xml")));
    let params = json!({
        "query": SERVICES_QUERY,
        "key_property": "name", "key_value": "ntds",
        "channels": [{"key": "pid", "property": "processid"},
                     {"key": "state", "property": "STATE", "expected": "running",
                      "value_map": [{"from": "RUNNING", "to": 4}]}]
    });
    let out = run("win_wql", params, &f, 0, None).await;
    assert_eq!(value(&out, "pid"), 668.0);
    assert_eq!(value(&out, "state"), 4.0);
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn a_value_that_is_not_a_number_or_is_missing_makes_the_sensor_down() {
    let f = fakes(FakeWinrm::default().on_fixture(SERVICES, &rec("wql-services.xml")));
    let params = json!({"query": "SELECT * FROM Win32_Service", "channels": [
        {"key": "state", "property": "State"},
        {"key": "gone", "property": "Status"},
        {"key": "pid", "property": "ProcessId"}]});
    let out = run("win_wql", params, &f, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "state"));
    assert!(is_unknown(&out, "gone"));
    assert_eq!(value(&out, "pid"), 2216.0);
    assert_eq!(value(&out, "values_read"), 1.0);
    let msg = message(&out);
    assert!(
        msg.contains("State is Running, which is not a number; add a value map entry"),
        "{msg}"
    );
    assert!(msg.contains("Status has no value"), "{msg}");

    // A null property (xsi:nil) is a missing value, and an optional one is only unknown.
    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let params = json!({"query": DISKS_QUERY, "key_property": "DeviceID", "key_value": "C:",
        "channels": [{"key": "s", "property": "Status", "required": false}]});
    let out = run("win_wql", params, &f, 0, None).await;
    assert_eq!(verdict(&out), None);
    assert!(is_unknown(&out, "s"));
}

#[tokio::test]
async fn text_from_the_target_is_cleaned_and_shortened_in_the_message() {
    let f = fakes(FakeWinrm::default().on(
        SERVICES,
        vec![wmi(
            "XmlFragment",
            &[("Name", &format!("a\u{7}b{}", "x".repeat(200)))],
        )],
    ));
    let params = json!({"query": "SELECT Name FROM Win32_Service", "channels": [
        {"key": "n", "property": "Name"}]});
    let out = run("win_wql", params, &f, 0, None).await;
    let msg = message(&out);
    assert!(!msg.contains('\u{7}'), "{msg:?}");
    assert!(msg.len() < 200, "{msg}");
}

#[tokio::test]
async fn no_row_and_the_wrong_row_are_configuration_failures() {
    let f = fakes(FakeWinrm::default().on(DISKS, vec![]));
    let out = run("win_wql", disk_c_params(), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("none of the 0 row(s)"), "{msg}");
    let params = json!({"query": DISKS_QUERY, "channels": [{"key": "a", "property": "Size"}]});
    let (kind, msg) = failure(&run("win_wql", params, &f, 0, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("returned no rows"), "{msg}");

    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let mut p = disk_c_params();
    p["key_value"] = json!("Z:");
    let (kind, msg) = failure(&run("win_wql", p, &f, 0, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(
        msg.contains("none of the 3 row(s) the query returned has DeviceID equal to Z:"),
        "{msg}"
    );
}

#[tokio::test]
async fn a_key_that_matches_two_rows_is_ambiguous() {
    let row = |n: &str| wmi("XmlFragment", &[("Name", n), ("Size", "1")]);
    let f = fakes(FakeWinrm::default().on(DISKS, vec![row("a"), row("A"), row("b")]));
    let params = json!({"query": "SELECT Name,Size FROM Win32_LogicalDisk",
        "key_property": "Name", "key_value": "a",
        "channels": [{"key": "s", "property": "Size"}]});
    let (kind, msg) = failure(&run("win_wql", params, &f, 0, None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("2 rows have Name equal to a"), "{msg}");
}

#[tokio::test]
async fn target_errors_keep_their_kind_and_the_saved_state() {
    let params = json!({"query": "SELECT NoSuchProperty FROM Win32_OperatingSystem",
        "channels": [{"key": "x", "property": "NoSuchProperty"}]});
    for (fixture_name, expected_message) in [
        ("fault-bad-wql.xml", "WQL"),
        ("fault-no-such-class.xml", "class does not exist"),
        ("fault-no-such-namespace.xml", "namespace"),
    ] {
        let fault = parse_recording(&rec(fixture_name)).unwrap_err();
        let f = fakes(FakeWinrm::default().on_error("Win32_OperatingSystem", fault));
        let prev = Some(json!({"keep": 1}));
        let out = run("win_wql", params.clone(), &f, 0, prev.clone()).await;
        let (kind, msg) = failure(&out);
        assert_eq!(kind, FailureKind::Config, "{fixture_name}");
        assert!(msg.contains(expected_message), "{msg}");
        assert_eq!(out.state, prev);
    }
    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    for (error, expected) in [
        (
            ProtoError::auth("rejected the Windows credential for monitor (NTLM)"),
            FailureKind::AuthFailed,
        ),
        (ProtoError::timeout("did not finish"), FailureKind::Timeout),
        (
            ProtoError::unreachable("connection refused"),
            FailureKind::Unreachable,
        ),
    ] {
        f.winrm.fail_with(Some(error));
        assert_eq!(
            failure(&run("win_wql", disk_c_params(), &f, 0, None).await).0,
            expected
        );
    }
}

#[tokio::test]
async fn a_missing_or_wrong_credential_is_a_configuration_failure_for_wql_too() {
    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let s = build("win_wql", disk_c_params());
    let (kind, _) = failure(&s.poll(&f.ctx(None, at(0)), None).await);
    assert_eq!(kind, FailureKind::Config);
    let (kind, msg) = failure(&s.poll(&f.ctx(Some(snmp_v2c()), at(0)), None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("snmp_v2c"), "{msg}");
    assert!(f.winrm.queries().is_empty());
}

#[tokio::test]
async fn win_wql_reaches_the_client_over_https_and_native_wmi() {
    let f = fakes(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let mut p = disk_c_params();
    p["https"] = json!(true);
    p["port"] = json!(15986);
    run("win_wql", p, &f, 0, None).await;
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen[0].0.addr.port(), 15986);
    assert!(seen[0].0.https);

    let mut g = Fakes::new();
    g.wmi = Arc::new(FakeWinrm::default().on_fixture(DISKS, &rec("wql-disks.xml")));
    let mut ctx = g.ctx(Some(windows_ntlm()), at(0));
    ctx.clients = ctx.clients.for_windows(WindowsTransport::Wmi);
    let out = build("win_wql", disk_c_params()).poll(&ctx, None).await;
    assert_eq!(value(&out, "size"), 50_865_369_088.0);
    assert!(g.winrm.queries().is_empty());
    assert_eq!(g.wmi.queries(), vec![DISKS_QUERY.to_owned()]);
}

#[test]
fn only_administrators_attach_win_wql() {
    let r = Registry::new();
    assert!(r.requires_admin("win_wql"));
    assert!(!r.requires_admin("win_perf"));
    assert_eq!(
        r.required_credential("win_wql"),
        Some(CredentialRequirement::Windows)
    );
}

#[test]
fn win_wql_accepts_the_queries_an_administrator_would_write() {
    let r = Registry::new();
    let ch = json!([{"key": "v", "property": "Size"}]);
    for query in [
        "SELECT * FROM Win32_LogicalDisk",
        "select Size from win32_logicaldisk where DeviceID = 'C:' and Size > 0",
        "SELECT Size, FreeSpace FROM Win32_LogicalDisk WHERE (DriveType = 3 OR DriveType = 2) AND Size IS NOT NULL",
        "SELECT Size FROM Win32_LogicalDisk WHERE VolumeName LIKE '%data;1%'",
        "SELECT Size\nFROM Win32_LogicalDisk\nWHERE DeviceID='C:'\n",
        r"SELECT Size FROM Win32_Directory WHERE Name = 'C:\\Windows\\System32'",
        "SELECT Size FROM Win32_LogicalDisk WHERE Name = \"it's\"",
        "SELECT Size FROM Win32_LogicalDisk WHERE Name = 'DROP; DELETE -- /* x */'",
    ] {
        r.validate("win_wql", &json!({"query": query, "channels": ch}))
            .unwrap_or_else(|e| panic!("{query}: {e}"));
    }
    for ns in [
        "root\\cimv2",
        "root/cimv2",
        "ROOT\\WMI",
        "root\\Microsoft\\Windows\\Storage",
    ] {
        r.validate(
            "win_wql",
            &json!({"query": "SELECT * FROM X", "namespace": ns, "channels": ch}),
        )
        .unwrap_or_else(|e| panic!("{ns}: {e}"));
    }
}

#[test]
fn win_wql_refuses_everything_that_is_not_one_select() {
    let r = Registry::new();
    let ch = json!([{"key": "v", "property": "Size"}]);
    let refused = [
        "",
        "   ",
        "DELETE FROM Win32_Share",
        "UPDATE Win32_Service SET Name='x'",
        "INSERT INTO Win32_Service VALUES (1)",
        "DROP TABLE x",
        "EXEC xp_cmdshell 'dir'",
        "SELECT Size FROM Win32_LogicalDisk; DELETE FROM Win32_Share",
        "SELECT Size FROM Win32_LogicalDisk;",
        "SELECT Size FROM Win32_LogicalDisk\n; SELECT Size FROM Win32_Share",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='C:' SELECT Size FROM Win32_Share",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID IN (SELECT DeviceID FROM Win32_Volume)",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='C:' UNION SELECT Size FROM Win32_Share",
        "ASSOCIATORS OF {Win32_Service.Name='x'}",
        "REFERENCES OF {Win32_Service.Name='x'} WHERE ClassDefsOnly",
        "SELECT * FROM Win32_Service WHERE Name='x' ASSOCIATORS OF {Win32_Service.Name='x'}",
        "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        "SELECT * FROM Win32_Process WITHIN 1",
        "SELECT * FROM __Namespace",
        "SELECT * FROM __Win32Provider",
        "SELECT * FROM Win32_Process GROUP WITHIN 5 BY Name",
        "SELECT * FROM Win32_Process ORDER BY Name",
        "SELECT COUNT(*) FROM Win32_Process",
        "SELECT Size FROM Win32_LogicalDisk -- trailing",
        "SELECT Size FROM Win32_LogicalDisk /* c */",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='C:' # c",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='C:",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID=\"C:'",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='C:\\",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='a\u{0}b'",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='a\nb'",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID=@x",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID=$x",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID={x}",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID=`x`",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID=[x]",
        "SELECT Size FROM Win32_LogicalDisk, Win32_Share",
        "SELECT Size FROM Win32_LogicalDisk Win32_Share",
        "SELECT Size, FROM Win32_LogicalDisk",
        "SELECT FROM Win32_LogicalDisk",
        "SELECT Size Win32_LogicalDisk",
        "SELECT Size FROM",
        "SELECT Size FROM Win32_LogicalDisk WHERE",
        "SELECT Size FROM 1Win32",
        "SELECT Size FROM Win32.LogicalDisk",
        "SELECT Size.x FROM Win32_LogicalDisk",
        "SELECT\u{0}Size FROM Win32_LogicalDisk",
        "SELECTSize FROM Win32_LogicalDisk",
        "/* x */ SELECT Size FROM Win32_LogicalDisk",
        "\u{ff1b}SELECT Size FROM Win32_LogicalDisk",
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='x' OR 1=1; --",
    ];
    for query in refused {
        let e = r
            .validate("win_wql", &json!({"query": query, "channels": ch}))
            .expect_err(&format!("{query:?} must be refused"));
        assert_eq!(e.field.as_deref(), Some("query"), "{query:?}: {e}");
    }
    let long = format!(
        "SELECT Size FROM Win32_LogicalDisk WHERE DeviceID='{}'",
        "x".repeat(2000)
    );
    assert!(
        r.validate("win_wql", &json!({"query": long, "channels": ch}))
            .is_err()
    );
}

#[test]
fn win_wql_parameters_are_checked() {
    let r = Registry::new();
    let q = "SELECT Size,FreeSpace FROM Win32_LogicalDisk";
    let size = json!([{"key": "v", "property": "Size"}]);
    r.validate("win_wql", &json!({"query": q, "channels": size}))
        .expect("valid");
    let chan = |c: Value| json!({"query": q, "channels": [c]});
    let with = |extra: Value| {
        let mut p = json!({"query": q, "channels": size});
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };
    let many: Vec<Value> = (0..31)
        .map(|i| json!({"key": format!("k{i}"), "property": "Size"}))
        .collect();
    let bad: Vec<(Value, &str)> = vec![
        (json!({"channels": size}), "query"),
        (json!({"query": q}), "channels"),
        (json!({"query": q, "channels": []}), "channels"),
        (json!({"query": q, "channels": many}), "channels"),
        (with(json!({"port": 0})), "port"),
        (with(json!({"extra": 1})), "extra"),
        // Namespaces.
        (with(json!({"namespace": ""})), "namespace"),
        (with(json!({"namespace": "cimv2"})), "namespace"),
        (with(json!({"namespace": "root\\cimv2'; --"})), "namespace"),
        (with(json!({"namespace": "root\\..\\x"})), "namespace"),
        (
            with(json!({"namespace": "root/a/b/c/d/e/f/g/h"})),
            "namespace",
        ),
        // The key goes in pairs and names a property the query selects.
        (with(json!({"key_property": "Size"})), "key_value"),
        (with(json!({"key_value": "x"})), "key_value"),
        (
            with(json!({"key_property": "Name", "key_value": "x"})),
            "key_property",
        ),
        (
            with(json!({"key_property": "Size,Name", "key_value": "x"})),
            "key_property",
        ),
        (
            with(json!({"key_property": "Size", "key_value": ""})),
            "key_value",
        ),
        (
            with(json!({"key_property": "Size", "key_value": "a\nb"})),
            "key_value",
        ),
        // Channels.
        (chan(json!({"key": "V", "property": "Size"})), "channels"),
        (
            chan(json!({"key": "values_read", "property": "Size"})),
            "channels",
        ),
        (chan(json!({"key": "v", "property": "Name"})), "channels"),
        (
            chan(json!({"key": "v", "property": "Size FROM x"})),
            "channels",
        ),
        (chan(json!({"key": "v", "property": "Size'"})), "channels"),
        (
            chan(json!({"key": "v", "property": "Size", "scale": 0})),
            "channels",
        ),
        (
            chan(json!({"key": "v", "property": "Size", "expected": [1]})),
            "channels",
        ),
        (
            chan(json!({"key": "v", "property": "Size", "value_map": [{"from": [1], "to": 1}]})),
            "channels",
        ),
        (
            chan(json!({"key": "v", "property": "Size", "unit": "x".repeat(21)})),
            "channels",
        ),
        (
            json!({"query": q, "channels": [
                {"key": "v", "property": "Size"}, {"key": "v", "property": "FreeSpace"}]}),
            "channels",
        ),
    ];
    for (params, field) in bad {
        let e = r
            .validate("win_wql", &params)
            .expect_err(&params.to_string());
        assert_eq!(e.field.as_deref(), Some(field), "{params}: {e}");
    }
    // `SELECT *` takes any property, and the key may be any of them.
    r.validate(
        "win_wql",
        &json!({"query": "SELECT * FROM Win32_Share", "key_property": "Name", "key_value": "C$",
            "channels": [{"key": "t", "property": "Type"}]}),
    )
    .expect("valid");
}

#[test]
fn win_wql_has_a_template_and_a_stable_identity() {
    let r = Registry::new();
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    assert_eq!(
        t.sensor_for_kind("win_wql")
            .expect("template")
            .suggested_interval_secs,
        300
    );
    assert!(t.channel("win_wql", "values_read").is_some());
    let a = json!({"query": "SELECT Size FROM Win32_LogicalDisk", "namespace": "root\\cimv2",
        "channels": [{"key": "a", "property": "Size"}]});
    let b = json!({"query": "select  size\nfrom win32_logicaldisk", "namespace": "ROOT/CIMV2",
        "channels": [{"key": "b", "property": "Size"}]});
    let c = json!({"query": "SELECT Size FROM Win32_LogicalDisk", "namespace": "root\\wmi",
        "channels": [{"key": "a", "property": "Size"}]});
    assert_eq!(r.identity_key("win_wql", &a), r.identity_key("win_wql", &b));
    assert_ne!(r.identity_key("win_wql", &a), r.identity_key("win_wql", &c));
    let declared = r.declared_channels("win_wql", &disk_c_params());
    assert_eq!(declared[0].name, "Free space");
    assert!(!declared[0].unit.is_empty());
}
