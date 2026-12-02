//! The four SNMP sensors against a replay of a recorded net-snmp walk, with the walk edited
//! between polls to simulate counters moving, interfaces changing and agents misbehaving.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::proto::snmp::{Oid, SnmpValue};
use probeward_sensors::testing::{FakeSnmp, Fakes, snmp_v2c, ssh_password};
use probeward_sensors::{PollContext, PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn agent() -> (Fakes, Arc<FakeSnmp>) {
    let snmp = Arc::new(FakeSnmp::from_walk(&fixture("net-snmp-linux.walk")));
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    (f, snmp)
}

fn ctx(f: &Fakes, secs: i64) -> PollContext {
    f.ctx(Some(snmp_v2c()), at(secs))
}

async fn poll(kind: &str, params: Value, f: &Fakes, secs: i64, prev: Option<Value>) -> PollOutput {
    build(kind, params).poll(&ctx(f, secs), prev).await
}

// ------------------------------------------------------------- credentials and failures

#[tokio::test]
async fn snmp_sensors_need_an_snmp_credential() {
    let (f, _) = agent();
    for kind in ["snmp_cpu", "snmp_memory", "snmp_uptime"] {
        let none = build(kind, json!({})).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(failure(&none).0, FailureKind::Config, "{kind}");
        let wrong = build(kind, json!({}))
            .poll(&f.ctx(Some(ssh_password()), t0()), None)
            .await;
        let (k, msg) = failure(&wrong);
        assert_eq!(k, FailureKind::Config);
        assert!(msg.contains("ssh_password"), "{msg}");
    }
}

#[tokio::test]
async fn agent_failures_are_passed_through_with_their_class() {
    let (f, snmp) = agent();
    snmp.fail_with(Some(ProtoError::timeout("no SNMP answer")));
    for kind in ["snmp_cpu", "snmp_memory", "snmp_uptime"] {
        assert_eq!(
            failure(&poll(kind, json!({}), &f, 0, None).await).0,
            FailureKind::Timeout,
            "{kind}"
        );
    }
    let iface = json!({"if_index": 3, "if_name": "wlan0"});
    assert_eq!(
        failure(&poll("snmp_interface", iface.clone(), &f, 0, None).await).0,
        FailureKind::Timeout
    );
    snmp.fail_with(Some(ProtoError::auth("SNMPv3 authentication failed")));
    assert_eq!(
        failure(&poll("snmp_uptime", json!({}), &f, 0, None).await).0,
        FailureKind::AuthFailed
    );
}

#[tokio::test]
async fn a_failed_poll_keeps_the_previous_state() {
    let (f, snmp) = agent();
    let first = poll("snmp_uptime", json!({}), &f, 0, None).await;
    snmp.fail_with(Some(ProtoError::timeout("no answer")));
    let failed = poll("snmp_uptime", json!({}), &f, 60, first.state.clone()).await;
    assert_eq!(failed.state, first.state);
}

// ------------------------------------------------------------- uptime

#[tokio::test]
async fn uptime_prefers_host_resources_over_sysuptime() {
    let (f, _) = agent();
    let out = poll("snmp_uptime", json!({}), &f, 0, None).await;
    // hrSystemUptime is 2321392 centiseconds in the recording; sysUpTime is the agent's own.
    assert_eq!(value(&out, "uptime_s"), 23213.0);
    assert_eq!(value(&out, "restarted"), 0.0);
    assert!(
        message(&out).contains("hrSystemUptime"),
        "{}",
        message(&out)
    );
    assert_channels_declared("snmp_uptime", &out);
}

#[tokio::test]
async fn uptime_falls_back_to_engine_time_then_sysuptime() {
    let (f, snmp) = agent();
    snmp.remove("1.3.6.1.2.1.25.1.1.0");
    let out = poll("snmp_uptime", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "uptime_s"), 248.0);
    assert!(message(&out).contains("snmpEngineTime"));
    snmp.remove("1.3.6.1.6.3.10.2.1.3.0");
    let out = poll("snmp_uptime", json!({}), &f, 0, None).await;
    let sys_up = snmp
        .get_value("1.3.6.1.2.1.1.3.0")
        .and_then(|v| v.as_u64())
        .expect("recorded sysUpTime");
    assert_eq!(value(&out, "uptime_s"), (sys_up / 100) as f64);
    assert!(message(&out).contains("sysUpTime"));
    snmp.remove("1.3.6.1.2.1.1.3.0");
    let out = poll("snmp_uptime", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn a_decrease_between_polls_is_a_visible_restart() {
    let (f, snmp) = agent();
    let first = poll("snmp_uptime", json!({}), &f, 0, None).await;
    assert_eq!(value(&first, "restarted"), 0.0);
    snmp.set("1.3.6.1.2.1.25.1.1.0", SnmpValue::TimeTicks(500));
    let second = poll("snmp_uptime", json!({}), &f, 300, first.state.clone()).await;
    assert_eq!(value(&second, "uptime_s"), 5.0);
    assert_eq!(value(&second, "restarted"), 1.0);
    assert!(message(&second).contains("restarted"));
    // The poll after that is back to normal.
    snmp.set("1.3.6.1.2.1.25.1.1.0", SnmpValue::TimeTicks(30_500));
    let third = poll("snmp_uptime", json!({}), &f, 600, second.state.clone()).await;
    assert_eq!(value(&third, "restarted"), 0.0);
}

#[tokio::test]
async fn switching_uptime_source_is_not_mistaken_for_a_restart() {
    let (f, snmp) = agent();
    let first = poll("snmp_uptime", json!({}), &f, 0, None).await;
    snmp.remove("1.3.6.1.2.1.25.1.1.0");
    let second = poll("snmp_uptime", json!({}), &f, 60, first.state).await;
    assert_eq!(value(&second, "restarted"), 0.0);
}

// ------------------------------------------------------------- cpu

#[tokio::test]
async fn cpu_is_the_average_over_all_processors() {
    let (f, _) = agent();
    let out = poll("snmp_cpu", json!({}), &f, 0, None).await;
    // 16 processors in the recording, loads summing to 54.
    assert_eq!(value(&out, "cpu_pct"), 54.0 / 16.0);
    assert!(message(&out).contains("16 processor"));
    assert_channels_declared("snmp_cpu", &out);
}

#[tokio::test]
async fn cpu_falls_back_to_ucd_idle() {
    let (f, snmp) = agent();
    snmp.remove_subtree("1.3.6.1.2.1.25.3.3");
    let out = poll("snmp_cpu", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "cpu_pct"), 3.0, "100 minus ssCpuIdle 97");
    snmp.remove("1.3.6.1.4.1.2021.11.11.0");
    let out = poll("snmp_cpu", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn cpu_survives_a_truncated_table_and_nonsense_values() {
    let (f, snmp) = agent();
    // Keep three rows, as if the walk had been cut short.
    for n in 196_611..=196_623 {
        snmp.remove(&format!("1.3.6.1.2.1.25.3.3.1.2.{n}"));
    }
    let out = poll("snmp_cpu", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "cpu_pct"), (7.0 + 3.0 + 3.0) / 3.0);

    // Rows that cannot be percentages are ignored; with none left it falls back.
    snmp.set("1.3.6.1.2.1.25.3.3.1.2.196608", SnmpValue::Integer(-5));
    snmp.set("1.3.6.1.2.1.25.3.3.1.2.196609", SnmpValue::Integer(4000));
    snmp.set(
        "1.3.6.1.2.1.25.3.3.1.2.196610",
        SnmpValue::OctetString(b"busy".to_vec()),
    );
    let out = poll("snmp_cpu", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "cpu_pct"), 3.0);
}

// ------------------------------------------------------------- memory

const TOTAL_KB: f64 = 131_591_364.0;

#[tokio::test]
async fn memory_uses_the_ucd_group_without_counting_buffers_and_cache() {
    let (f, _) = agent();
    let out = poll("snmp_memory", json!({}), &f, 0, None).await;
    let used_kb = TOTAL_KB - 74_555_332.0 - 38_152.0 - 40_354_120.0;
    assert_eq!(value(&out, "total_bytes"), TOTAL_KB * 1024.0);
    assert_eq!(value(&out, "used_bytes"), used_kb * 1024.0);
    assert!((value(&out, "used_pct") - used_kb / TOTAL_KB * 100.0).abs() < 1e-9);
    assert!(
        value(&out, "used_pct") < 20.0,
        "the 40 GB of page cache must not count as used: {}",
        value(&out, "used_pct")
    );
    assert_channels_declared("snmp_memory", &out);
}

#[tokio::test]
async fn memory_falls_back_to_host_resources_and_uses_the_available_row() {
    let (f, snmp) = agent();
    snmp.remove_subtree("1.3.6.1.4.1.2021.4");
    let out = poll("snmp_memory", json!({}), &f, 0, None).await;
    let used_kb = TOTAL_KB - 109_380_800.0;
    assert_eq!(value(&out, "total_bytes"), TOTAL_KB * 1024.0);
    assert_eq!(value(&out, "used_bytes"), used_kb * 1024.0);
    assert!(message(&out).contains("hrStorage"), "{}", message(&out));
    assert!(value(&out, "used_pct") < 20.0);
}

#[tokio::test]
async fn memory_from_host_resources_subtracts_buffers_and_cache_when_there_is_no_available_row() {
    let (f, snmp) = agent();
    snmp.remove_subtree("1.3.6.1.4.1.2021.4");
    for col in 2..=6 {
        snmp.remove(&format!("1.3.6.1.2.1.25.2.3.1.{col}.11"));
    }
    let out = poll("snmp_memory", json!({}), &f, 0, None).await;
    let used_kb = 57_036_032.0 - 38_152.0 - 40_354_120.0;
    assert_eq!(value(&out, "used_bytes"), used_kb * 1024.0);
    assert!(
        message(&out).contains("buffers and cache excluded"),
        "{}",
        message(&out)
    );
    snmp.remove_subtree("1.3.6.1.2.1.25.2");
    let out = poll("snmp_memory", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn memory_with_a_zero_sized_ram_row_is_a_failure_not_a_division() {
    let (f, snmp) = agent();
    snmp.remove_subtree("1.3.6.1.4.1.2021.4");
    snmp.set("1.3.6.1.2.1.25.2.3.1.5.1", SnmpValue::Integer(0));
    let out = poll("snmp_memory", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

// ------------------------------------------------------------- interfaces

const WLAN: &str = "1.3.6.1.2.1.31.1.1.1";
fn iface(idx: u32, name: &str) -> Value {
    json!({"if_index": idx, "if_name": name, "if_descr": name})
}
fn set_hc(snmp: &FakeSnmp, idx: u32, inb: u64, outb: u64) {
    snmp.set(&format!("{WLAN}.6.{idx}"), SnmpValue::Counter64(inb));
    snmp.set(&format!("{WLAN}.10.{idx}"), SnmpValue::Counter64(outb));
}

#[tokio::test]
async fn interface_first_sample_has_unknown_rates_then_rates_follow() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_hc(&snmp, 3, 1_000_000, 2_000_000);
    for oid in ["14", "13", "19", "20"] {
        snmp.set(
            &format!("1.3.6.1.2.1.2.2.1.{oid}.3"),
            SnmpValue::Counter32(0),
        );
    }
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    for k in [
        "in_bps",
        "out_bps",
        "in_errors_ps",
        "out_errors_ps",
        "in_discards_ps",
        "out_discards_ps",
    ] {
        assert!(is_unknown(&first, k), "{k} on the first sample");
    }
    assert_eq!(value(&first, "oper_status"), 1.0);
    assert_eq!(verdict(&first), None);
    assert_channels_declared("snmp_interface", &first);

    set_hc(&snmp, 3, 1_000_000 + 1_250_000, 2_000_000 + 500_000);
    snmp.set("1.3.6.1.2.1.2.2.1.14.3", SnmpValue::Counter32(20));
    snmp.set("1.3.6.1.2.1.2.2.1.19.3", SnmpValue::Counter32(100));
    let second = poll("snmp_interface", p, &f, 10, first.state).await;
    assert_eq!(value(&second, "in_bps"), 1_000_000.0, "1.25 MB in 10 s");
    assert_eq!(value(&second, "out_bps"), 400_000.0);
    assert_eq!(value(&second, "in_errors_ps"), 2.0);
    assert_eq!(value(&second, "out_discards_ps"), 10.0);
    assert_eq!(value(&second, "in_discards_ps"), 0.0);
}

#[tokio::test]
async fn interface_counter_going_backwards_gives_an_unknown_rate_for_that_interval() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_hc(&snmp, 3, 9_000_000, 9_000_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    // The device rebooted: counters start again from small numbers.
    set_hc(&snmp, 3, 1000, 2000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert!(is_unknown(&second, "in_bps") && is_unknown(&second, "out_bps"));
    // The next interval is measured from the new baseline.
    set_hc(&snmp, 3, 61_000, 62_000);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "in_bps"), 8000.0);
}

#[tokio::test]
async fn interface_without_64_bit_counters_uses_32_bit_ones() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    snmp.remove(&format!("{WLAN}.6.3"));
    snmp.remove(&format!("{WLAN}.10.3"));
    snmp.set("1.3.6.1.2.1.2.2.1.10.3", SnmpValue::Counter32(1000));
    snmp.set("1.3.6.1.2.1.2.2.1.16.3", SnmpValue::Counter32(0));
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    snmp.set("1.3.6.1.2.1.2.2.1.10.3", SnmpValue::Counter32(1000 + 7500));
    snmp.set("1.3.6.1.2.1.2.2.1.16.3", SnmpValue::Counter32(3750));
    let second = poll("snmp_interface", p.clone(), &f, 10, first.state).await;
    assert_eq!(value(&second, "in_bps"), 6000.0);
    assert_eq!(value(&second, "out_bps"), 3000.0);
    // A 32-bit counter wrapping is a decrease like any other.
    snmp.set("1.3.6.1.2.1.2.2.1.10.3", SnmpValue::Counter32(10));
    let third = poll("snmp_interface", p.clone(), &f, 20, second.state).await;
    assert!(is_unknown(&third, "in_bps"));

    // The device starts offering 64-bit counters: the width changed, so one unknown interval.
    set_hc(&snmp, 3, 5_000_000, 6_000_000);
    let fourth = poll("snmp_interface", p, &f, 30, third.state).await;
    assert!(is_unknown(&fourth, "in_bps"));
}

#[tokio::test]
async fn interface_admin_down_is_fine_but_oper_down_while_admin_up_is_not() {
    let (f, snmp) = agent();
    // enp11s0 (ifIndex 2) is administratively up and operationally down in the recording.
    let p = iface(2, "enp11s0");
    let out = poll("snmp_interface", p.clone(), &f, 0, None).await;
    assert_eq!(value(&out, "oper_status"), 2.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("down"));
    // Now an operator switches it off.
    snmp.set("1.3.6.1.2.1.2.2.1.7.2", SnmpValue::Integer(2));
    let out = poll("snmp_interface", p.clone(), &f, 60, out.state).await;
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("administratively down"),
        "{}",
        message(&out)
    );
    // Dormant is a warning, lower-layer-down is an error.
    snmp.set("1.3.6.1.2.1.2.2.1.7.2", SnmpValue::Integer(1));
    snmp.set("1.3.6.1.2.1.2.2.1.8.2", SnmpValue::Integer(5));
    assert_eq!(
        verdict(&poll("snmp_interface", p.clone(), &f, 120, None).await),
        Some(Health::Warning)
    );
    snmp.set("1.3.6.1.2.1.2.2.1.8.2", SnmpValue::Integer(7));
    assert_eq!(
        verdict(&poll("snmp_interface", p, &f, 180, None).await),
        Some(Health::Down)
    );
}

/// Move an interface's rows to another ifIndex, as a device that renumbers its ports does.
fn renumber(snmp: &FakeSnmp, from: u32, to: u32) {
    let mut data = snmp.data.lock().expect("lock");
    let moved: Vec<(Oid, SnmpValue)> = data
        .iter()
        .filter(|(o, _)| {
            (o.starts_with(&Oid::parse("1.3.6.1.2.1.2.2.1").expect("oid"))
                || o.starts_with(&Oid::parse(WLAN).expect("oid")))
                && o.0.last() == Some(&from)
        })
        .map(|(o, v)| (o.clone(), v.clone()))
        .collect();
    for (o, v) in moved {
        data.remove(&o);
        let mut n = o.0.clone();
        if let Some(last) = n.last_mut() {
            *last = to;
        }
        data.insert(Oid(n), v);
    }
}

#[tokio::test]
async fn a_renumbered_interface_is_found_again_by_name_and_its_rates_restart() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_hc(&snmp, 3, 1_000, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    renumber(&snmp, 3, 40);
    set_hc(&snmp, 40, 2_000_000, 2_000_000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "oper_status"), 1.0);
    assert!(
        is_unknown(&second, "in_bps"),
        "counters of another index are not comparable"
    );
    assert!(
        message(&second).contains("moved from ifIndex 3 to 40"),
        "{}",
        message(&second)
    );
    let state = second.state.clone().expect("state");
    assert_eq!(state["if_index"], 40);
    // From now on the sensor polls the new index directly.
    set_hc(&snmp, 40, 2_000_000 + 600_000, 2_000_000);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "in_bps"), 80_000.0);
}

#[tokio::test]
async fn an_ambiguous_match_is_a_failed_poll_asking_for_review() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    // wlan0 moves away, and two other interfaces now carry the name.
    renumber(&snmp, 3, 40);
    snmp.set(
        &format!("{WLAN}.1.5"),
        SnmpValue::OctetString(b"wlan0".to_vec()),
    );
    snmp.set(
        &format!("{WLAN}.1.40"),
        SnmpValue::OctetString(b"wlan0".to_vec()),
    );
    let out = poll("snmp_interface", p, &f, 60, first.state.clone()).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("ambiguous") && msg.contains("Review"), "{msg}");
    assert_eq!(out.state, first.state);
}

#[tokio::test]
async fn a_renamed_interface_is_accepted_when_its_description_still_matches() {
    let (f, snmp) = agent();
    let p = json!({"if_index": 3, "if_name": "wlan0",
                   "if_descr": "Intel Corporation Wi-Fi 6E(802.11ax) AX210/AX1675* 2x2 [Typhoon Peak]"});
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    assert!(channels(&first).contains_key("in_bps"));
    snmp.set(
        &format!("{WLAN}.1.3"),
        SnmpValue::OctetString(b"wifi-main".to_vec()),
    );
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "oper_status"), 1.0);
    assert!(
        message(&second).contains("renamed to wifi-main"),
        "{}",
        message(&second)
    );
    // The accepted rename sticks without another announcement of a problem.
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "oper_status"), 1.0);
}

#[tokio::test]
async fn an_interface_that_cannot_be_identified_fails_with_a_hint() {
    let (f, snmp) = agent();
    // Renamed and described differently: nothing ties the old identity to this row.
    snmp.set(
        &format!("{WLAN}.1.3"),
        SnmpValue::OctetString(b"something-else".to_vec()),
    );
    let out = poll("snmp_interface", iface(3, "wlan0"), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("something-else") && msg.contains("Review"),
        "{msg}"
    );

    // An interface that is gone altogether.
    let out = poll("snmp_interface", iface(99, "ghost0"), &f, 0, None).await;
    let (_, msg) = failure(&out);
    assert!(
        msg.contains("no longer exists") || msg.contains("cannot be found"),
        "{msg}"
    );
}

#[tokio::test]
async fn an_agent_without_ifxtable_is_identified_by_description() {
    let (f, snmp) = agent();
    snmp.remove_subtree(WLAN);
    let out = poll(
        "snmp_interface",
        iface(
            3,
            "Intel Corporation Wi-Fi 6E(802.11ax) AX210/AX1675* 2x2 [Typhoon Peak]",
        ),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "oper_status"), 1.0);
}

// ------------------------------------------------------------- flapping

const IF_OPER: &str = "1.3.6.1.2.1.2.2.1.8";
const IF_LAST_CHANGE: &str = "1.3.6.1.2.1.2.2.1.9";
const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";

fn set_oper(snmp: &FakeSnmp, idx: u32, oper: i64) {
    snmp.set(&format!("{IF_OPER}.{idx}"), SnmpValue::Integer(oper));
}
fn set_last_change(snmp: &FakeSnmp, idx: u32, ticks: u32) {
    snmp.set(
        &format!("{IF_LAST_CHANGE}.{idx}"),
        SnmpValue::TimeTicks(ticks),
    );
}
fn set_uptime(snmp: &FakeSnmp, ticks: u32) {
    snmp.set(SYS_UPTIME, SnmpValue::TimeTicks(ticks));
}

#[tokio::test]
async fn the_first_poll_has_no_flap_baseline_and_later_polls_report_the_channel() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    assert!(is_unknown(&first, "status_changes"));
    assert_channels_declared("snmp_interface", &first);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 0.0);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "status_changes"), 0.0);
}

#[tokio::test]
async fn a_status_change_between_two_polls_counts_one() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    set_last_change(&snmp, 3, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_oper(&snmp, 3, 2);
    set_last_change(&snmp, 3, 6_000);
    set_uptime(&snmp, 106_000);
    let second = poll("snmp_interface", p, &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 1.0);
}

#[tokio::test]
async fn a_down_and_up_between_polls_is_caught_by_if_last_change_and_counts_two() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    set_last_change(&snmp, 3, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_last_change(&snmp, 3, 5_500);
    set_uptime(&snmp, 106_000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "oper_status"), 1.0);
    assert_eq!(value(&second, "status_changes"), 2.0);
    // Nothing moved since: the count stays, it does not grow.
    set_uptime(&snmp, 112_000);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "status_changes"), 2.0);
}

#[tokio::test]
async fn changes_older_than_fifteen_minutes_drop_out() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    set_last_change(&snmp, 3, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_last_change(&snmp, 3, 5_500);
    set_uptime(&snmp, 106_000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 2.0);
    set_uptime(&snmp, 190_000);
    let third = poll("snmp_interface", p.clone(), &f, 60 + 900, second.state).await;
    assert_eq!(
        value(&third, "status_changes"),
        2.0,
        "exactly 15 minutes old"
    );
    set_uptime(&snmp, 190_100);
    let fourth = poll("snmp_interface", p, &f, 60 + 901, third.state).await;
    assert_eq!(value(&fourth, "status_changes"), 0.0);
}

#[tokio::test]
async fn a_device_restart_counts_nothing_and_clears_the_history() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    set_last_change(&snmp, 3, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_oper(&snmp, 3, 2);
    set_last_change(&snmp, 3, 5_000);
    set_uptime(&snmp, 105_000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 1.0);
    // The device restarts: uptime goes back, the status differs from before.
    set_oper(&snmp, 3, 1);
    set_uptime(&snmp, 3_000);
    set_last_change(&snmp, 3, 2_000);
    let third = poll("snmp_interface", p.clone(), &f, 120, second.state).await;
    assert_eq!(value(&third, "status_changes"), 0.0);
    // The new boot is the baseline from here on.
    set_oper(&snmp, 3, 2);
    set_uptime(&snmp, 9_000);
    set_last_change(&snmp, 3, 8_000);
    let fourth = poll("snmp_interface", p, &f, 180, third.state).await;
    assert_eq!(value(&fourth, "status_changes"), 1.0);
}

#[tokio::test]
async fn following_an_interface_to_a_new_index_resets_the_history() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    set_uptime(&snmp, 100_000);
    set_last_change(&snmp, 3, 1_000);
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_oper(&snmp, 3, 2);
    set_last_change(&snmp, 3, 5_000);
    set_uptime(&snmp, 105_000);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 1.0);
    renumber(&snmp, 3, 40);
    set_oper(&snmp, 40, 1);
    set_uptime(&snmp, 110_000);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert!(message(&third).contains("moved from ifIndex 3 to 40"));
    assert_eq!(value(&third, "status_changes"), 0.0);
}

#[tokio::test]
async fn an_agent_without_if_last_change_still_counts_status_changes() {
    let (f, snmp) = agent();
    let p = iface(3, "wlan0");
    snmp.data
        .lock()
        .expect("lock")
        .remove(&Oid::parse(&format!("{IF_LAST_CHANGE}.3")).expect("oid"));
    let first = poll("snmp_interface", p.clone(), &f, 0, None).await;
    set_oper(&snmp, 3, 2);
    let second = poll("snmp_interface", p.clone(), &f, 60, first.state).await;
    assert_eq!(value(&second, "status_changes"), 1.0);
    set_oper(&snmp, 3, 1);
    let third = poll("snmp_interface", p, &f, 120, second.state).await;
    assert_eq!(value(&third, "status_changes"), 2.0);
}

#[tokio::test]
async fn state_from_before_the_channel_existed_starts_a_baseline_without_counting() {
    let (f, _snmp) = agent();
    let p = iface(3, "wlan0");
    let old_state = json!({"if_index": 3, "if_name": "wlan0", "samples": {}});
    let out = poll("snmp_interface", p, &f, 60, Some(old_state)).await;
    assert!(is_unknown(&out, "status_changes"));
}
