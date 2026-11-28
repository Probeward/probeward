//! `ssh_disk` and `ssh_load` against recorded `df -Pk` and `/proc/loadavg` output, plus
//! scripted failures and the trust-on-first-use host key rules.

mod common;

use common::*;
use probeward_model::FailureKind;
use probeward_sensors::proto::ssh::SshExecResult;
use probeward_sensors::sensors::ssh_disk::parse_df;
use probeward_sensors::testing::{FakeSsh, Fakes, snmp_v2c, ssh_password};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn host(df: &str, load: &str) -> Fakes {
    let mut f = Fakes::new();
    f.ssh = Arc::new(
        FakeSsh::new("SHA256:hostkey-one")
            .on("df -Pk", df)
            .on("/proc/loadavg", load),
    );
    f
}

async fn run(kind: &str, params: Value, f: &Fakes, secs: i64, prev: Option<Value>) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(ssh_password()), at(secs)), prev)
        .await
}

#[test]
fn every_recorded_df_parses_completely() {
    for env in ["host", "alpine", "debian"] {
        let (rows, skipped) = parse_df(&fixture(&format!("ssh/{env}-df.txt")));
        assert!(rows.len() >= 3, "{env}: {rows:?}");
        assert_eq!(skipped, 0, "{env}");
        assert!(rows.iter().any(|r| r.mount == "/"), "{env}");
    }
}

#[tokio::test]
async fn disk_on_a_real_host_and_in_busybox_and_debian_containers() {
    for (env, root_total_kb, root_used_kb, root_avail_kb) in [
        ("host", 996_008_244.0, 631_790_708.0, 357_781_900.0),
        ("alpine", 996_008_244.0, 631_791_444.0, 357_781_260.0),
        ("debian", 996_008_244.0, 631_868_220.0, 357_710_660.0),
    ] {
        let f = host(&fixture(&format!("ssh/{env}-df.txt")), "");
        let out = run("ssh_disk", json!({}), &f, 0, None).await;
        assert_eq!(value(&out, "total_bytes"), root_total_kb * 1024.0, "{env}");
        assert_eq!(value(&out, "free_bytes"), root_avail_kb * 1024.0, "{env}");
        let pct = root_used_kb / (root_used_kb + root_avail_kb) * 100.0;
        assert!((value(&out, "used_pct") - pct).abs() < 1e-9, "{env}");
        assert_channels_declared("ssh_disk", &out);
    }
    // A second mount point on the real host.
    let f = host(&fixture("ssh/host-df.txt"), "");
    let out = run("ssh_disk", json!({"mount": "/boot"}), &f, 0, None).await;
    assert_eq!(value(&out, "total_bytes"), 4_186_104.0 * 1024.0);
    // The command the sensor runs fixes the locale.
    let ran = f.ssh.executed.lock().expect("lock").clone();
    // ... and asks about the watched mount only, never every filesystem on the host.
    assert_eq!(ran[0], "echo probeward-begin; env LC_ALL=C df -Pk '/boot'");
}

#[tokio::test]
async fn a_missing_mount_is_a_failed_poll_listing_what_exists() {
    let f = host(&fixture("ssh/host-df.txt"), "");
    let out = run("ssh_disk", json!({"mount": "/data"}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("/data") && msg.contains("not found") && msg.contains("/home"),
        "{msg}"
    );
}

#[tokio::test]
async fn long_device_names_that_wrap_do_not_break_the_parse() {
    let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
              /dev/mapper/vg_data-lv_a_really_quite_long_logical_volume_name_here\n\
              \x20                  2000000 500000 1500000 25% /srv/data\n\
              /dev/sda1 1000 100 900 10% /\n";
    let f = host(df, "");
    let out = run("ssh_disk", json!({"mount": "/srv/data"}), &f, 0, None).await;
    assert_eq!(value(&out, "used_pct"), 25.0);
    let out = run("ssh_disk", json!({"mount": "/"}), &f, 0, None).await;
    assert_eq!(value(&out, "used_pct"), 10.0);
}

#[tokio::test]
async fn garbage_df_output_is_a_failure_not_a_panic() {
    for garbage in [
        "",
        "\n\n",
        "this is not df output\nat all\n",
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n",
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 NaN NaN NaN NaN% /\n",
        "\u{0}\u{1}\u{2} binary \u{ff}",
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 99999999999999999999999 1 1 1% /\n",
    ] {
        let f = host(garbage, "");
        let out = run("ssh_disk", json!({}), &f, 0, None).await;
        assert_eq!(failure(&out).0, FailureKind::Protocol, "{garbage:?}");
    }
}

#[tokio::test]
async fn a_zero_sized_filesystem_has_an_unknown_percentage() {
    let f = host(
        "Filesystem 1024-blocks Used Available Capacity Mounted on\nnone 0 0 0 - /sys/x\n/dev/sda1 0 0 0 - /\n",
        "",
    );
    let out = run("ssh_disk", json!({}), &f, 0, None).await;
    assert!(is_unknown(&out, "used_pct"));
}

#[tokio::test]
async fn a_failing_df_reports_what_it_said() {
    let mut f = Fakes::new();
    f.ssh = Arc::new(FakeSsh::new("SHA256:k").on_result(
        "df",
        Ok(SshExecResult {
            stdout: String::new(),
            stderr: "sh: df: not found".into(),
            exit_status: Some(127),
            host_key: "SHA256:k".into(),
        }),
    ));
    let out = run("ssh_disk", json!({}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("127") && msg.contains("not found"), "{msg}");
}

// ------------------------------------------------------------- load

#[tokio::test]
async fn load_on_each_recorded_environment() {
    for (env, l1, l5, l15, cores) in [
        ("host", 0.56, 1.60, 1.57, 16.0),
        ("alpine", 0.51, 1.57, 1.56, 16.0),
        ("debian", 0.48, 1.51, 1.54, 16.0),
    ] {
        let f = host("", &fixture(&format!("ssh/{env}-loadavg.txt")));
        let out = run("ssh_load", json!({}), &f, 0, None).await;
        assert_eq!(value(&out, "load1"), l1, "{env}");
        assert_eq!(value(&out, "load5"), l5, "{env}");
        assert_eq!(value(&out, "load15"), l15, "{env}");
        assert_eq!(value(&out, "load_per_core"), l5 / cores, "{env}");
        assert_channels_declared("ssh_load", &out);
    }
}

#[tokio::test]
async fn load_without_a_core_count_still_reports_the_averages() {
    let f = host("", "1.00 2.00 3.00 1/100 5\n");
    let out = run("ssh_load", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "load5"), 2.0);
    assert!(is_unknown(&out, "load_per_core"));
}

#[tokio::test]
async fn load_on_a_target_without_proc_is_a_failed_poll() {
    let mut f = Fakes::new();
    f.ssh = Arc::new(FakeSsh::new("SHA256:k").on_result(
        "loadavg",
        Ok(SshExecResult {
            stdout: String::new(),
            stderr: "cat: /proc/loadavg: No such file or directory".into(),
            exit_status: Some(1),
            host_key: "SHA256:k".into(),
        }),
    ));
    let out = run("ssh_load", json!({}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("No such file"), "{msg}");

    let f = host("", "garbage that is not loadavg");
    assert_eq!(
        failure(&run("ssh_load", json!({}), &f, 0, None).await).0,
        FailureKind::Protocol
    );
}

// ------------------------------------------------------------- credentials, host keys

#[tokio::test]
async fn ssh_sensors_need_an_ssh_credential() {
    let f = host("", "1 2 3 1/1 1\n4\n");
    for kind in ["ssh_disk", "ssh_load"] {
        let out = build(kind, json!({})).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(failure(&out).0, FailureKind::Config);
        let out = build(kind, json!({}))
            .poll(&f.ctx(Some(snmp_v2c()), t0()), None)
            .await;
        let (k, msg) = failure(&out);
        assert_eq!(k, FailureKind::Config);
        assert!(msg.contains("snmp_v2c"), "{msg}");
    }
    assert!(
        f.ssh.executed.lock().expect("lock").is_empty(),
        "nothing is sent without a usable credential"
    );
}

#[tokio::test]
async fn a_rejected_login_is_an_auth_failure_and_a_dead_host_is_not() {
    let f = host("", "1 2 3 1/1 1\n4\n");
    *f.ssh.auth_ok.lock().expect("lock") = false;
    assert_eq!(
        failure(&run("ssh_load", json!({}), &f, 0, None).await).0,
        FailureKind::AuthFailed
    );

    let mut f = Fakes::new();
    f.ssh = Arc::new(
        FakeSsh::new("k").on_result("", Err(ProtoError::unreachable("connection refused"))),
    );
    assert_eq!(
        failure(&run("ssh_load", json!({}), &f, 0, None).await).0,
        FailureKind::Unreachable
    );
}

#[tokio::test]
async fn the_first_poll_records_the_host_key_and_a_later_change_fails_the_poll() {
    let f = host("", "0.10 0.20 0.30 1/1 1\n2\n");
    let first = run("ssh_load", json!({}), &f, 0, None).await;
    assert_eq!(first.state, Some(json!({"host_key": "SHA256:hostkey-one"})));

    // Same key: fine, and the state stays.
    let second = run("ssh_load", json!({}), &f, 60, first.state.clone()).await;
    assert!(second.outcome.is_ok());
    assert_eq!(second.state, first.state);

    // The server presents another key: fail, say so, send nothing, keep the recorded key.
    f.ssh.set_host_key("SHA256:somebody-else");
    let before = f.ssh.executed.lock().expect("lock").len();
    let third = run("ssh_load", json!({}), &f, 120, second.state.clone()).await;
    let (kind, msg) = failure(&third);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("host key changed"), "{msg}");
    assert_eq!(
        third.state, first.state,
        "the recorded key is not overwritten"
    );
    assert_eq!(
        f.ssh.executed.lock().expect("lock").len(),
        before,
        "no command ran on the new host"
    );

    // Clearing the state (the operator accepts the new key) trusts it again.
    let fourth = run("ssh_load", json!({}), &f, 180, None).await;
    assert_eq!(
        fourth.state,
        Some(json!({"host_key": "SHA256:somebody-else"}))
    );
}

#[tokio::test]
async fn disk_sensor_uses_the_same_host_key_rules() {
    let f = host(
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n",
        "",
    );
    let first = run("ssh_disk", json!({}), &f, 0, None).await;
    f.ssh.set_host_key("SHA256:other");
    let second = run("ssh_disk", json!({}), &f, 300, first.state).await;
    assert!(failure(&second).1.contains("host key changed"));
}

#[tokio::test]
async fn text_a_login_shell_prints_before_the_command_is_ignored() {
    let f = host(
        "Now using Node v25.9.0\nprobeward-begin\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n",
        "Welcome back!\r\nprobeward-begin\r\n0.10 0.20 0.30 1/1 1\n2\n",
    );
    assert_eq!(
        value(&run("ssh_disk", json!({}), &f, 0, None).await, "used_pct"),
        50.0
    );
    assert_eq!(
        value(&run("ssh_load", json!({}), &f, 0, None).await, "load5"),
        0.2
    );
    // The command that goes out starts with the marker.
    let ran = f.ssh.executed.lock().expect("lock").clone();
    assert!(
        ran.iter().all(|c| c.starts_with("echo probeward-begin; ")),
        "{ran:?}"
    );
}
