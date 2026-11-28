//! `ssh_memory`, `ssh_inodes`, `ssh_systemd` and `ssh_process` against output recorded on a
//! real Linux host, plus scripted failures and hostile parameter values.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::proto::ssh::SshExecResult;
use probeward_sensors::testing::{FakeSsh, Fakes, snmp_v2c, ssh_password};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn host(ssh: FakeSsh) -> Fakes {
    let mut f = Fakes::new();
    f.ssh = Arc::new(ssh);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes, secs: i64, prev: Option<Value>) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(ssh_password()), at(secs)), prev)
        .await
}

fn executed(f: &Fakes) -> Vec<String> {
    f.ssh.executed.lock().expect("lock").clone()
}

#[tokio::test]
async fn the_new_ssh_sensors_need_an_ssh_credential() {
    let f = host(FakeSsh::new("k"));
    for (kind, p) in [
        ("ssh_memory", json!({})),
        ("ssh_inodes", json!({})),
        ("ssh_systemd", json!({"unit": "nginx"})),
        (
            "ssh_process",
            json!({"match_by": "name", "pattern": "sshd"}),
        ),
    ] {
        let none = build(kind, p.clone()).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(failure(&none).0, FailureKind::Config, "{kind}");
        let wrong = build(kind, p)
            .poll(&f.ctx(Some(snmp_v2c()), t0()), None)
            .await;
        let (k, m) = failure(&wrong);
        assert_eq!(k, FailureKind::Config);
        assert!(m.contains("snmp_v2c"), "{m}");
    }
}

// ---------------------------------------------------------------------------- memory

#[tokio::test]
async fn memory_on_a_real_host() {
    let f = host(FakeSsh::new("k").on("cat /proc/meminfo", &fixture("ssh/host-meminfo.txt")));
    let out = run("ssh_memory", json!({}), &f, 0, None).await;
    let kb = |name: &str| -> f64 {
        let text = fixture("ssh/host-meminfo.txt");
        let line = text.lines().find(|l| l.starts_with(name)).expect("line");
        line.split_whitespace()
            .nth(1)
            .expect("number")
            .parse::<f64>()
            .expect("parse")
            * 1024.0
    };
    let total = kb("MemTotal:");
    let avail = kb("MemAvailable:");
    assert_eq!(value(&out, "total_bytes"), total);
    assert_eq!(value(&out, "available_bytes"), avail);
    assert_eq!(value(&out, "used_bytes"), total - avail);
    assert!((value(&out, "used_pct") - (total - avail) / total * 100.0).abs() < 1e-9);
    let swap_total = kb("SwapTotal:");
    let swap_used = swap_total - kb("SwapFree:");
    assert_eq!(value(&out, "swap_used_bytes"), swap_used);
    assert!((value(&out, "swap_used_pct") - swap_used / swap_total * 100.0).abs() < 1e-9);
    assert_channels_declared("ssh_memory", &out);
    assert_eq!(executed(&f), ["echo probeward-begin; cat /proc/meminfo"]);
}

#[tokio::test]
async fn memory_without_swap_and_without_memavailable() {
    let f = host(FakeSsh::new("k").on(
        "/proc/meminfo",
        "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n",
    ));
    let out = run("ssh_memory", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "available_bytes"), 300.0 * 1024.0);
    assert!(is_unknown(&out, "swap_used_pct"));
    assert_eq!(value(&out, "swap_used_bytes"), 0.0);
    assert!(message(&out).contains("no swap"));
}

#[tokio::test]
async fn memory_failures() {
    let f = host(FakeSsh::new("k").on("/proc/meminfo", "Mach says hello\n"));
    let (k, m) = failure(&run("ssh_memory", json!({}), &f, 0, None).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("MemTotal"), "{m}");
    let f = host(FakeSsh::new("k").on_result(
        "/proc/meminfo",
        Ok(SshExecResult {
            stdout: String::new(),
            stderr: "cat: /proc/meminfo: No such file".into(),
            exit_status: Some(1),
            host_key: "k".into(),
        }),
    ));
    assert!(
        failure(&run("ssh_memory", json!({}), &f, 0, None).await)
            .1
            .contains("failed on the target")
    );
    let f = host(
        FakeSsh::new("k").on_result("/proc/meminfo", Err(ProtoError::timeout("ssh timed out"))),
    );
    assert_eq!(
        failure(&run("ssh_memory", json!({}), &f, 0, None).await).0,
        FailureKind::Timeout
    );
}

// ---------------------------------------------------------------------------- inodes

#[tokio::test]
async fn inodes_on_a_real_host_including_a_filesystem_without_a_fixed_count() {
    let df = fixture("ssh/host-df-inodes.txt");
    let f = host(FakeSsh::new("k").on("df -Pi", &df));
    // /tmp is a tmpfs with a real inode table.
    let out = run("ssh_inodes", json!({"mount": "/tmp"}), &f, 0, None).await;
    let line = df.lines().find(|l| l.ends_with(" /tmp")).expect("/tmp row");
    let n: Vec<f64> = line
        .split_whitespace()
        .skip(1)
        .take(3)
        .map(|v| v.parse().expect("number"))
        .collect();
    assert_eq!(value(&out, "total_inodes"), n[0]);
    assert_eq!(value(&out, "free_inodes"), n[2]);
    assert!((value(&out, "used_pct") - n[1] / (n[1] + n[2]) * 100.0).abs() < 1e-9);
    assert_channels_declared("ssh_inodes", &out);
    // btrfs reports no inode count: the percentage is unknown, not zero or a division error.
    let root = run("ssh_inodes", json!({}), &f, 0, None).await;
    assert!(is_unknown(&root, "used_pct"));
    assert!(
        message(&root).contains("no fixed inode limit"),
        "{}",
        message(&root)
    );
    assert_eq!(
        executed(&f)[0],
        "echo probeward-begin; env LC_ALL=C df -Pi '/tmp'"
    );
}

#[tokio::test]
async fn inodes_hostile_mount_values_are_quoted_not_executed() {
    let f =
        host(FakeSsh::new("k").on("df -Pi", "Filesystem Inodes IUsed IFree IUse% Mounted on\n"));
    let evil = "/x'; touch /tmp/pwned; echo '";
    let out = run("ssh_inodes", json!({"mount": evil}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
    assert_eq!(
        executed(&f)[0],
        r#"echo probeward-begin; env LC_ALL=C df -Pi '/x'\''; touch /tmp/pwned; echo '\'''"#
    );
    // Control characters and relative paths never get as far as a command line.
    let r = probeward_sensors::Registry::new();
    for bad in ["relative", "/a\nb", "/a\u{0}b", ""] {
        assert!(
            r.validate("ssh_inodes", &json!({"mount": bad})).is_err(),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn inodes_unknown_mount_lists_what_exists() {
    let f = host(FakeSsh::new("k").on("df -Pi", &fixture("ssh/host-df-inodes.txt")));
    let out = run("ssh_inodes", json!({"mount": "/nonesuch"}), &f, 0, None).await;
    let (k, m) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("not found") && m.contains("/tmp"), "{m}");
}

// --------------------------------------------------------------------------- systemd

#[tokio::test]
async fn systemd_active_inactive_failed_and_missing_units() {
    let active = fixture("ssh/host-systemd-active.txt");
    let inactive = fixture("ssh/host-systemd-inactive.txt");
    let missing = fixture("ssh/host-systemd-missing.txt");

    let f = host(FakeSsh::new("k").on("systemctl show", &active));
    let out = run(
        "ssh_systemd",
        json!({"unit": "systemd-resolved"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!((verdict(&out), value(&out, "state")), (None, 1.0));
    assert!(
        message(&out).starts_with("systemd-resolved.service is active (running)"),
        "{}",
        message(&out)
    );
    assert_channels_declared("ssh_systemd", &out);

    let f = host(FakeSsh::new("k").on("systemctl show", &inactive));
    let out = run("ssh_systemd", json!({"unit": "sshd.service"}), &f, 0, None).await;
    assert_eq!(
        (verdict(&out), value(&out, "state")),
        (Some(Health::Down), 0.0)
    );
    assert!(message(&out).contains("not active"));
    // The same unit is fine when it is meant to be stopped.
    let out = run(
        "ssh_systemd",
        json!({"unit": "sshd.service", "expect_active": false}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None);

    let f = host(FakeSsh::new("k").on(
        "systemctl show",
        "LoadState=loaded\nActiveState=failed\nSubState=failed\n",
    ));
    let out = run(
        "ssh_systemd",
        json!({"unit": "backup.service"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(
        (verdict(&out), value(&out, "state")),
        (Some(Health::Down), 4.0)
    );

    let f = host(FakeSsh::new("k").on("systemctl show", &missing));
    let out = run("ssh_systemd", json!({"unit": "nosuch"}), &f, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("does not exist"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn systemd_unit_names_cannot_inject_commands_and_the_command_is_read_only() {
    let f = host(FakeSsh::new("k").on("systemctl show", &fixture("ssh/host-systemd-active.txt")));
    let _ = run("ssh_systemd", json!({"unit": "nginx"}), &f, 0, None).await;
    let cmd = &executed(&f)[0];
    assert_eq!(
        cmd,
        "echo probeward-begin; env LC_ALL=C systemctl show --no-pager --property=LoadState,ActiveState,SubState -- 'nginx.service'"
    );
    assert!(!cmd.contains("start") && !cmd.contains("stop") && !cmd.contains("restart"));
    let r = probeward_sensors::Registry::new();
    for bad in [
        "x; reboot",
        "$(id)",
        "`id`",
        "a'b",
        "a\"b",
        "-all",
        "a|b",
        "a&b",
        "a b",
        "a\nb",
        "../../x",
        "",
        &"a".repeat(201),
    ] {
        assert!(
            r.validate("ssh_systemd", &json!({"unit": bad})).is_err(),
            "{bad:?}"
        );
    }
    assert!(
        executed(&f).len() == 1,
        "validation happens before anything is sent"
    );
}

#[tokio::test]
async fn systemd_on_a_host_without_systemd() {
    let f = host(FakeSsh::new("k").on_result(
        "systemctl",
        Ok(SshExecResult {
            stdout: String::new(),
            stderr: "System has not been booted with systemd".into(),
            exit_status: Some(1),
            host_key: "k".into(),
        }),
    ));
    let (k, m) = failure(&run("ssh_systemd", json!({"unit": "nginx"}), &f, 0, None).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("systemctl failed on the target"), "{m}");
}

// --------------------------------------------------------------------------- process

const PS: &str = "  1024  0.1 /usr/sbin/sshd -D\n  2048  1.5 nginx: master process /usr/sbin/nginx -g daemon off;\n  4096  2.5 nginx: worker process\n  4096  2.5 nginx: worker process\n   512  0.0 sshd: alice [priv]\n  900  0.0 /usr/bin/python3 /opt/app/worker.py --queue high\n     0  0.0 [kworker/0:1-events]\n 1000 0.0 sh -c echo probeward-begin; env LC_ALL=C ps -eww -o rss=,pcpu=,args=\n";

#[tokio::test]
async fn process_by_name_counts_cpu_and_memory() {
    let f = host(FakeSsh::new("k").on("ps -eww", &format!("probeward-begin\n{PS}")));
    let out = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": "nginx"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 3.0);
    assert_eq!(value(&out, "cpu_pct"), 6.5);
    assert_eq!(value(&out, "rss_bytes"), (2048.0 + 4096.0 * 2.0) * 1024.0);
    assert_channels_declared("ssh_process", &out);
    // The program name is exact: `sshd` is the daemon and the per-connection process, not nginx.
    let out = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": "sshd"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 2.0);
    let out = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": "kworker/0:1-events"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 1.0);
    let none = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": "postgres"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&none, "count"), 0.0);
}

#[tokio::test]
async fn process_by_command_pattern_and_the_pollers_own_processes_are_left_out() {
    let f = host(FakeSsh::new("k").on("ps -eww", &format!("probeward-begin\n{PS}")));
    let out = run(
        "ssh_process",
        json!({"match_by": "command", "pattern": "worker\\.py.*--queue (high|low)"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 1.0);
    // The shell that runs the sensor's own command line contains "ps" and "probeward".
    for pat in ["rss=", "probeward"] {
        let out = run(
            "ssh_process",
            json!({"match_by": "command", "pattern": pat}),
            &f,
            0,
            None,
        )
        .await;
        assert_eq!(value(&out, "count"), 0.0, "{pat}");
    }
    // The pattern is never part of the command line.
    let evil = "x'; touch /tmp/pwned; '";
    let _ = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": evil}),
        &f,
        0,
        None,
    )
    .await;
    let cmds = executed(&f);
    assert!(
        cmds.iter().all(|c| c
            == "echo probeward-begin; env LC_ALL=C ps -eww -o rss=,pcpu=,args= 2>/dev/null || { echo probeward-busybox-ps; env LC_ALL=C ps -o rss=,args=; }"),
        "{cmds:?}"
    );
}

#[tokio::test]
async fn process_on_a_real_host_listing_and_failures() {
    let f = host(FakeSsh::new("k").on("ps -eww", &fixture("ssh/host-ps.txt")));
    let out = run(
        "ssh_process",
        json!({"match_by": "name", "pattern": "systemd"}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 2.0);
    let f = host(FakeSsh::new("k").on("ps -eww", ""));
    let (k, m) = failure(
        &run(
            "ssh_process",
            json!({"match_by": "name", "pattern": "x"}),
            &f,
            0,
            None,
        )
        .await,
    );
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no processes"), "{m}");
    let r = probeward_sensors::Registry::new();
    for bad in [
        json!({"match_by": "name", "pattern": ""}),
        json!({"match_by": "command", "pattern": "("}),
        json!({"match_by": "name", "pattern": "a\nb"}),
        json!({"match_by": "path", "pattern": "x"}),
        json!({"pattern": "x"}),
    ] {
        assert!(r.validate("ssh_process", &bad).is_err(), "{bad}");
    }
}

// ----------------------------------------------------------------------- host key

#[tokio::test]
async fn host_key_rules_hold_for_the_new_sensors_too() {
    let f = host(FakeSsh::new("SHA256:one").on("/proc/meminfo", &fixture("ssh/host-meminfo.txt")));
    let first = run("ssh_memory", json!({}), &f, 0, None).await;
    assert_eq!(first.state, Some(json!({"host_key": "SHA256:one"})));
    f.ssh.set_host_key("SHA256:two");
    let second = run("ssh_memory", json!({}), &f, 60, first.state.clone()).await;
    let (k, m) = failure(&second);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("SSH host key changed"), "{m}");
    assert_eq!(
        second.state, first.state,
        "a failed poll keeps the recorded key"
    );
}
