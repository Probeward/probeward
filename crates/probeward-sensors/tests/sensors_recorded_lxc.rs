//! The SSH and SNMP sensors against what three real container distributions answered: Debian 13,
//! Alpine 3.24 (BusyBox tools, OpenRC, no systemd) and Rocky Linux 10, all LXC containers on a
//! Proxmox VE 9.1 host, each with OpenSSH and net-snmp. The recordings are in
//! `fixtures/ssh/lxc-*` and `fixtures/net-snmp-*-container*.walk`, scrubbed; the same sensors run
//! against live containers when `PROBEWARD_TEST_SSH_*` and `PROBEWARD_TEST_SNMP_*` are set (see `pve_live.rs`).

mod common;

use common::*;
use probeward_model::{
    Credential, FailureKind, Health, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level,
};
use probeward_sensors::PollOutput;
use probeward_sensors::proto::ssh::SshExecResult;
use probeward_sensors::testing::{FakeSnmp, FakeSsh, Fakes, ssh_password};
use serde_json::{Value, json};
use std::sync::Arc;

fn begin(rel: &str) -> String {
    format!("probeward-begin\n{}", fixture(rel))
}

/// A target that answers each command with the recording of one distribution.
fn container(distro: &str) -> Fakes {
    let f = |k: &str| begin(&format!("ssh/lxc-{distro}-{k}.txt"));
    let mut ssh = FakeSsh::new("k")
        .on("df -Pk", &f("df"))
        .on("df -Pi", &f("df-inodes"))
        .on("cat /proc/loadavg", &f("loadavg"))
        .on("cat /proc/meminfo", &f("meminfo"))
        .on("ps -eww", &f("ps"));
    ssh = if distro == "alpine" {
        ssh.on_result(
            "systemctl",
            Ok(SshExecResult {
                stdout: String::new(),
                stderr: fixture("ssh/lxc-alpine-systemd-nginx.stderr"),
                exit_status: Some(127),
                host_key: "k".into(),
            }),
        )
    } else {
        ssh.on("nosuch.service", &f("systemd-missing"))
            .on("nginx.service", &f("systemd-nginx"))
    };
    let mut fakes = Fakes::new();
    fakes.ssh = Arc::new(ssh);
    fakes
}

async fn ssh(kind: &str, params: Value, f: &Fakes) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(ssh_password()), at(0)), None)
        .await
}

#[tokio::test]
async fn disk_and_inodes_read_each_distributions_df() {
    // (distribution, total KiB, available KiB, inodes total, inodes free), from the recordings.
    for (d, total, avail, itotal, ifree) in [
        ("debian", 3_021_608.0, 2_045_488.0, 196_608.0, 173_020.0),
        ("alpine", 3_021_608.0, 2_798_044.0, 196_608.0, 195_396.0),
        ("rocky", 3_021_608.0, 2_401_112.0, 196_608.0, 178_083.0),
    ] {
        let f = container(d);
        let disk = ssh("ssh_disk", json!({"mount": "/"}), &f).await;
        assert_eq!(value(&disk, "total_bytes"), total * 1024.0, "{d}");
        assert_eq!(value(&disk, "free_bytes"), avail * 1024.0, "{d}");
        assert_eq!(verdict(&disk), None, "{d}: {}", message(&disk));
        assert_channels_declared("ssh_disk", &disk);
        let inodes = ssh("ssh_inodes", json!({"mount": "/"}), &f).await;
        assert_eq!(value(&inodes, "total_inodes"), itotal, "{d}");
        assert_eq!(value(&inodes, "free_inodes"), ifree, "{d}");
        assert_channels_declared("ssh_inodes", &inodes);
    }
}

#[tokio::test]
async fn load_and_memory_read_each_distributions_proc() {
    for (d, avail_kb) in [
        ("debian", 479_643.0),
        ("alpine", 513_155.0),
        ("rocky", 480_696.0),
    ] {
        let f = container(d);
        let load = ssh("ssh_load", json!({}), &f).await;
        assert_eq!(value(&load, "load1"), 0.43, "{d}");
        assert_eq!(value(&load, "load15"), 0.41, "{d}");
        assert_eq!(value(&load, "load_per_core"), 0.50, "{d}");
        let mem = ssh("ssh_memory", json!({}), &f).await;
        assert_eq!(value(&mem, "total_bytes"), 524_288.0 * 1024.0, "{d}");
        assert_eq!(value(&mem, "available_bytes"), avail_kb * 1024.0, "{d}");
        assert!(is_unknown(&mem, "swap_used_pct"), "{d}: no swap configured");
        // A 512 MiB container is told in MiB: "0.0 GiB used of 0.5 GiB" says nothing.
        assert!(
            message(&mem).contains(" MiB used of 512 MiB, "),
            "{d}: {}",
            message(&mem)
        );
        assert_channels_declared("ssh_memory", &mem);
    }
}

#[tokio::test]
async fn systemd_unit_on_systemd_distributions() {
    for d in ["debian", "rocky"] {
        let f = container(d);
        let up = ssh("ssh_systemd", json!({"unit": "nginx"}), &f).await;
        assert_eq!(verdict(&up), None, "{d}");
        assert_eq!(message(&up), "nginx.service is active (running)");
        let gone = ssh("ssh_systemd", json!({"unit": "nosuch"}), &f).await;
        assert_eq!(verdict(&gone), Some(Health::Down), "{d}");
        assert_eq!(
            message(&gone),
            "nosuch.service does not exist on the target"
        );
    }
}

#[tokio::test]
async fn systemd_on_alpine_says_the_target_has_no_systemd() {
    let (kind, m) = failure(
        &ssh(
            "ssh_systemd",
            json!({"unit": "nginx"}),
            &container("alpine"),
        )
        .await,
    );
    assert_eq!(kind, FailureKind::Protocol);
    assert!(m.contains("systemctl is not installed"), "{m}");
    assert!(
        m.contains("does not run systemd") && m.contains("process sensor"),
        "{m}"
    );
}

#[tokio::test]
async fn process_by_name_on_procps_and_on_busybox() {
    for d in ["debian", "rocky"] {
        let f = container(d);
        let out = ssh(
            "ssh_process",
            json!({"match_by": "name", "pattern": "nginx"}),
            &f,
        )
        .await;
        assert_eq!(value(&out, "count"), 2.0, "{d}");
        assert!(value(&out, "rss_bytes") > 1_000_000.0, "{d}");
        assert!(!is_unknown(&out, "cpu_pct"), "{d}");
    }
    // BusyBox's `ps` has neither -e, -w nor a CPU column: the sensor takes the fallback output,
    // counts and sizes the processes and leaves the CPU unknown instead of reporting zero.
    let f = container("alpine");
    let out = ssh(
        "ssh_process",
        json!({"match_by": "name", "pattern": "nginx"}),
        &f,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "count"), 2.0);
    assert_eq!(value(&out, "rss_bytes"), (2056.0 + 2612.0) * 1024.0);
    assert!(is_unknown(&out, "cpu_pct"));
    assert!(
        message(&out).contains("reports no CPU use"),
        "{}",
        message(&out)
    );
    assert_channels_declared("ssh_process", &out);
    let by_command = ssh(
        "ssh_process",
        json!({"match_by": "command", "pattern": "^/usr/sbin/snmpd "}),
        &f,
    )
    .await;
    assert_eq!(value(&by_command, "count"), 1.0);
    // The `ps` of the poll itself is not counted, whichever form ran.
    let none = ssh(
        "ssh_process",
        json!({"match_by": "name", "pattern": "ps"}),
        &f,
    )
    .await;
    assert_eq!(value(&none, "count"), 0.0);
    // The sum of nothing is negative zero in Rust; it must not reach the message or the chart.
    assert!(value(&none, "rss_bytes").is_sign_positive());
    assert!(
        message(&none).contains(" 0 MiB resident"),
        "{}",
        message(&none)
    );
}

// ----------------------------------------------------------------------------- SNMP

fn agent(walk: &str) -> Fakes {
    let mut f = Fakes::new();
    f.snmp = Arc::new(FakeSnmp::from_walk(&fixture(walk)));
    f
}

fn v3() -> Credential {
    Credential::SnmpV3 {
        username: "monitor".into(),
        level: SnmpV3Level::AuthPriv,
        auth_protocol: Some(SnmpAuthProtocol::Sha1),
        auth_password: Some("auth-passphrase".into()),
        priv_protocol: Some(SnmpPrivProtocol::Aes128),
        priv_password: Some("priv-passphrase".into()),
    }
}

async fn snmp(kind: &str, params: Value, f: &Fakes, cred: Credential) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(cred), at(0)), None)
        .await
}

#[tokio::test]
async fn snmp_sensors_on_a_debian_container_over_v2c() {
    let f = agent("net-snmp-debian-container.walk");
    let c = || probeward_sensors::testing::snmp_v2c();
    let cpu = snmp("snmp_cpu", json!({}), &f, c()).await;
    assert_eq!(value(&cpu, "cpu_pct"), 7.0, "{}", message(&cpu));
    assert_channels_declared("snmp_cpu", &cpu);
    let mem = snmp("snmp_memory", json!({}), &f, c()).await;
    assert_eq!(value(&mem, "total_bytes"), 524_288.0 * 1024.0);
    assert!(
        message(&mem).contains("UCD memory group"),
        "{}",
        message(&mem)
    );
    assert_channels_declared("snmp_memory", &mem);
    let up = snmp("snmp_uptime", json!({}), &f, c()).await;
    assert_eq!(value(&up, "uptime_s"), 1414.0, "{}", message(&up));
    assert_channels_declared("snmp_uptime", &up);
    let disk = snmp(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
        c(),
    )
    .await;
    assert_eq!(
        value(&disk, "total_bytes"),
        3_094_126_592.0,
        "{}",
        message(&disk)
    );
    assert_channels_declared("snmp_disk", &disk);
    let iface = snmp(
        "snmp_interface",
        json!({"if_index": 2, "if_name": "eth0"}),
        &f,
        c(),
    )
    .await;
    assert_eq!(value(&iface, "oper_status"), 1.0, "{}", message(&iface));
    assert_eq!(message(&iface), "eth0 is up");
    assert_channels_declared("snmp_interface", &iface);
    // A mount point that a container reports and that is not a disk is still found by name.
    let gone = snmp(
        "snmp_disk",
        json!({"storage_index": 99, "storage_descr": "/nonexistent"}),
        &f,
        c(),
    )
    .await;
    assert_eq!(failure(&gone).0, FailureKind::Protocol);
}

#[tokio::test]
async fn snmp_sensors_on_a_rocky_container_over_v3() {
    let f = agent("net-snmp-rocky-container-v3.walk");
    let cpu = snmp("snmp_cpu", json!({}), &f, v3()).await;
    assert_eq!(verdict(&cpu), None, "{}", message(&cpu));
    let mem = snmp("snmp_memory", json!({}), &f, v3()).await;
    assert_eq!(value(&mem, "total_bytes"), 524_288.0 * 1024.0);
    let disk = snmp(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
        v3(),
    )
    .await;
    assert_eq!(
        value(&disk, "total_bytes"),
        3_094_126_592.0,
        "{}",
        message(&disk)
    );
    let up = snmp("snmp_uptime", json!({}), &f, v3()).await;
    assert!(value(&up, "uptime_s") > 0.0, "{}", message(&up));
    let table = snmp(
        "snmp_custom_table",
        json!({
            "columns": [{"key": "in_octets", "oid": "1.3.6.1.2.1.2.2.1.10"}],
            "name_column": "1.3.6.1.2.1.2.2.1.2",
            "row_name": "eth0"
        }),
        &f,
        v3(),
    )
    .await;
    assert!(value(&table, "in_octets") > 0.0, "{}", message(&table));
}
