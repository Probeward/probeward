//! Fingerprinting and proposals against scripted clients and the recorded SNMP walk.

mod common;

use common::*;
use probeward_model::{Credential, CredentialId, FailureKind};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, ExistingSensor,
    diff_against_existing, expand_range, fingerprint, propose, scan,
};
use probeward_sensors::proto::icmp::{IcmpClient, PingRequest};
use probeward_sensors::proto::tcp::{BannerRead, TcpClient, TcpConnection};
use probeward_sensors::templates::{Protocol, Templates};
use probeward_sensors::testing::{FakeIcmp, FakeSnmp, FakeSsh, FakeTcp, FakeWinrm, Fakes, wmi};
use probeward_sensors::{Clients, ProtoError, Registry};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn clients(icmp: FakeIcmp, tcp: FakeTcp, snmp: FakeSnmp, ssh: FakeSsh) -> Clients {
    let f = probeward_sensors::testing::Fakes {
        icmp: Arc::new(icmp),
        tcp: Arc::new(tcp),
        snmp: Arc::new(snmp),
        ssh: Arc::new(ssh),
        ..probeward_sensors::testing::Fakes::new()
    };
    f.clients()
}

fn reachable() -> FakeIcmp {
    FakeIcmp::new([Ok(vec![
        Some(Duration::from_millis(2)),
        Some(Duration::from_millis(4)),
    ])])
}

fn silent() -> FakeIcmp {
    FakeIcmp::new([Ok(vec![None, None])])
}

fn linux_snmp() -> FakeSnmp {
    FakeSnmp::from_walk(&fixture("net-snmp-linux.walk"))
}

fn id(n: u128) -> CredentialId {
    format!("00000000-0000-0000-0000-{n:012}")
        .parse()
        .expect("valid uuid")
}

fn snmp_cred(n: u128, community: &str) -> DiscoveryCredential {
    DiscoveryCredential {
        id: id(n),
        credential: Credential::SnmpV2c {
            community: community.into(),
        },
    }
}

fn snmp_v3_cred(n: u128) -> DiscoveryCredential {
    DiscoveryCredential {
        id: id(n),
        credential: Credential::SnmpV3 {
            username: "u".into(),
            level: probeward_model::SnmpV3Level::AuthNoPriv,
            auth_protocol: Some(probeward_model::SnmpAuthProtocol::Sha1),
            auth_password: Some("password1".into()),
            priv_protocol: None,
            priv_password: None,
        },
    }
}

fn ssh_cred(n: u128) -> DiscoveryCredential {
    DiscoveryCredential {
        id: id(n),
        credential: Credential::SshPassword {
            username: "monitor".into(),
            password: "pw".into(),
        },
    }
}

fn request() -> DiscoveryRequest {
    let mut r = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    r.check_timeout = Duration::from_millis(500);
    r.banner_wait = Duration::from_millis(20);
    r
}

fn host_ssh() -> FakeSsh {
    FakeSsh::new("SHA256:hostkey")
        .on("uname -sr", "Linux 7.3.6-1\n")
        .on("/proc/mounts", &fixture("ssh/host-mounts.txt"))
}

fn kinds(p: &DiscoveryProposal) -> Vec<&str> {
    p.sensors.iter().map(|s| s.kind.as_str()).collect()
}

fn setup() -> (Templates, Registry) {
    (
        Templates::load_embedded().expect("templates"),
        Registry::new(),
    )
}

#[test]
fn real_mounts_from_recorded_proc_mounts() {
    use probeward_sensors::discovery::real_mounts;
    let host = real_mounts(&fixture("ssh/host-mounts.txt"));
    let list: Vec<(&str, &str)> = host
        .iter()
        .map(|m| (m.filesystem.as_str(), m.mount.as_str()))
        .collect();
    // Subvolumes of one btrfs device count once; tmpfs, devpts, FUSE and cgroups not at all.
    assert_eq!(
        list,
        [
            ("/dev/nvme1n1p2", "/"),
            ("/dev/nvme0n1", "/media/user/DATA"),
            ("/dev/nvme1n1p1", "/boot")
        ]
    );
    // A container's bind-mounted /etc files are not disks.
    assert!(real_mounts(&fixture("ssh/alpine-mounts.txt")).is_empty());
    assert!(real_mounts(&fixture("ssh/debian-mounts.txt")).is_empty());
    // Escaped spaces, and lines that are not mount entries.
    let odd = real_mounts(
        "/dev/sdb1 /mnt/my\\040disk ext4 rw 0 0\nnonsense\n\n/dev/loop3 /snap/x squashfs ro 0 0\n",
    );
    assert_eq!(odd.len(), 1);
    assert_eq!(odd[0].mount, "/mnt/my disk");
}

#[tokio::test]
async fn linux_with_net_snmp_gets_snmp_sensors_and_addons() {
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default()
            .open(22, Duration::from_millis(1), Some("SSH-2.0-OpenSSH_9.9"))
            .open(443, Duration::from_millis(1), None),
        linux_snmp(),
        host_ssh(),
    );
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    req.ssh_credentials = vec![ssh_cred(2)];
    let fp = fingerprint(&c, &req).await;

    assert!(fp.icmp.reachable && fp.icmp.rtt_ms == Some(3.0));
    assert_eq!(fp.tcp.iter().filter(|t| t.open).count(), 2);
    assert_eq!(
        fp.tcp
            .iter()
            .find(|t| t.port == 22)
            .and_then(|t| t.banner.clone())
            .as_deref(),
        Some("SSH-2.0-OpenSSH_9.9")
    );
    let snmp = fp.snmp.as_ref().expect("snmp");
    assert_eq!(snmp.credential_id, id(1));
    assert_eq!(snmp.version, "v2c");
    assert_eq!(
        snmp.sys_object_id.as_deref(),
        Some("1.3.6.1.4.1.8072.3.2.10")
    );
    assert_eq!(snmp.sys_name.as_deref(), Some("lab-linux-01"));
    assert!(
        ["uptime", "cpu", "memory", "interfaces"]
            .iter()
            .all(|s| snmp.supports.contains(*s))
    );
    let ssh = fp.ssh.as_ref().expect("ssh");
    assert_eq!(ssh.uname, "Linux 7.3.6-1");
    assert_eq!(ssh.host_key, "SHA256:hostkey");
    assert!(ssh.mounts.iter().any(|m| m.mount == "/"));
    // btrfs subvolumes and container bind mounts are not listed over and over.
    assert_eq!(
        ssh.mounts
            .iter()
            .filter(|m| m.filesystem == "/dev/nvme1n1p2")
            .count(),
        1
    );

    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.linux-net-snmp")
    );
    assert_eq!(p.name_suggestion, "lab-linux-01");
    let badge = p.protocol.as_ref().expect("badge");
    assert_eq!(
        (badge.protocol, badge.label.as_str()),
        (Protocol::Snmp, "SNMP v2c")
    );
    assert!(!p.reachability_only);
    let addon_ids: Vec<&str> = p.addons.iter().map(|a| a.id.as_str()).collect();
    // The SSH add-on matches the host too, but its sensors need SSH and SNMP is in use.
    assert_eq!(
        addon_ids,
        [
            "device.web-server",
            "device.linux-ssh-extras",
            "device.snmp-storage",
            "device.tcp-services"
        ]
    );

    let k = kinds(&p);
    for needed in [
        "ping",
        "snmp_uptime",
        "snmp_cpu",
        "snmp_memory",
        "snmp_interface",
        "http_status",
        "tcp_port",
    ] {
        assert!(k.contains(&needed), "{needed} missing from {k:?}");
    }
    // Port 443 is open: the HTTPS check reports its certificate itself, so no separate
    // certificate sensor pages a second time for it.
    assert!(
        p.sensors
            .iter()
            .any(|s| s.kind == "http_status" && s.params["scheme"] == "https"),
        "{k:?}"
    );
    assert!(!k.contains(&"tls_cert"), "{k:?}");
    assert!(
        !k.contains(&"ssh_load") && !k.contains(&"ssh_disk"),
        "SNMP is in use, so no SSH sensors: {k:?}"
    );
    // Interfaces: operational and not loopback only.
    let names: BTreeSet<String> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "snmp_interface")
        .map(|s| s.params["if_name"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(names.contains("wlan0") && names.contains("docker0"));
    assert!(!names.contains("lo"), "loopback is skipped");
    assert!(
        !names.contains("enp11s0") && !names.contains("virbr0"),
        "down interfaces are skipped"
    );
    // Each SNMP sensor carries the credential that worked; others carry none.
    for s in &p.sensors {
        match s.kind.as_str() {
            k if k.starts_with("snmp_") => assert_eq!(s.credential_id, Some(id(1)), "{k}"),
            _ => assert_eq!(s.credential_id, None),
        }
    }
    // Identity keys are unique and every proposed parameter object validates.
    let keys: BTreeSet<&str> = p.sensors.iter().map(|s| s.identity_key.as_str()).collect();
    assert_eq!(keys.len(), p.sensors.len());
    for s in &p.sensors {
        registry
            .validate(&s.kind, &s.params)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(registry.required_credential(&s.kind), Some(s.credential));
    }
    let https = p
        .sensors
        .iter()
        .find(|s| s.kind == "http_status")
        .expect("http");
    assert_eq!(https.name, "HTTPS");
    assert_eq!(https.params["port"], 443);
    let ssh_port = p
        .sensors
        .iter()
        .find(|s| s.identity_key == "tcp_port:22")
        .expect("ssh port check");
    assert_eq!(ssh_port.name, "SSH (TCP 22)");
}

#[tokio::test]
async fn running_discovery_twice_proposes_the_same_sensors_and_no_duplicates() {
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default()
            .open(22, Duration::from_millis(1), None)
            .open(80, Duration::from_millis(1), None),
        linux_snmp(),
        host_ssh(),
    );
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    let first = propose(&templates, &registry, &fingerprint(&c, &req).await);
    let second = propose(&templates, &registry, &fingerprint(&c, &req).await);
    assert_eq!(first.sensors, second.sensors);
    assert!(!first.sensors.is_empty());

    // The server creates the first proposal's sensors; rediscovery then has nothing to add.
    let existing: Vec<ExistingSensor> = first
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let diff = diff_against_existing(&registry, &existing, &second);
    assert!(diff.to_add.is_empty(), "{:?}", diff.to_add);
    assert!(diff.no_longer_proposed.is_empty());
    assert_eq!(diff.unchanged.len(), first.sensors.len());
}

#[tokio::test]
async fn rediscovery_diffs_new_and_vanished_things_and_survives_renumbering() {
    let (templates, registry) = setup();
    let snmp = linux_snmp();
    let c = clients(
        reachable(),
        FakeTcp::default(),
        snmp.clone(),
        FakeSsh::new("k"),
    );
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    let before = propose(&templates, &registry, &fingerprint(&c, &req).await);
    let existing: Vec<ExistingSensor> = before
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();

    // docker0 is renumbered (ifIndex 5 becomes 55), br-... goes down, a new bridge appears.
    for (oid, v) in [
        ("1.3.6.1.2.1.2.2.1.1", 5u32),
        ("1.3.6.1.2.1.2.2.1.2", 5),
        ("1.3.6.1.2.1.2.2.1.3", 5),
        ("1.3.6.1.2.1.2.2.1.7", 5),
        ("1.3.6.1.2.1.2.2.1.8", 5),
        ("1.3.6.1.2.1.31.1.1.1.1", 5),
    ] {
        if let Some(val) = snmp.get_value(&format!("{oid}.{v}")) {
            snmp.remove(&format!("{oid}.{v}"));
            snmp.set(&format!("{oid}.55"), val);
        }
    }
    snmp.set(
        "1.3.6.1.2.1.2.2.1.8.6",
        probeward_sensors::proto::snmp::SnmpValue::Integer(2),
    );
    snmp.set(
        "1.3.6.1.2.1.2.2.1.2.77",
        probeward_sensors::proto::snmp::SnmpValue::OctetString(b"br-new".to_vec()),
    );
    snmp.set(
        "1.3.6.1.2.1.2.2.1.3.77",
        probeward_sensors::proto::snmp::SnmpValue::Integer(6),
    );
    snmp.set(
        "1.3.6.1.2.1.2.2.1.8.77",
        probeward_sensors::proto::snmp::SnmpValue::Integer(1),
    );
    snmp.set(
        "1.3.6.1.2.1.31.1.1.1.1.77",
        probeward_sensors::proto::snmp::SnmpValue::OctetString(b"br-new".to_vec()),
    );

    let after = propose(&templates, &registry, &fingerprint(&c, &req).await);
    let diff = diff_against_existing(&registry, &existing, &after);
    let added: Vec<&str> = diff
        .to_add
        .iter()
        .map(|s| s.identity_key.as_str())
        .collect();
    assert_eq!(added, ["snmp_interface:br-new"]);
    assert!(
        diff.no_longer_proposed
            .contains(&"snmp_interface:br-4145aef8cd30".to_owned()),
        "{:?}",
        diff.no_longer_proposed
    );
    assert!(
        !diff
            .no_longer_proposed
            .iter()
            .any(|k| k == "snmp_interface:docker0"),
        "a renumbered interface is the same sensor"
    );
}

#[tokio::test]
async fn snmp_that_does_not_answer_falls_back_to_ssh_and_says_why() {
    let (templates, registry) = setup();
    let mut snmp = linux_snmp();
    snmp.accepts = Some("snmp_v3"); // a v2c community is not heard by this agent
    let c = clients(
        reachable(),
        FakeTcp::default().open(22, Duration::from_millis(1), None),
        snmp,
        host_ssh(),
    );
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "wrong")];
    req.ssh_credentials = vec![ssh_cred(2)];
    let fp = fingerprint(&c, &req).await;
    assert!(fp.snmp.is_none() && fp.ssh.is_some());
    let snmp_check = fp
        .checks
        .iter()
        .find(|c| c.check == "snmp:v2c")
        .expect("snmp check");
    assert!(!snmp_check.ok);
    assert_eq!(snmp_check.failure, Some(FailureKind::Timeout));

    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.generic-linux-ssh")
    );
    assert_eq!(
        p.protocol.as_ref().map(|b| (b.protocol, b.label.as_str())),
        Some((Protocol::Ssh, "SSH"))
    );
    let k = kinds(&p);
    assert!(k.contains(&"ssh_load") && k.contains(&"ssh_disk") && k.contains(&"ping"));
    assert!(!k.iter().any(|k| k.starts_with("snmp_")));
    let disks: Vec<&str> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "ssh_disk")
        .map(|s| s.params["mount"].as_str().unwrap_or(""))
        .collect();
    assert!(
        disks.contains(&"/") && disks.contains(&"/boot"),
        "{disks:?}"
    );
    assert!(
        p.sensors
            .iter()
            .filter(|s| s.kind.starts_with("ssh_"))
            .all(|s| s.credential_id == Some(id(2)))
    );
}

#[tokio::test]
async fn failure_reasons_are_recorded_for_every_attempted_check() {
    let ssh = FakeSsh::new("k");
    *ssh.auth_ok.lock().expect("lock") = false;
    let c = clients(
        silent(),
        FakeTcp::default().fail(
            25,
            ProtoError::timeout("no answer from 192.0.2.10:25 within 500 ms"),
        ),
        FakeSnmp::new([]),
        ssh,
    );
    let mut req = request();
    req.tcp_ports = vec![22, 25];
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    req.ssh_credentials = vec![ssh_cred(2)];
    let fp = fingerprint(&c, &req).await;
    let by: std::collections::BTreeMap<&str, &probeward_sensors::discovery::CheckResult> =
        fp.checks.iter().map(|c| (c.check.as_str(), c)).collect();
    assert!(!by["icmp"].ok && by["icmp"].detail.contains("no echo reply"));
    assert!(!by["tcp:22"].ok && by["tcp:22"].detail.contains("refused"));
    assert!(by["tcp:25"].detail.contains("500 ms"));
    // The fake agent has no data at all.
    assert!(!by["snmp:v2c"].ok);
    assert!(!by["ssh"].ok && by["ssh"].failure == Some(FailureKind::AuthFailed));
    assert!(!fp.responded());

    let (templates, registry) = setup();
    let p = propose(&templates, &registry, &fp);
    assert!(!p.responded && p.template.is_none() && p.sensors.is_empty() && p.protocol.is_none());
    assert_eq!(p.checks.len(), fp.checks.len());
}

#[tokio::test]
async fn missing_credentials_are_reported_not_guessed() {
    let c = clients(reachable(), FakeTcp::default(), linux_snmp(), host_ssh());
    let fp = fingerprint(&c, &request()).await;
    for check in ["snmp", "ssh"] {
        let r = fp.checks.iter().find(|c| c.check == check).expect(check);
        assert!(!r.ok && r.detail.contains("no ") && r.failure == Some(FailureKind::Config));
    }
}

#[tokio::test]
async fn ping_only_is_labelled_reachability_only() {
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default(),
        FakeSnmp::new([]),
        FakeSsh::new("k"),
    );
    let fp = fingerprint(&c, &request()).await;
    let p = propose(&templates, &registry, &fp);
    assert!(p.reachability_only);
    assert_eq!(
        p.protocol.as_ref().map(|b| b.label.as_str()),
        Some("Reachability only")
    );
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.reachability-only")
    );
    assert_eq!(kinds(&p), ["ping"]);
    assert_eq!(p.name_suggestion, "192.0.2.10");
}

#[tokio::test]
async fn ping_and_a_recognised_service_is_not_reachability_only() {
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default().open(3389, Duration::from_millis(1), None),
        FakeSnmp::new([]),
        FakeSsh::new("k"),
    );
    let fp = fingerprint(&c, &request()).await;
    let p = propose(&templates, &registry, &fp);
    assert_eq!(kinds(&p), ["ping", "tcp_port"]);
    // More is known than that it answers ping: it runs RDP.
    assert!(!p.reachability_only);
    assert_eq!(p.protocol.as_ref().map(|b| b.label.as_str()), Some("ICMP"));
}

#[tokio::test]
async fn a_proxmox_web_interface_gets_its_port_and_certificate_checks() {
    let (templates, registry) = setup();
    // A real Proxmox VE host answers on 22 and 8006 (and not on 80 or 443).
    let c = clients(
        reachable(),
        FakeTcp::default()
            .open(22, Duration::from_millis(1), None)
            .open(8006, Duration::from_millis(1), None),
        FakeSnmp::new([]),
        FakeSsh::new("k"),
    );
    let fp = fingerprint(&c, &request()).await;
    let p = propose(&templates, &registry, &fp);
    let addons: Vec<&str> = p.addons.iter().map(|a| a.id.as_str()).collect();
    assert!(addons.contains(&"device.proxmox-ve"), "{addons:?}");
    let named: Vec<(&str, &str)> = p
        .sensors
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert!(
        named.contains(&("tcp_port", "Proxmox web interface (TCP 8006)"))
            && named.contains(&("tls_cert", "Proxmox web certificate")),
        "{named:?}"
    );
    // The Proxmox sensors need a node name and a token, so discovery proposes none of them.
    assert!(!kinds(&p).iter().any(|k| k.starts_with("proxmox_")));
    // A second run proposes the same sensors.
    let again = propose(&templates, &registry, &fingerprint(&c, &request()).await);
    assert_eq!(kinds(&p), kinds(&again));
}

#[tokio::test]
async fn tmpfs_mounts_are_not_proposed_as_snmp_disks() {
    // A Debian 13 container lists /dev, /dev/shm, /run, /run/lock, /tmp and a bind-mounted
    // /proc file as fixed disks next to its root file system.
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default(),
        FakeSnmp::from_walk(&fixture("net-snmp-debian-container.walk")),
        FakeSsh::new("k"),
    );
    let mut r = request();
    r.snmp_credentials = vec![snmp_cred(1, "public")];
    let fp = fingerprint(&c, &r).await;
    let found: Vec<&str> = fp
        .snmp
        .as_ref()
        .expect("snmp answered")
        .storage
        .iter()
        .map(|s| s.descr.as_str())
        .collect();
    assert_eq!(found, ["/"]);
    let p = propose(&templates, &registry, &fp);
    let disks: Vec<&str> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "snmp_disk")
        .map(|s| s.params["storage_descr"].as_str().expect("descr"))
        .collect();
    assert_eq!(disks, ["/"]);
}

#[tokio::test]
async fn v3_is_tried_before_v2c_whatever_the_order_given() {
    let (templates, registry) = setup();
    let c = clients(
        reachable(),
        FakeTcp::default(),
        linux_snmp(),
        FakeSsh::new("k"),
    );
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public"), snmp_v3_cred(3)];
    let fp = fingerprint(&c, &req).await;
    assert_eq!(
        fp.snmp
            .as_ref()
            .map(|s| (s.version.as_str(), s.credential_id)),
        Some(("v3", id(3)))
    );
    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.protocol.as_ref().map(|b| b.label.as_str()),
        Some("SNMP v3")
    );
}

#[tokio::test]
async fn sensors_the_agent_cannot_serve_are_not_proposed() {
    let (templates, registry) = setup();
    let snmp = linux_snmp();
    snmp.remove_subtree("1.3.6.1.2.1.25.3.3");
    snmp.remove_subtree("1.3.6.1.4.1.2021.11");
    snmp.remove_subtree("1.3.6.1.2.1.25.2");
    snmp.remove_subtree("1.3.6.1.4.1.2021.4");
    let c = clients(reachable(), FakeTcp::default(), snmp, FakeSsh::new("k"));
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    let p = propose(&templates, &registry, &fingerprint(&c, &req).await);
    let k = kinds(&p);
    assert!(k.contains(&"snmp_uptime") && k.contains(&"snmp_interface"));
    assert!(
        !k.contains(&"snmp_cpu") && !k.contains(&"snmp_memory"),
        "{k:?}"
    );
}

#[tokio::test]
async fn fallback_along_the_chain_is_decided_at_discovery_only() {
    // A template that wants SNMP first, then SSH, and offers sensors for both.
    let (templates, registry) = setup();
    let templates = templates
        .with_device_template_yaml(
            r#"
id: device.test-chain
version: 1
name: Chain test
description: test
role: primary
priority: 99
match:
  all:
    - tcp_port_open: 22
protocol_chain: [snmp, ssh, icmp]
sensors:
  - { kind: snmp_uptime, name: Uptime }
  - { kind: ssh_load, name: Load }
  - { kind: ping, name: Ping }
"#,
        )
        .expect("valid template");
    let open22 = || FakeTcp::default().open(22, Duration::from_millis(1), None);
    let mut req = request();
    req.snmp_credentials = vec![snmp_cred(1, "public")];
    req.ssh_credentials = vec![ssh_cred(2)];

    // SNMP works: SNMP is used and the SSH sensor is left out. The workstation's tmpfs on /tmp
    // is not proposed as a disk.
    let c = clients(reachable(), open22(), linux_snmp(), host_ssh());
    let p = propose(&templates, &registry, &fingerprint(&c, &req).await);
    assert_eq!(
        kinds(&p),
        [
            "snmp_uptime",
            "ping",
            "snmp_disk",
            "snmp_disk",
            "snmp_disk",
            "tcp_port"
        ]
    );

    // SNMP is dead, SSH works: SSH is used.
    let mut dead = linux_snmp();
    dead.accepts = Some("none");
    let c = clients(reachable(), open22(), dead, host_ssh());
    let p = propose(&templates, &registry, &fingerprint(&c, &req).await);
    assert_eq!(p.protocol.as_ref().map(|b| b.protocol), Some(Protocol::Ssh));
    // The fake host has three real disks and no systemd, so there are inode sensors and no
    // service sensors.
    assert_eq!(
        kinds(&p),
        [
            "ssh_load",
            "ping",
            "ssh_memory",
            "ssh_inodes",
            "ssh_inodes",
            "ssh_inodes",
            "tcp_port"
        ]
    );

    // Both dead: only ICMP is left, and sensors that need a dead protocol are not proposed.
    let mut dead = linux_snmp();
    dead.accepts = Some("none");
    let c = clients(reachable(), open22(), dead, FakeSsh::new("k"));
    let p = propose(&templates, &registry, &fingerprint(&c, &req).await);
    assert_eq!(
        p.protocol.as_ref().map(|b| b.protocol),
        Some(Protocol::Icmp)
    );
    assert_eq!(kinds(&p), ["ping", "tcp_port"]);
}

// ------------------------------------------------------------- ranges and scanning

#[test]
fn ranges_expand_with_a_hard_bound() {
    let hosts = expand_range("192.0.2.0/28", 100).expect("range");
    assert_eq!(hosts.len(), 14);
    assert_eq!(hosts[0].to_string(), "192.0.2.1");
    assert_eq!(hosts[13].to_string(), "192.0.2.14");
    assert!(expand_range("10.0.0.0/8", 100_000).is_err());
}

/// Answers ping for an allowed set of addresses and counts how many probes run at once.
struct AddrIcmp {
    alive: BTreeSet<IpAddr>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
}

#[async_trait::async_trait]
impl IcmpClient for AddrIcmp {
    async fn ping(&self, req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(15)).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(if self.alive.contains(&req.addr) {
            vec![Some(Duration::from_millis(1))]
        } else {
            vec![None]
        })
    }
}

struct AddrTcp {
    open: BTreeSet<(IpAddr, u16)>,
}

#[async_trait::async_trait]
impl TcpClient for AddrTcp {
    async fn connect(
        &self,
        addr: std::net::SocketAddr,
        _: Duration,
        banner: Option<BannerRead>,
    ) -> Result<TcpConnection, ProtoError> {
        if self.open.contains(&(addr.ip(), addr.port())) {
            Ok(TcpConnection {
                connect_time: Duration::from_millis(1),
                banner: banner.map(|_| b"220 hello".to_vec()),
            })
        } else {
            Err(ProtoError::unreachable("connection refused"))
        }
    }
}

#[tokio::test]
async fn scanning_a_range_reports_only_responders_in_order_within_the_concurrency_bound() {
    let (templates, registry) = setup();
    let hosts = expand_range("192.0.2.0/27", 64).expect("range");
    let alive: BTreeSet<IpAddr> = ["192.0.2.3", "192.0.2.9", "192.0.2.20"]
        .iter()
        .map(|a| a.parse().expect("ip"))
        .collect();
    let icmp = Arc::new(AddrIcmp {
        alive: alive.clone(),
        in_flight: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
    });
    let tcp = Arc::new(AddrTcp {
        open: [("192.0.2.9".parse().expect("ip"), 25)]
            .into_iter()
            .collect(),
    });
    let mut c = clients(
        silent(),
        FakeTcp::default(),
        FakeSnmp::new([]),
        FakeSsh::new("k"),
    );
    c.icmp = icmp.clone();
    c.tcp = tcp;
    let mut req = request();
    req.tcp_ports = vec![25];
    let results = scan(&c, &templates, &registry, hosts.clone(), &req, 4).await;
    let addrs: Vec<IpAddr> = results.iter().map(|r| r.fingerprint.address).collect();
    assert_eq!(
        addrs,
        alive.iter().copied().collect::<Vec<_>>(),
        "sorted, responders only"
    );
    let peak = icmp.peak.load(Ordering::SeqCst);
    assert!((2..=4).contains(&peak), "peak concurrency {peak}");
    let nine = results
        .iter()
        .find(|r| r.fingerprint.address.to_string() == "192.0.2.9")
        .expect("host 9");
    assert!(
        nine.proposal
            .sensors
            .iter()
            .any(|s| s.identity_key == "tcp_port:25")
    );
    let three = results
        .iter()
        .find(|r| r.fingerprint.address.to_string() == "192.0.2.3")
        .expect("host 3");
    assert!(three.proposal.reachability_only);
    // A concurrency of zero is treated as one, not as a hang.
    let one = scan(&c, &templates, &registry, hosts[..4].to_vec(), &req, 0).await;
    assert_eq!(one.len(), 1);
}

fn windows_cred(n: u128, password: &str) -> DiscoveryCredential {
    DiscoveryCredential {
        id: id(n),
        credential: Credential::Windows {
            username: "monitor".into(),
            password: password.into(),
            domain: None,
            realm: None,
            kdc: None,
            auth: probeward_model::WindowsAuth::Negotiate,
            tls_accept_self_signed: false,
        },
    }
}

fn windows_host() -> FakeWinrm {
    let rec = |n: &str| fixture(&format!("winrm/{n}"));
    FakeWinrm::default()
        .listen(5985)
        .accept_only_password("right")
        .on_fixture("Caption,Version", &rec("os-identity.xml"))
        .on_fixture("DriveType=3", &rec("disk-fixed.xml"))
        .on_fixture("Name='NTDS'", &rec("services-role.xml"))
        .on_fixture("Win32_Printer", &rec("printers-shared.xml"))
        .on_fixture("FROM Win32_NetworkAdapter", &rec("net-adapters.xml"))
        .on_fixture(
            "SELECT Name FROM Win32_PerfRawData_Tcpip_NetworkInterface",
            &rec("net-instances.xml"),
        )
}

#[tokio::test]
async fn windows_over_winrm_gets_the_windows_template() {
    let (templates, registry) = setup();
    let f = Fakes {
        icmp: Arc::new(reachable()),
        tcp: Arc::new(FakeTcp::default().open(5985, Duration::from_millis(1), None)),
        winrm: Arc::new(windows_host()),
        ..Fakes::new()
    };
    let mut req = request();
    req.windows_credentials = vec![windows_cred(7, "wrong"), windows_cred(8, "right")];
    let fp = fingerprint(&f.clients(), &req).await;

    assert_eq!(fp.winrm_listeners.len(), 1);
    assert_eq!(fp.winrm_listeners[0].auth_schemes, ["Negotiate"]);
    let w = fp.winrm.as_ref().expect("logged in");
    assert_eq!(w.credential_id, id(8));
    assert_eq!(
        w.description(),
        "Microsoft Windows 11 Pro Insider Preview 10.0.26340"
    );
    assert_eq!(w.volumes, ["C:"]);
    assert_eq!(w.adapters, ["Intel[R] PRO_1000 MT Network Connection"]);
    // The workstation runs the spooler and the time service automatically, but neither is
    // a server role there.
    assert!(w.services.is_empty(), "{:?}", w.services);
    let winrm_checks: Vec<(&str, bool)> = fp
        .checks
        .iter()
        .filter(|c| c.check.starts_with("winrm"))
        .map(|c| (c.check.as_str(), c.ok))
        .collect();
    assert_eq!(
        winrm_checks,
        [
            ("winrm:5985", true),
            ("winrm:5986", false),
            ("winrm", false),
            ("winrm", true)
        ]
    );
    let rejected = fp
        .checks
        .iter()
        .find(|c| c.check == "winrm" && !c.ok)
        .expect("the wrong password is reported");
    assert_eq!(rejected.failure, Some(FailureKind::AuthFailed));

    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.windows-winrm")
    );
    let badge = p.protocol.as_ref().expect("badge");
    assert_eq!(
        (badge.protocol, badge.label.as_str()),
        (Protocol::Winrm, "WinRM")
    );
    assert_eq!(p.name_suggestion, "WIN-HOST");
    assert_eq!(
        kinds(&p),
        [
            "ping",
            "win_cpu",
            "win_memory",
            "win_uptime",
            "win_disk",
            "win_net",
            "win_services",
            "win_eventlog",
            "win_update_age",
        ]
    );
    // Every Windows sensor carries the credential that logged in and needs no port override.
    for s in p.sensors.iter().filter(|s| s.kind.starts_with("win_")) {
        assert_eq!(s.credential_id, Some(id(8)), "{}", s.name);
        assert!(s.params.get("port").is_none(), "{}", s.name);
        registry.validate(&s.kind, &s.params).expect("valid");
    }
    let disk = p
        .sensors
        .iter()
        .find(|s| s.kind == "win_disk")
        .expect("disk");
    assert_eq!(disk.name, "Disk C:");
    let net = p
        .sensors
        .iter()
        .find(|s| s.kind == "win_net")
        .expect("network adapter");
    assert_eq!(net.name, "Network Intel[R] PRO_1000 MT Network Connection");
    assert_eq!(
        net.params,
        serde_json::json!({"adapter": "Intel[R] PRO_1000 MT Network Connection"})
    );

    // A second run proposes nothing new.
    let again = propose(
        &templates,
        &registry,
        &fingerprint(&f.clients(), &req).await,
    );
    let existing: Vec<ExistingSensor> = p
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let diff = diff_against_existing(&registry, &existing, &again);
    assert!(diff.to_add.is_empty() && diff.no_longer_proposed.is_empty());
}

fn service(name: &str, display: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "Win32_Service",
        &[
            ("Name", name),
            ("DisplayName", display),
            ("StartMode", "Auto"),
        ],
    )
}

#[tokio::test]
async fn a_server_gets_one_sensor_per_role_service_it_runs() {
    let (templates, registry) = setup();
    let os = |product_type: &str| {
        vec![wmi(
            "Win32_OperatingSystem",
            &[
                ("Caption", "Microsoft Windows Server 2022 Standard"),
                ("Version", "10.0.20348"),
                ("ProductType", product_type),
                ("CSName", "WIN-HOST"),
            ],
        )]
    };
    let roles = vec![
        service("DNS", "DNS Server"),
        service("NTDS", "Active Directory Domain Services"),
        service("Netlogon", "Netlogon"),
        service("W32Time", "Windows Time"),
        service("Spooler", "Print Spooler"),
        service("DFSR", "DFS Replication"),
    ];
    let host = |product_type: &str, printers: Vec<probeward_sensors::proto::winrm::WmiObject>| {
        FakeWinrm::default()
            .listen(5985)
            .on("Caption,Version", os(product_type))
            .on_fixture("DriveType=3", &fixture("winrm/disk-fixed.xml"))
            .on("Name='NTDS'", roles.clone())
            .on("Win32_Printer", printers)
    };
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "right")];
    let services = |w: FakeWinrm| {
        let req = req.clone();
        let (templates, registry) = (&templates, &registry);
        async move {
            let f = Fakes {
                icmp: Arc::new(reachable()),
                winrm: Arc::new(w),
                ..Fakes::new()
            };
            let p = propose(templates, registry, &fingerprint(&f.clients(), &req).await);
            assert_eq!(
                kinds(&p).iter().filter(|k| **k == "win_services").count(),
                1
            );
            p.sensors
                .iter()
                .filter(|s| s.kind == "win_service")
                .map(|s| s.params["name"].as_str().unwrap_or("").to_owned())
                .collect::<Vec<_>>()
        }
    };

    // A domain controller with a shared printer: every role.
    let shared = vec![wmi("Win32_Printer", &[("Name", "Office")])];
    assert_eq!(
        services(host("2", shared.clone())).await,
        ["DFSR", "DNS", "Netlogon", "NTDS", "Spooler", "W32Time"]
    );
    // A member server sharing nothing: Netlogon and the spooler are not roles there.
    assert_eq!(
        services(host("3", Vec::new())).await,
        ["DFSR", "DNS", "NTDS", "W32Time"]
    );
    // A workstation never gets the time service, Netlogon or the spooler as roles.
    assert_eq!(services(host("1", shared)).await, ["DFSR", "DNS", "NTDS"]);
}

fn replication_link(partner: &str, context: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "MSAD_ReplNeighbor",
        &[
            ("SourceDsaCN", partner),
            ("NamingContextDN", context),
            ("IsDeletedSourceDsa", "false"),
        ],
    )
}

#[tokio::test]
async fn role_sensors_follow_the_roles_and_the_replication_partners_found() {
    let (templates, registry) = setup();
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "right")];
    let host =
        |roles: Vec<probeward_sensors::proto::winrm::WmiObject>,
         links: Result<Vec<probeward_sensors::proto::winrm::WmiObject>, ProtoError>| {
            let w = FakeWinrm::default()
                .listen(5985)
                .on(
                    "Caption,Version",
                    vec![wmi(
                        "Win32_OperatingSystem",
                        &[
                            ("Caption", "Microsoft Windows Server 2022 Standard"),
                            ("Version", "10.0.20348"),
                            ("ProductType", "2"),
                            ("CSName", "WIN-HOST"),
                        ],
                    )],
                )
                .on_fixture("DriveType=3", &fixture("winrm/disk-fixed.xml"))
                .on("Name='NTDS'", roles);
            match links {
                Ok(objects) => w.on("MSAD_ReplNeighbor", objects),
                Err(e) => w.on_error("MSAD_ReplNeighbor", e),
            }
        };
    let propose_for = |w: FakeWinrm| {
        let req = req.clone();
        let (templates, registry) = (&templates, &registry);
        async move {
            let f = Fakes {
                icmp: Arc::new(reachable()),
                winrm: Arc::new(w),
                ..Fakes::new()
            };
            propose(templates, registry, &fingerprint(&f.clients(), &req).await)
        }
    };
    let role_kinds = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .filter(|s| {
                ["win_iis", "win_sqlserver", "win_ad_replication"].contains(&s.kind.as_str())
            })
            .map(|s| (s.kind.clone(), s.name.clone()))
            .collect::<Vec<_>>()
    };

    // A domain controller with IIS and SQL Server: one sensor for each role, and one
    // replication sensor for each partner however many naming contexts it replicates.
    let p = propose_for(host(
        vec![
            service("W3SVC", "World Wide Web Publishing Service"),
            service("MSSQLSERVER", "SQL Server (MSSQLSERVER)"),
            service("NTDS", "Active Directory Domain Services"),
        ],
        Ok(vec![
            replication_link("DC3", "DC=corp,DC=example"),
            replication_link("DC2", "DC=corp,DC=example"),
            replication_link("DC2", "CN=Configuration,DC=corp,DC=example"),
        ]),
    ))
    .await;
    assert_eq!(
        role_kinds(&p),
        [
            ("win_iis".to_owned(), "IIS".to_owned()),
            ("win_sqlserver".to_owned(), "SQL Server".to_owned()),
            (
                "win_ad_replication".to_owned(),
                "AD replication from DC2".to_owned()
            ),
            (
                "win_ad_replication".to_owned(),
                "AD replication from DC3".to_owned()
            ),
        ]
    );
    for s in p.sensors.iter().filter(|s| s.kind == "win_ad_replication") {
        registry.validate(&s.kind, &s.params).expect("valid");
        assert_eq!(s.credential_id, Some(id(8)));
    }

    // A machine with none of the roles, and one whose replication query is refused as it
    // is on any machine that is not a domain controller, gets none of the sensors.
    let plain = propose_for(host(
        Vec::new(),
        Err(ProtoError::config("the WMI namespace does not exist")),
    ))
    .await;
    assert!(role_kinds(&plain).is_empty(), "{:?}", role_kinds(&plain));
}

fn hyperv_machine(name: &str, state: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "Msvm_ComputerSystem",
        &[
            ("Name", "6A1C0E55-3B2D-4F7A-9C11-2D8E5B7A4F90"),
            ("ElementName", name),
            ("Caption", "Virtual Machine"),
            ("EnabledState", state),
        ],
    )
}

#[tokio::test]
async fn a_hyperv_host_gets_host_and_disk_sensors_and_one_sensor_per_machine() {
    let (templates, registry) = setup();
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "right")];
    let propose_for =
        |roles: Vec<probeward_sensors::proto::winrm::WmiObject>,
         machines: Result<Vec<probeward_sensors::proto::winrm::WmiObject>, ProtoError>| {
            let w = FakeWinrm::default()
                .listen(5985)
                .on(
                    "Caption,Version",
                    vec![wmi(
                        "Win32_OperatingSystem",
                        &[
                            ("Caption", "Microsoft Windows Server 2022 Standard"),
                            ("Version", "10.0.20348"),
                            ("ProductType", "3"),
                            ("CSName", "WIN-HOST"),
                        ],
                    )],
                )
                .on_fixture("DriveType=3", &fixture("winrm/disk-fixed.xml"))
                .on("Name='NTDS'", roles);
            let w = match machines {
                Ok(m) => w.on("Caption='Virtual Machine'", m),
                Err(e) => w.on_error("Caption='Virtual Machine'", e),
            };
            let req = req.clone();
            let (templates, registry) = (&templates, &registry);
            async move {
                let f = Fakes {
                    icmp: Arc::new(reachable()),
                    winrm: Arc::new(w),
                    ..Fakes::new()
                };
                propose(templates, registry, &fingerprint(&f.clients(), &req).await)
            }
        };
    let hyperv = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .filter(|s| s.kind.starts_with("win_hyperv"))
            .map(|s| (s.kind.clone(), s.name.clone(), s.selected))
            .collect::<Vec<_>>()
    };

    let p = propose_for(
        vec![service("vmms", "Hyper-V Virtual Machine Management")],
        Ok(vec![
            hyperv_machine("web2", "3"),
            hyperv_machine("web1", "2"),
        ]),
    )
    .await;
    assert_eq!(
        hyperv(&p),
        [
            (
                "win_hyperv_host".to_owned(),
                "Hyper-V host".to_owned(),
                true
            ),
            (
                "win_hyperv_storage".to_owned(),
                "Hyper-V virtual disks".to_owned(),
                true
            ),
            ("win_hyperv_vm".to_owned(), "VM web1".to_owned(), true),
            // A machine that is off now is listed, not selected, and not expected to run.
            ("win_hyperv_vm".to_owned(), "VM web2".to_owned(), false),
        ]
    );
    for s in p
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("win_hyperv"))
    {
        registry.validate(&s.kind, &s.params).expect("valid");
        assert_eq!(s.credential_id, Some(id(8)));
    }
    let web2 = p
        .sensors
        .iter()
        .find(|s| s.name == "VM web2")
        .expect("web2");
    assert_eq!(web2.params["vm"], "web2");
    assert_eq!(web2.params["expect_running"], false);

    // A machine without the role, whose query is refused, gets none of them.
    let plain = propose_for(
        Vec::new(),
        Err(ProtoError::config("the WMI namespace does not exist")),
    )
    .await;
    assert!(hyperv(&plain).is_empty(), "{:?}", hyperv(&plain));
}

#[tokio::test]
async fn winrm_without_a_working_credential_is_not_a_windows_device() {
    let (templates, registry) = setup();
    let f = Fakes {
        icmp: Arc::new(reachable()),
        winrm: Arc::new(windows_host()),
        ..Fakes::new()
    };
    let fp = fingerprint(&f.clients(), &request()).await;
    assert_eq!(fp.winrm_listeners.len(), 1);
    assert!(fp.winrm.is_none());
    let none = fp
        .checks
        .iter()
        .find(|c| c.check == "winrm")
        .expect("a winrm check");
    assert_eq!(none.detail, "no Windows credential was offered");
    let p = propose(&templates, &registry, &fp);
    assert_ne!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.windows-winrm")
    );
    assert!(!kinds(&p).iter().any(|k| k.starts_with("win_")));

    let mut req = request();
    req.windows_credentials = vec![windows_cred(7, "wrong")];
    let fp = fingerprint(&f.clients(), &req).await;
    assert!(fp.winrm.is_none());
}

#[tokio::test]
async fn winrm_on_https_only_sets_the_sensor_parameters() {
    let (templates, registry) = setup();
    let host = FakeWinrm::default()
        .listen(5986)
        .on_fixture("Caption,Version", &fixture("winrm/os-identity.xml"));
    let f = Fakes {
        winrm: Arc::new(host),
        ..Fakes::new()
    };
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "any")];
    let fp = fingerprint(&f.clients(), &req).await;
    let w = fp.winrm.as_ref().expect("logged in");
    assert!(w.https && w.port == 5986);
    // Only the OS query was scripted; the volume and service lists come back empty.
    assert!(w.volumes.is_empty() && w.adapters.is_empty() && w.services.is_empty());
    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.protocol.as_ref().expect("badge").label,
        "WinRM over HTTPS"
    );
    let cpu = p.sensors.iter().find(|s| s.kind == "win_cpu").expect("cpu");
    assert_eq!(cpu.params, serde_json::json!({"https": true}));
}

fn nic_row(name: &str, physical: bool, status: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "Win32_NetworkAdapter",
        &[
            ("Name", name),
            ("PhysicalAdapter", if physical { "true" } else { "false" }),
            ("NetConnectionStatus", status),
        ],
    )
}

fn instance_row(name: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "Win32_PerfRawData_Tcpip_NetworkInterface",
        &[("Name", name)],
    )
}

#[tokio::test]
async fn windows_gets_one_network_sensor_per_connected_physical_adapter_and_no_pseudo_ones() {
    let (templates, registry) = setup();
    let host = FakeWinrm::default()
        .listen(5985)
        .on_fixture("Caption,Version", &fixture("winrm/os-identity.xml"))
        .on_fixture("DriveType=3", &fixture("winrm/disk-fixed.xml"))
        .on(
            "FROM Win32_NetworkAdapter",
            vec![
                nic_row("Intel(R) 82574L Gigabit Network Connection", true, "2"),
                nic_row("Intel(R) 82574L Gigabit Network Connection", true, "2"),
                // Cable out, and a card that is switched off.
                nic_row("Realtek PCIe GbE Family Controller", true, "7"),
                nic_row("Broadcom NetXtreme Gigabit Ethernet", true, "0"),
                nic_row("Microsoft ISATAP Adapter", true, "2"),
                nic_row("Teredo Tunneling Pseudo-Interface", true, "2"),
                nic_row("Microsoft Kernel Debug Network Adapter", true, "2"),
                nic_row("Hyper-V Virtual Ethernet Adapter", false, "2"),
            ],
        )
        .on(
            "SELECT Name FROM Win32_PerfRawData_Tcpip_NetworkInterface",
            vec![
                instance_row("Intel[R] 82574L Gigabit Network Connection"),
                instance_row("Intel[R] 82574L Gigabit Network Connection _2"),
                instance_row("Realtek PCIe GbE Family Controller"),
                instance_row("Broadcom NetXtreme Gigabit Ethernet"),
                instance_row("isatap.{00000000-0000-0000-0000-000000000000}"),
                instance_row("Teredo Tunneling Pseudo-Interface"),
                instance_row("Loopback Pseudo-Interface 1"),
                instance_row("Hyper-V Virtual Ethernet Adapter"),
            ],
        );
    let f = Fakes {
        icmp: Arc::new(reachable()),
        winrm: Arc::new(host),
        ..Fakes::new()
    };
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "right")];
    let fp = fingerprint(&f.clients(), &req).await;
    let w = fp.winrm.as_ref().expect("logged in");
    assert_eq!(
        w.adapters,
        [
            "Intel[R] 82574L Gigabit Network Connection",
            "Intel[R] 82574L Gigabit Network Connection _2"
        ]
    );
    let p = propose(&templates, &registry, &fp);
    let nets: Vec<(&str, &serde_json::Value)> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "win_net")
        .map(|s| (s.name.as_str(), &s.params["adapter"]))
        .collect();
    assert_eq!(
        nets,
        [
            (
                "Network Intel[R] 82574L Gigabit Network Connection",
                &serde_json::json!("Intel[R] 82574L Gigabit Network Connection")
            ),
            (
                "Network Intel[R] 82574L Gigabit Network Connection _2",
                &serde_json::json!("Intel[R] 82574L Gigabit Network Connection _2")
            ),
        ]
    );
    for s in p.sensors.iter().filter(|s| s.kind == "win_net") {
        registry.validate(&s.kind, &s.params).expect("valid");
    }
}

#[tokio::test]
async fn a_windows_host_without_the_counters_still_gets_the_rest() {
    let (templates, registry) = setup();
    // The adapter list answers but the counter class does not: nothing to monitor, no failure.
    let host = FakeWinrm::default()
        .listen(5985)
        .on_fixture("Caption,Version", &fixture("winrm/os-identity.xml"))
        .on_fixture(
            "FROM Win32_NetworkAdapter",
            &fixture("winrm/net-adapters.xml"),
        );
    let f = Fakes {
        icmp: Arc::new(reachable()),
        winrm: Arc::new(host),
        ..Fakes::new()
    };
    let mut req = request();
    req.windows_credentials = vec![windows_cred(8, "right")];
    let fp = fingerprint(&f.clients(), &req).await;
    assert!(fp.winrm.as_ref().expect("logged in").adapters.is_empty());
    let p = propose(&templates, &registry, &fp);
    assert!(!kinds(&p).contains(&"win_net"));
    assert!(kinds(&p).contains(&"win_cpu"));
}

#[tokio::test]
async fn an_apc_card_with_only_powernet_gets_the_ups_addon() {
    use probeward_sensors::proto::snmp::{Oid, SnmpValue};
    // An APC management card with no UPS-MIB: sysObjectID under the vendor's arc and the
    // PowerNet output status. Both facts written by hand; the card answers nothing else.
    let rows = [
        (
            "1.3.6.1.2.1.1.2.0",
            SnmpValue::ObjectId(Oid::parse("1.3.6.1.4.1.318.1.3.27").expect("oid")),
        ),
        ("1.3.6.1.4.1.318.1.1.1.4.1.1.0", SnmpValue::Integer(2)),
    ];
    let snmp = FakeSnmp::new(
        rows.into_iter()
            .map(|(o, v)| (Oid::parse(o).expect("oid"), v)),
    );
    let (templates, registry) = setup();
    let c = clients(reachable(), FakeTcp::default(), snmp, FakeSsh::new("k"));
    let mut r = request();
    r.snmp_credentials = vec![snmp_cred(1, "public")];
    let fp = fingerprint(&c, &r).await;
    assert!(fp.snmp.as_ref().expect("snmp").supports.contains("ups"));
    let p = propose(&templates, &registry, &fp);
    assert!(
        p.addons.iter().any(|t| t.id == "device.snmp-ups"),
        "{:?}",
        p.addons
    );
    assert!(kinds(&p).contains(&"snmp_ups"), "{:?}", kinds(&p));
}
