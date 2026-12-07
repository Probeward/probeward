//! Export and import of the tree as files, against a real PostgreSQL.
//!
//! `rich` builds an installation that uses every feature of the model: deep nesting, settings
//! overridden at several levels, every sensor kind with non-default parameters, dependencies
//! across branches, schedules, recurring windows, notification destinations, a remote probe and
//! names with awkward characters. The round-trip tests export it, import into an empty
//! installation and export again.

use crate::common::{App, R};
use chrono::Utc;
use probeward_model::{
    AnomalyDirection, AnomalySettings, ChannelKey, Credential, CredentialId, DestinationId, Limits,
    LocalTime, MaintenanceWindowId, NodeSettings, NotifyRule, ScheduleChoice, ScheduleId,
    ScheduleSpec, Sensitivity, SensorId, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level, Weekday,
    WeeklyRange, WindowTiming, WindowsAuth,
};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::export::Target;
use probeward_server::configfiles::import::{Importer, Options};
use probeward_server::configfiles::layout::{FileSet, InputLimits, read_files};
use probeward_server::configfiles::service::{self, ApplyResult, PlanResult};
use probeward_store::{
    Dependent, DestinationKind, NewDestination, NewGroup, NewMaintenanceWindow, NewSchedule,
    NewSensor, NodeRef, ParentRef,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const MARKER: &str = "ZQXMARKER";

/// A valid, non-default parameter object for each sensor kind.
fn params_for(kind: &str) -> Value {
    match kind {
        "ping" => {
            json!({"count": 3, "payload_size": 64, "reply_timeout_ms": 1500, "spacing_ms": 200})
        }
        "tcp_port" => json!({"port": 2222, "expect_banner": "SSH-2.0", "banner_wait_ms": 500}),
        "http_status" => {
            json!({"scheme": "https", "port": 8443, "path": "/health?x=1&y=ü", "expected_status": ["200", "2xx", "300-399"], "max_redirects": 2, "verify_tls": false, "measure_body_size": true})
        }
        "tls_cert" => json!({"port": 8443, "server_name": "www.example.org"}),
        "snmp_interface" => {
            json!({"if_index": 3, "if_name": "Gi0/3", "if_descr": "Uplink: \"core\" #1", "port": 1161})
        }
        "snmp_cpu" | "snmp_memory" | "snmp_uptime" | "snmp_ups" => json!({"port": 1161}),
        "ssh_disk" => json!({"mount": "/var/lib/data", "port": 2200}),
        "ssh_inodes" => json!({"mount": "/srv", "port": 2200}),
        "ssh_load" | "ssh_memory" => json!({"port": 2200}),
        "win_cpu" => {
            json!({"https": true, "port": 5986, "accept_self_signed": true, "per_core": true})
        }
        "win_memory" => json!({"https": true}),
        "win_disk" => json!({"volume": "D:"}),
        "win_disk_io" => json!({"disk": "0 C:", "class": "physical"}),
        "win_net" => json!({"adapter": "Intel[R] PRO_1000 MT Network Connection"}),
        "win_service" => json!({"name": "Spooler"}),
        "win_eventlog" => {
            json!({"log": "System", "levels": ["error", "warning"], "event_id": 7036})
        }
        "win_uptime" | "win_update_age" => json!({}),
        "win_process" => {
            json!({"match_by": "name_pattern", "pattern": "^sql", "port": 5986, "https": true})
        }
        "win_file" => json!({"item": "folder", "path": "D:\\Backups\\Nightly", "filter": "*.bak"}),
        "ftp" => {
            json!({"security": "starttls", "item": "folder", "path": "files", "filter": "*.txt"})
        }
        "mail_roundtrip" => json!({"address": "monitor@example.org", "retrieval": "pop3"}),
        "imap" => json!({"security": "tls", "authenticate": true, "mailbox": "INBOX"}),
        "sftp" => json!({"item": "file", "path": "files/nightly.bak"}),
        "script" => {
            json!({"file": "check.sh", "args": ["--warn", "80", "it's \"quoted\""], "output": "native_json"})
        }
        "nagios_plugin" => json!({"file": "check_disk", "args": ["-w", "20%"]}),
        "prometheus" => json!({"select": [{"key": "up", "metric": "up"}], "path": "/metrics"}),
        "rest_json" => {
            json!({"path": "/api/status", "channels": [{"key": "temp", "path": "$.temp", "scale": 0.5}]})
        }
        "dns" => {
            json!({"name": "example.org", "record_type": "A", "expected": ["192.0.2.1"], "resolver": "192.0.2.53"})
        }
        "http_content" => json!({"must_contain": "ok", "path": "/status"}),
        "http_page_load" => json!({"path": "/shop/", "max_assets": 20, "include_external": true}),
        "http_transaction" => {
            json!({"scheme": "http", "steps": [{"path": "/login"}, {"submit_form": {"fields": [{"name": "user", "value": "{{username}}"}, {"name": "pass", "value": "{{password}}"}]}, "expected_status": ["302"], "max_redirects": 0, "extract": [{"name": "code", "from": "location_query", "key": "code"}]}]})
        }
        "snmp_disk" => json!({"storage_index": 1, "storage_descr": "/"}),
        "snmp_hardware" => json!({"vendor": "dell", "port": 1161}),
        "snmp_cisco_qos" => {
            json!({"interface": "Gi0/1", "direction": "input", "class": "VOICE", "port": 1161})
        }
        "snmp_printer" => json!({"supply_channels": false, "port": 1161}),
        "snmp_environment" => {
            json!({"source": "apc", "probe_contains": "rack 7", "port": 1161})
        }
        "snmp_custom_oid" => json!({"oid": "1.3.6.1.2.1.1.3.0", "scale": 0.01, "unit": "s"}),
        "snmp_custom_table" => {
            json!({"columns": [{"key": "in", "oid": "1.3.6.1.2.1.2.2.1.10"}], "row_index": "3"})
        }
        "ssh_systemd" => json!({"unit": "sshd.service"}),
        "ssh_process" => json!({"match_by": "name", "pattern": "nginx"}),
        "ssh_script" => {
            json!({"command": "/usr/local/bin/queue-depth", "args": ["--site", "{address}", "it's \"quoted\""], "output": "incumbent_json", "host_key": "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"})
        }
        "docker_container" => {
            json!({"container": "web-1", "port": 2376, "verify_tls": false, "stats": false})
        }
        "proxmox_node" => json!({"node": "pve1"}),
        "proxmox_guest" => json!({"vmid": 101}),
        "vmware_vm" => json!({"vm": "web 01"}),
        "aws_cloudwatch" => json!({"region": "eu-west-1", "endpoint": "https://192.0.2.10:9297",
            "queries": [{"key": "requests", "namespace": "App/Web", "metric_name": "Requests",
                "dimensions": [{"name": "Host", "value": "web 01"}], "stat": "Sum",
                "period_secs": 300, "unit": "Count"}]}),
        "vmware_datastore" => json!({"datastore": "datastore1"}),
        "k8s_node" => json!({"node": "k8s-w1"}),
        "k8s_workload" => json!({"namespace": "pwlab", "kind": "deployment", "name": "web-ok"}),
        "k8s_pod" => json!({"namespace": "pwlab", "selector": "app=web-ok"}),
        "k8s_pvc" => json!({"namespace": "pwlab", "claim": "data-db-0"}),
        "k8s_cronjob" => json!({"namespace": "pwlab", "cronjob": "backup-ok"}),
        "proxmox_storage" => json!({"node": "pve1", "storage": "local"}),
        "proxmox_backup" => json!({"node": "pve1", "exclude_vmids": [105]}),
        "veeam_job" => {
            json!({"job": "Nightly DC", "lookback_hours": 72, "api_version": "1.2-rev0"})
        }
        "proxmox_cluster" => {
            json!({"tls_fingerprint": "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"})
        }
        "redfish" => json!({"components": true}),
        "http_push" => json!({"grace_secs": 600, "stale_is_failure": true}),
        "win_hyperv_vm" => json!({"vm": "web1", "expect_running": false}),
        "win_hyperv_storage" => json!({"vm": "web1"}),
        "win_iis" => json!({"site": "Default Web Site", "app_pool": "DefaultAppPool"}),
        "win_sqlserver" => json!({"databases": ["master", "Sales"]}),
        "win_ad_replication" => {
            json!({"partner": "DC2", "naming_context": "DC=corp,DC=example"})
        }
        "win_services" => json!({"exclude": ["Foo"], "max_not_running": 1}),
        "win_perf" => {
            json!({"class": "Win32_PerfRawData_PerfDisk_PhysicalDisk", "instance": "_Total", "counters": [{"key": "read_bps", "property": "DiskReadBytesPerSec", "mode": "rate", "unit": "B/s"}]})
        }
        "win_wql" => {
            json!({"query": "SELECT FreeSpace FROM Win32_LogicalDisk WHERE DeviceID='C:'", "namespace": "root\\cimv2", "channels": [{"key": "free", "property": "FreeSpace", "unit": "B"}]})
        }
        // The sources are sensors that need not exist: a deleted source reads as unknown.
        "combined" => json!({"channels": [{"key": "total", "name": "Total", "unit": "B/s",
            "function": "sum", "inputs": [{"sensor": "01a220ef-5f41-7630-a620-354c6e46887e", "channel": "bps"}]}],
            "missing": "skip"}),
        "business_process" => json!({"sources": ["01a220ef-5f41-7630-a620-354c6e46887e"],
            "down_when": {"states": ["down"], "all": true}, "unknown_as": "ignore"}),
        "ldap" => {
            json!({"security": "starttls", "base": "ou=people,dc=example,dc=org", "scope": "one", "filter": "(&(objectClass=person)(uid=a*))", "size_limit": 50, "attribute": "mail", "expected_value": "a@example.org", "verify_tls": false})
        }
        "radius" => {
            json!({"port": 11812, "method": "chap", "expected": "reject", "nas_identifier": "edge-probe"})
        }
        "ntp" => json!({"port": 1123}),
        "traceroute" => {
            json!({"method": "udp", "max_hops": 20, "hop_timeout_ms": 500, "max_silent_hops": 4, "udp_port": 33500, "expected_hop": "192.0.2.254"})
        }
        "tcp_port_range" => {
            json!({"ports": "22,80,8000-8010", "expected_open": "22,80", "expected_closed": "8000-8001", "others_closed": true, "concurrency": 10, "connect_timeout_ms": 300})
        }
        "qos" => {
            json!({"port": 8621, "count": 30, "interval_ms": 30, "packet_size": 200, "reply_wait_ms": 700, "one_way": true})
        }
        "dhcp" => {
            json!({"wait_ms": 1500, "vendor_class": "probeward-test", "expected_server": "192.0.2.1", "interface": "eth0"})
        }
        "sip" => {
            json!({"transport": "tls", "port": 5071, "domain": "pbx.example.org", "expected_status": ["200", "4xx"], "tls_fingerprint": "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"})
        }
        "modbus" => {
            json!({"port": 5020, "unit_id": 2, "reads": [{"key": "temp", "table": "input", "address": 5, "data_type": "f32", "word_order": "little", "scale": 0.1, "unit": "degC"}]})
        }
        "mqtt_topic" => {
            json!({"topic": "plant/+/temp", "security": "tls", "authenticate": true, "value_path": "sensor.temp", "age_path": "/ts", "skip_retained": true})
        }
        "mqtt_broker" => {
            json!({"security": "tls", "round_trip": true, "round_trip_topic": "probeward/rt", "tls_fingerprint": "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"})
        }
        "opcua" => {
            json!({"port": 50000, "server_name": "plc.example.org", "nodes": [{"key": "level", "node_id": "ns=3;s=Tank.Level", "scale": 0.5}]})
        }
        "postgres_query" => {
            json!({"query": "SELECT count(*) AS failed FROM jobs WHERE state = 'failed'", "database": "app", "expected": 0, "tls": "optional", "value_name": "Failed jobs"})
        }
        "mysql_query" => {
            json!({"query": "SHOW GLOBAL STATUS LIKE 'Threads_connected'", "column": "Value", "port": 3307, "max_rows": 10})
        }
        "mssql_query" => {
            json!({"query": "SELECT COUNT(*) FROM sys.dm_exec_sessions", "auth": "windows", "tls_fingerprint": "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"})
        }
        _ => json!({}),
    }
}

pub struct Rich {
    pub site_local: probeward_model::ProbeId,
    pub site_branch: probeward_model::ProbeId,
    pub servers: probeward_model::GroupId,
    pub awkward: probeward_model::GroupId,
    pub deep: probeward_model::GroupId,
    pub core: probeward_model::DeviceId,
    pub sensors: Vec<(String, SensorId)>,
}

/// Every secret-bearing field gets the marker, so that a test can look for it.
pub async fn credentials(app: &App) -> BTreeMap<&'static str, CredentialId> {
    let now = Utc::now();
    let v = &app.state.vault;
    let mut m = BTreeMap::new();
    let all: Vec<(&'static str, Credential)> = vec![
        (
            "snmp",
            Credential::SnmpV2c {
                community: format!("{MARKER}-community"),
            },
        ),
        (
            "snmp3",
            Credential::SnmpV3 {
                username: format!("{MARKER}-user"),
                level: SnmpV3Level::AuthPriv,
                auth_protocol: Some(SnmpAuthProtocol::Sha256),
                auth_password: Some(format!("{MARKER}-auth")),
                priv_protocol: Some(SnmpPrivProtocol::Aes128),
                priv_password: Some(format!("{MARKER}-priv")),
            },
        ),
        (
            "ssh",
            Credential::SshPassword {
                username: format!("{MARKER}-sshuser"),
                password: format!("{MARKER}-sshpass"),
            },
        ),
        (
            "sshkey",
            Credential::SshKey {
                username: format!("{MARKER}-keyuser"),
                private_key: format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{MARKER}-key\n-----END OPENSSH PRIVATE KEY-----\n"
                ),
                passphrase: Some(format!("{MARKER}-phrase")),
            },
        ),
        (
            "smtp",
            Credential::Smtp {
                username: format!("{MARKER}-smtpuser"),
                password: format!("{MARKER}-smtppass"),
            },
        ),
        (
            "hook",
            Credential::Secret {
                value: format!("https://hooks.example.org/{MARKER}-hook"),
            },
        ),
        (
            "signing",
            Credential::Secret {
                value: format!("{MARKER}-signing"),
            },
        ),
        (
            "telegram",
            Credential::Secret {
                value: format!("123456:{MARKER}-bot"),
            },
        ),
        (
            "apitoken",
            Credential::Secret {
                value: format!("{MARKER}-api"),
            },
        ),
        (
            "windows",
            Credential::Windows {
                username: format!("{MARKER}-winuser"),
                password: format!("{MARKER}-winpass"),
                domain: Some("CORP".into()),
                realm: Some("corp.example.org".into()),
                kdc: Some("dc1.corp.example.org".into()),
                auth: WindowsAuth::Kerberos,
                tls_accept_self_signed: true,
            },
        ),
        (
            "vsphere",
            Credential::Vsphere {
                username: format!("{MARKER}-vsuser"),
                password: format!("{MARKER}-vspass"),
            },
        ),
        (
            "aws",
            Credential::Aws {
                access_key_id: format!("{MARKER}-awskey"),
                secret_access_key: format!("{MARKER}-awssecret"),
                session_token: Some(format!("{MARKER}-awstoken")),
            },
        ),
        (
            "kubernetes",
            Credential::Kubernetes {
                token: format!("{MARKER}-k8stoken"),
                ca_certificate: Some(format!("{MARKER}-k8sca")),
            },
        ),
        (
            "login",
            Credential::Login {
                username: format!("{MARKER}-loginuser"),
                password: format!("{MARKER}-loginpass"),
            },
        ),
        (
            "tls_client",
            Credential::TlsClient {
                certificate: format!("{MARKER}-tlscert"),
                private_key: format!("{MARKER}-tlskey"),
                ca_certificate: Some(format!("{MARKER}-tlsca")),
            },
        ),
    ];
    for (key, c) in all {
        let name = format!("cred-{key}");
        let meta = v.create(&name, &c, now).await.expect("credential");
        m.insert(key, meta.id);
    }
    let ranges: Vec<probeward_store::ipnetwork::IpNetwork> = ["192.0.2.0/24", "2001:db8::/32"]
        .iter()
        .filter_map(|r| r.parse().ok())
        .collect();
    v.set_targets(m["windows"], Some(&ranges))
        .await
        .expect("ranges");
    m
}

pub async fn rich(app: &App) -> Rich {
    let store = &app.state.store;
    let tree = store.tree();
    let now = Utc::now();
    let creds = credentials(app).await;
    let local = tree.local_probe().await.expect("q").expect("local");
    let branch = store
        .probes()
        .create("Branch — Sarajevo", now)
        .await
        .expect("branch");

    // Schedules and destinations.
    let office = ScheduleId::new();
    store
        .schedules()
        .create(&NewSchedule {
            id: office,
            name: "Office hours".into(),
            spec: ScheduleSpec {
                time_zone: "Europe/Sarajevo".into(),
                ranges: vec![WeeklyRange {
                    days: vec![
                        Weekday::Mon,
                        Weekday::Tue,
                        Weekday::Wed,
                        Weekday::Thu,
                        Weekday::Fri,
                    ],
                    start: LocalTime::new(8, 0).expect("t"),
                    end: LocalTime::new(17, 0).expect("t"),
                }],
                exceptions: vec!["2026-12-25".parse().expect("date")],
            },
        })
        .await
        .expect("schedule");
    let nights = ScheduleId::new();
    store
        .schedules()
        .create(&NewSchedule {
            id: nights,
            name: "Nights".into(),
            spec: ScheduleSpec {
                time_zone: "UTC".into(),
                ranges: vec![WeeklyRange {
                    days: vec![Weekday::Sat, Weekday::Sun],
                    start: LocalTime::new(22, 0).expect("t"),
                    end: LocalTime::new(6, 0).expect("t"),
                }],
                exceptions: vec![],
            },
        })
        .await
        .expect("schedule");
    let d_mail = DestinationId::new();
    store.destinations().create(&NewDestination { id: d_mail, name: "On-call email".into(), kind: DestinationKind::Email, config: json!({"to": ["ops@example.org", "noc@example.org"], "subject_prefix": "[PW] ", "group_above": 12}), credential_id: Some(creds["smtp"]), enabled: true }).await.expect("dest");
    let d_hook = DestinationId::new();
    store.destinations().create(&NewDestination { id: d_hook, name: "Webhook".into(), kind: DestinationKind::Webhook, config: json!({probeward_server::notify::SIGNING_CREDENTIAL_KEY: creds["signing"].to_string()}), credential_id: Some(creds["hook"]), enabled: false }).await.expect("dest");
    let d_tg = DestinationId::new();
    store
        .destinations()
        .create(&NewDestination {
            id: d_tg,
            name: "Telegram".into(),
            kind: DestinationKind::Telegram,
            config: json!({"chat_id": "-1001234567890", "group_above": 0}),
            credential_id: Some(creds["telegram"]),
            enabled: true,
        })
        .await
        .expect("dest");
    let d_dc = DestinationId::new();
    store
        .destinations()
        .create(&NewDestination {
            id: d_dc,
            name: "Discord #alerts".into(),
            kind: DestinationKind::Discord,
            config: json!({}),
            credential_id: Some(creds["hook"]),
            enabled: true,
        })
        .await
        .expect("dest");
    store
        .destinations()
        .create(&NewDestination {
            id: DestinationId::new(),
            name: "Slack #noc".into(),
            kind: DestinationKind::Slack,
            config: json!({"group_above": 7}),
            credential_id: Some(creds["hook"]),
            enabled: true,
        })
        .await
        .expect("dest");
    store
        .destinations()
        .create(&NewDestination {
            id: DestinationId::new(),
            name: "Teams ops channel".into(),
            kind: DestinationKind::Teams,
            config: json!({"group_above": 8}),
            credential_id: Some(creds["hook"]),
            enabled: true,
        })
        .await
        .expect("dest");

    // Groups: nested, with settings at several levels and awkward names.
    let mut g = NewGroup::new(ParentRef::Probe(local.id), "Servers");
    g.settings = NodeSettings {
        interval_secs: Some(30),
        failure_count: Some(3),
        snmp_credential: Some(creds["snmp"]),
        ssh_credential: Some(creds["ssh"]),
        notify: Some(vec![
            NotifyRule {
                destination: d_mail,
                on_warning: true,
                schedule: Some(office),
            },
            NotifyRule {
                destination: d_tg,
                on_warning: false,
                schedule: None,
            },
        ]),
        monitoring_schedule: Some(ScheduleChoice::Schedule(office)),
        ..NodeSettings::default()
    };
    let servers = tree.create_group(&g).await.expect("group");
    let mut g = NewGroup::new(ParentRef::Group(servers.id), "Linux — ünïcödé \"#1\": a/b");
    g.settings = NodeSettings {
        interval_secs: Some(60),
        notify: Some(vec![]),
        monitoring_schedule: Some(ScheduleChoice::Always),
        ..NodeSettings::default()
    };
    let awkward = tree.create_group(&g).await.expect("group");
    let mut g = NewGroup::new(ParentRef::Group(awkward.id), "日本語 グループ");
    g.settings = NodeSettings {
        timeout_secs: Some(5),
        max_concurrent_polls: Some(2),
        settle_secs: Some(300),
        repeat_interval_secs: Some(0),
        windows_credential: Some(creds["windows"]),
        vsphere_credential: Some(creds["vsphere"]),
        aws_credential: Some(creds["aws"]),
        kubernetes_credential: Some(creds["kubernetes"]),
        login_credential: Some(creds["login"]),
        tls_client_credential: Some(creds["tls_client"]),
        secret_credential: Some(creds["apitoken"]),
        ..NodeSettings::default()
    };
    g.position = 5;
    let deep = tree.create_group(&g).await.expect("group");
    // Two siblings with the same name.
    for _ in 0..2 {
        tree.create_group(&NewGroup::new(ParentRef::Group(servers.id), "Twin"))
            .await
            .expect("twin");
    }
    let mut g = NewGroup::new(ParentRef::Probe(branch.id), "Branch group");
    g.settings = NodeSettings {
        interval_secs: Some(120),
        ..NodeSettings::default()
    };
    let bg = tree.create_group(&g).await.expect("group");

    // Devices.
    let mut nd = probeward_store::NewDevice::new(
        ParentRef::Group(servers.id),
        "core-sw1",
        "192.0.2.1".parse().expect("ip"),
    );
    nd.hostname = Some("core-sw1.example.org".into());
    nd.protocol = Some("snmp_v2c".into());
    // Not the default, so the round trip carries it.
    nd.windows_transport = probeward_model::WindowsTransport::Wmi;
    nd.template_id = Some("generic-switch".into());
    nd.template_version = Some("1.2".into());
    nd.settings = NodeSettings {
        interval_secs: Some(10),
        ..NodeSettings::default()
    };
    let core = tree.create_device(&nd).await.expect("device");
    let mut nd = probeward_store::NewDevice::new(
        ParentRef::Group(deep.id),
        "web-1",
        "192.0.2.10".parse().expect("ip"),
    );
    nd.position = 2;
    let web = tree.create_device(&nd).await.expect("device");
    let nd = probeward_store::NewDevice::new(
        ParentRef::Probe(local.id),
        "lonely",
        "2001:db8::1".parse().expect("ip"),
    );
    let lonely = tree.create_device(&nd).await.expect("device");
    let nd = probeward_store::NewDevice::new(
        ParentRef::Group(bg.id),
        "branch-fw",
        "198.51.100.1".parse().expect("ip"),
    );
    let fw = tree.create_device(&nd).await.expect("device");
    let nd = probeward_store::NewDevice::new(
        ParentRef::Probe(branch.id),
        "twin",
        "198.51.100.2".parse().expect("ip"),
    );
    let twin_a = tree.create_device(&nd).await.expect("device");
    let nd = probeward_store::NewDevice::new(
        ParentRef::Probe(branch.id),
        "twin",
        "198.51.100.3".parse().expect("ip"),
    );
    tree.create_device(&nd).await.expect("device");

    // Sensors of every kind.
    let mut sensors = Vec::new();
    let mut switch_ping = None;
    let mut host = 0;
    for k in app.state.catalog.kinds() {
        let params = params_for(&k.kind);
        if let Err(e) = app.state.catalog.validate_params(&k.kind, &params) {
            panic!("the test's parameters for {} are invalid: {e:?}", k.kind);
        }
        let device = match host % 3 {
            0 => core.id,
            1 => web.id,
            _ => lonely.id,
        };
        host += 1;
        let mut s = NewSensor::new(device, k.kind.clone(), format!("{} — sensor", k.kind));
        s.params = params;
        s.enabled = host % 5 != 0;
        s.position = host % 4;
        if host % 7 == 0 {
            s.template_id = Some("tpl".into());
            s.template_version = Some("3".into());
        }
        if host % 4 == 0 {
            s.discovery_key = Some(format!("key:{host}"));
        }
        if host % 2 == 0 {
            s.channel_limits.insert(
                ChannelKey::new("value"),
                Limits {
                    warn_max: Some(80.5),
                    error_max: Some(95.0),
                    ..Limits::default()
                },
            );
            s.channel_limits.insert(
                ChannelKey::new("rtt_ms"),
                Limits {
                    error_min: Some(0.0),
                    warn_min: Some(1.0),
                    ..Limits::default()
                },
            );
        }
        if host % 2 == 0 {
            s.channel_anomaly.insert(
                ChannelKey::new("in_bps"),
                AnomalySettings {
                    direction: AnomalyDirection::Below,
                    sensitivity: Sensitivity::High,
                    min_deviation: 2_500_000.5,
                    persist_n: 2,
                    persist_m: 6,
                },
            );
            s.channel_anomaly
                .insert(ChannelKey::new("out_bps"), AnomalySettings::default());
        }
        if host % 3 == 0 {
            s.settings = NodeSettings {
                failure_count: Some(5),
                notify: Some(vec![NotifyRule {
                    destination: d_dc,
                    on_warning: false,
                    schedule: Some(nights),
                }]),
                ..NodeSettings::default()
            };
        }
        let sensor = tree.create_sensor(&s).await.expect("sensor");
        if k.kind == "ping" {
            switch_ping = Some(sensor.id);
        }
        sensors.push((k.kind.clone(), sensor.id));
    }
    let mut s = NewSensor::new(fw.id, "ping", "Ping");
    s.params = params_for("ping");
    let fw_ping = tree.create_sensor(&s).await.expect("sensor");
    let mut s = NewSensor::new(twin_a.id, "ping", "Ping");
    s.params = json!({});
    tree.create_sensor(&s).await.expect("sensor");
    // Duplicate sensor names on one device.
    for _ in 0..2 {
        let mut s = NewSensor::new(fw.id, "tcp_port", "Dup");
        s.params = json!({"port": 443});
        tree.create_sensor(&s).await.expect("sensor");
    }
    let switch_ping = switch_ping.expect("a ping kind");

    // Master check, dependencies across branches and from a device, windows.
    let dev = tree.device(core.id).await.expect("device");
    tree.set_master_sensor(core.id, dev.version, Some(switch_ping))
        .await
        .expect("master");
    let web_sensor = sensors
        .iter()
        .find(|(k, _)| k == "snmp_cpu")
        .expect("kind")
        .1;
    tree.add_dependency(Dependent::Sensor(web_sensor), fw_ping.id)
        .await
        .expect("dep");
    tree.add_dependency(Dependent::Device(web.id), switch_ping)
        .await
        .expect("dep");
    tree.add_dependency(Dependent::Device(fw.id), switch_ping)
        .await
        .expect("dep");
    for (node, name) in [
        (NodeRef::Group(servers.id), "Patch window"),
        (NodeRef::Device(core.id), "Firmware"),
        (NodeRef::Probe(local.id), "Monthly: second Tuesday"),
        (NodeRef::Sensor(switch_ping), "Sensor window"),
    ] {
        let timing = match name {
            "Monthly: second Tuesday" => WindowTiming::Monthly {
                time_zone: "Europe/Sarajevo".into(),
                day: probeward_model::MonthDay::Weekday {
                    week: probeward_model::WeekOfMonth::Second,
                    weekday: Weekday::Tue,
                },
                start: LocalTime::new(2, 30).expect("t"),
                duration_minutes: 90,
            },
            _ => WindowTiming::Weekly {
                time_zone: "UTC".into(),
                days: vec![Weekday::Sat, Weekday::Sun],
                start: LocalTime::new(1, 0).expect("t"),
                duration_minutes: 120,
            },
        };
        store
            .maintenance_windows()
            .create(&NewMaintenanceWindow {
                id: MaintenanceWindowId::new(),
                name: name.into(),
                reason: "Planned: \"reason\" #1".into(),
                node,
                timing,
                stop_polling: name == "Firmware",
                created_by: None,
            })
            .await
            .expect("window");
    }
    // A one-off window and a pause are operational state; the export leaves them out.
    store
        .maintenance_windows()
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name: "One-off".into(),
            reason: "once".into(),
            node: NodeRef::Device(web.id),
            timing: WindowTiming::Once {
                start: now,
                end: now + chrono::TimeDelta::hours(1),
            },
            stop_polling: false,
            created_by: None,
        })
        .await
        .expect("window");
    let g = tree.group(deep.id).await.expect("g");
    let mut st = g.settings.clone();
    st.pause = Some(probeward_model::Pause {
        until: None,
        by: None,
        reason: Some("held".into()),
    });
    tree.set_settings(NodeRef::Group(deep.id), g.version, &st)
        .await
        .expect("pause");

    Rich {
        site_local: local.id,
        site_branch: branch.id,
        servers: servers.id,
        awkward: awkward.id,
        deep: deep.id,
        core: core.id,
        sensors,
    }
}

pub fn admin() -> Importer {
    Importer {
        user: None,
        admin: true,
    }
}

pub async fn export_all(app: &App, layout: Layout) -> FileSet {
    service::export_files(&app.state, Target::Tree, layout)
        .await
        .expect("export")
}

pub async fn plan_of(
    app: &App,
    files: &FileSet,
    options: &Options,
) -> probeward_server::configfiles::plan::Plan {
    match service::plan(&app.state, files, options, &admin())
        .await
        .expect("plan")
    {
        PlanResult::Plan(p) => *p,
        PlanResult::Invalid(p) => panic!("invalid files: {p:#?}"),
    }
}

pub async fn apply_of(app: &App, files: &FileSet, options: &Options, plan_id: &str) -> ApplyResult {
    let audit = probeward_server::configfiles::import::AuditContext {
        actor: probeward_store::Actor::System,
        ip: None,
        import_id: uuid::Uuid::now_v7(),
        via: "test".into(),
    };
    service::apply(&app.state, files, options, &admin(), audit, plan_id)
        .await
        .expect("apply")
}

/// Create in `app` the credentials that `files` name, as the importing installation's
/// administrator would, so that the import is not blocked on them.
pub async fn provide_credentials(app: &App, files: &FileSet) {
    let root = read_files(files, &InputLimits::default()).expect("readable");
    for c in &root.credentials {
        let d = &c.details;
        let text = |k: &str| d.get(k).and_then(Value::as_str).map(str::to_owned);
        let cred = match c.kind.as_str() {
            "snmp_v2c" => Credential::SnmpV2c {
                community: "x".into(),
            },
            "snmp_v3" => Credential::SnmpV3 {
                username: "x".into(),
                level: serde_json::from_value(d["level"].clone()).expect("level"),
                auth_protocol: d
                    .get("auth_protocol")
                    .and_then(|v| serde_json::from_value(v.clone()).ok()),
                auth_password: Some("x".into()),
                priv_protocol: d
                    .get("priv_protocol")
                    .and_then(|v| serde_json::from_value(v.clone()).ok()),
                priv_password: Some("x".into()),
            },
            "ssh_password" => Credential::SshPassword {
                username: "x".into(),
                password: "x".into(),
            },
            "ssh_key" => Credential::SshKey {
                username: "x".into(),
                private_key: "x".into(),
                passphrase: None,
            },
            "smtp" => Credential::Smtp {
                username: "x".into(),
                password: "x".into(),
            },
            "secret" => Credential::Secret { value: "x".into() },
            "aws" => Credential::Aws {
                access_key_id: "x".into(),
                secret_access_key: "x".into(),
                session_token: None,
            },
            "vsphere" => Credential::Vsphere {
                username: "x".into(),
                password: "x".into(),
            },
            "kubernetes" => Credential::Kubernetes {
                token: "x".into(),
                ca_certificate: None,
            },
            "login" => Credential::Login {
                username: "x".into(),
                password: "x".into(),
            },
            "tls_client" => Credential::TlsClient {
                certificate: "x".into(),
                private_key: "x".into(),
                ca_certificate: None,
            },
            _ => Credential::Windows {
                username: "x".into(),
                password: "x".into(),
                domain: text("domain"),
                realm: text("realm"),
                kdc: text("kdc"),
                auth: serde_json::from_value(d["auth"].clone()).expect("auth"),
                tls_accept_self_signed: d
                    .get("tls_accept_self_signed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
        };
        let meta = app
            .state
            .vault
            .create(&c.name, &cred, Utc::now())
            .await
            .expect("credential");
        // The administrator gives it the ranges the files list, as the documentation says.
        if let Some(r) = d.get("allowed_ranges").and_then(Value::as_array) {
            let ranges: Vec<probeward_store::ipnetwork::IpNetwork> =
                r.iter().filter_map(|x| x.as_str()?.parse().ok()).collect();
            app.state
                .vault
                .set_targets(meta.id, Some(&ranges))
                .await
                .expect("ranges");
        }
    }
}

#[tokio::test]
async fn the_rich_tree_exports_and_every_kind_is_covered() -> R {
    let app = App::new().await;
    let r = rich(&app).await;
    assert!(r.sensors.len() >= 30, "{}", r.sensors.len());
    let files = export_all(&app, Layout::Single).await;
    assert_eq!(files.len(), 1);
    let text = &files["probeward.yaml"];
    assert!(text.contains("Linux — ünïcödé"), "{text}");
    // The grouping threshold of a destination is part of the files, including 0.
    assert!(text.contains("group_above: 12"), "{text}");
    assert!(text.contains("group_above: 0"), "{text}");
    assert!(text.contains("kind: teams"), "{text}");
    assert!(text.contains("kind: slack"), "{text}");
    assert!(text.contains("group_above: 7"), "{text}");
    // Operational state is not configuration: a pause and a one-off window stay out.
    assert!(
        !text.contains("One-off") && !text.contains("held"),
        "{text}"
    );
    if std::env::var("PW_DUMP").is_ok() {
        println!("{text}");
    }
    Ok(())
}

#[tokio::test]
async fn channel_anomaly_is_exported_and_survives_an_import() -> R {
    use crate::config_roundtrip::show_diff;
    use probeward_server::configfiles::import::Options;
    use probeward_server::configfiles::service::ApplyResult;

    let a = App::new().await;
    rich(&a).await;
    let files = export_all(&a, Layout::Single).await;
    let text = &files["probeward.yaml"];
    assert!(text.contains("channel_anomaly:"), "{text}");
    assert!(text.contains("direction: below"), "{text}");
    assert!(text.contains("persist_m: 6"), "{text}");

    let b = App::new().await;
    provide_credentials(&b, &files).await;
    let opts = Options::default();
    let plan = plan_of(&b, &files, &opts).await;
    assert!(plan.applicable, "{:#?}", plan.blocked);
    match apply_of(&b, &files, &opts, &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("not applied: {other:#?}"),
    }
    let again = export_all(&b, Layout::Single).await;
    assert!(files == again, "{}", show_diff(&files, &again));

    let (from_a, from_b) = (anomaly_overrides(&a).await, anomaly_overrides(&b).await);
    assert!(!from_a.is_empty());
    assert_eq!(from_a.len(), from_b.len());
    assert!(from_a.iter().zip(&from_b).all(|(x, y)| x.1 == y.1));
    Ok(())
}

async fn anomaly_overrides(
    app: &App,
) -> Vec<(
    String,
    std::collections::BTreeMap<ChannelKey, AnomalySettings>,
)> {
    let t = app.state.store.tree().load().await.expect("tree");
    let mut v: Vec<_> = t
        .sensors
        .iter()
        .filter(|s| !s.channel_anomaly.is_empty())
        .map(|s| (s.name.clone(), s.channel_anomaly.clone()))
        .collect();
    v.sort_by(|x, y| x.0.cmp(&y.0));
    v
}
