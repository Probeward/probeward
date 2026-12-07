mod common;

use probeward_sensors::templates::Templates;
use probeward_sensors::{CredentialRequirement as Cred, Registry};
use serde_json::json;

#[test]
fn every_kind_with_its_credential_requirement() {
    let r = Registry::new();
    let mut kinds = r.kinds();
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [
            "aws_cloudwatch",
            "business_process",
            "combined",
            "dhcp",
            "dns",
            "docker_container",
            "ftp",
            "http_content",
            "http_page_load",
            "http_push",
            "http_status",
            "http_transaction",
            "imap",
            "k8s_cluster",
            "k8s_cronjob",
            "k8s_node",
            "k8s_pod",
            "k8s_pvc",
            "k8s_workload",
            "ldap",
            "mail_roundtrip",
            "modbus",
            "mqtt_broker",
            "mqtt_topic",
            "mssql_query",
            "mysql_query",
            "nagios_plugin",
            "netflow",
            "ntp",
            "opcua",
            "ping",
            "pop3",
            "postgres_query",
            "prometheus",
            "proxmox_backup",
            "proxmox_cluster",
            "proxmox_guest",
            "proxmox_node",
            "proxmox_storage",
            "qos",
            "radius",
            "redfish",
            "rest_json",
            "script",
            "sflow",
            "sftp",
            "sip",
            "smtp",
            "snmp_cisco_qos",
            "snmp_cpu",
            "snmp_custom_oid",
            "snmp_custom_table",
            "snmp_disk",
            "snmp_environment",
            "snmp_hardware",
            "snmp_interface",
            "snmp_memory",
            "snmp_printer",
            "snmp_trap",
            "snmp_ups",
            "snmp_uptime",
            "ssh_disk",
            "ssh_inodes",
            "ssh_load",
            "ssh_memory",
            "ssh_process",
            "ssh_script",
            "ssh_systemd",
            "syslog",
            "tcp_port",
            "tcp_port_range",
            "tls_cert",
            "traceroute",
            "veeam_job",
            "vmware_datastore",
            "vmware_host",
            "vmware_vm",
            "win_ad_replication",
            "win_cpu",
            "win_disk",
            "win_disk_io",
            "win_eventlog",
            "win_file",
            "win_hyperv_host",
            "win_hyperv_storage",
            "win_hyperv_vm",
            "win_iis",
            "win_memory",
            "win_net",
            "win_perf",
            "win_process",
            "win_service",
            "win_services",
            "win_sqlserver",
            "win_update_age",
            "win_uptime",
            "win_wql"
        ]
    );
    for k in [
        "ping",
        "tcp_port",
        "http_status",
        "tls_cert",
        "dns",
        "http_push",
        "combined",
        "business_process",
        "ntp",
        "dhcp",
        "sip",
        "traceroute",
        "tcp_port_range",
        "qos",
        "modbus",
        "opcua",
        "netflow",
        "sflow",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::None), "{k}");
    }
    assert_eq!(r.required_credential("radius"), Some(Cred::Radius));
    assert_eq!(r.required_credential("aws_cloudwatch"), Some(Cred::Aws));
    for k in [
        "snmp_interface",
        "snmp_cpu",
        "snmp_memory",
        "snmp_uptime",
        "snmp_disk",
        "snmp_custom_oid",
        "snmp_custom_table",
        "snmp_ups",
        "snmp_hardware",
        "snmp_cisco_qos",
        "snmp_printer",
        "snmp_environment",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::Snmp), "{k}");
    }
    for k in [
        "ssh_disk",
        "ssh_load",
        "ssh_memory",
        "ssh_inodes",
        "ssh_systemd",
        "ssh_process",
        "ssh_script",
        "sftp",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::Ssh), "{k}");
    }
    assert_eq!(
        r.required_credential("docker_container"),
        Some(Cred::OptionalTlsClient)
    );
    for k in [
        "win_ad_replication",
        "win_cpu",
        "win_disk",
        "win_disk_io",
        "win_eventlog",
        "win_file",
        "win_hyperv_host",
        "win_hyperv_storage",
        "win_hyperv_vm",
        "win_iis",
        "win_memory",
        "win_net",
        "win_perf",
        "win_process",
        "win_service",
        "win_services",
        "win_sqlserver",
        "win_update_age",
        "win_uptime",
        "win_wql",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::Windows), "{k}");
    }
    for k in [
        "k8s_cluster",
        "k8s_node",
        "k8s_workload",
        "k8s_pod",
        "k8s_pvc",
        "k8s_cronjob",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::Kubernetes), "{k}");
    }
    for k in ["vmware_host", "vmware_vm", "vmware_datastore"] {
        assert_eq!(r.required_credential(k), Some(Cred::Vsphere), "{k}");
    }
    for k in [
        "proxmox_node",
        "proxmox_guest",
        "proxmox_storage",
        "proxmox_backup",
        "proxmox_cluster",
        "redfish",
        "postgres_query",
        "mysql_query",
        "mssql_query",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::Secret), "{k}");
    }
    for k in [
        "http_content",
        "prometheus",
        "rest_json",
        "script",
        "nagios_plugin",
        "ldap",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::OptionalSecret), "{k}");
    }
    assert_eq!(
        r.required_credential("http_page_load"),
        Some(Cred::OptionalSecret)
    );
    for k in [
        "smtp",
        "imap",
        "pop3",
        "ftp",
        "http_transaction",
        "mqtt_broker",
        "mqtt_topic",
    ] {
        assert_eq!(r.required_credential(k), Some(Cred::OptionalLogin), "{k}");
    }
    assert_eq!(r.required_credential("snmp_trap"), Some(Cred::OptionalSnmp));
    assert_eq!(r.required_credential("syslog"), Some(Cred::None));
    assert_eq!(r.required_credential("mail_roundtrip"), Some(Cred::Login));
    assert_eq!(r.required_credential("veeam_job"), Some(Cred::Login));
    assert_eq!(r.required_credential("nope"), None);
}

#[test]
fn defaults_apply_when_parameters_are_omitted() {
    let r = Registry::new();
    for (kind, params) in [
        ("ping", json!({})),
        ("ping", json!(null)),
        ("tcp_port", json!({"port": 22})),
        ("http_status", json!({})),
        ("http_push", json!({})),
        (
            "http_push",
            json!({"grace_secs": 300, "stale_is_failure": true}),
        ),
        ("tls_cert", json!({})),
        ("ntp", json!({})),
        ("traceroute", json!({})),
        (
            "traceroute",
            json!({"method": "udp", "max_hops": 64, "hop_timeout_ms": 5000, "max_silent_hops": 30, "udp_port": 33434, "expected_hop": "2001:db8::1"}),
        ),
        ("tcp_port_range", json!({"ports": "22"})),
        (
            "tcp_port_range",
            json!({"ports": "1-1024", "expected_open": "22,80-81", "expected_closed": "23", "others_closed": true, "concurrency": 100, "connect_timeout_ms": 50}),
        ),
        ("qos", json!({})),
        ("netflow", json!({})),
        (
            "netflow",
            json!({"window_secs": 900, "interface": 3, "direction": "out", "extra_sources": ["192.0.2.9"], "sampling_rate": 100, "top_n": 10}),
        ),
        ("sflow", json!({})),
        (
            "qos",
            json!({"port": 862, "count": 500, "interval_ms": 1, "packet_size": 1400, "reply_wait_ms": 10000, "one_way": true}),
        ),
        ("dhcp", json!({})),
        (
            "dhcp",
            json!({"vendor_class": "probeward-test", "expected_server": "192.0.2.1", "interface": "eth0"}),
        ),
        ("modbus", json!({"reads": [{"key": "a", "address": 0}]})),
        (
            "modbus",
            json!({"port": 5020, "unit_id": 3, "reads": [{"key": "t", "table": "input", "address": 5, "data_type": "f32", "word_order": "little", "scale": 0.1, "offset": -1.0, "name": "T", "unit": "degC"}]}),
        ),
        ("mqtt_broker", json!({})),
        (
            "mqtt_broker",
            json!({"security": "tls", "authenticate": true, "round_trip": true, "round_trip_topic": "a/b", "wait_ms": 1000}),
        ),
        ("mqtt_topic", json!({"topic": "a/b"})),
        (
            "mqtt_topic",
            json!({"topic": "a/+/c", "value_path": "x.y[0]", "age_path": "/ts", "skip_retained": true, "scale": 0.5, "value_name": "V", "value_unit": "W"}),
        ),
        ("opcua", json!({})),
        (
            "opcua",
            json!({"port": 50000, "server_name": "plc", "nodes": [{"key": "a", "node_id": "ns=3;s=A", "scale": 2.0, "value_map": [{"from": "Run", "to": 1}]}]}),
        ),
        ("sip", json!({})),
        (
            "sip",
            json!({"transport": "tls", "expected_status": ["2xx", "486"]}),
        ),
        ("radius", json!({})),
        ("radius", json!({"method": "chap", "expected": "reject"})),
        ("ldap", json!({"base": "dc=example,dc=org"})),
        (
            "ldap",
            json!({"base": "", "scope": "base", "security": "starttls", "filter": "(objectClass=*)"}),
        ),
        (
            "ldap",
            json!({"base": "dc=example,dc=org", "attribute": "mail", "expected_value": "a@example.org"}),
        ),
        ("http_page_load", json!({})),
        (
            "http_page_load",
            json!({"path": "/shop/", "max_assets": 20, "max_concurrency": 4, "include_external": true}),
        ),
        ("k8s_cluster", json!({})),
        ("k8s_node", json!({"node": "k8s-w1"})),
        (
            "k8s_workload",
            json!({"namespace": "pwlab", "kind": "statefulset", "name": "db"}),
        ),
        (
            "k8s_cluster",
            json!({"namespace": "pwlab", "port": 443, "verify_tls": false}),
        ),
        (
            "k8s_pod",
            json!({"namespace": "pwlab", "selector": "app=web"}),
        ),
        (
            "k8s_pvc",
            json!({"namespace": "pwlab", "claim": "data-db-0"}),
        ),
        (
            "k8s_cronjob",
            json!({"namespace": "pwlab", "cronjob": "backup"}),
        ),
        ("http_transaction", json!({"steps": [{"path": "/"}]})),
        (
            "http_transaction",
            json!({"scheme": "http", "steps": [
                {"path": "/login"},
                {"submit_form": {"fields": [{"name": "user", "value": "{{username}}"}]}}]}),
        ),
        ("snmp_cpu", json!({})),
        ("snmp_memory", json!({})),
        ("snmp_uptime", json!({})),
        ("snmp_interface", json!({"if_index": 2, "if_name": "eth0"})),
        ("ssh_disk", json!({})),
        ("ssh_load", json!({})),
        (
            "ssh_script",
            json!({"command": "/opt/probe", "output": "native_json", "trust_on_first_use": true}),
        ),
        (
            "ssh_script",
            json!({"command": "/opt/probe", "args": ["-n", "{address}"], "output": "incumbent_xml",
                   "port": 2222, "host_key": "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"}),
        ),
        ("docker_container", json!({"container": "web"})),
        (
            "docker_container",
            json!({"container": "web", "port": 2376, "verify_tls": false, "stats": false}),
        ),
        ("postgres_query", json!({"query": "SELECT 1"})),
        (
            "mysql_query",
            json!({"query": "SELECT COUNT(*) FROM t", "tls": "optional", "expected": 0}),
        ),
        (
            "mssql_query",
            json!({"query": "SELECT 1", "auth": "windows", "database": "master"}),
        ),
        ("win_cpu", json!({})),
        ("win_memory", json!({})),
        ("win_disk", json!({"volume": "C:"})),
        ("win_disk_io", json!({"disk": "C:"})),
        (
            "win_disk_io",
            json!({"disk": "0 C:", "class": "physical", "https": true}),
        ),
        (
            "win_net",
            json!({"adapter": "Intel(R) PRO/1000 MT Network Connection"}),
        ),
        ("win_service", json!({"name": "WinRM"})),
        ("win_services", json!({})),
        ("win_eventlog", json!({})),
        ("win_uptime", json!({})),
        ("win_update_age", json!({})),
        (
            "win_perf",
            json!({"class": "Win32_PerfFormattedData_PerfOS_Memory", "counters": [{"key": "a", "property": "AvailableMBytes"}]}),
        ),
        (
            "win_wql",
            json!({"query": "SELECT Size FROM Win32_LogicalDisk", "channels": [{"key": "s", "property": "Size"}]}),
        ),
        (
            "win_process",
            json!({"match_by": "name", "pattern": "sqlservr.exe"}),
        ),
        (
            "win_file",
            json!({"item": "folder", "path": "D:\\Backups", "filter": "*.bak"}),
        ),
        ("smtp", json!({})),
        (
            "smtp",
            json!({"security": "starttls", "port": 587, "authenticate": true}),
        ),
        (
            "imap",
            json!({"security": "tls", "authenticate": true, "mailbox": "INBOX"}),
        ),
        (
            "pop3",
            json!({"security": "tls", "authenticate": true, "count_messages": true}),
        ),
        ("mail_roundtrip", json!({"address": "monitor@example.org"})),
        (
            "ftp",
            json!({"security": "starttls", "item": "folder", "path": "files"}),
        ),
        ("ftp", json!({"anonymous": true})),
        ("sftp", json!({"item": "file", "path": "files/nightly.bak"})),
        ("win_hyperv_host", json!({})),
        ("win_hyperv_vm", json!({"vm": "web1"})),
        (
            "win_hyperv_vm",
            json!({"vm": "web1", "expect_running": false, "expect_heartbeat": false}),
        ),
        ("win_hyperv_storage", json!({})),
        ("win_hyperv_storage", json!({"vm": "web1"})),
        ("win_iis", json!({})),
        (
            "win_iis",
            json!({"site": "Default Web Site", "app_pool": "DefaultAppPool"}),
        ),
        ("win_sqlserver", json!({})),
        ("win_sqlserver", json!({"databases": ["master", "Sales"]})),
        ("win_ad_replication", json!({})),
        (
            "win_ad_replication",
            json!({"partner": "DC2", "naming_context": "DC=corp,DC=example"}),
        ),
    ] {
        r.validate(kind, &params)
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
    }
}

#[test]
fn rejections_name_the_offending_field() {
    let r = Registry::new();
    let cases = [
        ("ntp", json!({"port": 0}), "port"),
        ("traceroute", json!({"max_hops": 0}), "max_hops"),
        ("traceroute", json!({"max_hops": 65}), "max_hops"),
        (
            "traceroute",
            json!({"hop_timeout_ms": 10}),
            "hop_timeout_ms",
        ),
        (
            "traceroute",
            json!({"max_silent_hops": 0}),
            "max_silent_hops",
        ),
        ("traceroute", json!({"udp_port": 0}), "udp_port"),
        (
            "traceroute",
            json!({"expected_hop": "router1"}),
            "expected_hop",
        ),
        ("traceroute", json!({"method": "tcp"}), "method"),
        ("tcp_port_range", json!({}), "ports"),
        ("tcp_port_range", json!({"ports": ""}), "ports"),
        ("tcp_port_range", json!({"ports": "1-2000"}), "ports"),
        ("tcp_port_range", json!({"ports": "80,0"}), "ports"),
        (
            "tcp_port_range",
            json!({"ports": "20-25", "expected_open": "80"}),
            "expected_open",
        ),
        (
            "tcp_port_range",
            json!({"ports": "20-25", "expected_closed": "26"}),
            "expected_closed",
        ),
        (
            "tcp_port_range",
            json!({"ports": "20-25", "expected_open": "22", "expected_closed": "22-23"}),
            "expected_closed",
        ),
        (
            "tcp_port_range",
            json!({"ports": "22", "concurrency": 0}),
            "concurrency",
        ),
        (
            "tcp_port_range",
            json!({"ports": "22", "concurrency": 101}),
            "concurrency",
        ),
        (
            "tcp_port_range",
            json!({"ports": "22", "connect_timeout_ms": 49}),
            "connect_timeout_ms",
        ),
        ("qos", json!({"port": 0}), "port"),
        ("qos", json!({"count": 1}), "count"),
        ("qos", json!({"count": 501}), "count"),
        ("qos", json!({"interval_ms": 0}), "interval_ms"),
        ("qos", json!({"packet_size": 47}), "packet_size"),
        ("qos", json!({"packet_size": 1401}), "packet_size"),
        ("qos", json!({"reply_wait_ms": 49}), "reply_wait_ms"),
        ("modbus", json!({"reads": []}), "reads"),
        ("mqtt_topic", json!({"topic": "a/#/b"}), "topic"),
        ("mqtt_broker", json!({"authenticate": true}), "authenticate"),
        (
            "opcua",
            json!({"nodes": [{"key": "a", "node_id": "bad"}]}),
            "nodes",
        ),
        ("dhcp", json!({"wait_ms": 10}), "wait_ms"),
        ("dhcp", json!({"vendor_class": ""}), "vendor_class"),
        ("dhcp", json!({"interface": "a/b"}), "interface"),
        (
            "dhcp",
            json!({"expected_server": "not an address"}),
            "expected_server",
        ),
        (
            "sip",
            json!({"expected_status": ["700"]}),
            "expected_status",
        ),
        ("sip", json!({"domain": "a b"}), "domain"),
        ("sip", json!({"transport": "sctp"}), "transport"),
        ("radius", json!({"method": "mschap"}), "method"),
        ("radius", json!({"expected": "maybe"}), "expected"),
        ("radius", json!({"nas_identifier": ""}), "nas_identifier"),
        ("ldap", json!({}), "base"),
        ("ldap", json!({"base": ""}), "base"),
        ("ldap", json!({"base": "dc=x", "filter": "uid=a"}), "filter"),
        (
            "ldap",
            json!({"base": "dc=x", "filter": "(uid=a"}),
            "filter",
        ),
        (
            "ldap",
            json!({"base": "dc=x", "size_limit": 0}),
            "size_limit",
        ),
        (
            "ldap",
            json!({"base": "dc=x", "attribute": "mail"}),
            "expected_value",
        ),
        (
            "ldap",
            json!({"base": "dc=x", "expected_value": "a"}),
            "attribute",
        ),
        (
            "ldap",
            json!({"base": "dc=x", "tls_fingerprint": "abc"}),
            "tls_fingerprint",
        ),
        (
            "ldap",
            json!({"base": "dc=x", "security": "ssl"}),
            "security",
        ),
        ("ping", json!({"count": 0}), "count"),
        ("ping", json!({"count": 500}), "count"),
        ("ping", json!({"cnt": 3}), "cnt"),
        ("ping", json!({"count": "four"}), "count"),
        ("tcp_port", json!({}), "port"),
        ("tcp_port", json!({"port": 0}), "port"),
        ("tcp_port", json!({"port": 70000}), "port"),
        (
            "tcp_port",
            json!({"port": 22, "expect_banner": ""}),
            "expect_banner",
        ),
        ("http_status", json!({"path": "no-slash"}), "path"),
        (
            "http_status",
            json!({"expected_status": ["2xx", "bogus"]}),
            "expected_status",
        ),
        (
            "http_status",
            json!({"expected_status": []}),
            "expected_status",
        ),
        ("http_status", json!({"max_redirects": 99}), "max_redirects"),
        ("http_status", json!({"scheme": "ftp"}), "scheme"),
        (
            "tls_cert",
            json!({"server_name": "has space"}),
            "server_name",
        ),
        ("snmp_interface", json!({"if_name": "eth0"}), "if_index"),
        (
            "snmp_interface",
            json!({"if_index": 0, "if_name": "eth0"}),
            "if_index",
        ),
        (
            "snmp_interface",
            json!({"if_index": 1, "if_name": " "}),
            "if_name",
        ),
        ("snmp_cpu", json!({"port": 0}), "port"),
        ("ssh_disk", json!({"mount": "var"}), "mount"),
        ("http_push", json!({"grace_secs": 90000}), "grace_secs"),
        ("http_push", json!({"interval_secs": 5}), "interval_secs"),
        ("ssh_load", json!("not an object"), ""),
        ("win_cpu", json!({"port": 0}), "port"),
        ("win_disk", json!({}), "volume"),
        ("win_disk", json!({"volume": "C"}), "volume"),
        ("win_disk_io", json!({}), "disk"),
        ("win_disk_io", json!({"disk": " "}), "disk"),
        ("win_disk_io", json!({"disk": "C:\n"}), "disk"),
        (
            "win_disk_io",
            json!({"disk": "C:", "class": "optical"}),
            "class",
        ),
        ("win_disk_io", json!({"disk": "C:", "port": 0}), "port"),
        (
            "win_disk_io",
            json!({"disk": "C:", "volume": "C:"}),
            "volume",
        ),
        ("win_net", json!({}), "adapter"),
        ("win_net", json!({"adapter": ""}), "adapter"),
        ("win_net", json!({"adapter": "eth\u{0}0"}), "adapter"),
        ("win_net", json!({"adapter": "x".repeat(257)}), "adapter"),
        ("win_net", json!({"adapter": "Ethernet", "port": 0}), "port"),
        ("win_hyperv_host", json!({"port": 0}), "port"),
        ("win_hyperv_vm", json!({}), "vm"),
        ("win_hyperv_vm", json!({"vm": " "}), "vm"),
        ("win_hyperv_vm", json!({"vm": "a\nb"}), "vm"),
        ("win_hyperv_storage", json!({"vm": ""}), "vm"),
        ("win_hyperv_storage", json!({"vm": "x".repeat(257)}), "vm"),
        ("win_iis", json!({"site": ""}), "site"),
        ("win_iis", json!({"site": "a\nb"}), "site"),
        ("win_iis", json!({"app_pool": " "}), "app_pool"),
        ("win_iis", json!({"port": 0}), "port"),
        ("win_sqlserver", json!({"databases": [""]}), "databases"),
        (
            "win_sqlserver",
            json!({"databases": ["a\u{0}b"]}),
            "databases",
        ),
        (
            "win_sqlserver",
            json!({"databases": vec!["db"; 101]}),
            "databases",
        ),
        ("win_sqlserver", json!({"instance": "SQL2"}), "instance"),
        ("win_ad_replication", json!({"partner": ""}), "partner"),
        (
            "win_ad_replication",
            json!({"naming_context": "x".repeat(257)}),
            "naming_context",
        ),
        ("win_service", json!({"name": ""}), "name"),
        ("win_service", json!({"name": "a\nb"}), "name"),
        ("win_eventlog", json!({"log": " "}), "log"),
        ("win_eventlog", json!({"levels": ["fatal"]}), "levels[0]"),
        ("win_eventlog", json!({"source": ""}), "source"),
        (
            "win_perf",
            json!({"class": "Win32_Process", "counters": [{"key": "a", "property": "B"}]}),
            "class",
        ),
        (
            "win_perf",
            json!({"class": "Win32_PerfRawData_X"}),
            "counters",
        ),
        (
            "win_wql",
            json!({"query": "DELETE FROM Win32_Share", "channels": [{"key": "a", "property": "B"}]}),
            "query",
        ),
        (
            "win_wql",
            json!({"query": "SELECT B FROM Win32_Share"}),
            "channels",
        ),
        ("win_process", json!({"pattern": "x"}), "match_by"),
        (
            "win_process",
            json!({"match_by": "name", "pattern": ""}),
            "pattern",
        ),
        (
            "win_process",
            json!({"match_by": "name", "pattern": "a*.exe"}),
            "pattern",
        ),
        (
            "win_process",
            json!({"match_by": "command", "pattern": "("}),
            "pattern",
        ),
        ("win_file", json!({"item": "file"}), "path"),
        ("postgres_query", json!({}), "query"),
        ("postgres_query", json!({"query": ""}), "query"),
        ("postgres_query", json!({"query": "DELETE FROM t"}), "query"),
        (
            "postgres_query",
            json!({"query": "SELECT 1; SELECT 2"}),
            "query",
        ),
        (
            "postgres_query",
            json!({"query": "SELECT 1", "port": 0}),
            "port",
        ),
        (
            "postgres_query",
            json!({"query": "SELECT 1", "max_rows": 0}),
            "max_rows",
        ),
        (
            "postgres_query",
            json!({"query": "SELECT 1", "expected": [1]}),
            "expected",
        ),
        (
            "postgres_query",
            json!({"query": "SELECT 1", "tls_fingerprint": "abc"}),
            "tls_fingerprint",
        ),
        (
            "postgres_query",
            json!({"query": "SELECT 1", "tls": "maybe"}),
            "tls",
        ),
        (
            "mysql_query",
            json!({"query": "SHOW STATUS", "sort": 1}),
            "sort",
        ),
        (
            "mysql_query",
            json!({"query": "SELECT 1 INTO OUTFILE '/x'"}),
            "query",
        ),
        (
            "mssql_query",
            json!({"query": "SELECT 1 DELETE FROM t"}),
            "query",
        ),
        (
            "mssql_query",
            json!({"query": "SELECT 1", "auth": "kerberos"}),
            "auth",
        ),
        ("mssql_query", json!({"query": "EXEC sp_who"}), "query"),
        (
            "win_file",
            json!({"item": "file", "path": "C:\\a\\..\\b"}),
            "path",
        ),
        (
            "win_file",
            json!({"item": "file", "path": "C:\\a.txt", "filter": "*.txt"}),
            "filter",
        ),
        (
            "win_file",
            json!({"item": "folder", "path": "C:\\a", "filter": "..\\*"}),
            "filter",
        ),
    ];
    for (kind, params, field) in cases {
        let err = r
            .validate(kind, &params)
            .expect_err(&format!("{kind} {params} should be rejected"));
        assert_eq!(err.kind, kind);
        if !field.is_empty() {
            assert_eq!(err.field.as_deref(), Some(field), "{kind} {params}: {err}");
            assert!(err.to_string().contains(field), "{err}");
        }
    }
    let err = r
        .validate("nonesuch", &json!({}))
        .expect_err("unknown kind");
    assert!(err.to_string().contains("nonesuch"));
    assert!(r.build("nonesuch", &json!({})).is_err());
}

#[test]
fn every_kind_publishes_a_json_schema_for_forms() {
    let r = Registry::new();
    for kind in r.kinds() {
        let schema = r.params_schema(kind).expect("schema");
        assert_eq!(schema["type"], "object", "{kind}");
        assert!(schema["properties"].is_object(), "{kind}: {schema}");
        // Every field carries a description the form can show.
        for (name, prop) in schema["properties"].as_object().expect("properties") {
            assert!(
                prop.get("description").is_some(),
                "{kind}.{name} has no description"
            );
        }
    }
    let ping = r.params_schema("ping").expect("schema");
    assert_eq!(ping["properties"]["count"]["default"], 4);
    let tcp = r.params_schema("tcp_port").expect("schema");
    assert_eq!(tcp["required"], json!(["port"]));
    assert!(r.params_schema("nope").is_none());
}

#[test]
fn identity_keys_are_stable_and_discriminating() {
    let r = Registry::new();
    let key = |k: &str, p: serde_json::Value| r.identity_key(k, &p).expect("key");
    assert_eq!(key("ping", json!({})), key("ping", json!({"count": 9})));
    assert_ne!(
        key("tcp_port", json!({"port": 22})),
        key("tcp_port", json!({"port": 25}))
    );
    // An interface keeps its identity when the device renumbers it.
    assert_eq!(
        key("snmp_interface", json!({"if_index": 2, "if_name": "eth0"})),
        key("snmp_interface", json!({"if_index": 7, "if_name": "eth0"}))
    );
    assert_ne!(
        key("ssh_disk", json!({"mount": "/"})),
        key("ssh_disk", json!({"mount": "/var"}))
    );
    assert_eq!(
        key("ssh_disk", json!({})),
        key("ssh_disk", json!({"mount": "/"}))
    );
    assert_eq!(
        key("http_status", json!({})),
        key(
            "http_status",
            json!({"scheme": "http", "port": 80, "path": "/"})
        )
    );
    assert_ne!(
        key("http_status", json!({})),
        key("http_status", json!({"scheme": "https"}))
    );
    // Drive letters and service names are case-insensitive on Windows.
    assert_eq!(
        key("win_disk", json!({"volume": "c:"})),
        key("win_disk", json!({"volume": "C:", "port": 5986}))
    );
    assert_ne!(
        key("win_disk", json!({"volume": "C:"})),
        key("win_disk", json!({"volume": "D:"}))
    );
    // A disk is told apart by its class, and a volume by its letter however it is written.
    assert_eq!(
        key("win_disk_io", json!({"disk": "c:"})),
        key(
            "win_disk_io",
            json!({"disk": r"C:\", "class": "logical", "port": 5986})
        )
    );
    assert_ne!(
        key("win_disk_io", json!({"disk": "C:"})),
        key("win_disk_io", json!({"disk": "D:"}))
    );
    assert_ne!(
        key("win_disk_io", json!({"disk": "0 C:"})),
        key("win_disk_io", json!({"disk": "0 C:", "class": "physical"}))
    );
    assert_eq!(
        key("win_hyperv_vm", json!({"vm": "Web1"})),
        key(
            "win_hyperv_vm",
            json!({"vm": " web1 ", "expect_running": false})
        )
    );
    assert_ne!(
        key("win_hyperv_vm", json!({"vm": "web1"})),
        key("win_hyperv_vm", json!({"vm": "web2"}))
    );
    assert_ne!(
        key("win_hyperv_storage", json!({})),
        key("win_hyperv_storage", json!({"vm": "web1"}))
    );
    // The IIS sensor reads every site unless told otherwise, whichever way that is said.
    assert_eq!(
        key("win_iis", json!({})),
        key("win_iis", json!({"site": "_total", "port": 5986}))
    );
    assert_ne!(
        key("win_iis", json!({})),
        key("win_iis", json!({"site": "Intranet"}))
    );
    assert_eq!(
        key("win_sqlserver", json!({"databases": ["B", "a", "A"]})),
        key("win_sqlserver", json!({"databases": ["a", "b"]}))
    );
    assert_ne!(
        key("win_ad_replication", json!({})),
        key("win_ad_replication", json!({"partner": "DC2"}))
    );
    assert_eq!(
        key("win_ad_replication", json!({"partner": "dc2"})),
        key("win_ad_replication", json!({"partner": " DC2 "}))
    );
    // An adapter is the same sensor under either spelling of its name.
    assert_eq!(
        key(
            "win_net",
            json!({"adapter": "Intel(R) PRO/1000 MT Network Connection"})
        ),
        key(
            "win_net",
            json!({"adapter": "intel[r] pro_1000 mt network connection", "https": true})
        )
    );
    assert_ne!(
        key("win_net", json!({"adapter": "Intel[R] PRO_1000"})),
        key("win_net", json!({"adapter": "Intel[R] PRO_1000 _2"}))
    );
    // Paths, file names and image names are case-insensitive, and a trailing separator or a
    // forward slash is the same folder.
    assert_eq!(
        key(
            "win_file",
            json!({"item": "folder", "path": "d:\\Backups\\"})
        ),
        key(
            "win_file",
            json!({"item": "folder", "path": "D:/backups", "port": 5986})
        )
    );
    assert_ne!(
        key("win_file", json!({"item": "folder", "path": "D:\\Backups"})),
        key("win_file", json!({"item": "file", "path": "D:\\Backups"}))
    );
    assert_ne!(
        key("win_file", json!({"item": "folder", "path": "D:\\Backups"})),
        key(
            "win_file",
            json!({"item": "folder", "path": "D:\\Backups", "filter": "*.bak"})
        )
    );
    assert_eq!(
        key(
            "win_process",
            json!({"match_by": "name", "pattern": "LSASS.exe"})
        ),
        key(
            "win_process",
            json!({"match_by": "name", "pattern": "lsass.exe"})
        )
    );
    assert_ne!(
        key(
            "win_process",
            json!({"match_by": "name", "pattern": "a.exe"})
        ),
        key(
            "win_process",
            json!({"match_by": "name_pattern", "pattern": "a.exe"})
        )
    );
    assert_eq!(
        key("win_service", json!({"name": "winrm"})),
        key("win_service", json!({"name": "WinRM"}))
    );
    assert_ne!(
        key("win_eventlog", json!({})),
        key("win_eventlog", json!({"log": "Application"}))
    );
    assert_eq!(
        key("win_eventlog", json!({"levels": ["warning", "error"]})),
        key("win_eventlog", json!({"levels": ["error", "warning"]}))
    );
}

#[test]
fn templates_describe_exactly_the_registered_kinds_and_their_channels() {
    let r = Registry::new();
    let t = Templates::load_embedded().expect("templates");
    for kind in r.kinds() {
        let st = t.sensor_for_kind(kind).expect("sensor template");
        assert!(
            st.version >= 1 && st.suggested_interval_secs >= 10,
            "{kind}"
        );
        assert!(!st.failure.is_empty());
    }
    assert_eq!(t.sensor_templates().len(), r.kinds().len());
}

fn declared(kind: &str, params: serde_json::Value) -> Vec<(String, String, String)> {
    Registry::new()
        .declared_channels(kind, &params)
        .into_iter()
        .map(|d| (d.key.to_string(), d.name, d.unit))
        .collect()
}

fn triple(key: &str, name: &str, unit: &str) -> (String, String, String) {
    (key.to_owned(), name.to_owned(), unit.to_owned())
}

#[test]
fn parameters_declare_names_and_units_for_the_channels_they_define() {
    let prom = json!({"select": [
        {"key": "free", "metric": "node_filesystem_avail_bytes", "name": "Free space", "unit": "bytes"},
        {"key": "load", "metric": "node_load1"},
        {"key": "rx", "metric": "net_rx_bytes_total", "rate": true},
    ]});
    assert_eq!(
        declared("prometheus", prom),
        [
            triple("free", "Free space", "B"),
            triple("load", "load", ""),
            triple("rx", "rx", "B/s"),
        ]
    );
    let rest = json!({"path": "/status", "channels": [
        {"key": "temp", "path": "/t", "name": "Inlet temperature", "unit": "celsius"},
        {"key": "up", "path": "/u"},
    ]});
    assert_eq!(
        declared("rest_json", rest),
        [
            triple("temp", "Inlet temperature", "°C"),
            triple("up", "up", "")
        ]
    );
    assert_eq!(
        declared(
            "snmp_custom_oid",
            json!({"oid": "1.3.6.1.4.1.9999.1.0", "unit": "V", "name": "Supply voltage"})
        ),
        [triple("value", "Supply voltage", "V")]
    );
    assert!(declared("snmp_custom_oid", json!({"oid": "1.3.6.1.4.1.9999.1.0"})).is_empty());
    assert_eq!(
        declared(
            "snmp_custom_table",
            json!({"row_index": "3", "columns": [
                {"key": "octets", "oid": "1.3.6.1.2.1.2.2.1.10", "name": "Received", "unit": "B"},
                {"key": "errors", "oid": "1.3.6.1.2.1.2.2.1.14"}]})
        ),
        [
            triple("octets", "Received", "B"),
            triple("errors", "errors", "")
        ]
    );
    // Parameters that do not validate, unknown kinds and kinds with fixed channels declare nothing.
    assert!(declared("prometheus", json!({"select": []})).is_empty());
    // The labels of a state channel come from its value map.
    let labels = |kind: &str, params: serde_json::Value| -> Vec<(i64, String)> {
        Registry::new()
            .declared_channels(kind, &params)
            .into_iter()
            .flat_map(|d| d.labels)
            .map(|l| (l.value, l.label))
            .collect()
    };
    assert_eq!(
        labels(
            "rest_json",
            json!({"path": "/s", "channels": [{"key": "svc", "path": "/svc", "value_map": [
                {"from": "running", "to": 1}, {"from": true, "to": 2},
                {"from": 5, "to": 3}, {"from": "half", "to": 0.5}]}]})
        ),
        [(1, "running".to_owned()), (2, "true".to_owned())]
    );
    assert_eq!(
        labels(
            "snmp_custom_oid",
            json!({"oid": "1.3.6.1.4.1.9999.1.0", "value_map": [
                {"value": 1, "label": "Normal", "health": "up"}]})
        ),
        [(1, "Normal".to_owned())]
    );
    assert!(declared("nope", json!({})).is_empty());
    assert!(declared("ping", json!({})).is_empty());
}
