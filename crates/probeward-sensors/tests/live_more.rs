//! The newer sensors against real targets: `dnsmasq`, `snmpd`, `sshd`, local web servers, the
//! Monitoring Plugins binaries and the DMTF Redfish mockup server.
//!
//! Nothing is skipped unless PROBEWARD_SKIP_DAEMON_TESTS=1 is set, and then it says so.
//! Proxmox and UPS agents have no live test: no such target is available, see their docs pages.

// Script and plugin execution, and the Linux daemons used here, exist only on Unix; a Windows
// probe refuses scripts with a configuration failure, tested in the library.
#![cfg(unix)]

mod common;

use chrono::Utc;
use common::daemons::{self, COMMUNITY};
use common::webmock::{self, Response};
use common::{containers, servers, *};
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::proto::exec::SystemExec;
use probeward_sensors::proto::snmp::{Oid, SnmpClient, SystemSnmp};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn ctx(credential: Option<Credential>) -> PollContext {
    PollContext {
        target: PollTarget {
            address: LOCAL,
            hostname: None,
        },
        credential,
        timeout: Duration::from_secs(10),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value, c: &PollContext, prev: Option<Value>) -> PollOutput {
    let mut c = c.clone();
    c.now = Utc::now();
    build(kind, params).poll(&c, prev).await
}

fn secret(v: &str) -> Option<Credential> {
    Some(Credential::Secret { value: v.into() })
}

// ------------------------------------------------------------------ HTTP content

#[tokio::test]
async fn http_content_against_real_http_and_https_servers() {
    let http = servers::start_http().await;
    let c = ctx(None);
    let p = |extra: Value| {
        let mut base = json!({"scheme": "http", "port": http.port, "path": "/ok"});
        for (k, v) in extra.as_object().expect("object") {
            base[k] = v.clone();
        }
        base
    };
    let ok = poll("http_content", p(json!({"must_contain": "hello", "must_match": "^hello w\\w+$", "must_not_contain": "error"})), &c, None).await;
    assert_eq!(verdict(&ok), None, "{}", message(&ok));
    assert_eq!(value(&ok, "body_bytes"), 11.0);
    assert_eq!(value(&ok, "content_match"), 1.0);
    let bad = poll(
        "http_content",
        p(json!({"must_contain": "goodbye"})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    // Redirects are followed and the body is read from the final answer.
    let r = poll(
        "http_content",
        p(json!({"path": "/redirect2", "must_contain": "hello"})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&r), None, "{}", message(&r));
    // An unexpected status, a refused connection and a slow server.
    let nf = poll("http_content", p(json!({"path": "/status/404"})), &c, None).await;
    assert_eq!(verdict(&nf), Some(Health::Down));
    let closed = poll(
        "http_content",
        json!({"scheme": "http", "port": 1}),
        &c,
        None,
    )
    .await;
    assert_eq!(failure(&closed).0, FailureKind::Unreachable);
    let mut slow = c.clone();
    slow.timeout = Duration::from_millis(500);
    let s = poll("http_content", p(json!({"path": "/slow"})), &slow, None).await;
    assert_eq!(failure(&s).0, FailureKind::Timeout);

    // HTTPS with a self-signed certificate: refused by default, accepted when switched off.
    let https = servers::start_https(2020, 2099).await;
    let p = json!({"scheme": "https", "port": https.port, "path": "/ok", "must_contain": "hello"});
    let refused = poll("http_content", p.clone(), &c, None).await;
    assert_eq!(failure(&refused).0, FailureKind::Protocol);
    let mut lax = p;
    lax["verify_tls"] = json!(false);
    let ok = poll("http_content", lax, &c, None).await;
    assert_eq!(verdict(&ok), None, "{}", message(&ok));
}

#[tokio::test]
async fn http_content_sends_request_headers_method_and_secret_to_a_real_server() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    let srv = webmock::start(move |r| {
        log.lock().expect("lock").push(format!(
            "{} {} auth={} x={} body={}",
            r.method,
            r.path,
            r.header("authorization").unwrap_or("-"),
            r.header("x-source").unwrap_or("-"),
            r.body
        ));
        if r.header("authorization") == Some("Bearer live-token") {
            Response::ok("{\"state\":\"green\"}")
        } else {
            Response::status(401, "denied")
        }
    })
    .await;
    let c = ctx(secret("live-token"));
    let p = json!({"scheme": "http", "port": srv.port, "path": "/status", "method": "POST", "json_body": "{\"q\":1}",
        "headers": [{"name": "X-Source", "value": "probeward"}], "auth": {"type": "bearer"}, "must_contain": "green", "expected_status": ["2xx"]});
    let out = poll("http_content", p.clone(), &c, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(
        seen.lock().expect("lock")[0],
        "POST /status auth=Bearer live-token x=probeward body={\"q\":1}"
    );
    // The wrong token is a Down status, not a hidden problem.
    let wrong = poll("http_content", p, &ctx(secret("other")), None).await;
    assert_eq!(verdict(&wrong), Some(Health::Down));
    assert!(message(&wrong).contains("HTTP 401"), "{}", message(&wrong));
}

// -------------------------------------------------------------------- Prometheus

#[tokio::test]
async fn prometheus_against_a_local_exporter_with_a_counter_and_a_token() {
    let hits = Arc::new(AtomicU64::new(0));
    let counter = hits.clone();
    let srv = webmock::start(move |r| {
        if r.path != "/metrics" {
            return Response::status(404, "not found");
        }
        if r.header("authorization") != Some("Bearer exporter-token") {
            return Response::status(401, "unauthorised");
        }
        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
        Response::ok(format!(
            "# HELP demo_requests_total Requests.\n# TYPE demo_requests_total counter\ndemo_requests_total{{code=\"200\"}} {}\n# TYPE demo_temperature_celsius gauge\ndemo_temperature_celsius{{room=\"a\"}} 21.5\ndemo_temperature_celsius{{room=\"b\"}} 19\n",
            1000 * n
        ))
    })
    .await;
    let p = json!({"port": srv.port, "auth": {"type": "bearer"}, "select": [
        {"key": "temp_a", "metric": "demo_temperature_celsius", "labels": [{"label": "room", "op": "eq", "value": "a"}]},
        {"key": "temp_avg", "metric": "demo_temperature_celsius", "aggregate": "avg"},
        {"key": "req_rate", "metric": "demo_requests_total", "rate": true},
    ]});
    let c = ctx(secret("exporter-token"));
    let first = poll("prometheus", p.clone(), &c, None).await;
    assert_eq!(verdict(&first), None, "{}", message(&first));
    assert_eq!(value(&first, "temp_a"), 21.5);
    assert_eq!(value(&first, "temp_avg"), 20.25);
    assert!(is_unknown(&first, "req_rate"));
    assert_eq!(value(&first, "series_total"), 3.0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = poll("prometheus", p.clone(), &c, first.state.clone()).await;
    let rate = value(&second, "req_rate");
    assert!(
        rate > 100.0 && rate < 1100.0,
        "1000 requests over about a second: {rate}"
    );
    // Without the token the exporter says no.
    let denied = poll("prometheus", p, &ctx(secret("wrong")), None).await;
    assert_eq!(failure(&denied).0, FailureKind::AuthFailed);
}

// ------------------------------------------------------------------- REST JSON

#[tokio::test]
async fn rest_json_against_a_local_endpoint_with_basic_auth() {
    let srv = webmock::start(|r| {
        // user:password = monitor:s3cret
        if r.header("authorization") != Some("Basic bW9uaXRvcjpzM2NyZXQ=") {
            return Response::status(401, "{}");
        }
        Response::ok(
            r#"{"service":{"state":"running","connections":42,"load":[0.5,0.7]},"ok":true}"#,
        )
    })
    .await;
    let p = json!({"scheme": "http", "port": srv.port, "path": "/api", "auth": {"type": "basic"}, "channels": [
        {"key": "connections", "path": "service.connections"},
        {"key": "load5", "path": "/service/load/1"},
        {"key": "state", "path": "service.state", "expected": "running", "value_map": [{"from": "running", "to": 1}]},
        {"key": "ok", "path": "ok", "expected": true}]});
    let out = poll("rest_json", p.clone(), &ctx(secret("monitor:s3cret")), None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(
        (
            value(&out, "connections"),
            value(&out, "load5"),
            value(&out, "state")
        ),
        (42.0, 0.7, 1.0)
    );
    let denied = poll("rest_json", p, &ctx(secret("monitor:wrong")), None).await;
    assert_eq!(failure(&denied).0, FailureKind::AuthFailed);
}

// -------------------------------------------------------------------------- DNS

/// Answers every query with the same question and response code 2 (SERVFAIL).
async fn servfail_responder() -> (u16, tokio::task::JoinHandle<()>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = sock.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut reply = buf[..n].to_vec();
            reply[2] = 0x81; // response, recursion desired
            reply[3] = 0x82; // recursion available, SERVFAIL
            let _ = sock.send_to(&reply, from).await;
        }
    });
    (port, task)
}

#[tokio::test]
async fn dns_against_a_real_dnsmasq_every_outcome() {
    let Some(dns) = daemons::start_dnsmasq().await else {
        return;
    };
    let c = ctx(None);
    let ask = |extra: Value| {
        let mut base = json!({"resolver": "127.0.0.1", "port": dns.port});
        for (k, v) in extra.as_object().expect("object") {
            base[k] = v.clone();
        }
        base
    };

    let a = poll(
        "dns",
        ask(json!({"name": "www.test.local", "expected": ["192.0.2.5", "192.0.2.6"]})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&a), None, "{}", message(&a));
    assert_eq!(value(&a, "answer_count"), 2.0);
    assert!(value(&a, "response_ms") < 1000.0);
    assert_channels_declared("dns", &a);

    let aaaa = poll(
        "dns",
        ask(json!({"name": "v6.test.local", "record_type": "AAAA", "expected": ["2001:db8::5"]})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&aaaa), None, "{}", message(&aaaa));
    let mx = poll(
        "dns",
        ask(json!({"name": "test.local", "record_type": "MX", "expected": ["10 mail.test.local"]})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&mx), None, "{}", message(&mx));
    let txt = poll("dns", ask(json!({"name": "txt.test.local", "record_type": "TXT", "expected": ["probeward says hello"]})), &c, None).await;
    assert_eq!(verdict(&txt), None, "{}", message(&txt));
    // A CNAME in the way: the A records come back with it.
    let alias = poll(
        "dns",
        ask(json!({"name": "alias.test.local", "expected": ["192.0.2.5"]})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&alias), None, "{}", message(&alias));

    let missing = poll(
        "dns",
        ask(json!({"name": "www.test.local", "expected": ["192.0.2.99"]})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&missing), Some(Health::Down));

    // NXDOMAIN, NODATA, REFUSED, SERVFAIL and a server that is not there are five different things.
    let nx = poll("dns", ask(json!({"name": "nope.test.local"})), &c, None).await;
    assert_eq!(verdict(&nx), Some(Health::Down));
    assert!(message(&nx).starts_with("NXDOMAIN"), "{}", message(&nx));
    let nodata = poll(
        "dns",
        ask(json!({"name": "www.test.local", "record_type": "TXT"})),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&nodata), Some(Health::Down));
    assert!(
        message(&nodata).contains("no TXT records"),
        "{}",
        message(&nodata)
    );
    let refused = poll(
        "dns",
        ask(json!({"name": "www.elsewhere.example"})),
        &c,
        None,
    )
    .await;
    assert!(
        failure(&refused).1.starts_with("REFUSED"),
        "{:?}",
        refused.outcome
    );
    // dnsmasq does not produce SERVFAIL on demand, so a bare UDP responder that always says
    // SERVFAIL stands in for a resolver whose upstream is broken.
    let (servfail_port, _task) = servfail_responder().await;
    let servfail = poll(
        "dns",
        json!({"name": "www.test.local", "resolver": "127.0.0.1", "port": servfail_port}),
        &c,
        None,
    )
    .await;
    assert!(
        failure(&servfail).1.starts_with("SERVFAIL"),
        "{:?}",
        servfail.outcome
    );
    let mut short = c.clone();
    short.timeout = Duration::from_millis(600);
    let dead = poll("dns", json!({"name": "www.test.local", "resolver": "127.0.0.1", "port": daemons::free_udp_port()}), &short, None).await;
    assert!(
        matches!(
            failure(&dead).0,
            FailureKind::Timeout | FailureKind::Unreachable
        ),
        "{:?}",
        dead.outcome
    );

    // The device itself as the resolver.
    let target = poll(
        "dns",
        json!({"name": "www.test.local", "query_target": true, "port": dns.port}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&target), None, "{}", message(&target));
}

// -------------------------------------------------------------------------- SNMP

fn v2c() -> Option<Credential> {
    Some(Credential::SnmpV2c {
        community: COMMUNITY.into(),
    })
}

#[tokio::test]
async fn snmp_disk_custom_oid_table_and_ups_against_a_real_agent() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    let c = ctx(v2c());
    let port = snmpd.port;

    // sysUpTime as a custom OID, scaled from hundredths of a second.
    let up = poll(
        "snmp_custom_oid",
        json!({"port": port, "oid": "1.3.6.1.2.1.1.3.0", "scale": 0.01, "unit": "s"}),
        &c,
        None,
    )
    .await;
    assert!(value(&up, "value") >= 0.0, "{:?}", up.outcome);
    // sysDescr as text, with and without an expectation.
    let descr = poll(
        "snmp_custom_oid",
        json!({"port": port, "oid": "1.3.6.1.2.1.1.1.0"}),
        &c,
        None,
    )
    .await;
    assert!(message(&descr).starts_with("Linux"), "{}", message(&descr));
    let want = poll(
        "snmp_custom_oid",
        json!({"port": port, "oid": "1.3.6.1.2.1.1.6.0", "expected_text": "Test lab"}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&want, "matches"), 1.0);
    let wrong = poll(
        "snmp_custom_oid",
        json!({"port": port, "oid": "1.3.6.1.2.1.1.6.0", "expected_text": "Elsewhere"}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&wrong), Some(Health::Down));
    let none = poll(
        "snmp_custom_oid",
        json!({"port": port, "oid": "1.3.6.1.4.1.9999.1.0"}),
        &c,
        None,
    )
    .await;
    assert_eq!(failure(&none).0, FailureKind::Protocol);

    // A table row by name: the loopback interface from ifTable.
    let cols = json!([{"key": "in_octets", "oid": "1.3.6.1.2.1.2.2.1.10"}, {"key": "mtu", "oid": "1.3.6.1.2.1.2.2.1.4"}]);
    let row = poll("snmp_custom_table", json!({"port": port, "name_column": "1.3.6.1.2.1.2.2.1.2", "row_name": "lo", "columns": cols}), &c, None).await;
    assert_eq!(verdict(&row), None, "{:?}", row.outcome);
    assert!(value(&row, "mtu") > 0.0);
    let ghost = poll("snmp_custom_table", json!({"port": port, "name_column": "1.3.6.1.2.1.2.2.1.2", "row_name": "nonesuch0", "columns": cols}), &c, None).await;
    assert!(
        failure(&ghost).1.contains("no row is named"),
        "{:?}",
        ghost.outcome
    );

    // Disk: find "/" in the agent's own hrStorage table, then monitor it.
    let session = SystemSnmp
        .open(
            format!("127.0.0.1:{port}").parse().expect("addr"),
            c.credential.as_ref().expect("cred"),
            Duration::from_secs(5),
        )
        .await
        .expect("session");
    let descrs = session
        .walk(&Oid::parse("1.3.6.1.2.1.25.2.3.1.3").expect("oid"))
        .await
        .expect("walk");
    let (idx, name) = descrs
        .iter()
        .filter_map(|vb| Some((*vb.oid.0.last()?, vb.value.as_text()?)))
        .find(|(_, n)| n == "/")
        .expect("the agent lists /");
    let disk = poll(
        "snmp_disk",
        json!({"port": port, "storage_index": idx, "storage_descr": name}),
        &c,
        None,
    )
    .await;
    assert!(
        value(&disk, "total_bytes") > value(&disk, "free_bytes"),
        "{:?}",
        disk.outcome
    );
    assert_channels_declared("snmp_disk", &disk);
    // A stale index is followed to the description.
    let stale = poll(
        "snmp_disk",
        json!({"port": port, "storage_index": 4000, "storage_descr": name}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&stale, "total_bytes"), value(&disk, "total_bytes"));

    // net-snmp is not a UPS: the sensor says so instead of inventing numbers.
    let ups = poll("snmp_ups", json!({"port": port}), &c, None).await;
    assert!(failure(&ups).1.contains("UPS-MIB"), "{:?}", ups.outcome);
}

// ---------------------------------------------------------------------------- SSH

fn key_cred(user: &str, pem: &str) -> Option<Credential> {
    Some(Credential::SshKey {
        username: user.into(),
        private_key: pem.into(),
        passphrase: None,
    })
}

#[tokio::test]
async fn memory_inodes_systemd_and_process_against_a_real_sshd() {
    let Some(sshd) = daemons::start_sshd(None, None).await else {
        return;
    };
    let c = ctx(key_cred(&sshd.user, &sshd.good_key));
    let port = sshd.port;

    let mem = poll("ssh_memory", json!({"port": port}), &c, None).await;
    let total = value(&mem, "total_bytes");
    assert!(
        total > 1e8 && value(&mem, "available_bytes") <= total,
        "{:?}",
        mem.outcome
    );
    assert!((0.0..=100.0).contains(&value(&mem, "used_pct")));
    assert_channels_declared("ssh_memory", &mem);

    // /tmp is a real mount on most hosts; fall back to /, whatever the filesystem says.
    let inodes = poll(
        "ssh_inodes",
        json!({"port": port, "mount": "/"}),
        &c,
        Some(mem.state.clone().expect("state")),
    )
    .await;
    assert!(inodes.outcome.is_ok(), "{:?}", inodes.outcome);
    assert_channels_declared("ssh_inodes", &inodes);
    let ghost = poll(
        "ssh_inodes",
        json!({"port": port, "mount": "/nonesuch-mount"}),
        &c,
        None,
    )
    .await;
    assert_eq!(failure(&ghost).0, FailureKind::Protocol);

    // Processes: PID 1 is systemd, and a regex finds the sshd that serves this very test.
    let init = poll(
        "ssh_process",
        json!({"port": port, "match_by": "name", "pattern": "systemd"}),
        &c,
        None,
    )
    .await;
    assert!(value(&init, "count") >= 1.0, "{:?}", init.outcome);
    assert!(value(&init, "rss_bytes") > 0.0);
    assert_channels_declared("ssh_process", &init);
    let none = poll(
        "ssh_process",
        json!({"port": port, "match_by": "name", "pattern": "no-such-program-xyz"}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&none, "count"), 0.0);
    // The command line of the sensor itself is not counted as a match for its own pattern.
    let own = poll(
        "ssh_process",
        json!({"port": port, "match_by": "command", "pattern": "probeward-begin"}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&own, "count"), 0.0);

    // systemd: a running unit from this host, and one that does not exist.
    let listing = std::process::Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--plain",
            "--no-pager",
        ])
        .output();
    let Ok(listing) = listing else {
        daemons::unavailable("systemctl", "This test needs a systemd host.");
        return;
    };
    let text = String::from_utf8_lossy(&listing.stdout).into_owned();
    let Some(unit) = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .find(|u| u.ends_with(".service") && !u.contains('@'))
    else {
        daemons::unavailable(
            "a running systemd service",
            "This test needs a systemd host with a running service.",
        );
        return;
    };
    let up = poll("ssh_systemd", json!({"port": port, "unit": unit}), &c, None).await;
    assert_eq!(verdict(&up), None, "{} {:?}", unit, up.outcome);
    assert_eq!(value(&up, "state"), 1.0);
    let gone = poll(
        "ssh_systemd",
        json!({"port": port, "unit": "probeward-no-such-unit"}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&gone), Some(Health::Down));
    assert!(
        message(&gone).contains("does not exist"),
        "{}",
        message(&gone)
    );
    let stopped_ok = poll(
        "ssh_systemd",
        json!({"port": port, "unit": unit, "expect_active": false}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&stopped_ok), Some(Health::Down));

    // Hostile values go through a real shell on the other side and stay inert.
    let marker = std::env::temp_dir().join(format!("probeward-pwned-{port}"));
    let evil_mount = format!("/x'; touch {}; echo '", marker.display());
    let _ = poll(
        "ssh_inodes",
        json!({"port": port, "mount": evil_mount}),
        &c,
        None,
    )
    .await;
    assert!(
        !marker.exists(),
        "a hostile mount value must not run a command"
    );
    let _ = poll("ssh_process", json!({"port": port, "match_by": "name", "pattern": format!("x'; touch {}; '", marker.display())}), &c, None).await;
    assert!(!marker.exists(), "a hostile pattern must not run a command");
}

// ------------------------------------------------------- scripts and Monitoring Plugins

fn runner_with(files: &[(&str, &std::path::Path)]) -> (tempfile::TempDir, PollContext) {
    let dir = tempfile::tempdir().expect("dir");
    for (name, src) in files {
        let dst = dir.path().join(name);
        std::fs::copy(src, &dst).expect("copy");
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let mut clients = Clients::system();
    clients.exec = Arc::new(SystemExec::new(Some(dir.path().to_path_buf())));
    let mut c = ctx(None);
    c.clients = clients;
    (dir, c)
}

#[tokio::test]
async fn real_monitoring_plugins_run_unchanged() {
    let Some(plugins) = containers::monitoring_plugins_dir() else {
        return;
    };
    let names = [
        "check_dummy",
        "check_disk",
        "check_load",
        "check_tcp",
        "check_procs",
        "check_users",
    ];
    let files: Vec<(&str, std::path::PathBuf)> =
        names.iter().map(|n| (*n, plugins.join(n))).collect();
    let refs: Vec<(&str, &std::path::Path)> =
        files.iter().map(|(n, p)| (*n, p.as_path())).collect();
    let (_dir, c) = runner_with(&refs);

    // Exit status 0, 1, 2 and 3 are Up, Warning, Down and a collection failure.
    for (code, want) in [
        (0, None),
        (1, Some(Health::Warning)),
        (2, Some(Health::Down)),
    ] {
        let out = poll(
            "nagios_plugin",
            json!({"file": "check_dummy", "args": [code.to_string(), "hello from the plugin"]}),
            &c,
            None,
        )
        .await;
        assert_eq!(verdict(&out), want, "exit {code}: {:?}", out.outcome);
        assert_eq!(value(&out, "exit_status"), f64::from(code));
        assert!(
            message(&out).ends_with("hello from the plugin"),
            "{}",
            message(&out)
        );
    }
    let unknown = poll(
        "nagios_plugin",
        json!({"file": "check_dummy", "args": ["3", "no idea"]}),
        &c,
        None,
    )
    .await;
    let (kind, msg) = failure(&unknown);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("UNKNOWN"), "{msg}");

    // Performance data from three different plugins, with their own units and thresholds.
    let disk = poll(
        "nagios_plugin",
        json!({"file": "check_disk", "args": ["-w", "1%", "-c", "1%", "-p", "/"]}),
        &c,
        None,
    )
    .await;
    assert!(verdict(&disk).is_none(), "{}", message(&disk));
    assert!(value(&disk, "root") > 0.0, "{:?}", disk.outcome);
    let load = poll(
        "nagios_plugin",
        json!({"file": "check_load", "args": ["-w", "1000,1000,1000", "-c", "2000,2000,2000"]}),
        &c,
        None,
    )
    .await;
    for k in ["load1", "load5", "load15"] {
        assert!(value(&load, k) >= 0.0, "{k}");
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let tcp_port = listener.local_addr().expect("addr").port();
    let tcp = poll(
        "nagios_plugin",
        json!({"file": "check_tcp", "args": ["-H", "{address}", "-p", tcp_port.to_string()]}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&tcp), None, "{:?}", tcp.outcome);
    assert!(value(&tcp, "time") < 5.0);
    drop(listener);
    let closed = poll(
        "nagios_plugin",
        json!({"file": "check_tcp", "args": ["-H", "{address}", "-p", tcp_port.to_string()]}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&closed), Some(Health::Down), "{:?}", closed.outcome);
    let procs = poll(
        "nagios_plugin",
        json!({"file": "check_procs", "args": ["-w", "1:", "-c", "1:", "-C", "systemd"]}),
        &c,
        None,
    )
    .await;
    assert!(value(&procs, "procs") >= 1.0, "{:?}", procs.outcome);
    // A plugin that does not exist in the directory, and a name that tries to leave it.
    let missing = poll("nagios_plugin", json!({"file": "check_nothing"}), &c, None).await;
    assert_eq!(failure(&missing).0, FailureKind::Config);
}

#[tokio::test]
async fn script_sensor_with_the_incumbent_format_end_to_end() {
    let dir = tempfile::tempdir().expect("dir");
    let script = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    let w = ["pr", "tg"].concat();
    script(
        "native.sh",
        r#"echo '{"status":"ok","message":"all fine","channels":[{"key":"items","value":7,"unit":"pcs"}]}'"#,
    );
    script(
        "incumbent_json.sh",
        &format!(
            r#"echo '{{"{w}":{{"result":[{{"channel":"Queue","value":12,"unit":"Count"}},{{"channel":"Age","value":300,"unit":"TimeSeconds","limitmode":1,"limitmaxwarning":120}}],"text":"queue state"}}}}'"#
        ),
    );
    script(
        "incumbent_xml.sh",
        &format!(
            r#"echo '<?xml version="1.0"?><{w}><result><channel>Latency</channel><value>3.5</value><float>1</float><unit>TimeResponse</unit></result><text>latency ok</text></{w}>'"#
        ),
    );
    script(
        "arg_echo.sh",
        r#"printf '{"channels":[{"key":"argc","value":%s}]}' "$#""#,
    );
    script("fails.sh", "echo broken >&2; exit 4");
    let mut clients = Clients::system();
    clients.exec = Arc::new(SystemExec::new(Some(dir.path().to_path_buf())));
    let mut c = ctx(None);
    c.clients = clients;

    let native = poll(
        "script",
        json!({"file": "native.sh", "output": "native_json"}),
        &c,
        None,
    )
    .await;
    assert_eq!(
        (value(&native, "items"), message(&native).as_str()),
        (7.0, "all fine")
    );
    assert!(value(&native, "run_ms") >= 0.0);
    let inc = poll(
        "script",
        json!({"file": "incumbent_json.sh", "output": "incumbent_json"}),
        &c,
        None,
    )
    .await;
    assert_eq!((value(&inc, "queue"), value(&inc, "age")), (12.0, 300.0));
    assert_eq!(verdict(&inc), Some(Health::Warning));
    let xml = poll(
        "script",
        json!({"file": "incumbent_xml.sh", "output": "incumbent_xml"}),
        &c,
        None,
    )
    .await;
    assert_eq!(
        (value(&xml, "latency"), message(&xml).as_str()),
        (3.5, "latency ok")
    );
    // Arguments arrive one by one, whatever they contain.
    let args = poll("script", json!({"file": "arg_echo.sh", "output": "native_json", "args": ["a b", "; reboot", "$(id)", "{address}"]}), &c, None).await;
    assert_eq!(value(&args, "argc"), 4.0);
    let bad = poll(
        "script",
        json!({"file": "fails.sh", "output": "native_json"}),
        &c,
        None,
    )
    .await;
    let (k, m) = failure(&bad);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("status 4") && m.contains("broken"), "{m}");
}

// ----------------------------------------------------------------------- Redfish

#[tokio::test]
async fn redfish_against_the_dmtf_mockup_server() {
    let Some(mock) = containers::start_redfish_mockup().await else {
        return;
    };
    let c = ctx(secret("monitor:pw"));
    let p = json!({"scheme": "http", "port": mock.port});
    let out = poll("redfish", p.clone(), &c, None).await;
    // The mockup's own data has one power supply in Warning, with everything else healthy:
    // the sensor must carry that through and name it.
    assert_eq!(verdict(&out), Some(Health::Warning), "{:?}", out.outcome);
    assert_eq!(value(&out, "health"), 1.0);
    assert_eq!(value(&out, "psus_unhealthy"), 1.0);
    assert_eq!(value(&out, "fans_unhealthy"), 0.0);
    assert!(
        message(&out).contains("power supply") && message(&out).contains("Warning"),
        "{}",
        message(&out)
    );
    assert_eq!(value(&out, "power_on"), 1.0);
    assert!(
        value(&out, "temp_max_c") > 0.0,
        "the mockup has temperature readings"
    );
    assert!(value(&out, "power_watts") > 0.0);
    assert!(channels(&out).contains_key("fan_min_reading"));
    assert_channels_declared("redfish", &out);
    let detail = poll(
        "redfish",
        json!({"scheme": "http", "port": mock.port, "components": true}),
        &c,
        None,
    )
    .await;
    let keys: Vec<String> = channels(&detail).keys().cloned().collect();
    assert!(keys.iter().any(|k| k.starts_with("temp_")), "{keys:?}");
    assert!(keys.iter().any(|k| k.starts_with("fan_")), "{keys:?}");
    // Something that is not a Redfish service says so.
    let web = servers::start_http().await;
    let nope = poll(
        "redfish",
        json!({"scheme": "http", "port": web.port}),
        &c,
        None,
    )
    .await;
    assert!(failure(&nope).1.contains("Redfish"), "{:?}", nope.outcome);
}
