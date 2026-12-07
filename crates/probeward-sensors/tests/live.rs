//! The sensors against real network services: sockets, an in-process HTTP and HTTPS server,
//! `snmpd` and `sshd` started as the current user on random ports, and the system ICMP socket.
//!
//! Nothing here is skipped unless PROBEWARD_SKIP_DAEMON_TESTS=1 is set, and then it says so.

mod common;

use chrono::Utc;
use common::daemons::{self, COMMUNITY, V3_AUTH_PASS, V3_PRIV_PASS, V3_USER};
use common::servers;
use common::*;
use probeward_model::{
    Credential, FailureKind, Health, PollTarget, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level,
};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryRequest, ExistingSensor, diff_against_existing, expand_range,
    fingerprint, propose, scan,
};
use probeward_sensors::templates::{Protocol, Templates};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn ctx(credential: Option<Credential>, timeout: Duration) -> PollContext {
    PollContext {
        target: PollTarget {
            address: LOCAL,
            hostname: None,
        },
        credential,
        timeout,
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value, c: &PollContext, prev: Option<Value>) -> PollOutput {
    let mut c = c.clone();
    c.now = Utc::now();
    build(kind, params).poll(&c, prev).await
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ---------------------------------------------------------------- ping

/// Ping needs an ICMP socket. If this machine cannot open one the failure says how to fix it.
fn icmp_unusable(out: &PollOutput) -> bool {
    match &out.outcome {
        probeward_model::PollOutcome::Failed { message, .. }
            if message.contains("cannot open an ICMP socket") =>
        {
            daemons::unavailable("an ICMP socket", message)
        }
        _ => false,
    }
}

#[tokio::test]
async fn ping_localhost_answers() {
    let out = poll(
        "ping",
        json!({"count": 3, "spacing_ms": 50}),
        &ctx(None, secs(5)),
        None,
    )
    .await;
    if icmp_unusable(&out) {
        return;
    }
    assert_eq!(value(&out, "loss_pct"), 0.0, "{:?}", out.outcome);
    assert!(value(&out, "rtt_avg_ms") < 50.0);
    assert!(value(&out, "rtt_min_ms") <= value(&out, "rtt_max_ms"));
    assert_channels_declared("ping", &out);
}

#[tokio::test]
async fn ping_to_a_documentation_address_fails_within_the_timeout() {
    let mut c = ctx(None, Duration::from_millis(1500));
    c.target.address = "192.0.2.1".parse().expect("ip");
    let started = Instant::now();
    let out = poll("ping", json!({"count": 2, "spacing_ms": 100}), &c, None).await;
    if icmp_unusable(&out) {
        return;
    }
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "took {:?}",
        started.elapsed()
    );
    let (kind, msg) = failure(&out);
    assert!(
        matches!(kind, FailureKind::Timeout | FailureKind::Unreachable),
        "{kind:?}: {msg}"
    );
}

// ---------------------------------------------------------------- tcp_port

#[tokio::test]
async fn tcp_port_open_closed_and_banner() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accept = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let _ = s.write_all(b"220 probeward test ready\r\n").await;
            // Hold the connection open briefly so the client can read.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let c = ctx(None, secs(3));
    let out = poll("tcp_port", json!({"port": port}), &c, None).await;
    assert!(value(&out, "connect_ms") >= 0.0);
    assert_eq!(verdict(&out), None);
    let out = poll(
        "tcp_port",
        json!({"port": port, "expect_banner": "220"}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let out = poll(
        "tcp_port",
        json!({"port": port, "expect_banner": "SSH-2.0"}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    accept.abort();

    // Nothing listens on a port that was free a moment ago.
    let closed = daemons::free_tcp_port();
    let out = poll("tcp_port", json!({"port": closed}), &c, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Unreachable);
    assert!(msg.contains("refused"), "{msg}");
}

#[tokio::test]
async fn tcp_port_to_an_unroutable_address_ends_at_the_timeout() {
    let mut c = ctx(None, Duration::from_millis(800));
    c.target.address = "192.0.2.1".parse().expect("ip");
    let started = Instant::now();
    let out = poll("tcp_port", json!({"port": 9}), &c, None).await;
    assert!(started.elapsed() < Duration::from_millis(2000));
    assert!(matches!(
        failure(&out).0,
        FailureKind::Timeout | FailureKind::Unreachable
    ));
}

// ---------------------------------------------------------------- http and tls

#[tokio::test]
async fn http_statuses_redirects_and_timeouts_against_a_real_server() {
    let server = servers::start_http().await;
    let port = server.port;
    let c = ctx(None, secs(5));

    let out = poll(
        "http_status",
        json!({"port": port, "path": "/ok", "measure_body_size": true}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(value(&out, "body_bytes"), 11.0);
    assert!(value(&out, "response_ms") > 0.0);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("http_status", &out);

    let out = poll(
        "http_status",
        json!({"port": port, "path": "/status/503"}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&out, "status_code"), 503.0);
    assert_eq!(verdict(&out), Some(Health::Down));

    // Two relative redirects, then an absolute one.
    for path in ["/redirect2", "/absolute"] {
        let out = poll("http_status", json!({"port": port, "path": path}), &c, None).await;
        assert_eq!(value(&out, "status_code"), 200.0, "{path}");
    }
    // A loop stops at the limit.
    let out = poll(
        "http_status",
        json!({"port": port, "path": "/loop", "max_redirects": 3, "expected_status": ["2xx"]}),
        &c,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));

    // HEAD works and has no body.
    let out = poll(
        "http_status",
        json!({"port": port, "path": "/ok", "method": "HEAD"}),
        &c,
        None,
    )
    .await;
    assert_eq!(value(&out, "status_code"), 200.0);

    // A response slower than the poll timeout is a Timeout failure, and it returns in time.
    let fast = ctx(None, Duration::from_millis(600));
    let started = Instant::now();
    let out = poll(
        "http_status",
        json!({"port": port, "path": "/slow"}),
        &fast,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    assert!(
        started.elapsed() < Duration::from_millis(1800),
        "took {:?}",
        started.elapsed()
    );

    // Connection refused.
    drop(server);
    let out = poll(
        "http_status",
        json!({"port": port, "path": "/ok"}),
        &c,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
    // The message names the cause once, without the URL or the system's error number.
    // (Refused or reset, depending on how far the stopped server had got.)
    let msg = failure(&out).1;
    assert!(msg.starts_with("cannot connect: connection re"), "{msg}");
    assert!(!msg.contains("url") && !msg.contains("os error"), "{msg}");
}

#[tokio::test]
async fn https_verification_is_on_by_default_and_can_be_switched_off_per_sensor() {
    let server = servers::start_https(2020, 2099).await;
    let c = ctx(None, secs(5));
    let params = |verify: bool| json!({"scheme": "https", "port": server.port, "path": "/ok", "verify_tls": verify});

    let out = poll("http_status", params(true), &c, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol, "{msg}");
    assert!(
        msg.to_lowercase().contains("certificate") || msg.to_lowercase().contains("tls"),
        "{msg}"
    );

    let out = poll("http_status", params(false), &c, None).await;
    assert_eq!(value(&out, "status_code"), 200.0, "{}", message(&out));
}

#[tokio::test]
async fn tls_certificate_days_for_valid_expired_and_non_tls_servers() {
    let valid = servers::start_https(2020, 2099).await;
    let expired = servers::start_https(2019, 2021).await;
    let plain = servers::start_http().await;
    let c = ctx(None, secs(5));

    // Self-signed, so untrusted; the sensor reads it anyway.
    let out = poll("tls_cert", json!({"port": valid.port}), &c, None).await;
    assert!(value(&out, "days_remaining") > 365.0 * 50.0);
    assert_eq!(
        value(&out, "days_remaining"),
        value(&out, "chain_days_remaining")
    );
    assert_eq!(verdict(&out), None);
    assert_channels_declared("tls_cert", &out);

    let out = poll("tls_cert", json!({"port": expired.port}), &c, None).await;
    assert!(
        value(&out, "days_remaining") < -300.0,
        "{}",
        value(&out, "days_remaining")
    );
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("expired"));

    // A server that does not speak TLS: handshake failure, and quickly.
    let started = Instant::now();
    let out = poll(
        "tls_cert",
        json!({"port": plain.port}),
        &ctx(None, secs(3)),
        None,
    )
    .await;
    assert!(
        matches!(
            failure(&out).0,
            FailureKind::Protocol | FailureKind::Timeout
        ),
        "{:?}",
        out.outcome
    );
    assert!(started.elapsed() < secs(4));

    drop(valid);
    let out = poll(
        "tls_cert",
        json!({"port": daemons::free_tcp_port()}),
        &c,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

// ---------------------------------------------------------------- snmp

fn v2c() -> Credential {
    Credential::SnmpV2c {
        community: COMMUNITY.into(),
    }
}

fn v3(auth_pass: &str) -> Credential {
    Credential::SnmpV3 {
        username: V3_USER.into(),
        level: SnmpV3Level::AuthPriv,
        auth_protocol: Some(SnmpAuthProtocol::Sha1),
        auth_password: Some(auth_pass.into()),
        priv_protocol: Some(SnmpPrivProtocol::Aes128),
        priv_password: Some(V3_PRIV_PASS.into()),
    }
}

/// Uptime, memory and interface sensors (CPU has its own test, see above).
async fn all_snmp_sensors_work(port: u16, credential: Credential) {
    let c = ctx(Some(credential), secs(8));

    let out = poll("snmp_uptime", json!({"port": port}), &c, None).await;
    assert!(value(&out, "uptime_s") > 0.0);
    assert_eq!(value(&out, "restarted"), 0.0);

    let out = poll("snmp_memory", json!({"port": port}), &c, None).await;
    let total = value(&out, "total_bytes");
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    if let Some(kb) = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<f64>().ok())
    {
        assert!(
            (total / 1024.0 - kb).abs() / kb < 0.01,
            "SNMP says {total} bytes, /proc/meminfo {kb} kB"
        );
    }
    assert!((0.0..=100.0).contains(&value(&out, "used_pct")));
    assert!(value(&out, "used_bytes") <= total);

    // The loopback interface (ifIndex 1): push traffic through it and watch the rate appear.
    // net-snmp refreshes its interface counters every few seconds, so keep polling.
    let p = json!({"port": port, "if_index": 1, "if_name": "lo", "if_descr": "lo"});
    let first = poll("snmp_interface", p.clone(), &c, None).await;
    assert!(is_unknown(&first, "in_bps"), "first sample");
    assert_eq!(value(&first, "oper_status"), 1.0);
    assert_eq!(verdict(&first), None);
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let source = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let payload = vec![0u8; 8000];
    let mut state = first.state;
    let deadline = Instant::now() + secs(20);
    let rate = loop {
        for _ in 0..200 {
            let _ = source
                .send_to(&payload, sink.local_addr().expect("addr"))
                .await;
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let out = poll("snmp_interface", p.clone(), &c, state.take()).await;
        assert_channels_declared("snmp_interface", &out);
        state = out.state.clone();
        if channels(&out)
            .get("in_bps")
            .copied()
            .flatten()
            .is_some_and(|v| v > 0.0)
        {
            break out;
        }
        assert!(
            Instant::now() < deadline,
            "no traffic seen on lo within 20 s: {:?}",
            out.outcome
        );
    };
    assert!(value(&rate, "out_bps") > 0.0);
}

#[tokio::test]
async fn snmp_v2c_sensors_against_a_real_agent() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    all_snmp_sensors_work(snmpd.port, v2c()).await;
}

/// `snmpd` serving a hand-written recording of a router with a service policy, through its `pass`
/// extension: the tables of CISCO-CLASS-BASED-QOS-MIB over a real agent and real SNMP framing,
/// walked and read as the sensor does on a router. The packet counters grow with the clock, so the
/// second poll has a rate.
#[tokio::test]
async fn cisco_qos_against_a_real_agent_serving_a_written_recording() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/snmprec");
    let agent = dir.join("pass-agent.py");
    let recording = dir.join("cisco-qos-example.snmprec");
    let Some(python) = daemons::find_binary("python3") else {
        daemons::unavailable("python3", "The test agent is a Python script.");
        return;
    };
    let pass = |root: &str| {
        format!(
            "pass {root} {} {} {} {root}\n",
            python.display(),
            agent.display(),
            recording.display()
        )
    };
    let conf = format!(
        "{}{}",
        pass(".1.3.6.1.2.1.31.1.1.1.1"),
        pass(".1.3.6.1.4.1.9.9.166")
    );
    let Some(snmpd) = daemons::start_snmpd_with(&conf).await else {
        return;
    };
    let c = ctx(Some(v2c()), secs(5));
    let params = json!({
        "port": snmpd.port,
        "interface": "GigabitEthernet0/1",
        "class": "VOICE",
    });
    let first = poll("snmp_cisco_qos", params.clone(), &c, None).await;
    assert_eq!(
        value(&first, "pre_policy_bps"),
        1_840_000.0,
        "{}",
        message(&first)
    );
    assert_eq!(value(&first, "post_policy_bps"), 1_815_000.0);
    assert_eq!(value(&first, "drop_bps"), 25_000.0);
    assert!((value(&first, "drop_pct") - 25_000.0 / 1_840_000.0 * 100.0).abs() < 1e-6);
    assert!(channels(&first)["dropped_packets_ps"].is_none());

    // The counters move 12 packets a second; two polls a second or two apart see roughly that.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let mut c2 = ctx(Some(v2c()), secs(5));
    c2.now = Utc::now();
    let second = poll("snmp_cisco_qos", params, &c2, first.state.clone()).await;
    let rate = value(&second, "dropped_packets_ps");
    assert!((rate - 12.0).abs() < 8.0, "{rate}");

    // The other classes of the same policy, found by their names, and the failure that lists them.
    let business = poll(
        "snmp_cisco_qos",
        json!({"port": snmpd.port, "interface": "GigabitEthernet0/1", "class": "BUSINESS"}),
        &c,
        None,
    )
    .await;
    assert!((value(&business, "drop_pct") - 100_000.0 / 6_200_000.0 * 100.0).abs() < 1e-6);
    let missing = poll(
        "snmp_cisco_qos",
        json!({"port": snmpd.port, "interface": "GigabitEthernet0/1", "class": "VIDEO"}),
        &c,
        None,
    )
    .await;
    let (_, text) = failure(&missing);
    assert!(
        text.contains("VOICE") && text.contains("BUSINESS"),
        "{text}"
    );
    let no_policy = poll(
        "snmp_cisco_qos",
        json!({"port": snmpd.port, "interface": "GigabitEthernet0/0", "class": "VOICE"}),
        &c,
        None,
    )
    .await;
    assert!(
        failure(&no_policy).1.contains("no service policy"),
        "{}",
        failure(&no_policy).1
    );
}

#[tokio::test]
async fn snmp_v3_auth_priv_sensors_against_a_real_agent() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    all_snmp_sensors_work(snmpd.port, v3(V3_AUTH_PASS)).await;
}

#[tokio::test]
async fn snmp_wrong_community_is_a_timeout_and_wrong_v3_password_an_auth_failure() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    let port = snmpd.port;

    let wrong = Credential::SnmpV2c {
        community: "not-the-community".into(),
    };
    let started = Instant::now();
    let out = poll(
        "snmp_uptime",
        json!({"port": port}),
        &ctx(Some(wrong), Duration::from_millis(1500)),
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout, "{:?}", out.outcome);
    assert!(
        started.elapsed() < Duration::from_millis(3000),
        "took {:?}",
        started.elapsed()
    );

    let out = poll(
        "snmp_uptime",
        json!({"port": port}),
        &ctx(Some(v3("a-wrong-password")), secs(5)),
        None,
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{msg}");
    assert!(
        !msg.contains("a-wrong-password"),
        "secrets stay out of messages"
    );

    let unknown = Credential::SnmpV3 {
        username: "nobody".into(),
        level: SnmpV3Level::AuthPriv,
        auth_protocol: Some(SnmpAuthProtocol::Sha1),
        auth_password: Some(V3_AUTH_PASS.into()),
        priv_protocol: Some(SnmpPrivProtocol::Aes128),
        priv_password: Some(V3_PRIV_PASS.into()),
    };
    let out = poll(
        "snmp_uptime",
        json!({"port": port}),
        &ctx(Some(unknown), secs(5)),
        None,
    )
    .await;
    assert_eq!(
        failure(&out).0,
        FailureKind::AuthFailed,
        "{:?}",
        out.outcome
    );

    // And nothing listening at all.
    let dead = daemons::free_udp_port();
    let out = poll(
        "snmp_uptime",
        json!({"port": dead}),
        &ctx(Some(v2c()), Duration::from_millis(1200)),
        None,
    )
    .await;
    assert!(matches!(
        failure(&out).0,
        FailureKind::Timeout | FailureKind::Unreachable
    ));
}

// ---------------------------------------------------------------- ssh

fn key_cred(user: &str, pem: &str) -> Credential {
    Credential::SshKey {
        username: user.to_owned(),
        private_key: pem.to_owned(),
        passphrase: None,
    }
}

#[tokio::test]
async fn ssh_disk_and_load_against_a_real_sshd_with_key_auth() {
    let Some(sshd) = daemons::start_sshd(None, None).await else {
        return;
    };
    let c = ctx(Some(key_cred(&sshd.user, &sshd.good_key)), secs(10));
    let p = json!({"port": sshd.port});

    let out = poll("ssh_load", p.clone(), &c, None).await;
    assert!(value(&out, "load1") >= 0.0 && value(&out, "load15") >= 0.0);
    assert!(
        value(&out, "load_per_core") <= value(&out, "load5") + 1e-9,
        "at least one core"
    );
    assert_channels_declared("ssh_load", &out);
    let state = out.state.clone().expect("host key recorded");
    assert!(
        state["host_key"]
            .as_str()
            .is_some_and(|k| k.starts_with("SHA256:"))
    );

    let out = poll(
        "ssh_disk",
        json!({"port": sshd.port, "mount": "/"}),
        &c,
        None,
    )
    .await;
    assert!(value(&out, "total_bytes") > 0.0);
    assert!((0.0..=100.0).contains(&value(&out, "used_pct")));
    assert!(value(&out, "free_bytes") <= value(&out, "total_bytes"));
    assert_channels_declared("ssh_disk", &out);

    let out = poll(
        "ssh_disk",
        json!({"port": sshd.port, "mount": "/definitely/not/mounted"}),
        &c,
        None,
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("No such file") || msg.contains("not found"),
        "{msg}"
    );
}

#[tokio::test]
async fn ssh_rejected_key_wrong_user_and_dead_port() {
    let Some(sshd) = daemons::start_sshd(None, None).await else {
        return;
    };
    let p = json!({"port": sshd.port});
    let out = poll(
        "ssh_load",
        p.clone(),
        &ctx(Some(key_cred(&sshd.user, &sshd.bad_key)), secs(10)),
        None,
    )
    .await;
    assert_eq!(
        failure(&out).0,
        FailureKind::AuthFailed,
        "{:?}",
        out.outcome
    );

    let out = poll(
        "ssh_load",
        p.clone(),
        &ctx(Some(key_cred("no-such-user-xyz", &sshd.good_key)), secs(10)),
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);

    let broken = key_cred(
        &sshd.user,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n",
    );
    let out = poll("ssh_load", p, &ctx(Some(broken), secs(10)), None).await;
    assert_eq!(failure(&out).0, FailureKind::Config);

    let out = poll(
        "ssh_load",
        json!({"port": daemons::free_tcp_port()}),
        &ctx(Some(key_cred(&sshd.user, &sshd.good_key)), secs(5)),
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

#[tokio::test]
async fn ssh_host_key_is_recorded_on_first_use_and_a_change_fails_the_poll() {
    let Some(first) = daemons::start_sshd(None, None).await else {
        return;
    };
    let port = first.port;
    let c = ctx(Some(key_cred(&first.user, &first.good_key)), secs(10));
    let p = json!({"port": port});
    let ok = poll("ssh_load", p.clone(), &c, None).await;
    let recorded = ok.state.clone().expect("state");
    // Same server again: fine.
    let again = poll("ssh_load", p.clone(), &c, ok.state.clone()).await;
    assert!(again.outcome.is_ok());
    assert_eq!(again.state, Some(recorded.clone()));
    drop(first);

    // Another machine answers on the same address: new host key, but it knows our key.
    let Some(second) = daemons::start_sshd(None, Some(port)).await else {
        return;
    };
    // The replacement authorises its own freshly generated key; hand its key to the poller
    // so that only the host key differs between the two attempts.
    let c2 = ctx(Some(key_cred(&second.user, &second.good_key)), secs(10));
    let changed = poll("ssh_load", p.clone(), &c2, Some(recorded.clone())).await;
    let (kind, msg) = failure(&changed);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("host key changed"), "{msg}");
    assert_eq!(changed.state, Some(recorded), "the recorded key is kept");

    // Without a recorded key (the operator accepted the change) it trusts the new one.
    let accepted = poll("ssh_load", p, &c2, None).await;
    assert!(accepted.outcome.is_ok());
}

// ---------------------------------------------------------------- discovery

#[tokio::test]
async fn discovery_over_localhost_finds_the_daemons_and_is_idempotent() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    let Some(sshd) = daemons::start_sshd(None, None).await else {
        return;
    };
    let templates = Templates::load_embedded().expect("templates");
    let registry = Registry::new();
    let clients = Clients::system();

    let id = |n: u32| {
        format!("00000000-0000-0000-0000-{n:012}")
            .parse()
            .expect("id")
    };
    let mut req = DiscoveryRequest::new(LOCAL);
    req.snmp_port = snmpd.port;
    req.ssh_port = sshd.port;
    req.tcp_ports = vec![sshd.port, daemons::free_tcp_port()];
    req.snmp_credentials = vec![
        DiscoveryCredential {
            id: id(1),
            credential: Credential::SnmpV2c {
                community: "wrong".into(),
            },
        },
        DiscoveryCredential {
            id: id(2),
            credential: v3(V3_AUTH_PASS),
        },
        DiscoveryCredential {
            id: id(3),
            credential: v2c(),
        },
    ];
    req.ssh_credentials = vec![
        DiscoveryCredential {
            id: id(4),
            credential: key_cred(&sshd.user, &sshd.bad_key),
        },
        DiscoveryCredential {
            id: id(5),
            credential: key_cred(&sshd.user, &sshd.good_key),
        },
    ];
    req.check_timeout = secs(4);

    let fp = fingerprint(&clients, &req).await;
    assert!(fp.icmp.reachable, "{:?}", fp.checks);
    assert!(fp.port_open(sshd.port));
    let tcp = fp
        .tcp
        .iter()
        .find(|t| t.port == sshd.port)
        .expect("ssh port");
    assert!(
        tcp.banner
            .as_deref()
            .is_some_and(|b| b.starts_with("SSH-2.0")),
        "{tcp:?}"
    );
    let snmp = fp.snmp.as_ref().expect("snmp found");
    assert_eq!(
        (snmp.version.as_str(), snmp.credential_id),
        ("v3", id(2)),
        "v3 is tried first"
    );
    assert!(
        snmp.sys_object_id
            .as_deref()
            .is_some_and(|o| o.starts_with("1.3.6.1.4.1.8072"))
    );
    let ssh = fp.ssh.as_ref().expect("ssh found");
    assert_eq!(ssh.credential_id, id(5), "the rejected key is skipped");
    assert!(ssh.uname.starts_with("Linux"), "{}", ssh.uname);
    assert!(!ssh.mounts.is_empty());
    // Every attempt is accounted for, including the ones that failed.
    let failed: Vec<&str> = fp
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.check.as_str())
        .collect();
    assert!(
        failed.iter().any(|c| c.starts_with("tcp:")),
        "{:?}",
        fp.checks
    );
    assert!(
        fp.checks.iter().any(|c| c.check == "ssh" && !c.ok),
        "the bad key attempt is recorded"
    );

    let first = propose(&templates, &registry, &fp);
    assert_eq!(
        first.template.as_ref().map(|t| t.id.as_str()),
        Some("device.linux-net-snmp")
    );
    assert_eq!(
        first
            .protocol
            .as_ref()
            .map(|b| (b.protocol, b.label.as_str())),
        Some((Protocol::Snmp, "SNMP v3"))
    );
    assert!(first.sensors.len() >= 5);

    // Run it again, from scratch: the same sensors, nothing new to add.
    let second = propose(&templates, &registry, &fingerprint(&clients, &req).await);
    let keys = |p: &probeward_sensors::discovery::DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| s.identity_key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&first), keys(&second));
    let existing: Vec<ExistingSensor> = first
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let diff = diff_against_existing(&registry, &existing, &second);
    assert!(
        diff.to_add.is_empty() && diff.no_longer_proposed.is_empty(),
        "{diff:?}"
    );

    // Every sensor it proposes really polls, with the credential discovery said it needs.
    for s in &first.sensors {
        let credential = match s.credential {
            probeward_sensors::CredentialRequirement::None
            | probeward_sensors::CredentialRequirement::Secret
            | probeward_sensors::CredentialRequirement::OptionalSecret
            | probeward_sensors::CredentialRequirement::OptionalSnmp
            | probeward_sensors::CredentialRequirement::OptionalLogin
            | probeward_sensors::CredentialRequirement::OptionalTlsClient => None,
            probeward_sensors::CredentialRequirement::Login => {
                panic!(
                    "no mail or FTP target in the Linux discovery test, yet {} wants a login",
                    s.kind
                )
            }
            probeward_sensors::CredentialRequirement::Radius => {
                panic!(
                    "no RADIUS server in the Linux discovery test, yet {} wants one",
                    s.kind
                )
            }
            probeward_sensors::CredentialRequirement::Aws => {
                panic!(
                    "no AWS endpoint in the Linux discovery test, yet {} wants a key",
                    s.kind
                )
            }
            probeward_sensors::CredentialRequirement::Kubernetes => {
                panic!(
                    "no Kubernetes cluster in the Linux discovery test, yet {} wants a token",
                    s.kind
                )
            }
            probeward_sensors::CredentialRequirement::Snmp => Some(v3(V3_AUTH_PASS)),
            probeward_sensors::CredentialRequirement::Ssh => {
                Some(key_cred(&sshd.user, &sshd.good_key))
            }
            probeward_sensors::CredentialRequirement::Windows => {
                panic!(
                    "no WinRM target in the Linux discovery test, yet {} wants one",
                    s.kind
                )
            }
            probeward_sensors::CredentialRequirement::Vsphere => {
                panic!(
                    "no vSphere target in the Linux discovery test, yet {} wants one",
                    s.kind
                )
            }
        };
        let out = poll(&s.kind, s.params.clone(), &ctx(credential, secs(10)), None).await;
        assert!(
            out.outcome.is_ok(),
            "{} ({}) failed: {:?}",
            s.name,
            s.identity_key,
            out.outcome
        );
    }
}

#[tokio::test]
async fn scanning_a_range_over_the_real_stack() {
    let Some(snmpd) = daemons::start_snmpd().await else {
        return;
    };
    let templates = Templates::load_embedded().expect("templates");
    let registry = Registry::new();
    let mut req = DiscoveryRequest::new(LOCAL);
    req.snmp_port = snmpd.port;
    req.tcp_ports = vec![];
    req.snmp_credentials = vec![DiscoveryCredential {
        id: "00000000-0000-0000-0000-000000000001".parse().expect("id"),
        credential: v2c(),
    }];
    req.check_timeout = secs(3);
    let hosts = expand_range("127.0.0.1/32", 16).expect("range");
    let results = scan(&Clients::system(), &templates, &registry, hosts, &req, 8).await;
    assert_eq!(results.len(), 1);
    assert!(results[0].fingerprint.snmp.is_some());
    assert_eq!(
        results[0]
            .proposal
            .protocol
            .as_ref()
            .map(|b| b.label.as_str()),
        Some("SNMP v2c")
    );
}

// ---------------------------------------------------------------- ssh password auth

/// A real sshd run by an ordinary user cannot check passwords, so the password path is
/// exercised against a small in-process SSH server.
#[tokio::test]
async fn ssh_password_authentication_and_host_key_against_an_in_process_server() {
    let Some(sshd) = daemons::start_sshd(None, None).await else {
        return;
    };
    // Any OpenSSH private key will do as the mock server's host key.
    let host_key = sshd.good_key.clone();
    let server = common::mockssh::start(
        &host_key,
        "monitor",
        "correct-horse",
        vec![(
            "loadavg",
            "Welcome\nprobeward-begin\n0.50 1.00 1.50 1/10 99\n4\n",
        )],
    )
    .await;
    let pw = |p: &str| Credential::SshPassword {
        username: "monitor".into(),
        password: p.into(),
    };
    let params = json!({"port": server.port});

    let ok = poll(
        "ssh_load",
        params.clone(),
        &ctx(Some(pw("correct-horse")), secs(10)),
        None,
    )
    .await;
    assert_eq!(value(&ok, "load5"), 1.0);
    assert_eq!(value(&ok, "load_per_core"), 0.25);
    assert!(ok.state.as_ref().is_some_and(|s| s["host_key"].is_string()));

    let bad = poll(
        "ssh_load",
        params.clone(),
        &ctx(Some(pw("wrong-pw")), secs(10)),
        None,
    )
    .await;
    let (kind, msg) = failure(&bad);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(
        !msg.contains("wrong-pw"),
        "secrets stay out of messages: {msg}"
    );

    let changed = poll(
        "ssh_load",
        params,
        &ctx(Some(pw("correct-horse")), secs(10)),
        Some(json!({"host_key": "SHA256:not-the-key-this-server-has"})),
    )
    .await;
    assert!(failure(&changed).1.contains("host key changed"));
}

// ---------------------------------------------------------------- the missing-binary rule

/// Starts snmpd and stops it again. It also serves as the child of the next test, which runs
/// it with snmpd hidden.
#[tokio::test]
async fn helper_start_and_stop_snmpd() {
    let Some(d) = daemons::start_snmpd().await else {
        return;
    };
    assert!(d.port > 0);
}

#[test]
fn a_missing_daemon_binary_fails_loudly_unless_skipping_is_asked_for() {
    let exe = std::env::current_exe().expect("test binary");
    let run = |skip: bool| {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args([
            "--exact",
            "helper_start_and_stop_snmpd",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PROBEWARD_TEST_HIDE_BINARY", "snmpd")
        .env_remove("PROBEWARD_SKIP_DAEMON_TESTS");
        if skip {
            cmd.env("PROBEWARD_SKIP_DAEMON_TESTS", "1");
        }
        cmd.output().expect("run test binary")
    };
    let without = run(false);
    let text = String::from_utf8_lossy(&without.stderr).into_owned()
        + &String::from_utf8_lossy(&without.stdout);
    assert!(
        !without.status.success(),
        "must fail when snmpd is missing: {text}"
    );
    assert!(
        text.contains("snmpd is not available") && text.contains("Install net-snmp"),
        "{text}"
    );
    assert!(text.contains("PROBEWARD_SKIP_DAEMON_TESTS=1"), "{text}");

    let with = run(true);
    let text =
        String::from_utf8_lossy(&with.stderr).into_owned() + &String::from_utf8_lossy(&with.stdout);
    assert!(with.status.success(), "{text}");
    assert!(text.contains("SKIPPED"), "the skip is announced: {text}");
}
