//! WinRM against a real Windows machine.
//!
//! Set `PROBEWARD_TEST_WINRM_HOST` (address, optionally `address:port`),
//! `PROBEWARD_TEST_WINRM_USER` and `PROBEWARD_TEST_WINRM_PASSWORD` to run these. Without them
//! each test prints one line saying so and returns. Nothing here changes the target: every
//! request is a read-only WQL enumeration.
//!
//! `PROBEWARD_TEST_WQL` (and optionally `PROBEWARD_TEST_NS`) makes `record_raw` print the
//! decrypted responses to one query, which is how the fixtures in `fixtures/winrm` were
//! made before scrubbing.
//!
//! The suite logs in with Negotiate (NTLM against a machine outside a domain). Set
//! `PROBEWARD_TEST_WINRM_REALM` (the Active Directory domain's DNS name) and
//! `PROBEWARD_TEST_WINRM_HOSTNAME` (the machine's full DNS name, which names its service
//! principal) to run the same tests over Kerberos instead, and `PROBEWARD_TEST_WINRM_KDC`
//! (a domain controller's address) when this host cannot find one through DNS.

mod common;

use common::{channels, failure, message};
use probeward_model::{Credential, FailureKind, PollTarget, WindowsAuth};
use probeward_sensors::discovery::{DiscoveryCredential, DiscoveryRequest, fingerprint, propose};
use probeward_sensors::proto::Clients;
use probeward_sensors::proto::winrm::{self, WinrmClient, WinrmTarget, WqlQuery};
use probeward_sensors::templates::Templates;
use probeward_sensors::{PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;

struct Live {
    addr: SocketAddr,
    user: String,
    password: String,
    /// Set for the Kerberos run: the realm, the target's DNS name and, optionally, the KDC.
    kerberos: Option<(String, String, Option<String>)>,
}

fn live(test: &str) -> Option<Live> {
    let host = std::env::var("PROBEWARD_TEST_WINRM_HOST").ok();
    let user = std::env::var("PROBEWARD_TEST_WINRM_USER").ok();
    let password = std::env::var("PROBEWARD_TEST_WINRM_PASSWORD").ok();
    let (Some(host), Some(user), Some(password)) = (host, user, password) else {
        println!(
            "{test}: PROBEWARD_TEST_WINRM_HOST/USER/PASSWORD not set, live WinRM test not run"
        );
        return None;
    };
    let addr = host
        .parse::<SocketAddr>()
        .or_else(|_| format!("{host}:5985").parse::<SocketAddr>())
        .expect("PROBEWARD_TEST_WINRM_HOST must be an IP address, optionally with a port");
    let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    let kerberos = match (
        var("PROBEWARD_TEST_WINRM_REALM"),
        var("PROBEWARD_TEST_WINRM_HOSTNAME"),
    ) {
        (Some(realm), Some(host)) => Some((realm, host, var("PROBEWARD_TEST_WINRM_KDC"))),
        (None, None) => None,
        _ => panic!("set both PROBEWARD_TEST_WINRM_REALM and _HOSTNAME for Kerberos, or neither"),
    };
    Some(Live {
        addr,
        user,
        password,
        kerberos,
    })
}

fn credential(l: &Live, password: &str) -> Credential {
    Credential::Windows {
        username: l.user.clone(),
        password: password.to_owned(),
        domain: None,
        realm: l.kerberos.as_ref().map(|k| k.0.clone()),
        kdc: l.kerberos.as_ref().and_then(|k| k.2.clone()),
        auth: if l.kerberos.is_some() {
            WindowsAuth::Kerberos
        } else {
            WindowsAuth::Negotiate
        },
        tls_accept_self_signed: false,
    }
}

fn hostname(l: &Live) -> Option<String> {
    l.kerberos.as_ref().map(|k| k.1.clone())
}

fn target(l: &Live) -> WinrmTarget {
    WinrmTarget {
        addr: l.addr,
        host: hostname(l),
        https: false,
        accept_self_signed: false,
        credential: credential(l, &l.password),
        timeout: Duration::from_secs(20),
    }
}

fn id(n: u128) -> probeward_model::CredentialId {
    format!("00000000-0000-0000-0000-{n:012}")
        .parse()
        .expect("valid uuid")
}

fn ctx(l: &Live, credential: Credential) -> PollContext {
    PollContext {
        target: PollTarget {
            address: l.addr.ip(),
            hostname: hostname(l),
        },
        credential: Some(credential),
        timeout: Duration::from_secs(30),
        now: chrono::Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(l: &Live, kind: &str, mut params: Value, previous: Option<Value>) -> PollOutput {
    if l.addr.port() != 5985 {
        params["port"] = json!(l.addr.port());
    }
    let sensor = Registry::new()
        .build(kind, &params)
        .unwrap_or_else(|e| panic!("{e}"));
    sensor
        .poll(&ctx(l, credential(l, &l.password)), previous)
        .await
}

fn ok(kind: &str, out: &PollOutput) {
    assert!(out.outcome.is_ok(), "{kind}: {:?}", out.outcome);
    common::assert_channels_declared(kind, out);
    println!("{kind}: {} {:?}", message(out), channels(out));
}

/// Like [`ok`], for the sensors whose channels the parameters name: only the channel their
/// template declares is checked against it.
fn ok_custom(kind: &str, fixed_channel: &str, out: &PollOutput) {
    assert!(out.outcome.is_ok(), "{kind}: {:?}", out.outcome);
    assert!(
        channels(out).contains_key(fixed_channel),
        "{kind} did not report {fixed_channel}"
    );
    println!("{kind}: {} {:?}", message(out), channels(out));
}

fn value(out: &PollOutput, key: &str) -> f64 {
    common::value(out, key)
}

#[tokio::test]
async fn every_windows_sensor_polls_through_the_registry() {
    let Some(l) = live("every_windows_sensor_polls_through_the_registry") else {
        return;
    };

    let first = poll(&l, "win_cpu", json!({"per_core": true}), None).await;
    ok("win_cpu", &first);
    assert!(common::is_unknown(&first, "cpu_pct"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let second = poll(
        &l,
        "win_cpu",
        json!({"per_core": true}),
        first.state.clone(),
    )
    .await;
    ok("win_cpu", &second);
    let cpu = value(&second, "cpu_pct");
    assert!((0.0..=100.0).contains(&cpu), "{cpu}");
    assert!(value(&second, "core_max_pct") >= value(&second, "core_min_pct"));

    let mem = poll(&l, "win_memory", json!({}), None).await;
    ok("win_memory", &mem);
    assert!(value(&mem, "total_bytes") > 512.0 * 1024.0 * 1024.0);
    assert!((0.0..=100.0).contains(&value(&mem, "used_pct")));
    assert!(value(&mem, "commit_limit_bytes") >= value(&mem, "commit_bytes"));

    let disk = poll(&l, "win_disk", json!({"volume": "C:"}), None).await;
    ok("win_disk", &disk);
    assert!(value(&disk, "total_bytes") > value(&disk, "free_bytes"));

    let svc = poll(&l, "win_service", json!({"name": "WinRM"}), None).await;
    ok("win_service", &svc);
    // WinRM is running: it is answering this very query.
    assert_eq!(value(&svc, "state"), 4.0);
    assert_eq!(common::verdict(&svc), None);

    let all = poll(&l, "win_services", json!({}), None).await;
    ok("win_services", &all);
    assert!(value(&all, "running") > 10.0);
    // A stopped automatic service is a finding on any machine, so only the shape is checked.
    let stopped = poll(
        &l,
        "win_services",
        json!({"include_delayed": true, "exclude": []}),
        None,
    )
    .await;
    ok("win_services", &stopped);
    assert!(value(&stopped, "not_running") >= value(&all, "not_running"));

    let up = poll(&l, "win_uptime", json!({}), None).await;
    ok("win_uptime", &up);
    assert!(value(&up, "uptime_s") > 0.0);
    let up2 = poll(&l, "win_uptime", json!({}), up.state.clone()).await;
    assert_eq!(value(&up2, "restarted"), 0.0);

    let ev = poll(
        &l,
        "win_eventlog",
        json!({"levels": ["error", "warning"]}),
        None,
    )
    .await;
    ok("win_eventlog", &ev);
    // History is not counted on the first poll.
    assert!(common::is_unknown(&ev, "events"));
    let ev2 = poll(
        &l,
        "win_eventlog",
        json!({"levels": ["error", "warning"]}),
        ev.state.clone(),
    )
    .await;
    ok("win_eventlog", &ev2);
    assert!(value(&ev2, "events") >= 0.0);

    let upd = poll(&l, "win_update_age", json!({}), None).await;
    ok("win_update_age", &upd);
    assert!(value(&upd, "installed_updates") >= 1.0);
    assert!(message(&upd).contains("cannot be seen through WQL"));
}

/// The instance names a counter class lists on the target, without the totals.
async fn instances(l: &Live, class: &str) -> Vec<String> {
    let r = winrm::SystemWinrm::default()
        .query(
            &target(l),
            &[WqlQuery::cimv2(format!("SELECT Name FROM {class}"))],
        )
        .await
        .expect("login works");
    r[0].as_ref()
        .expect("the class exists")
        .iter()
        .filter_map(|o| o.text("Name"))
        .filter(|n| *n != "_Total")
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn adapter_traffic_rates_over_two_live_polls() {
    let Some(l) = live("adapter_traffic_rates_over_two_live_polls") else {
        return;
    };
    let names = instances(&l, "Win32_PerfRawData_Tcpip_NetworkInterface").await;
    assert!(!names.is_empty());
    println!("adapter instances: {names:?}");
    // Discovery's choice, which is what a sensor from the template would watch.
    let mut req = DiscoveryRequest::new(l.addr.ip());
    req.hostname = hostname(&l);
    req.winrm_http_port = l.addr.port();
    req.tcp_ports = vec![l.addr.port()];
    req.windows_credentials = vec![DiscoveryCredential {
        id: id(2),
        credential: credential(&l, &l.password),
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let adapters = fp.winrm.expect("WinRM finding").adapters;
    assert!(!adapters.is_empty());
    for adapter in &adapters {
        assert!(
            names.contains(adapter),
            "{adapter} is not a counter instance"
        );
        let params = json!({ "adapter": adapter });
        let first = poll(&l, "win_net", params.clone(), None).await;
        ok("win_net", &first);
        assert!(common::is_unknown(&first, "in_bps"));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let second = poll(&l, "win_net", params, first.state.clone()).await;
        ok("win_net", &second);
        for key in [
            "in_bps",
            "out_bps",
            "in_errors_ps",
            "out_errors_ps",
            "in_discards_ps",
            "out_discards_ps",
            "in_packets_ps",
            "out_packets_ps",
        ] {
            let v = value(&second, key);
            assert!(v >= 0.0 && v.is_finite(), "{key}: {v}");
        }
        // The polls themselves cross the adapter, so packets must have moved.
        assert!(value(&second, "in_packets_ps") > 0.0);
        let speed = value(&second, "speed_bps");
        assert!(speed >= 1e6, "{speed}");
        let used = value(&second, "utilisation_pct");
        assert!((0.0..=100.0).contains(&used), "{used}");
    }
    // The name Windows shows in its adapter list reaches the same counters.
    let listed = adapters[0]
        .replace('[', "(")
        .replace(']', ")")
        .replace('_', "/");
    let by_list_name = poll(&l, "win_net", json!({ "adapter": listed }), None).await;
    ok("win_net", &by_list_name);
    let missing = poll(&l, "win_net", json!({"adapter": "No such adapter"}), None).await;
    let (kind, msg) = failure(&missing);
    println!("missing adapter: {msg}");
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains(&adapters[0]), "{msg}");
}

#[tokio::test]
async fn disk_activity_rates_over_two_live_polls() {
    let Some(l) = live("disk_activity_rates_over_two_live_polls") else {
        return;
    };
    let mut disks = vec![("C:".to_owned(), "logical")];
    let physical = instances(&l, "Win32_PerfRawData_PerfDisk_PhysicalDisk").await;
    println!("physical disks: {physical:?}");
    disks.extend(physical.into_iter().map(|n| (n, "physical")));
    disks.push(("_Total".to_owned(), "logical"));
    for (disk, class) in disks {
        let params = json!({ "disk": disk, "class": class });
        let first = poll(&l, "win_disk_io", params.clone(), None).await;
        ok("win_disk_io", &first);
        assert!(common::is_unknown(&first, "busy_pct"));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let second = poll(&l, "win_disk_io", params, first.state.clone()).await;
        ok("win_disk_io", &second);
        for key in [
            "read_bytes_ps",
            "write_bytes_ps",
            "reads_ps",
            "writes_ps",
            "queue_length",
        ] {
            let v = value(&second, key);
            assert!(v >= 0.0 && v.is_finite(), "{disk} {key}: {v}");
        }
        let busy = value(&second, "busy_pct");
        assert!((0.0..=100.0).contains(&busy), "{disk}: {busy}");
    }
    let missing = poll(&l, "win_disk_io", json!({"disk": "Q:"}), None).await;
    let (kind, msg) = failure(&missing);
    println!("missing disk: {msg}");
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("C:"), "{msg}");
}

/// Whether the machine under test has a server role the test is about, from
/// `PROBEWARD_TEST_WINRM_ROLES` (a comma-separated list of `iis`, `sql` and `ad`). A machine
/// without the role would fail these tests for the right reason, so they run only when told
/// the role is there.
fn has_role(role: &str) -> bool {
    std::env::var("PROBEWARD_TEST_WINRM_ROLES")
        .is_ok_and(|v| v.split(',').any(|r| r.trim().eq_ignore_ascii_case(role)))
}

#[tokio::test]
async fn iis_over_two_live_polls() {
    let Some(l) = live("iis_over_two_live_polls") else {
        return;
    };
    if !has_role("iis") {
        println!("iis_over_two_live_polls: PROBEWARD_TEST_WINRM_ROLES lacks iis, not run");
        return;
    }
    let first = poll(&l, "win_iis", json!({}), None).await;
    ok("win_iis", &first);
    assert_eq!(value(&first, "w3svc_state"), 4.0);
    assert!(common::is_unknown(&first, "requests_ps"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = poll(&l, "win_iis", json!({}), first.state.clone()).await;
    ok("win_iis", &second);
    for key in [
        "requests_ps",
        "in_bps",
        "out_bps",
        "not_found_ps",
        "connections",
    ] {
        let v = value(&second, key);
        assert!(v >= 0.0 && v.is_finite(), "{key}: {v}");
    }
    assert!(value(&second, "pools") >= 1.0);
    assert_eq!(
        value(&second, "pools_not_running"),
        0.0,
        "{}",
        message(&second)
    );

    let missing = poll(&l, "win_iis", json!({"site": "No such site"}), None).await;
    let (kind, msg) = failure(&missing);
    println!("missing site: {msg}");
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("_Total"), "{msg}");
}

#[tokio::test]
async fn sql_server_over_two_live_polls() {
    let Some(l) = live("sql_server_over_two_live_polls") else {
        return;
    };
    if !has_role("sql") {
        println!("sql_server_over_two_live_polls: PROBEWARD_TEST_WINRM_ROLES lacks sql, not run");
        return;
    }
    let params = json!({"databases": ["master", "tempdb", "pw_no_such_database"]});
    let first = poll(&l, "win_sqlserver", params.clone(), None).await;
    ok("win_sqlserver", &first);
    assert_eq!(value(&first, "service_state"), 4.0);
    assert_eq!(value(&first, "databases_missing"), 1.0);
    assert!(common::is_unknown(&first, "batch_requests_ps"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = poll(&l, "win_sqlserver", params, first.state.clone()).await;
    ok("win_sqlserver", &second);
    for key in [
        "batch_requests_ps",
        "deadlocks_ps",
        "connections",
        "blocked_processes",
    ] {
        let v = value(&second, key);
        assert!(v >= 0.0 && v.is_finite(), "{key}: {v}");
    }
    let hit = value(&second, "buffer_cache_hit_pct");
    assert!((0.0..=100.0).contains(&hit), "{hit}");
    assert!(value(&second, "page_life_expectancy_s") > 0.0);
    assert!(value(&second, "databases") >= 4.0);
}

/// Read-only: it reports what the controller says and asserts only that the answer has the
/// right shape. `PROBEWARD_TEST_AD_EXPECT` (`healthy` or `broken`) says what the lab is in,
/// for the runs that break replication on purpose.
#[tokio::test]
async fn ad_replication_of_a_live_controller() {
    let Some(l) = live("ad_replication_of_a_live_controller") else {
        return;
    };
    if !has_role("ad") {
        println!(
            "ad_replication_of_a_live_controller: PROBEWARD_TEST_WINRM_ROLES lacks ad, not run"
        );
        return;
    }
    let out = poll(&l, "win_ad_replication", json!({}), None).await;
    ok("win_ad_replication", &out);
    assert!(value(&out, "links") >= 1.0);
    match std::env::var("PROBEWARD_TEST_AD_EXPECT").as_deref() {
        Ok("broken") => {
            let age = value(&out, "last_success_age_s");
            let failing = value(&out, "failing_links");
            assert!(failing > 0.0 || age > 60.0, "failing {failing}, age {age}");
        }
        Ok("healthy") => {
            assert_eq!(value(&out, "failing_links"), 0.0, "{}", message(&out));
            assert!(
                value(&out, "last_success_age_s") < 3600.0,
                "{}",
                message(&out)
            );
        }
        _ => {}
    }
    let none = poll(
        &l,
        "win_ad_replication",
        json!({"partner": "no-such-dc"}),
        None,
    )
    .await;
    let (kind, msg) = failure(&none);
    println!("unknown partner: {msg}");
    assert_eq!(kind, FailureKind::Config);
}

#[tokio::test]
async fn a_wrong_password_is_an_authentication_failure() {
    let Some(l) = live("a_wrong_password_is_an_authentication_failure") else {
        return;
    };
    let sensor = Registry::new()
        .build("win_memory", &json!({}))
        .expect("build");
    let out = sensor
        .poll(
            &ctx(&l, credential(&l, "definitely-not-the-password")),
            None,
        )
        .await;
    let (kind, msg) = failure(&out);
    println!("wrong password: {msg}");
    assert_eq!(kind, FailureKind::AuthFailed, "{msg}");
    // NTLM learns it from the target, Kerberos from the domain controller before any request.
    let expected = if l.kerberos.is_some() {
        "the KDC rejected the password"
    } else {
        "rejected the Windows credential"
    };
    assert!(msg.contains(expected), "{msg}");
    assert!(!msg.contains("definitely-not-the-password"));
}

#[tokio::test]
async fn a_class_that_does_not_exist_is_a_configuration_failure() {
    let Some(l) = live("a_class_that_does_not_exist_is_a_configuration_failure") else {
        return;
    };
    let r = winrm::SystemWinrm::default()
        .query(
            &target(&l),
            &[
                WqlQuery::cimv2("SELECT Name FROM Win32_NoSuchClass"),
                WqlQuery {
                    namespace: "root/nosuchnamespace".into(),
                    wql: "SELECT * FROM Win32_OperatingSystem".into(),
                    limit: None,
                },
                WqlQuery::cimv2("SELEKT nonsense"),
                // The session survives the faults above.
                WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem"),
            ],
        )
        .await
        .expect("login works");
    let class = r[0].as_ref().expect_err("no such class");
    println!("wrong class: {class}");
    assert_eq!(class.kind, FailureKind::Config);
    assert!(class.message.contains("class does not exist"), "{class}");
    let ns = r[1].as_ref().expect_err("no such namespace");
    println!("wrong namespace: {ns}");
    assert_eq!(ns.kind, FailureKind::Config);
    assert!(ns.message.contains("namespace"), "{ns}");
    let bad = r[2].as_ref().expect_err("bad WQL");
    println!("bad WQL: {bad}");
    assert_eq!(bad.kind, FailureKind::Config);
    assert!(r[3].as_ref().is_ok_and(|o| o.len() == 1), "{:?}", r[3]);

    let svc = poll(
        &l,
        "win_service",
        json!({"name": "NoSuchServiceHere"}),
        None,
    )
    .await;
    assert_eq!(failure(&svc).0, FailureKind::Config);
}

#[tokio::test]
async fn a_closed_port_is_unreachable_and_a_filtered_one_times_out() {
    let Some(l) = live("a_closed_port_is_unreachable_and_a_filtered_one_times_out") else {
        return;
    };
    // The Windows firewall drops connections to ports it does not allow, so a closed port
    // on the target never answers: that is a timeout, as for the TCP port sensor.
    let sensor = Registry::new()
        .build("win_memory", &json!({"port": 5999}))
        .expect("build");
    let mut c = ctx(&l, credential(&l, &l.password));
    c.timeout = Duration::from_secs(5);
    let out = sensor.poll(&c, None).await;
    let (kind, msg) = failure(&out);
    println!("filtered port: {msg}");
    assert_eq!(kind, FailureKind::Timeout, "{msg}");
    assert!(msg.contains("filtered by a firewall"), "{msg}");

    // A port that refuses the connection (a host with no firewall in the way) is
    // unreachable. No local service listens on this port.
    let refused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = refused.local_addr().expect("addr").port();
    drop(refused);
    let sensor = Registry::new()
        .build("win_memory", &json!({ "port": port }))
        .expect("build");
    c.target.address = "127.0.0.1".parse().expect("ip");
    let out = sensor.poll(&c, None).await;
    let (kind, msg) = failure(&out);
    println!("refused port: {msg}");
    assert_eq!(kind, FailureKind::Unreachable, "{msg}");
}

#[tokio::test]
async fn discovery_with_the_credential_proposes_the_windows_template() {
    let Some(l) = live("discovery_with_the_credential_proposes_the_windows_template") else {
        return;
    };
    let clients = Clients::system();
    let mut req = DiscoveryRequest::new(l.addr.ip());
    req.hostname = hostname(&l);
    req.winrm_http_port = l.addr.port();
    req.tcp_ports = vec![l.addr.port()];
    req.windows_credentials = vec![
        DiscoveryCredential {
            id: id(1),
            credential: credential(&l, "wrong-password"),
        },
        DiscoveryCredential {
            id: id(2),
            credential: credential(&l, &l.password),
        },
    ];
    let fp = fingerprint(&clients, &req).await;
    for c in &fp.checks {
        println!("{} {} {}", c.check, c.ok, c.detail);
    }
    let w = fp.winrm.as_ref().expect("WinRM finding");
    assert_eq!(w.credential_id, id(2));
    assert!(w.caption.contains("Windows"), "{}", w.caption);
    assert!(w.volumes.iter().any(|v| v == "C:"), "{:?}", w.volumes);
    assert!(
        !w.adapters.is_empty(),
        "no connected physical adapter found"
    );
    println!("adapters: {:?}", w.adapters);
    println!("role services: {:?}", w.services);

    let templates = Templates::load_embedded().expect("templates");
    let registry = Registry::new();
    let p = propose(&templates, &registry, &fp);
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.windows-winrm")
    );
    assert_eq!(p.protocol.as_ref().map(|b| b.label.as_str()), Some("WinRM"));
    let kinds: Vec<&str> = p.sensors.iter().map(|s| s.kind.as_str()).collect();
    for k in [
        "win_cpu",
        "win_memory",
        "win_uptime",
        "win_disk",
        "win_net",
        "win_services",
        "win_eventlog",
        "win_update_age",
    ] {
        assert!(kinds.contains(&k), "{k} not proposed: {kinds:?}");
    }
    println!(
        "proposed {} sensors: {}",
        p.sensors.len(),
        p.sensors
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    // One summary sensor instead of one per service; role services only on servers. A server
    // with roles also gets one sensor per role service and per role, which the cap leaves out.
    let per_role = [
        "win_service",
        "win_iis",
        "win_sqlserver",
        "win_ad_replication",
    ];
    let base = kinds.iter().filter(|k| !per_role.contains(k)).count();
    assert!(base <= 15, "{base}: {kinds:?}");
    if w.product_type == Some(1) {
        assert!(p.sensors.len() <= 15, "{}", p.sensors.len());
        assert!(!kinds.contains(&"win_service"), "{kinds:?}");
    }
}

/// What the proposed Windows sensors cost on the wire, polled once each with a fresh login
/// per poll and then with sessions kept between polls. Prints the numbers. The counters are
/// process-wide, so run it on its own (`--exact`) for clean figures.
#[tokio::test]
async fn what_one_round_of_the_proposed_sensors_costs() {
    let Some(l) = live("what_one_round_of_the_proposed_sensors_costs") else {
        return;
    };
    let mut req = DiscoveryRequest::new(l.addr.ip());
    req.hostname = hostname(&l);
    req.winrm_http_port = l.addr.port();
    req.tcp_ports = vec![l.addr.port()];
    req.windows_credentials = vec![DiscoveryCredential {
        id: id(2),
        credential: credential(&l, &l.password),
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let templates = Templates::load_embedded().expect("templates");
    let registry = Registry::new();
    let p = propose(&templates, &registry, &fp);
    let sensors: Vec<_> = p
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("win_"))
        .map(|s| {
            let mut params = s.params.clone();
            if l.addr.port() != 5985 {
                params["port"] = json!(l.addr.port());
            }
            (
                s.name.clone(),
                registry.build(&s.kind, &params).expect("build"),
            )
        })
        .collect();
    assert!(!sensors.is_empty());

    for (label, client) in [
        ("fresh login per poll", winrm::SystemWinrm::without_reuse()),
        ("sessions kept", winrm::SystemWinrm::default()),
    ] {
        let mut clients = Clients::system();
        clients.winrm = std::sync::Arc::new(client);
        let mut c = ctx(&l, credential(&l, &l.password));
        c.clients = clients;
        // The first round warms up (and, with reuse, logs in); the second is the steady state
        // a sensor sees between its polls.
        let mut state: Vec<Option<Value>> = vec![None; sensors.len()];
        for round in 0..2 {
            let before = winrm::wire_counts();
            let started = std::time::Instant::now();
            let mut each = Vec::new();
            for (i, (name, s)) in sensors.iter().enumerate() {
                let t = std::time::Instant::now();
                let out = s.poll(&c, state[i].take()).await;
                assert!(out.outcome.is_ok(), "{name}: {:?}", out.outcome);
                state[i] = out.state;
                each.push(format!("{name} {} ms", t.elapsed().as_millis()));
            }
            println!("  {}", each.join(", "));
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            let d = winrm::wire_counts() - before;
            let n = sensors.len() as f64;
            println!(
                "{label}, round {}: {} polls, per poll {:.2} TCP connects, {:.2} logins, \
                 {:.2} HTTP requests, {:.1} ms",
                round + 1,
                sensors.len(),
                d.tcp_connects as f64 / n,
                d.logins as f64 / n,
                d.http_requests as f64 / n,
                ms / n
            );
        }
    }
}

#[tokio::test]
async fn win_perf_reads_formatted_and_raw_counters() {
    let Some(l) = live("win_perf_reads_formatted_and_raw_counters") else {
        return;
    };

    // A formatted class of a single instance, read directly.
    let memory = json!({
        "class": "Win32_PerfFormattedData_PerfOS_Memory",
        "counters": [
            {"key": "available_mb", "property": "AvailableMBytes", "unit": "MB"},
            {"key": "committed", "property": "CommittedBytes", "unit": "B"},
        ]
    });
    let out = poll(&l, "win_perf", memory, None).await;
    ok_custom("win_perf memory", "counters_read", &out);
    assert!(value(&out, "available_mb") > 0.0);
    assert!(value(&out, "committed") > 0.0);
    assert_eq!(value(&out, "counters_read"), 2.0);

    // A formatted class with an instance chosen by name.
    let processor = json!({
        "class": "Win32_PerfFormattedData_PerfOS_Processor",
        "instance": "_Total",
        "counters": [{"key": "busy", "property": "PercentProcessorTime", "unit": "%"}]
    });
    let out = poll(&l, "win_perf", processor, None).await;
    ok_custom("win_perf processor", "counters_read", &out);
    assert!((0.0..=100.0).contains(&value(&out, "busy")));

    // A raw class: a rate and a percentage need two polls, and the first one is not a failure.
    let disk = json!({
        "class": "Win32_PerfRawData_PerfDisk_PhysicalDisk",
        "instance": "_Total",
        "counters": [
            {"key": "write_bps", "property": "DiskWriteBytesPerSec", "mode": "rate", "unit": "B/s"},
            {"key": "disk_busy", "property": "PercentDiskTime", "mode": "percent", "unit": "%"},
        ]
    });
    let first = poll(&l, "win_perf", disk.clone(), None).await;
    ok_custom("win_perf disk", "counters_read", &first);
    assert!(common::is_unknown(&first, "write_bps"));
    assert!(first.state.is_some());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = poll(&l, "win_perf", disk, first.state.clone()).await;
    ok_custom("win_perf disk", "counters_read", &second);
    assert!(value(&second, "write_bps") >= 0.0);
    assert!(value(&second, "disk_busy") >= 0.0);

    // The idle timer of the raw processor class, turned into a busy share.
    let cpu = json!({
        "class": "Win32_PerfRawData_PerfOS_Processor",
        "instance": "_Total",
        "counters": [{"key": "busy", "property": "PercentProcessorTime", "mode": "percent",
                      "scale": -1.0, "offset": 100.0, "unit": "%"}]
    });
    let first = poll(&l, "win_perf", cpu.clone(), None).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let second = poll(&l, "win_perf", cpu, first.state).await;
    ok_custom("win_perf raw cpu", "counters_read", &second);
    assert!((0.0..=100.0).contains(&value(&second, "busy")));
}

#[tokio::test]
async fn win_perf_failures_on_a_real_target() {
    let Some(l) = live("win_perf_failures_on_a_real_target") else {
        return;
    };
    let counter = json!([{"key": "busy", "property": "PercentProcessorTime"}]);
    let cases = [
        (
            "several instances without a choice",
            json!({"class": "Win32_PerfFormattedData_PerfOS_Processor", "counters": counter}),
            "several instances",
        ),
        (
            "an instance that is not there",
            json!({"class": "Win32_PerfFormattedData_PerfOS_Processor", "instance": "no-such-instance",
                   "counters": counter}),
            "does not exist",
        ),
        (
            "a property the class does not have",
            json!({"class": "Win32_PerfFormattedData_PerfOS_Memory",
                   "counters": [{"key": "x", "property": "NoSuchProperty"}]}),
            "WQL",
        ),
        (
            "a class that does not exist",
            json!({"class": "Win32_PerfFormattedData_NoSuch_Class", "counters": counter}),
            "class does not exist",
        ),
    ];
    for (what, params, expected) in cases {
        let out = poll(&l, "win_perf", params, None).await;
        let (kind, msg) = failure(&out);
        println!("win_perf, {what}: {msg}");
        assert_eq!(kind, FailureKind::Config, "{what}: {msg}");
        assert!(msg.contains(expected), "{what}: {msg}");
    }
    // A hostile instance is quoted, not run: it finds nothing.
    let hostile = json!({"class": "Win32_PerfFormattedData_PerfOS_Processor",
        "instance": "x' OR Name LIKE '%", "counters": counter});
    let (kind, msg) = failure(&poll(&l, "win_perf", hostile, None).await);
    assert_eq!(kind, FailureKind::Config, "{msg}");
    assert!(msg.contains("does not exist"), "{msg}");
}

#[tokio::test]
async fn win_wql_reads_rows_by_key_and_in_other_namespaces() {
    let Some(l) = live("win_wql_reads_rows_by_key_and_in_other_namespaces") else {
        return;
    };

    // The row of one volume, found by its key in the rows the query returns.
    let disk = json!({
        "query": "SELECT DeviceID,DriveType,FileSystem,FreeSpace,Size FROM Win32_LogicalDisk",
        "key_property": "DeviceID", "key_value": "c:",
        "channels": [
            {"key": "free", "property": "FreeSpace", "unit": "B"},
            {"key": "size", "property": "Size", "unit": "B"},
            {"key": "type", "property": "DriveType", "expected": 3},
        ]
    });
    let out = poll(&l, "win_wql", disk, None).await;
    ok_custom("win_wql disk", "values_read", &out);
    assert!(value(&out, "size") > value(&out, "free"));
    assert_eq!(value(&out, "type"), 3.0);
    assert_eq!(common::verdict(&out), None);

    // The first row, with a text state mapped to a number.
    let service = json!({
        "query": "SELECT Name,State,ProcessId FROM Win32_Service WHERE Name='WinRM'",
        "channels": [
            {"key": "state", "property": "State",
             "value_map": [{"from": "Stopped", "to": 1}, {"from": "Running", "to": 4}]},
            {"key": "pid", "property": "ProcessId"},
        ]
    });
    let out = poll(&l, "win_wql", service, None).await;
    ok_custom("win_wql service", "values_read", &out);
    assert_eq!(value(&out, "state"), 4.0);

    // Another namespace, written with backslashes, and a boolean property.
    let storage = json!({
        "query": "SELECT Number,Size,HealthStatus,IsOffline FROM MSFT_Disk",
        "namespace": r"root\Microsoft\Windows\Storage",
        "channels": [
            {"key": "health", "property": "HealthStatus", "expected": 0},
            {"key": "offline", "property": "IsOffline", "expected": false,
             "value_map": [{"from": false, "to": 0}, {"from": true, "to": 1}]},
        ]
    });
    let out = poll(&l, "win_wql", storage, None).await;
    ok_custom("win_wql storage", "values_read", &out);
    assert_eq!(value(&out, "offline"), 0.0);
    assert_eq!(common::verdict(&out), None);

    // A value that is not what was expected makes the sensor Down, and says so.
    let wrong = json!({
        "query": "SELECT Name,State FROM Win32_Service WHERE Name='WinRM'",
        "channels": [{"key": "state", "property": "State", "expected": "Stopped",
                      "value_map": [{"from": "Running", "to": 4}]}]
    });
    let out = poll(&l, "win_wql", wrong, None).await;
    assert_eq!(common::verdict(&out), Some(probeward_model::Health::Down));
    println!("win_wql unexpected: {}", message(&out));
    assert!(message(&out).contains("State is Running but Stopped was expected"));
}

#[tokio::test]
async fn win_wql_failures_on_a_real_target() {
    let Some(l) = live("win_wql_failures_on_a_real_target") else {
        return;
    };
    let channel = json!([{"key": "v", "property": "ProcessId", "required": false}]);
    // A control that works, so the failures below are about their queries and not the setup.
    let control = json!({"query": "SELECT Name,ProcessId FROM Win32_Service", "channels": channel,
        "key_property": "Name", "key_value": "WinRM"});
    ok_custom(
        "win_wql control",
        "values_read",
        &poll(&l, "win_wql", control, None).await,
    );
    let cases = [
        (
            "a class that does not exist",
            json!({"query": "SELECT Name,ProcessId FROM Win32_NoSuchClass", "channels": channel}),
            "class does not exist",
        ),
        (
            "a namespace that does not exist",
            json!({"query": "SELECT Name,ProcessId FROM Win32_Service", "namespace": "root\\nosuchplace",
                   "channels": channel}),
            "namespace",
        ),
        (
            "a query with no rows",
            json!({"query": "SELECT Name,ProcessId FROM Win32_Service WHERE Name='NoSuchServiceHere'",
                   "channels": channel}),
            "returned no rows",
        ),
        (
            "a key that no row has",
            json!({"query": "SELECT Name,ProcessId FROM Win32_Service", "channels": channel,
                   "key_property": "Name", "key_value": "NoSuchServiceHere"}),
            "equal to NoSuchServiceHere",
        ),
    ];
    for (what, params, expected) in cases {
        let out = poll(&l, "win_wql", params, None).await;
        let (kind, msg) = failure(&out);
        println!("win_wql, {what}: {msg}");
        assert_eq!(kind, FailureKind::Config, "{what}: {msg}");
        assert!(msg.contains(expected), "{what}: {msg}");
    }
    let missing = json!({"query": "SELECT NoSuchProperty FROM Win32_OperatingSystem",
        "channels": [{"key": "v", "property": "NoSuchProperty"}]});
    let (kind, msg) = failure(&poll(&l, "win_wql", missing, None).await);
    println!("win_wql, a property that does not exist: {msg}");
    assert_eq!(kind, FailureKind::Config, "{msg}");

    // A query that is not one SELECT never reaches the target: the registry refuses it.
    let registry = Registry::new();
    for query in [
        "SELECT Name,ProcessId FROM Win32_Service; SELECT Name FROM Win32_Process",
        "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        "ASSOCIATORS OF {Win32_Service.Name='WinRM'}",
    ] {
        let params = json!({"query": query, "channels": channel});
        assert!(registry.build("win_wql", &params).is_err(), "{query}");
    }
}

#[tokio::test]
async fn win_perf_and_win_wql_report_a_wrong_password() {
    let Some(l) = live("win_perf_and_win_wql_report_a_wrong_password") else {
        return;
    };
    let registry = Registry::new();
    let perf = json!({"class": "Win32_PerfFormattedData_PerfOS_Memory",
        "counters": [{"key": "a", "property": "AvailableMBytes"}]});
    let wql = json!({"query": "SELECT Name FROM Win32_Service WHERE Name='WinRM'",
        "channels": [{"key": "v", "property": "Name", "required": false}]});
    for (kind, params) in [("win_perf", perf), ("win_wql", wql)] {
        let out = registry
            .build(kind, &params)
            .expect("build")
            .poll(
                &ctx(&l, credential(&l, "definitely-not-the-password")),
                None,
            )
            .await;
        let (failed, msg) = failure(&out);
        assert_eq!(failed, FailureKind::AuthFailed, "{kind}: {msg}");
        assert!(!msg.contains("definitely-not-the-password"));
    }
}

#[tokio::test]
async fn record_raw() {
    let Some(l) = live("record_raw") else { return };
    let Ok(wql) = std::env::var("PROBEWARD_TEST_WQL") else {
        println!("record_raw: PROBEWARD_TEST_WQL not set, nothing to record");
        return;
    };
    let ns = std::env::var("PROBEWARD_TEST_NS").unwrap_or("root/cimv2".into());
    let r = winrm::record(
        &target(&l),
        &WqlQuery {
            namespace: ns,
            wql,
            limit: None,
        },
    )
    .await;
    match r {
        Ok(t) => println!("{t}"),
        Err(e) => println!("ERR {e:?}"),
    }
}

/// The health the template's default limits give a reading, which is how a missing file or an
/// old backup becomes Down.
fn default_health(kind: &str, key: &str, v: f64) -> probeward_model::Health {
    let t = Templates::load_embedded().expect("templates");
    probeward_model::evaluate_limits(v, &t.channel(kind, key).expect("channel").limits)
}

#[tokio::test]
async fn win_process_counts_cpu_and_memory_of_real_processes() {
    let Some(l) = live("win_process_counts_cpu_and_memory_of_real_processes") else {
        return;
    };
    let by_name = |n: &str| json!({"match_by": "name", "pattern": n});

    let first = poll(&l, "win_process", by_name("LSASS.exe"), None).await;
    ok("win_process", &first);
    assert_eq!(value(&first, "count"), 1.0);
    assert!(value(&first, "working_set_bytes") > 1024.0 * 1024.0);
    assert!(common::is_unknown(&first, "cpu_pct"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = poll(&l, "win_process", by_name("lsass.exe"), first.state.clone()).await;
    ok("win_process", &second);
    let cpu = value(&second, "cpu_pct");
    assert!((0.0..=800.0).contains(&cpu), "{cpu}");

    // Many instances, summed.
    let svc = poll(&l, "win_process", by_name("svchost.exe"), None).await;
    ok("win_process", &svc);
    assert!(value(&svc, "count") > 5.0);
    let svc2 = poll(&l, "win_process", by_name("svchost.exe"), svc.state.clone()).await;
    ok("win_process", &svc2);
    assert!(value(&svc2, "cpu_pct") >= 0.0);
    assert!(value(&svc2, "working_set_bytes") > value(&first, "working_set_bytes"));

    // A pattern, matched here.
    let pat = poll(
        &l,
        "win_process",
        json!({"match_by": "name_pattern", "pattern": "^(lsass|dns)\\.exe$"}),
        None,
    )
    .await;
    ok("win_process", &pat);
    assert_eq!(value(&pat, "count"), 2.0);

    // A command line is matched but never shown.
    let cmd = poll(
        &l,
        "win_process",
        json!({"match_by": "command", "pattern": "lsass\\.exe"}),
        None,
    )
    .await;
    assert_eq!(value(&cmd, "count"), 1.0);

    // Not running: a reading of zero, which the default limit makes an error.
    let none = poll(&l, "win_process", by_name("no-such-program.exe"), None).await;
    ok("win_process", &none);
    assert_eq!(value(&none, "count"), 0.0);
    assert_eq!(value(&none, "cpu_pct"), 0.0);
    assert_eq!(
        default_health("win_process", "count", 0.0),
        probeward_model::Health::Down
    );

    // A quote in the name stays a name: it matches nothing and is not a WQL error.
    let quote = poll(&l, "win_process", by_name("x' OR Name LIKE '%"), None).await;
    ok("win_process", &quote);
    assert_eq!(value(&quote, "count"), 0.0);
}

#[tokio::test]
async fn win_file_reads_the_prepared_lab_files_and_folders() {
    let Some(l) = live("win_file_reads_the_prepared_lab_files_and_folders") else {
        return;
    };
    // The prepared folder (see the testing section of docs/sensors/win-file.md) is named by the
    // environment, so the lab's layout is not written here.
    let Ok(dir) = std::env::var("PROBEWARD_TEST_WIN_FILE_DIR") else {
        eprintln!("skipped: PROBEWARD_TEST_WIN_FILE_DIR is not set");
        return;
    };
    let dir = dir.trim_end_matches(['\\', '/']).to_owned();
    let at = |rest: &str| format!(r"{dir}\{rest}");
    // The same folder written the way a person might: lower case, forward slashes, odd case.
    let sloppy = format!(
        "{}/FILES/one-day.txt",
        dir.to_lowercase().replace('\\', "/")
    );
    let file = |p: &str| json!({"item": "file", "path": p});
    let folder = |p: &str| json!({"item": "folder", "path": p});
    let day = 86_400.0;

    let fresh = poll(&l, "win_file", file(&at(r"files\fresh.txt")), None).await;
    ok("win_file", &fresh);
    assert_eq!(value(&fresh, "exists"), 1.0);
    assert_eq!(value(&fresh, "size_bytes"), 1000.0);
    let fresh_age = value(&fresh, "age_s");
    assert!(fresh_age >= 0.0, "{fresh_age}");

    // The other files were written 1, 7 and 30 days before the first; the ages differ by that.
    for (path, days, slack) in [
        (sloppy.clone(), 1.0, 60.0),
        (at(r"files\one-week.bak"), 7.0, 60.0),
        // Written 30 days earlier by the local clock, which crossed a daylight saving change.
        (at(r"files\one-month.bak"), 30.0, 2.0 * 3600.0),
    ] {
        let out = poll(&l, "win_file", file(&path), None).await;
        assert_eq!(value(&out, "size_bytes"), 1000.0, "{path}");
        let d = value(&out, "age_s") - fresh_age;
        assert!((d - days * day).abs() < slack, "{path}: {d}");
    }

    let all = poll(&l, "win_file", folder(&at(r"files")), None).await;
    ok("win_file", &all);
    assert_eq!(value(&all, "exists"), 1.0);
    assert_eq!(value(&all, "file_count"), 4.0);
    assert_eq!(value(&all, "size_bytes"), 4000.0);
    assert!((value(&all, "age_s") - fresh_age).abs() < 30.0);

    // The backup check: only the .bak files, the newest of which is a week old.
    let bak = poll(
        &l,
        "win_file",
        json!({"item": "folder", "path": &at(r"files\"), "filter": "*.BAK"}),
        None,
    )
    .await;
    ok("win_file", &bak);
    assert_eq!(value(&bak, "file_count"), 2.0);
    assert_eq!(value(&bak, "size_bytes"), 2000.0);
    let d = value(&bak, "age_s") - fresh_age;
    assert!((d - 7.0 * day).abs() < 120.0, "{d}");
    assert_eq!(
        default_health("win_file", "age_s", value(&bak, "age_s")),
        probeward_model::Health::Down
    );
    let none = poll(
        &l,
        "win_file",
        json!({"item": "folder", "path": &at(r"files"), "filter": "backup-????.zip"}),
        None,
    )
    .await;
    ok("win_file", &none);
    assert_eq!(value(&none, "file_count"), 0.0);
    assert!(common::is_unknown(&none, "age_s"));

    // An empty folder exists and has nothing in it.
    let empty = poll(&l, "win_file", folder(&at(r"empty")), None).await;
    ok("win_file", &empty);
    assert_eq!(value(&empty, "exists"), 1.0);
    assert_eq!(value(&empty, "file_count"), 0.0);
    assert!(common::is_unknown(&empty, "age_s"));
    assert_eq!(
        default_health("win_file", "file_count", 0.0),
        probeward_model::Health::Down
    );

    // Missing things are readings, not failures; a quote in a name is just a name.
    for (item, path) in [
        ("file", at(r"files\nightly.bak")),
        ("file", at(r"it's\a.txt")),
        ("folder", at(r"gone")),
        ("folder", at(r"x' OR 1=1 OR '")),
        ("folder", r"Z:\anything".to_owned()),
        // A folder and a file are not each other.
        ("file", at(r"files")),
        ("folder", at(r"files\fresh.txt")),
    ] {
        let out = poll(&l, "win_file", json!({"item": item, "path": path}), None).await;
        ok("win_file", &out);
        assert_eq!(value(&out, "exists"), 0.0, "{path}");
        assert!(common::is_unknown(&out, "age_s"), "{path}");
        assert_eq!(
            default_health("win_file", "exists", 0.0),
            probeward_model::Health::Down
        );
    }

    // A folder directly under the root, which holds only a sub-folder, and the root itself.
    let pw = poll(&l, "win_file", folder(&dir), None).await;
    ok("win_file", &pw);
    assert_eq!(value(&pw, "exists"), 1.0);
    // The folder holds a few files of its own; those of its sub-folder are not counted.
    assert!(!message(&pw).contains("fresh.txt"), "{}", message(&pw));
    let root = poll(&l, "win_file", folder(r"c:\"), None).await;
    ok("win_file", &root);
    assert_eq!(value(&root, "exists"), 1.0);
}
