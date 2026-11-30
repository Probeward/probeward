//! The Hyper-V sensors against a real Hyper-V host.
//!
//! Set `PROBEWARD_TEST_HYPERV_HOST` (address, optionally `address:port`),
//! `PROBEWARD_TEST_HYPERV_USER` and `PROBEWARD_TEST_HYPERV_PASSWORD` to run these, and
//! `PROBEWARD_TEST_HYPERV_VM` to the name of a small virtual machine on it. Without them each
//! test prints one line saying so and returns. Nothing here changes the host: every request is
//! a read-only WQL enumeration.
//!
//! `PROBEWARD_TEST_HYPERV_EXPECT` (`running` or `stopped`, default `running`) says what state
//! the machine is in, so the same tests can be run while it runs, again after someone has
//! turned it off, and again after it was started: a test cannot turn it off, because the
//! sensors only read.

mod common;

use common::{channels, failure, message};
use probeward_model::{Credential, FailureKind, Health, PollTarget, WindowsAuth};
use probeward_sensors::proto::Clients;
use probeward_sensors::{PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;

struct Live {
    addr: SocketAddr,
    user: String,
    password: String,
    vm: String,
    stopped: bool,
}

fn live(test: &str) -> Option<Live> {
    let host = std::env::var("PROBEWARD_TEST_HYPERV_HOST").ok();
    let user = std::env::var("PROBEWARD_TEST_HYPERV_USER").ok();
    let password = std::env::var("PROBEWARD_TEST_HYPERV_PASSWORD").ok();
    let vm = std::env::var("PROBEWARD_TEST_HYPERV_VM").ok();
    let (Some(host), Some(user), Some(password), Some(vm)) = (host, user, password, vm) else {
        println!(
            "{test}: PROBEWARD_TEST_HYPERV_HOST/USER/PASSWORD/VM not set, live Hyper-V test not run"
        );
        return None;
    };
    let addr = host
        .parse::<SocketAddr>()
        .or_else(|_| format!("{host}:5985").parse::<SocketAddr>())
        .expect("PROBEWARD_TEST_HYPERV_HOST must be an IP address, optionally with a port");
    let stopped = std::env::var("PROBEWARD_TEST_HYPERV_EXPECT").is_ok_and(|v| v == "stopped");
    Some(Live {
        addr,
        user,
        password,
        vm,
        stopped,
    })
}

fn credential(l: &Live, password: &str) -> Credential {
    Credential::Windows {
        username: l.user.clone(),
        password: password.to_owned(),
        domain: None,
        realm: None,
        kdc: None,
        auth: WindowsAuth::Negotiate,
        tls_accept_self_signed: false,
    }
}

async fn poll_with(
    l: &Live,
    kind: &str,
    mut params: Value,
    previous: Option<Value>,
    password: &str,
) -> PollOutput {
    if l.addr.port() != 5985 {
        params["port"] = json!(l.addr.port());
    }
    let sensor = Registry::new()
        .build(kind, &params)
        .unwrap_or_else(|e| panic!("{e}"));
    let ctx = PollContext {
        target: PollTarget {
            address: l.addr.ip(),
            hostname: None,
        },
        credential: Some(credential(l, password)),
        timeout: Duration::from_secs(30),
        now: chrono::Utc::now(),
        clients: Clients::system(),
    };
    sensor.poll(&ctx, previous).await
}

async fn poll(l: &Live, kind: &str, params: Value, previous: Option<Value>) -> PollOutput {
    poll_with(l, kind, params, previous, &l.password).await
}

fn ok(kind: &str, out: &PollOutput) {
    assert!(out.outcome.is_ok(), "{kind}: {:?}", out.outcome);
    common::assert_channels_declared(kind, out);
    println!("{kind}: {} {:?}", message(out), channels(out));
}

#[tokio::test]
async fn the_host_over_two_live_polls() {
    let Some(l) = live("the_host_over_two_live_polls") else {
        return;
    };
    let first = poll(&l, "win_hyperv_host", json!({}), None).await;
    ok("win_hyperv_host", &first);
    assert_eq!(common::value(&first, "vmms_state"), 4.0);
    assert_eq!(common::value(&first, "health"), 5.0);
    assert!(common::value(&first, "vms") >= 1.0);
    let running = common::value(&first, "vms_running");
    assert_eq!(running >= 1.0, !l.stopped, "{}", message(&first));
    assert!(common::is_unknown(&first, "cpu_pct"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = poll(&l, "win_hyperv_host", json!({}), first.state.clone()).await;
    ok("win_hyperv_host", &second);
    let cpu = common::value(&second, "cpu_pct");
    assert!((0.0..=100.0).contains(&cpu), "{cpu}");
    let used = common::value(&second, "mem_used_pct");
    assert!((0.0..=100.0).contains(&used), "{used}");
}

#[tokio::test]
async fn the_machine_in_the_state_the_run_says() {
    let Some(l) = live("the_machine_in_the_state_the_run_says") else {
        return;
    };
    let params = json!({"vm": l.vm});
    let first = poll(&l, "win_hyperv_vm", params.clone(), None).await;
    ok("win_hyperv_vm", &first);
    if l.stopped {
        assert_eq!(common::value(&first, "state"), 3.0, "{}", message(&first));
        assert_eq!(common::verdict(&first), Some(Health::Down));
        for key in ["uptime_s", "cpu_pct", "heartbeat", "mem_assigned_mb"] {
            assert!(common::is_unknown(&first, key), "{key}");
        }
        // The same machine, expected to be off, is not a failure.
        let parked = poll(
            &l,
            "win_hyperv_vm",
            json!({"vm": l.vm, "expect_running": false}),
            None,
        )
        .await;
        assert_eq!(common::verdict(&parked), None, "{}", message(&parked));
        return;
    }
    assert_eq!(common::value(&first, "state"), 2.0, "{}", message(&first));
    assert!(common::value(&first, "uptime_s") >= 0.0);
    assert!(common::value(&first, "mem_assigned_mb") > 0.0);
    // The integration services need a minute after a start; do not insist on the heartbeat.
    let beat = common::value(&first, "heartbeat");
    assert!((0.0..=4.0).contains(&beat), "{beat}");
    assert!(common::is_unknown(&first, "cpu_pct"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = poll(&l, "win_hyperv_vm", params, first.state.clone()).await;
    ok("win_hyperv_vm", &second);
    let cpu = common::value(&second, "cpu_pct");
    assert!((0.0..=100.0).contains(&cpu), "{cpu}");
}

#[tokio::test]
async fn an_unknown_machine_and_a_wrong_password_are_told_apart() {
    let Some(l) = live("an_unknown_machine_and_a_wrong_password_are_told_apart") else {
        return;
    };
    let missing = poll(&l, "win_hyperv_vm", json!({"vm": "no-such-machine"}), None).await;
    let (kind, text) = failure(&missing);
    println!("missing machine: {text}");
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains(&l.vm), "{text}");

    let wrong = poll_with(
        &l,
        "win_hyperv_host",
        json!({}),
        None,
        "definitely-not-the-password",
    )
    .await;
    let (kind, text) = failure(&wrong);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");
    assert!(!text.contains("definitely-not-the-password"));
}

#[tokio::test]
async fn the_virtual_disks_are_read() {
    let Some(l) = live("the_virtual_disks_are_read") else {
        return;
    };
    for params in [json!({}), json!({"vm": l.vm})] {
        let out = poll(&l, "win_hyperv_storage", params, None).await;
        ok("win_hyperv_storage", &out);
        assert!(common::value(&out, "disks") >= 1.0, "{}", message(&out));
        assert_eq!(
            common::value(&out, "disks_missing"),
            0.0,
            "{}",
            message(&out)
        );
        assert!(common::value(&out, "file_size_bytes") > 0.0);
        let free = common::value(&out, "volume_free_pct");
        assert!((0.0..=100.0).contains(&free), "{free}");
        if l.stopped {
            // The maximum of a disk is known only while its machine runs.
            assert!(common::is_unknown(&out, "max_size_bytes"));
        } else {
            let max = common::value(&out, "max_size_bytes");
            assert!(max >= common::value(&out, "file_size_bytes"), "{max}");
            let fill = common::value(&out, "fill_pct");
            assert!((0.0..=100.0).contains(&fill), "{fill}");
        }
    }
}
