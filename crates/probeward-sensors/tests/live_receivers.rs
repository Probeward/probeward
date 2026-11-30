//! The receivers against real devices: routers that send SNMP traps and syslog to this host.
//!
//! These tests listen on the ports devices use (162 and 514 unless `PROBEWARD_TRAP_LISTEN` and
//! `PROBEWARD_SYSLOG_LISTEN` say otherwise), then wait for the device to send something, so
//! something has to make it do so while they wait: log in to the device, switch an interface
//! that is not in use off and on. They skip, with a message, when their variables are not set,
//! and return with a message when the port needs a privilege the test does not have (run them as
//! the sensor page describes, in a container on the host network).
//!
//! | Variable | Meaning |
//! | :--- | :--- |
//! | `PROBEWARD_TEST_TRAP_SOURCE` | The address a device sends traps from. Turns the trap test on. |
//! | `PROBEWARD_TEST_TRAP_OID` | Optional: the trap OID (or a prefix) at least one trap must have. |
//! | `PROBEWARD_TEST_SYSLOG_SOURCE` | The address a device sends syslog from. Turns the syslog test on. |
//! | `PROBEWARD_TEST_SYSLOG_TEXT` | Optional: text at least one message must contain. |
//! | `PROBEWARD_TEST_RECEIVER_WAIT_SECS` | How long to wait for the device, default 90. |

use chrono::Utc;
use probeward_model::FailureKind;
use probeward_sensors::proto::receiver::{
    Body, ListenConfig, ReceiverBatch, ReceiverClient, ReceiverKind, ReceiverQuery, SystemReceivers,
};
use std::net::IpAddr;
use std::time::{Duration, Instant};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn wait() -> Duration {
    Duration::from_secs(
        var("PROBEWARD_TEST_RECEIVER_WAIT_SECS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(90),
    )
}

async fn collect(
    kind: ReceiverKind,
    source: IpAddr,
    done: impl Fn(&ReceiverBatch) -> bool,
) -> Option<ReceiverBatch> {
    let receivers = SystemReceivers::new(ListenConfig::from_env(|k| std::env::var(k).ok()));
    let until = Instant::now() + wait();
    let mut first = true;
    loop {
        let q = ReceiverQuery {
            kind,
            sources: vec![source],
            now: Utc::now(),
            window_secs: 600,
            credential: None,
        };
        match receivers.fetch(&q).await {
            Ok(b) => {
                if first {
                    eprintln!(
                        "listening on {:?}; waiting up to {} s for {source}",
                        b.listening,
                        wait().as_secs()
                    );
                    first = false;
                }
                if done(&b) {
                    return Some(b);
                }
            }
            Err(e) if e.kind == FailureKind::Config => {
                eprintln!("skipped: {e}");
                return None;
            }
            Err(e) => panic!("{e}"),
        }
        assert!(
            Instant::now() < until,
            "nothing arrived from {source} in time; was something done to make it send?"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn a_real_device_s_traps_are_read() {
    let Some(source) = var("PROBEWARD_TEST_TRAP_SOURCE") else {
        eprintln!("skipped: PROBEWARD_TEST_TRAP_SOURCE is not set");
        return;
    };
    let source: IpAddr = source.parse().expect("an address");
    let want = var("PROBEWARD_TEST_TRAP_OID");
    let Some(b) = collect(ReceiverKind::Trap, source, |b| {
        b.messages.iter().any(|m| match (&m.body, &want) {
            (Body::Trap(t), Some(w)) => t.trap_oid.starts_with(w.as_str()),
            (Body::Trap(_), None) => true,
            _ => false,
        })
    })
    .await
    else {
        return;
    };
    for m in &b.messages {
        if let Body::Trap(t) = &m.body {
            eprintln!(
                "trap v{} {} ({}), {} bindings",
                t.version,
                t.trap_name.as_deref().unwrap_or("-"),
                t.trap_oid,
                t.varbinds.len()
            );
        }
    }
    assert_eq!(b.rejected, 0, "a real device's traps are all readable");
}

#[tokio::test]
async fn a_real_device_s_syslog_is_read() {
    let Some(source) = var("PROBEWARD_TEST_SYSLOG_SOURCE") else {
        eprintln!("skipped: PROBEWARD_TEST_SYSLOG_SOURCE is not set");
        return;
    };
    let source: IpAddr = source.parse().expect("an address");
    let text = var("PROBEWARD_TEST_SYSLOG_TEXT");
    let Some(b) = collect(ReceiverKind::Syslog, source, |b| {
        b.messages.iter().any(|m| match (&m.body, &text) {
            (Body::Syslog(s), Some(t)) => s.message.contains(t.as_str()),
            (Body::Syslog(_), None) => true,
            _ => false,
        })
    })
    .await
    else {
        return;
    };
    for m in &b.messages {
        if let Body::Syslog(s) = &m.body {
            eprintln!(
                "syslog rfc{} {}.{} host={:?} app={:?}: {}",
                s.rfc,
                s.facility_name(),
                s.severity_name(),
                s.hostname,
                s.app,
                s.message
            );
        }
    }
    assert_eq!(b.rejected, 0);
}
