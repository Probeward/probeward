//! The flow sensors against real devices: routers that export IPFIX or sFlow to this host.
//!
//! The tests run the real sensors with the real clients, so the collector listens on the ports
//! devices use (2055 and 6343 unless `PROBEWARD_FLOW_LISTEN` and `PROBEWARD_SFLOW_LISTEN` say
//! otherwise) and the first poll starts it. Then they poll until the device's traffic shows, so
//! something has to make the device carry traffic while they wait: ping through it, or log in to
//! it. Set `PROBEWARD_FLOW_INTERVAL_SECS=5` for the run, so a few seconds of traffic fill an
//! interval. A router exports a flow when it ends or has been idle for a while, so traffic of
//! many short connections (not one long ping) shows soonest, and a NetFlow v9 or IPFIX device
//! sends its templates only now and then, so the first reading can take a minute or two. They skip, with a message, when their variables are not set.
//!
//! | Variable | Meaning |
//! | :--- | :--- |
//! | `PROBEWARD_TEST_FLOW_NETFLOW_SOURCE` | The address a device exports NetFlow or IPFIX from. Turns the NetFlow test on. |
//! | `PROBEWARD_TEST_FLOW_SFLOW_SOURCE` | The address a device exports sFlow from. Turns the sFlow test on. |
//! | `PROBEWARD_TEST_FLOW_SFLOW_RATE` | Optional: the sampling rate the sFlow device is set to; the sensor's message must say so. |
//! | `PROBEWARD_TEST_FLOW_INTERFACE` | Optional: an interface index the device exports flows for; a second sensor for that interface alone must see traffic too. |
//! | `PROBEWARD_TEST_FLOW_WAIT_SECS` | How long to wait for traffic, default 120. |

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::{Duration, Instant};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn wait() -> Duration {
    Duration::from_secs(
        var("PROBEWARD_TEST_FLOW_WAIT_SECS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(120),
    )
}

fn skip(name: &str, variable: &str) -> bool {
    if var(variable).is_none() {
        eprintln!("{name}: {variable} not set, live test not run");
        return true;
    }
    false
}

fn ctx(address: IpAddr) -> PollContext {
    PollContext {
        target: PollTarget {
            address,
            hostname: None,
        },
        credential: None,
        timeout: Duration::from_secs(10),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

/// Poll every two seconds until the sensor reports traffic, and return that poll.
async fn until_traffic(kind: &str, params: Value, address: IpAddr) -> PollOutput {
    let sensor = build(kind, params);
    let started = Instant::now();
    let mut state = None;
    let mut last = None;
    while started.elapsed() < wait() {
        let mut c = ctx(address);
        c.now = Utc::now();
        let out = sensor.poll(&c, state.take()).await;
        if let PollOutcome::Failed { message, .. } = &out.outcome {
            // A port this process may not open is the environment's, not the sensor's.
            panic!("the poll failed: {message}");
        }
        state = out.state.clone();
        if channels(&out)
            .get("bits_per_s")
            .copied()
            .flatten()
            .is_some_and(|v| v > 0.0)
        {
            return out;
        }
        last = Some(out);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    panic!(
        "no traffic from the device in {:?}; last poll: {}",
        wait(),
        last.map(|o| message(&o)).unwrap_or_default()
    );
}

fn assert_traffic(kind: &str, out: &PollOutput) {
    assert_channels_declared(kind, out);
    assert!(value(out, "bits_per_s") > 0.0);
    assert!(value(out, "packets_per_s") > 0.0);
    assert!(value(out, "top_source_bps") > 0.0);
    let share = value(out, "top_source_share_pct");
    assert!(share > 0.0 && share <= 100.0 + 1e-9, "{share}");
    assert!(value(out, "top_conversation_bps") > 0.0);
    assert!(value(out, "since_last_flow_s") < 120.0);
    assert_eq!(value(out, "unreadable"), 0.0, "{}", message(out));
    let m = message(out);
    assert!(m.contains("top source"), "{m}");
    assert!(m.contains("top conversation"), "{m}");
    let protocols: f64 = ["tcp_bps", "udp_bps", "icmp_bps", "other_bps"]
        .iter()
        .map(|k| value(out, k))
        .sum();
    assert!(
        (protocols - value(out, "bits_per_s")).abs() < 1.0,
        "the protocol mix adds up to the traffic"
    );
}

#[tokio::test]
async fn netflow_from_a_router_exporting_ipfix_is_summed() {
    if skip("netflow", "PROBEWARD_TEST_FLOW_NETFLOW_SOURCE") {
        return;
    }
    let source: IpAddr = var("PROBEWARD_TEST_FLOW_NETFLOW_SOURCE")
        .and_then(|v| v.parse().ok())
        .expect("PROBEWARD_TEST_FLOW_NETFLOW_SOURCE is an address");
    let out = until_traffic("netflow", json!({"window_secs": 120}), source).await;
    assert_traffic("netflow", &out);
    assert!(value(&out, "flows_per_s") > 0.0);
    // Data that came before the device's template is counted, not lost silently; a collector that
    // starts after the device has sent its template shows some until the next one.
    assert!(channels(&out).contains_key("undecoded"));
    let events = match &out.outcome {
        PollOutcome::Ok { events, .. } => events.to_vec(),
        other => panic!("{other:?}"),
    };
    assert!(!events.is_empty(), "a summary event for the new intervals");
    eprintln!(
        "netflow: {:.0} bit/s, {} sources, summary kept: {}",
        value(&out, "bits_per_s"),
        value(&out, "active_sources"),
        !events[0].summary.is_empty()
    );
}

#[tokio::test]
async fn sflow_from_a_router_is_summed_and_scaled() {
    if skip("sflow", "PROBEWARD_TEST_FLOW_SFLOW_SOURCE") {
        return;
    }
    let source: IpAddr = var("PROBEWARD_TEST_FLOW_SFLOW_SOURCE")
        .and_then(|v| v.parse().ok())
        .expect("PROBEWARD_TEST_FLOW_SFLOW_SOURCE is an address");
    let out = until_traffic("sflow", json!({"window_secs": 120}), source).await;
    assert_traffic("sflow", &out);
    if let Some(rate) = var("PROBEWARD_TEST_FLOW_SFLOW_RATE") {
        let m = message(&out);
        assert!(m.contains(&format!("sampled 1 in {rate}")), "{m}");
    }
    // The counters of one interface, when the device sends them and the variable names it.
    if let Some(i) = var("PROBEWARD_TEST_FLOW_INTERFACE").and_then(|v| v.parse::<u32>().ok()) {
        let out = until_traffic("sflow", json!({"window_secs": 120, "interface": i}), source).await;
        assert_traffic("sflow", &out);
        assert!(
            channels(&out).contains_key("interface_in_bps"),
            "the interface's counters are reported"
        );
    }
    eprintln!(
        "sflow: {:.0} bit/s, {} sources",
        value(&out, "bits_per_s"),
        value(&out, "active_sources")
    );
}
