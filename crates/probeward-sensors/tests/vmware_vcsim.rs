//! The VMware sensors and their discovery against the govmomi vSphere simulator (`vcsim`), which
//! the tests start in a container, as a vCenter and as a single ESXi host.
//!
//! The simulator answers the same calls a real server does: the service content, the login, the
//! property collector on a container view, and the performance manager. The account it takes
//! is made for each run. Needs Docker; see `common/containers.rs`. The image is pinned to an exact
//! release in `VCSIM_IMAGE` there.

mod common;

use chrono::Utc;
use common::containers::{Vcsim, start_vcsim};
use common::*;
use probeward_model::{Credential, CredentialId, FailureKind, PollTarget};
use probeward_sensors::discovery::{DiscoveryCredential, DiscoveryRequest, fingerprint, propose};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

fn cred_id() -> CredentialId {
    "00000000-0000-7000-8000-0000000000bb"
        .parse()
        .expect("valid uuid")
}

fn ctx(user: &str, password: &str) -> PollContext {
    PollContext {
        target: PollTarget {
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            hostname: None,
        },
        credential: Some(Credential::Vsphere {
            username: user.into(),
            password: password.into(),
        }),
        timeout: Duration::from_secs(10),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

/// The simulator's certificate is self-signed, so the checks are off unless a test asks.
async fn poll(sim: &Vcsim, kind: &str, mut params: Value, previous: Option<Value>) -> PollOutput {
    params["port"] = json!(sim.port());
    if params.get("verify_tls").is_none() {
        params["verify_tls"] = json!(false);
    }
    build(kind, params)
        .poll(&ctx(&sim.user, &sim.password), previous)
        .await
}

#[tokio::test]
async fn a_vcenter_is_read_by_name() {
    let Some(sim) = start_vcsim(false).await else {
        return;
    };

    // A vCenter holds several hosts, so the sensor must be told which.
    let out = poll(&sim, "vmware_host", json!({}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Config, "{text}");
    assert!(text.contains("set `host`"), "{text}");

    let out = poll(&sim, "vmware_host", json!({"host": "DC0_H0"}), None).await;
    assert_eq!(value(&out, "connected"), 1.0);
    assert_eq!(value(&out, "overall_status"), 0.0);
    assert!(value(&out, "mem_total_bytes") > 1e9);
    assert!((0.0..=100.0).contains(&value(&out, "cpu_pct")));
    assert_channels_declared("vmware_host", &out);
    // The second poll reads the host by the identifier kept from the first.
    let again = poll(
        &sim,
        "vmware_host",
        json!({"host": "DC0_H0"}),
        out.state.clone(),
    )
    .await;
    assert_eq!(value(&again, "connected"), 1.0);

    let out = poll(&sim, "vmware_host", json!({"host": "nope"}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("lists no host named \"nope\""), "{text}");

    let out = poll(
        &sim,
        "vmware_datastore",
        json!({"datastore": "LocalDS_0"}),
        None,
    )
    .await;
    assert_eq!(value(&out, "accessible"), 1.0);
    let (total, free) = (value(&out, "total_bytes"), value(&out, "free_bytes"));
    assert!(total > free && free > 0.0);
    assert!((0.0..=100.0).contains(&value(&out, "used_pct")));
    assert_channels_declared("vmware_datastore", &out);

    let out = poll(&sim, "vmware_vm", json!({"vm": "DC0_H0_VM0"}), None).await;
    assert_eq!(value(&out, "power_state"), 1.0);
    assert!(value(&out, "mem_total_bytes") > 0.0);
    assert!(value(&out, "disk_used_bytes") > 0.0);
    assert_channels_declared("vmware_vm", &out);
    let state = out.state.expect("state");
    assert!(state["moref"].as_str().is_some());
    // The simulator has the performance counters, and they are kept for the next poll.
    assert!(
        state["counters"]["net.received.average"].is_i64(),
        "{state}"
    );
}

#[tokio::test]
async fn a_single_esxi_host_needs_no_host_name() {
    let Some(sim) = start_vcsim(true).await else {
        return;
    };
    let out = poll(&sim, "vmware_host", json!({}), None).await;
    assert_eq!(value(&out, "connected"), 1.0);
    assert_eq!(value(&out, "maintenance_mode"), 0.0);
}

#[tokio::test]
async fn a_wrong_password_is_an_authentication_failure_that_does_not_repeat_it() {
    let Some(sim) = start_vcsim(true).await else {
        return;
    };
    let wrong = "not-the-password-0451";
    let out = build(
        "vmware_host",
        json!({"port": sim.port(), "verify_tls": false}),
    )
    .poll(&ctx(&sim.user, wrong), None)
    .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");
    assert!(!text.contains(wrong));
}

#[tokio::test]
async fn the_certificate_is_checked_unless_told_otherwise() {
    let Some(sim) = start_vcsim(true).await else {
        return;
    };
    let out = poll(&sim, "vmware_host", json!({"verify_tls": true}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("certificate"), "{text}");
    // Pinning the certificate the server presents makes the same poll work.
    let peer = Clients::system()
        .tls
        .peer_chain(
            std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sim.port()),
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("the simulator presents a certificate");
    let pin = display_fingerprint(&fingerprint_of(&peer.chain_der[0]));
    let out = poll(
        &sim,
        "vmware_host",
        json!({"verify_tls": true, "tls_fingerprint": pin}),
        None,
    )
    .await;
    assert_eq!(value(&out, "connected"), 1.0, "{}", message(&out));
}

#[tokio::test]
async fn discovery_finds_the_inventory_and_proposes_sensors() {
    let Some(sim) = start_vcsim(false).await else {
        return;
    };
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    req.vsphere_port = sim.port();
    req.tcp_ports = vec![sim.port()];
    req.vsphere_credentials = vec![DiscoveryCredential {
        id: cred_id(),
        credential: Credential::Vsphere {
            username: sim.user.clone(),
            password: sim.password.clone(),
        },
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let found = fp
        .vmware
        .as_ref()
        .expect("the simulator answers as vSphere");
    assert!(found.api, "{:?}", fp.checks);
    assert!(found.vcenter);
    assert!(found.hosts.iter().any(|h| h.name == "DC0_H0"));
    assert!(found.datastores.iter().any(|d| d.name == "LocalDS_0"));
    assert!(found.vms.iter().any(|v| v.name == "DC0_H0_VM0"));
    assert_eq!(found.credential_id, Some(cred_id()));

    let proposal = propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    );
    let kinds: Vec<&str> = proposal.sensors.iter().map(|s| s.kind.as_str()).collect();
    for k in ["vmware_host", "vmware_datastore", "vmware_vm"] {
        assert!(kinds.contains(&k), "{k} not proposed: {kinds:?}");
    }
    // A vCenter holds many hosts, so each host sensor names its host.
    let host = proposal
        .sensors
        .iter()
        .find(|s| s.kind == "vmware_host")
        .expect("host");
    assert!(host.params["host"].is_string());
    let vm = proposal
        .sensors
        .iter()
        .find(|s| s.kind == "vmware_vm")
        .expect("vm");
    assert_eq!(vm.params["tls_fingerprint"], json!(found.fingerprint));
    assert_eq!(vm.params["port"], json!(sim.port()));
    assert_eq!(vm.credential_id, Some(cred_id()));
    // What was proposed polls as proposed, with the account that found it.
    for s in proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("vmware_") && s.selected)
    {
        let out = build(&s.kind, s.params.clone())
            .poll(&ctx(&sim.user, &sim.password), None)
            .await;
        assert!(out.outcome.is_ok(), "{}: {:?}", s.name, out.outcome);
    }
}
