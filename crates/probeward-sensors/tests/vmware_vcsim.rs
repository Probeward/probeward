//! The VMware sensors and their discovery against the govmomi vSphere simulator (`vcsim`), which
//! the tests start in a container, as a vCenter and as a single ESXi host.
//!
//! The simulator answers the same calls a real server does: the service content, the login, the
//! property collector on a container view, and the performance manager. The account it takes
//! is made for each run. Needs Docker; see `common/containers.rs`.

mod common;

use chrono::Utc;
use common::containers::{Vcsim, start_vcsim};
use common::*;
use probeward_model::CredentialId;
use probeward_model::{Credential, FailureKind, PollOutcome, PollTarget};
use probeward_sensors::Registry;
use probeward_sensors::discovery::{DiscoveryCredential, DiscoveryRequest, fingerprint};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, PollContext, PollOutput};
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

async fn poll(sim: &Vcsim, kind: &str, mut params: Value, previous: Option<Value>) -> PollOutput {
    params["port"] = json!(sim.port());
    params["verify_tls"] = json!(false);
    build(kind, params)
        .poll(&ctx(&sim.user, &sim.password), previous)
        .await
}

fn channels(out: &PollOutput) -> Vec<(String, Option<f64>)> {
    match &out.outcome {
        PollOutcome::Ok { channels, .. } => channels
            .iter()
            .map(|c| (c.key.to_string(), c.value))
            .collect(),
        other => panic!("not ok: {other:?}"),
    }
}

fn value(out: &PollOutput, key: &str) -> Option<f64> {
    channels(out)
        .into_iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("no channel {key}"))
        .1
}

fn failure(out: &PollOutput) -> (FailureKind, String) {
    match &out.outcome {
        PollOutcome::Failed { kind, message } => (*kind, message.clone()),
        other => panic!("expected a failure: {other:?}"),
    }
}

#[tokio::test]
async fn host_datastore_and_vm_sensors_read_a_vcenter() {
    let Some(sim) = start_vcsim(false).await else {
        return;
    };

    // A vCenter holds several hosts, so the sensor must be told which.
    let out = poll(&sim, "vmware_host", json!({}), None).await;
    let (kind, message) = failure(&out);
    assert_eq!(kind, FailureKind::Config, "{message}");
    assert!(message.contains("set `host`"), "{message}");

    let out = poll(&sim, "vmware_host", json!({"host": "DC0_H0"}), None).await;
    assert_eq!(value(&out, "connected"), Some(1.0));
    assert_eq!(value(&out, "overall_status"), Some(0.0));
    assert!(value(&out, "mem_total_bytes").is_some_and(|b| b > 1e9));
    assert!(value(&out, "cpu_pct").is_some_and(|c| (0.0..=100.0).contains(&c)));
    assert!(value(&out, "api_ms").is_some());
    // The second poll reads the host by the identifier kept from the first.
    let again = poll(
        &sim,
        "vmware_host",
        json!({"host": "DC0_H0"}),
        out.state.clone(),
    )
    .await;
    assert_eq!(value(&again, "connected"), Some(1.0));

    let out = poll(&sim, "vmware_host", json!({"host": "nope"}), None).await;
    let (kind, message) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        message.contains("lists no host named \"nope\""),
        "{message}"
    );

    let out = poll(
        &sim,
        "vmware_datastore",
        json!({"datastore": "LocalDS_0"}),
        None,
    )
    .await;
    assert_eq!(value(&out, "accessible"), Some(1.0));
    let used = value(&out, "used_pct").expect("used");
    assert!((0.0..=100.0).contains(&used));
    let total = value(&out, "total_bytes").expect("total");
    let free = value(&out, "free_bytes").expect("free");
    assert!(total > free && free > 0.0);

    let out = poll(&sim, "vmware_vm", json!({"vm": "DC0_H0_VM0"}), None).await;
    assert_eq!(value(&out, "power_state"), Some(1.0));
    assert!(value(&out, "mem_total_bytes").is_some());
    assert!(value(&out, "disk_used_bytes").is_some());
    let state = out.state.clone().expect("state");
    assert!(state["moref"].as_str().is_some());
    // The counters are read once and kept.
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
    assert_eq!(value(&out, "connected"), Some(1.0));
    assert_eq!(value(&out, "maintenance_mode"), Some(0.0));
}

#[tokio::test]
async fn a_wrong_password_is_an_authentication_failure_that_does_not_repeat_it() {
    let Some(sim) = start_vcsim(true).await else {
        return;
    };
    let mut params = json!({"port": sim.port(), "verify_tls": false});
    params["host"] = Value::Null;
    let wrong = "not-the-password-0451";
    let out = build(
        "vmware_host",
        json!({"port": sim.port(), "verify_tls": false}),
    )
    .poll(&ctx(&sim.user, wrong), None)
    .await;
    let (kind, message) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{message}");
    assert!(!message.contains(wrong));
}

#[tokio::test]
async fn the_certificate_is_checked_unless_told_otherwise() {
    let Some(sim) = start_vcsim(true).await else {
        return;
    };
    let out = build("vmware_host", json!({"port": sim.port()}))
        .poll(&ctx(&sim.user, &sim.password), None)
        .await;
    let (kind, message) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(message.contains("certificate"), "{message}");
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

    let templates = Templates::load_embedded().expect("templates");
    let proposal = probeward_sensors::discovery::propose(&templates, &Registry::new(), &fp);
    let kinds: Vec<&str> = proposal.sensors.iter().map(|s| s.kind.as_str()).collect();
    for k in ["vmware_host", "vmware_datastore", "vmware_vm"] {
        assert!(kinds.contains(&k), "{k} not proposed: {kinds:?}");
    }
    let vm = proposal
        .sensors
        .iter()
        .find(|s| s.kind == "vmware_vm")
        .expect("vm");
    assert_eq!(vm.params["tls_fingerprint"], json!(found.fingerprint));
    assert_eq!(vm.params["port"], json!(sim.port()));
    assert!(vm.credential_id.is_some());
    // What was proposed is accepted by the sensor registry, so it can be created as it is.
    for s in &proposal.sensors {
        Registry::new()
            .validate(&s.kind, &s.params)
            .unwrap_or_else(|e| panic!("{}: {e}", s.kind));
    }
}
