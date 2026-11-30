//! The VMware sensors and their discovery against a real ESXi host or vCenter.
//!
//! Set these to run them; without them each test prints one line saying so and returns. The
//! address and the account of a test lab never go into the repository.
//!
//! - `PROBEWARD_TEST_VSPHERE_HOST`: the address of the server, port 443;
//! - `PROBEWARD_TEST_VSPHERE_USER` and `PROBEWARD_TEST_VSPHERE_PASSWORD`: a read-only account.
//!
//! The tests find what to watch by asking the server (its first host, datastore, powered-on and
//! powered-off machine), so they fit any lab, and skip the parts it has nothing for. Nothing here
//! changes the target: every request is a read.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, CredentialId, PollTarget};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryRequest, VmwareFinding, fingerprint, propose,
};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    addr: IpAddr,
    user: String,
    password: String,
}

fn lab(test: &str) -> Option<Lab> {
    let (Some(host), Some(user), Some(password)) = (
        var("PROBEWARD_TEST_VSPHERE_HOST"),
        var("PROBEWARD_TEST_VSPHERE_USER"),
        var("PROBEWARD_TEST_VSPHERE_PASSWORD"),
    ) else {
        println!(
            "{test}: PROBEWARD_TEST_VSPHERE_HOST/USER/PASSWORD not set, live vSphere test not run"
        );
        return None;
    };
    Some(Lab {
        addr: host
            .parse()
            .expect("PROBEWARD_TEST_VSPHERE_HOST must be an IP address"),
        user,
        password,
    })
}

impl Lab {
    fn ctx(&self, password: &str) -> PollContext {
        PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Vsphere {
                username: self.user.clone(),
                password: password.to_owned(),
            }),
            timeout: Duration::from_secs(15),
            now: Utc::now(),
            clients: Clients::system(),
        }
    }

    async fn poll(&self, kind: &str, params: Value, previous: Option<Value>) -> PollOutput {
        let mut p = params;
        // ESXi installs a self-signed certificate.
        p["verify_tls"] = json!(false);
        build(kind, p)
            .poll(&self.ctx(&self.password), previous)
            .await
    }

    async fn found(&self) -> VmwareFinding {
        let mut req = DiscoveryRequest::new(self.addr);
        req.check_timeout = Duration::from_secs(10);
        req.vsphere_credentials = vec![DiscoveryCredential {
            id: credential_id(),
            credential: Credential::Vsphere {
                username: self.user.clone(),
                password: self.password.clone(),
            },
        }];
        let fp = fingerprint(&Clients::system(), &req).await;
        let found = fp.vmware.clone().expect("the lab answers as vSphere");
        assert!(found.api, "login failed: {:?}", found.login_error);
        found
    }
}

fn credential_id() -> CredentialId {
    "00000000-0000-7000-8000-0000000000dd"
        .parse()
        .expect("valid uuid")
}

#[tokio::test]
async fn the_host_is_read_and_looks_sane() {
    let Some(lab) = lab("the_host_is_read_and_looks_sane") else {
        return;
    };
    let found = lab.found().await;
    let host_name = found.hosts.first().expect("a host").name.clone();
    let params = if found.vcenter {
        json!({"host": host_name})
    } else {
        json!({})
    };
    let out = lab.poll("vmware_host", params, None).await;
    assert_eq!(value(&out, "connected"), 1.0, "{}", message(&out));
    assert!(value(&out, "overall_status") <= 1.0);
    assert!(value(&out, "mem_total_bytes") > 1.0e9);
    let mem = value(&out, "mem_used_pct");
    assert!((0.0..=100.0).contains(&mem), "{mem}");
    assert!((0.0..=100.0).contains(&value(&out, "cpu_pct")));
    assert!(value(&out, "uptime_s") > 0.0);
    assert_channels_declared("vmware_host", &out);
    println!("host: {}", message(&out));
}

#[tokio::test]
async fn the_datastore_is_read_and_adds_up() {
    let Some(lab) = lab("the_datastore_is_read_and_adds_up") else {
        return;
    };
    let found = lab.found().await;
    let Some(ds) = found.datastores.iter().find(|d| d.accessible) else {
        println!("the lab has no accessible datastore");
        return;
    };
    let out = lab
        .poll("vmware_datastore", json!({"datastore": ds.name}), None)
        .await;
    assert_eq!(value(&out, "accessible"), 1.0);
    let (total, free, used) = (
        value(&out, "total_bytes"),
        value(&out, "free_bytes"),
        value(&out, "used_bytes"),
    );
    assert!(total > 0.0 && free <= total);
    assert!((used - (total - free)).abs() < 1.0);
    assert!((value(&out, "used_pct") - used / total * 100.0).abs() < 1e-6);
    println!("datastore: {}", message(&out));
}

#[tokio::test]
async fn a_machine_that_is_on_and_one_that_is_off_are_told_apart() {
    let Some(lab) = lab("a_machine_that_is_on_and_one_that_is_off_are_told_apart") else {
        return;
    };
    let found = lab.found().await;
    if let Some(vm) = found.vms.iter().find(|v| v.powered_on && !v.template) {
        let first = lab.poll("vmware_vm", json!({"vm": vm.name}), None).await;
        assert_eq!(value(&first, "power_state"), 1.0, "{}", message(&first));
        assert_eq!(verdict(&first), None, "{}", message(&first));
        assert!(value(&first, "mem_total_bytes") > 0.0);
        assert!(value(&first, "uptime_s") >= 0.0);
        // A disk rate is a reading, never negative, and the counters are kept for the next poll.
        assert!(value(&first, "disk_read_bps") >= 0.0);
        let state = first.state.clone().expect("state");
        assert!(
            state["counters"]["virtualDisk.read.average"].is_i64(),
            "{state}"
        );
        let second = lab
            .poll("vmware_vm", json!({"vm": vm.name}), first.state.clone())
            .await;
        assert_eq!(value(&second, "power_state"), 1.0);
        assert_channels_declared("vmware_vm", &second);
        println!("vm on: {}", message(&first));
    } else {
        println!("the lab has no powered-on machine");
    }
    if let Some(vm) = found.vms.iter().find(|v| !v.powered_on && !v.template) {
        let out = lab.poll("vmware_vm", json!({"vm": vm.name}), None).await;
        assert_eq!(value(&out, "power_state"), 0.0);
        assert_eq!(verdict(&out), Some(probeward_model::Health::Down));
        assert!(is_unknown(&out, "cpu_pct"));
        let out = lab
            .poll(
                "vmware_vm",
                json!({"vm": vm.name, "expect_running": false}),
                None,
            )
            .await;
        assert_eq!(verdict(&out), None);
        println!("vm off: {}", message(&out));
    } else {
        println!("the lab has no powered-off machine");
    }
}

#[tokio::test]
async fn failures_name_their_cause() {
    let Some(lab) = lab("failures_name_their_cause") else {
        return;
    };
    // The default checks the certificate, which a lab host does not have.
    let out = build("vmware_host", json!({}))
        .poll(&lab.ctx(&lab.password), None)
        .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, probeward_model::FailureKind::Protocol, "{text}");
    assert!(text.contains("certificate"), "{text}");

    let wrong = "not-the-password-0451";
    let mut p = json!({"verify_tls": false});
    p["host"] = Value::Null;
    let out = build("vmware_host", p).poll(&lab.ctx(wrong), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, probeward_model::FailureKind::AuthFailed, "{text}");
    assert!(!text.contains(wrong));

    let out = lab
        .poll("vmware_vm", json!({"vm": "no such machine here"}), None)
        .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, probeward_model::FailureKind::Protocol);
    assert!(text.contains("lists no vm named"), "{text}");

    // Nothing listens on this port of the lab host.
    let out = lab.poll("vmware_host", json!({"port": 9}), None).await;
    assert!(
        matches!(
            failure(&out).0,
            probeward_model::FailureKind::Unreachable | probeward_model::FailureKind::Timeout
        ),
        "{out:?}"
    );
}

#[tokio::test]
async fn a_pinned_certificate_is_accepted_and_another_refused() {
    let Some(lab) = lab("a_pinned_certificate_is_accepted_and_another_refused") else {
        return;
    };
    let found = lab.found().await;
    let pin = found.fingerprint.clone();
    let host = found.hosts.first().expect("host").name.clone();
    let params = if found.vcenter {
        json!({"host": host})
    } else {
        json!({})
    };
    let mut p = params.clone();
    p["tls_fingerprint"] = json!(pin);
    let out = build("vmware_host", p)
        .poll(&lab.ctx(&lab.password), None)
        .await;
    assert_eq!(value(&out, "connected"), 1.0, "{}", message(&out));

    let mut p = params;
    p["tls_fingerprint"] = json!("00".repeat(32));
    let out = build("vmware_host", p)
        .poll(&lab.ctx(&lab.password), None)
        .await;
    let (_, text) = failure(&out);
    assert!(text.contains("pinned"), "{text}");
}

#[tokio::test]
async fn discovery_proposes_sensors_that_poll() {
    let Some(lab) = lab("discovery_proposes_sensors_that_poll") else {
        return;
    };
    let mut req = DiscoveryRequest::new(lab.addr);
    req.check_timeout = Duration::from_secs(10);
    req.vsphere_credentials = vec![DiscoveryCredential {
        id: credential_id(),
        credential: Credential::Vsphere {
            username: lab.user.clone(),
            password: lab.password.clone(),
        },
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let proposal = propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    );
    let vmware: Vec<_> = proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("vmware_"))
        .collect();
    assert!(vmware.iter().any(|s| s.kind == "vmware_host"));
    assert!(vmware.iter().any(|s| s.kind == "vmware_datastore"));
    // Every selected sensor polls, with the pinned certificate it was proposed with.
    for s in vmware.iter().filter(|s| s.selected) {
        let out = build(&s.kind, s.params.clone())
            .poll(&lab.ctx(&lab.password), None)
            .await;
        assert!(out.outcome.is_ok(), "{} failed: {:?}", s.name, out.outcome);
    }
}
