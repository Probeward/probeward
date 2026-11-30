//! Discovery of a VMware vSphere server, over recorded answers of an ESXi 8.0 host
//! (`fixtures/vmware`): what is proposed with and without an account, what is selected, and what
//! the proposed sensors carry.

mod common;

use common::vmware::esxi_for_discovery;
use probeward_model::{Credential, CredentialId};
use probeward_sensors::Registry;
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, ProposedSensor, fingerprint, propose,
};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeIcmp, FakeSoap, FakeTcp, FakeTls, Fakes};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CERT: &[u8] = b"not a real certificate, only bytes to take the fingerprint of";

fn cred_id() -> CredentialId {
    "00000000-0000-7000-8000-0000000000cc"
        .parse()
        .expect("valid uuid")
}

fn account() -> DiscoveryCredential {
    DiscoveryCredential {
        id: cred_id(),
        credential: Credential::Vsphere {
            username: "monitor".into(),
            password: "not-a-real-password".into(),
        },
    }
}

fn fakes(port_open: bool) -> Fakes {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1)); 2])]));
    let mut tcp = FakeTcp::default().open(22, Duration::from_millis(1), None);
    if port_open {
        tcp = tcp.open(443, Duration::from_millis(1), None);
    }
    f.tcp = Arc::new(tcp);
    f.tls = Arc::new(FakeTls::chain(vec![CERT.to_vec()]));
    f
}

async fn propose_for(
    web: FakeSoap,
    accounts: Vec<DiscoveryCredential>,
    port_open: bool,
) -> DiscoveryProposal {
    let mut clients = fakes(port_open).clients();
    clients.web = Arc::new(web);
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    req.check_timeout = Duration::from_millis(500);
    req.banner_wait = Duration::from_millis(20);
    req.vsphere_credentials = accounts;
    let fp = fingerprint(&clients, &req).await;
    propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    )
}

fn of_kind<'a>(p: &'a DiscoveryProposal, kind: &str) -> Vec<&'a ProposedSensor> {
    p.sensors.iter().filter(|s| s.kind == kind).collect()
}

fn pin() -> String {
    display_fingerprint(&fingerprint_of(CERT))
}

#[tokio::test]
async fn without_an_account_it_proposes_the_port_checks_and_says_an_account_would_find_more() {
    let p = propose_for(esxi_for_discovery(), Vec::new(), true).await;
    assert!(p.addons.iter().any(|a| a.id == "device.vmware-vsphere"));
    assert!(of_kind(&p, "vmware_host").is_empty());
    assert_eq!(of_kind(&p, "tls_cert").len(), 1);
    let c = p
        .checks
        .iter()
        .find(|c| c.check == "vmware")
        .expect("check");
    assert!(c.ok);
    assert!(c.detail.contains("VMware ESXi 8.0.3"), "{}", c.detail);
    assert!(
        c.detail.contains("offer a vsphere credential"),
        "{}",
        c.detail
    );
    assert!(c.detail.contains(&pin()));
}

#[tokio::test]
async fn with_an_account_it_proposes_the_host_the_datastore_and_the_running_machine() {
    let p = propose_for(esxi_for_discovery(), vec![account()], true).await;
    let host = of_kind(&p, "vmware_host");
    assert_eq!(host.len(), 1);
    // An ESXi host has only itself, so the sensor is not tied to its name.
    assert_eq!(host[0].params.get("host"), None);
    assert_eq!(host[0].name, "Host esx1.example.test");
    assert!(host[0].selected);
    assert_eq!(host[0].credential_id, Some(cred_id()));
    assert_eq!(host[0].params["tls_fingerprint"], json!(pin()));
    assert_eq!(host[0].params.get("port"), None);

    let ds = of_kind(&p, "vmware_datastore");
    assert_eq!(ds.len(), 1);
    assert_eq!(ds[0].params["datastore"], "datastore1");
    assert!(ds[0].selected);

    let vms = of_kind(&p, "vmware_vm");
    assert_eq!(vms.len(), 2);
    let on = vms.iter().find(|v| v.params["vm"] == "app-vm").expect("on");
    let off = vms
        .iter()
        .find(|v| v.params["vm"] == "parked-vm")
        .expect("off");
    assert!(on.selected, "a running machine is selected");
    assert!(!off.selected, "a parked machine is listed, not selected");
    assert_eq!(on.name, "VM app-vm");

    let c = p
        .checks
        .iter()
        .find(|c| c.check == "vmware")
        .expect("check");
    assert!(
        c.detail
            .contains("1 host(s), 1 datastore(s), 2 virtual machine(s)"),
        "{}",
        c.detail
    );
    for s in &p.sensors {
        Registry::new()
            .validate(&s.kind, &s.params)
            .unwrap_or_else(|e| panic!("{}: {e}", s.kind));
    }
}

#[tokio::test]
async fn a_second_run_proposes_the_same_sensors_in_the_same_order() {
    let a = propose_for(esxi_for_discovery(), vec![account()], true).await;
    let b = propose_for(esxi_for_discovery(), vec![account()], true).await;
    let key = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| (s.kind.clone(), s.identity_key.clone(), s.selected))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&a), key(&b));
}

#[tokio::test]
async fn a_refused_account_is_reported_without_the_password() {
    let refused = FakeSoap::default()
        .on(
            &["<RetrieveServiceContent"],
            &common::fixture("vmware/service-content.xml"),
        )
        .on_status(
            &["<Login "],
            500,
            &common::fixture("vmware/login-refused.xml"),
        );
    let p = propose_for(refused, vec![account()], true).await;
    assert!(of_kind(&p, "vmware_host").is_empty());
    let c = p
        .checks
        .iter()
        .find(|c| c.check == "vmware" && !c.ok)
        .expect("failed check");
    assert!(c.detail.contains("user name or password"), "{}", c.detail);
    assert!(!c.detail.contains("not-a-real-password"));
}

#[tokio::test]
async fn another_https_server_is_not_vsphere() {
    let other = FakeSoap::default().on_status(&["<RetrieveServiceContent"], 404, "Not Found");
    let p = propose_for(other, vec![account()], true).await;
    assert!(!p.addons.iter().any(|a| a.id == "device.vmware-vsphere"));
    assert!(
        p.checks.iter().all(|c| c.check != "vmware"),
        "{:?}",
        p.checks
    );
}

#[tokio::test]
async fn a_closed_port_is_not_looked_at() {
    let p = propose_for(esxi_for_discovery(), vec![account()], false).await;
    assert!(!p.addons.iter().any(|a| a.id == "device.vmware-vsphere"));
}
