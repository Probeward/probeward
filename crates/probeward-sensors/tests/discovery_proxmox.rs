//! Discovery of a Proxmox VE host, with and without an API token.
//!
//! The node, guest and storage lists are recordings of a Proxmox VE 9.1 host; the login page and
//! the `/version` answer are recordings too.

mod common;

use common::*;
use probeward_model::{Credential, CredentialId};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, fingerprint, propose,
};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeIcmp, FakeTcp, FakeTls, FakeWeb, Fakes, web_response};
use probeward_sensors::{ProtoError, Registry};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CERT: &[u8] = b"not a real certificate, only bytes to take the fingerprint of";
const BASE: &str = "https://192.0.2.10:8006";
const TOKEN: &str = "monitor@pve!probeward=00000000-0000-0000-0000-000000000000";

fn cred_id() -> CredentialId {
    "00000000-0000-7000-8000-0000000000aa"
        .parse()
        .expect("valid uuid")
}

fn token() -> DiscoveryCredential {
    DiscoveryCredential {
        id: cred_id(),
        credential: Credential::Secret {
            value: TOKEN.into(),
        },
    }
}

/// The host as recorded: every route a token with the right role can read.
fn host() -> FakeWeb {
    FakeWeb::default()
        .ok(&format!("{BASE}/"), &fixture("proxmox/login-page.html"))
        .ok(
            &format!("{BASE}/api2/json/version"),
            &fixture("proxmox/version.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes"),
            &fixture("proxmox/nodes.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/cluster/resources?type=vm"),
            &fixture("proxmox/cluster-resources-vm.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes/pve/storage"),
            &fixture("proxmox/storage-list.json"),
        )
}

fn fakes(web: FakeWeb) -> Fakes {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1)); 2])]));
    f.tcp = Arc::new(
        FakeTcp::default()
            .open(22, Duration::from_millis(1), None)
            .open(8006, Duration::from_millis(1), None),
    );
    f.tls = Arc::new(FakeTls::chain(vec![CERT.to_vec()]));
    f.web = Arc::new(web);
    f
}

fn request(tokens: Vec<DiscoveryCredential>) -> DiscoveryRequest {
    let mut r = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    r.check_timeout = Duration::from_millis(500);
    r.banner_wait = Duration::from_millis(20);
    r.secret_credentials = tokens;
    r
}

async fn propose_for(web: FakeWeb, tokens: Vec<DiscoveryCredential>) -> DiscoveryProposal {
    let (templates, registry) = (
        Templates::load_embedded().expect("templates"),
        Registry::new(),
    );
    let fp = fingerprint(&fakes(web).clients(), &request(tokens)).await;
    propose(&templates, &registry, &fp)
}

fn of_kind<'a>(
    p: &'a DiscoveryProposal,
    kind: &str,
) -> Vec<&'a probeward_sensors::discovery::ProposedSensor> {
    p.sensors.iter().filter(|s| s.kind == kind).collect()
}

fn check<'a>(
    p: &'a DiscoveryProposal,
    name: &str,
) -> &'a probeward_sensors::discovery::CheckResult {
    p.checks
        .iter()
        .find(|c| c.check == name)
        .unwrap_or_else(|| panic!("no {name} check in {:?}", p.checks))
}

#[tokio::test]
async fn without_a_token_it_proposes_the_port_checks_and_says_a_token_would_find_more() {
    let p = propose_for(host(), Vec::new()).await;
    assert!(p.addons.iter().any(|a| a.id == "device.proxmox-ve"));
    assert!(of_kind(&p, "proxmox_node").is_empty());
    assert_eq!(of_kind(&p, "tls_cert").len(), 1);
    let c = check(&p, "proxmox");
    assert!(c.ok);
    assert!(
        c.detail
            .contains("offer a secret credential holding an API token"),
        "{}",
        c.detail
    );
}

#[tokio::test]
async fn with_a_token_it_proposes_nodes_storages_cluster_backups_and_running_guests() {
    let p = propose_for(host(), vec![token()]).await;
    let pin = display_fingerprint(&fingerprint_of(CERT));

    assert_eq!(of_kind(&p, "proxmox_cluster").len(), 1);
    let node = of_kind(&p, "proxmox_node");
    assert_eq!(node.len(), 1);
    assert_eq!(node[0].name, "Node pve");
    assert_eq!(node[0].params["node"], "pve");
    let storages: Vec<&str> = of_kind(&p, "proxmox_storage")
        .iter()
        .map(|s| s.params["storage"].as_str().expect("storage"))
        .collect();
    assert_eq!(storages, ["local", "local-lvm"]);
    let backup = of_kind(&p, "proxmox_backup");
    assert_eq!(backup.len(), 1);
    assert_eq!(backup[0].name, "Backups on pve");

    // Guests: running ones are selected, parked ones are listed and are not.
    let guests = of_kind(&p, "proxmox_guest");
    assert_eq!(guests.len(), 11);
    let selected: Vec<u64> = guests
        .iter()
        .filter(|g| g.selected)
        .map(|g| g.params["vmid"].as_u64().expect("vmid"))
        .collect();
    assert_eq!(selected, [100, 101, 9000, 9001, 9002]);
    let parked: Vec<u64> = guests
        .iter()
        .filter(|g| !g.selected)
        .map(|g| g.params["vmid"].as_u64().expect("vmid"))
        .collect();
    assert_eq!(parked, [102, 103, 104, 105, 106, 107]);
    assert!(
        guests
            .iter()
            .any(|g| g.name == "container ct-gateway (100)")
    );
    assert!(guests.iter().any(|g| g.name == "VM vm-router (101)"));

    // Every Proxmox sensor pins the certificate that was seen, and uses the token that worked.
    let proxmox: Vec<_> = p
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("proxmox_"))
        .collect();
    assert_eq!(proxmox.len(), 1 + 1 + 2 + 1 + 11);
    for s in &proxmox {
        assert_eq!(s.params["tls_fingerprint"], pin, "{}", s.name);
        assert_eq!(s.credential_id, Some(cred_id()), "{}", s.name);
    }
    // The sensors are the ones the sensor kinds accept.
    let r = Registry::new();
    for s in &proxmox {
        assert!(
            r.validate(&s.kind, &s.params).is_ok(),
            "{}: {:?}",
            s.name,
            s.params
        );
    }
    let c = check(&p, "proxmox");
    assert!(c.ok);
    assert_eq!(
        c.detail,
        format!(
            "Proxmox VE 9.1.5: 1 node(s), 11 guest(s), 2 storage(s) read with the API token; the \
             proposed sensors pin its certificate, SHA-256 fingerprint {pin}"
        )
    );
    // The port and certificate checks of the plain template are still there.
    assert_eq!(
        of_kind(&p, "tcp_port")
            .iter()
            .filter(|s| s.params["port"] == 8006)
            .count(),
        1
    );
}

#[tokio::test]
async fn a_second_run_proposes_the_same_sensors() {
    let a = propose_for(host(), vec![token()]).await;
    let b = propose_for(host(), vec![token()]).await;
    let keys = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| s.identity_key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&a), keys(&b));
    let unique: std::collections::BTreeSet<_> = keys(&a).into_iter().collect();
    assert_eq!(unique.len(), keys(&a).len(), "no duplicate identities");
}

#[tokio::test]
async fn a_token_without_the_role_gets_the_message_the_sensors_give() {
    let web = FakeWeb::default()
        .ok(&format!("{BASE}/"), &fixture("proxmox/login-page.html"))
        .ok(
            &format!("{BASE}/api2/json/version"),
            &fixture("proxmox/version.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes"),
            &fixture("proxmox/nodes-no-audit.json"),
        );
    let p = propose_for(web, vec![token()]).await;
    assert!(
        p.sensors.iter().all(|s| !s.kind.starts_with("proxmox_")),
        "nothing is proposed from a token that cannot read"
    );
    let c = check(&p, "proxmox");
    assert!(!c.ok);
    assert!(
        c.detail.contains("lacks Sys.Audit") && c.detail.contains("PVEAuditor"),
        "{}",
        c.detail
    );
    assert!(!c.detail.contains("00000000-0000"));

    // A privilege missing on the storages shows Proxmox's own explanation.
    let web = FakeWeb::default()
        .ok(&format!("{BASE}/"), &fixture("proxmox/login-page.html"))
        .ok(
            &format!("{BASE}/api2/json/version"),
            &fixture("proxmox/version.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes"),
            &fixture("proxmox/nodes.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/cluster/resources?type=vm"),
            &fixture("proxmox/cluster-resources-vm.json"),
        )
        .route(
            &format!("{BASE}/api2/json/nodes/pve/storage"),
            Ok(web_response(
                403,
                &fixture("proxmox/error-no-privilege.json"),
            )),
        );
    let p = propose_for(web, vec![token()]).await;
    assert!(!check(&p, "proxmox").ok);
    assert!(
        check(&p, "proxmox")
            .detail
            .contains("Permission check failed")
    );
}

#[tokio::test]
async fn a_refused_token_is_reported_and_the_next_one_is_tried() {
    let web = FakeWeb::default()
        .ok(&format!("{BASE}/"), &fixture("proxmox/login-page.html"))
        .route(
            &format!("{BASE}/api2/json/version"),
            Ok(web_response(401, "")),
        )
        .ok(
            &format!("{BASE}/api2/json/version"),
            &fixture("proxmox/version.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes"),
            &fixture("proxmox/nodes.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/cluster/resources?type=vm"),
            &fixture("proxmox/cluster-resources-vm.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes/pve/storage"),
            &fixture("proxmox/storage-list.json"),
        );
    let mut second = token();
    second.id = "00000000-0000-7000-8000-0000000000bb"
        .parse()
        .expect("uuid");
    let p = propose_for(web, vec![token(), second.clone()]).await;
    assert!(
        p.checks
            .iter()
            .any(|c| c.check == "proxmox" && !c.ok && c.detail.contains("refused the token"))
    );
    let node = of_kind(&p, "proxmox_node");
    assert_eq!(
        node[0].credential_id,
        Some(second.id),
        "the token that worked is the one stored"
    );
}

#[tokio::test]
async fn something_else_on_port_8006_is_not_proxmox() {
    let web = FakeWeb::default().ok(
        &format!("{BASE}/"),
        "<html><title>Something else</title></html>",
    );
    let p = propose_for(web, vec![token()]).await;
    assert!(p.checks.iter().all(|c| c.check != "proxmox"));
    assert!(of_kind(&p, "proxmox_node").is_empty());
    // A TLS failure on the port is reported, not swallowed.
    let mut f = fakes(FakeWeb::default());
    f.tls = Arc::new(FakeTls::failing(ProtoError::protocol("handshake failed")));
    let fp = fingerprint(&f.clients(), &request(vec![token()])).await;
    assert!(fp.proxmox.is_none());
    assert!(fp.checks.iter().any(|c| c.check == "proxmox" && !c.ok));
}

#[tokio::test]
async fn the_order_proxmox_lists_storages_in_does_not_change_the_proposal() {
    // The real host answered `/nodes/pve/storage` with the two storages in either order on
    // different calls.
    let mut doc: Value = serde_json::from_str(&fixture("proxmox/storage-list.json")).expect("json");
    doc["data"].as_array_mut().expect("list").reverse();
    let reversed = host_with_storage(&doc.to_string());
    let a = propose_for(host(), vec![token()]).await;
    let b = propose_for(reversed, vec![token()]).await;
    let keys = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| s.identity_key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&a), keys(&b));
}

fn host_with_storage(body: &str) -> FakeWeb {
    FakeWeb::default()
        .ok(&format!("{BASE}/"), &fixture("proxmox/login-page.html"))
        .ok(
            &format!("{BASE}/api2/json/version"),
            &fixture("proxmox/version.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/nodes"),
            &fixture("proxmox/nodes.json"),
        )
        .ok(
            &format!("{BASE}/api2/json/cluster/resources?type=vm"),
            &fixture("proxmox/cluster-resources-vm.json"),
        )
        .ok(&format!("{BASE}/api2/json/nodes/pve/storage"), body)
}
