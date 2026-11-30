//! Discovery of a Docker host, over a recorded container list of a Docker Engine 26 daemon
//! (`fixtures/docker`): what is proposed with and without a client certificate, what is
//! selected, and what the proposed sensors carry.

mod common;

use probeward_model::{Credential, CredentialId};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, ExistingSensor, ProposedSensor,
    diff_against_existing, fingerprint, propose,
};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeIcmp, FakeTcp, FakeTls, FakeWeb, Fakes, web_response};
use probeward_sensors::{ProtoError, Registry};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CERT: &[u8] = b"not a real certificate, only bytes to take the fingerprint of";
const LIST: &str = "https://192.0.2.10:2376/containers/json?all=true";

fn cred_id(n: u8) -> CredentialId {
    format!("00000000-0000-7000-8000-0000000000c{n}")
        .parse()
        .expect("valid uuid")
}

fn client_certificate(n: u8) -> DiscoveryCredential {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["probeward-test".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    DiscoveryCredential {
        id: cred_id(n),
        credential: Credential::TlsClient {
            certificate: cert.pem(),
            private_key: key.serialize_pem(),
            ca_certificate: None,
        },
    }
}

fn fakes(port_open: bool) -> Fakes {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1)); 2])]));
    let mut tcp = FakeTcp::default().open(22, Duration::from_millis(1), None);
    if port_open {
        tcp = tcp.open(2376, Duration::from_millis(1), None);
    }
    f.tcp = Arc::new(tcp);
    f.tls = Arc::new(FakeTls::chain(vec![CERT.to_vec()]));
    f
}

fn daemon() -> FakeWeb {
    FakeWeb::default().ok(LIST, &common::fixture("docker/list.json"))
}

async fn propose_for(
    web: FakeWeb,
    credentials: Vec<DiscoveryCredential>,
    port_open: bool,
) -> DiscoveryProposal {
    let mut clients = fakes(port_open).clients();
    clients.web = Arc::new(web);
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    req.check_timeout = Duration::from_millis(500);
    req.banner_wait = Duration::from_millis(20);
    req.tls_client_credentials = credentials;
    let fp = fingerprint(&clients, &req).await;
    propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    )
}

fn containers(p: &DiscoveryProposal) -> Vec<&ProposedSensor> {
    p.sensors
        .iter()
        .filter(|s| s.kind == "docker_container")
        .collect()
}

fn pin() -> String {
    display_fingerprint(&fingerprint_of(CERT))
}

#[tokio::test]
async fn without_a_certificate_it_proposes_the_port_check_and_says_a_credential_would_find_more() {
    let p = propose_for(daemon(), Vec::new(), true).await;
    assert!(p.addons.iter().any(|a| a.id == "device.docker-engine"));
    assert!(containers(&p).is_empty());
    assert!(
        p.sensors
            .iter()
            .any(|s| s.kind == "tcp_port" && s.name == "Docker API (TCP 2376)")
    );
    let c = p
        .checks
        .iter()
        .find(|c| c.check == "docker")
        .expect("check");
    assert!(c.ok);
    assert!(c.detail.contains("tls_client credential"), "{}", c.detail);
    assert!(c.detail.contains(&pin()));
}

#[tokio::test]
async fn with_a_certificate_it_proposes_one_sensor_per_container_and_selects_the_running_ones() {
    let p = propose_for(daemon(), vec![client_certificate(1)], true).await;
    let found = containers(&p);
    let names: Vec<_> = found.iter().map(|s| s.name.as_str()).collect();
    // The daemon lists newest first; the proposal is sorted by name.
    assert_eq!(
        names,
        [
            "Container batch",
            "Container cache",
            "Container web",
            "Container worker"
        ]
    );
    let selected = |name: &str| found.iter().find(|s| s.name == name).expect(name).selected;
    assert!(
        selected("Container web") && selected("Container worker") && selected("Container cache")
    );
    assert!(
        !selected("Container batch"),
        "a stopped container is listed, not selected"
    );
    for s in &found {
        assert_eq!(s.credential_id, Some(cred_id(1)));
        assert_eq!(s.params["tls_fingerprint"], json!(pin()));
        assert_eq!(s.params.get("port"), None);
        Registry::new()
            .validate(&s.kind, &s.params)
            .unwrap_or_else(|e| panic!("{}: {e}", s.kind));
    }
    let c = p
        .checks
        .iter()
        .find(|c| c.check == "docker")
        .expect("check");
    assert!(c.detail.contains("4 container(s) read"), "{}", c.detail);
    // The request carried the certificate and judged the server by the pin alone.
}

#[tokio::test]
async fn the_requests_carry_the_certificate_and_the_pin() {
    let web = Arc::new(daemon());
    let mut clients = fakes(true).clients();
    clients.web = web.clone();
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    req.tls_client_credentials = vec![client_certificate(1)];
    let _ = fingerprint(&clients, &req).await;
    let seen = web.requests();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].client_identity.is_some());
    assert_eq!(
        seen[0].tls_fingerprint.as_deref(),
        Some(fingerprint_of(CERT).as_str())
    );
}

#[tokio::test]
async fn a_second_run_proposes_the_same_sensors_in_the_same_order_and_nothing_new() {
    let a = propose_for(daemon(), vec![client_certificate(1)], true).await;
    let b = propose_for(daemon(), vec![client_certificate(2)], true).await;
    let key = |p: &DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| (s.kind.clone(), s.identity_key.clone(), s.selected))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&a), key(&b));
    let existing: Vec<ExistingSensor> = a
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let diff = diff_against_existing(&Registry::new(), &existing, &b);
    assert!(
        diff.to_add.is_empty() && diff.no_longer_proposed.is_empty(),
        "{diff:?}"
    );
}

#[tokio::test]
async fn a_refused_certificate_is_reported_and_the_next_one_is_tried() {
    let web = FakeWeb::default()
        .route(
            LIST,
            Err(ProtoError::protocol(
                "TLS error: the server did not accept the client certificate",
            )),
        )
        .ok(LIST, &common::fixture("docker/list.json"));
    let p = propose_for(
        web,
        vec![client_certificate(1), client_certificate(2)],
        true,
    )
    .await;
    let found = containers(&p);
    assert_eq!(found.len(), 4);
    assert_eq!(found[0].credential_id, Some(cred_id(2)));
    let refused = p
        .checks
        .iter()
        .find(|c| c.check == "docker" && !c.ok)
        .expect("failed check");
    assert!(
        refused.detail.contains("client certificate"),
        "{}",
        refused.detail
    );
}

#[tokio::test]
async fn a_refused_certificate_alone_proposes_no_container() {
    let web = FakeWeb::default().route(LIST, Ok(web_response(403, r#"{"message":"denied"}"#)));
    let p = propose_for(web, vec![client_certificate(1)], true).await;
    assert!(containers(&p).is_empty());
    let c = p
        .checks
        .iter()
        .find(|c| c.check == "docker" && !c.ok)
        .expect("failed check");
    assert!(
        c.detail.contains("403") || c.detail.contains("denied"),
        "{}",
        c.detail
    );
}

#[tokio::test]
async fn another_service_on_the_port_is_not_taken_for_docker() {
    let web = FakeWeb::default().ok(LIST, "<html>not docker</html>");
    let p = propose_for(web, vec![client_certificate(1)], true).await;
    assert!(containers(&p).is_empty());
}

#[tokio::test]
async fn a_closed_port_is_not_looked_at() {
    let p = propose_for(daemon(), vec![client_certificate(1)], false).await;
    assert!(!p.addons.iter().any(|a| a.id == "device.docker-engine"));
    assert!(
        p.checks.iter().all(|c| c.check != "docker"),
        "{:?}",
        p.checks
    );
}
