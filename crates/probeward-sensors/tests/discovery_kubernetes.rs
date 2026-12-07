//! Discovery of a Kubernetes cluster, over the answers recorded from the lab's k3s cluster
//! (`fixtures/kubernetes`): what is recognised without a token, what is proposed with a read-only
//! service account, which namespaces are read, when the certificate is pinned, and how many
//! proposals one cluster may give.

mod common;

use common::fixture;
use probeward_model::{Credential, CredentialId, FailureKind};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, ExistingSensor, Fingerprint,
    ProposedSensor, diff_against_existing, fingerprint, propose,
};
use probeward_sensors::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeIcmp, FakeKube, FakeTcp, Fakes, kube_status};
use probeward_sensors::{ProtoError, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CERT: &[u8] = b"not a real certificate, only bytes to take the fingerprint of";
const TOKEN: &str = "test-discovery-service-account-token";
const CA: &str = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";
const TLS_REFUSED: &str = "TLS error: the certificate is not trusted (self-signed, or issued by \
     an authority this host does not know); install its authority on the probe host, or turn off \
     verify_tls";

fn cred_id(n: u8) -> CredentialId {
    format!("00000000-0000-7000-8000-0000000000d{n}")
        .parse()
        .expect("valid uuid")
}

fn account(n: u8, ca: Option<&str>) -> DiscoveryCredential {
    DiscoveryCredential {
        id: cred_id(n),
        credential: Credential::Kubernetes {
            token: TOKEN.into(),
            ca_certificate: ca.map(str::to_owned),
        },
    }
}

fn pin() -> String {
    display_fingerprint(&fingerprint_of(CERT))
}

/// The lab cluster as recorded: anonymous requests are refused, the token reads everything.
/// `/version` answers the anonymous request first and the token's afterwards.
fn cluster() -> FakeKube {
    FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .ok("/version", &fixture("kubernetes/version.json"))
        .ok("/api/v1/nodes?limit=500", &fixture("kubernetes/nodes.json"))
        .ok(
            "/apis/apps/v1/deployments?limit=500",
            &fixture("kubernetes/deployments-all.json"),
        )
        .ok(
            "/apis/apps/v1/statefulsets?limit=500",
            &fixture("kubernetes/statefulsets-all.json"),
        )
        .ok(
            "/apis/apps/v1/daemonsets?limit=500",
            &fixture("kubernetes/daemonsets-all.json"),
        )
        .ok(
            "/apis/apps/v1/namespaces/pwlab/deployments?limit=500",
            &fixture("kubernetes/deployments-pwlab.json"),
        )
        .ok(
            "/apis/apps/v1/namespaces/pwlab/statefulsets?limit=500",
            &fixture("kubernetes/statefulsets-pwlab.json"),
        )
        .ok(
            "/apis/apps/v1/namespaces/pwlab/daemonsets?limit=500",
            &fixture("kubernetes/daemonsets-pwlab.json"),
        )
}

struct Run {
    fp: Fingerprint,
    proposal: DiscoveryProposal,
    kube: Arc<FakeKube>,
}

async fn discover_with(
    kube: FakeKube,
    accounts: Vec<DiscoveryCredential>,
    adjust: impl FnOnce(&mut DiscoveryRequest),
) -> Run {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1)); 2])]));
    f.tcp = Arc::new(
        FakeTcp::default()
            .open(22, Duration::from_millis(1), None)
            .open(443, Duration::from_millis(1), None)
            .open(6443, Duration::from_millis(1), None),
    );
    let kube = Arc::new(kube);
    f.kube = kube.clone();
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
    req.check_timeout = Duration::from_millis(500);
    req.banner_wait = Duration::from_millis(20);
    req.kubernetes_credentials = accounts;
    adjust(&mut req);
    let fp = fingerprint(&f.clients(), &req).await;
    let proposal = propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    );
    Run { fp, proposal, kube }
}

async fn discover(kube: FakeKube, accounts: Vec<DiscoveryCredential>) -> Run {
    discover_with(kube, accounts, |_| {}).await
}

fn of_kind<'a>(p: &'a DiscoveryProposal, kind: &str) -> Vec<&'a ProposedSensor> {
    p.sensors.iter().filter(|s| s.kind == kind).collect()
}

fn check(p: &DiscoveryProposal) -> &probeward_sensors::discovery::CheckResult {
    p.checks
        .iter()
        .find(|c| c.check == "kubernetes")
        .unwrap_or_else(|| panic!("no kubernetes check in {:?}", p.checks))
}

fn assert_no_token(run: &Run) {
    let all = format!(
        "{}{}",
        serde_json::to_string(&run.fp).expect("fingerprint"),
        serde_json::to_string(&run.proposal.sensors).expect("sensors")
    ) + &serde_json::to_string(&run.proposal.checks).expect("checks");
    assert!(!all.contains(TOKEN), "the token is in the result");
}

const PWLAB: [&str; 7] = [
    "DaemonSet pwlab/node-agent",
    "Deployment pwlab/crashy",
    "Deployment pwlab/oomer",
    "Deployment pwlab/web-ok",
    "Deployment pwlab/web-stalled",
    "Deployment pwlab/web-zero",
    "StatefulSet pwlab/db",
];

fn workload_names(p: &DiscoveryProposal) -> Vec<&str> {
    let mut names: Vec<&str> = of_kind(p, "k8s_workload")
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn without_a_credential_it_recognises_the_api_server_and_proposes_the_port_checks() {
    let run = discover(cluster(), Vec::new()).await;
    let p = &run.proposal;
    assert!(
        p.addons.iter().any(|a| a.id == "device.kubernetes"),
        "{p:?}"
    );
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert!(!k.api && k.version.is_none() && k.fingerprint == pin());
    assert!(
        p.sensors
            .iter()
            .any(|s| s.kind == "tcp_port" && s.name == "Kubernetes API (TCP 6443)")
    );
    assert_eq!(of_kind(p, "tls_cert").len(), 1);
    assert!(p.sensors.iter().all(|s| !s.kind.starts_with("k8s_")));
    let c = check(p);
    assert!(c.ok);
    assert!(
        c.detail.contains("offer a kubernetes credential"),
        "{}",
        c.detail
    );
    assert!(c.detail.contains(&pin()), "{}", c.detail);
    // The question was asked without a token and without trusting the certificate.
    let asked = run.kube.endpoints();
    assert_eq!(run.kube.paths(), ["/version"]);
    assert!(asked[0].token.is_empty() && !asked[0].verify_tls);
}

#[tokio::test]
async fn an_api_server_that_answers_anonymously_gives_its_version_straight_away() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .ok("/version", &fixture("kubernetes/version.json"));
    let run = discover(kube, Vec::new()).await;
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert_eq!(k.version.as_deref(), Some("v1.37.3+k3s1"));
    assert!(
        check(&run.proposal)
            .detail
            .starts_with("Kubernetes v1.37.3+k3s1 answered")
    );
}

#[tokio::test]
async fn another_server_on_the_port_is_not_taken_for_kubernetes() {
    for (status, body) in [
        (200, "<html><body>a web server</body></html>"),
        (401, r#"{"error":"unauthorized"}"#),
        (404, r#"{"kind":"Status","apiVersion":"v1","code":404}"#),
    ] {
        let kube = FakeKube::default()
            .certificates(vec![CERT.to_vec()])
            .status("/version", status, body);
        let run = discover(kube, vec![account(1, Some(CA))]).await;
        assert!(run.fp.kubernetes.is_none(), "{status} {body}");
        assert!(
            run.proposal
                .addons
                .iter()
                .all(|a| a.id != "device.kubernetes")
        );
        assert!(run.proposal.checks.iter().all(|c| c.check != "kubernetes"));
        // Nothing was sent with the token to a server that is not an API server.
        assert!(run.kube.endpoints().iter().all(|e| e.token.is_empty()));
    }
}

#[tokio::test]
async fn with_a_credential_it_proposes_the_cluster_its_nodes_and_the_workloads_outside_the_system()
{
    let run = discover(cluster(), vec![account(1, Some(CA))]).await;
    let p = &run.proposal;

    let cluster = of_kind(p, "k8s_cluster");
    assert_eq!(cluster.len(), 1);
    assert_eq!(cluster[0].name, "Cluster");
    assert_eq!(cluster[0].params, json!({}));

    let nodes: Vec<(&str, bool)> = of_kind(p, "k8s_node")
        .iter()
        .map(|s| (s.name.as_str(), s.selected))
        .collect();
    // The cordoned node is ready, so it is proposed and selected like the others.
    assert_eq!(
        nodes,
        [
            ("Node k8s-cp1", true),
            ("Node k8s-w1", true),
            ("Node k8s-w2", true)
        ]
    );

    // kube-system's coredns, traefik, metrics-server and the rest are left out.
    assert_eq!(workload_names(p), PWLAB);
    let web_ok = of_kind(p, "k8s_workload")
        .into_iter()
        .find(|s| s.name == "Deployment pwlab/web-ok")
        .expect("web-ok");
    assert_eq!(
        web_ok.params,
        json!({"namespace": "pwlab", "kind": "deployment", "name": "web-ok"})
    );
    assert_eq!(web_ok.identity_key, "k8s_workload:pwlab/deployment/web-ok");
    assert!(of_kind(p, "k8s_workload").iter().all(|s| s.selected));

    // With the cluster sensor the separate certificate check is not needed.
    assert!(of_kind(p, "tls_cert").is_empty());
    assert_eq!(
        of_kind(p, "tcp_port")
            .iter()
            .filter(|s| s.params["port"] == 6443)
            .count(),
        1
    );

    let registry = Registry::new();
    for s in p.sensors.iter().filter(|s| s.kind.starts_with("k8s_")) {
        assert!(
            registry.validate(&s.kind, &s.params).is_ok(),
            "{}: {}",
            s.name,
            s.params
        );
        // The credential's authority checks the certificate: nothing is pinned.
        assert!(s.params.get("tls_fingerprint").is_none(), "{}", s.name);
        assert_eq!(s.credential_id, Some(cred_id(1)), "{}", s.name);
    }

    let c = check(p);
    assert!(c.ok);
    assert_eq!(
        c.detail,
        format!(
            "Kubernetes v1.37.3+k3s1: 3 node(s), 7 workload(s) in every namespace but \
             kube-system, kube-public, kube-node-lease read with the service account. The \
             certificate was checked; its SHA-256 fingerprint is {}",
            pin()
        )
    );
    // Read with the token and the authority, the certificate checked.
    for e in run.kube.endpoints().iter().skip(1) {
        assert_eq!(e.token, TOKEN);
        assert!(e.verify_tls && e.tls_fingerprint.is_none() && !e.roots.is_empty());
    }
    assert_no_token(&run);
}

#[tokio::test]
async fn named_namespaces_are_read_one_by_one_and_nothing_else() {
    let run = discover_with(cluster(), vec![account(1, Some(CA))], |r| {
        r.kubernetes_namespaces = vec!["pwlab".into()];
    })
    .await;
    assert_eq!(workload_names(&run.proposal), PWLAB);
    let paths = run.kube.paths();
    assert!(
        paths
            .iter()
            .all(|p| !p.starts_with("/apis/apps/v1/deployments")),
        "{paths:?}"
    );
    assert!(paths.contains(&"/apis/apps/v1/namespaces/pwlab/statefulsets?limit=500".to_owned()));
    assert!(
        check(&run.proposal)
            .detail
            .contains("7 workload(s) in namespace(s) pwlab")
    );

    // A namespace with no workloads proposes none, and says so by its count.
    let kube = cluster().ok(
        "/apis/apps/v1/namespaces/empty/deployments?limit=500",
        r#"{"kind":"DeploymentList","apiVersion":"apps/v1","metadata":{},"items":[]}"#,
    );
    let kube = kube
        .ok(
            "/apis/apps/v1/namespaces/empty/statefulsets?limit=500",
            r#"{"items":[]}"#,
        )
        .ok(
            "/apis/apps/v1/namespaces/empty/daemonsets?limit=500",
            r#"{"items":[]}"#,
        );
    let run = discover_with(kube, vec![account(1, Some(CA))], |r| {
        r.kubernetes_namespaces = vec!["empty".into()];
    })
    .await;
    assert!(of_kind(&run.proposal, "k8s_workload").is_empty());
    assert_eq!(of_kind(&run.proposal, "k8s_node").len(), 3);
    assert!(
        check(&run.proposal)
            .detail
            .contains("0 workload(s) in namespace(s) empty")
    );
}

#[tokio::test]
async fn without_an_authority_an_untrusted_certificate_is_pinned() {
    // The anonymous question, then the checked attempt that the certificate fails, then the
    // pinned one.
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .fail("/version", ProtoError::protocol(TLS_REFUSED))
        .ok("/version", &fixture("kubernetes/version.json"));
    let kube = with_lists(kube);
    let run = discover(kube, vec![account(1, None)]).await;
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert!(k.api && k.pinned);
    for s in run
        .proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("k8s_"))
    {
        assert_eq!(s.params["tls_fingerprint"], pin(), "{}", s.name);
        assert!(
            Registry::new().validate(&s.kind, &s.params).is_ok(),
            "{}",
            s.name
        );
    }
    let c = check(&run.proposal);
    assert!(
        c.detail.contains("so the proposed sensors pin it"),
        "{}",
        c.detail
    );
    let last = run.kube.endpoints().last().cloned().expect("asked");
    assert!(last.tls_fingerprint.is_some() && !last.verify_tls);
}

fn with_lists(kube: FakeKube) -> FakeKube {
    kube.ok("/api/v1/nodes?limit=500", &fixture("kubernetes/nodes.json"))
        .ok(
            "/apis/apps/v1/deployments?limit=500",
            &fixture("kubernetes/deployments-all.json"),
        )
        .ok(
            "/apis/apps/v1/statefulsets?limit=500",
            &fixture("kubernetes/statefulsets-all.json"),
        )
        .ok(
            "/apis/apps/v1/daemonsets?limit=500",
            &fixture("kubernetes/daemonsets-all.json"),
        )
}

#[tokio::test]
async fn an_authority_that_does_not_vouch_for_the_server_is_reported_not_worked_around() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .fail("/version", ProtoError::protocol(TLS_REFUSED));
    let run = discover(with_lists(kube), vec![account(1, Some(CA))]).await;
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert!(!k.api && !k.pinned);
    assert!(
        run.proposal
            .sensors
            .iter()
            .all(|s| !s.kind.starts_with("k8s_"))
    );
    let c = check(&run.proposal);
    assert!(!c.ok);
    assert!(c.detail.contains("is not trusted"), "{}", c.detail);
    assert!(
        run.kube
            .endpoints()
            .iter()
            .all(|e| e.tls_fingerprint.is_none())
    );
}

#[tokio::test]
async fn a_refused_token_is_reported_and_the_next_credential_is_tried() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .status("/version", 401, &fixture("kubernetes/error-401.json"))
        .ok("/version", &fixture("kubernetes/version.json"));
    let run = discover(
        with_lists(kube),
        vec![account(1, Some(CA)), account(2, Some(CA))],
    )
    .await;
    let checks: Vec<_> = run
        .proposal
        .checks
        .iter()
        .filter(|c| c.check == "kubernetes")
        .collect();
    assert_eq!(checks.len(), 2);
    assert!(
        !checks[0].ok && checks[0].detail.contains("HTTP 401"),
        "{}",
        checks[0].detail
    );
    assert_eq!(checks[0].failure, Some(FailureKind::AuthFailed));
    assert!(checks[1].ok);
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert_eq!(k.credential_id, Some(cred_id(2)));
    assert!(
        of_kind(&run.proposal, "k8s_node")
            .iter()
            .all(|s| s.credential_id == Some(cred_id(2)))
    );
    assert_no_token(&run);
}

#[tokio::test]
async fn a_role_without_a_permission_is_named() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .ok("/version", &fixture("kubernetes/version.json"))
        .ok("/api/v1/nodes?limit=500", &fixture("kubernetes/nodes.json"))
        .status(
            "/apis/apps/v1/deployments?limit=500",
            403,
            &kube_status(
                403,
                "Forbidden",
                "deployments.apps is forbidden: User \"system:serviceaccount:probeward:monitor\" \
                 cannot list resource \"deployments\" in API group \"apps\" at the cluster scope",
            ),
        );
    let run = discover(kube, vec![account(1, Some(CA))]).await;
    let c = check(&run.proposal);
    assert!(!c.ok);
    assert!(
        c.detail
            .contains("may not list deployments.apps (HTTP 403)"),
        "{}",
        c.detail
    );
    assert_eq!(
        run.fp
            .kubernetes
            .as_ref()
            .and_then(|k| k.login_error.as_deref()),
        Some(c.detail.as_str())
    );
    // Half a cluster is not proposed: nothing of it is.
    assert!(
        run.proposal
            .sensors
            .iter()
            .all(|s| !s.kind.starts_with("k8s_"))
    );
}

#[tokio::test]
async fn a_node_that_is_not_ready_is_listed_but_not_selected() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .ok("/version", &fixture("kubernetes/version.json"))
        .ok(
            "/api/v1/nodes?limit=500",
            &fixture("kubernetes/nodes-one-not-ready.json"),
        )
        .ok(
            "/apis/apps/v1/deployments?limit=500",
            &fixture("kubernetes/deployments-all.json"),
        )
        .ok(
            "/apis/apps/v1/statefulsets?limit=500",
            &fixture("kubernetes/statefulsets-all.json"),
        )
        .ok(
            "/apis/apps/v1/daemonsets?limit=500",
            &fixture("kubernetes/daemonsets-all.json"),
        );
    let run = discover(kube, vec![account(1, Some(CA))]).await;
    let nodes: Vec<(&str, bool)> = of_kind(&run.proposal, "k8s_node")
        .iter()
        .map(|s| (s.name.as_str(), s.selected))
        .collect();
    assert_eq!(
        nodes,
        [
            ("Node k8s-cp1", true),
            ("Node k8s-w1", false),
            ("Node k8s-w2", true)
        ]
    );
}

/// A node list of `n` ready nodes, from the recorded first node.
fn many_nodes(n: usize) -> String {
    let recorded: Value =
        serde_json::from_str(&fixture("kubernetes/nodes.json")).expect("nodes.json");
    let first = recorded["items"][0].clone();
    let items: Vec<Value> = (0..n)
        .map(|i| {
            let mut node = first.clone();
            node["metadata"]["name"] = json!(format!("node-{i:03}"));
            node
        })
        .collect();
    json!({"kind": "NodeList", "apiVersion": "v1", "metadata": {}, "items": items}).to_string()
}

/// A deployment list of `n` deployments in namespace `ns`.
fn many_deployments(ns: &str, n: usize) -> String {
    let items: Vec<Value> = (0..n)
        .map(|i| json!({"metadata": {"name": format!("app-{i:03}"), "namespace": ns}}))
        .collect();
    json!({"kind": "DeploymentList", "apiVersion": "apps/v1", "metadata": {}, "items": items})
        .to_string()
}

#[tokio::test]
async fn one_cluster_proposes_at_most_a_bounded_number_of_sensors() {
    let kube = FakeKube::default()
        .certificates(vec![CERT.to_vec()])
        .status(
            "/version",
            401,
            &fixture("kubernetes/version-anonymous.json"),
        )
        .ok("/version", &fixture("kubernetes/version.json"))
        .ok("/api/v1/nodes?limit=500", &many_nodes(130))
        .ok(
            "/apis/apps/v1/deployments?limit=500",
            &many_deployments("shop", 300),
        )
        .ok(
            "/apis/apps/v1/statefulsets?limit=500",
            &fixture("kubernetes/statefulsets-all.json"),
        )
        .ok(
            "/apis/apps/v1/daemonsets?limit=500",
            &fixture("kubernetes/daemonsets-all.json"),
        );
    let run = discover(kube, vec![account(1, Some(CA))]).await;
    let p = &run.proposal;
    assert_eq!(of_kind(p, "k8s_node").len(), 100);
    assert_eq!(of_kind(p, "k8s_workload").len(), 250);
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    // pwlab's stateful set and daemon set come first by namespace; 52 of shop's 300 deployments
    // are beyond the bound.
    assert_eq!((k.nodes_left_out, k.workloads_left_out), (30, 52));
    assert!(
        check(p)
            .detail
            .contains("30 more node(s) and 52 more workload(s) were not proposed"),
        "{}",
        check(p).detail
    );
    // The same cut every time: the first by namespace, kind and name.
    assert_eq!(
        of_kind(p, "k8s_node").last().map(|s| s.name.as_str()),
        Some("Node node-099")
    );
}

#[tokio::test]
async fn a_second_run_proposes_nothing_new() {
    let first = discover(cluster(), vec![account(1, Some(CA))]).await;
    let existing: Vec<ExistingSensor> = first
        .proposal
        .sensors
        .iter()
        .map(|s| ExistingSensor {
            kind: s.kind.clone(),
            params: s.params.clone(),
        })
        .collect();
    let second = discover(cluster(), vec![account(1, Some(CA))]).await;
    assert_eq!(first.proposal.sensors, second.proposal.sensors);
    let diff = diff_against_existing(&Registry::new(), &existing, &second.proposal);
    assert!(diff.to_add.is_empty() && diff.no_longer_proposed.is_empty());
}

#[tokio::test]
async fn an_api_server_on_another_port_is_found_there_and_the_sensors_use_it() {
    let run = discover_with(cluster(), vec![account(1, Some(CA))], |r| {
        r.kubernetes_port = 443;
    })
    .await;
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert_eq!(k.port, 443);
    for s in run
        .proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("k8s_"))
    {
        assert_eq!(s.params["port"], 443, "{}", s.name);
    }
    assert!(run.kube.endpoints().iter().all(|e| e.port == 443));
}

#[tokio::test]
async fn a_closed_port_is_not_asked() {
    let mut f = Fakes::new();
    f.tcp = Arc::new(FakeTcp::default().open(22, Duration::from_millis(1), None));
    let kube = Arc::new(cluster());
    f.kube = kube.clone();
    let mut req = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
    req.check_timeout = Duration::from_millis(200);
    req.banner_wait = Duration::from_millis(20);
    req.kubernetes_credentials = vec![account(1, Some(CA))];
    let fp = fingerprint(&f.clients(), &req).await;
    assert!(fp.kubernetes.is_none());
    assert!(kube.paths().is_empty());
}
