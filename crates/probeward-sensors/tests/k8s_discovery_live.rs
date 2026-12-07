//! Discovery of a real Kubernetes cluster. It needs the variables of `k8s_live.rs`
//! (`PROBEWARD_TEST_K8S_URL`, `_TOKEN`, `_CA`, `_NAMESPACE`, `_NODE`, `_CORDONED_NODE`); without
//! them each test prints one line saying so and returns. The tests only read.
//!
//! They assert on the lab of `docs/dev/live-tests.md`: three nodes, one of them cordoned, and in the
//! lab's namespace the deployments web-ok, web-stalled, web-zero, crashy and oomer, the stateful set
//! db and the daemon set node-agent. Its system namespace runs k3s's own deployments and daemon set,
//! which must not be proposed unless asked for.

mod common;

use chrono::Utc;
use probeward_model::{Credential, CredentialId, PollOutcome, PollTarget};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, Fingerprint, fingerprint, propose,
};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, PollContext, Registry};
use std::net::IpAddr;
use std::time::Duration;

const WORKLOADS: [(&str, &str); 7] = [
    ("daemonset", "node-agent"),
    ("deployment", "crashy"),
    ("deployment", "oomer"),
    ("deployment", "web-ok"),
    ("deployment", "web-stalled"),
    ("deployment", "web-zero"),
    ("statefulset", "db"),
];

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    addr: IpAddr,
    port: u16,
    token: String,
    ca: String,
    namespace: String,
    node: String,
    cordoned: String,
}

fn lab(test: &str) -> Option<Lab> {
    let vars = (
        var("PROBEWARD_TEST_K8S_URL"),
        var("PROBEWARD_TEST_K8S_TOKEN"),
        var("PROBEWARD_TEST_K8S_CA"),
        var("PROBEWARD_TEST_K8S_NAMESPACE"),
        var("PROBEWARD_TEST_K8S_NODE"),
        var("PROBEWARD_TEST_K8S_CORDONED_NODE"),
    );
    let (Some(url), Some(token), Some(ca), Some(namespace), Some(node), Some(cordoned)) = vars
    else {
        println!(
            "{test}: PROBEWARD_TEST_K8S_URL/TOKEN/CA/NAMESPACE/NODE/CORDONED_NODE not set, live Kubernetes test not run"
        );
        return None;
    };
    let url = url::Url::parse(&url).expect("PROBEWARD_TEST_K8S_URL must be a URL");
    let addr: IpAddr = url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse().ok())
        .expect("PROBEWARD_TEST_K8S_URL must have an IP address as host");
    Some(Lab {
        addr,
        port: url.port_or_known_default().expect("port"),
        token,
        ca,
        namespace,
        node,
        cordoned,
    })
}

fn cred_id() -> CredentialId {
    "00000000-0000-7000-8000-0000000000e1"
        .parse()
        .expect("valid uuid")
}

struct Run {
    fp: Fingerprint,
    proposal: DiscoveryProposal,
}

impl Lab {
    async fn discover(&self, ca: Option<&str>, with_token: bool, namespaces: &[&str]) -> Run {
        let mut req = DiscoveryRequest::new(self.addr);
        req.tcp_ports = vec![self.port];
        req.kubernetes_port = self.port;
        req.check_timeout = Duration::from_secs(10);
        req.kubernetes_namespaces = namespaces.iter().map(|n| (*n).to_owned()).collect();
        if with_token {
            req.kubernetes_credentials = vec![DiscoveryCredential {
                id: cred_id(),
                credential: Credential::Kubernetes {
                    token: self.token.clone(),
                    ca_certificate: ca.map(str::to_owned),
                },
            }];
        }
        let fp = fingerprint(&Clients::system(), &req).await;
        let proposal = propose(
            &Templates::load_embedded().expect("templates"),
            &Registry::new(),
            &fp,
        );
        let all = serde_json::to_string(&fp).expect("fingerprint")
            + &serde_json::to_string(&proposal.sensors).expect("sensors")
            + &serde_json::to_string(&proposal.checks).expect("checks");
        assert!(!all.contains(&self.token), "the token is in the result");
        Run { fp, proposal }
    }

    /// Poll a proposed sensor the way it would be created: its parameters, the credential
    /// discovery used. It must work as proposed.
    async fn poll_as_proposed(&self, p: &DiscoveryProposal, name: &str, ca: Option<&str>) {
        let s = p
            .sensors
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name} was not proposed"));
        let ctx = PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Kubernetes {
                token: self.token.clone(),
                ca_certificate: ca.map(str::to_owned),
            }),
            timeout: Duration::from_secs(20),
            now: Utc::now(),
            clients: Clients::system(),
        };
        let o = common::build(&s.kind, s.params.clone())
            .poll(&ctx, None)
            .await;
        assert!(
            matches!(o.outcome, PollOutcome::Ok { .. }),
            "{name} as proposed: {}",
            common::message(&o)
        );
    }

    fn workloads(&self, p: &DiscoveryProposal) -> Vec<(String, String, String)> {
        let mut out: Vec<(String, String, String)> = p
            .sensors
            .iter()
            .filter(|s| s.kind == "k8s_workload")
            .map(|s| {
                let text = |k: &str| s.params[k].as_str().unwrap_or_default().to_owned();
                (text("namespace"), text("kind"), text("name"))
            })
            .collect();
        out.sort();
        out
    }

    fn expected_workloads(&self) -> Vec<(String, String, String)> {
        WORKLOADS
            .iter()
            .map(|(k, n)| (self.namespace.clone(), (*k).to_owned(), (*n).to_owned()))
            .collect()
    }
}

fn detail(p: &DiscoveryProposal) -> String {
    p.checks
        .iter()
        .find(|c| c.check == "kubernetes")
        .map(|c| c.detail.clone())
        .unwrap_or_else(|| panic!("no kubernetes check in {:?}", p.checks))
}

#[tokio::test]
async fn k8s_discovery_without_a_token_recognises_the_api_server() {
    let Some(lab) = lab("k8s_discovery_without_a_token_recognises_the_api_server") else {
        return;
    };
    let run = lab.discover(None, false, &[]).await;
    let k = run
        .fp
        .kubernetes
        .as_ref()
        .expect("the API server was recognised");
    assert!(!k.api);
    assert!(
        run.proposal
            .addons
            .iter()
            .any(|a| a.id == "device.kubernetes")
    );
    assert!(run.proposal.sensors.iter().any(|s| s.kind == "tls_cert"));
    assert!(
        run.proposal
            .sensors
            .iter()
            .all(|s| !s.kind.starts_with("k8s_"))
    );
    println!("without a token: {}", detail(&run.proposal));
}

#[tokio::test]
async fn k8s_discovery_proposes_the_cluster_nodes_and_lab_workloads() {
    let Some(lab) = lab("k8s_discovery_proposes_the_cluster_nodes_and_lab_workloads") else {
        return;
    };
    let run = lab.discover(Some(&lab.ca), true, &[]).await;
    let p = &run.proposal;
    let d = detail(p);
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert!(k.api && !k.pinned, "{d}");
    assert_eq!(k.credential_id, Some(cred_id()));

    assert_eq!(
        p.sensors.iter().filter(|s| s.kind == "k8s_cluster").count(),
        1
    );
    let nodes: Vec<&str> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "k8s_node")
        .map(|s| s.params["node"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(nodes.len(), 3, "{nodes:?}");
    assert!(nodes.contains(&lab.node.as_str()) && nodes.contains(&lab.cordoned.as_str()));
    // Every node of the lab is ready, the cordoned one too.
    assert!(
        p.sensors
            .iter()
            .filter(|s| s.kind == "k8s_node")
            .all(|s| s.selected)
    );

    // The lab's workloads, and nothing of kube-system.
    assert_eq!(lab.workloads(p), lab.expected_workloads(), "{d}");

    let registry = Registry::new();
    for s in p.sensors.iter().filter(|s| s.kind.starts_with("k8s_")) {
        assert!(registry.validate(&s.kind, &s.params).is_ok(), "{}", s.name);
        assert!(s.params.get("tls_fingerprint").is_none(), "{}", s.name);
        assert_eq!(s.credential_id, Some(cred_id()));
    }
    lab.poll_as_proposed(p, "Cluster", Some(&lab.ca)).await;
    lab.poll_as_proposed(p, &format!("Node {}", lab.node), Some(&lab.ca))
        .await;
    lab.poll_as_proposed(
        p,
        &format!("Deployment {}/web-ok", lab.namespace),
        Some(&lab.ca),
    )
    .await;
    println!("with the token and the authority: {d}");
    let mut names: Vec<&str> = p
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("k8s_") && s.kind != "k8s_node")
        .map(|s| s.name.as_str())
        .collect();
    names.sort_unstable();
    println!("proposed: {}", names.join(", "));
}

#[tokio::test]
async fn k8s_discovery_of_named_namespaces() {
    let Some(lab) = lab("k8s_discovery_of_named_namespaces") else {
        return;
    };
    let run = lab
        .discover(Some(&lab.ca), true, &[lab.namespace.as_str()])
        .await;
    assert_eq!(lab.workloads(&run.proposal), lab.expected_workloads());

    // Naming kube-system proposes what the cluster runs for itself, and only that.
    let run = lab.discover(Some(&lab.ca), true, &["kube-system"]).await;
    let found = lab.workloads(&run.proposal);
    assert!(!found.is_empty());
    assert!(
        found.iter().all(|(ns, _, _)| ns == "kube-system"),
        "{found:?}"
    );
    println!("kube-system: {}", detail(&run.proposal));
}

#[tokio::test]
async fn k8s_discovery_without_an_authority_pins_the_certificate() {
    let Some(lab) = lab("k8s_discovery_without_an_authority_pins_the_certificate") else {
        return;
    };
    let run = lab.discover(None, true, &[]).await;
    let k = run.fp.kubernetes.as_ref().expect("recognised");
    assert!(k.api && k.pinned, "{}", detail(&run.proposal));
    assert_eq!(lab.workloads(&run.proposal), lab.expected_workloads());
    for s in run
        .proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("k8s_"))
    {
        assert_eq!(s.params["tls_fingerprint"], k.fingerprint, "{}", s.name);
    }
    // The pinned sensors poll without the authority.
    lab.poll_as_proposed(&run.proposal, "Cluster", None).await;
    lab.poll_as_proposed(
        &run.proposal,
        &format!("StatefulSet {}/db", lab.namespace),
        None,
    )
    .await;
    println!("without an authority: {}", detail(&run.proposal));
}

#[tokio::test]
async fn k8s_discovery_with_a_wrong_token() {
    let Some(lab) = lab("k8s_discovery_with_a_wrong_token") else {
        return;
    };
    let mut req = DiscoveryRequest::new(lab.addr);
    req.tcp_ports = vec![lab.port];
    req.kubernetes_port = lab.port;
    req.check_timeout = Duration::from_secs(10);
    // The shape of a service account token, signed by nobody the server trusts.
    let wrong = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJub2JvZHkifQ.c2lnbmF0dXJl"; // gitleaks:allow
    req.kubernetes_credentials = vec![DiscoveryCredential {
        id: cred_id(),
        credential: Credential::Kubernetes {
            token: wrong.into(),
            ca_certificate: Some(lab.ca.clone()),
        },
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let k = fp.kubernetes.as_ref().expect("recognised");
    assert!(!k.api);
    let m = k.login_error.clone().unwrap_or_default();
    assert!(m.contains("HTTP 401"), "{m}");
    assert!(!serde_json::to_string(&fp).expect("json").contains(wrong));
    println!("wrong token: {m}");
}
