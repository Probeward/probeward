//! Discovery of a Kubernetes API server: does the port answer as one, and with a `kubernetes`
//! credential offered, which nodes and workloads does the cluster hold.
//!
//! The first request carries no token: an API server answers `/version` either with its version
//! or, where anonymous requests are turned off (k3s, most managed clusters), with a `Status`
//! object refusing it. Both say "Kubernetes"; any other HTTPS server answers something else.
//!
//! With a credential the cluster is read with the certificate checked, against the credential's
//! authority or the system's. Only when the credential has no authority and the certificate is
//! not trusted is the certificate discovery saw pinned instead, as the Proxmox VE and vSphere
//! discovery do: an API server's certificate is usually renewed by the cluster itself, which a
//! pin does not survive, so a pin is the fallback and not the rule.

use super::fingerprint::{CheckResult, DiscoveryRequest};
use crate::error::ProtoError;
use crate::proto::kube::types::{Node, ObjectMeta, VersionInfo};
use crate::proto::kube::{
    self, KubeClient, KubeEndpoint, get_json, list, validate_namespace, validate_object_name,
};
use crate::proto::pin::{display_fingerprint, fingerprint_of};
use probeward_model::{Credential, CredentialId, FailureKind, PollTarget};
use serde::{Deserialize, Serialize};

pub const KUBERNETES_PORT: u16 = kube::DEFAULT_PORT;
/// At most this many nodes are proposed for one cluster.
pub const MAX_NODES: usize = 100;
/// At most this many workloads are proposed for one cluster, over all namespaces.
pub const MAX_WORKLOADS: usize = 250;
/// At most this many namespaces are read when they are named.
pub const MAX_NAMESPACES: usize = 32;
/// The namespaces left out unless they are named: what the cluster runs for itself.
pub const SYSTEM_NAMESPACES: &[&str] = &["kube-system", "kube-public", "kube-node-lease"];

/// The workload kinds proposed: the resource in the API, the word the sensor's `kind` takes,
/// and the word a person reads.
const KINDS: &[(&str, &str, &str)] = &[
    ("deployments", "deployment", "Deployment"),
    ("statefulsets", "statefulset", "StatefulSet"),
    ("daemonsets", "daemonset", "DaemonSet"),
];

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct KubeNodeEntry {
    pub name: String,
    pub ready: bool,
    pub cordoned: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct KubeWorkloadEntry {
    pub namespace: String,
    /// `deployment`, `statefulset` or `daemonset`, as the `k8s_workload` sensor takes it.
    pub kind: String,
    pub name: String,
}

impl KubeWorkloadEntry {
    /// `Deployment`, `StatefulSet`, `DaemonSet`.
    pub fn kind_label(&self) -> &'static str {
        KINDS
            .iter()
            .find(|(_, k, _)| *k == self.kind)
            .map_or("Workload", |(_, _, label)| label)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct KubernetesFinding {
    pub port: u16,
    /// SHA-256 of the certificate the server presented, in the usual colon-separated form.
    pub fingerprint: String,
    /// `gitVersion`, from the anonymous answer where the server gives it, else from the
    /// authenticated one.
    #[serde(default)]
    pub version: Option<String>,
    /// The `kubernetes` credential that could read the cluster.
    #[serde(default)]
    pub credential_id: Option<CredentialId>,
    /// A credential worked and could read what the sensors need.
    pub api: bool,
    /// Neither the credential's authority nor the system vouches for the certificate, so the
    /// proposed sensors pin it.
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub nodes: Vec<KubeNodeEntry>,
    #[serde(default)]
    pub workloads: Vec<KubeWorkloadEntry>,
    /// The namespaces whose workloads were read. Empty: every namespace but the system ones.
    #[serde(default)]
    pub namespaces: Vec<String>,
    /// Nodes beyond [`MAX_NODES`], not proposed.
    #[serde(default)]
    pub nodes_left_out: usize,
    /// Workloads beyond [`MAX_WORKLOADS`], not proposed.
    #[serde(default)]
    pub workloads_left_out: usize,
    /// Why an offered credential did not give the lists, in the words the sensors use.
    #[serde(default)]
    pub login_error: Option<String>,
}

/// The parts of a listed workload discovery needs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Listed {
    metadata: ObjectMeta,
}

/// Is this answer to an anonymous `/version` one an API server gives? Its version, if it said.
fn recognise(status: u16, body: &[u8]) -> Option<Option<String>> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    match status {
        200 => {
            let info: VersionInfo = serde_json::from_value(v).ok()?;
            let git = info.git_version.trim();
            (git.starts_with('v') && info.major_minor().is_some())
                .then(|| Some(git.chars().take(64).collect()))
        }
        401 | 403 => (v["kind"] == "Status" && v["apiVersion"] == "v1").then_some(None),
        _ => None,
    }
}

/// The namespaces to read, as the request names them: valid names only, each once, at most
/// [`MAX_NAMESPACES`]. Empty means every namespace but the system ones.
fn chosen_namespaces(req: &DiscoveryRequest) -> Vec<String> {
    let mut out: Vec<String> = req
        .kubernetes_namespaces
        .iter()
        .map(|n| n.trim().to_owned())
        .filter(|n| validate_namespace(n).is_ok())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_NAMESPACES);
    out
}

async fn read_lists(
    kube: &dyn KubeClient,
    ep: &KubeEndpoint,
    finding: &mut KubernetesFinding,
) -> Result<(), ProtoError> {
    let version: VersionInfo = get_json(kube, ep, "/version").await?;
    if finding.version.is_none() && !version.git_version.trim().is_empty() {
        finding.version = Some(version.git_version.trim().chars().take(64).collect());
    }

    let mut nodes: Vec<KubeNodeEntry> = list::<Node>(kube, ep, "/api/v1/nodes", "")
        .await?
        .into_iter()
        // A name the sensor would refuse cannot be proposed.
        .filter(|n| validate_object_name(&n.metadata.name).is_ok())
        .map(|n| KubeNodeEntry {
            ready: n.ready() == Some(true),
            cordoned: n.spec.unschedulable,
            name: n.metadata.name,
        })
        .collect();
    // The API lists in name order today, but nothing promises it; the proposal must not depend
    // on it, or two runs over the same cluster would propose in different orders.
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    nodes.dedup_by(|a, b| a.name == b.name);
    finding.nodes_left_out = nodes.len().saturating_sub(MAX_NODES);
    nodes.truncate(MAX_NODES);
    finding.nodes = nodes;

    let mut workloads = Vec::new();
    for (resource, kind, _) in KINDS {
        let listed: Vec<(String, Listed)> = if finding.namespaces.is_empty() {
            list::<Listed>(kube, ep, &format!("/apis/apps/v1/{resource}"), "")
                .await?
                .into_iter()
                .map(|w| (w.metadata.namespace.clone().unwrap_or_default(), w))
                .filter(|(ns, _)| !SYSTEM_NAMESPACES.contains(&ns.as_str()))
                .collect()
        } else {
            let mut out = Vec::new();
            for ns in &finding.namespaces {
                let path = format!("/apis/apps/v1/namespaces/{ns}/{resource}");
                out.extend(
                    list::<Listed>(kube, ep, &path, "")
                        .await?
                        .into_iter()
                        .map(|w| (ns.clone(), w)),
                );
            }
            out
        };
        workloads.extend(
            listed
                .into_iter()
                .filter(|(ns, w)| {
                    validate_namespace(ns).is_ok() && validate_object_name(&w.metadata.name).is_ok()
                })
                .map(|(namespace, w)| KubeWorkloadEntry {
                    namespace,
                    kind: (*kind).to_owned(),
                    name: w.metadata.name,
                }),
        );
    }
    workloads
        .sort_by(|a, b| (&a.namespace, &a.kind, &a.name).cmp(&(&b.namespace, &b.kind, &b.name)));
    workloads.dedup();
    finding.workloads_left_out = workloads.len().saturating_sub(MAX_WORKLOADS);
    workloads.truncate(MAX_WORKLOADS);
    finding.workloads = workloads;
    Ok(())
}

/// A failure of the TLS handshake over the certificate, as the web client words it.
fn certificate_refused(e: &ProtoError) -> bool {
    e.kind == FailureKind::Protocol
        && e.message.starts_with("TLS error:")
        && (e.message.contains("is not trusted") || e.message.contains("is not valid for"))
}

/// Read the cluster with one credential: checked against its authority (or the system's), and,
/// when it has no authority and the certificate is not trusted, pinned to what discovery saw.
async fn read_with(
    kube: &dyn KubeClient,
    target: &PollTarget,
    credential: &Credential,
    req: &DiscoveryRequest,
    finding: &mut KubernetesFinding,
) -> Result<(), ProtoError> {
    let has_authority = matches!(
        credential,
        Credential::Kubernetes { ca_certificate: Some(ca), .. } if !ca.trim().is_empty()
    );
    let checked = KubeEndpoint::build(
        target,
        Some(credential),
        req.kubernetes_port,
        true,
        &None,
        req.check_timeout,
    )?;
    let mut attempt = finding.clone();
    match read_lists(kube, &checked, &mut attempt).await {
        Ok(()) => {
            *finding = attempt;
            return Ok(());
        }
        // An authority the administrator gave that does not vouch for the server is a finding,
        // not something to work around.
        Err(e) if has_authority || !certificate_refused(&e) => return Err(e),
        Err(_) => {}
    }
    let pinned = KubeEndpoint::build(
        target,
        Some(credential),
        req.kubernetes_port,
        false,
        &Some(finding.fingerprint.clone()),
        req.check_timeout,
    )?;
    let mut attempt = finding.clone();
    read_lists(kube, &pinned, &mut attempt).await?;
    attempt.pinned = true;
    *finding = attempt;
    Ok(())
}

fn summary(f: &KubernetesFinding) -> String {
    let scope = if f.namespaces.is_empty() {
        format!("every namespace but {}", SYSTEM_NAMESPACES.join(", "))
    } else {
        format!("namespace(s) {}", f.namespaces.join(", "))
    };
    let mut out = format!(
        "Kubernetes {}: {} node(s), {} workload(s) in {scope} read with the service account",
        f.version.as_deref().unwrap_or("?"),
        f.nodes.len(),
        f.workloads.len(),
    );
    if f.nodes_left_out > 0 || f.workloads_left_out > 0 {
        out.push_str(&format!(
            "; {} more node(s) and {} more workload(s) were not proposed (at most {MAX_NODES} \
             nodes and {MAX_WORKLOADS} workloads per cluster; name the namespaces to choose \
             which)",
            f.nodes_left_out, f.workloads_left_out
        ));
    }
    if f.pinned {
        out.push_str(&format!(
            ". The certificate is not trusted and the credential holds no authority, so the \
             proposed sensors pin it, SHA-256 fingerprint {}; add the cluster's authority to the \
             credential to check it instead",
            f.fingerprint
        ));
    } else {
        out.push_str(&format!(
            ". The certificate was checked; its SHA-256 fingerprint is {}",
            f.fingerprint
        ));
    }
    out
}

/// Probe the API server port of one address. `None` when nothing answers there as Kubernetes.
pub(super) async fn probe_kubernetes(
    clients: &crate::proto::Clients,
    req: &DiscoveryRequest,
    port_open: bool,
) -> (Option<KubernetesFinding>, Vec<CheckResult>) {
    if !port_open {
        return (None, Vec::new());
    }
    let kube = clients.kube.as_ref();
    let target = PollTarget {
        address: req.address,
        hostname: req.hostname.clone(),
    };
    let anonymous = KubeEndpoint::anonymous(&target, req.kubernetes_port, req.check_timeout);
    let answer = match kube.get(&anonymous, "/version").await {
        Ok(a) => a,
        Err(e) => return (None, vec![CheckResult::failed("kubernetes", &e)]),
    };
    // Any other HTTPS server answers something else, which is not an error worth showing.
    let Some(version) = recognise(answer.status, &answer.body) else {
        return (None, Vec::new());
    };
    let Some(leaf) = answer.peer_certificates.first() else {
        return (None, Vec::new());
    };
    let mut finding = KubernetesFinding {
        port: req.kubernetes_port,
        fingerprint: display_fingerprint(&fingerprint_of(leaf)),
        version,
        credential_id: None,
        api: false,
        pinned: false,
        nodes: Vec::new(),
        workloads: Vec::new(),
        namespaces: chosen_namespaces(req),
        nodes_left_out: 0,
        workloads_left_out: 0,
        login_error: None,
    };
    let accounts: Vec<_> = req
        .kubernetes_credentials
        .iter()
        .filter(|c| matches!(c.credential, Credential::Kubernetes { .. }))
        .collect();
    if accounts.is_empty() {
        let what = finding
            .version
            .as_deref()
            .map_or("A Kubernetes API server".to_owned(), |v| {
                format!("Kubernetes {v}")
            });
        return (
            Some(finding.clone()),
            vec![CheckResult::ok(
                "kubernetes",
                format!(
                    "{what} answered; offer a kubernetes credential (a read-only service \
                     account's token) to find its nodes and workloads. Its certificate has the \
                     SHA-256 fingerprint {}",
                    finding.fingerprint
                ),
            )],
        );
    }

    let mut checks = Vec::new();
    for account in accounts {
        let mut attempt = finding.clone();
        match read_with(kube, &target, &account.credential, req, &mut attempt).await {
            Ok(()) => {
                attempt.api = true;
                attempt.credential_id = Some(account.id);
                attempt.login_error = None;
                checks.push(CheckResult::ok("kubernetes", summary(&attempt)));
                return (Some(attempt), checks);
            }
            Err(e) => {
                finding.login_error.get_or_insert_with(|| e.message.clone());
                checks.push(CheckResult::failed("kubernetes", &e));
            }
        }
    }
    (Some(finding), checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_api_server_is_recognised_with_or_without_anonymous_access() {
        let refused = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure",
            "message":"Unauthorized","reason":"Unauthorized","code":401}"#;
        assert_eq!(recognise(401, refused), Some(None));
        assert_eq!(recognise(403, refused), Some(None));
        let open = br#"{"major":"1","minor":"37","gitVersion":"v1.37.3+k3s1"}"#;
        assert_eq!(recognise(200, open), Some(Some("v1.37.3+k3s1".into())));
        // Other servers: a page, an error of another API, a JSON that is not a version.
        assert_eq!(recognise(200, b"<html>hello</html>"), None);
        assert_eq!(recognise(401, br#"{"error":"unauthorized"}"#), None);
        assert_eq!(recognise(200, br#"{"version":"9.1.5"}"#), None);
        assert_eq!(recognise(404, refused), None);
    }

    #[test]
    fn the_chosen_namespaces_are_valid_sorted_and_bounded() {
        let mut req = DiscoveryRequest::new("192.0.2.10".parse().expect("address"));
        assert!(chosen_namespaces(&req).is_empty());
        req.kubernetes_namespaces = vec![
            " pwlab ".into(),
            "kube-system".into(),
            "Bad/Name".into(),
            "pwlab".into(),
        ];
        assert_eq!(chosen_namespaces(&req), ["kube-system", "pwlab"]);
        req.kubernetes_namespaces = (0..40).map(|i| format!("ns-{i:02}")).collect();
        assert_eq!(chosen_namespaces(&req).len(), MAX_NAMESPACES);
    }

    #[test]
    fn a_refused_certificate_is_told_apart_from_other_failures() {
        assert!(certificate_refused(&ProtoError::protocol(
            "TLS error: the certificate is not trusted (self-signed, or issued by an authority \
             this host does not know); install its authority on the probe host, or turn off \
             verify_tls"
        )));
        assert!(!certificate_refused(&ProtoError::protocol(
            "TLS error: the server's certificate has expired"
        )));
        assert!(!certificate_refused(&ProtoError::auth(
            "the API server refused the token (HTTP 401)"
        )));
        assert!(!certificate_refused(&ProtoError::unreachable(
            "cannot connect: connection refused"
        )));
    }
}
