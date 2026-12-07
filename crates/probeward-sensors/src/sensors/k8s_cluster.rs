//! `k8s_cluster`: whether a Kubernetes cluster's API server is ready, which version it runs, how
//! long its serving certificate lasts, how many nodes are not ready, how many pods are stuck
//! pending or have failed, and, where the cluster has the metrics API, how busy its nodes are.
//!
//! Everything is read from the API server with a service account token that can only read. The
//! tests replay scrubbed answers of a k3s cluster (`fixtures/kubernetes`).

use super::k8s_common::{count, default_port, default_true, endpoint, names, validate_connection};
use super::tls_cert::Expiry;
use crate::error::ProtoError;
use crate::proto::kube::types::{HealthChecks, Node, NodeMetrics, Pod, VersionInfo};
use crate::proto::kube::{
    self, KubeClient, KubeEndpoint, get_json, get_json_if_served, list, quantity, status_error,
};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Pods in these phases are what the sensor counts; asking the server to leave out the running
/// and finished ones keeps the answer small in a cluster of thousands of pods.
const NOT_RUNNING: &str = "fieldSelector=status.phase%21%3DRunning%2Cstatus.phase%21%3DSucceeded";
/// Names shown in a message per list.
const SHOWN: usize = 3;

/// Parameters of the `k8s_cluster` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sClusterParams {
    /// Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Count the pending and failed pods of this namespace only. Without it, every namespace
    /// is counted. Nodes belong to no namespace and are always counted whole.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Check the API server's certificate against the authority in the credential, or the
    /// system store when the credential has none. Ignored when `tls_fingerprint` is set.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), instead of checking its chain, dates and name.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct K8sCluster;

impl KindSpec for K8sCluster {
    const KIND: &'static str = "k8s_cluster";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sClusterParams;

    fn validate(p: &K8sClusterParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, p.namespace.as_deref())
    }
    fn identity(p: &K8sClusterParams) -> String {
        match &p.namespace {
            Some(ns) => format!("k8s_cluster:{ns}"),
            None => "k8s_cluster".to_owned(),
        }
    }
    fn build(p: K8sClusterParams) -> Box<dyn Sensor> {
        Box::new(ClusterSensor(p))
    }
}

struct ClusterSensor(K8sClusterParams);

/// What `/readyz` says, with what the request itself showed.
struct Readiness {
    checks: HealthChecks,
    elapsed: std::time::Duration,
    chain: Vec<Vec<u8>>,
}

async fn readiness(kube: &dyn KubeClient, ep: &KubeEndpoint) -> Result<Readiness, ProtoError> {
    let path = "/readyz?verbose";
    let resp = kube.get(ep, path).await?;
    // 500 is how the server says a check failed, with the list of checks in the body.
    if !matches!(resp.status, 200 | 500) {
        return Err(status_error(path, &resp));
    }
    Ok(Readiness {
        checks: HealthChecks::parse(resp.status, &String::from_utf8_lossy(&resp.body)),
        elapsed: resp.elapsed,
        chain: resp.peer_certificates,
    })
}

/// The cluster's nodes, boiled down to what the channels and the message need.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct NodeView {
    pub total: usize,
    pub not_ready: Vec<String>,
    pub cordoned: Vec<String>,
    /// Allocatable CPU (cores) and memory (bytes) per node, by name.
    pub allocatable: BTreeMap<String, (Option<f64>, Option<f64>)>,
}

pub(crate) fn read_nodes(nodes: &[Node]) -> NodeView {
    let mut v = NodeView {
        total: nodes.len(),
        ..NodeView::default()
    };
    for n in nodes {
        let name = n.metadata.name.clone();
        // A node that has not reported a Ready condition yet is not ready either.
        if n.ready() != Some(true) {
            v.not_ready.push(name.clone());
        }
        if n.spec.unschedulable {
            v.cordoned.push(name.clone());
        }
        let a = &n.status.allocatable;
        v.allocatable.insert(
            name,
            (
                a.get("cpu").and_then(|q| quantity(q)),
                a.get("memory").and_then(|q| quantity(q)),
            ),
        );
    }
    v
}

/// The share of allocatable CPU and memory in use, over the nodes the metrics API reports.
/// A node it does not report counts neither way, so a node that just joined does not make the
/// cluster look idle.
pub(crate) fn usage(view: &NodeView, metrics: &[NodeMetrics]) -> (Option<f64>, Option<f64>) {
    let (mut cpu_used, mut cpu_total, mut mem_used, mut mem_total) = (0.0, 0.0, 0.0, 0.0);
    let (mut cpu_seen, mut mem_seen) = (false, false);
    for m in metrics {
        let Some((cpu_alloc, mem_alloc)) = view.allocatable.get(&m.metadata.name) else {
            continue;
        };
        if let (Some(used), Some(total)) = (m.usage.get("cpu").and_then(|q| quantity(q)), cpu_alloc)
        {
            cpu_used += used;
            cpu_total += total;
            cpu_seen = true;
        }
        if let (Some(used), Some(total)) =
            (m.usage.get("memory").and_then(|q| quantity(q)), mem_alloc)
        {
            mem_used += used;
            mem_total += total;
            mem_seen = true;
        }
    }
    let pct =
        |seen: bool, used: f64, total: f64| (seen && total > 0.0).then(|| used / total * 100.0);
    (
        pct(cpu_seen, cpu_used, cpu_total),
        pct(mem_seen, mem_used, mem_total),
    )
}

/// Pending and failed pods, each as `name (reason)`, or `namespace/name (reason)` when every
/// namespace is counted.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct PodView {
    pub pending: Vec<String>,
    pub failed: Vec<String>,
    pub unknown: usize,
}

pub(crate) fn read_pods(pods: &[Pod], with_namespace: bool) -> PodView {
    let mut v = PodView::default();
    for p in pods {
        let name = match (&p.metadata.namespace, with_namespace) {
            (Some(ns), true) => format!("{ns}/{}", p.metadata.name),
            _ => p.metadata.name.clone(),
        };
        let label = match p.reason() {
            Some(r) => format!("{name} ({r})"),
            None => name,
        };
        match p.status.phase.as_str() {
            "Pending" => v.pending.push(label),
            "Failed" => v.failed.push(label),
            "Running" | "Succeeded" => {}
            _ => v.unknown += 1,
        }
    }
    v
}

fn opt(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

#[async_trait]
impl Sensor for ClusterSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ep = match endpoint(ctx, p.port, p.verify_tls, &p.tls_fingerprint) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let kube = ctx.clients.kube.as_ref();
        let ready = match readiness(kube, &ep).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let pods_path = match &p.namespace {
            Some(ns) => format!("/api/v1/namespaces/{}/pods", kube::encode(ns)),
            None => "/api/v1/pods".to_owned(),
        };
        // `/readyz` answers anybody, so these are the first requests the token is checked by.
        let read = async {
            let version: VersionInfo = get_json(kube, &ep, "/version").await?;
            let nodes: Vec<Node> = list(kube, &ep, "/api/v1/nodes", "").await?;
            let pods: Vec<Pod> = list(kube, &ep, &pods_path, NOT_RUNNING).await?;
            Ok::<_, ProtoError>((version, nodes, pods))
        };
        let (version, nodes, pods) = match read.await {
            Ok(r) => r,
            Err(e) if ready.checks.passed => return PollOutput::from_error(e, previous),
            // The server says it is not ready, and indeed cannot answer: that is the reading.
            Err(e) => return not_ready_only(&ready, ctx, &e, previous),
        };
        let node_view = read_nodes(&nodes);
        let pod_view = read_pods(&pods, p.namespace.is_none());

        // The metrics API is optional: absent, refused or broken, it leaves CPU and memory
        // unknown and says why, and never fails the poll.
        let metrics: Result<Option<MetricsList>, ProtoError> =
            get_json_if_served(kube, &ep, "/apis/metrics.k8s.io/v1beta1/nodes").await;
        let (cpu, mem, metrics_note) = match metrics {
            Ok(Some(m)) => {
                let (cpu, mem) = usage(&node_view, &m.items);
                (cpu, mem, None)
            }
            Ok(None) => (
                None,
                None,
                Some("CPU and memory unknown: the cluster has no metrics API".to_owned()),
            ),
            Err(e) => (
                None,
                None,
                Some(format!("CPU and memory unknown: {}", e.message)),
            ),
        };

        let expiry = Expiry::read(&ready.chain, ctx.now.timestamp()).ok();
        let failing = ready.checks.failing();
        let channels = vec![
            ChannelValue::new("ready", f64::from(u8::from(ready.checks.passed))),
            ChannelValue::new("checks_failing", failing.len() as f64),
            opt(
                "minor_version",
                version.major_minor().map(|(_, minor)| f64::from(minor)),
            ),
            opt("cert_days_remaining", expiry.as_ref().map(|e| e.leaf_days)),
            ChannelValue::new("nodes_total", node_view.total as f64),
            ChannelValue::new("nodes_not_ready", node_view.not_ready.len() as f64),
            ChannelValue::new("nodes_cordoned", node_view.cordoned.len() as f64),
            ChannelValue::new("pods_pending", pod_view.pending.len() as f64),
            ChannelValue::new("pods_failed", pod_view.failed.len() as f64),
            opt("cpu_used_pct", cpu),
            opt("mem_used_pct", mem),
            ChannelValue::new("api_ms", ms(ready.elapsed)),
        ];

        let mut parts = Vec::new();
        let release = if version.git_version.is_empty() {
            "the API server".to_owned()
        } else {
            format!("the API server ({})", version.git_version)
        };
        parts.push(if ready.checks.passed {
            format!("{release} is ready")
        } else if failing.is_empty() {
            format!("{release} is not ready")
        } else {
            format!(
                "{release} is not ready, failing: {}",
                names(failing.iter().map(|s| (*s).to_owned()).collect(), 5)
            )
        });
        let mut node_text = if node_view.not_ready.is_empty() {
            match node_view.total {
                0 => "no nodes".to_owned(),
                1 => "1 node, ready".to_owned(),
                n => format!("{n} nodes, all ready"),
            }
        } else {
            format!(
                "{} of {} not ready: {}",
                node_view.not_ready.len(),
                count(node_view.total, "node", "nodes"),
                names(node_view.not_ready.clone(), SHOWN)
            )
        };
        if !node_view.cordoned.is_empty() {
            node_text.push_str(&format!(
                ", {} cordoned: {}",
                node_view.cordoned.len(),
                names(node_view.cordoned.clone(), SHOWN)
            ));
        }
        parts.push(node_text);
        let scope = match &p.namespace {
            Some(ns) => format!("in {ns}"),
            None => "in all namespaces".to_owned(),
        };
        parts.push(match (pod_view.pending.len(), pod_view.failed.len()) {
            (0, 0) => format!("{scope} no pod pending or failed"),
            (pending, failed) => {
                let mut t = Vec::new();
                if pending > 0 {
                    t.push(format!(
                        "{} pending: {}",
                        count(pending, "pod", "pods"),
                        names(pod_view.pending.clone(), SHOWN)
                    ));
                }
                if failed > 0 {
                    t.push(format!(
                        "{} failed: {}",
                        count(failed, "pod", "pods"),
                        names(pod_view.failed.clone(), SHOWN)
                    ));
                }
                format!("{scope} {}", t.join("; "))
            }
        });
        if let Some(note) = metrics_note {
            parts.push(note);
        }
        let mut verdict = (!ready.checks.passed).then_some(Health::Down);
        if let Some(e) = &expiry {
            let (v, text) = e.judge();
            if v == Some(Health::Down) {
                verdict = Some(Health::Down);
                parts.push(format!("serving {text}"));
            }
        }
        PollOutput::ok(channels, verdict, Some(parts.join("; ")), previous)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct MetricsList {
    items: Vec<NodeMetrics>,
}

/// The reading when `/readyz` failed and the rest could not be read: the server's own verdict,
/// and the rest unknown.
fn not_ready_only(
    ready: &Readiness,
    ctx: &PollContext,
    why: &ProtoError,
    previous: Option<Value>,
) -> PollOutput {
    let failing = ready.checks.failing();
    let expiry = Expiry::read(&ready.chain, ctx.now.timestamp()).ok();
    let channels = vec![
        ChannelValue::new("ready", 0.0),
        ChannelValue::new("checks_failing", failing.len() as f64),
        ChannelValue::unknown("minor_version"),
        opt("cert_days_remaining", expiry.map(|e| e.leaf_days)),
        ChannelValue::unknown("nodes_total"),
        ChannelValue::unknown("nodes_not_ready"),
        ChannelValue::unknown("nodes_cordoned"),
        ChannelValue::unknown("pods_pending"),
        ChannelValue::unknown("pods_failed"),
        ChannelValue::unknown("cpu_used_pct"),
        ChannelValue::unknown("mem_used_pct"),
        ChannelValue::new("api_ms", ms(ready.elapsed)),
    ];
    let failing_text = if failing.is_empty() {
        String::new()
    } else {
        format!(
            ", failing: {}",
            names(failing.iter().map(|s| (*s).to_owned()).collect(), 5)
        )
    };
    PollOutput::ok(
        channels,
        Some(Health::Down),
        Some(format!(
            "the API server is not ready{failing_text}; nodes and pods could not be read: {}",
            why.message
        )),
        previous,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_counts_only_nodes_the_metrics_api_reports() {
        let view = NodeView {
            total: 2,
            allocatable: BTreeMap::from([
                (
                    "a".to_owned(),
                    (Some(2.0), Some(4.0 * 1024.0 * 1024.0 * 1024.0)),
                ),
                (
                    "b".to_owned(),
                    (Some(2.0), Some(4.0 * 1024.0 * 1024.0 * 1024.0)),
                ),
            ]),
            ..NodeView::default()
        };
        let m: Vec<NodeMetrics> = serde_json::from_value(serde_json::json!([
            {"metadata": {"name": "a"}, "usage": {"cpu": "500m", "memory": "1Gi"}},
            {"metadata": {"name": "gone"}, "usage": {"cpu": "4", "memory": "4Gi"}}
        ]))
        .expect("metrics");
        let (cpu, mem) = usage(&view, &m);
        assert_eq!(cpu, Some(25.0));
        assert_eq!(mem, Some(25.0));
        assert_eq!(usage(&view, &[]), (None, None));
    }
}
