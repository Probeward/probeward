//! `k8s_node`: one node of a Kubernetes cluster. Whether it is ready, whether the kubelet reports
//! memory, disk or PID pressure, whether it is cordoned, how many pods it runs of the number it
//! may, and, where the cluster has the metrics API, how much of its allocatable CPU and memory is
//! in use.
//!
//! Read from the API server with the same read-only token as every Kubernetes sensor. The tests
//! replay scrubbed answers of a k3s cluster (`fixtures/kubernetes`).

use super::k8s_common::{
    default_port, default_true, endpoint, get_object, names, validate_connection,
};
use crate::proto::kube::types::{Condition, Node, NodeMetrics, Pod, condition};
use crate::proto::kube::{
    self, KubeClient, KubeEndpoint, list, quantity, server_message, status_error,
    validate_object_name,
};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The three pressure conditions the kubelet sets, with the channel each one is and the words
/// for the message.
const PRESSURES: [(&str, &str, &str); 3] = [
    ("MemoryPressure", "memory_pressure", "memory"),
    ("DiskPressure", "disk_pressure", "disk"),
    ("PIDPressure", "pid_pressure", "PID"),
];

/// Parameters of the `k8s_node` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sNodeParams {
    /// The node's name, as `kubectl get nodes` shows it.
    pub node: String,
    /// Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Check the API server's certificate against the authority in the credential, or the
    /// system store when the credential has none. Ignored when `tls_fingerprint` is set.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), instead of checking its chain, dates and name.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct K8sNode;

impl KindSpec for K8sNode {
    const KIND: &'static str = "k8s_node";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sNodeParams;

    fn validate(p: &K8sNodeParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, None)?;
        validate_object_name(&p.node).map_err(|m| ParamError::field("node", m))
    }
    fn identity(p: &K8sNodeParams) -> String {
        format!("k8s_node:{}", p.node)
    }
    fn build(p: K8sNodeParams) -> Box<dyn Sensor> {
        Box::new(NodeSensor(p))
    }
}

struct NodeSensor(K8sNodeParams);

/// `Some(true)` for a condition that is `True`, `Some(false)` for `False`, and `None` when the
/// node does not report it or reports `Unknown`, which is what every condition becomes when the
/// kubelet stops posting its status.
fn flag(conditions: &[Condition], kind: &str) -> Option<bool> {
    match condition(conditions, kind)?.status.as_str() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

fn opt(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

fn bit(key: &str, v: Option<bool>) -> ChannelValue {
    opt(key, v.map(|b| f64::from(u8::from(b))))
}

/// What the metrics API said about the node: CPU in cores and memory in bytes, or why there is
/// nothing.
enum Usage {
    Seen(Option<f64>, Option<f64>),
    Missing(String),
}

async fn node_usage(kube: &dyn KubeClient, ep: &KubeEndpoint, node: &str) -> Usage {
    let path = format!("/apis/metrics.k8s.io/v1beta1/nodes/{}", kube::encode(node));
    let resp = match kube.get(ep, &path).await {
        Ok(r) => r,
        Err(e) => return Usage::Missing(e.message),
    };
    match resp.status {
        s if (200..300).contains(&s) => match serde_json::from_slice::<NodeMetrics>(&resp.body) {
            Ok(m) => Usage::Seen(
                m.usage.get("cpu").and_then(|q| quantity(q)),
                m.usage.get("memory").and_then(|q| quantity(q)),
            ),
            Err(_) => Usage::Missing("the metrics API's answer could not be read".to_owned()),
        },
        // The API answers a node it has no sample of with a `Status`; a cluster without the API
        // answers with plain text, or 503 while metrics-server is registered but not running.
        404 if server_message(&resp.body).is_some_and(|m| m.contains("not found"))
            && resp.body.starts_with(b"{") =>
        {
            Usage::Missing("the metrics API has no sample of this node yet".to_owned())
        }
        404 | 503 => Usage::Missing("the cluster has no metrics API".to_owned()),
        _ => Usage::Missing(status_error(&path, &resp).message),
    }
}

/// The share of `total` that `used` is, when both are known and `total` is not zero.
fn pct(used: Option<f64>, total: Option<f64>) -> Option<f64> {
    match (used, total) {
        (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
        _ => None,
    }
}

#[async_trait]
impl Sensor for NodeSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ep = match endpoint(ctx, p.port, p.verify_tls, &p.tls_fingerprint) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let kube = ctx.clients.kube.as_ref();
        let node_path = format!("/api/v1/nodes/{}", kube::encode(&p.node));
        let node: Node = match get_object(kube, &ep, &node_path).await {
            Ok(Some(n)) => n,
            Ok(None) => return missing(&p.node, previous),
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // Pods that have finished hold no place on the node; the kubelet's limit counts the rest.
        let query = format!(
            "fieldSelector={}",
            kube::encode(&format!(
                "spec.nodeName={},status.phase!=Succeeded,status.phase!=Failed",
                p.node
            ))
        );
        let pods: Vec<Pod> = match list(kube, &ep, "/api/v1/pods", &query).await {
            Ok(p) => p,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let usage = node_usage(kube, &ep, &p.node).await;
        reading(&p.node, &node, pods.len(), usage, previous)
    }
}

/// A node that is not there is what the sensor exists to notice: a reading that is Down, not a
/// failed poll.
fn missing(node: &str, previous: Option<Value>) -> PollOutput {
    let channels = CHANNELS.iter().map(|k| ChannelValue::unknown(*k)).collect();
    PollOutput::ok(
        channels,
        Some(Health::Down),
        Some(format!(
            "there is no node {node} in the cluster: it was removed, or the name is wrong"
        )),
        previous,
    )
}

const CHANNELS: [&str; 10] = [
    "ready",
    "memory_pressure",
    "disk_pressure",
    "pid_pressure",
    "cordoned",
    "pods",
    "pods_capacity",
    "pods_used_pct",
    "cpu_used_pct",
    "mem_used_pct",
];

fn reading(
    name: &str,
    node: &Node,
    pods: usize,
    usage: Usage,
    previous: Option<Value>,
) -> PollOutput {
    let conditions = &node.status.conditions;
    let ready = node.ready();
    let cordoned = node.spec.unschedulable;
    let alloc = &node.status.allocatable;
    let capacity = alloc.get("pods").and_then(|q| quantity(q));
    let (cpu, mem, usage_note) = match usage {
        Usage::Seen(cpu, mem) => (
            pct(cpu, alloc.get("cpu").and_then(|q| quantity(q))),
            pct(mem, alloc.get("memory").and_then(|q| quantity(q))),
            None,
        ),
        Usage::Missing(why) => (None, None, Some(format!("CPU and memory unknown: {why}"))),
    };

    let mut channels = vec![ChannelValue::new(
        "ready",
        f64::from(u8::from(ready == Some(true))),
    )];
    for (kind, key, _) in PRESSURES {
        channels.push(bit(key, flag(conditions, kind)));
    }
    channels.extend([
        ChannelValue::new("cordoned", f64::from(u8::from(cordoned))),
        ChannelValue::new("pods", pods as f64),
        opt("pods_capacity", capacity),
        opt("pods_used_pct", pct(Some(pods as f64), capacity)),
        opt("cpu_used_pct", cpu),
        opt("mem_used_pct", mem),
    ]);

    let mut parts = Vec::new();
    let ready_cond = condition(conditions, "Ready");
    parts.push(match (ready, ready_cond) {
        (Some(true), _) => format!("{name} is ready"),
        (_, Some(c)) => {
            let why = match (c.message.as_deref(), c.reason.as_deref()) {
                (Some(m), Some(r)) if !m.is_empty() => format!(": {} ({r})", m.trim()),
                (_, Some(r)) => format!(": {r}"),
                (Some(m), None) if !m.is_empty() => format!(": {}", m.trim()),
                _ => String::new(),
            };
            format!("{name} is not ready{why}")
        }
        (_, None) => format!("{name} is not ready: it has not reported a Ready condition yet"),
    });
    let under: Vec<String> = PRESSURES
        .iter()
        .filter(|(kind, _, _)| flag(conditions, kind) == Some(true))
        .map(|(_, _, words)| (*words).to_owned())
        .collect();
    if !under.is_empty() {
        parts.push(format!("under {} pressure", under.join(", ")));
    }
    // Conditions other than these are set by add-ons such as node-problem-detector, and by
    // cloud providers (`NetworkUnavailable`); by convention `True` means a problem.
    let others: Vec<String> = conditions
        .iter()
        .filter(|c| c.is_true() && c.kind != "Ready" && !PRESSURES.iter().any(|p| p.0 == c.kind))
        .map(|c| c.kind.clone())
        .collect();
    if !others.is_empty() {
        parts.push(format!("also reports {}", names(others, 3)));
    }
    parts.push(if cordoned {
        "cordoned: no new pods are scheduled on it".to_owned()
    } else {
        "schedulable".to_owned()
    });
    parts.push(match capacity {
        Some(c) => format!("{pods} of {c:.0} pods"),
        None => format!("{pods} pods"),
    });
    match (cpu, mem) {
        (Some(c), Some(m)) => parts.push(format!("CPU {c:.1}%, memory {m:.1}% of allocatable")),
        (Some(c), None) => parts.push(format!("CPU {c:.1}% of allocatable")),
        (None, Some(m)) => parts.push(format!("memory {m:.1}% of allocatable")),
        (None, None) => {}
    }
    if let Some(note) = usage_note {
        parts.push(note);
    }
    let kubelet = &node.status.node_info.kubelet_version;
    if !kubelet.is_empty() {
        parts.push(format!("kubelet {kubelet}"));
    }
    // Cordoned and the pressures are judged by the limits on their channels, so that an
    // operator who cordons on purpose can lift them; a node that is not ready is down whatever
    // the limits say.
    let verdict = (ready != Some(true)).then_some(Health::Down);
    PollOutput::ok(channels, verdict, Some(parts.join("; ")), previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_reported_unknown_is_neither() {
        let c: Vec<Condition> = serde_json::from_value(serde_json::json!([
            {"type": "DiskPressure", "status": "True"},
            {"type": "MemoryPressure", "status": "Unknown"},
            {"type": "PIDPressure", "status": "False"}
        ]))
        .expect("conditions");
        assert_eq!(flag(&c, "DiskPressure"), Some(true));
        assert_eq!(flag(&c, "MemoryPressure"), None);
        assert_eq!(flag(&c, "PIDPressure"), Some(false));
        assert_eq!(flag(&c, "Ready"), None);
        assert_eq!(pct(Some(1.0), Some(4.0)), Some(25.0));
        assert_eq!(pct(Some(1.0), Some(0.0)), None);
        assert_eq!(pct(None, Some(4.0)), None);
    }
}
