//! `proxmox_cluster`: whether a Proxmox VE cluster has quorum and all its nodes, from
//! `/cluster/status`. A node that is not part of a cluster reads as healthy and standalone.

use super::proxmox::{Tls, api, default_port, default_true, num, opt, validate_port};
use super::web_common::validate_fingerprint;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `proxmox_cluster` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxClusterParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Check the API certificate. Proxmox installs a self-signed one: pin it with
    /// `tls_fingerprint`, or turn this off.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct ProxmoxCluster;

impl KindSpec for ProxmoxCluster {
    const KIND: &'static str = "proxmox_cluster";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = ProxmoxClusterParams;

    fn validate(p: &ProxmoxClusterParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)
    }
    fn identity(_: &ProxmoxClusterParams) -> String {
        "proxmox_cluster".to_owned()
    }
    fn build(p: ProxmoxClusterParams) -> Box<dyn Sensor> {
        Box::new(ClusterSensor(p))
    }
}

struct ClusterSensor(ProxmoxClusterParams);

/// What `/cluster/status` says, boiled down.
#[derive(Debug, PartialEq)]
pub(crate) struct ClusterView {
    /// The cluster's name, when the node is part of one.
    pub name: Option<String>,
    pub quorate: Option<bool>,
    pub expected: Option<f64>,
    pub nodes: Vec<(String, bool)>,
}

pub(crate) fn read_status(data: &Value) -> ClusterView {
    let items = data.as_array().map(Vec::as_slice).unwrap_or_default();
    let cluster = items.iter().find(|i| i["type"] == "cluster");
    ClusterView {
        name: cluster.map(|c| c["name"].as_str().unwrap_or("").to_owned()),
        quorate: cluster.map(|c| num(c, "quorate") == Some(1.0)),
        expected: cluster.and_then(|c| num(c, "nodes")),
        nodes: items
            .iter()
            .filter(|i| i["type"] == "node")
            .map(|n| {
                (
                    n["name"].as_str().unwrap_or("?").to_owned(),
                    num(n, "online") == Some(1.0),
                )
            })
            .collect(),
    }
}

#[async_trait]
impl Sensor for ClusterSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let (data, took) = match api(
            ctx,
            &Tls::of(p.port, p.verify_tls, &p.tls_fingerprint),
            "/cluster/status",
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let view = read_status(&data);
        let online = view.nodes.iter().filter(|(_, up)| *up).count() as f64;
        // The cluster lists its nodes in a different order from one answer to the next, so the
        // names are sorted: the message must not change when nothing else did.
        let mut offline: Vec<&str> = view
            .nodes
            .iter()
            .filter(|(_, up)| !*up)
            .map(|(n, _)| n.as_str())
            .collect();
        offline.sort_unstable();
        let clustered = view.name.is_some();
        let channels = vec![
            ChannelValue::new("clustered", f64::from(u8::from(clustered))),
            opt("quorate", view.quorate.map(|q| f64::from(u8::from(q)))),
            opt("nodes_expected", view.expected),
            ChannelValue::new("nodes_online", online),
            ChannelValue::new("nodes_offline", offline.len() as f64),
            ChannelValue::new("api_ms", ms(took)),
        ];
        let (verdict, message) = match (&view.name, view.quorate) {
            (None, _) => (
                None,
                match view.nodes.as_slice() {
                    [(node, _)] => format!("{node} is a standalone node, not part of a cluster"),
                    _ => "a standalone node, not part of a cluster".to_owned(),
                },
            ),
            (Some(name), Some(false)) => (
                Some(Health::Down),
                format!(
                    "cluster {name} has lost quorum: {} of {} nodes online",
                    online as u64,
                    view.expected.map_or(view.nodes.len(), |e| e as usize)
                ),
            ),
            (Some(name), _) if !offline.is_empty() => (
                Some(Health::Warning),
                format!(
                    "cluster {name} has quorum, but {} offline: {}",
                    if offline.len() == 1 {
                        "a node is"
                    } else {
                        "nodes are"
                    },
                    offline.join(", ")
                ),
            ),
            (Some(name), _) => (
                None,
                format!(
                    "cluster {name} has quorum, all {} nodes online",
                    online as u64
                ),
            ),
        };
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}
