//! The `opcua` sensor: connect to an OPC UA server with security None, read the state of the
//! server and the values of the nodes you name, and report them as channels.

use super::prometheus::valid_channel_key;
use super::rest_json::{ValueMapping, label_of};
use crate::proto::opcua::{NodeId, OpcUaRequest, OpcValue, status_text};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

const MAX_NODES: usize = 50;
const RESERVED: &[&str] = &["connect_ms", "session_ms", "read_ms", "server_state"];
/// `Server_ServerStatus_State`: the state of the server as an enumeration.
const SERVER_STATE: u32 = 2259;

fn default_port() -> u16 {
    4840
}
fn default_scale() -> f64 {
    1.0
}

/// One value to read.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpcNode {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The node: `i=2259` for a numeric identifier in namespace 0, `ns=2;s=Boiler.Temperature`
    /// for a text one, `ns=3;i=1001` for a numeric one in another namespace, `ns=2;g=<guid>`.
    /// The namespace index is the server's own; any OPC UA client that browses the server shows
    /// it next to each node.
    pub node_id: String,
    /// Multiply a numeric value by this.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Add this after scaling.
    #[serde(default)]
    pub offset: f64,
    /// Turns text values into numbers (`"Idle"` to 0). A text or boolean `from` also becomes
    /// the label shown for the number it maps to.
    #[serde(default)]
    pub value_map: Vec<ValueMapping>,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value, for example `degC`, `bar`, `%`.
    #[serde(default)]
    pub unit: Option<String>,
}

/// Parameters of the `opcua` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpcUaParams {
    /// TCP port of the server (`opc.tcp`).
    #[serde(default = "default_port")]
    pub port: u16,
    /// The host name to put in the endpoint URL. Servers compare it with their own names, and
    /// some refuse an address they do not know. Defaults to the device's host name, or its
    /// address when it has none.
    #[serde(default)]
    pub server_name: Option<String>,
    /// The nodes to read, besides the state of the server which is always read. May be empty.
    #[serde(default)]
    pub nodes: Vec<OpcNode>,
}

pub struct OpcUa;

fn state_label(v: i64) -> &'static str {
    match v {
        0 => "Running",
        1 => "Failed",
        2 => "No configuration",
        3 => "Suspended",
        4 => "Shutdown",
        5 => "Test",
        6 => "Communication fault",
        _ => "Unknown",
    }
}

impl KindSpec for OpcUa {
    const KIND: &'static str = "opcua";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = OpcUaParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &OpcUaParams) -> Vec<ChannelDescriptor> {
        p.nodes
            .iter()
            .map(|n| {
                ChannelDescriptor::new(
                    n.key.as_str(),
                    n.name.as_deref().unwrap_or_default(),
                    n.unit.as_deref().unwrap_or_default(),
                )
                .with_labels(n.value_map.iter().filter_map(label_of))
            })
            .collect()
    }

    fn validate(p: &OpcUaParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if let Some(n) = &p.server_name
            && (n.is_empty() || n.contains(|c: char| c.is_whitespace() || c == '/' || c == ':'))
        {
            return Err(ParamError::field(
                "server_name",
                "must be a host name without spaces, slashes or a port",
            ));
        }
        if p.nodes.len() > MAX_NODES {
            return Err(ParamError::field(
                "nodes",
                format!("at most {MAX_NODES} entries"),
            ));
        }
        let mut keys = BTreeSet::new();
        for n in &p.nodes {
            let bad = |m: String| ParamError::field("nodes", format!("node {:?}: {m}", n.key));
            if !valid_channel_key(&n.key) {
                return Err(bad(
                    "the key must be 1 to 40 characters of a-z, 0-9 and `_`".into(),
                ));
            }
            if RESERVED.contains(&n.key.as_str()) {
                return Err(bad("the key is reserved".into()));
            }
            if !keys.insert(&n.key) {
                return Err(bad("the key is used twice".into()));
            }
            NodeId::parse(&n.node_id).map_err(|m| bad(format!("node_id {:?} {m}", n.node_id)))?;
            if !n.scale.is_finite() || n.scale == 0.0 || !n.offset.is_finite() {
                return Err(bad(
                    "`scale` must be a non-zero number and `offset` a number".into(),
                ));
            }
            if n.value_map.len() > 50 {
                return Err(bad("at most 50 value map entries".into()));
            }
            for m in &n.value_map {
                if !matches!(m.from, Value::String(_) | Value::Number(_) | Value::Bool(_))
                    || !m.to.is_finite()
                {
                    return Err(bad(
                        "value map entries map a string, number or boolean to a number".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn identity(p: &OpcUaParams) -> String {
        format!(
            "opcua:{}:{}",
            p.port,
            p.nodes.first().map_or("", |n| n.node_id.as_str())
        )
    }

    fn build(p: OpcUaParams) -> Box<dyn Sensor> {
        Box::new(OpcUaSensor(p))
    }
}

struct OpcUaSensor(OpcUaParams);

/// The number a node's value gives, by the node's map, or why there is none.
fn number_of(n: &OpcNode, v: &OpcValue) -> Result<f64, String> {
    for m in &n.value_map {
        let hit = match (&m.from, v) {
            (Value::String(a), OpcValue::Text(b)) => a == b,
            (Value::Bool(a), OpcValue::Bool(b)) => a == b,
            (Value::Number(a), v) => v.as_number().is_some_and(|b| a.as_f64() == Some(b)),
            _ => false,
        };
        if hit {
            return Ok(m.to);
        }
    }
    match v {
        OpcValue::Text(t) => Err(format!(
            "the value {:?} is text with no entry in value_map",
            t.chars().take(40).collect::<String>()
        )),
        OpcValue::Other(t) | OpcValue::Array(t) => {
            Err(format!("the value is not a number (it is {t})"))
        }
        other => other
            .as_number()
            .map(|x| x * n.scale + n.offset)
            .filter(|x| x.is_finite())
            .ok_or_else(|| "the value is not a finite number".to_owned()),
    }
}

fn host_text(ctx: &PollContext, name: &Option<String>) -> String {
    if let Some(n) = name.as_ref().or(ctx.target.hostname.as_ref())
        && !n.is_empty()
    {
        return n.clone();
    }
    match ctx.target.address {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    }
}

#[async_trait]
impl Sensor for OpcUaSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let mut nodes = vec![NodeId::numeric(0, SERVER_STATE)];
        for n in &p.nodes {
            match NodeId::parse(&n.node_id) {
                Ok(id) => nodes.push(id),
                Err(m) => {
                    return PollOutput::failed(
                        probeward_model::FailureKind::Config,
                        format!("node {:?}: {m}", n.key),
                        previous,
                    );
                }
            }
        }
        let req = OpcUaRequest {
            addr: ctx.socket(p.port),
            endpoint_url: format!("opc.tcp://{}:{}", host_text(ctx, &p.server_name), p.port),
            nodes,
            timeout: step_timeout(ctx),
        };
        let reply = match ctx.clients.opcua.read(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut channels = vec![
            ChannelValue::new("connect_ms", ms(reply.connect)),
            ChannelValue::new("session_ms", ms(reply.session)),
            ChannelValue::new("read_ms", ms(reply.read)),
        ];
        let mut problems = Vec::new();
        let mut verdict = None;
        let mut state_text = None;
        let mut readings = reply.readings.iter();
        // The server state comes first.
        if let Some(r) = readings.next() {
            match (
                r.status >> 30,
                r.value.as_ref().and_then(OpcValue::as_number),
            ) {
                (0 | 1, Some(v)) => {
                    channels.push(ChannelValue::new("server_state", v));
                    state_text = Some(state_label(v as i64));
                }
                _ => {
                    channels.push(ChannelValue::unknown("server_state"));
                    problems.push(format!(
                        "the server state could not be read: {}",
                        status_text(r.status)
                    ));
                }
            }
        }
        for (n, r) in p.nodes.iter().zip(readings) {
            // The top two bits of a status code: 0 good, 1 uncertain, 2 and 3 bad.
            let quality = r.status >> 30;
            if quality >= 2 {
                channels.push(ChannelValue::unknown(n.key.as_str()));
                problems.push(format!("{}: {}", n.key, status_text(r.status)));
                continue;
            }
            let Some(value) = &r.value else {
                channels.push(ChannelValue::unknown(n.key.as_str()));
                problems.push(format!("{}: the server sent no value", n.key));
                continue;
            };
            match number_of(n, value) {
                Ok(v) => channels.push(ChannelValue::new(n.key.as_str(), v)),
                Err(why) => {
                    channels.push(ChannelValue::unknown(n.key.as_str()));
                    problems.push(format!("{}: {why}", n.key));
                    continue;
                }
            }
            if quality == 1 {
                verdict = verdict.or(Some(Health::Warning));
                problems.push(format!(
                    "{}: the value is uncertain ({})",
                    n.key,
                    status_text(r.status)
                ));
            }
        }
        let mut message = format!(
            "server {}, {} value(s) read in {:.0} ms",
            state_text.unwrap_or("state unknown").to_lowercase(),
            p.nodes.len(),
            ms(reply.read)
        );
        if !problems.is_empty() {
            // A value that could not be read is a failing check, an uncertain one is a warning.
            if problems.iter().any(|m| !m.contains("uncertain")) {
                verdict = Some(Health::Down);
            }
            message.push_str(&format!("; {}", problems.join("; ")));
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}
