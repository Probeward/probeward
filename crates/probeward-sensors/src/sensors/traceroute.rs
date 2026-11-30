use crate::proto::traceroute::{TraceMethod, TraceRequest, TraceResult, TraceStop};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn default_max_hops() -> u8 {
    30
}
fn default_hop_timeout() -> u64 {
    800
}
fn default_max_silent() -> u8 {
    5
}
fn default_udp_port() -> u16 {
    33434
}

/// How the probes are sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    /// ICMP echo requests, the same packets ping sends. Needs what the ping sensor needs.
    #[default]
    Icmp,
    /// UDP datagrams to an unused port. Needs no privilege; the target must answer "port
    /// unreachable".
    Udp,
}

/// Parameters of the `traceroute` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerouteParams {
    /// How the probes are sent: `icmp` (default) or `udp`.
    #[serde(default)]
    pub method: Method,
    /// The largest number of hops to try (1 to 64).
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    /// How long to wait for the answer to each probe, in milliseconds. Shortened if the poll
    /// timeout leaves less time.
    #[serde(default = "default_hop_timeout")]
    pub hop_timeout_ms: u64,
    /// Give up after this many hops in a row that did not answer (1 to 30). Many routers do
    /// not answer, so a short run of silence does not end the trace.
    #[serde(default = "default_max_silent")]
    pub max_silent_hops: u8,
    /// Destination port of the UDP probes. Only the `udp` method uses it.
    #[serde(default = "default_udp_port")]
    pub udp_port: u16,
    /// An address that must appear in the path, for instance the firewall or the provider's
    /// router. When it is missing the sensor is Down.
    #[serde(default)]
    pub expected_hop: Option<String>,
}

pub struct Traceroute;

impl KindSpec for Traceroute {
    const KIND: &'static str = "traceroute";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = TracerouteParams;

    fn validate(p: &TracerouteParams) -> Result<(), ParamError> {
        if !(1..=64).contains(&p.max_hops) {
            return Err(ParamError::field("max_hops", "must be between 1 and 64"));
        }
        if !(50..=5000).contains(&p.hop_timeout_ms) {
            return Err(ParamError::field(
                "hop_timeout_ms",
                "must be between 50 and 5000",
            ));
        }
        if !(1..=30).contains(&p.max_silent_hops) {
            return Err(ParamError::field(
                "max_silent_hops",
                "must be between 1 and 30",
            ));
        }
        if p.udp_port == 0 {
            return Err(ParamError::field("udp_port", "must be between 1 and 65535"));
        }
        if let Some(h) = &p.expected_hop
            && h.parse::<IpAddr>().is_err()
        {
            return Err(ParamError::field(
                "expected_hop",
                "must be an IPv4 or IPv6 address",
            ));
        }
        Ok(())
    }

    fn identity(_: &TracerouteParams) -> String {
        "traceroute".into()
    }

    fn build(p: TracerouteParams) -> Box<dyn Sensor> {
        Box::new(TracerouteSensor(p))
    }
}

struct TracerouteSensor(TracerouteParams);

/// The addresses of a path, in hop order, with `None` where a hop did not answer.
fn path_of(r: &TraceResult) -> Vec<Option<IpAddr>> {
    r.hops.iter().map(|h| h.addr).collect()
}

/// Two paths differ when they have a different length or a hop that answered in both has a
/// different address. A hop that stayed silent in one of them says nothing either way.
fn path_differs(before: &[Option<IpAddr>], now: &[Option<IpAddr>]) -> bool {
    before.len() != now.len()
        || before
            .iter()
            .zip(now)
            .any(|(a, b)| matches!((a, b), (Some(a), Some(b)) if a != b))
}

fn stored_path(previous: Option<&Value>) -> Option<Vec<Option<IpAddr>>> {
    let list = previous?.get("path")?.as_array()?;
    list.iter()
        .map(|v| match v {
            Value::Null => Some(None),
            Value::String(s) => s.parse::<IpAddr>().ok().map(Some),
            _ => None,
        })
        .collect()
}

#[async_trait]
impl Sensor for TracerouteSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let deadline = step_timeout(ctx);
        let req = TraceRequest {
            addr: ctx.target.address,
            method: match p.method {
                Method::Icmp => TraceMethod::Icmp,
                Method::Udp => TraceMethod::Udp,
            },
            max_hops: p.max_hops,
            hop_timeout: Duration::from_millis(p.hop_timeout_ms).min(deadline),
            max_silent: p.max_silent_hops,
            deadline,
            udp_port: p.udp_port,
        };
        let r = match ctx.clients.traceroute.trace(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };

        let path = path_of(&r);
        let reached = r.stop == TraceStop::Reached;
        let answered: Vec<_> = r.hops.iter().filter(|h| h.addr.is_some()).collect();
        // The hop count is the number of the hop the target is at; short of it, the farthest
        // hop that answered, which is where the path was last seen.
        let hop_count = if reached {
            r.hops.last().map_or(0, |h| h.ttl)
        } else {
            answered.last().map_or(0, |h| h.ttl)
        };
        let silent = r.hops.iter().filter(|h| h.addr.is_none()).count();
        let rtt = answered.last().and_then(|h| h.rtt);
        let changed =
            stored_path(previous.as_ref()).is_some_and(|before| path_differs(&before, &path));

        let mut channels = vec![
            ChannelValue::new("hop_count", f64::from(hop_count)),
            ChannelValue::new("reached", if reached { 1.0 } else { 0.0 }),
            ChannelValue::new("silent_hops", silent as f64),
            ChannelValue::new("path_changed", if changed { 1.0 } else { 0.0 }),
        ];
        if let Some(rtt) = rtt {
            channels.push(ChannelValue::new("rtt_ms", ms(rtt)));
        }

        let expected = p
            .expected_hop
            .as_deref()
            .and_then(|h| h.parse::<IpAddr>().ok());
        let missing = expected.filter(|e| !path.contains(&Some(*e)));
        if expected.is_some() {
            channels.push(ChannelValue::new(
                "expected_hop_in_path",
                if missing.is_some() { 0.0 } else { 1.0 },
            ));
        }

        // What this poll saw is what the next one is compared with, whether or not it got
        // all the way to the target.
        let state = Some(json!({
            "path": path.iter().map(|h| h.map(|a| a.to_string())).collect::<Vec<_>>()
        }));

        let target = ctx.target.address;
        let last_seen = answered
            .last()
            .and_then(|h| h.addr.map(|a| format!("hop {} ({a})", h.ttl)))
            .unwrap_or_else(|| "no hop".into());
        let (verdict, message) = if reached {
            let t = rtt
                .map(|d| format!(", {:.1} ms", ms(d)))
                .unwrap_or_default();
            let base = format!("{target} is {hop_count} hop{} away{t}", plural(hop_count));
            match missing {
                Some(e) => (
                    Some(Health::Down),
                    format!("{base}, but {e} is not on the path"),
                ),
                None if changed => (
                    None,
                    format!("{base}; the path changed since the last poll"),
                ),
                None => (None, base),
            }
        } else {
            let why = match &r.stop {
                TraceStop::Reached => String::new(),
                TraceStop::MaxHops => format!("{} hops were not enough", p.max_hops),
                TraceStop::Silent => format!("{} hops in a row did not answer", p.max_silent_hops),
                TraceStop::Deadline => "the poll ran out of time".into(),
                TraceStop::Blocked { by, why } => format!("{by} said {why}"),
            };
            (
                Some(Health::Down),
                format!("{target} was not reached: {why}; the farthest answer was {last_seen}"),
            )
        };
        PollOutput::ok(channels, verdict, Some(message), state)
    }
}

fn plural(n: u8) -> &'static str {
    if n == 1 { "" } else { "s" }
}
