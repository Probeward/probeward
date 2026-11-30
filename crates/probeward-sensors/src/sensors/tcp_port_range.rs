use crate::proto::tcp::PortState;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use futures::StreamExt;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The most ports one sensor looks at, so a poll stays a poll and not a scan of the host.
pub const MAX_PORTS: usize = 1024;

fn default_concurrency() -> u16 {
    25
}
fn default_connect_timeout() -> u64 {
    1000
}

/// Parameters of the `tcp_port_range` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TcpPortRangeParams {
    /// The ports to try, as a list of ports and ranges: `22,80,443` or `1-1024` or
    /// `20-25,8000-8100`. At most 1024 ports.
    pub ports: String,
    /// Ports that must be open, in the same notation. Each must be one of `ports`. A port in
    /// this list that is closed or filtered makes the sensor Down.
    #[serde(default)]
    pub expected_open: Option<String>,
    /// Ports that must not be open, in the same notation. Each must be one of `ports`. A port
    /// in this list that is open makes the sensor Down; closed and filtered both pass.
    #[serde(default)]
    pub expected_closed: Option<String>,
    /// Treat every port of `ports` that is not in `expected_open` as one that must not be open.
    #[serde(default)]
    pub others_closed: bool,
    /// Connections attempted at once (1 to 100).
    #[serde(default = "default_concurrency")]
    pub concurrency: u16,
    /// How long to wait for each connection, in milliseconds. Shortened if the poll timeout
    /// leaves less time than the ports need.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
}

/// Read `22,80,8000-8010` into the ports it names, sorted and without repeats.
pub fn parse_ports(text: &str) -> Result<BTreeSet<u16>, String> {
    let mut out = BTreeSet::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let port = |s: &str| -> Result<u16, String> {
            s.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("`{}` is not a port between 1 and 65535", s.trim()))
        };
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (port(a)?, port(b)?);
                if a > b {
                    return Err(format!("the range `{part}` runs backwards"));
                }
                if usize::from(b - a) >= MAX_PORTS {
                    return Err(format!(
                        "the range `{part}` is longer than {MAX_PORTS} ports"
                    ));
                }
                out.extend(a..=b);
            }
            None => {
                out.insert(port(part)?);
            }
        }
        if out.len() > MAX_PORTS {
            return Err(format!("more than {MAX_PORTS} ports"));
        }
    }
    if out.is_empty() {
        return Err("names no port".into());
    }
    Ok(out)
}

/// Show ports compactly: `22, 80, 8000-8010`.
fn show(ports: &[u16]) -> String {
    const SHOWN: usize = 12;
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ports.len() {
        let mut j = i;
        while j + 1 < ports.len() && ports[j + 1] == ports[j] + 1 {
            j += 1;
        }
        parts.push(if j > i + 1 {
            format!("{}-{}", ports[i], ports[j])
        } else if j == i + 1 {
            format!("{}, {}", ports[i], ports[j])
        } else {
            ports[i].to_string()
        });
        i = j + 1;
    }
    if parts.len() > SHOWN {
        let rest = parts.len() - SHOWN;
        parts.truncate(SHOWN);
        return format!("{} and {rest} more", parts.join(", "));
    }
    parts.join(", ")
}

pub struct TcpPortRange;

impl KindSpec for TcpPortRange {
    const KIND: &'static str = "tcp_port_range";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = TcpPortRangeParams;

    fn validate(p: &TcpPortRangeParams) -> Result<(), ParamError> {
        let all = parse_ports(&p.ports).map_err(|m| ParamError::field("ports", m))?;
        let mut sets = Vec::new();
        for (field, text) in [
            ("expected_open", &p.expected_open),
            ("expected_closed", &p.expected_closed),
        ] {
            let set = match text {
                Some(t) => parse_ports(t).map_err(|m| ParamError::field(field, m))?,
                None => BTreeSet::new(),
            };
            if let Some(stray) = set.iter().find(|x| !all.contains(x)) {
                return Err(ParamError::field(
                    field,
                    format!("port {stray} is not one of the ports tried"),
                ));
            }
            sets.push(set);
        }
        if let Some(both) = sets[0].intersection(&sets[1]).next() {
            return Err(ParamError::field(
                "expected_closed",
                format!("port {both} is also in expected_open"),
            ));
        }
        if !(1..=100).contains(&p.concurrency) {
            return Err(ParamError::field(
                "concurrency",
                "must be between 1 and 100",
            ));
        }
        if !(50..=10_000).contains(&p.connect_timeout_ms) {
            return Err(ParamError::field(
                "connect_timeout_ms",
                "must be between 50 and 10000",
            ));
        }
        Ok(())
    }

    fn identity(p: &TcpPortRangeParams) -> String {
        let ports = parse_ports(&p.ports).map_or_else(
            |_| p.ports.clone(),
            |s| show(&s.into_iter().collect::<Vec<_>>()),
        );
        format!("tcp_port_range:{ports}")
    }

    fn build(p: TcpPortRangeParams) -> Box<dyn Sensor> {
        Box::new(TcpPortRangeSensor(p))
    }
}

struct TcpPortRangeSensor(TcpPortRangeParams);

#[async_trait]
impl Sensor for TcpPortRangeSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        // The parameters were validated when the sensor was built; a failure here would be a
        // sensor stored by an older version, and is reported rather than guessed around.
        let Ok(ports) = parse_ports(&p.ports) else {
            return PollOutput::failed(FailureKind::Config, "the port list is not valid", previous);
        };
        let set = |t: &Option<String>| {
            t.as_deref()
                .and_then(|t| parse_ports(t).ok())
                .unwrap_or_default()
        };
        let (want_open, want_closed) = (set(&p.expected_open), set(&p.expected_closed));

        let concurrency = usize::from(p.concurrency);
        let waves = ports.len().div_ceil(concurrency);
        let budget = step_timeout(ctx);
        let per_port = Duration::from_millis(p.connect_timeout_ms)
            .min(budget / u32::try_from(waves).unwrap_or(u32::MAX));
        if per_port < Duration::from_millis(50) {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "{} ports at {} at a time need more than the {} ms poll timeout allows; \
                     raise the timeout or the concurrency, or try fewer ports",
                    ports.len(),
                    p.concurrency,
                    ctx.timeout.as_millis()
                ),
                previous,
            );
        }

        let tcp = ctx.clients.tcp.clone();
        let states: BTreeMap<u16, PortState> = futures::stream::iter(ports.iter().copied())
            .map(|port| {
                let tcp = tcp.clone();
                let addr = ctx.socket(port);
                async move { (port, tcp.probe(addr, per_port).await) }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        let mut open = Vec::new();
        let (mut closed, mut filtered) = (0usize, 0usize);
        let mut connect_ms = Vec::new();
        for (port, state) in &states {
            match state {
                PortState::Open(t) => {
                    open.push(*port);
                    connect_ms.push(ms(*t));
                }
                PortState::Closed => closed += 1,
                PortState::Filtered(_) => filtered += 1,
            }
        }

        let is_open = |port: &u16| matches!(states.get(port), Some(PortState::Open(_)));
        let missing: Vec<u16> = want_open.iter().copied().filter(|x| !is_open(x)).collect();
        let stray: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|x| {
                is_open(x)
                    && (want_closed.contains(x) || (p.others_closed && !want_open.contains(x)))
            })
            .collect();
        let expecting = !want_open.is_empty() || !want_closed.is_empty() || p.others_closed;

        let mut channels = vec![
            ChannelValue::new("open_count", open.len() as f64),
            ChannelValue::new("closed_count", closed as f64),
            ChannelValue::new("filtered_count", filtered as f64),
        ];
        if !connect_ms.is_empty() {
            channels.push(ChannelValue::new(
                "connect_avg_ms",
                connect_ms.iter().sum::<f64>() / connect_ms.len() as f64,
            ));
        }
        if expecting {
            channels.push(ChannelValue::new(
                "unexpected_count",
                (missing.len() + stray.len()) as f64,
            ));
        }

        let mut message = format!(
            "{} of {} ports open{}, {closed} closed, {filtered} filtered",
            open.len(),
            ports.len(),
            if open.is_empty() {
                String::new()
            } else {
                format!(" ({})", show(&open))
            },
        );
        let mut verdict = None;
        if !missing.is_empty() {
            let why: Vec<String> = missing
                .iter()
                .take(10)
                .map(|x| match states.get(x) {
                    Some(PortState::Closed) => format!("{x} closed"),
                    Some(PortState::Filtered(_)) => format!("{x} filtered"),
                    _ => x.to_string(),
                })
                .collect();
            message.push_str(&format!(
                "; expected open but not: {}{}",
                why.join(", "),
                if missing.len() > 10 {
                    format!(" and {} more", missing.len() - 10)
                } else {
                    String::new()
                }
            ));
            verdict = Some(Health::Down);
        }
        if !stray.is_empty() {
            message.push_str(&format!("; open but should not be: {}", show(&stray)));
            verdict = Some(Health::Down);
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(s: &str) -> Vec<u16> {
        parse_ports(s).expect("valid").into_iter().collect()
    }

    #[test]
    fn lists_and_ranges_are_read_sorted_without_repeats() {
        assert_eq!(ports("80, 22,80 ,20-22"), [20, 21, 22, 80]);
        assert_eq!(ports("1-3"), [1, 2, 3]);
    }

    #[test]
    fn bad_lists_are_refused_with_the_reason() {
        for bad in [
            "", " , ", "0", "65536", "22-", "-22", "a", "9-3", "1-2000", "22;80",
        ] {
            assert!(parse_ports(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ports_are_shown_as_ranges() {
        assert_eq!(show(&[22, 80, 81, 82, 83, 443]), "22, 80-83, 443");
        assert_eq!(show(&[80, 81]), "80, 81");
        let many: Vec<u16> = (1..=40).map(|i| i * 2).collect();
        assert!(show(&many).ends_with("and 28 more"), "{}", show(&many));
    }
}
