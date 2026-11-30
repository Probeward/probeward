use super::web_common::{certificate_check, validate_fingerprint};
use crate::proto::sip::{SipRequest, SipTransport};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::ops::RangeInclusive;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

fn default_transport() -> Transport {
    Transport::Udp
}
fn default_expected() -> Vec<String> {
    vec!["200".into()]
}
fn default_true() -> bool {
    true
}

/// Parameters of the `sip` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SipParams {
    /// `udp`, `tcp` or `tls`.
    #[serde(default = "default_transport")]
    pub transport: Transport,
    /// Port. Defaults to 5060, or 5061 with `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// The domain to put in the request URI and the `To` header. Defaults to the device's host
    /// name when it has one, else its address. Some servers answer 404 or 403 to a domain they
    /// do not serve.
    #[serde(default)]
    pub domain: Option<String>,
    /// Status codes that count as healthy: single codes (`200`), classes (`2xx`) or inclusive
    /// ranges (`200-299`). Any other final answer makes the sensor Down.
    #[serde(default = "default_expected")]
    pub expected_status: Vec<String>,
    /// With `tls`, the name the certificate has to be valid for. Defaults to `domain`.
    #[serde(default)]
    pub server_name: Option<String>,
    /// With `tls`, verify the certificate against the system trust store.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// With `tls`, trust exactly the one certificate with this SHA-256 fingerprint, whatever
    /// its chain, dates or name say.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// With `tls`, also report how long the certificate remains valid.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct Sip;

/// Parse `486`, `4xx` or `200-299`. SIP status codes run from 100 to 699.
fn parse_status(s: &str) -> Option<RangeInclusive<u16>> {
    let s = s.trim();
    let valid = |n: u16| (100..=699).contains(&n);
    if let Some(class) = s.strip_suffix("xx")
        && let Ok(c) = class.parse::<u16>()
        && (1..=6).contains(&c)
    {
        return Some(c * 100..=c * 100 + 99);
    }
    if let Some((a, b)) = s.split_once('-') {
        let (a, b) = (a.trim().parse::<u16>().ok()?, b.trim().parse::<u16>().ok()?);
        return (valid(a) && valid(b) && a <= b).then_some(a..=b);
    }
    let n = s.parse::<u16>().ok()?;
    valid(n).then_some(n..=n)
}

fn port_of(p: &SipParams) -> u16 {
    p.port.unwrap_or(match p.transport {
        Transport::Tls => 5061,
        _ => 5060,
    })
}

impl KindSpec for Sip {
    const KIND: &'static str = "sip";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = SipParams;

    fn validate(p: &SipParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        for (field, v) in [("domain", &p.domain), ("server_name", &p.server_name)] {
            if let Some(d) = v
                && (d.is_empty()
                    || d.len() > 253
                    || d.chars()
                        .any(|c| c.is_whitespace() || c.is_control() || "<>;?\"@".contains(c)))
            {
                return Err(ParamError::field(
                    field,
                    "must be a host name or address without spaces or SIP punctuation",
                ));
            }
        }
        if p.expected_status.is_empty() {
            return Err(ParamError::field(
                "expected_status",
                "needs at least one entry",
            ));
        }
        for s in &p.expected_status {
            if parse_status(s).is_none() {
                return Err(ParamError::field(
                    "expected_status",
                    format!(
                        "`{s}` is not a status code, a class like `2xx` or a range like `200-299`"
                    ),
                ));
            }
        }
        Ok(())
    }

    fn identity(p: &SipParams) -> String {
        format!("sip:{:?}:{}", p.transport, port_of(p))
    }

    fn build(p: SipParams) -> Box<dyn Sensor> {
        Box::new(SipSensor(p))
    }
}

struct SipSensor(SipParams);

/// The host of a request URI for an address: IPv6 goes in brackets.
fn uri_host(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    }
}

#[async_trait]
impl Sensor for SipSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let domain = p
            .domain
            .clone()
            .or_else(|| ctx.target.hostname.clone().filter(|h| !h.is_empty()))
            .unwrap_or_else(|| uri_host(ctx.target.address));
        let tls = p.transport == Transport::Tls;
        let req = SipRequest {
            server: ctx.socket(port_of(p)),
            transport: match p.transport {
                Transport::Udp => SipTransport::Udp,
                Transport::Tcp => SipTransport::Tcp,
                Transport::Tls => SipTransport::Tls,
            },
            server_name: p
                .server_name
                .clone()
                .or_else(|| p.domain.clone())
                .or_else(|| ctx.target.hostname.clone())
                .filter(|n| !n.is_empty()),
            domain,
            verify_tls: p.verify_tls,
            tls_fingerprint: p
                .tls_fingerprint
                .as_deref()
                .and_then(|f| crate::proto::pin::normalise_fingerprint(f).ok()),
            timeout: step_timeout(ctx),
        };
        let r = match ctx.clients.sip.options(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let ranges: Vec<RangeInclusive<u16>> = p
            .expected_status
            .iter()
            .filter_map(|s| parse_status(s))
            .collect();
        let mut channels = vec![
            ChannelValue::new("status_code", f64::from(r.status)),
            ChannelValue::new("response_ms", ms(r.elapsed)),
        ];
        let by = r
            .server
            .as_deref()
            .map(|s| format!(" from {s}"))
            .unwrap_or_default();
        let (mut verdict, mut message) = if ranges.iter().any(|x| x.contains(&r.status)) {
            (
                None,
                format!("{} {}{by} in {:.0} ms", r.status, r.reason, ms(r.elapsed)),
            )
        } else {
            (
                Some(Health::Down),
                format!(
                    "{} {}{by} is not in the expected set [{}]",
                    r.status,
                    r.reason,
                    p.expected_status.join(", ")
                ),
            )
        };
        if tls && p.check_certificate {
            let c = certificate_check(&r.peer_chain, ctx.now.timestamp());
            channels.extend(c.channels);
            if verdict.is_none() || c.verdict.is_some() {
                message = format!("{message}; {}", c.message);
            }
            verdict = verdict.max(c.verdict);
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_specs_cover_the_sip_range() {
        assert_eq!(parse_status("200"), Some(200..=200));
        assert_eq!(parse_status("6xx"), Some(600..=699));
        assert_eq!(parse_status("200-299"), Some(200..=299));
        assert_eq!(parse_status(" 486 "), Some(486..=486));
        for bad in ["", "7xx", "99", "700", "300-200", "x", "2x"] {
            assert_eq!(parse_status(bad), None, "{bad}");
        }
    }
}
