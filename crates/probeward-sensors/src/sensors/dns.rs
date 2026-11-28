use crate::error::ProtoError;
use crate::proto::dns::{DnsQuery, Rcode, RecordType};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Ptr,
    Srv,
    Txt,
}

impl DnsRecordType {
    fn proto(self) -> RecordType {
        match self {
            DnsRecordType::A => RecordType::A,
            DnsRecordType::Aaaa => RecordType::Aaaa,
            DnsRecordType::Cname => RecordType::Cname,
            DnsRecordType::Mx => RecordType::Mx,
            DnsRecordType::Ns => RecordType::Ns,
            DnsRecordType::Ptr => RecordType::Ptr,
            DnsRecordType::Srv => RecordType::Srv,
            DnsRecordType::Txt => RecordType::Txt,
        }
    }
}

fn default_type() -> DnsRecordType {
    DnsRecordType::A
}
fn default_port() -> u16 {
    53
}

/// Parameters of the `dns` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsParams {
    /// The name to look up, for example `www.example.org`.
    pub name: String,
    /// The record type to ask for.
    #[serde(default = "default_type")]
    pub record_type: DnsRecordType,
    /// Ask this resolver. Leave it out to use the resolvers the probe host is configured with.
    #[serde(default)]
    pub resolver: Option<IpAddr>,
    /// Ask the device the sensor is attached to, for monitoring a DNS server itself. Cannot be
    /// combined with `resolver`.
    #[serde(default)]
    pub query_target: bool,
    /// UDP and TCP port of the resolver.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Values that must all appear among the answers, compared without regard to case or a
    /// trailing dot: addresses, names, `10 mail.example.org` for MX, the text of a TXT record.
    #[serde(default)]
    pub expected: Vec<String>,
}

pub struct Dns;

impl KindSpec for Dns {
    const KIND: &'static str = "dns";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = DnsParams;

    fn validate(p: &DnsParams) -> Result<(), ParamError> {
        let name = p.name.trim_end_matches('.');
        if name.is_empty() || name.len() > 253 {
            return Err(ParamError::field(
                "name",
                "must be a DNS name of 1 to 253 characters",
            ));
        }
        if name.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || !l.is_ascii()
                || l.chars().any(|c| c.is_whitespace() || c.is_control())
        }) {
            return Err(ParamError::field(
                "name",
                "has an empty or over-long label, or characters a DNS name cannot hold",
            ));
        }
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if p.query_target && p.resolver.is_some() {
            return Err(ParamError::field(
                "resolver",
                "cannot be combined with `query_target`: choose one",
            ));
        }
        if p.expected.len() > 16 || p.expected.iter().any(|e| e.is_empty() || e.len() > 512) {
            return Err(ParamError::field(
                "expected",
                "takes up to 16 values of 1 to 512 characters each",
            ));
        }
        Ok(())
    }

    fn identity(p: &DnsParams) -> String {
        let via = match (p.query_target, p.resolver) {
            (true, _) => "target".to_owned(),
            (_, Some(r)) => r.to_string(),
            _ => "system".to_owned(),
        };
        format!(
            "dns:{}:{}:{via}",
            p.name.trim_end_matches('.').to_ascii_lowercase(),
            p.record_type.proto().name()
        )
    }

    fn build(p: DnsParams) -> Box<dyn Sensor> {
        Box::new(DnsSensor(p))
    }
}

struct DnsSensor(DnsParams);

fn norm(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[async_trait]
impl Sensor for DnsSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let servers: Vec<SocketAddr> = if p.query_target {
            vec![ctx.socket(p.port)]
        } else if let Some(r) = p.resolver {
            vec![SocketAddr::new(r, p.port)]
        } else {
            ctx.clients
                .dns
                .system_resolvers()
                .into_iter()
                .take(3)
                .collect()
        };
        if servers.is_empty() {
            return PollOutput::failed(
                FailureKind::Config,
                "the probe host has no DNS resolver configured; set `resolver` on the sensor",
                previous,
            );
        }
        let started = Instant::now();
        let mut last_error: Option<ProtoError> = None;
        let mut answer = None;
        for (i, server) in servers.iter().enumerate() {
            let left = ctx.timeout.saturating_sub(started.elapsed());
            let share = left / u32::try_from(servers.len() - i).unwrap_or(1);
            let q = DnsQuery {
                name: p.name.clone(),
                rtype: p.record_type.proto(),
                server: *server,
                timeout: share.max(Duration::from_millis(100)),
            };
            match ctx.clients.dns.query(&q).await {
                Ok(a) => {
                    answer = Some((a, *server));
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let Some((a, server)) = answer else {
            let e = last_error.unwrap_or_else(|| ProtoError::internal("no DNS server was asked"));
            return PollOutput::from_error(e, previous);
        };
        let type_name = p.record_type.proto().name();
        match a.rcode {
            Rcode::NoError => {}
            Rcode::NxDomain => {
                return PollOutput::ok(
                    vec![
                        ChannelValue::new("response_ms", ms(a.elapsed)),
                        ChannelValue::new("answer_count", 0.0),
                    ],
                    Some(Health::Down),
                    Some(format!(
                        "NXDOMAIN: {} does not exist (asked {server})",
                        p.name
                    )),
                    previous,
                );
            }
            Rcode::ServFail => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!(
                        "SERVFAIL from {server}: the resolver could not obtain an answer for {}",
                        p.name
                    ),
                    previous,
                );
            }
            Rcode::Refused => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!(
                        "REFUSED by {server}: it does not answer this probe (recursion not allowed for it?)"
                    ),
                    previous,
                );
            }
            other => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("{server} answered {}", other.name()),
                    previous,
                );
            }
        }
        let channels = vec![
            ChannelValue::new("response_ms", ms(a.elapsed)),
            ChannelValue::new("answer_count", a.records.len() as f64),
        ];
        if a.records.is_empty() {
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "{} exists but has no {type_name} records (asked {server})",
                    p.name
                )),
                previous,
            );
        }
        let have: Vec<String> = a.records.iter().map(|r| norm(&r.data)).collect();
        let missing: Vec<&str> = p
            .expected
            .iter()
            .filter(|e| !have.contains(&norm(e)))
            .map(String::as_str)
            .collect();
        let shown: Vec<&str> = a.records.iter().take(4).map(|r| r.data.as_str()).collect();
        if !missing.is_empty() {
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "{} {type_name} answer lacks {} (got {})",
                    p.name,
                    missing.join(", "),
                    shown.join(", ")
                )),
                previous,
            );
        }
        PollOutput::ok(
            channels,
            None,
            Some(format!(
                "{} {type_name}: {}{} in {:.0} ms",
                p.name,
                shown.join(", "),
                if a.records.len() > shown.len() {
                    ", ..."
                } else {
                    ""
                },
                ms(a.elapsed)
            )),
            previous,
        )
    }
}
