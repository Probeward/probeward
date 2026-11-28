use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_port() -> u16 {
    443
}

/// Parameters of the `tls_cert` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsCertParams {
    /// TCP port of the TLS service.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Server name to send (SNI). Defaults to the device's host name when it has one.
    #[serde(default)]
    pub server_name: Option<String>,
}

pub struct TlsCert;

impl KindSpec for TlsCert {
    const KIND: &'static str = "tls_cert";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = TlsCertParams;

    fn validate(p: &TlsCertParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if let Some(n) = &p.server_name
            && (n.is_empty() || n.contains(char::is_whitespace))
        {
            return Err(ParamError::field(
                "server_name",
                "must be a host name without spaces",
            ));
        }
        Ok(())
    }

    fn identity(p: &TlsCertParams) -> String {
        format!("tls_cert:{}", p.port)
    }

    fn build(p: TlsCertParams) -> Box<dyn Sensor> {
        Box::new(TlsCertSensor(p))
    }
}

struct TlsCertSensor(TlsCertParams);

const DAY: f64 = 86_400.0;

/// Days until the certificate stops being valid: positive while valid, negative once expired.
/// A certificate that is not valid yet reports the days until it becomes valid, negated, so
/// that a limit on this channel catches it as well.
fn days_left(not_before: i64, not_after: i64, now: i64) -> f64 {
    if now < not_before {
        -((not_before - now) as f64) / DAY
    } else {
        (not_after - now) as f64 / DAY
    }
}

/// What the dates of the certificates a server presented say. Shared with the HTTP sensors,
/// which read the certificates of the connection their request went over.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Expiry {
    /// [`days_left`] of the server's own certificate.
    pub leaf_days: f64,
    /// The lowest [`days_left`] among all the certificates presented, the leaf included.
    pub chain_days: f64,
    /// The leaf's subject, as people read it.
    pub subject: String,
    pub not_yet_valid: bool,
}

impl Expiry {
    /// Read a chain, leaf first, DER encoded. A certificate after the leaf that cannot be
    /// parsed is left out; the leaf itself has to be readable.
    pub(crate) fn read(chain: &[Vec<u8>], now: i64) -> Result<Expiry, &'static str> {
        let mut leaf: Option<(f64, String, bool)> = None;
        let mut earliest: Option<f64> = None;
        for (i, der) in chain.iter().enumerate() {
            let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
                if i == 0 {
                    return Err("the server's certificate could not be parsed");
                }
                continue;
            };
            let v = cert.validity();
            let (nb, na) = (v.not_before.timestamp(), v.not_after.timestamp());
            let d = days_left(nb, na, now);
            if i == 0 {
                leaf = Some((d, cert.subject().to_string(), now < nb));
            }
            earliest = Some(earliest.map_or(d, |e| e.min(d)));
        }
        match (leaf, earliest) {
            (Some((leaf_days, subject, not_yet_valid)), Some(chain_days)) => Ok(Expiry {
                leaf_days,
                chain_days,
                subject,
                not_yet_valid,
            }),
            _ => Err("the server presented no certificate"),
        }
    }

    /// Down, and why, when a certificate is outside its dates. Otherwise no verdict, and how
    /// long the certificate lasts; the limits on the channels decide about that.
    pub(crate) fn judge(&self) -> (Option<Health>, String) {
        let (subject, leaf_days) = (&self.subject, self.leaf_days);
        if self.not_yet_valid {
            (
                Some(Health::Down),
                format!(
                    "certificate for {subject} is not valid for another {:.1} days",
                    -leaf_days
                ),
            )
        } else if leaf_days < 0.0 {
            (
                Some(Health::Down),
                format!(
                    "certificate for {subject} expired {:.1} days ago",
                    -leaf_days
                ),
            )
        } else if self.chain_days < 0.0 {
            (
                Some(Health::Down),
                format!("a certificate in the chain for {subject} has expired"),
            )
        } else {
            (
                None,
                format!("certificate for {subject} valid for another {leaf_days:.1} days"),
            )
        }
    }
}

#[async_trait]
impl Sensor for TlsCertSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let name = p
            .server_name
            .as_deref()
            .or(ctx.target.hostname.as_deref())
            .filter(|n| !n.is_empty());
        let peer = match ctx
            .clients
            .tls
            .peer_chain(ctx.socket(p.port), name, step_timeout(ctx))
            .await
        {
            Ok(p) => p,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let expiry = match Expiry::read(&peer.chain_der, ctx.now.timestamp()) {
            Ok(e) => e,
            Err(why) => return PollOutput::failed(FailureKind::Protocol, why, previous),
        };
        let channels = vec![
            ChannelValue::new("days_remaining", expiry.leaf_days),
            ChannelValue::new("chain_days_remaining", expiry.chain_days),
        ];
        let (verdict, message) = expiry.judge();
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_left_signs() {
        let now = 1_000_000;
        assert_eq!(days_left(0, now + 86_400 * 10, now), 10.0);
        assert_eq!(days_left(0, now - 86_400 * 2, now), -2.0);
        assert_eq!(days_left(now + 86_400, now + 86_400 * 100, now), -1.0);
    }
}
