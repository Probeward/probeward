use super::web_common::{certificate_check, host_for_url, validate_fingerprint};
use crate::proto::http::{HttpMethod, HttpRequest};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ops::RangeInclusive;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
    fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Head,
}

fn default_scheme() -> Scheme {
    Scheme::Http
}
fn default_path() -> String {
    "/".into()
}
fn default_method() -> Method {
    Method::Get
}
fn default_expected() -> Vec<String> {
    vec!["200-399".into()]
}
fn default_redirects() -> u8 {
    5
}
fn default_true() -> bool {
    true
}

/// Parameters of the `http_status` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpStatusParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// Request path and query, starting with `/`.
    #[serde(default = "default_path")]
    pub path: String,
    /// `GET` reads the response; `HEAD` asks for headers only.
    #[serde(default = "default_method")]
    pub method: Method,
    /// Status codes that count as healthy: single codes (`204`), classes (`2xx`) or inclusive
    /// ranges (`200-399`). Any other status makes the sensor Down.
    #[serde(default = "default_expected")]
    pub expected_status: Vec<String>,
    /// Redirects to follow before judging the status (0 to 10). With 0, a redirect is judged
    /// as it is.
    #[serde(default = "default_redirects")]
    pub max_redirects: u8,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. On a redirect to another host the pin is not used there. A different certificate is refused with its fingerprint in
    /// the message. See `openssl x509 -noout -fingerprint -sha256`.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Also report the size of the response body. Reads the whole body.
    #[serde(default)]
    pub measure_body_size: bool,
    /// With `https`, also report how many days the server's certificate, and the earliest
    /// certificate in the chain it sent, remain valid (`cert_days_remaining`,
    /// `chain_days_remaining`). They are read from the connection of the first request, the
    /// one to the device, also when `verify_tls` is off or a pin is set. Ignored with `http`.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct HttpStatus;

/// Parse `204`, `2xx` or `200-399`.
pub(crate) fn parse_status_spec(s: &str) -> Option<RangeInclusive<u16>> {
    let s = s.trim();
    let valid = |n: u16| (100..=599).contains(&n);
    if let Some(class) = s.strip_suffix("xx")
        && let Ok(c) = class.parse::<u16>()
        && (1..=5).contains(&c)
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

impl KindSpec for HttpStatus {
    const KIND: &'static str = "http_status";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = HttpStatusParams;

    fn validate(p: &HttpStatusParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if !p.path.starts_with('/') {
            return Err(ParamError::field("path", "must start with `/`"));
        }
        if p.path.chars().any(|c| c.is_control() || c == ' ') {
            return Err(ParamError::field(
                "path",
                "must not contain spaces or control characters (percent-encode them)",
            ));
        }
        if p.expected_status.is_empty() {
            return Err(ParamError::field(
                "expected_status",
                "needs at least one entry",
            ));
        }
        for s in &p.expected_status {
            if parse_status_spec(s).is_none() {
                return Err(ParamError::field(
                    "expected_status",
                    format!(
                        "`{s}` is not a status code, a class like `2xx` or a range like `200-299`"
                    ),
                ));
            }
        }
        if p.max_redirects > 10 {
            return Err(ParamError::field("max_redirects", "must be at most 10"));
        }
        Ok(())
    }

    fn identity(p: &HttpStatusParams) -> String {
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        format!("http_status:{}:{port}:{}", p.scheme.as_str(), p.path)
    }

    fn build(p: HttpStatusParams) -> Box<dyn Sensor> {
        Box::new(HttpStatusSensor(p))
    }
}

struct HttpStatusSensor(HttpStatusParams);

#[async_trait]
impl Sensor for HttpStatusSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ranges: Vec<RangeInclusive<u16>> = p
            .expected_status
            .iter()
            .filter_map(|s| parse_status_spec(s))
            .collect();
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        let host = match host_for_url(ctx.target.address, ctx.target.hostname.as_deref()) {
            Ok(h) => h,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let first_url = format!("{}://{host}:{port}{}", p.scheme.as_str(), p.path);
        let origin_host = match url::Url::parse(&first_url) {
            Ok(u) => u.host_str().unwrap_or_default().to_ascii_lowercase(),
            Err(e) => {
                return PollOutput::failed(
                    probeward_model::FailureKind::Config,
                    format!("cannot build a URL from the target and parameters: {e}"),
                    previous,
                );
            }
        };

        let deadline = tokio::time::Instant::now() + ctx.timeout;
        let mut url = first_url;
        let mut total = Duration::ZERO;
        let mut hops = 0u8;
        let read_certificates = p.check_certificate && p.scheme == Scheme::Https;
        let mut certificate = None;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return PollOutput::failed(
                    probeward_model::FailureKind::Timeout,
                    format!("no final response within {} ms", ctx.timeout.as_millis()),
                    previous,
                );
            }
            let parsed = url::Url::parse(&url).ok();
            let same_host = parsed
                .as_ref()
                .and_then(|u| u.host_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&origin_host));
            let connect_addr = same_host.then(|| {
                let port = parsed
                    .as_ref()
                    .and_then(|u| u.port_or_known_default())
                    .unwrap_or(port);
                ctx.socket(port)
            });
            let req = HttpRequest {
                url: url.clone(),
                method: match p.method {
                    Method::Get => HttpMethod::Get,
                    Method::Head => HttpMethod::Head,
                },
                connect_addr,
                verify_tls: p.verify_tls,
                tls_fingerprint: connect_addr.and(
                    p.tls_fingerprint
                        .as_deref()
                        .and_then(|f| crate::proto::pin::normalise_fingerprint(f).ok()),
                ),
                timeout: remaining,
                count_body: p.measure_body_size,
                // The first request is the one aimed at the device; a redirect may lead to
                // another host, whose certificate is not this device's to report.
                read_certificates: read_certificates && hops == 0,
            };
            let resp = match ctx.clients.http.request(&req).await {
                Ok(r) => r,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            total += resp.elapsed;
            if req.read_certificates {
                certificate = Some(certificate_check(
                    &resp.peer_certificates,
                    ctx.now.timestamp(),
                ));
            }

            let is_redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
            if is_redirect && hops < p.max_redirects {
                let next = resp
                    .location
                    .as_deref()
                    .and_then(|loc| parsed.as_ref().and_then(|b| b.join(loc).ok()));
                let Some(next) = next.filter(|u| matches!(u.scheme(), "http" | "https")) else {
                    return PollOutput::failed(
                        probeward_model::FailureKind::Protocol,
                        format!(
                            "HTTP {} without a usable Location header (got {:?})",
                            resp.status, resp.location
                        ),
                        previous,
                    );
                };
                hops += 1;
                url = next.to_string();
                continue;
            }

            let mut channels = vec![
                ChannelValue::new("status_code", f64::from(resp.status)),
                ChannelValue::new("response_ms", ms(total)),
            ];
            if p.measure_body_size {
                channels.push(match resp.body_bytes {
                    Some(b) => ChannelValue::new("body_bytes", b as f64),
                    None => ChannelValue::unknown("body_bytes"),
                });
            }
            let expected = ranges.iter().any(|r| r.contains(&resp.status));
            let (mut verdict, mut message) = if expected {
                (None, format!("HTTP {} in {:.0} ms", resp.status, ms(total)))
            } else {
                let tail = if is_redirect {
                    format!(" (stopped after {hops} redirects)")
                } else {
                    String::new()
                };
                (
                    Some(Health::Down),
                    format!(
                        "HTTP {} is not in the expected set [{}]{tail}",
                        resp.status,
                        p.expected_status.join(", ")
                    ),
                )
            };
            if let Some(c) = certificate.take() {
                channels.extend(c.channels);
                // A healthy check says how long the certificate lasts; a failing one adds the
                // certificate only when it is part of the problem.
                if verdict.is_none() || c.verdict.is_some() {
                    message = format!("{message}; {}", c.message);
                }
                verdict = verdict.max(c.verdict);
            }
            return PollOutput::ok(channels, verdict, Some(message), previous);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_specs() {
        assert_eq!(parse_status_spec("204"), Some(204..=204));
        assert_eq!(parse_status_spec("2xx"), Some(200..=299));
        assert_eq!(parse_status_spec("200-399"), Some(200..=399));
        for bad in ["", "6xx", "0xx", "99", "600", "300-200", "abc", "2x"] {
            assert_eq!(parse_status_spec(bad), None, "{bad}");
        }
    }
}
