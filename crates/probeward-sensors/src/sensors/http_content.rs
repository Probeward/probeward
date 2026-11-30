use super::web_common::{
    Header, Scheme, SecretUse, apply_tls, auth_header, certificate_check, header_pairs,
    request_for, validate_fingerprint, validate_path, validate_plain_headers, validate_secret_use,
};
use crate::proto::web::WebMethod;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ops::RangeInclusive;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum ContentMethod {
    Get,
    Head,
    Post,
}

fn default_scheme() -> Scheme {
    Scheme::Https
}
fn default_path() -> String {
    "/".into()
}
fn default_method() -> ContentMethod {
    ContentMethod::Get
}
fn default_expected() -> Vec<String> {
    vec!["200-299".into()]
}
fn default_redirects() -> u8 {
    5
}
fn default_true() -> bool {
    true
}
fn default_max_body() -> u32 {
    1024 * 1024
}

const MAX_BODY_LIMIT: u32 = 10 * 1024 * 1024;
const MAX_PATTERN: usize = 1000;

/// Parameters of the `http_content` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpContentParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// Request path and query, starting with `/`.
    #[serde(default = "default_path")]
    pub path: String,
    /// `GET`, `HEAD` or `POST`. A content check needs a body, so it cannot be used with `HEAD`.
    #[serde(default = "default_method")]
    pub method: ContentMethod,
    /// Sent as the body of a `POST`, with `Content-Type: application/json`.
    #[serde(default)]
    pub json_body: Option<String>,
    /// Extra request headers. Not for credentials: use `auth` and a secret credential.
    #[serde(default)]
    pub headers: Vec<Header>,
    /// How the `secret` credential is sent (bearer token, basic login or a header of its own).
    #[serde(default)]
    pub auth: Option<SecretUse>,
    /// Status codes that count as healthy: `204`, `2xx` or `200-299`.
    #[serde(default = "default_expected")]
    pub expected_status: Vec<String>,
    /// Redirects to follow before judging the response (0 to 10).
    #[serde(default = "default_redirects")]
    pub max_redirects: u8,
    /// Verify the server certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. On a redirect to another host the pin is not used there. A different certificate is refused with its fingerprint in
    /// the message. See `openssl x509 -noout -fingerprint -sha256`.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The body must contain this text.
    #[serde(default)]
    pub must_contain: Option<String>,
    /// The body must not contain this text.
    #[serde(default)]
    pub must_not_contain: Option<String>,
    /// The body must match this regular expression (Rust regex syntax, no look-around).
    #[serde(default)]
    pub must_match: Option<String>,
    /// The body must not match this regular expression.
    #[serde(default)]
    pub must_not_match: Option<String>,
    /// How much of the body is read and searched, in bytes (1 to 10485760). The size
    /// channel still reports the whole body.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u32,
    /// With `https`, also report how many days the server's certificate, and the earliest
    /// certificate in the chain it sent, remain valid (`cert_days_remaining`,
    /// `chain_days_remaining`). They are read from the connection of the first request, the
    /// one to the device, also when `verify_tls` is off or a pin is set. Ignored with `http`.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct HttpContent;

pub(super) fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .nest_limit(50)
        .build()
}

impl HttpContentParams {
    fn has_content_check(&self) -> bool {
        self.must_contain.is_some()
            || self.must_not_contain.is_some()
            || self.must_match.is_some()
            || self.must_not_match.is_some()
    }
}

impl KindSpec for HttpContent {
    const KIND: &'static str = "http_content";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    type Params = HttpContentParams;

    fn validate(p: &HttpContentParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_path("path", &p.path)?;
        validate_plain_headers("headers", &p.headers)?;
        if let Some(a) = &p.auth {
            validate_secret_use("auth", a)?;
        }
        if p.json_body.is_some() && p.method != ContentMethod::Post {
            return Err(ParamError::field("json_body", "is only sent with `POST`"));
        }
        if let Some(b) = &p.json_body
            && (b.len() > 64 * 1024 || serde_json::from_str::<Value>(b).is_err())
        {
            return Err(ParamError::field(
                "json_body",
                "must be valid JSON of at most 64 KiB",
            ));
        }
        if p.expected_status.is_empty() {
            return Err(ParamError::field(
                "expected_status",
                "needs at least one entry",
            ));
        }
        for s in &p.expected_status {
            if super::http_status::parse_status_spec(s).is_none() {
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
        if !(1..=MAX_BODY_LIMIT).contains(&p.max_body_bytes) {
            return Err(ParamError::field(
                "max_body_bytes",
                format!("must be between 1 and {MAX_BODY_LIMIT}"),
            ));
        }
        for (field, text) in [
            ("must_contain", &p.must_contain),
            ("must_not_contain", &p.must_not_contain),
        ] {
            if let Some(t) = text
                && (t.is_empty() || t.len() > MAX_PATTERN)
            {
                return Err(ParamError::field(
                    field,
                    format!(
                        "must be 1 to {MAX_PATTERN} characters; leave it out to skip the check"
                    ),
                ));
            }
        }
        for (field, pat) in [
            ("must_match", &p.must_match),
            ("must_not_match", &p.must_not_match),
        ] {
            if let Some(t) = pat {
                if t.is_empty() || t.len() > MAX_PATTERN {
                    return Err(ParamError::field(
                        field,
                        format!("must be 1 to {MAX_PATTERN} characters"),
                    ));
                }
                compile(t).map_err(|e| {
                    ParamError::field(field, format!("not a usable regular expression: {e}"))
                })?;
            }
        }
        if p.method == ContentMethod::Head && p.has_content_check() {
            return Err(ParamError::field(
                "method",
                "a content check needs the body, which `HEAD` does not return",
            ));
        }
        Ok(())
    }

    fn identity(p: &HttpContentParams) -> String {
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        let check = p
            .must_contain
            .as_deref()
            .or(p.must_match.as_deref())
            .or(p.must_not_contain.as_deref())
            .or(p.must_not_match.as_deref())
            .unwrap_or("");
        format!(
            "http_content:{}:{port}:{}:{check}",
            p.scheme.as_str(),
            p.path
        )
    }

    fn build(p: HttpContentParams) -> Box<dyn Sensor> {
        Box::new(HttpContentSensor(p))
    }
}

struct HttpContentSensor(HttpContentParams);

#[async_trait]
impl Sensor for HttpContentSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ranges: Vec<RangeInclusive<u16>> = p
            .expected_status
            .iter()
            .filter_map(|s| super::http_status::parse_status_spec(s))
            .collect();
        let auth = match auth_header(ctx, p.auth.as_ref()) {
            Ok(a) => a,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // Both patterns were compiled when the parameters were validated.
        let re_yes = p.must_match.as_deref().and_then(|t| compile(t).ok());
        let re_no = p.must_not_match.as_deref().and_then(|t| compile(t).ok());
        self.poll_with(ctx, previous, &ranges, auth, re_yes, re_no)
            .await
    }
}

impl HttpContentSensor {
    async fn poll_with(
        &self,
        ctx: &PollContext,
        previous: Option<Value>,
        ranges: &[RangeInclusive<u16>],
        auth: Option<(String, String)>,
        re_yes: Option<Regex>,
        re_no: Option<Regex>,
    ) -> PollOutput {
        let p = &self.0;
        let first = match request_for(
            ctx,
            p.scheme,
            p.port,
            &p.path,
            ctx.timeout,
            p.max_body_bytes as usize,
        ) {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let origin_host = match url::Url::parse(&first.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        {
            Some(h) => h,
            None => {
                return PollOutput::failed(
                    FailureKind::Config,
                    "cannot build a URL from the target and parameters",
                    previous,
                );
            }
        };
        let deadline = tokio::time::Instant::now() + ctx.timeout;
        let mut url = first.url.clone();
        let mut total = Duration::ZERO;
        let mut hops = 0u8;
        let mut method = match p.method {
            ContentMethod::Get => WebMethod::Get,
            ContentMethod::Head => WebMethod::Head,
            ContentMethod::Post => WebMethod::Post,
        };
        let read_certificates = p.check_certificate && p.scheme == Scheme::Https;
        let mut certificate = None;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return PollOutput::failed(
                    FailureKind::Timeout,
                    format!("no final response within {} ms", ctx.timeout.as_millis()),
                    previous,
                );
            }
            let parsed = url::Url::parse(&url).ok();
            let same_host = parsed
                .as_ref()
                .and_then(|u| u.host_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&origin_host));
            let mut req = first.clone();
            req.url = url.clone();
            req.method = method;
            req.timeout = remaining;
            apply_tls(&mut req, p.verify_tls, &None);
            req.headers = header_pairs(&p.headers);
            // A credential goes only to the host the sensor was aimed at, never to wherever a
            // redirect points.
            if same_host {
                req.headers.extend(auth.clone());
                let port = parsed
                    .as_ref()
                    .and_then(|u| u.port_or_known_default())
                    .unwrap_or_else(|| p.port.unwrap_or_else(|| p.scheme.default_port()));
                req.connect_addr = Some(ctx.socket(port));
                // The pin is for the host the sensor was aimed at, not for wherever a redirect
                // points.
                apply_tls(&mut req, p.verify_tls, &p.tls_fingerprint);
            } else {
                req.connect_addr = None;
            }
            if method == WebMethod::Post {
                req.json_body = p.json_body.clone();
            }
            // The first request is the one aimed at the device; a redirect may lead to another
            // host, whose certificate is not this device's to report.
            req.read_certificates = read_certificates && hops == 0;
            let resp = match ctx.clients.web.request(&req).await {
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
                    .header("location")
                    .and_then(|loc| parsed.as_ref().and_then(|b| b.join(loc).ok()))
                    .filter(|u| matches!(u.scheme(), "http" | "https"));
                let Some(next) = next else {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!("HTTP {} without a usable Location header", resp.status),
                        previous,
                    );
                };
                hops += 1;
                url = next.to_string();
                if resp.status == 303
                    || (matches!(resp.status, 301 | 302) && method == WebMethod::Post)
                {
                    method = WebMethod::Get;
                }
                continue;
            }

            let mut channels = vec![
                ChannelValue::new("status_code", f64::from(resp.status)),
                ChannelValue::new("response_ms", ms(total)),
                ChannelValue::new("body_bytes", resp.body_len as f64),
            ];
            let mut problems: Vec<String> = Vec::new();
            if !ranges.iter().any(|r| r.contains(&resp.status)) {
                problems.push(format!(
                    "HTTP {} is not in the expected set [{}]",
                    resp.status,
                    p.expected_status.join(", ")
                ));
            }
            if p.has_content_check() {
                let text = resp.text();
                let mut content_ok = true;
                let note = if resp.truncated {
                    format!(" (only the first {} bytes were searched)", p.max_body_bytes)
                } else {
                    String::new()
                };
                if let Some(t) = &p.must_contain
                    && !text.contains(t.as_str())
                {
                    content_ok = false;
                    problems.push(format!("the body does not contain {t:?}{note}"));
                }
                if let Some(t) = &p.must_not_contain
                    && text.contains(t.as_str())
                {
                    content_ok = false;
                    problems.push(format!("the body contains {t:?}, which it must not"));
                }
                if let Some(re) = &re_yes
                    && !re.is_match(&text)
                {
                    content_ok = false;
                    problems.push(format!(
                        "the body does not match /{}/{note}",
                        p.must_match.as_deref().unwrap_or_default()
                    ));
                }
                if let Some(re) = &re_no
                    && re.is_match(&text)
                {
                    content_ok = false;
                    problems.push(format!(
                        "the body matches /{}/, which it must not",
                        p.must_not_match.as_deref().unwrap_or_default()
                    ));
                }
                channels.push(ChannelValue::new(
                    "content_match",
                    if content_ok { 1.0 } else { 0.0 },
                ));
            }
            let mut fine = format!(
                "HTTP {} in {:.0} ms, content as expected",
                resp.status,
                ms(total)
            );
            if let Some(c) = certificate.take() {
                channels.extend(c.channels);
                if c.verdict.is_some() {
                    problems.push(c.message);
                } else {
                    fine = format!("{fine}; {}", c.message);
                }
            }
            let (verdict, message) = if problems.is_empty() {
                (None, fine)
            } else {
                (Some(Health::Down), problems.join("; "))
            };
            return PollOutput::ok(channels, verdict, Some(message), previous);
        }
    }
}
