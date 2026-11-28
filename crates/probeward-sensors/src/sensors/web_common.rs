//! What the sensors that read web endpoints have in common: how a vault secret becomes a
//! request header, how parameters are checked, and how a request is aimed at the device.

use crate::error::ProtoError;
use crate::proto::web::{WebClient, WebRequest, WebResponse};
use crate::registry::ParamError;
use crate::sensor::PollContext;
use probeward_model::Credential;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

/// How the secret credential is sent. The secret itself is never a parameter.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretUse {
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// `Authorization: Basic ...`; the secret is `user:password`.
    Basic,
    /// `<name>: <prefix><secret>`, for tokens that travel in a header of their own.
    Header {
        name: String,
        #[serde(default)]
        prefix: String,
    },
}

/// Check a `tls_fingerprint` parameter.
pub(crate) fn validate_fingerprint(field: &str, value: &Option<String>) -> Result<(), ParamError> {
    match value {
        Some(v) => crate::proto::pin::normalise_fingerprint(v)
            .map(|_| ())
            .map_err(|m| ParamError::field(field, m)),
        None => Ok(()),
    }
}

/// Put the certificate rules of a sensor on a request: the pin when there is one, else
/// `verify_tls`. The parameter was validated, so an unreadable pin cannot occur here; if it
/// somehow did, the request would fall back to the stricter default.
pub(crate) fn apply_tls(req: &mut WebRequest, verify_tls: bool, pin: &Option<String>) {
    req.verify_tls = verify_tls;
    req.tls_fingerprint = pin
        .as_deref()
        .and_then(|p| crate::proto::pin::normalise_fingerprint(p).ok());
}

pub(crate) fn validate_secret_use(field: &str, u: &SecretUse) -> Result<(), ParamError> {
    if let SecretUse::Header { name, prefix } = u {
        validate_header_name(field, name)?;
        if prefix.chars().any(char::is_control) {
            return Err(ParamError::field(
                field,
                "the header prefix must not contain control characters",
            ));
        }
    }
    Ok(())
}

/// A request header given in clear. Not for credentials.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub value: String,
}

pub(crate) fn header_pairs(headers: &[Header]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect()
}

/// Header names that carry credentials. They may not be set in clear parameters.
const SENSITIVE: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-token",
    "x-access-token",
    "private-token",
];

pub(crate) fn validate_header_name(field: &str, name: &str) -> Result<(), ParamError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if !ok {
        return Err(ParamError::field(
            field,
            format!("{name:?} is not a valid header name (letters, digits, `-` and `_`)"),
        ));
    }
    Ok(())
}

/// Request headers given in clear. Anything that looks like a credential belongs in the vault.
pub(crate) fn validate_plain_headers(field: &str, headers: &[Header]) -> Result<(), ParamError> {
    if headers.len() > 16 {
        return Err(ParamError::field(field, "at most 16 headers"));
    }
    for Header { name, value } in headers {
        validate_header_name(field, name)?;
        let lower = name.to_ascii_lowercase();
        let looks_secret = SENSITIVE.contains(&lower.as_str())
            || [
                "token", "secret", "password", "passwd", "apikey", "api-key", "api_key",
            ]
            .iter()
            .any(|w| lower.contains(w));
        if looks_secret {
            return Err(ParamError::field(
                field,
                format!(
                    "header `{name}` looks like a credential. Parameters are stored in clear: \
                     put the value in a `secret` credential and set `auth` instead"
                ),
            ));
        }
        if value.len() > 512 || value.chars().any(char::is_control) {
            return Err(ParamError::field(
                field,
                format!("the value of header `{name}` is too long or has control characters"),
            ));
        }
        if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
            return Err(ParamError::field(
                field,
                format!("header `{name}` is set by Probeward and cannot be overridden"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_path(field: &str, path: &str) -> Result<(), ParamError> {
    if !path.starts_with('/') {
        return Err(ParamError::field(field, "must start with `/`"));
    }
    if path.chars().any(|c| c.is_control() || c == ' ') {
        return Err(ParamError::field(
            field,
            "must not contain spaces or control characters (percent-encode them)",
        ));
    }
    Ok(())
}

/// The secret in the credential assigned to the sensor.
pub(crate) fn secret(ctx: &PollContext) -> Result<Option<&str>, ProtoError> {
    match &ctx.credential {
        Some(Credential::Secret { value }) => Ok(Some(value.as_str())),
        Some(other) => Err(ProtoError::config(format!(
            "this sensor needs a secret credential but the one assigned is {}",
            other.kind()
        ))),
        None => Ok(None),
    }
}

/// The secret, or a configuration failure that says what to do.
pub(crate) fn required_secret(ctx: &PollContext) -> Result<&str, ProtoError> {
    secret(ctx)?.ok_or_else(|| {
        ProtoError::config(
            "this sensor needs a secret credential and none is assigned to it or inherited",
        )
    })
}

pub(crate) fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The header that carries the secret, if the parameters ask for one.
pub(crate) fn auth_header(
    ctx: &PollContext,
    auth: Option<&SecretUse>,
) -> Result<Option<(String, String)>, ProtoError> {
    let Some(auth) = auth else { return Ok(None) };
    let secret = required_secret(ctx)?;
    if secret.chars().any(char::is_control) {
        return Err(ProtoError::config(
            "the secret contains control characters and cannot be sent in a header",
        ));
    }
    Ok(Some(match auth {
        SecretUse::Bearer => ("Authorization".into(), format!("Bearer {secret}")),
        SecretUse::Basic => {
            if !secret.contains(':') {
                return Err(ProtoError::config(
                    "basic authentication needs the secret in the form user:password",
                ));
            }
            (
                "Authorization".into(),
                format!("Basic {}", base64(secret.as_bytes())),
            )
        }
        SecretUse::Header { name, prefix } => (name.clone(), format!("{prefix}{secret}")),
    }))
}

pub(crate) fn host_for_url(ip: IpAddr, hostname: Option<&str>) -> String {
    match (hostname, ip) {
        (Some(h), _) if !h.is_empty() => h.to_owned(),
        (_, IpAddr::V6(v6)) => format!("[{v6}]"),
        (_, ip) => ip.to_string(),
    }
}

/// A request aimed at the device: the URL uses the device's host name when it has one, the
/// connection goes to its stored address.
pub(crate) fn request_for(
    ctx: &PollContext,
    scheme: Scheme,
    port: Option<u16>,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> WebRequest {
    let port = port.unwrap_or_else(|| scheme.default_port());
    let host = host_for_url(ctx.target.address, ctx.target.hostname.as_deref());
    let mut req = WebRequest::get(
        format!("{}://{host}:{port}{path}", scheme.as_str()),
        timeout,
        max_body,
    );
    req.connect_addr = Some(ctx.socket(port));
    req
}

/// Send the request, and turn a refusal of the credential into an authentication failure.
pub(crate) async fn send(
    client: &dyn WebClient,
    req: &WebRequest,
) -> Result<WebResponse, ProtoError> {
    let resp = client.request(req).await?;
    match resp.status {
        401 | 403 => Err(ProtoError::auth(format!(
            "the server answered HTTP {}: the credential was refused or lacks permission",
            resp.status
        ))),
        _ => Ok(resp),
    }
}

/// `HTTP 500` and friends where a body was needed.
pub(crate) fn require_ok(resp: &WebResponse, what: &str) -> Result<(), ProtoError> {
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(ProtoError::protocol(format!(
            "{what} answered HTTP {}",
            resp.status
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("user:pass", "dXNlcjpwYXNz"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn credential_looking_headers_are_refused_in_clear() {
        let h = |n: &str| {
            vec![Header {
                name: n.to_owned(),
                value: "v".to_owned(),
            }]
        };
        for bad in [
            "Authorization",
            "X-Api-Key",
            "X-Auth-Token",
            "my-secret",
            "Cookie",
        ] {
            assert!(validate_plain_headers("headers", &h(bad)).is_err(), "{bad}");
        }
        assert!(validate_plain_headers("headers", &h("Accept")).is_ok());
        assert!(validate_plain_headers("headers", &h("X-Request-Source")).is_ok());
        assert!(validate_plain_headers("headers", &h("Host")).is_err());
        assert!(validate_plain_headers("headers", &h("bad name")).is_err());
    }
}
