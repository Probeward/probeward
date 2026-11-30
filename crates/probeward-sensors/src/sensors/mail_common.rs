//! What the mail and FTP sensors have in common: how the connection is protected, how the
//! certificate rules are written down, and where the login comes from.

use super::web_common::{certificate_check, validate_fingerprint};
use crate::proto::login::Login;
use crate::proto::tls::TlsPolicy;
use crate::registry::ParamError;
use crate::sensor::{PollContext, PollOutput};
use probeward_model::{ChannelValue, Credential, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How the connection is protected.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// Not at all: the login, if any, crosses the network in the clear.
    #[default]
    None,
    /// Upgraded after the greeting with STARTTLS (STLS for POP3, AUTH TLS for FTP). The sensor
    /// fails when the server does not offer it, so that a downgrade is noticed.
    StartTls,
    /// TLS from the first byte, as on the dedicated ports (465, 993, 995, 990).
    Tls,
}

impl Security {
    pub fn is_encrypted(self) -> bool {
        self != Security::None
    }
}

pub(crate) fn default_true() -> bool {
    true
}

pub(crate) fn validate_port(port: Option<u16>) -> Result<(), ParamError> {
    if port == Some(0) {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    Ok(())
}

/// The checks of the parameters every protected sensor has.
pub(crate) fn validate_tls(
    security: Security,
    pin: &Option<String>,
    server_name: &Option<String>,
) -> Result<(), ParamError> {
    validate_fingerprint("tls_fingerprint", pin)?;
    if pin.is_some() && !security.is_encrypted() {
        return Err(ParamError::field(
            "tls_fingerprint",
            "needs security starttls or tls: without TLS there is no certificate to pin",
        ));
    }
    if let Some(n) = server_name
        && (n.is_empty() || n.contains(char::is_whitespace))
    {
        return Err(ParamError::field(
            "server_name",
            "must be a host name without spaces",
        ));
    }
    Ok(())
}

/// A login must not cross the network in the clear unless the administrator says it may.
pub(crate) fn validate_login_use(
    authenticate: bool,
    security: Security,
    allow_plaintext_login: bool,
) -> Result<(), ParamError> {
    if authenticate && !security.is_encrypted() && !allow_plaintext_login {
        return Err(ParamError::field(
            "authenticate",
            "would send the password unprotected: set security to starttls or tls, or \
             allow_plaintext_login if the network between the probe and the server is trusted",
        ));
    }
    Ok(())
}

pub(crate) fn validate_helo(name: &Option<String>) -> Result<(), ParamError> {
    if let Some(n) = name
        && (n.is_empty()
            || n.chars()
                .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii()))
    {
        return Err(ParamError::field(
            "helo_name",
            "must be a host name or an address literal, without spaces",
        ));
    }
    Ok(())
}

/// The certificate rules of a sensor.
pub(crate) fn policy(
    ctx: &PollContext,
    verify_tls: bool,
    pin: &Option<String>,
    server_name: &Option<String>,
) -> TlsPolicy {
    TlsPolicy {
        verify: verify_tls,
        pin: pin
            .as_deref()
            .and_then(|p| crate::proto::pin::normalise_fingerprint(p).ok()),
        // A device without a host name is reached by its address, which the certificate
        // then has to carry.
        server_name: server_name
            .clone()
            .or_else(|| ctx.target.hostname.clone())
            .filter(|n| !n.is_empty()),
        roots: Vec::new(),
    }
}

/// The `login` credential of the poll as a login, or the failure to report.
pub(crate) fn login_of(
    ctx: &PollContext,
    previous: &Option<serde_json::Value>,
) -> Result<Login, PollOutput> {
    match &ctx.credential {
        Some(Credential::Login { username, password }) => Ok(Login {
            username: username.clone(),
            password: password.clone(),
        }),
        Some(other) => Err(PollOutput::failed(
            FailureKind::Config,
            format!(
                "this sensor needs a login credential but the one assigned is {}",
                other.kind()
            ),
            previous.clone(),
        )),
        None => Err(PollOutput::failed(
            FailureKind::Config,
            "this sensor is set to sign in and needs a login credential; none is assigned to it \
             or inherited",
            previous.clone(),
        )),
    }
}

/// What the certificate of a protected connection adds to a poll: the two channels, a verdict
/// when a certificate is outside its dates, and a sentence for the message.
pub(crate) struct CertificateReading {
    pub channels: Vec<ChannelValue>,
    pub verdict: Option<Health>,
    pub message: Option<String>,
}

pub(crate) fn certificate(chain: &[Vec<u8>], check: bool, now: i64) -> CertificateReading {
    if !check {
        return CertificateReading {
            channels: Vec::new(),
            verdict: None,
            message: None,
        };
    }
    if chain.is_empty() {
        // Not protected, so there is no certificate to read.
        return CertificateReading {
            channels: Vec::new(),
            verdict: None,
            message: None,
        };
    }
    let c = certificate_check(chain, now);
    CertificateReading {
        channels: c.channels,
        verdict: c.verdict,
        message: Some(c.message),
    }
}

/// The text of a TLS protocol version for a message: `TLSv1_3` as `TLS 1.3`.
pub(crate) fn tls_text(protocol: &Option<String>) -> Option<String> {
    let p = protocol.as_deref()?;
    let v = p.strip_prefix("TLSv")?.replace('_', ".");
    Some(format!("TLS {v}"))
}

pub(crate) fn worst(a: Option<Health>, b: Option<Health>) -> Option<Health> {
    match (a, b) {
        (Some(Health::Down), _) | (_, Some(Health::Down)) => Some(Health::Down),
        (x, None) | (None, x) => x,
        (x, _) => x,
    }
}
