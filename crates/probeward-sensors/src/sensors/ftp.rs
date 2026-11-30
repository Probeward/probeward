//! The FTP sensor: connect (optionally protected with AUTH TLS or implicit TLS), sign in, and
//! optionally look at one file or one folder, reporting how long each step took.

use super::file_common::{Item, read, target, validate_item};
use super::mail_common::{
    Security, certificate, default_true, login_of, policy, validate_port, validate_tls,
};
use crate::proto::ftp::{FtpRequest, FtpSecurity};
use crate::proto::remote::RemoteTarget;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `ftp` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FtpParams {
    /// TCP port. Defaults to 21, or 990 with `security` `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none`, `starttls` (explicit FTPS: AUTH TLS after the greeting; fails if the server
    /// does not offer it) or `tls` (implicit FTPS, from the first byte).
    #[serde(default)]
    pub security: Security,
    /// The server opens the data connection (passive mode, the usual way through firewalls).
    /// Turn off for active mode, where the server connects back to the probe.
    #[serde(default = "default_true")]
    pub passive: bool,
    /// Sign in as `anonymous` instead of with the login credential.
    #[serde(default)]
    pub anonymous: bool,
    /// Allow the login without `starttls` or `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// Whether `path` is a file or a folder. Without `item` and `path` the sensor only signs in.
    #[serde(default)]
    pub item: Option<Item>,
    /// The file or folder to look at, relative to where the login starts or absolute.
    #[serde(default)]
    pub path: Option<String>,
    /// For a folder: count only the files whose name matches, with `*` for any run of
    /// characters and `?` for one, without regard to case (`*.bak`).
    #[serde(default)]
    pub filter: Option<String>,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint, whatever its chain,
    /// dates or name say; then `verify_tls` is not needed.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The name to send (SNI) and to check the certificate against. Defaults to the device's
    /// host name, or its address when it has none.
    #[serde(default)]
    pub server_name: Option<String>,
    /// With TLS, also report how many days the server's certificate, and the earliest
    /// certificate in the chain it sent, remain valid.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct Ftp;

fn port_of(p: &FtpParams) -> u16 {
    p.port
        .unwrap_or(if p.security == Security::Tls { 990 } else { 21 })
}

impl KindSpec for Ftp {
    const KIND: &'static str = "ftp";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = FtpParams;

    fn validate(p: &FtpParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_tls(p.security, &p.tls_fingerprint, &p.server_name)?;
        if !p.anonymous && !p.security.is_encrypted() && !p.allow_plaintext_login {
            return Err(ParamError::field(
                "security",
                "would send the password unprotected: set security to starttls or tls, set \
                 anonymous, or set allow_plaintext_login if the network between the probe and \
                 the server is trusted",
            ));
        }
        validate_item(p.item, &p.path, &p.filter)
    }

    fn identity(p: &FtpParams) -> String {
        format!(
            "ftp:{}:{:?}:{}:{}",
            port_of(p),
            p.item,
            p.path.as_deref().unwrap_or(""),
            p.filter.as_deref().unwrap_or("").to_lowercase()
        )
    }

    fn build(p: FtpParams) -> Box<dyn Sensor> {
        Box::new(FtpSensor(p))
    }
}

struct FtpSensor(FtpParams);

#[async_trait]
impl Sensor for FtpSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let login = if p.anonymous {
            None
        } else {
            match login_of(ctx, &previous) {
                Ok(l) => Some(l),
                Err(out) => return out,
            }
        };
        let target = target(p.item, &p.path);
        let req = FtpRequest {
            addr: ctx.socket(port_of(p)),
            security: match p.security {
                Security::None => FtpSecurity::Plain,
                Security::StartTls => FtpSecurity::Explicit,
                Security::Tls => FtpSecurity::Implicit,
            },
            tls: policy(ctx, p.verify_tls, &p.tls_fingerprint, &p.server_name),
            login,
            passive: p.passive,
            target: target.clone(),
            timeout: step_timeout(ctx),
        };
        let out = match ctx.clients.ftp.run(&req).await {
            Ok(o) => o,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut channels = vec![
            ChannelValue::new("connect_ms", ms(out.connect)),
            ChannelValue::new("login_ms", ms(out.login)),
            ChannelValue::new("response_ms", ms(out.total)),
        ];
        let mut message = format!(
            "FTP {:?}, signed in after {:.0} ms",
            out.greeting,
            ms(out.login)
        );
        if p.anonymous {
            message.push_str(" as anonymous");
        }
        let cert = certificate(&out.chain, p.check_certificate, ctx.now.timestamp());
        channels.extend(cert.channels);
        let verdict = cert.verdict;
        if let Some(c) = cert.message
            && verdict.is_some()
        {
            message.push_str(&format!("; {c}"));
        }
        match read(&target, &out.item, p.filter.as_deref(), ctx.now.timestamp()) {
            Ok(r) => {
                channels.extend(r.channels);
                if !matches!(target, RemoteTarget::Nothing) {
                    message.push_str(&format!("; {}", r.message));
                }
            }
            Err(w) => return PollOutput::failed(FailureKind::Config, w.0, previous),
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}
