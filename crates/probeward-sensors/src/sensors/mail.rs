//! The SMTP, IMAP and POP3 sensors: connect, check the greeting, optionally sign in, and report
//! how long it took. The IMAP sensor can also count the messages in a mailbox, the POP3 sensor
//! the messages in the maildrop. Sending a message and finding it again is the
//! [mail round trip](super::mail_roundtrip) sensor.

use super::mail_common::{
    Security, certificate, default_true, login_of, policy, tls_text, validate_helo,
    validate_login_use, validate_port, validate_tls, worst,
};
use crate::proto::mail::{MailCheckRequest, MailEndpoint, MailProtocol, TlsMode};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The usual port of a protocol for a way of protecting the connection.
pub(crate) fn default_port(protocol: MailProtocol, security: Security) -> u16 {
    match (protocol, security) {
        (MailProtocol::Smtp, Security::Tls) => 465,
        (MailProtocol::Smtp, _) => 25,
        (MailProtocol::Imap, Security::Tls) => 993,
        (MailProtocol::Imap, _) => 143,
        (MailProtocol::Pop3, Security::Tls) => 995,
        (MailProtocol::Pop3, _) => 110,
    }
}

pub(crate) fn tls_mode(s: Security) -> TlsMode {
    match s {
        Security::None => TlsMode::Plain,
        Security::StartTls => TlsMode::StartTls,
        Security::Tls => TlsMode::Implicit,
    }
}

/// Parameters of the `smtp` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtpParams {
    /// TCP port. Defaults to 25, or 465 with `security` `tls`. Mail submission is usually 587
    /// with `starttls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none`, `starttls` (after the greeting; fails if the server does not offer it) or `tls`
    /// (from the first byte).
    #[serde(default)]
    pub security: Security,
    /// Require the greeting to contain this text; a greeting without it makes the sensor Down.
    #[serde(default)]
    pub expect_banner: Option<String>,
    /// Sign in with the login credential (AUTH PLAIN or LOGIN) after connecting.
    #[serde(default)]
    pub authenticate: bool,
    /// Allow `authenticate` without `starttls` or `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// What to say in EHLO. Defaults to the probe's address in brackets, which servers accept.
    #[serde(default)]
    pub helo_name: Option<String>,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint, whatever its chain,
    /// dates or name say; then `verify_tls` is not needed. See `openssl x509 -noout
    /// -fingerprint -sha256`.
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

/// Parameters of the `imap` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImapParams {
    /// TCP port. Defaults to 143, or 993 with `security` `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none`, `starttls` (after the greeting; fails if the server does not offer it) or `tls`
    /// (from the first byte).
    #[serde(default)]
    pub security: Security,
    /// Require the greeting to contain this text; a greeting without it makes the sensor Down.
    #[serde(default)]
    pub expect_banner: Option<String>,
    /// Sign in with the login credential after connecting.
    #[serde(default)]
    pub authenticate: bool,
    /// Allow `authenticate` without `starttls` or `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// Report how many messages this mailbox holds (`INBOX`). Needs `authenticate`.
    #[serde(default)]
    pub mailbox: Option<String>,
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

/// Parameters of the `pop3` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pop3Params {
    /// TCP port. Defaults to 110, or 995 with `security` `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none`, `starttls` (STLS after the greeting; fails if the server does not offer it) or
    /// `tls` (from the first byte).
    #[serde(default)]
    pub security: Security,
    /// Require the greeting to contain this text; a greeting without it makes the sensor Down.
    #[serde(default)]
    pub expect_banner: Option<String>,
    /// Sign in with the login credential after connecting.
    #[serde(default)]
    pub authenticate: bool,
    /// Allow `authenticate` without `starttls` or `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// Report how many messages the maildrop holds. Needs `authenticate`.
    #[serde(default)]
    pub count_messages: bool,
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

/// The parameters the three sensors share, borrowed from whichever one is being polled.
struct Shared<'a> {
    protocol: MailProtocol,
    port: Option<u16>,
    security: Security,
    expect_banner: &'a Option<String>,
    authenticate: bool,
    helo_name: Option<&'a String>,
    verify_tls: bool,
    tls_fingerprint: &'a Option<String>,
    server_name: &'a Option<String>,
    check_certificate: bool,
    mailbox: Option<&'a String>,
    count_messages: bool,
}

fn validate_shared(
    port: Option<u16>,
    security: Security,
    banner: &Option<String>,
    authenticate: bool,
    allow_plaintext: bool,
    pin: &Option<String>,
    server_name: &Option<String>,
) -> Result<(), ParamError> {
    validate_port(port)?;
    if banner.as_deref() == Some("") {
        return Err(ParamError::field(
            "expect_banner",
            "must not be empty; leave it out to skip the banner check",
        ));
    }
    validate_tls(security, pin, server_name)?;
    validate_login_use(authenticate, security, allow_plaintext)
}

pub struct Smtp;
pub struct Imap;
pub struct Pop3;

impl KindSpec for Smtp {
    const KIND: &'static str = "smtp";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = SmtpParams;

    fn validate(p: &SmtpParams) -> Result<(), ParamError> {
        validate_helo(&p.helo_name)?;
        validate_shared(
            p.port,
            p.security,
            &p.expect_banner,
            p.authenticate,
            p.allow_plaintext_login,
            &p.tls_fingerprint,
            &p.server_name,
        )
    }

    fn identity(p: &SmtpParams) -> String {
        format!(
            "smtp:{}",
            p.port
                .unwrap_or_else(|| default_port(MailProtocol::Smtp, p.security))
        )
    }

    fn build(p: SmtpParams) -> Box<dyn Sensor> {
        Box::new(SmtpSensor(p))
    }
}

impl KindSpec for Imap {
    const KIND: &'static str = "imap";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = ImapParams;

    fn validate(p: &ImapParams) -> Result<(), ParamError> {
        validate_shared(
            p.port,
            p.security,
            &p.expect_banner,
            p.authenticate,
            p.allow_plaintext_login,
            &p.tls_fingerprint,
            &p.server_name,
        )?;
        if let Some(m) = &p.mailbox {
            if !p.authenticate {
                return Err(ParamError::field(
                    "mailbox",
                    "counting messages needs authenticate",
                ));
            }
            if m.is_empty() || m.chars().any(|c| c.is_control() || !c.is_ascii()) {
                return Err(ParamError::field(
                    "mailbox",
                    "must be a mailbox name in ASCII, such as INBOX",
                ));
            }
        }
        Ok(())
    }

    fn identity(p: &ImapParams) -> String {
        format!(
            "imap:{}:{}",
            p.port
                .unwrap_or_else(|| default_port(MailProtocol::Imap, p.security)),
            p.mailbox.as_deref().unwrap_or("")
        )
    }

    fn build(p: ImapParams) -> Box<dyn Sensor> {
        Box::new(ImapSensor(p))
    }
}

impl KindSpec for Pop3 {
    const KIND: &'static str = "pop3";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = Pop3Params;

    fn validate(p: &Pop3Params) -> Result<(), ParamError> {
        validate_shared(
            p.port,
            p.security,
            &p.expect_banner,
            p.authenticate,
            p.allow_plaintext_login,
            &p.tls_fingerprint,
            &p.server_name,
        )?;
        if p.count_messages && !p.authenticate {
            return Err(ParamError::field(
                "count_messages",
                "counting messages needs authenticate",
            ));
        }
        Ok(())
    }

    fn identity(p: &Pop3Params) -> String {
        format!(
            "pop3:{}",
            p.port
                .unwrap_or_else(|| default_port(MailProtocol::Pop3, p.security))
        )
    }

    fn build(p: Pop3Params) -> Box<dyn Sensor> {
        Box::new(Pop3Sensor(p))
    }
}

struct SmtpSensor(SmtpParams);
struct ImapSensor(ImapParams);
struct Pop3Sensor(Pop3Params);

#[async_trait]
impl Sensor for SmtpSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        poll_check(
            &Shared {
                protocol: MailProtocol::Smtp,
                port: p.port,
                security: p.security,
                expect_banner: &p.expect_banner,
                authenticate: p.authenticate,
                helo_name: p.helo_name.as_ref(),
                verify_tls: p.verify_tls,
                tls_fingerprint: &p.tls_fingerprint,
                server_name: &p.server_name,
                check_certificate: p.check_certificate,
                mailbox: None,
                count_messages: false,
            },
            ctx,
            previous,
        )
        .await
    }
}

#[async_trait]
impl Sensor for ImapSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        poll_check(
            &Shared {
                protocol: MailProtocol::Imap,
                port: p.port,
                security: p.security,
                expect_banner: &p.expect_banner,
                authenticate: p.authenticate,
                helo_name: None,
                verify_tls: p.verify_tls,
                tls_fingerprint: &p.tls_fingerprint,
                server_name: &p.server_name,
                check_certificate: p.check_certificate,
                mailbox: p.mailbox.as_ref(),
                count_messages: false,
            },
            ctx,
            previous,
        )
        .await
    }
}

#[async_trait]
impl Sensor for Pop3Sensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        poll_check(
            &Shared {
                protocol: MailProtocol::Pop3,
                port: p.port,
                security: p.security,
                expect_banner: &p.expect_banner,
                authenticate: p.authenticate,
                helo_name: None,
                verify_tls: p.verify_tls,
                tls_fingerprint: &p.tls_fingerprint,
                server_name: &p.server_name,
                check_certificate: p.check_certificate,
                mailbox: None,
                count_messages: p.count_messages,
            },
            ctx,
            previous,
        )
        .await
    }
}

async fn poll_check(s: &Shared<'_>, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
    let login = if s.authenticate {
        match login_of(ctx, &previous) {
            Ok(l) => Some(l),
            Err(out) => return out,
        }
    } else {
        None
    };
    let port = s
        .port
        .unwrap_or_else(|| default_port(s.protocol, s.security));
    let req = MailCheckRequest {
        endpoint: MailEndpoint {
            addr: ctx.socket(port),
            protocol: s.protocol,
            security: tls_mode(s.security),
            tls: policy(ctx, s.verify_tls, s.tls_fingerprint, s.server_name),
            timeout: step_timeout(ctx),
        },
        login,
        helo_name: s.helo_name.cloned(),
        mailbox: s.mailbox.cloned(),
        count_messages: s.count_messages,
    };
    let check = match ctx.clients.mail.check(&req).await {
        Ok(c) => c,
        Err(e) => return PollOutput::from_error(e, previous),
    };
    let mut channels = vec![
        ChannelValue::new("connect_ms", ms(check.connect)),
        ChannelValue::new("response_ms", ms(check.total)),
    ];
    if let Some(n) = check.messages {
        channels.push(ChannelValue::new("messages", n as f64));
    }
    let cert = certificate(&check.chain, s.check_certificate, ctx.now.timestamp());
    channels.extend(cert.channels);

    let mut verdict = cert.verdict;
    let name = s.protocol.name();
    let mut message = format!("{name} greeting {:?}", check.greeting);
    if let Some(want) = s.expect_banner
        && !check.greeting.contains(want.as_str())
    {
        verdict = worst(verdict, Some(Health::Down));
        message = format!(
            "{name} greeting {:?} does not contain {want:?}",
            check.greeting
        );
    }
    let mut notes = vec![format!("{:.0} ms", ms(check.total))];
    if let Some(t) = tls_text(&check.tls_protocol) {
        notes.push(t);
    }
    if check.authenticated {
        notes.push("signed in".to_owned());
    }
    if let Some(n) = check.messages {
        notes.push(format!("{n} message(s)"));
    }
    message.push_str(&format!(" ({})", notes.join(", ")));
    if let Some(c) = cert.message
        && verdict.is_some()
    {
        message.push_str(&format!("; {c}"));
    }
    PollOutput::ok(channels, verdict, Some(message), previous)
}
