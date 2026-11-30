//! The mail round trip: send a message that carries a unique tag over SMTP submission, wait for it
//! to show up in a mailbox read over IMAP or POP3, report how long that took, and delete it.
//!
//! Nothing is left behind. The message is deleted when it is found; a message that never shows is
//! deleted by a later run that finds it, and every run first deletes the messages with the tag's
//! prefix that are older than `cleanup_after_secs`, which are the leftovers of runs that failed.

use super::mail::{default_port, tls_mode};
use super::mail_common::{
    Security, default_true, login_of, policy, validate_helo, validate_port, validate_tls,
};
use crate::proto::login::Login;
use crate::proto::mail::{FoundMessage, MailEndpoint, MailProtocol, MailboxRequest, SubmitRequest};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

/// Where the message is read back.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Retrieval {
    #[default]
    Imap,
    Pop3,
}

fn default_prefix() -> String {
    "probeward-roundtrip".to_owned()
}
fn default_mailbox() -> String {
    "INBOX".to_owned()
}
fn default_smtp_security() -> Security {
    Security::StartTls
}
fn default_retrieval_security() -> Security {
    Security::Tls
}
fn default_cleanup() -> u64 {
    900
}
fn default_poll_ms() -> u64 {
    1000
}

/// Parameters of the `mail_roundtrip` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MailRoundTripParams {
    /// The address the message is sent from and to: an account on the server whose mailbox is
    /// read back, the one the login credential belongs to.
    pub address: String,
    /// TCP port of mail submission. Defaults to 587, or 465 with `smtp_security` `tls`.
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// How submission is protected: `starttls` (the default, port 587), `tls` or `none`.
    #[serde(default = "default_smtp_security")]
    pub smtp_security: Security,
    /// How the message is read back: `imap` or `pop3`.
    #[serde(default)]
    pub retrieval: Retrieval,
    /// TCP port of IMAP or POP3. Defaults to 993 (995 for POP3) with `retrieval_security`
    /// `tls`, else 143 (110).
    #[serde(default)]
    pub retrieval_port: Option<u16>,
    /// How the mailbox connection is protected: `tls` (the default), `starttls` or `none`.
    #[serde(default = "default_retrieval_security")]
    pub retrieval_security: Security,
    /// IMAP only: the mailbox the message arrives in.
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    /// What every subject starts with. The messages with this prefix are the sensor's own and
    /// are the only ones it ever deletes.
    #[serde(default = "default_prefix")]
    pub subject_prefix: String,
    /// Messages with the prefix that are older than this many seconds are deleted: they are
    /// left from runs that failed. At least 60.
    #[serde(default = "default_cleanup")]
    pub cleanup_after_secs: u64,
    /// How long to wait between looks at the mailbox, in milliseconds (200 to 10000).
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    /// Allow the login to be sent without `starttls` or `tls`, in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// What to say in EHLO. Defaults to the probe's address in brackets.
    #[serde(default)]
    pub helo_name: Option<String>,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint on both connections,
    /// whatever its chain, dates or name say; then `verify_tls` is not needed.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The name to send (SNI) and to check the certificate against. Defaults to the device's
    /// host name, or its address when it has none.
    #[serde(default)]
    pub server_name: Option<String>,
}

pub struct MailRoundTrip;

/// A bare address with one `@` and nothing that could end an SMTP command or a header line.
fn valid_address(a: &str) -> bool {
    let Some((local, domain)) = a.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && a.len() <= 254
        && !a
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
}

impl KindSpec for MailRoundTrip {
    const KIND: &'static str = "mail_roundtrip";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Login;
    type Params = MailRoundTripParams;

    fn validate(p: &MailRoundTripParams) -> Result<(), ParamError> {
        if !valid_address(&p.address) {
            return Err(ParamError::field(
                "address",
                "must be one mail address, such as monitor@example.org",
            ));
        }
        validate_port(p.smtp_port)
            .map_err(|_| ParamError::field("smtp_port", "must be between 1 and 65535"))?;
        validate_port(p.retrieval_port)
            .map_err(|_| ParamError::field("retrieval_port", "must be between 1 and 65535"))?;
        validate_tls(Security::StartTls, &p.tls_fingerprint, &p.server_name)?;
        validate_helo(&p.helo_name)?;
        if !p.smtp_security.is_encrypted() && !p.allow_plaintext_login {
            return Err(ParamError::field(
                "smtp_security",
                "would send the password unprotected: use starttls or tls, or set \
                 allow_plaintext_login if the network between the probe and the server is trusted",
            ));
        }
        if !p.retrieval_security.is_encrypted() && !p.allow_plaintext_login {
            return Err(ParamError::field(
                "retrieval_security",
                "would send the password unprotected: use starttls or tls, or set \
                 allow_plaintext_login if the network between the probe and the server is trusted",
            ));
        }
        let prefix_ok = !p.subject_prefix.is_empty()
            && p.subject_prefix.len() <= 64
            && p.subject_prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !prefix_ok {
            return Err(ParamError::field(
                "subject_prefix",
                "must be 1 to 64 letters, digits, `-`, `_` or `.`",
            ));
        }
        if p.mailbox.is_empty() || p.mailbox.chars().any(|c| c.is_control() || !c.is_ascii()) {
            return Err(ParamError::field(
                "mailbox",
                "must be a mailbox name in ASCII, such as INBOX",
            ));
        }
        if p.cleanup_after_secs < 60 {
            return Err(ParamError::field(
                "cleanup_after_secs",
                "must be at least 60",
            ));
        }
        if !(200..=10_000).contains(&p.poll_interval_ms) {
            return Err(ParamError::field(
                "poll_interval_ms",
                "must be between 200 and 10000",
            ));
        }
        Ok(())
    }

    fn identity(p: &MailRoundTripParams) -> String {
        format!(
            "mail_roundtrip:{}:{:?}",
            p.address.to_lowercase(),
            p.retrieval
        )
    }

    fn build(p: MailRoundTripParams) -> Box<dyn Sensor> {
        Box::new(RoundTripSensor(p))
    }
}

struct RoundTripSensor(MailRoundTripParams);

/// The tag of one run: the prefix, the time and a random part, so that two runs never share
/// one and a leftover tells how old it is.
fn make_tag(prefix: &str, now_secs: i64, random: u32) -> String {
    format!("{prefix}-{now_secs}-{random:08x}")
}

/// When the run that made a subject started, from its tag: the number after the prefix.
fn tag_time(prefix: &str, subject: &str) -> Option<i64> {
    let rest = subject.trim().strip_prefix(prefix)?.strip_prefix('-')?;
    rest.split('-').next()?.parse().ok()
}

fn random_part(ctx: &PollContext) -> u32 {
    let mut buf = [0u8; 4];
    match getrandom::fill(&mut buf) {
        Ok(()) => u32::from_le_bytes(buf),
        // Time alone still tells two runs apart.
        Err(_) => ctx.now.timestamp_subsec_nanos(),
    }
}

fn message_text(p: &MailRoundTripParams, tag: &str, ctx: &PollContext) -> Vec<u8> {
    let domain = p.address.rsplit('@').next().unwrap_or("localhost");
    format!(
        "From: {addr}\r\nTo: {addr}\r\nSubject: {tag}\r\nDate: {date}\r\n\
         Message-ID: <{tag}@{domain}>\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=us-ascii\r\nAuto-Submitted: auto-generated\r\n\
         X-Probeward: mail-roundtrip\r\n\r\n\
         This message was sent by a Probeward mail round trip sensor and is deleted when it\r\n\
         has been found. If it is still here, the sensor could not delete it.\r\n",
        addr = p.address,
        date = ctx.now.to_rfc2822(),
    )
    .into_bytes()
}

fn endpoint(
    p: &MailRoundTripParams,
    ctx: &PollContext,
    protocol: MailProtocol,
    timeout: Duration,
) -> MailEndpoint {
    let (security, port) = match protocol {
        MailProtocol::Smtp => (
            p.smtp_security,
            p.smtp_port.unwrap_or(if p.smtp_security == Security::Tls {
                465
            } else {
                587
            }),
        ),
        _ => (
            p.retrieval_security,
            p.retrieval_port
                .unwrap_or_else(|| default_port(protocol, p.retrieval_security)),
        ),
    };
    MailEndpoint {
        addr: ctx.socket(port),
        protocol,
        security: tls_mode(security),
        tls: policy(ctx, p.verify_tls, &p.tls_fingerprint, &p.server_name),
        timeout,
    }
}

/// What is left of the budget, never less than a moment, so that cleaning up still gets to ask.
fn remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(300))
}

/// The messages of the prefix older than the cleanup age, or that carry no readable time.
fn stale(found: &[FoundMessage], p: &MailRoundTripParams, now: i64, own: &str) -> Vec<String> {
    found
        .iter()
        .filter(|m| m.subject.trim() != own)
        .filter(|m| {
            tag_time(&p.subject_prefix, &m.subject)
                .is_none_or(|t| now - t > p.cleanup_after_secs as i64)
        })
        .map(|m| m.id.clone())
        .collect()
}

#[async_trait]
impl Sensor for RoundTripSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let login = match login_of(ctx, &previous) {
            Ok(l) => l,
            Err(out) => return out,
        };
        let started = Instant::now();
        let budget = step_timeout(ctx);
        // The last part of the budget is kept for cleaning up, which a slow server must not
        // be able to skip by taking all of it.
        let reserve = (budget / 4).min(Duration::from_secs(8));
        let wait_until = started + budget.saturating_sub(reserve);
        let end = started + budget;
        let now = ctx.now.timestamp();
        let tag = make_tag(&p.subject_prefix, now, random_part(ctx));
        let wanted = format!("{}-", p.subject_prefix);
        let read = if p.retrieval == Retrieval::Imap {
            MailProtocol::Imap
        } else {
            MailProtocol::Pop3
        };

        // Sign in to the mailbox first: a wrong password or a missing mailbox is found before
        // anything is sent, and the leftovers of earlier runs are cleared out.
        let mut session = match ctx
            .clients
            .mail
            .open(&MailboxRequest {
                endpoint: endpoint(p, ctx, read, remaining(end)),
                login: login.clone(),
                mailbox: p.mailbox.clone(),
            })
            .await
        {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut removed = 0usize;
        match session.find(&wanted).await {
            Ok(found) => {
                let old = stale(&found, p, now, &tag);
                if !old.is_empty() {
                    match session.delete(&old).await {
                        Ok(()) => removed += old.len(),
                        Err(e) => {
                            let _ = session.close().await;
                            return PollOutput::from_error(e, previous);
                        }
                    }
                }
            }
            Err(e) => {
                let _ = session.close().await;
                return PollOutput::from_error(e, previous);
            }
        }

        let sent_at = Instant::now();
        let receipt = match ctx
            .clients
            .mail
            .submit(&SubmitRequest {
                endpoint: endpoint(p, ctx, MailProtocol::Smtp, remaining(end)),
                login: Some(Login {
                    username: login.username.clone(),
                    password: login.password.clone(),
                }),
                helo_name: p.helo_name.clone(),
                from: p.address.clone(),
                to: vec![p.address.clone()],
                message: message_text(p, &tag, ctx),
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let _ = session.close().await;
                return PollOutput::from_error(e, previous);
            }
        };
        let accepted_at = Instant::now();

        let mut found_at = None;
        let mut leftovers: Vec<String> = Vec::new();
        let mut last_error: Option<crate::ProtoError>;
        loop {
            match session.find(&wanted).await {
                Ok(found) => {
                    last_error = None;
                    if let Some(mine) = found.iter().find(|m| m.subject.trim() == tag) {
                        found_at = Some(Instant::now());
                        leftovers.push(mine.id.clone());
                        leftovers.extend(stale(&found, p, now, &tag));
                        break;
                    }
                    leftovers = stale(&found, p, now, &tag);
                }
                Err(e) => last_error = Some(e),
            }
            let next = Instant::now() + Duration::from_millis(p.poll_interval_ms);
            if next >= wait_until {
                break;
            }
            tokio::time::sleep_until(next.into()).await;
        }

        // Cleaning up, whatever happened: the message if it is there, and any old ones seen.
        let mut cleanup_note = None;
        if found_at.is_none() {
            // One last look, in case it arrived while the last wait was running out.
            if let Ok(found) = session.find(&wanted).await {
                leftovers = stale(&found, p, now, &tag);
                if let Some(mine) = found.iter().find(|m| m.subject.trim() == tag) {
                    leftovers.push(mine.id.clone());
                }
            }
        }
        if !leftovers.is_empty() {
            match session.delete(&leftovers).await {
                Ok(()) => removed += leftovers.len() - usize::from(found_at.is_some()),
                Err(e) => cleanup_note = Some(e.message),
            }
        }
        if let Err(e) = session.close().await
            && cleanup_note.is_none()
        {
            cleanup_note = Some(e.message);
        }

        let Some(found_at) = found_at else {
            let waited = started.elapsed().as_secs_f64();
            let detail = last_error
                .map(|e| format!(" (the last look at the mailbox failed: {})", e.message))
                .unwrap_or_default();
            return PollOutput::failed(
                FailureKind::Timeout,
                format!(
                    "the message was accepted ({}) but did not appear in the mailbox within \
                     {waited:.0} s{detail}; it is deleted by a later run if it arrives",
                    receipt.reply
                ),
                previous,
            );
        };
        let roundtrip = found_at - sent_at;
        let delivery = found_at - accepted_at;
        let mut message = format!(
            "sent in {:.0} ms and found after {:.0} ms ({:.0} ms in all)",
            ms(receipt.total),
            ms(delivery),
            ms(roundtrip)
        );
        if removed > 0 {
            message.push_str(&format!("; removed {removed} old message(s)"));
        }
        if let Some(why) = cleanup_note {
            message.push_str(&format!("; could not delete the message: {why}"));
        }
        PollOutput::ok(
            vec![
                ChannelValue::new("roundtrip_ms", ms(roundtrip)),
                ChannelValue::new("send_ms", ms(receipt.total)),
                ChannelValue::new("delivery_ms", ms(delivery)),
                ChannelValue::new("removed", removed as f64),
            ],
            None,
            Some(message),
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_tells_when_its_run_started() {
        let tag = make_tag("pw-rt", 1_700_000_000, 0xabc);
        assert_eq!(tag, "pw-rt-1700000000-00000abc");
        assert_eq!(tag_time("pw-rt", &tag), Some(1_700_000_000));
        assert_eq!(tag_time("pw-rt", "Re: pw-rt-1-x"), None);
        assert_eq!(tag_time("pw-rt", "pw-rt-x-1"), None);
    }

    #[test]
    fn addresses_are_one_plain_mailbox() {
        assert!(valid_address("monitor@example.org"));
        for bad in [
            "",
            "monitor",
            "@example.org",
            "a@",
            "a b@c",
            "a@b@c",
            "<a@b>",
            "a@b\r\nRCPT",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }
}
