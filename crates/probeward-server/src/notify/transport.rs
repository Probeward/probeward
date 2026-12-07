//! Notification channels behind one trait, so the delivery worker is tested with a fake.
//!
//! Secrets arrive as [`Secret`] values that are zeroised when dropped, are never formatted by
//! `Debug`, and are scrubbed from every error message: an error can quote what the receiver
//! said, never the URL or token we used to reach it. The Discord, Telegram and Slack API base
//! URLs are fixed in production, and a Teams workflow is reached at the stored URL; tests reach
//! in-process fakes through `with_base_urls`, `with_slack_base` and `with_teams_base`, which
//! nothing in the configuration can call.

use super::payload::Payload;
use super::render;
use async_trait::async_trait;
use chrono::DateTime;
use hmac::{KeyInit, Mac};
use probeward_model::{EventId, Timestamp};
use probeward_store::{Destination, DestinationKind};
use probeward_store::{SmtpSettings, SmtpTls};
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

/// A secret value from the vault. Zeroised on drop; `Debug` never shows it.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// An SMTP login.
#[derive(Clone, Debug)]
pub struct SmtpLogin {
    pub username: Secret,
    pub password: Secret,
}

/// Everything a channel needs to reach one destination.
#[derive(Clone, Debug)]
pub struct Target {
    pub destination: Destination,
    /// Webhook URL, Discord or Slack webhook URL, Teams workflow URL or Telegram bot token.
    pub secret: Option<Secret>,
    /// Webhook signing key, when configured.
    pub signing_key: Option<Secret>,
    /// Server and login for email.
    pub smtp: Option<SmtpSettings>,
    pub smtp_login: Option<SmtpLogin>,
}

impl Target {
    /// Every secret string, so error messages can be scrubbed of them.
    fn secrets(&self) -> Vec<&str> {
        let mut v = Vec::new();
        if let Some(s) = &self.secret {
            v.push(s.expose());
        }
        if let Some(s) = &self.signing_key {
            v.push(s.expose());
        }
        if let Some(l) = &self.smtp_login {
            v.push(l.password.expose());
        }
        v.retain(|s| !s.is_empty());
        v
    }
}

/// One message to send.
#[derive(Clone, Debug)]
pub struct Outgoing {
    pub event_id: EventId,
    pub payload: Payload,
    /// The stored JSON, posted byte for byte to webhooks.
    pub body: Vec<u8>,
    pub attempt: u32,
    pub now: Timestamp,
    /// For a grouped message, every notification it stands for (`payload` is the first of
    /// them); empty for one sent alone. Every channel but the webhook is given groups.
    pub group: Vec<Payload>,
}

impl Outgoing {
    /// One message for several notifications, in the order given; an empty list is refused.
    pub fn grouped(
        payloads: Vec<Payload>,
        attempt: u32,
        now: Timestamp,
    ) -> Result<Self, SendError> {
        let first = payloads
            .first()
            .cloned()
            .ok_or_else(|| SendError::permanent("a group without notifications"))?;
        let mut m = Outgoing::new(first, attempt, now)?;
        m.group = payloads;
        Ok(m)
    }

    pub fn new(payload: Payload, attempt: u32, now: Timestamp) -> Result<Self, SendError> {
        let body = serde_json::to_vec(&payload)
            .map_err(|e| SendError::permanent(format!("cannot serialise the payload: {e}")))?;
        Ok(Outgoing {
            event_id: probeward_model::EventId(payload.event_id),
            payload,
            body,
            attempt,
            now,
            group: Vec::new(),
        })
    }
}

/// Why a send failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendError {
    /// What went wrong, safe to store and show: no secret, no secret URL.
    pub message: String,
    /// Retrying cannot help (a 4xx other than 408/429, an invalid address, a missing secret).
    pub permanent: bool,
    /// The receiver asked us to wait this long.
    pub retry_after: Option<Duration>,
}

impl SendError {
    pub fn permanent(message: impl Into<String>) -> Self {
        SendError {
            message: message.into(),
            permanent: true,
            retry_after: None,
        }
    }

    pub fn transient(message: impl Into<String>) -> Self {
        SendError {
            message: message.into(),
            permanent: false,
            retry_after: None,
        }
    }

    fn scrub(mut self, secrets: &[&str]) -> Self {
        self.message = redact(&self.message, secrets);
        self
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The pieces of a secret that may turn up on their own in what a receiver answers. A
/// receiver that echoes the path it was called on (Discord does) quotes the token without
/// the rest of the URL, so a URL's path, query, long path segments and query values are
/// redacted as well; so is the part after the colon of a `<bot id>:<key>` Telegram token.
fn secret_forms(s: &str) -> Vec<String> {
    const MIN_PART: usize = 8;
    let mut out = vec![s.to_owned()];
    if let Ok(u) = url::Url::parse(s)
        && u.host_str().is_some()
    {
        let path = u.path();
        if path.len() > 1 {
            out.push(path.to_owned());
        }
        out.extend(
            path.split('/')
                .filter(|seg| seg.len() >= MIN_PART)
                .map(str::to_owned),
        );
        if let Some(q) = u.query().filter(|q| !q.is_empty()) {
            out.push(q.to_owned());
        }
        out.extend(
            u.query_pairs()
                .map(|(_, v)| v.into_owned())
                .filter(|v| v.len() >= MIN_PART),
        );
    } else if let Some((_, key)) = s.split_once(':')
        && key.len() >= MIN_PART
    {
        out.push(key.to_owned());
    }
    // Longest first, so a whole URL is replaced before its parts.
    out.sort_by_key(|x| std::cmp::Reverse(x.len()));
    out.dedup();
    out
}

/// Replace every occurrence of a secret, of its parts that could be quoted on their own (see
/// [`secret_forms`]) and of their URL-encoded forms with `[redacted]`.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for s in secrets {
        if s.len() < 4 {
            continue;
        }
        for form in secret_forms(s) {
            out = out.replace(&form, "[redacted]");
            let encoded: String = url::form_urlencoded::byte_serialize(form.as_bytes()).collect();
            if encoded != form {
                out = out.replace(&encoded, "[redacted]");
            }
        }
    }
    out
}

#[async_trait]
pub trait Transport: Send + Sync + 'static {
    async fn send(&self, target: &Target, msg: &Outgoing) -> Result<(), SendError>;
}

/// How long one HTTP send may take, connection included.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// How long one SMTP conversation may take.
pub const SMTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait a receiver's `Retry-After` can impose; beyond it, our own back-off applies.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(6 * 3600);

/// The real channels.
pub struct Channels {
    http: reqwest::Client,
    discord_base: Option<String>,
    telegram_base: String,
    slack_base: Option<String>,
    teams_base: Option<String>,
}

const TELEGRAM_API: &str = "https://api.telegram.org";

impl Channels {
    pub fn new() -> Result<Self, String> {
        Self::build(None, TELEGRAM_API.to_owned())
    }

    /// For tests: send Discord messages to `discord` (instead of the stored webhook URL's
    /// host, keeping its path) and Telegram messages to `telegram` instead of the Bot API.
    #[doc(hidden)]
    pub fn with_base_urls(discord: Option<String>, telegram: String) -> Result<Self, String> {
        Self::build(discord, telegram)
    }

    /// For tests: send Slack messages to `base` instead of the stored webhook URL's host,
    /// keeping its path.
    #[doc(hidden)]
    pub fn with_slack_base(mut self, base: String) -> Self {
        self.slack_base = Some(base);
        self
    }

    /// For tests: send Teams messages to `base` instead of the stored workflow URL's scheme,
    /// host and port, keeping its path and query.
    #[doc(hidden)]
    pub fn with_teams_base(mut self, base: String) -> Self {
        self.teams_base = Some(base);
        self
    }

    fn build(discord_base: Option<String>, telegram_base: String) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .redirect(same_host_redirects())
            .no_proxy()
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("Probeward/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("cannot build the HTTP client: {e}"))?;
        Ok(Channels {
            http,
            discord_base,
            telegram_base: telegram_base.trim_end_matches('/').to_owned(),
            slack_base: None,
            teams_base: None,
        })
    }
}

/// Follow at most three redirects, and only to the same scheme, host and port: a receiver
/// must not be able to bounce a signed payload (or our secret path) to someone else.
fn same_host_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.error("too many redirects");
        }
        let Some(first) = attempt.previous().first() else {
            return attempt.stop();
        };
        let next = attempt.url();
        if next.scheme() == first.scheme()
            && next.host_str() == first.host_str()
            && next.port_or_known_default() == first.port_or_known_default()
        {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

#[async_trait]
impl Transport for Channels {
    async fn send(&self, target: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let secrets = target.secrets();
        let r = match target.destination.kind {
            DestinationKind::Webhook => self.webhook(target, msg).await,
            DestinationKind::Discord => self.discord(target, msg).await,
            DestinationKind::Telegram => self.telegram(target, msg).await,
            DestinationKind::Slack => self.slack(target, msg).await,
            DestinationKind::Teams => self.teams(target, msg).await,
            DestinationKind::Email => email(target, msg).await,
        };
        r.map_err(|e| e.scrub(&secrets))
    }
}

fn need_secret<'a>(t: &'a Target, what: &str) -> Result<&'a str, SendError> {
    t.secret
        .as_ref()
        .map(Secret::expose)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| SendError::permanent(format!("the destination has no {what}")))
}

fn http_url(s: &str, what: &str) -> Result<reqwest::Url, SendError> {
    match reqwest::Url::parse(s.trim()) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => Ok(u),
        // The URL is the secret: say what is wrong without quoting it.
        _ => Err(SendError::permanent(format!(
            "the {what} stored in the credential is not a valid http(s) URL"
        ))),
    }
}

/// `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`.
pub fn signature(key: &str, unix: i64, body: &[u8]) -> Result<String, SendError> {
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes())
        .map_err(|_| SendError::permanent("the signing key cannot be used"))?;
    mac.update(unix.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    Ok(format!(
        "t={unix},v1={}",
        data_encoding::HEXLOWER.encode(&tag)
    ))
}

/// A request error, described without its URL.
fn request_error(e: reqwest::Error) -> SendError {
    let e = e.without_url();
    if e.is_timeout() {
        return SendError::transient(format!("no answer within {} s", HTTP_TIMEOUT.as_secs()));
    }
    if e.is_redirect() {
        return SendError::permanent("too many redirects");
    }
    let mut msg = if e.is_connect() {
        "cannot connect".to_owned()
    } else {
        "request failed".to_owned()
    };
    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    SendError::transient(msg)
}

/// `Retry-After` as seconds or an HTTP date.
fn retry_after(h: &reqwest::header::HeaderMap, now: Timestamp) -> Option<Duration> {
    let v = h.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER));
    }
    let at = DateTime::parse_from_rfc2822(v).ok()?;
    let d = (at.with_timezone(&chrono::Utc) - now).to_std().ok()?;
    Some(d.min(MAX_RETRY_AFTER))
}

/// Classify a non-2xx answer: 408, 429 and 5xx are worth retrying; other 4xx are not; a 3xx
/// here is a redirect we refused to follow.
fn status_error(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &str,
    now: Timestamp,
) -> SendError {
    let snippet: String = body.trim().chars().take(200).collect();
    let mut message = format!("HTTP {}", status.as_u16());
    if !snippet.is_empty() {
        message.push_str(": ");
        message.push_str(&snippet);
    }
    let code = status.as_u16();
    if status.is_redirection() {
        return SendError::permanent(format!(
            "HTTP {code}: redirected to another host, which is not followed"
        ));
    }
    let permanent = status.is_client_error() && code != 408 && code != 429;
    SendError {
        message,
        permanent,
        retry_after: if permanent {
            None
        } else {
            retry_after(headers, now)
        },
    }
}

async fn read_body(r: reqwest::Response) -> String {
    match r.bytes().await {
        Ok(b) => String::from_utf8_lossy(&b[..b.len().min(4096)]).into_owned(),
        Err(_) => String::new(),
    }
}

impl Channels {
    async fn webhook(&self, t: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let url = http_url(need_secret(t, "webhook URL")?, "webhook URL")?;
        let mut req = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-Probeward-Event-Id", msg.event_id.to_string())
            .header("X-Probeward-Event-Type", msg.payload.event_type.as_str())
            .header("X-Probeward-Delivery-Attempt", msg.attempt.to_string());
        if let Some(key) = &t.signing_key {
            req = req.header(
                "X-Probeward-Signature",
                signature(key.expose(), msg.now.timestamp(), &msg.body)?,
            );
        }
        let resp = req
            .body(msg.body.clone())
            .send()
            .await
            .map_err(request_error)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let body = read_body(resp).await;
        Err(status_error(status, &headers, &body, msg.now))
    }

    async fn discord(&self, t: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let mut url = http_url(
            need_secret(t, "Discord webhook URL")?,
            "Discord webhook URL",
        )?;
        if let Some(base) = &self.discord_base {
            let path = url.path().to_owned();
            url = http_url(&format!("{}{path}", base.trim_end_matches('/')), "test URL")?;
        }
        let rendered = if msg.group.is_empty() {
            render::discord(&msg.payload)
        } else {
            render::group::discord(&msg.group)
        };
        let body = serde_json::to_vec(&rendered)
            .map_err(|e| SendError::permanent(format!("cannot serialise the message: {e}")))?;
        let resp = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(request_error)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let text = read_body(resp).await;
        let mut e = status_error(status, &headers, &text, msg.now);
        if status.as_u16() == 429 && e.retry_after.is_none() {
            // Discord puts the wait in the body, in seconds (fractional).
            e.retry_after = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v["retry_after"].as_f64())
                .filter(|s| s.is_finite() && *s >= 0.0)
                .map(|s| Duration::from_secs_f64(s.ceil()).min(MAX_RETRY_AFTER));
        }
        Err(e)
    }

    async fn slack(&self, t: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let mut url = http_url(need_secret(t, "Slack webhook URL")?, "Slack webhook URL")?;
        if let Some(base) = &self.slack_base {
            let path = url.path().to_owned();
            url = http_url(&format!("{}{path}", base.trim_end_matches('/')), "test URL")?;
        }
        let rendered = if msg.group.is_empty() {
            render::slack(&msg.payload)
        } else {
            render::group::slack(&msg.group)
        };
        let body = serde_json::to_vec(&rendered)
            .map_err(|e| SendError::permanent(format!("cannot serialise the message: {e}")))?;
        let resp = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(request_error)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // Slack answers with a short code such as `invalid_payload`, `no_service` or
        // `channel_is_archived` in plain text, and a rate limit with 429 and `Retry-After` in
        // seconds, which `status_error` keeps.
        let headers = resp.headers().clone();
        let text = read_body(resp).await;
        Err(status_error(status, &headers, &text, msg.now))
    }

    async fn teams(&self, t: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let mut url = http_url(need_secret(t, "Teams workflow URL")?, "Teams workflow URL")?;
        if let Some(base) = &self.teams_base {
            // The signature of a workflow URL is in its query, so both path and query are kept.
            let rest = &url[url::Position::BeforePath..];
            url = http_url(&format!("{}{rest}", base.trim_end_matches('/')), "test URL")?;
        }
        let rendered = if msg.group.is_empty() {
            render::teams::single(&msg.payload)
        } else {
            render::teams::grouped(&msg.group)
        };
        let body = serde_json::to_vec(&rendered)
            .map_err(|e| SendError::permanent(format!("cannot serialise the message: {e}")))?;
        let resp = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(request_error)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let text = read_body(resp).await;
        // A workflow explains a refusal in `error.message`; anything else is quoted as it came.
        let described = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
            .unwrap_or(text);
        Err(status_error(status, &headers, &described, msg.now))
    }

    async fn telegram(&self, t: &Target, msg: &Outgoing) -> Result<(), SendError> {
        let token = need_secret(t, "Telegram bot token")?;
        let chat_id = t
            .destination
            .config
            .get("chat_id")
            .and_then(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .ok_or_else(|| SendError::permanent("the destination has no chat_id"))?;
        if token.contains('/') || token.chars().any(char::is_whitespace) {
            return Err(SendError::permanent(
                "the Telegram bot token stored in the credential is malformed",
            ));
        }
        let url = http_url(
            &format!("{}/bot{token}/sendMessage", self.telegram_base),
            "Telegram API URL",
        )?;
        let body = serde_json::to_vec(&serde_json::json!({
            "chat_id": chat_id,
            "text": if msg.group.is_empty() {
                render::telegram(&msg.payload)
            } else {
                render::group::telegram(&msg.group)
            },
            "disable_web_page_preview": true,
        }))
        .map_err(|e| SendError::permanent(format!("cannot serialise the message: {e}")))?;
        let resp = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(request_error)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let text = read_body(resp).await;
        // The Bot API explains itself in `description` and puts the wait in
        // `parameters.retry_after`.
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let described = v["description"].as_str().unwrap_or("").to_owned();
        let mut e = status_error(status, &headers, &described, msg.now);
        if status.as_u16() == 401 {
            e.message = "HTTP 401: the bot token was rejected".into();
        }
        if e.retry_after.is_none() {
            e.retry_after = v["parameters"]["retry_after"]
                .as_u64()
                .map(|s| Duration::from_secs(s).min(MAX_RETRY_AFTER));
        }
        Err(e)
    }
}

async fn email(t: &Target, msg: &Outgoing) -> Result<(), SendError> {
    use lettre::message::{Mailbox, MultiPart};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let smtp = t
        .smtp
        .as_ref()
        .ok_or_else(|| SendError::permanent("no SMTP server is configured (Settings, Email)"))?;
    let from: Mailbox = smtp
        .from
        .parse()
        .map_err(|_| SendError::permanent("the configured sender address is invalid"))?;
    let to: Vec<Mailbox> = t
        .destination
        .config
        .get("to")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .iter()
        .map(|a| {
            a.parse::<Mailbox>()
                .map_err(|_| SendError::permanent(format!("invalid recipient address {a:?}")))
        })
        .collect::<Result<_, _>>()?;
    if to.is_empty() {
        return Err(SendError::permanent("the destination has no recipients"));
    }
    let grouped = !msg.group.is_empty();
    let mut subject = if grouped {
        render::group::email_subject(&msg.group)
    } else {
        render::email_subject(&msg.payload)
    };
    if let Some(p) = t
        .destination
        .config
        .get("subject_prefix")
        .and_then(|v| v.as_str())
        .filter(|p| !p.is_empty())
    {
        subject = format!("{p} {subject}");
    }
    let mut builder = Message::builder()
        .from(from)
        .subject(subject)
        .message_id(Some(format!(
            "<{}.{}@probeward>",
            msg.event_id, msg.attempt
        )));
    for m in to {
        builder = builder.to(m);
    }
    let (text, html) = if grouped {
        (
            render::group::email_text(&msg.group),
            render::group::email_html(&msg.group),
        )
    } else {
        (
            render::email_text(&msg.payload),
            render::email_html(&msg.payload),
        )
    };
    let message = builder
        .multipart(MultiPart::alternative_plain_html(text, html))
        .map_err(|e| SendError::permanent(format!("cannot build the message: {e}")))?;
    let host = smtp.host.as_str();
    let builder = match smtp.tls {
        SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|e| SendError::permanent(format!("SMTP TLS setup failed: {e}")))?,
        SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map_err(|e| SendError::permanent(format!("SMTP TLS setup failed: {e}")))?,
    };
    let mut builder = builder.port(smtp.port).timeout(Some(SMTP_TIMEOUT));
    if let Some(login) = &t.smtp_login {
        builder = builder.credentials(Credentials::new(
            login.username.expose().to_owned(),
            login.password.expose().to_owned(),
        ));
    }
    let transport = builder.build();
    match transport.send(message).await {
        Ok(_) => Ok(()),
        Err(e) => {
            let permanent = e.is_permanent();
            let text = format!("SMTP: {e}");
            Err(if permanent {
                SendError::permanent(text)
            } else {
                SendError::transient(text)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_catches_plain_and_encoded_forms() {
        let s = "https://hooks.example/abc?token=s3cr3t/x y";
        let enc: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
        let msg = format!("failed for {s} and {enc}");
        let r = redact(&msg, &[s]);
        assert!(!r.contains("s3cr3t"), "{r}");
        assert_eq!(r.matches("[redacted]").count(), 2);
    }

    #[test]
    fn redaction_catches_parts_a_receiver_may_echo() {
        let url = "https://discord.com/api/webhooks/1234/AbCdEfGhIjKl?thread=Zz9Yy8Xx7W";
        let r = redact(
            "401: Invalid Webhook Token for /api/webhooks/1234/AbCdEfGhIjKl (thread Zz9Yy8Xx7W)",
            &[url],
        );
        assert!(!r.contains("AbCdEfGhIjKl"), "{r}");
        assert!(!r.contains("Zz9Yy8Xx7W"), "{r}");
        let r = redact("Unauthorized: key s3cr3tKeyPart", &["123456:s3cr3tKeyPart"]);
        assert!(!r.contains("s3cr3tKeyPart"), "{r}");
        // Short, ordinary words of a URL are left alone so messages stay readable.
        let r = redact("HTTP 404 on /api", &["https://h.example/api/AbCdEfGhIjKl"]);
        assert_eq!(r, "HTTP 404 on /api");
    }

    #[test]
    fn secrets_never_debug_print() {
        let s = Secret::new("hunter2-token".into());
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
    }

    #[test]
    fn signature_is_stable() {
        let a = signature("key", 1_700_000_000, b"{}").unwrap();
        assert!(a.starts_with("t=1700000000,v1="));
        assert_eq!(a.len(), "t=1700000000,v1=".len() + 64);
        assert_eq!(a, signature("key", 1_700_000_000, b"{}").unwrap());
        assert_ne!(a, signature("other", 1_700_000_000, b"{}").unwrap());
    }

    #[test]
    fn status_classification() {
        let h = reqwest::header::HeaderMap::new();
        let now = chrono::Utc::now();
        assert!(status_error(reqwest::StatusCode::BAD_REQUEST, &h, "", now).permanent);
        assert!(status_error(reqwest::StatusCode::NOT_FOUND, &h, "", now).permanent);
        assert!(!status_error(reqwest::StatusCode::REQUEST_TIMEOUT, &h, "", now).permanent);
        assert!(!status_error(reqwest::StatusCode::TOO_MANY_REQUESTS, &h, "", now).permanent);
        assert!(!status_error(reqwest::StatusCode::BAD_GATEWAY, &h, "", now).permanent);
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(reqwest::header::RETRY_AFTER, "120".parse().unwrap());
        let e = status_error(reqwest::StatusCode::TOO_MANY_REQUESTS, &h, "slow down", now);
        assert_eq!(e.retry_after, Some(Duration::from_secs(120)));
        assert_eq!(e.message, "HTTP 429: slow down");
        let date = (now + chrono::TimeDelta::seconds(60)).to_rfc2822();
        h.insert(reqwest::header::RETRY_AFTER, date.parse().unwrap());
        let d = status_error(reqwest::StatusCode::SERVICE_UNAVAILABLE, &h, "", now)
            .retry_after
            .unwrap();
        assert!(
            d >= Duration::from_secs(58) && d <= Duration::from_secs(60),
            "{d:?}"
        );
    }
}
