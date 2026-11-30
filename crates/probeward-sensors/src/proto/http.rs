use crate::error::ProtoError;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpMethod {
    Get,
    Head,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HttpRequest {
    pub url: String,
    pub method: HttpMethod,
    /// Connect here instead of resolving the URL's host. The URL still supplies the `Host`
    /// header and the TLS server name.
    pub connect_addr: Option<SocketAddr>,
    pub verify_tls: bool,
    /// See [`crate::proto::web::WebRequest::tls_fingerprint`].
    pub tls_fingerprint: Option<String>,
    pub timeout: Duration,
    /// Read the whole body and report its size. Otherwise the body is not read.
    pub count_body: bool,
    /// Keep the certificates an HTTPS server presents, in [`HttpResponse::peer_certificates`].
    pub read_certificates: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body_bytes: Option<u64>,
    /// Time from sending the request to the end of the response (headers only when the
    /// body was not read).
    pub elapsed: Duration,
    /// The certificates the server presented on this connection, leaf first, DER encoded.
    /// Empty unless [`HttpRequest::read_certificates`] was set and the URL is HTTPS.
    pub peer_certificates: Vec<Vec<u8>>,
}

#[async_trait]
pub trait HttpClient: Send + Sync {
    /// One request. Redirects are never followed here; the sensor decides.
    async fn request(&self, req: &HttpRequest) -> Result<HttpResponse, ProtoError>;
}

pub struct SystemHttp;

const MAX_COUNTED_BODY: u64 = 64 * 1024 * 1024;

pub(crate) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(inner) = cur {
        let part = inner.to_string();
        if !s.contains(&part) {
            s.push_str(": ");
            s.push_str(&part);
        }
        cur = inner.source();
    }
    s
}

/// Checks that a request pinned to `addr` can only connect there, and returns the name to
/// point at it when the URL's host is a name.
///
/// The pin overrides name resolution only: the client connects straight to a host that is an IP
/// address, so a URL host that is another address would bypass it. A credential must reach the
/// stored address, which is what the reach rules check, and nowhere else.
pub(crate) fn pinned_name(
    url: &reqwest::Url,
    addr: SocketAddr,
) -> Result<Option<&str>, ProtoError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProtoError::config(
            "the URL carries a user name, which a request aimed at a device must not have",
        ));
    }
    if url.port_or_known_default() != Some(addr.port()) {
        return Err(ProtoError::config(format!(
            "the URL's port does not match port {} of the device's address",
            addr.port()
        )));
    }
    let same = |ip: std::net::IpAddr| ip.to_canonical() == addr.ip().to_canonical();
    match url.host() {
        Some(url::Host::Domain(name)) => Ok(Some(name)),
        Some(url::Host::Ipv4(ip)) if same(ip.into()) => Ok(None),
        Some(url::Host::Ipv6(ip)) if same(ip.into()) => Ok(None),
        Some(_) => Err(ProtoError::config(format!(
            "the URL names an IP address other than the device's address {}: addresses belong \
             in the address field, not the host name",
            addr.ip()
        ))),
        None => Err(ProtoError::config("the URL has no host")),
    }
}

#[async_trait]
impl HttpClient for SystemHttp {
    async fn request(&self, req: &HttpRequest) -> Result<HttpResponse, ProtoError> {
        // reqwest's rustls backend needs a process-wide crypto provider. Another caller may
        // have installed one already, which is fine.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let url = reqwest::Url::parse(&req.url)
            .map_err(|e| ProtoError::config(format!("invalid URL {:?}: {e}", req.url)))?;
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(req.timeout)
            .connect_timeout(req.timeout)
            .user_agent("Probeward")
            .danger_accept_invalid_certs(!req.verify_tls);
        let (mut builder, certificates) = with_tls(
            builder,
            &url,
            req.verify_tls,
            req.tls_fingerprint.as_deref(),
            req.read_certificates,
        )?;
        if let Some(addr) = req.connect_addr
            && let Some(name) = pinned_name(&url, addr)?
        {
            builder = builder.resolve(name, addr);
        }
        let client = builder
            .build()
            .map_err(|e| ProtoError::internal(format!("HTTP client setup: {}", error_chain(&e))))?;
        let method = match req.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Head => reqwest::Method::HEAD,
        };

        let started = Instant::now();
        let mut resp = match client.request(method, url).send().await {
            Ok(r) => r,
            Err(e) => {
                return Err(explain_error(
                    &e,
                    req.timeout,
                    &req.url,
                    req.connect_addr,
                    req.tls_fingerprint.is_some(),
                )
                .await);
            }
        };
        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut body_bytes = None;
        if req.count_body {
            if req.method == HttpMethod::Head {
                body_bytes = resp.content_length();
            } else {
                let mut total = 0u64;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            total += chunk.len() as u64;
                            if total > MAX_COUNTED_BODY {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => return Err(map_error(&e, req.timeout)),
                    }
                }
                body_bytes = Some(total);
            }
        }
        Ok(HttpResponse {
            status,
            location,
            body_bytes,
            elapsed: started.elapsed(),
            peer_certificates: certificates.map(|c| c.take()).unwrap_or_default(),
        })
    }
}

/// Put the certificate rules on a client: the pin when there is one, else `verify_tls` as the
/// builder already has it. When the certificates are wanted and the URL is HTTPS, the TLS
/// configuration is one that keeps them, and the slot they land in is returned.
pub(crate) fn with_tls(
    builder: reqwest::ClientBuilder,
    url: &reqwest::Url,
    verify_tls: bool,
    pin: Option<&str>,
    read_certificates: bool,
) -> Result<(reqwest::ClientBuilder, Option<super::tls::ChainSlot>), ProtoError> {
    if read_certificates && url.scheme() == "https" {
        let slot = super::tls::ChainSlot::default();
        let config = super::tls::capturing_config(verify_tls, pin, slot.clone())
            .map_err(ProtoError::internal)?;
        return Ok((builder.use_preconfigured_tls(config), Some(slot)));
    }
    match pin {
        Some(pin) => {
            let config = super::pin::pinned_config(pin).map_err(ProtoError::internal)?;
            Ok((builder.use_preconfigured_tls(config), None))
        }
        None => Ok((builder, None)),
    }
}

/// [`map_error`], and for a certificate that was refused, the fingerprint of the one the server
/// presented, so that it can be compared and pinned.
pub(crate) async fn explain_error(
    e: &reqwest::Error,
    timeout: Duration,
    url: &str,
    connect_addr: Option<std::net::SocketAddr>,
    pinned: bool,
) -> ProtoError {
    let mut err = map_error(e, timeout);
    if !pinned
        && err.kind == probeward_model::FailureKind::Protocol
        && (err.message.contains("is not trusted")
            || err.message.contains("is not valid for the address"))
    {
        err.message =
            super::pin::with_presented_fingerprint(err.message, url, connect_addr, timeout).await;
    }
    err
}

pub(crate) fn map_error(e: &reqwest::Error, timeout: Duration) -> ProtoError {
    if e.is_timeout() {
        return ProtoError::timeout(format!(
            "no complete HTTP response within {} ms",
            timeout.as_millis()
        ));
    }
    let text = error_chain(e);
    if let Some(at) = text.find(super::pin::MISMATCH_MARK) {
        let rest = &text[at + super::pin::MISMATCH_MARK.len()..];
        return ProtoError::protocol(format!(
            "TLS error: {rest}. If the certificate was renewed, compare the fingerprint with the \
             new one and update tls_fingerprint"
        ));
    }
    let lower = text.to_ascii_lowercase();
    if let Some(reason) = tls_reason(&lower) {
        return ProtoError::protocol(format!("TLS error: {reason}"));
    }
    if lower.contains("certificate") || lower.contains("tls") || lower.contains("handshake") {
        return ProtoError::protocol(format!("TLS error: {text}"));
    }
    if e.is_connect() {
        return ProtoError::unreachable(format!("cannot connect: {}", root_cause(e)));
    }
    ProtoError::protocol(format!("HTTP error: {text}"))
}

/// The usual TLS failures in words that say what to do, matched on the lower-cased error text.
/// Anything else keeps the library's own wording.
pub(crate) fn tls_reason(lower: &str) -> Option<&'static str> {
    if lower.contains("unknownissuer")
        || lower.contains("unknown issuer")
        || lower.contains("self signed")
    {
        Some(
            "the certificate is not trusted (self-signed, or issued by an authority this host \
             does not know); install its authority on the probe host, or turn off verify_tls",
        )
    } else if lower.contains("notvalidforname") || lower.contains("not valid for name") {
        Some(
            "the certificate is not valid for the address or host name used; use the name the \
             certificate carries as the device's host name, or turn off verify_tls",
        )
    } else if lower.contains("certificate") && lower.contains("expired") {
        Some("the server's certificate has expired")
    } else if lower.contains("received fatal alert")
        && (lower.contains("unknownca")
            || lower.contains("badcertificate")
            || lower.contains("certificaterequired")
            || lower.contains("certificateunknown")
            || lower.contains("accessdenied"))
    {
        // The server's own alert, after the handshake: it asks the client for a certificate and
        // either got none or does not trust the one it got.
        Some(
            "the server did not accept the client certificate: it asks for one that an authority              it trusts has issued, and this sensor presented none, or one from another authority",
        )
    } else if lower.contains("invalidcontenttype") || lower.contains("corrupt message") {
        Some("the port does not speak TLS (the server answered something else)")
    } else {
        None
    }
}

/// The innermost cause of a connection error, without the request URL the outer layers repeat
/// and without the operating system's error number: `connection refused`, not
/// `error sending request for url (...): client error (Connect): ... (os error 111)`.
fn root_cause(e: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = e;
    while let Some(next) = cause.source() {
        cause = next;
    }
    let text = cause.to_string();
    let text = match text.rfind(" (os error ") {
        Some(i) if text.ends_with(')') => &text[..i],
        _ => text.as_str(),
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => "no further detail".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::tls_reason;

    // The wordings are what rustls produced against a real self-signed Proxmox host and
    // against a plain SSH port.
    #[test]
    fn tls_failures_are_explained_in_words() {
        let untrusted = tls_reason(
            "error sending request for url (https://192.0.2.10:8006/): client error (connect): \
             invalid peer certificate: unknownissuer",
        )
        .expect("untrusted");
        assert!(untrusted.contains("not trusted") && untrusted.contains("verify_tls"));
        assert!(
            tls_reason("invalid peer certificate: notvalidforname")
                .expect("name")
                .contains("host name")
        );
        assert!(
            tls_reason("invalid peer certificate: expired")
                .expect("expired")
                .contains("expired")
        );
        assert!(
            tls_reason("received corrupt message of type invalidcontenttype")
                .expect("plain")
                .contains("does not speak TLS")
        );
        // What a Docker daemon that requires client certificates answered a client without one,
        // and one with a certificate from another authority.
        for alert in ["certificaterequired", "unknownca", "badcertificate"] {
            let text = format!(
                "error sending request for url (https://192.0.2.10:2376/): client error \
                 (SendRequest): connection error: received fatal alert: {alert}"
            );
            assert!(
                tls_reason(&text)
                    .expect(alert)
                    .contains("did not accept the client certificate"),
                "{alert}"
            );
        }
        assert!(tls_reason("connection refused").is_none());
    }
}
