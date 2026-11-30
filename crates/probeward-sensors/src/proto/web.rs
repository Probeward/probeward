//! HTTP requests that carry headers and return a bounded body: the client behind the content
//! check, the Prometheus scrape, the JSON sensors, Redfish and Proxmox.
//!
//! [`crate::proto::http::HttpClient`] stays as it is for the status sensor. This one is for
//! sensors that read what the server says.

use crate::error::ProtoError;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WebMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

/// A request body of any kind, with the `Content-Type` it is sent under.
#[derive(Clone, PartialEq, Eq)]
pub struct WebBody {
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WebRequest {
    pub url: String,
    pub method: WebMethod,
    /// Request headers. A value may be a secret, so `Debug` shows the names only.
    pub headers: Vec<(String, String)>,
    /// Sent as is with `POST`, with `Content-Type: application/json`.
    pub json_body: Option<String>,
    /// Sent as is with `POST`, with `Content-Type: text/xml; charset=utf-8`: a SOAP envelope.
    pub xml_body: Option<String>,
    /// Sent as is, under its own content type, with any method that carries a body: a form post
    /// or a text document. `Debug` never shows it, as it may hold a password.
    pub body: Option<WebBody>,
    /// Connect here instead of resolving the URL's host.
    pub connect_addr: Option<SocketAddr>,
    pub verify_tls: bool,
    /// SHA-256 of the one certificate to accept, as 64 lower-case hexadecimal digits (see
    /// [`crate::proto::pin::normalise_fingerprint`]). When set, the chain, the dates and the name
    /// are not checked and `verify_tls` is not consulted.
    pub tls_fingerprint: Option<String>,
    pub timeout: Duration,
    /// Keep at most this many body bytes. The rest is read and counted, and `truncated` says
    /// there was more.
    pub max_body: usize,
    /// Keep the certificates an HTTPS server presents, in [`WebResponse::peer_certificates`].
    pub read_certificates: bool,
    /// The certificate to present when the server asks the client for one (mutual TLS).
    pub client_identity: Option<ClientIdentity>,
    /// Trust anchors for the server's certificate, DER encoded, used instead of the system
    /// store when `verify_tls` is on and there is no pin.
    pub extra_roots: Vec<Vec<u8>>,
}

/// A client certificate chain and its private key, DER encoded. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub chain: Vec<Vec<u8>>,
    pub key: Vec<u8>,
    pub key_format: KeyFormat,
}

/// Which PEM section a private key came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyFormat {
    /// `PRIVATE KEY`.
    Pkcs8,
    /// `RSA PRIVATE KEY`.
    Pkcs1,
    /// `EC PRIVATE KEY`.
    Sec1,
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientIdentity(<redacted>)")
    }
}

impl ClientIdentity {
    /// Read a certificate chain and an unencrypted private key from PEM text. The messages do
    /// not repeat any of the text.
    pub fn from_pem(certificate: &str, private_key: &str) -> Result<Self, String> {
        let chain = certificates_from_pem(certificate);
        if chain.is_empty() {
            return Err("the client certificate holds no PEM certificate".into());
        }
        let keys = pem_blocks(
            private_key,
            &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
        );
        let Some((label, key)) = keys.into_iter().next() else {
            return Err(
                "the private key holds no unencrypted PEM key (PKCS #8, PKCS #1 or SEC1)".into(),
            );
        };
        let key_format = match label.as_str() {
            "RSA PRIVATE KEY" => KeyFormat::Pkcs1,
            "EC PRIVATE KEY" => KeyFormat::Sec1,
            _ => KeyFormat::Pkcs8,
        };
        Ok(Self {
            chain,
            key,
            key_format,
        })
    }

    pub(crate) fn rustls_parts(
        &self,
    ) -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use rustls::pki_types::{
            CertificateDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
        };
        let chain = self
            .chain
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect();
        let key = match self.key_format {
            KeyFormat::Pkcs8 => PrivatePkcs8KeyDer::from(self.key.clone()).into(),
            KeyFormat::Pkcs1 => PrivatePkcs1KeyDer::from(self.key.clone()).into(),
            KeyFormat::Sec1 => PrivateSec1KeyDer::from(self.key.clone()).into(),
        };
        (chain, key)
    }
}

/// The DER of every certificate in PEM text.
pub fn certificates_from_pem(text: &str) -> Vec<Vec<u8>> {
    pem_blocks(text, &["CERTIFICATE"])
        .into_iter()
        .map(|(_, der)| der)
        .collect()
}

/// The blocks of PEM text whose label is one of `labels`, as `(label, DER)`. Text outside the
/// blocks, and blocks that are not base64, are skipped.
fn pem_blocks(text: &str, labels: &[&str]) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines().map(str::trim) {
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            current = Some((label.to_owned(), String::new()));
        } else if line.starts_with("-----END ") {
            if let Some((label, body)) = current.take()
                && labels.contains(&label.as_str())
                && let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&body)
            {
                out.push((label, der));
            }
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
        }
    }
    out
}

impl WebRequest {
    pub fn get(url: impl Into<String>, timeout: Duration, max_body: usize) -> Self {
        Self {
            url: url.into(),
            method: WebMethod::Get,
            headers: Vec::new(),
            json_body: None,
            xml_body: None,
            body: None,
            connect_addr: None,
            verify_tls: true,
            tls_fingerprint: None,
            timeout,
            max_body,
            read_certificates: false,
            client_identity: None,
            extra_roots: Vec::new(),
        }
    }
}

impl std::fmt::Debug for WebRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebRequest")
            .field("url", &self.url)
            .field("method", &self.method)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("connect_addr", &self.connect_addr)
            .field("verify_tls", &self.verify_tls)
            .field("pinned", &self.tls_fingerprint.is_some())
            .field("read_certificates", &self.read_certificates)
            .field("client_identity", &self.client_identity.is_some())
            .field("extra_roots", &self.extra_roots.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WebResponse {
    pub status: u16,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Bytes the server sent, including any beyond `max_body`.
    pub body_len: u64,
    pub truncated: bool,
    /// From sending the request to the end of the body.
    pub elapsed: Duration,
    /// The certificates the server presented on this connection, leaf first, DER encoded.
    /// Empty unless [`WebRequest::read_certificates`] was set and the URL is HTTPS.
    pub peer_certificates: Vec<Vec<u8>>,
}

impl WebResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[async_trait]
pub trait WebClient: Send + Sync {
    /// One request. Redirects are never followed here.
    async fn request(&self, req: &WebRequest) -> Result<WebResponse, ProtoError>;
}

pub struct SystemWeb;

/// Past this many bytes the body is no longer read at all.
const HARD_BODY_LIMIT: u64 = 64 * 1024 * 1024;

#[async_trait]
impl WebClient for SystemWeb {
    async fn request(&self, req: &WebRequest) -> Result<WebResponse, ProtoError> {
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
        let (mut builder, certificates) = if url.scheme() == "https"
            && (req.client_identity.is_some() || !req.extra_roots.is_empty())
        {
            // The same certificate rules as without them, plus the client's certificate and the
            // authority to trust, which the plain helper has no way to carry.
            let slot = super::tls::ChainSlot::default();
            let config = super::tls::capturing_config_with(
                req.verify_tls,
                req.tls_fingerprint.as_deref(),
                slot.clone(),
                &req.extra_roots,
                None,
                vec![b"http/1.1".to_vec()],
                req.client_identity.as_ref(),
            )
            .map_err(ProtoError::config)?;
            (builder.use_preconfigured_tls(config), Some(slot))
        } else {
            super::http::with_tls(
                builder,
                &url,
                req.verify_tls,
                req.tls_fingerprint.as_deref(),
                req.read_certificates,
            )?
        };
        if let Some(addr) = req.connect_addr
            && let Some(name) = super::http::pinned_name(&url, addr)?
        {
            builder = builder.resolve(name, addr);
        }
        let client = builder
            .build()
            .map_err(|e| ProtoError::internal(format!("HTTP client setup: {e}")))?;
        let method = match req.method {
            WebMethod::Get => reqwest::Method::GET,
            WebMethod::Head => reqwest::Method::HEAD,
            WebMethod::Post => reqwest::Method::POST,
            WebMethod::Put => reqwest::Method::PUT,
            WebMethod::Patch => reqwest::Method::PATCH,
            WebMethod::Delete => reqwest::Method::DELETE,
        };
        let mut builder = client.request(method, url);
        for (name, value) in &req.headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| ProtoError::config(format!("{name:?} is not a valid header name")))?;
            let mut value = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                ProtoError::config(format!("the value for header {name} is not valid"))
            })?;
            value.set_sensitive(true);
            builder = builder.header(name, value);
        }
        if let Some(body) = &req.json_body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone());
        }
        if let Some(body) = &req.xml_body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "text/xml; charset=utf-8")
                .body(body.clone());
        }
        if let Some(body) = &req.body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, body.content_type.as_str())
                .body(body.data.clone());
        }
        let started = Instant::now();
        let mut resp = match builder.send().await {
            Ok(r) => r,
            Err(e) => {
                return Err(super::http::explain_error(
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
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_ascii_lowercase(), v.to_owned()))
            })
            .collect();
        let mut body = Vec::new();
        let mut body_len = 0u64;
        let mut truncated = false;
        if req.method != WebMethod::Head {
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        body_len += chunk.len() as u64;
                        let room = req.max_body.saturating_sub(body.len());
                        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                        if chunk.len() > room {
                            truncated = true;
                        }
                        if body_len > HARD_BODY_LIMIT {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => return Err(super::http::map_error(&e, req.timeout)),
                }
            }
        }
        Ok(WebResponse {
            status,
            headers,
            body,
            body_len,
            truncated,
            elapsed: started.elapsed(),
            peer_certificates: certificates.map(|c| c.take()).unwrap_or_default(),
        })
    }
}
