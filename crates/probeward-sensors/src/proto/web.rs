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
        let (mut builder, certificates) = super::http::with_tls(
            builder,
            &url,
            req.verify_tls,
            req.tls_fingerprint.as_deref(),
            req.read_certificates,
        )?;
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
