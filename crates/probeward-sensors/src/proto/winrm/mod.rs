//! WinRM (WS-Management) from Linux: read-only WQL enumeration over HTTP 5985 or HTTPS 5986.
//!
//! Authentication is NTLMv2 or Kerberos through HTTP `Negotiate`, or Basic over HTTPS when it
//! is chosen explicitly. Over plain HTTP every message is sealed with the session key of the
//! authenticated connection, because Windows refuses unencrypted payloads by default. The
//! method the credential names is the method used: a Kerberos failure is reported as one and
//! never retried with NTLM.
//!
//! The client can only enumerate. It builds no shell, command or method-invocation messages,
//! so a monitoring account cannot be used through Probeward to change anything.

mod framing;
pub(crate) mod http;
pub(crate) mod kerberos;
pub(crate) mod ntlm;
mod pool;
pub(crate) mod soap;

use crate::error::ProtoError;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use probeward_model::{Credential, WindowsAuth};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_HTTP_PORT: u16 = 5985;
pub const DEFAULT_HTTPS_PORT: u16 = 5986;
pub const DEFAULT_NAMESPACE: &str = "root/cimv2";

/// No single HTTP response may be larger than this.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// No query may return more objects than this; a query that would is narrowed by the sensor.
pub const MAX_OBJECTS: usize = 5000;
const PAGE_SIZE: usize = 200;

/// Process-wide counts of what the WinRM client put on the wire, so the cost of polling can
/// be measured rather than guessed.
pub(crate) mod wire {
    use std::sync::atomic::{AtomicU64, Ordering};
    pub(crate) static TCP_CONNECTS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static HTTP_REQUESTS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static LOGINS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static KDC_REQUESTS: AtomicU64 = AtomicU64::new(0);
    pub(crate) fn count(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// A snapshot of [`wire`]'s counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireCounts {
    pub tcp_connects: u64,
    pub http_requests: u64,
    pub logins: u64,
    pub kdc_requests: u64,
}

pub fn wire_counts() -> WireCounts {
    use std::sync::atomic::Ordering::Relaxed;
    WireCounts {
        tcp_connects: wire::TCP_CONNECTS.load(Relaxed),
        http_requests: wire::HTTP_REQUESTS.load(Relaxed),
        logins: wire::LOGINS.load(Relaxed),
        kdc_requests: wire::KDC_REQUESTS.load(Relaxed),
    }
}

impl std::ops::Sub for WireCounts {
    type Output = WireCounts;
    fn sub(self, o: WireCounts) -> WireCounts {
        WireCounts {
            tcp_connects: self.tcp_connects.saturating_sub(o.tcp_connects),
            http_requests: self.http_requests.saturating_sub(o.http_requests),
            logins: self.logins.saturating_sub(o.logins),
            kdc_requests: self.kdc_requests.saturating_sub(o.kdc_requests),
        }
    }
}

/// Where and how to connect.
#[derive(Clone, Debug)]
pub struct WinrmTarget {
    pub addr: SocketAddr,
    /// The target's DNS name. Used for the `Host` header, the TLS server name and the
    /// Kerberos service name `HTTP/<host>`. Without it the address is used, which Kerberos
    /// cannot work with.
    pub host: Option<String>,
    pub https: bool,
    /// Accept an untrusted HTTPS certificate. Also switched on by the credential's own flag.
    pub accept_self_signed: bool,
    /// A `Credential::Windows`.
    pub credential: Credential,
    /// Budget for the whole exchange: connect, authenticate and every query.
    pub timeout: Duration,
}

/// One WQL query against one namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WqlQuery {
    /// `root/cimv2` unless another is needed.
    pub namespace: String,
    pub wql: String,
    /// Stop after this many objects and release the enumeration. The rest is never read.
    /// Useful where WMI returns the newest first, as the event log does.
    pub limit: Option<usize>,
}

impl WqlQuery {
    pub fn cimv2(wql: impl Into<String>) -> Self {
        Self {
            namespace: DEFAULT_NAMESPACE.to_owned(),
            wql: wql.into(),
            limit: None,
        }
    }
    pub fn limit(mut self, n: usize) -> Self {
        self.limit = Some(n);
        self
    }
}

/// A property value as WS-Man delivers it: text, a repeated element, or `xsi:nil`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WmiValue {
    Null,
    Text(String),
    Array(Vec<String>),
}

/// One WMI instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WmiObject {
    /// The element name, which is the class name for `SELECT *` and the class or a
    /// synthetic name for a projection.
    pub class: String,
    pub props: BTreeMap<String, WmiValue>,
}

impl WmiObject {
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.props.get(name)? {
            WmiValue::Text(t) => Some(t.as_str()),
            WmiValue::Array(a) => a.first().map(String::as_str),
            WmiValue::Null => None,
        }
    }
    pub fn u64(&self, name: &str) -> Option<u64> {
        self.text(name)?.trim().parse().ok()
    }
    pub fn f64(&self, name: &str) -> Option<f64> {
        self.text(name)?
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
    }
    pub fn bool(&self, name: &str) -> Option<bool> {
        match self.text(name)?.trim() {
            "true" | "True" | "TRUE" | "1" => Some(true),
            "false" | "False" | "FALSE" | "0" => Some(false),
            _ => None,
        }
    }
}

/// The outcome of a batch: the connection and login either work, or the outer error says
/// why not; each query then succeeds or fails on its own (a missing class in one query does
/// not hide the answers to the others).
pub type QueryResults = Vec<Result<Vec<WmiObject>, ProtoError>>;

/// What an unauthenticated request to `/wsman` shows about a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinrmProbe {
    /// The authentication schemes the listener offers, as `WWW-Authenticate` names them.
    pub auth_schemes: Vec<String>,
    /// The `Server` header, when there is one.
    pub server: Option<String>,
}

#[async_trait]
pub trait WinrmClient: Send + Sync {
    /// Authenticate once and run each query in turn on the same connection.
    async fn query(
        &self,
        target: &WinrmTarget,
        queries: &[WqlQuery],
    ) -> Result<QueryResults, ProtoError>;

    /// Ask `/wsman` without credentials whether a WinRM listener is there. Sends no
    /// credential and no SOAP, so any certificate is accepted on HTTPS.
    async fn probe(
        &self,
        addr: SocketAddr,
        https: bool,
        timeout: Duration,
    ) -> Result<WinrmProbe, ProtoError>;
}

/// The real client. It keeps authenticated sessions for the next poll of the same target
/// with the same credential (see `pool.rs` for the rules).
pub struct SystemWinrm {
    pool: Option<pool::Pool>,
}

impl Default for SystemWinrm {
    fn default() -> Self {
        Self {
            pool: Some(pool::Pool::new()),
        }
    }
}

impl SystemWinrm {
    /// A client that logs in afresh for every batch of queries.
    pub fn without_reuse() -> Self {
        Self { pool: None }
    }
}

#[async_trait]
impl WinrmClient for SystemWinrm {
    async fn query(
        &self,
        target: &WinrmTarget,
        queries: &[WqlQuery],
    ) -> Result<QueryResults, ProtoError> {
        let deadline = Instant::now() + target.timeout;
        let work = async {
            match &self.pool {
                Some(p) => run_pooled(p, target, queries, deadline).await,
                None => run(target, queries, deadline).await,
            }
        };
        match tokio::time::timeout(target.timeout, work).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "WinRM exchange with {} did not finish within {} ms",
                target.addr,
                target.timeout.as_millis()
            ))),
        }
    }

    async fn probe(
        &self,
        addr: SocketAddr,
        https: bool,
        timeout: Duration,
    ) -> Result<WinrmProbe, ProtoError> {
        match tokio::time::timeout(timeout, probe(addr, https)).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "{addr} did not answer a WinRM request within {} ms",
                timeout.as_millis()
            ))),
        }
    }
}

async fn probe(addr: SocketAddr, https: bool) -> Result<WinrmProbe, ProtoError> {
    let host = addr.ip().to_string();
    let host_header = match addr {
        SocketAddr::V6(_) => format!("[{host}]:{}", addr.port()),
        SocketAddr::V4(_) => format!("{host}:{}", addr.port()),
    };
    let tls = if https {
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|_| ProtoError::internal("an IP address is always a valid server name"))?;
        Some((tls_config(true)?, name))
    } else {
        None
    };
    let mut conn = http::connect(addr, host_header, tls, 64 * 1024).await?;
    let r = conn
        .post(
            "/wsman",
            &[(
                "Content-Type",
                "application/soap+xml;charset=UTF-8".to_owned(),
            )],
            b"",
        )
        .await?;
    let (_, schemes) = negotiate_token(&r);
    let known = ["Negotiate", "Kerberos", "Basic", "CredSSP"];
    if r.status == 401
        && schemes
            .iter()
            .any(|s| known.iter().any(|k| s.eq_ignore_ascii_case(k)))
    {
        return Ok(WinrmProbe {
            auth_schemes: schemes,
            server: r.header("Server").map(str::to_owned),
        });
    }
    Err(ProtoError::protocol(format!(
        "{addr} answered HTTP {} to /wsman without asking for WinRM authentication: not a WinRM listener",
        r.status
    )))
}

/// The authentication method actually used, worked out from the credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Ntlm {
        user: String,
        domain: String,
    },
    Kerberos {
        user: String,
        realm: String,
        kdc: String,
    },
    Basic {
        user: String,
    },
}

impl Method {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Method::Ntlm { .. } => "NTLM",
            Method::Kerberos { .. } => "Kerberos",
            Method::Basic { .. } => "Basic",
        }
    }
}

/// Decide the method from the credential. Pure, so the rules are tested directly.
pub(crate) fn method_for(credential: &Credential, https: bool) -> Result<Method, ProtoError> {
    let Credential::Windows {
        username,
        domain,
        realm,
        kdc,
        auth,
        ..
    } = credential
    else {
        return Err(ProtoError::config(format!(
            "a {} credential cannot be used for WinRM",
            credential.kind()
        )));
    };
    // Before the user name check: such a credential has none, and that is not the problem.
    if *auth == WindowsAuth::ServiceAccount {
        return Err(ProtoError::config(SERVICE_ACCOUNT_OVER_WINRM));
    }
    let username = username.trim();
    if username.is_empty() {
        return Err(ProtoError::config(
            "the Windows credential has no user name",
        ));
    }
    let nonempty = |s: &Option<String>| {
        s.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let (user_part, domain_from_user) = match username.split_once('\\') {
        Some((d, u)) => (u.to_owned(), Some(d.to_owned())),
        None => (username.to_owned(), None),
    };
    let realm = nonempty(realm);
    let kerberos = |realm: String| -> Result<Method, ProtoError> {
        // `user@REALM` names the realm itself; the principal is the part before it.
        let user = match user_part.split_once('@') {
            Some((u, _)) => u.to_owned(),
            None => user_part.clone(),
        };
        let realm = realm.to_uppercase();
        let kdc = nonempty(kdc).unwrap_or_else(|| realm.to_lowercase());
        Ok(Method::Kerberos { user, realm, kdc })
    };
    match auth {
        WindowsAuth::Basic => {
            if !https {
                return Err(ProtoError::config(
                    "Basic authentication sends the password in clear text and is only used \
                     over HTTPS; switch the sensor to HTTPS or choose Negotiate",
                ));
            }
            Ok(Method::Basic {
                user: username.to_owned(),
            })
        }
        WindowsAuth::Kerberos => {
            let realm = realm
                .or_else(|| user_part.split_once('@').map(|(_, r)| r.to_owned()))
                .ok_or_else(|| {
                    ProtoError::config(
                        "Kerberos needs a realm: set it on the credential (the Active Directory \
                         domain, for example CORP.EXAMPLE.COM)",
                    )
                })?;
            kerberos(realm)
        }
        WindowsAuth::Negotiate if realm.is_some() => kerberos(realm.unwrap_or_default()),
        WindowsAuth::Negotiate | WindowsAuth::Ntlm => Ok(Method::Ntlm {
            user: user_part,
            domain: domain_from_user
                .or_else(|| nonempty(domain))
                .unwrap_or_default(),
        }),
        WindowsAuth::ServiceAccount => Err(ProtoError::config(SERVICE_ACCOUNT_OVER_WINRM)),
    }
}

const SERVICE_ACCOUNT_OVER_WINRM: &str = "the Windows credential says to poll as the probe's \
    service account, which only native WMI from a Windows probe can do; choose native WMI for \
    this device or give the credential an account";

/// A sealed message: the signature and the encrypted data, framed separately.
type Sealed = (Vec<u8>, Vec<u8>);

/// Seals and unseals messages on an authenticated plain-HTTP connection.
enum Security {
    /// HTTPS carries the messages; nothing to do here.
    Transport,
    Ntlm(Box<ntlm::Session>),
    Kerberos(Box<kerberos::Session>),
}

impl Security {
    fn seal(&mut self, plain: &[u8]) -> Result<Option<Sealed>, ProtoError> {
        Ok(match self {
            Security::Transport => None,
            Security::Ntlm(s) => {
                let (sig, data) = s.seal(plain);
                Some((sig.to_vec(), data))
            }
            Security::Kerberos(s) => Some(s.seal(plain)?),
        })
    }
    fn unseal(&mut self, sig: &[u8], data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        match self {
            Security::Transport => Ok(data.to_vec()),
            Security::Ntlm(s) => s
                .unseal(sig, data)
                .map_err(|e| ProtoError::protocol(format!("decrypting the WinRM response: {e}"))),
            Security::Kerberos(s) => s.unseal(sig, data),
        }
    }
}

struct Session {
    conn: http::Connection,
    security: Security,
    /// `Authorization` value to send with every request (Basic only).
    basic: Option<String>,
    to: String,
    deadline: Instant,
    addr: SocketAddr,
    /// The server said it closes the connection after its last answer. The session's keys
    /// belong to this connection, so nothing more can be sent on it.
    closed: bool,
    logged_in: Instant,
}

/// Where `connect` may find and leave a Kerberos service ticket.
struct TicketCache<'a> {
    pool: &'a pool::Pool,
    target: pool::Key,
    key: pool::Key,
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], ProtoError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b)
        .map_err(|e| ProtoError::internal(format!("no random numbers available: {e}")))?;
    Ok(b)
}

fn uuid() -> Result<String, ProtoError> {
    let mut b = random_bytes::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn tls_config(accept_self_signed: bool) -> Result<Arc<rustls::ClientConfig>, ProtoError> {
    let provider = crate::proto::tls::ring_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| ProtoError::internal(format!("TLS setup: {e}")))?;
    let config = if accept_self_signed {
        builder
            .dangerous()
            .with_custom_certificate_verifier(crate::proto::tls::accept_any(provider))
            .with_no_client_auth()
    } else {
        let verifier = rustls_platform_verifier::Verifier::new(provider)
            .map_err(|e| ProtoError::internal(format!("TLS trust store: {e}")))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

/// The `tls-server-end-point` channel binding of RFC 5929: the leaf certificate hashed with
/// its signature's hash, SHA-256 for MD5 and SHA-1.
fn channel_binding(cert_der: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let oid = x509_parser::parse_x509_certificate(cert_der)
        .map(|(_, c)| c.signature_algorithm.algorithm.to_id_string())
        .unwrap_or_default();
    let hash: Vec<u8> = match oid.as_str() {
        // sha384WithRSAEncryption, ecdsa-with-SHA384
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => sha2::Sha384::digest(cert_der).to_vec(),
        // sha512WithRSAEncryption, ecdsa-with-SHA512
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => sha2::Sha512::digest(cert_der).to_vec(),
        _ => sha2::Sha256::digest(cert_der).to_vec(),
    };
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(&hash);
    data
}

pub(crate) fn filetime_now() -> u64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (unix.as_secs() + 11_644_473_600) * 10_000_000 + u64::from(unix.subsec_nanos() / 100)
}

/// The `Negotiate` token a 401 or 200 carries, if any, and the schemes offered.
fn negotiate_token(resp: &http::Response) -> (Option<Vec<u8>>, Vec<String>) {
    let mut schemes = Vec::new();
    let mut token = None;
    for v in resp.headers_named("WWW-Authenticate") {
        for part in v.split(',') {
            let part = part.trim();
            let (scheme, rest) = part.split_once(' ').unwrap_or((part, ""));
            if scheme.is_empty() {
                continue;
            }
            schemes.push(scheme.to_owned());
            if scheme.eq_ignore_ascii_case("Negotiate") && !rest.trim().is_empty() {
                token = B64.decode(rest.trim()).ok();
            }
        }
    }
    (token, schemes)
}

fn rejected(addr: SocketAddr, method: &Method) -> ProtoError {
    let who = match method {
        Method::Ntlm { user, domain } if domain.is_empty() => user.clone(),
        Method::Ntlm { user, domain } => format!("{domain}\\{user}"),
        Method::Kerberos { user, realm, .. } => format!("{user}@{realm}"),
        Method::Basic { user } => user.clone(),
    };
    ProtoError::auth(format!(
        "{addr} rejected the Windows credential for {who} ({}): wrong user name or password, \
         a locked or disabled account, or an account that may not use WinRM",
        method.label()
    ))
}

async fn connect(target: &WinrmTarget, deadline: Instant) -> Result<Session, ProtoError> {
    connect_with(target, deadline, None).await
}

async fn connect_with(
    target: &WinrmTarget,
    deadline: Instant,
    tickets: Option<TicketCache<'_>>,
) -> Result<Session, ProtoError> {
    wire::count(&wire::LOGINS);
    let host = target
        .host
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| target.addr.ip().to_string());
    let scheme = if target.https { "https" } else { "http" };
    let host_header = match target.addr {
        SocketAddr::V6(_) if target.host.is_none() => format!("[{host}]:{}", target.addr.port()),
        _ => format!("{host}:{}", target.addr.port()),
    };
    let to = format!("{scheme}://{host_header}/wsman");
    let method = method_for(&target.credential, target.https)?;
    let accept_self_signed = target.accept_self_signed
        || matches!(
            target.credential,
            Credential::Windows {
                tls_accept_self_signed: true,
                ..
            }
        );
    let tls = if target.https {
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| ProtoError::config(format!("invalid TLS server name {host:?}")))?;
        Some((tls_config(accept_self_signed)?, name))
    } else {
        None
    };
    // A firewall that drops the connection is the commonest reason a WinRM port is silent;
    // say that rather than leaving the poll to run into its overall deadline.
    let connect_budget = deadline
        .saturating_duration_since(Instant::now())
        .mul_f64(0.9);
    let mut conn = tokio::time::timeout(
        connect_budget,
        http::connect(target.addr, host_header, tls, MAX_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| {
        ProtoError::timeout(format!(
            "no answer from {} within {} ms: the port is filtered by a firewall, or the host \
             is down",
            target.addr,
            connect_budget.as_millis()
        ))
    })??;
    let password = match &target.credential {
        Credential::Windows { password, .. } => password.as_str(),
        _ => "",
    };
    let soap = (
        "Content-Type",
        "application/soap+xml;charset=UTF-8".to_owned(),
    );

    let security = match &method {
        Method::Basic { user } => {
            let value = format!("Basic {}", B64.encode(format!("{user}:{password}")));
            return Ok(Session {
                conn,
                security: Security::Transport,
                basic: Some(value),
                to,
                deadline,
                addr: target.addr,
                closed: false,
                logged_in: Instant::now(),
            });
        }
        Method::Ntlm { user, domain } => {
            let negotiate = ntlm::negotiate_message();
            let r = conn
                .post(
                    "/wsman",
                    &[
                        (
                            "Authorization",
                            format!("Negotiate {}", B64.encode(&negotiate)),
                        ),
                        soap.clone(),
                    ],
                    b"",
                )
                .await?;
            let (token, schemes) = negotiate_token(&r);
            let challenge_bytes = match (r.status, token) {
                (401, Some(t)) => t,
                (401, None) if !schemes.iter().any(|s| s.eq_ignore_ascii_case("Negotiate")) => {
                    return Err(ProtoError::auth(format!(
                        "{} does not offer Negotiate authentication on WinRM (it offers: {})",
                        target.addr,
                        if schemes.is_empty() {
                            "nothing".to_owned()
                        } else {
                            schemes.join(", ")
                        }
                    )));
                }
                (401, None) => {
                    return Err(ProtoError::auth(format!(
                        "{} refused to start NTLM authentication; NTLM may be disabled on the \
                         target or in the domain (use Kerberos)",
                        target.addr
                    )));
                }
                (status, _) => return Err(unexpected_status(target.addr, status)),
            };
            let challenge = ntlm::Challenge::parse(&challenge_bytes)
                .map_err(|e| ProtoError::protocol(format!("NTLM: {e}")))?;
            let channel_bindings = conn
                .peer_certificate
                .as_deref()
                .map(|c| ntlm::channel_bindings_md5(&channel_binding(c)))
                .unwrap_or([0; 16]);
            let inputs = ntlm::AuthInputs {
                client_challenge: random_bytes()?,
                exported_session_key: random_bytes()?,
                filetime_now: filetime_now(),
                target_spn: Some(format!("HTTP/{host}")),
                channel_bindings,
            };
            let auth = ntlm::authenticate(
                &negotiate,
                &challenge_bytes,
                &challenge,
                user,
                domain,
                password,
                &inputs,
            )
            .map_err(|e| ProtoError::protocol(format!("NTLM: {e}")))?;
            let r = conn
                .post(
                    "/wsman",
                    &[
                        (
                            "Authorization",
                            format!("Negotiate {}", B64.encode(&auth.message)),
                        ),
                        soap.clone(),
                    ],
                    b"",
                )
                .await?;
            match r.status {
                200 => {}
                401 => return Err(rejected(target.addr, &method)),
                status => return Err(unexpected_status(target.addr, status)),
            }
            if target.https {
                Security::Transport
            } else {
                Security::Ntlm(Box::new(auth.session))
            }
        }
        Method::Kerberos { user, realm, kdc } => {
            let Some(service_host) = target.host.as_deref().filter(|h| !h.trim().is_empty()) else {
                return Err(ProtoError::config(
                    "Kerberos needs the target's DNS name for its service principal \
                     (HTTP/<name>); set the device's host name, an IP address has no SPN",
                ));
            };
            let request = kerberos::Request {
                user: user.clone(),
                realm: realm.clone(),
                password: password.to_owned(),
                kdc: kdc.clone(),
                service_host: service_host.to_owned(),
                now: chrono::Utc::now(),
                channel_bindings: conn
                    .peer_certificate
                    .as_deref()
                    .map(|c| ntlm::channel_bindings_md5(&channel_binding(c)))
                    .unwrap_or([0; 16]),
            };
            let cached = tickets
                .as_ref()
                .and_then(|c| c.pool.ticket(&c.key, request.now));
            let ticket = match cached {
                Some(t) => t,
                None => {
                    let t = kerberos::service_ticket(&request, deadline).await?;
                    if let Some(c) = &tickets {
                        c.pool.put_ticket(c.target, c.key, t.clone());
                    }
                    t
                }
            };
            let pending = kerberos::begin_with(&request, &ticket)?;
            let r = conn
                .post(
                    "/wsman",
                    &[
                        (
                            "Authorization",
                            format!("Negotiate {}", B64.encode(&pending.token)),
                        ),
                        soap.clone(),
                    ],
                    b"",
                )
                .await?;
            let (token, _) = negotiate_token(&r);
            match r.status {
                200 => {}
                401 => {
                    return Err(match token.as_deref().and_then(kerberos::rejection) {
                        Some(why) => ProtoError::auth(format!(
                            "{} refused the Kerberos ticket for {user}@{realm}: {why}",
                            target.addr
                        )),
                        // The KDC has already accepted the password, so the usual cause is a
                        // ticket the target cannot read or an account it does not admit.
                        None => ProtoError::auth(format!(
                            "{} refused the Kerberos ticket for {user}@{realm} to \
                             HTTP/{service_host}: the SPN may be registered on another account \
                             than the one the target runs as, or the account may not use WinRM",
                            target.addr
                        )),
                    });
                }
                status => return Err(unexpected_status(target.addr, status)),
            }
            let token = token.ok_or_else(|| {
                ProtoError::protocol(
                    "the server accepted the Kerberos ticket but sent no mutual \
                     authentication answer, so the session cannot be encrypted",
                )
            })?;
            let session = pending.finish(&token)?;
            if target.https {
                Security::Transport
            } else {
                Security::Kerberos(Box::new(session))
            }
        }
    };
    Ok(Session {
        conn,
        security,
        basic: None,
        to,
        deadline,
        addr: target.addr,
        closed: false,
        logged_in: Instant::now(),
    })
}

fn unexpected_status(addr: SocketAddr, status: u16) -> ProtoError {
    match status {
        404 => ProtoError::config(format!(
            "{addr} answered 404 on /wsman: this port is not a WinRM listener"
        )),
        _ => ProtoError::protocol(format!(
            "{addr} answered HTTP {status} during WinRM authentication"
        )),
    }
}

impl Session {
    /// The operation timeout to ask the server for: most of what is left, so the server
    /// gives up and says so before the poll deadline cuts the connection.
    fn operation_timeout(&self) -> Duration {
        let left = self.deadline.saturating_duration_since(Instant::now());
        left.mul_f64(0.8).max(Duration::from_millis(500))
    }

    async fn send(&mut self, envelope: &str) -> Result<String, ProtoError> {
        if self.closed {
            return Err(ProtoError::protocol(format!(
                "{} closed the connection of the authenticated WinRM session",
                self.addr
            )));
        }
        let mut headers: Vec<(&str, String)> = Vec::new();
        if let Some(b) = &self.basic {
            headers.push(("Authorization", b.clone()));
        }
        let body = match self.security.seal(envelope.as_bytes())? {
            Some((sig, data)) => {
                headers.push(("Content-Type", framing::CONTENT_TYPE.to_owned()));
                framing::build(envelope.len(), &sig, &data)
            }
            None => {
                headers.push((
                    "Content-Type",
                    "application/soap+xml;charset=UTF-8".to_owned(),
                ));
                envelope.as_bytes().to_vec()
            }
        };
        let resp = self.conn.post("/wsman", &headers, &body).await?;
        self.closed = resp.closes;
        let encrypted = resp
            .header("Content-Type")
            .is_some_and(|c| c.to_ascii_lowercase().starts_with("multipart/encrypted"));
        let plain = if encrypted {
            let parts = framing::parse(&resp.body)?;
            let _ = parts.length;
            self.security.unseal(parts.signature, parts.sealed)?
        } else {
            resp.body.clone()
        };
        let text = String::from_utf8_lossy(&plain).into_owned();
        match resp.status {
            200 => Ok(text),
            401 if self.basic.is_some() => Err(ProtoError::auth(format!(
                "{} rejected the Windows credential (Basic): wrong user name or password, or \
                 Basic authentication is disabled on the WinRM service",
                self.addr
            ))),
            401 => Err(ProtoError::auth(format!(
                "{} no longer accepts the authenticated WinRM session",
                self.addr
            ))),
            // The fault is returned as the envelope it came in, so the caller parses it like
            // any other answer and a recording keeps it.
            400 | 500 if soap::fault_from_body(&text).is_some() => Ok(text),
            400 | 500 => Err(soap::fault_from_body(&text).unwrap_or_else(|| {
                if !encrypted && matches!(self.security, Security::Ntlm(_) | Security::Kerberos(_))
                {
                    ProtoError::protocol(format!(
                        "{} answered HTTP {} without an encrypted body",
                        self.addr, resp.status
                    ))
                } else {
                    ProtoError::protocol(format!(
                        "{} answered HTTP {} with no WS-Man fault",
                        self.addr, resp.status
                    ))
                }
            })),
            status => Err(ProtoError::protocol(format!(
                "{} answered HTTP {status} to a WS-Man request",
                self.addr
            ))),
        }
    }

    async fn enumerate(&mut self, q: &WqlQuery) -> Result<Vec<WmiObject>, ProtoError> {
        self.enumerate_with(q, &mut |_| {}).await
    }

    async fn enumerate_with(
        &mut self,
        q: &WqlQuery,
        on_page: &mut (dyn FnMut(&str) + Send),
    ) -> Result<Vec<WmiObject>, ProtoError> {
        let envelope = soap::enumerate(
            &self.to,
            &q.namespace,
            &q.wql,
            q.limit.map_or(PAGE_SIZE, |l| l.clamp(1, PAGE_SIZE)),
            &uuid()?,
            self.operation_timeout(),
        );
        let xml = self.send(&envelope).await?;
        on_page(&xml);
        let mut page = soap::parse_page(&xml)?;
        let mut items = std::mem::take(&mut page.items);
        while let Some(context) = page.context.take() {
            if let Some(limit) = q.limit
                && items.len() >= limit
            {
                items.truncate(limit);
                let release = soap::release(
                    &self.to,
                    &q.namespace,
                    &context,
                    &uuid()?,
                    self.operation_timeout(),
                );
                // Releasing only frees the server's enumeration early; it would expire anyway.
                let _ = self.send(&release).await;
                return Ok(items);
            }
            if items.len() > MAX_OBJECTS {
                let release = soap::release(
                    &self.to,
                    &q.namespace,
                    &context,
                    &uuid()?,
                    self.operation_timeout(),
                );
                let _ = self.send(&release).await;
                return Err(ProtoError::config(format!(
                    "the WQL query returned more than {MAX_OBJECTS} objects; narrow it with a \
                     WHERE clause"
                )));
            }
            let envelope = soap::pull(
                &self.to,
                &q.namespace,
                &context,
                q.limit.map_or(PAGE_SIZE, |l| l.clamp(1, PAGE_SIZE)),
                &uuid()?,
                self.operation_timeout(),
            );
            let xml = self.send(&envelope).await?;
            on_page(&xml);
            page = soap::parse_page(&xml)?;
            items.append(&mut page.items);
        }
        if let Some(limit) = q.limit {
            items.truncate(limit);
        }
        Ok(items)
    }
}

/// Separates the pages of a recorded enumeration in a fixture file.
pub const RECORDING_PAGE_BREAK: &str = "
<!-- probeward: next page -->
";

/// Run one query and return the decrypted SOAP responses as they arrived, for recording
/// fixtures. The text still holds whatever the target put in it; scrub it before storing.
pub async fn record(target: &WinrmTarget, query: &WqlQuery) -> Result<String, ProtoError> {
    let deadline = Instant::now() + target.timeout;
    let work = async {
        let mut session = connect(target, deadline).await?;
        let mut pages: Vec<String> = Vec::new();
        session
            .enumerate_with(query, &mut |xml| pages.push(xml.to_owned()))
            .await
            .map(|_| ())
            .or_else(|e| if pages.is_empty() { Err(e) } else { Ok(()) })?;
        Ok(pages.join(RECORDING_PAGE_BREAK))
    };
    tokio::time::timeout(target.timeout, work)
        .await
        .map_err(|_| ProtoError::timeout("recording timed out"))?
}

/// The objects in a recording made by [`record`]. A recorded fault is returned as the error
/// it stands for, so failure cases replay exactly.
pub fn parse_recording(text: &str) -> Result<Vec<WmiObject>, ProtoError> {
    let mut out = Vec::new();
    for page in text.split(RECORDING_PAGE_BREAK) {
        if page.trim().is_empty() {
            continue;
        }
        out.extend(soap::parse_page(page.trim())?.items);
    }
    Ok(out)
}

async fn run(
    target: &WinrmTarget,
    queries: &[WqlQuery],
    deadline: Instant,
) -> Result<QueryResults, ProtoError> {
    let mut session = connect(target, deadline).await?;
    Ok(run_on(&mut session, queries).await)
}

/// Like [`run`], but starts from a kept session when there is one and leaves the session
/// for the next poll when it is still sound.
async fn run_pooled(
    pool: &pool::Pool,
    target: &WinrmTarget,
    queries: &[WqlQuery],
    deadline: Instant,
) -> Result<QueryResults, ProtoError> {
    let (target_key, key) = pool.keys(target);
    let login = || {
        connect_with(
            target,
            deadline,
            Some(TicketCache {
                pool,
                target: target_key,
                key,
            }),
        )
    };
    let auth_failed = |e: &ProtoError| e.kind == probeward_model::FailureKind::AuthFailed;
    let (session, out) = match pool.take(&key, Instant::now()) {
        Some(mut s) => {
            s.deadline = deadline;
            let out = run_on(&mut s, queries).await;
            // A kept connection the server has closed or no longer honours: log in again
            // once. The queries only read, so asking again is harmless.
            if out.first().is_some_and(|r| r.as_ref().is_err_and(stale)) {
                match login().await {
                    Ok(mut s) => {
                        let out = run_on(&mut s, queries).await;
                        (s, out)
                    }
                    Err(e) => {
                        if auth_failed(&e) {
                            pool.forget(&key);
                        }
                        return Err(e);
                    }
                }
            } else {
                (s, out)
            }
        }
        None => match login().await {
            Ok(mut s) => {
                let out = run_on(&mut s, queries).await;
                (s, out)
            }
            Err(e) => {
                if auth_failed(&e) {
                    pool.forget(&key);
                }
                return Err(e);
            }
        },
    };
    let errors: Vec<&ProtoError> = out.iter().filter_map(|r| r.as_ref().err()).collect();
    if errors.iter().any(|e| auth_failed(e)) {
        pool.forget(&key);
    } else if errors
        .iter()
        .all(|e| e.kind == probeward_model::FailureKind::Config)
    {
        // Only WMI's own answers (no such class, a bad query) leave the session as it was.
        pool.put(target_key, key, session, Instant::now());
    }
    Ok(out)
}

/// Whether a failure on a kept session means the session, not the query, is the problem.
fn stale(e: &ProtoError) -> bool {
    use probeward_model::FailureKind as K;
    matches!(e.kind, K::Unreachable | K::AuthFailed | K::Protocol)
}

async fn run_on(session: &mut Session, queries: &[WqlQuery]) -> QueryResults {
    let mut out = Vec::with_capacity(queries.len());
    for q in queries {
        let r = session.enumerate(q).await;
        // A fault fails only its own query; a broken connection fails the rest as well.
        let broken = match &r {
            Err(e) => {
                matches!(
                    e.kind,
                    probeward_model::FailureKind::Unreachable
                        | probeward_model::FailureKind::Timeout
                ) || e.message.contains("closed the connection")
            }
            Ok(_) => false,
        };
        out.push(r);
        if broken {
            break;
        }
    }
    if out.len() < queries.len()
        && let Some(Err(e)) = out.last().cloned()
    {
        out.resize(queries.len(), Err(e));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win(user: &str, auth: WindowsAuth, realm: Option<&str>, domain: Option<&str>) -> Credential {
        Credential::Windows {
            username: user.into(),
            password: "pw".into(),
            domain: domain.map(str::to_owned),
            realm: realm.map(str::to_owned),
            kdc: None,
            auth,
            tls_accept_self_signed: false,
        }
    }

    #[test]
    fn negotiate_uses_kerberos_with_a_realm_and_ntlm_without() {
        assert_eq!(
            method_for(
                &win(
                    "mon",
                    WindowsAuth::Negotiate,
                    Some("corp.example.com"),
                    None
                ),
                false
            )
            .unwrap(),
            Method::Kerberos {
                user: "mon".into(),
                realm: "CORP.EXAMPLE.COM".into(),
                kdc: "corp.example.com".into()
            }
        );
        assert_eq!(
            method_for(&win("CORP\\mon", WindowsAuth::Negotiate, None, None), false).unwrap(),
            Method::Ntlm {
                user: "mon".into(),
                domain: "CORP".into()
            }
        );
        assert_eq!(
            method_for(&win("mon", WindowsAuth::Ntlm, Some("R"), Some("D")), false).unwrap(),
            Method::Ntlm {
                user: "mon".into(),
                domain: "D".into()
            }
        );
    }

    #[test]
    fn kerberos_needs_a_realm_and_basic_needs_https() {
        let e = method_for(&win("mon", WindowsAuth::Kerberos, None, None), false).unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(matches!(
            method_for(&win("mon@corp.example.com", WindowsAuth::Kerberos, None, None), false),
            Ok(Method::Kerberos { ref realm, ref user, .. }) if realm == "CORP.EXAMPLE.COM" && user == "mon"
        ));
        let e = method_for(&win("mon", WindowsAuth::Basic, None, None), false).unwrap_err();
        assert!(e.message.contains("only used over HTTPS"), "{e}");
        assert!(method_for(&win("mon", WindowsAuth::Basic, None, None), true).is_ok());
        let e = method_for(&win("", WindowsAuth::ServiceAccount, None, None), true).unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(e.message.contains("native WMI"), "{e}");
        let e = method_for(&Credential::Secret { value: "x".into() }, false).unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
    }

    /// Needs the live target (see `tests/winrm_live.rs`); here because it reaches inside the
    /// session to switch encryption off after logging in.
    #[tokio::test]
    async fn live_the_server_refuses_an_unencrypted_message_after_login() {
        let (Ok(host), Ok(user), Ok(password)) = (
            std::env::var("PROBEWARD_TEST_WINRM_HOST"),
            std::env::var("PROBEWARD_TEST_WINRM_USER"),
            std::env::var("PROBEWARD_TEST_WINRM_PASSWORD"),
        ) else {
            println!("PROBEWARD_TEST_WINRM_HOST/USER/PASSWORD not set, live WinRM test not run");
            return;
        };
        let addr = host
            .parse::<SocketAddr>()
            .or_else(|_| format!("{host}:5985").parse())
            .expect("an IP address, optionally with a port");
        let target = WinrmTarget {
            addr,
            host: None,
            https: false,
            accept_self_signed: false,
            credential: Credential::Windows {
                username: user,
                password,
                domain: None,
                realm: None,
                kdc: None,
                auth: WindowsAuth::Negotiate,
                tls_accept_self_signed: false,
            },
            timeout: Duration::from_secs(20),
        };
        let q = WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem");
        let deadline = Instant::now() + target.timeout;
        let mut session = connect(&target, deadline).await.expect("login");
        assert!(matches!(session.security, Security::Ntlm(_)));
        let sealed = session.enumerate(&q).await.expect("a sealed query works");
        assert_eq!(sealed.len(), 1);
        // The same query in clear text on the same authenticated connection.
        session.security = Security::Transport;
        let refused = session.enumerate(&q).await;
        println!("unencrypted after login: {refused:?}");
        assert!(
            refused.is_err(),
            "the server answered an unencrypted request"
        );
        // And in clear text on a fresh connection with no login at all.
        let mut conn = http::connect(addr, format!("{addr}"), None, MAX_RESPONSE_BYTES)
            .await
            .expect("connect");
        let env = soap::enumerate(
            &format!("http://{addr}/wsman"),
            DEFAULT_NAMESPACE,
            &q.wql,
            10,
            &uuid().expect("uuid"),
            Duration::from_secs(5),
        );
        let r = conn
            .post(
                "/wsman",
                &[(
                    "Content-Type",
                    "application/soap+xml;charset=UTF-8".to_owned(),
                )],
                env.as_bytes(),
            )
            .await
            .expect("an answer");
        println!("unencrypted without login: HTTP {}", r.status);
        assert_eq!(r.status, 401);
    }

    #[test]
    fn reads_the_negotiate_token_and_offered_schemes() {
        let r = http::Response {
            status: 401,
            headers: vec![
                ("WWW-Authenticate".into(), "Negotiate TlRMTVNTUA==".into()),
                ("WWW-Authenticate".into(), "Basic realm=\"WSMAN\"".into()),
            ],
            body: vec![],
            closes: false,
        };
        let (t, s) = negotiate_token(&r);
        assert_eq!(t.as_deref(), Some(&b"NTLMSSP"[..]));
        assert_eq!(s, ["Negotiate", "Basic"]);
    }

    /// A WinRM HTTPS listener with a self-signed certificate for `wsman.example.test` that
    /// answers every request carrying `expected_auth` with the recorded enumeration, and
    /// anything else with 401. Returns its address and the Authorization headers it saw.
    async fn https_listener(
        expected_auth: String,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["wsman.example.test".to_owned()])
            .expect("params")
            .self_signed(&key)
            .expect("certificate");
        let config =
            rustls::ServerConfig::builder_with_provider(crate::proto::tls::ring_provider())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let answer = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/winrm/os-identity.xml"),
        )
        .expect("fixture");
        let log = seen.clone();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, log, answer, expected_auth) = (
                    acceptor.clone(),
                    log.clone(),
                    answer.clone(),
                    expected_auth.clone(),
                );
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    log.lock().expect("lock").push("<connection>".to_owned());
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        let header = |name: &str| {
                            head.lines()
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                .map(|(_, v)| v.trim().to_owned())
                        };
                        let len: usize = header("Content-Length")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        while buf.len() < end + 4 + len {
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        buf.drain(..end + 4 + len);
                        let auth = header("Authorization").unwrap_or_default();
                        log.lock().expect("lock").push(auth.clone());
                        let reply = if auth == expected_auth {
                            let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n\
                             Content-Length: {}\r\n\r\n",
                            answer.len()
                        )
                        .into_bytes();
                            r.extend_from_slice(&answer);
                            r
                        } else {
                            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"WSMAN\"\r\n\
                          Content-Length: 0\r\n\r\n"
                            .to_vec()
                        };
                        if tls.write_all(&reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, seen)
    }

    fn https_target(
        addr: SocketAddr,
        password: &str,
        on_sensor: bool,
        on_credential: bool,
    ) -> WinrmTarget {
        WinrmTarget {
            addr,
            host: Some("wsman.example.test".into()),
            https: true,
            accept_self_signed: on_sensor,
            credential: Credential::Windows {
                username: "monitor".into(),
                password: password.into(),
                domain: None,
                realm: None,
                kdc: None,
                auth: WindowsAuth::Basic,
                tls_accept_self_signed: on_credential,
            },
            timeout: Duration::from_secs(5),
        }
    }

    async fn https_run(t: WinrmTarget, q: &WqlQuery) -> Result<QueryResults, ProtoError> {
        let deadline = Instant::now() + t.timeout;
        run(&t, std::slice::from_ref(q), deadline).await
    }

    #[tokio::test]
    async fn https_verifies_the_certificate_unless_told_not_to_and_basic_works_over_it() {
        let expected = format!("Basic {}", B64.encode("monitor:lab-password"));
        let (addr, seen) = https_listener(expected.clone()).await;
        let q = WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem");

        // Verification is on by default: a self-signed certificate stops the exchange before
        // any credential is sent.
        let e = https_run(https_target(addr, "lab-password", false, false), &q)
            .await
            .expect_err("an untrusted certificate fails");
        assert_eq!(e.kind, probeward_model::FailureKind::Protocol, "{e}");
        assert!(e.message.contains("is not trusted"), "{e}");
        assert!(seen.lock().expect("lock").is_empty());

        // The switch on the sensor or on the credential accepts it.
        for (sensor, credential) in [(true, false), (false, true)] {
            let r = https_run(https_target(addr, "lab-password", sensor, credential), &q)
                .await
                .expect("the exchange");
            let rows = r.into_iter().next().expect("one answer").expect("rows");
            assert_eq!(rows.len(), 1);
            assert!(rows[0].text("Caption").is_some());
        }
        assert!(
            seen.lock()
                .expect("lock")
                .iter()
                .all(|a| *a == expected || a == "<connection>")
        );

        // A wrong password is a credential failure, not a protocol one. Basic has no login
        // round trip, so the refusal arrives as the answer to the query.
        let e = match https_run(https_target(addr, "bad-secret-9", true, false), &q).await {
            Err(e) => e,
            Ok(r) => r
                .into_iter()
                .next()
                .expect("one answer")
                .expect_err("refused"),
        };
        assert_eq!(e.kind, probeward_model::FailureKind::AuthFailed, "{e}");
        assert!(e.message.contains("(Basic)"), "{e}");
        assert!(!e.message.contains("bad-secret-9"), "{e}");
    }

    #[tokio::test]
    async fn a_kept_session_is_reused_only_for_the_same_credential_and_dropped_on_failure() {
        let expected = format!("Basic {}", B64.encode("monitor:lab-password"));
        let (addr, seen) = https_listener(expected.clone()).await;
        let connections = || {
            seen.lock()
                .expect("lock")
                .iter()
                .filter(|a| *a == "<connection>")
                .count()
        };
        let client = SystemWinrm::default();
        let pool = client.pool.as_ref().expect("a pool");
        let q = [WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem")];
        let ok = |r: Result<QueryResults, ProtoError>| {
            let r = r.expect("the exchange");
            assert!(r.iter().all(Result::is_ok), "{r:?}");
        };

        let good = https_target(addr, "lab-password", true, false);
        for _ in 0..3 {
            ok(client.query(&good, &q).await);
        }
        assert_eq!(connections(), 1, "three polls, one connection");
        assert_eq!(pool.counts().0, 1);

        // Another credential for the same target gets its own connection and never the kept
        // one; keeping its session drops the other credential's.
        let other = https_target(addr, "bad-secret-9", true, false);
        let r = client.query(&other, &q).await.expect("the exchange");
        assert!(
            r[0].as_ref()
                .is_err_and(|e| e.kind == probeward_model::FailureKind::AuthFailed)
        );
        assert_eq!(connections(), 2);
        assert_eq!(pool.counts().0, 1, "a failed login is not kept");
        let (_, good_key) = pool.keys(&good);
        let (_, other_key) = pool.keys(&other);
        assert_ne!(good_key, other_key);

        // An authentication failure on the kept session's key drops it.
        pool.forget(&good_key);
        assert_eq!(pool.counts().0, 0);
        ok(client.query(&good, &q).await);
        assert_eq!(connections(), 3);

        // A changed password for the same target: the next session replaces the old one.
        let changed = https_target(addr, "lab-password", true, true);
        ok(client.query(&changed, &q).await);
        assert_eq!(
            pool.counts().0,
            1,
            "the old credential's session was dropped"
        );

        // An idle session is not handed out after its idle limit, nor after its age limit.
        let (_, changed_key) = pool.keys(&changed);
        let now = Instant::now();
        assert!(
            pool.take(&changed_key, now + pool::MAX_IDLE + Duration::from_secs(1))
                .is_none()
        );
        assert_eq!(pool.counts().0, 0, "the stale session was dropped");
        ok(client.query(&changed, &q).await);
        assert!(
            pool.take(&changed_key, now + pool::MAX_AGE + Duration::from_secs(1))
                .is_none()
        );

        // Without reuse, every batch logs in.
        let fresh = SystemWinrm::without_reuse();
        let before = connections();
        for _ in 0..2 {
            ok(fresh.query(&good, &q).await);
        }
        assert_eq!(connections() - before, 2);
    }
}
