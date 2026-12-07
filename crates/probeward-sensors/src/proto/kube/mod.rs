//! The Kubernetes API, as far as monitoring needs it: authenticated GETs of JSON paths on the API
//! server, with a service account token and the cluster's authority.
//!
//! [`KubeClient`] is the one seam: a GET of a path that returns the status, a bounded body and the
//! certificates the server presented. Everything above it (judging the status, paging through
//! lists, reading the typed objects in [`types`]) is ordinary code over that trait, so the sensors
//! are tested with recorded answers through [`crate::testing::FakeKube`] and need no cluster.
//!
//! Nothing here writes to the cluster, and nothing is installed in it: the sensors read with a
//! token whose role allows `get`, `list` and `watch` only.

pub mod types;

use crate::error::ProtoError;
use crate::proto::pin::normalise_fingerprint;
use crate::proto::web::{SystemWeb, WebClient, WebRequest, certificates_from_pem};
use crate::sensor::{PollContext, step_timeout};
use crate::sensors::web_common::host_for_url;
use async_trait::async_trait;
use probeward_model::{Credential, PollTarget};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::Duration;

/// The API server's usual port (kubeadm, k3s, RKE2). Managed clusters often use 443.
pub const DEFAULT_PORT: u16 = 6443;
/// An answer is read up to this size. A page of a list is the largest.
pub const MAX_BODY: usize = 16 * 1024 * 1024;
/// Objects asked for per page of a list.
pub const PAGE_LIMIT: usize = 500;
/// More pages than this means the list is not one a sensor should be reading whole.
pub const MAX_PAGES: usize = 40;

/// Where and how to reach one API server, and the token to show it.
#[derive(Clone)]
pub struct KubeEndpoint {
    pub target: PollTarget,
    pub port: u16,
    /// The service account's bearer token. Only ever sent in the `Authorization` header; `Debug`
    /// does not show it.
    pub token: String,
    /// The cluster's authority, DER encoded, trusted instead of the system store. Empty means the
    /// system store.
    pub roots: Vec<Vec<u8>>,
    pub verify_tls: bool,
    /// SHA-256 of the one certificate to accept, see [`crate::proto::pin`]. When set, the chain,
    /// the dates and the name are not checked.
    pub tls_fingerprint: Option<String>,
    /// The limit for each single request.
    pub timeout: Duration,
}

impl std::fmt::Debug for KubeEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeEndpoint")
            .field("target", &self.target)
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .field("roots", &self.roots.len())
            .field("verify_tls", &self.verify_tls)
            .field("pinned", &self.tls_fingerprint.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl KubeEndpoint {
    /// The endpoint of a sensor: its device, the `kubernetes` credential it inherited, and its
    /// connection parameters. Each request may take most of the poll's time.
    pub fn for_poll(
        ctx: &PollContext,
        port: u16,
        verify_tls: bool,
        tls_fingerprint: &Option<String>,
    ) -> Result<Self, ProtoError> {
        Self::build(
            &ctx.target,
            ctx.credential.as_ref(),
            port,
            verify_tls,
            tls_fingerprint,
            step_timeout(ctx),
        )
    }

    /// The same without a poll context, for discovery and the live tests.
    pub fn build(
        target: &PollTarget,
        credential: Option<&Credential>,
        port: u16,
        verify_tls: bool,
        tls_fingerprint: &Option<String>,
        timeout: Duration,
    ) -> Result<Self, ProtoError> {
        let (token, ca) = match credential {
            Some(Credential::Kubernetes {
                token,
                ca_certificate,
            }) => (token, ca_certificate),
            Some(other) => {
                return Err(ProtoError::config(format!(
                    "this sensor needs a kubernetes credential but the one assigned is {}",
                    other.kind()
                )));
            }
            None => {
                return Err(ProtoError::config(
                    "this sensor needs a kubernetes credential (a service account token) and none \
                     is assigned to it or inherited",
                ));
            }
        };
        let token = token.trim();
        // The token goes into a header: a line break would end it, and an empty one is refused
        // as anonymous, which says nothing about the credential.
        if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ProtoError::config(
                "the kubernetes credential's token is empty or has spaces or line breaks in it",
            ));
        }
        let roots = match ca.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            Some(pem) => {
                let roots = certificates_from_pem(pem);
                if roots.is_empty() {
                    return Err(ProtoError::config(
                        "the kubernetes credential's authority holds no PEM certificate",
                    ));
                }
                roots
            }
            None => Vec::new(),
        };
        Ok(Self {
            target: target.clone(),
            port,
            token: token.to_owned(),
            roots,
            verify_tls,
            tls_fingerprint: tls_fingerprint
                .as_deref()
                .and_then(|p| normalise_fingerprint(p).ok()),
            timeout,
        })
    }

    /// An endpoint without a token and without checking the certificate, for discovery to ask
    /// whether a port is an API server at all and to see the certificate it presents. Nothing a
    /// sensor reads goes through it.
    pub fn anonymous(target: &PollTarget, port: u16, timeout: Duration) -> Self {
        Self {
            target: target.clone(),
            port,
            token: String::new(),
            roots: Vec::new(),
            verify_tls: false,
            tls_fingerprint: None,
            timeout,
        }
    }

    /// The URL of a path: the device's host name when it has one, so that the certificate's name
    /// can be checked, else its address.
    pub fn url(&self, path_and_query: &str) -> Result<String, ProtoError> {
        if !path_and_query.starts_with('/') {
            return Err(ProtoError::internal(format!(
                "a Kubernetes API path must start with `/`: {path_and_query:?}"
            )));
        }
        let host = host_for_url(self.target.address, self.target.hostname.as_deref())?;
        Ok(format!("https://{host}:{}{path_and_query}", self.port))
    }
}

/// One answer of the API server, its status not yet judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeResponse {
    pub status: u16,
    pub body: Vec<u8>,
    /// The server sent more than [`MAX_BODY`].
    pub truncated: bool,
    /// From sending the request to the end of the body.
    pub elapsed: Duration,
    /// The certificates the server presented, leaf first, DER encoded.
    pub peer_certificates: Vec<Vec<u8>>,
}

#[async_trait]
pub trait KubeClient: Send + Sync {
    /// One GET of `path_and_query` (it starts with `/`) on the API server, with the token as a
    /// bearer token. The status is not judged here; see [`get_json`] and [`status_error`].
    async fn get(
        &self,
        endpoint: &KubeEndpoint,
        path_and_query: &str,
    ) -> Result<KubeResponse, ProtoError>;
}

/// The real client: HTTPS through the product's own web client, so certificate checking, pinning
/// and the error wording are those of every other sensor.
pub struct SystemKube {
    web: Arc<dyn WebClient>,
}

impl SystemKube {
    pub fn new(web: Arc<dyn WebClient>) -> Self {
        Self { web }
    }

    /// The request [`SystemKube::get`] sends, for the tests that check it.
    pub fn request(
        endpoint: &KubeEndpoint,
        path_and_query: &str,
    ) -> Result<WebRequest, ProtoError> {
        let mut req = WebRequest::get(endpoint.url(path_and_query)?, endpoint.timeout, MAX_BODY);
        req.connect_addr = Some(std::net::SocketAddr::new(
            endpoint.target.address,
            endpoint.port,
        ));
        req.verify_tls = endpoint.verify_tls;
        req.tls_fingerprint = endpoint.tls_fingerprint.clone();
        req.extra_roots = endpoint.roots.clone();
        // The cluster sensor reports the days left on the serving certificate, and any sensor
        // may; keeping the chain costs nothing.
        req.read_certificates = true;
        req.headers = vec![("Accept".into(), "application/json".into())];
        // An anonymous endpoint (discovery asking whether a port is an API server) sends no
        // token at all; `Bearer ` with nothing after it would be refused as a malformed one.
        if !endpoint.token.is_empty() {
            req.headers.insert(
                0,
                ("Authorization".into(), format!("Bearer {}", endpoint.token)),
            );
        }
        Ok(req)
    }
}

impl Default for SystemKube {
    fn default() -> Self {
        Self::new(Arc::new(SystemWeb))
    }
}

#[async_trait]
impl KubeClient for SystemKube {
    async fn get(
        &self,
        endpoint: &KubeEndpoint,
        path_and_query: &str,
    ) -> Result<KubeResponse, ProtoError> {
        let resp = self
            .web
            .request(&Self::request(endpoint, path_and_query)?)
            .await?;
        Ok(KubeResponse {
            status: resp.status,
            body: resp.body,
            truncated: resp.truncated,
            elapsed: resp.elapsed,
            peer_certificates: resp.peer_certificates,
        })
    }
}

// ------------------------------------------------------------------------- reading answers

/// The `Status` object the API server answers a refusal or an error with.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Status {
    message: String,
    reason: String,
}

/// What the server said about a refusal or an error, on one line and bounded. It names the
/// service account when it refuses one, which is not a secret; the token is never in it.
pub fn server_message(body: &[u8]) -> Option<String> {
    let s: Status = serde_json::from_slice(body).ok()?;
    let text = if s.message.trim().is_empty() {
        s.reason
    } else {
        s.message
    };
    let text: String = text.chars().filter(|c| !c.is_control()).take(300).collect();
    let text = text.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// The permission a GET of this path needs, in the words of a role: `list pods in namespace
/// pwlab`, `get deployments.apps web in namespace pwlab`, `get nodes/proxy`, `get /readyz`.
pub fn permission(path_and_query: &str) -> String {
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let (group, rest) = match parts.as_slice() {
        ["api", _version, rest @ ..] => ("", rest),
        ["apis", group, _version, rest @ ..] => (*group, rest),
        _ => return format!("get {path} (a non-resource URL)"),
    };
    let (namespace, rest) = match rest {
        ["namespaces", ns, more @ ..] if !more.is_empty() => (Some(*ns), more),
        _ => (None, rest),
    };
    let Some((resource, more)) = rest.split_first() else {
        return format!("get {path}");
    };
    let resource = if group.is_empty() {
        (*resource).to_owned()
    } else {
        format!("{resource}.{group}")
    };
    let what = match more {
        [] => format!("list {resource}"),
        [name] => format!("get {resource} {name}"),
        [name, sub, ..] => format!("get {resource}/{sub} of {name}"),
    };
    match namespace {
        Some(ns) => format!("{what} in namespace {ns}"),
        None => what,
    }
}

/// The failure a status other than 2xx means, worded for the person who has to fix it.
pub fn status_error(path_and_query: &str, resp: &KubeResponse) -> ProtoError {
    let said = server_message(&resp.body);
    let detail = said.as_deref().map_or(String::new(), |m| format!(": {m}"));
    match resp.status {
        401 => ProtoError::auth(
            "the API server refused the token (HTTP 401): it is wrong, has expired, or its \
             service account was deleted",
        ),
        403 => ProtoError::auth(format!(
            "the service account may not {} (HTTP 403); add that permission to its role{detail}",
            permission(path_and_query)
        )),
        404 => ProtoError::protocol(format!(
            "the API server has nothing at {} (HTTP 404){detail}",
            path_and_query.split('?').next().unwrap_or(path_and_query)
        )),
        429 => ProtoError::protocol(format!(
            "the API server is busy and asked the client to slow down (HTTP 429){detail}"
        )),
        s => ProtoError::protocol(format!("the API server answered HTTP {s}{detail}")),
    }
}

/// GET a path and read its JSON. Anything but 2xx is a failure that says what it means.
pub async fn get_json<T: DeserializeOwned>(
    client: &dyn KubeClient,
    endpoint: &KubeEndpoint,
    path_and_query: &str,
) -> Result<T, ProtoError> {
    let resp = client.get(endpoint, path_and_query).await?;
    if !(200..300).contains(&resp.status) {
        return Err(status_error(path_and_query, &resp));
    }
    parse(path_and_query, &resp)
}

/// [`get_json`] for an API the cluster may not have: `None` when the server has nothing at the
/// path (404), or the aggregated API behind it is registered but not answering (503), as the
/// metrics API is without a running metrics-server.
pub async fn get_json_if_served<T: DeserializeOwned>(
    client: &dyn KubeClient,
    endpoint: &KubeEndpoint,
    path_and_query: &str,
) -> Result<Option<T>, ProtoError> {
    let resp = client.get(endpoint, path_and_query).await?;
    match resp.status {
        404 | 503 => Ok(None),
        s if (200..300).contains(&s) => parse(path_and_query, &resp).map(Some),
        _ => Err(status_error(path_and_query, &resp)),
    }
}

fn parse<T: DeserializeOwned>(path_and_query: &str, resp: &KubeResponse) -> Result<T, ProtoError> {
    if resp.truncated {
        return Err(ProtoError::protocol(format!(
            "the answer to {} is larger than {} MiB",
            path_and_query.split('?').next().unwrap_or(path_and_query),
            MAX_BODY / (1024 * 1024)
        )));
    }
    serde_json::from_slice(&resp.body).map_err(|e| {
        ProtoError::protocol(format!(
            "the answer to {} is not what the Kubernetes API sends: {e}",
            path_and_query.split('?').next().unwrap_or(path_and_query)
        ))
    })
}

/// A page of a list: its items and where the next page starts.
#[derive(Clone, Debug, Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct ListPage<T> {
    #[serde(default = "Vec::new")]
    items: Vec<T>,
    #[serde(default)]
    metadata: ListMeta,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ListMeta {
    #[serde(rename = "continue")]
    next: Option<String>,
}

/// Every item of a list, read in pages of [`PAGE_LIMIT`]. `query` is added to each request
/// (`fieldSelector=...`, already encoded, without `?`). A list of more than [`MAX_PAGES`] pages
/// is refused rather than read.
pub async fn list<T: DeserializeOwned>(
    client: &dyn KubeClient,
    endpoint: &KubeEndpoint,
    path: &str,
    query: &str,
) -> Result<Vec<T>, ProtoError> {
    let mut out = Vec::new();
    let mut next: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut url = format!("{path}?limit={PAGE_LIMIT}");
        if !query.is_empty() {
            url.push('&');
            url.push_str(query);
        }
        if let Some(token) = &next {
            url.push_str("&continue=");
            url.push_str(&encode(token));
        }
        let page: ListPage<T> = get_json(client, endpoint, &url).await?;
        out.extend(page.items);
        match page.metadata.next.filter(|c| !c.is_empty()) {
            Some(c) => next = Some(c),
            None => return Ok(out),
        }
    }
    Err(ProtoError::protocol(format!(
        "{path} lists more than {} objects; a sensor does not read that many",
        MAX_PAGES * PAGE_LIMIT
    )))
}

/// Percent-encode a query value or a path segment.
pub fn encode(s: &str) -> String {
    crate::sensors::web_common::percent_encode(s)
}

/// A name of an object (a namespace, a node, a deployment): what Kubernetes accepts, which also
/// keeps it safe in a URL path. DNS subdomain rules, at most 253 characters.
pub fn validate_object_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 253
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(
            "must be a Kubernetes name: lower-case letters, digits, `-` and `.`, starting and \
             ending with a letter or digit"
                .into(),
        )
    }
}

/// A namespace's name: a DNS label, at most 63 characters.
pub fn validate_namespace(name: &str) -> Result<(), String> {
    if name.len() <= 63 && !name.contains('.') && validate_object_name(name).is_ok() {
        Ok(())
    } else {
        Err(
            "must be a namespace name: lower-case letters, digits and `-`, starting and ending \
             with a letter or digit, at most 63 characters"
                .into(),
        )
    }
}

/// A Kubernetes quantity (`250m`, `1.5`, `128Mi`, `2G`, `1e3`) in base units: cores for CPU,
/// bytes for memory and storage. `None` for anything else.
pub fn quantity(text: &str) -> Option<f64> {
    let t = text.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '+' | '-')))
        .unwrap_or(t.len());
    let (number, suffix) = t.split_at(split);
    let number: f64 = number.parse().ok()?;
    // The small suffixes divide, so that `250m` is exactly 0.25 and `123456789n` exactly what a
    // person reads.
    let divisor = match suffix {
        "n" => Some(1e9),
        "u" => Some(1e6),
        "m" => Some(1e3),
        _ => None,
    };
    if let Some(d) = divisor {
        let v = number / d;
        return v.is_finite().then_some(v);
    }
    let factor = match suffix {
        "" => 1.0,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024f64.powi(4),
        "Pi" => 1024f64.powi(5),
        "Ei" => 1024f64.powi(6),
        e if e.starts_with(['e', 'E']) => 10f64.powi(e[1..].parse::<i32>().ok()?),
        _ => return None,
    };
    let v = number * factor;
    v.is_finite().then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn target() -> PollTarget {
        PollTarget {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            hostname: None,
        }
    }

    fn credential(token: &str, ca: Option<&str>) -> Credential {
        Credential::Kubernetes {
            token: token.into(),
            ca_certificate: ca.map(str::to_owned),
        }
    }

    #[test]
    fn quantities_are_read_in_base_units() {
        assert_eq!(quantity("250m"), Some(0.25));
        assert_eq!(quantity("2"), Some(2.0));
        assert_eq!(quantity("1.5"), Some(1.5));
        assert_eq!(quantity("123456789n"), Some(0.123_456_789));
        assert_eq!(quantity("1500u"), Some(0.0015));
        assert_eq!(quantity("128Mi"), Some(134_217_728.0));
        assert_eq!(quantity("16323352Ki"), Some(16_715_112_448.0));
        assert_eq!(quantity("2G"), Some(2e9));
        assert_eq!(quantity("1e3"), Some(1000.0));
        assert_eq!(quantity("12E"), Some(12e18));
        assert_eq!(quantity(""), None);
        assert_eq!(quantity("Mi"), None);
        assert_eq!(quantity("10 apples"), None);
        assert_eq!(quantity("5x"), None);
    }

    #[test]
    fn permissions_are_named_the_way_a_role_names_them() {
        assert_eq!(permission("/api/v1/nodes"), "list nodes");
        assert_eq!(
            permission("/api/v1/pods?limit=500&fieldSelector=status.phase%21%3DRunning"),
            "list pods"
        );
        assert_eq!(
            permission("/api/v1/namespaces/pwlab/pods?limit=500"),
            "list pods in namespace pwlab"
        );
        assert_eq!(permission("/api/v1/namespaces"), "list namespaces");
        assert_eq!(
            permission("/api/v1/namespaces/pwlab"),
            "get namespaces pwlab"
        );
        assert_eq!(
            permission("/apis/apps/v1/namespaces/pwlab/deployments/web-ok"),
            "get deployments.apps web-ok in namespace pwlab"
        );
        assert_eq!(
            permission("/apis/metrics.k8s.io/v1beta1/nodes"),
            "list nodes.metrics.k8s.io"
        );
        assert_eq!(
            permission("/api/v1/nodes/w1/proxy/stats/summary"),
            "get nodes/proxy of w1"
        );
        assert_eq!(
            permission("/readyz?verbose"),
            "get /readyz (a non-resource URL)"
        );
        assert_eq!(permission("/version"), "get /version (a non-resource URL)");
    }

    #[test]
    fn statuses_become_failures_that_say_what_to_do() {
        let resp = |status: u16, body: &str| KubeResponse {
            status,
            body: body.as_bytes().to_vec(),
            truncated: false,
            elapsed: Duration::from_millis(5),
            peer_certificates: Vec::new(),
        };
        let e = status_error(
            "/api/v1/nodes",
            &resp(
                401,
                "{\"kind\":\"Status\",\"message\":\"Unauthorized\",\"reason\":\"Unauthorized\",\"code\":401}",
            ),
        );
        assert_eq!(e.kind, probeward_model::FailureKind::AuthFailed);
        assert!(e.message.contains("refused the token"), "{}", e.message);
        let e = status_error(
            "/api/v1/namespaces/pwlab/pods?limit=500",
            &resp(
                403,
                "{\"kind\":\"Status\",\"message\":\"pods is forbidden: User \\\"system:serviceaccount:monitoring:probeward\\\" cannot list resource \\\"pods\\\" in API group \\\"\\\" in the namespace \\\"pwlab\\\"\",\"reason\":\"Forbidden\",\"code\":403}",
            ),
        );
        assert_eq!(e.kind, probeward_model::FailureKind::AuthFailed);
        assert!(
            e.message
                .starts_with("the service account may not list pods in namespace pwlab (HTTP 403)"),
            "{}",
            e.message
        );
        assert!(e.message.contains("cannot list resource"), "{}", e.message);
        let e = status_error(
            "/apis/metrics.k8s.io/v1beta1/nodes",
            &resp(404, "404 page not found"),
        );
        assert_eq!(e.kind, probeward_model::FailureKind::Protocol);
        assert!(
            e.message.contains("nothing at /apis/metrics.k8s.io"),
            "{}",
            e.message
        );
        let e = status_error("/version", &resp(500, "{\"message\":\"boom\\n\"}"));
        assert_eq!(e.message, "the API server answered HTTP 500: boom");
    }

    #[test]
    fn the_endpoint_comes_from_the_credential_and_hides_the_token() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";
        let e = KubeEndpoint::build(
            &target(),
            Some(&credential(" secret-token-value\n", Some(pem))),
            6443,
            true,
            &None,
            Duration::from_secs(5),
        )
        .expect("endpoint");
        assert_eq!(e.token, "secret-token-value");
        assert_eq!(e.roots, vec![vec![0u8, 1, 2]]);
        assert!(!format!("{e:?}").contains("secret-token-value"));
        let req = SystemKube::request(&e, "/readyz?verbose").expect("request");
        assert_eq!(req.url, "https://192.0.2.20:6443/readyz?verbose");
        assert_eq!(
            req.connect_addr,
            Some(std::net::SocketAddr::new(target().address, 6443))
        );
        assert!(req.read_certificates && req.verify_tls);
        assert_eq!(req.extra_roots, e.roots);
        assert!(
            req.headers
                .contains(&("Authorization".into(), "Bearer secret-token-value".into()))
        );
        assert!(!format!("{req:?}").contains("secret-token-value"));

        let named = PollTarget {
            hostname: Some("k8s.example.org".into()),
            ..target()
        };
        let e = KubeEndpoint::build(
            &named,
            Some(&credential("t", None)),
            443,
            true,
            &None,
            Duration::from_secs(5),
        )
        .expect("endpoint");
        assert!(e.roots.is_empty());
        assert_eq!(
            e.url("/version").expect("url"),
            "https://k8s.example.org:443/version"
        );
    }

    #[test]
    fn an_anonymous_endpoint_sends_no_token_and_checks_no_certificate() {
        let e = KubeEndpoint::anonymous(&target(), 6443, Duration::from_secs(3));
        let req = SystemKube::request(&e, "/version").expect("request");
        assert_eq!(req.url, "https://192.0.2.20:6443/version");
        assert!(!req.headers.iter().any(|(k, _)| k == "Authorization"));
        assert!(!req.verify_tls && req.tls_fingerprint.is_none() && req.read_certificates);
    }

    #[test]
    fn a_missing_or_wrong_credential_is_a_configuration_failure() {
        let build = |c: Option<&Credential>| {
            KubeEndpoint::build(&target(), c, 6443, true, &None, Duration::from_secs(5))
        };
        let e = build(None).expect_err("none");
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(
            e.message.contains("needs a kubernetes credential"),
            "{}",
            e.message
        );
        let other = Credential::Secret {
            value: "secret-value".into(),
        };
        let e = build(Some(&other)).expect_err("other");
        assert!(
            e.message.ends_with("the one assigned is secret"),
            "{}",
            e.message
        );
        assert!(!e.message.contains("secret-value"));
        let e = build(Some(&credential("a b", None))).expect_err("space");
        assert!(e.message.contains("spaces or line breaks"), "{}", e.message);
        let e = build(Some(&credential("t", Some("not pem")))).expect_err("ca");
        assert!(e.message.contains("no PEM certificate"), "{}", e.message);
    }

    fn endpoint() -> KubeEndpoint {
        KubeEndpoint::build(
            &target(),
            Some(&credential("t", None)),
            6443,
            true,
            &None,
            Duration::from_secs(5),
        )
        .expect("endpoint")
    }

    #[tokio::test]
    async fn a_list_is_read_page_by_page() {
        use crate::testing::FakeKube;
        let kube = FakeKube::default()
            .ok(
                "/api/v1/nodes?limit=500&fieldSelector=spec.unschedulable%3Dfalse",
                r#"{"kind":"NodeList","metadata":{"continue":"abc=="},"items":[{"metadata":{"name":"a"}}]}"#,
            )
            .ok(
                "/api/v1/nodes?limit=500&fieldSelector=spec.unschedulable%3Dfalse&continue=abc%3D%3D",
                r#"{"kind":"NodeList","metadata":{"continue":""},"items":[{"metadata":{"name":"b"}}]}"#,
            );
        let nodes: Vec<types::Node> = list(
            &kube,
            &endpoint(),
            "/api/v1/nodes",
            "fieldSelector=spec.unschedulable%3Dfalse",
        )
        .await
        .expect("list");
        let names: Vec<_> = nodes.iter().map(|n| n.metadata.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(kube.paths().len(), 2);
    }

    #[tokio::test]
    async fn a_list_that_never_ends_is_refused() {
        use crate::testing::FakeKube;
        let kube = FakeKube::default()
            .ok(
                "/api/v1/pods?limit=500",
                r#"{"metadata":{"continue":"x"},"items":[]}"#,
            )
            .ok(
                "/api/v1/pods?limit=500&continue=x",
                r#"{"metadata":{"continue":"x"},"items":[]}"#,
            );
        let e = list::<types::Pod>(&kube, &endpoint(), "/api/v1/pods", "")
            .await
            .expect_err("endless");
        assert!(
            e.message.contains("more than 20000 objects"),
            "{}",
            e.message
        );
        assert_eq!(kube.paths().len(), MAX_PAGES);
    }

    #[tokio::test]
    async fn an_api_the_cluster_does_not_serve_is_none() {
        use crate::testing::{FakeKube, kube_status};
        let kube = FakeKube::default()
            .status(
                "/apis/metrics.k8s.io/v1beta1/nodes",
                404,
                "404 page not found",
            )
            .status(
                "/apis/metrics.k8s.io/v1beta1/pods",
                503,
                &kube_status(
                    503,
                    "ServiceUnavailable",
                    "the server is currently unable to handle the request",
                ),
            )
            .status(
                "/apis/metrics.k8s.io/v1beta1/namespaces/x/pods",
                403,
                &kube_status(403, "Forbidden", "forbidden"),
            );
        let ep = endpoint();
        let none: Option<serde_json::Value> =
            get_json_if_served(&kube, &ep, "/apis/metrics.k8s.io/v1beta1/nodes")
                .await
                .expect("404");
        assert!(none.is_none());
        let none: Option<serde_json::Value> =
            get_json_if_served(&kube, &ep, "/apis/metrics.k8s.io/v1beta1/pods")
                .await
                .expect("503");
        assert!(none.is_none());
        let e = get_json_if_served::<serde_json::Value>(
            &kube,
            &ep,
            "/apis/metrics.k8s.io/v1beta1/namespaces/x/pods",
        )
        .await
        .expect_err("403");
        assert_eq!(e.kind, probeward_model::FailureKind::AuthFailed);
        let e = get_json::<serde_json::Value>(&kube, &ep, "/apis/metrics.k8s.io/v1beta1/nodes")
            .await
            .expect_err("404 is an error where the API is required");
        assert_eq!(e.kind, probeward_model::FailureKind::Protocol);
    }

    #[tokio::test]
    async fn a_body_that_is_not_json_or_too_large_says_so() {
        use crate::testing::{FakeKube, kube_response};
        let mut big = kube_response(200, "{");
        big.truncated = true;
        let kube = FakeKube::default()
            .ok("/version", "<html>login</html>")
            .route("/api/v1/nodes?limit=500", Ok(big));
        let e = get_json::<types::VersionInfo>(&kube, &endpoint(), "/version")
            .await
            .expect_err("html");
        assert!(
            e.message.contains("not what the Kubernetes API sends"),
            "{}",
            e.message
        );
        let e = list::<types::Node>(&kube, &endpoint(), "/api/v1/nodes", "")
            .await
            .expect_err("large");
        assert!(e.message.contains("larger than 16 MiB"), "{}", e.message);
    }

    #[test]
    fn names_are_checked_before_they_reach_a_path() {
        assert!(validate_namespace("pwlab").is_ok());
        assert!(validate_namespace("kube-system").is_ok());
        for bad in [
            "",
            "PwLab",
            "a/b",
            "-x",
            "x-",
            "a.b",
            "../x",
            &"a".repeat(64),
        ] {
            assert!(validate_namespace(bad).is_err(), "{bad}");
        }
        assert!(validate_object_name("pwk8s-w1").is_ok());
        assert!(validate_object_name("node.example.org").is_ok());
        assert!(validate_object_name("a b").is_err());
        assert!(validate_object_name("x?y").is_err());
    }
}
