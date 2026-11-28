//! The OpenID Connect relying party: provider discovery, the key set with rotation, the code
//! exchange, and the pieces of the authorisation code flow with PKCE (RFC 7636).
//!
//! The server talks to the provider only at addresses it was configured with: the issuer's
//! discovery document, and the authorisation, token and key set endpoints that document names.
//! Every request goes over rustls with a timeout, follows no redirects and uses no proxy. The
//! issuer must be `https`; `http` is accepted only for loopback addresses, and only when
//! `PROBEWARD_OIDC_ALLOW_HTTP_LOOPBACK` is set, for tests against a local provider.

use super::jose::Jwks;
use async_trait::async_trait;
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Discovery documents are cached this long.
pub const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// An unknown `kid` refetches the key set (the provider rotated its keys), at most this often.
pub const JWKS_REFETCH_MIN: Duration = Duration::from_secs(10);
/// Responses larger than this are refused.
pub const MAX_RESPONSE: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    #[error("the sign-in provider cannot be reached: {0}")]
    Unavailable(String),
    #[error("the sign-in provider's answer is not usable: {0}")]
    Invalid(String),
    #[error("the sign-in provider refused the login: {0}")]
    Refused(String),
}

impl OidcError {
    pub fn code(&self) -> &'static str {
        match self {
            OidcError::Unavailable(_) => "provider_unavailable",
            OidcError::Invalid(_) => "provider_invalid",
            OidcError::Refused(_) => "provider_refused",
        }
    }
}

/// HTTP to the provider, behind a trait so the flow can be tested with scripted answers.
#[async_trait]
pub trait OidcHttp: Send + Sync {
    async fn get_json(&self, url: &Url) -> Result<Value, OidcError>;
    /// POST a form with HTTP Basic client authentication; the status and the JSON body.
    async fn post_form(
        &self,
        url: &Url,
        form: &[(&str, &str)],
        basic: (&str, &str),
    ) -> Result<(u16, Value), OidcError>;
}

/// The real transport: reqwest on rustls.
pub struct ReqwestOidcHttp {
    client: reqwest::Client,
}

impl ReqwestOidcHttp {
    pub fn new() -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("Probeward/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("cannot build the HTTP client: {e}"))?;
        Ok(ReqwestOidcHttp { client })
    }
}

async fn read_json(resp: reqwest::Response) -> Result<(u16, Value), OidcError> {
    let status = resp.status().as_u16();
    if resp
        .content_length()
        .is_some_and(|n| n as usize > MAX_RESPONSE)
    {
        return Err(OidcError::Invalid("the answer is too large".into()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| OidcError::Unavailable(e.without_url().to_string()))?;
    if bytes.len() > MAX_RESPONSE {
        return Err(OidcError::Invalid("the answer is too large".into()));
    }
    let v = serde_json::from_slice(&bytes)
        .map_err(|_| OidcError::Invalid(format!("HTTP {status}, not JSON")))?;
    Ok((status, v))
}

#[async_trait]
impl OidcHttp for ReqwestOidcHttp {
    async fn get_json(&self, url: &Url) -> Result<Value, OidcError> {
        let resp = self
            .client
            .get(url.clone())
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(e.without_url().to_string()))?;
        let (status, v) = read_json(resp).await?;
        if status != 200 {
            return Err(OidcError::Unavailable(format!("HTTP {status} from {url}")));
        }
        Ok(v)
    }

    async fn post_form(
        &self,
        url: &Url,
        form: &[(&str, &str)],
        basic: (&str, &str),
    ) -> Result<(u16, Value), OidcError> {
        // RFC 6749 2.3.1: the client id and secret are form-encoded before Basic encoding.
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let resp = self
            .client
            .post(url.clone())
            .basic_auth(enc(basic.0), Some(enc(basic.1)))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(e.without_url().to_string()))?;
        read_json(resp).await
    }
}

/// Whether `url` may be contacted: https, or http to a loopback address when allowed.
pub fn allowed_url(url: &Url, allow_http_loopback: bool) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => {
            allow_http_loopback
                && match url.host() {
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    Some(url::Host::Domain(d)) => d == "localhost",
                    None => false,
                }
        }
        _ => false,
    }
}

/// The parts of the provider's discovery document that are used.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug)]
struct Cached {
    issuer: String,
    discovery: Discovery,
    fetched: Instant,
    jwks: Jwks,
    jwks_fetched: Instant,
}

/// The provider's discovery document and keys, cached.
pub struct OidcClient {
    http: Arc<dyn OidcHttp>,
    allow_http_loopback: bool,
    jwks_refetch_min: Duration,
    cache: Mutex<Option<Cached>>,
}

fn parse_url(s: &str, allow: bool, what: &str) -> Result<Url, OidcError> {
    let u = Url::parse(s).map_err(|_| OidcError::Invalid(format!("{what} is not a URL")))?;
    if !allowed_url(&u, allow) {
        return Err(OidcError::Invalid(format!("{what} must use https")));
    }
    Ok(u)
}

impl OidcClient {
    pub fn new(http: Arc<dyn OidcHttp>, allow_http_loopback: bool) -> OidcClient {
        OidcClient {
            http,
            allow_http_loopback,
            jwks_refetch_min: JWKS_REFETCH_MIN,
            cache: Mutex::new(None),
        }
    }

    /// How soon after a fetch an unknown `kid` may fetch the key set again. Tests of key
    /// rotation shorten it rather than wait.
    pub fn with_jwks_refetch_min(mut self, d: Duration) -> OidcClient {
        self.jwks_refetch_min = d;
        self
    }

    pub fn allow_http_loopback(&self) -> bool {
        self.allow_http_loopback
    }

    /// Forget everything cached, after a configuration change.
    pub fn forget(&self) {
        if let Ok(mut c) = self.cache.lock() {
            *c = None;
        }
    }

    fn cached(&self, issuer: &str) -> Option<(Discovery, Jwks, Instant, Instant)> {
        let c = self.cache.lock().ok()?;
        let c = c.as_ref()?;
        (c.issuer == issuer).then(|| {
            (
                c.discovery.clone(),
                c.jwks.clone(),
                c.fetched,
                c.jwks_fetched,
            )
        })
    }

    async fn fetch_jwks(&self, d: &Discovery) -> Result<Jwks, OidcError> {
        let url = parse_url(&d.jwks_uri, self.allow_http_loopback, "jwks_uri")?;
        let v = self.http.get_json(&url).await?;
        serde_json::from_value(v).map_err(|_| OidcError::Invalid("the key set is malformed".into()))
    }

    /// The discovery document for `issuer`, fetched when not cached or stale.
    pub async fn discovery(&self, issuer: &str) -> Result<Discovery, OidcError> {
        if let Some((d, _, fetched, _)) = self.cached(issuer)
            && fetched.elapsed() < DISCOVERY_TTL
        {
            return Ok(d);
        }
        let base = parse_url(issuer, self.allow_http_loopback, "the issuer")?;
        let well_known = format!(
            "{}/.well-known/openid-configuration",
            base.as_str().trim_end_matches('/')
        );
        let url = parse_url(&well_known, self.allow_http_loopback, "the issuer")?;
        let v = self.http.get_json(&url).await?;
        let d: Discovery = serde_json::from_value(v).map_err(|_| {
            OidcError::Invalid("the discovery document lacks a required endpoint".into())
        })?;
        // OpenID Connect Discovery 4.3: the document must name exactly the configured issuer.
        if d.issuer != issuer {
            return Err(OidcError::Invalid(format!(
                "the discovery document names the issuer {:?}",
                d.issuer
            )));
        }
        for (u, what) in [
            (&d.authorization_endpoint, "authorization_endpoint"),
            (&d.token_endpoint, "token_endpoint"),
            (&d.jwks_uri, "jwks_uri"),
        ] {
            parse_url(u, self.allow_http_loopback, what)?;
        }
        let jwks = self.fetch_jwks(&d).await?;
        if let Ok(mut c) = self.cache.lock() {
            *c = Some(Cached {
                issuer: issuer.to_owned(),
                discovery: d.clone(),
                fetched: Instant::now(),
                jwks,
                jwks_fetched: Instant::now(),
            });
        }
        Ok(d)
    }

    /// The key set, refetched when the token names a key it does not have.
    pub async fn keys_for(&self, issuer: &str, kid: Option<&str>) -> Result<Jwks, OidcError> {
        let d = self.discovery(issuer).await?;
        let Some((_, jwks, _, jwks_fetched)) = self.cached(issuer) else {
            return self.fetch_jwks(&d).await;
        };
        let known = kid.is_none_or(|k| jwks.keys.iter().any(|j| j.kid.as_deref() == Some(k)));
        if known || jwks_fetched.elapsed() < self.jwks_refetch_min {
            return Ok(jwks);
        }
        let fresh = self.fetch_jwks(&d).await?;
        if let Ok(mut c) = self.cache.lock()
            && let Some(c) = c.as_mut()
            && c.issuer == issuer
        {
            c.jwks = fresh.clone();
            c.jwks_fetched = Instant::now();
        }
        Ok(fresh)
    }

    /// Exchange the code for tokens; returns the ID token.
    pub async fn exchange(
        &self,
        issuer: &str,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<String, OidcError> {
        let d = self.discovery(issuer).await?;
        let url = parse_url(
            &d.token_endpoint,
            self.allow_http_loopback,
            "token_endpoint",
        )?;
        let (status, v) = self
            .http
            .post_form(
                &url,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", redirect_uri),
                    ("code_verifier", code_verifier),
                    ("client_id", client_id),
                ],
                (client_id, client_secret),
            )
            .await?;
        if status != 200 {
            // RFC 6749 5.2: `error` is a short code; the description is not shown, it may
            // repeat what was sent.
            let err = v
                .get("error")
                .and_then(Value::as_str)
                .filter(|e| e.len() <= 64 && e.bytes().all(|b| b.is_ascii_graphic()))
                .unwrap_or("unknown_error");
            return Err(OidcError::Refused(format!("HTTP {status}, {err}")));
        }
        v.get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| OidcError::Invalid("the token answer has no ID token".into()))
    }
}

/// 32 random bytes, base64url: state, nonce, PKCE verifier, browser binding.
pub fn random_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(BASE64URL_NOPAD.encode(&b))
}

/// The PKCE S256 challenge of a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()))
}

pub fn sha256(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// The authorisation request URL.
#[allow(clippy::too_many_arguments)]
pub fn authorization_url(
    d: &Discovery,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    nonce: &str,
    code_verifier: &str,
) -> Result<Url, OidcError> {
    let mut u = Url::parse(&d.authorization_endpoint)
        .map_err(|_| OidcError::Invalid("authorization_endpoint is not a URL".into()))?;
    let mut scope: Vec<&str> = vec!["openid"];
    scope.extend(scopes.iter().map(String::as_str).filter(|s| *s != "openid"));
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scope.join(" "))
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", &pkce_challenge(code_verifier))
        .append_pair("code_challenge_method", "S256");
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc_7636_appendix_b() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn only_https_or_allowed_loopback() {
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(allowed_url(&u("https://id.example.test/realms/a"), false));
        assert!(!allowed_url(&u("http://id.example.test/"), true));
        assert!(!allowed_url(&u("http://127.0.0.1:8080/"), false));
        assert!(allowed_url(&u("http://127.0.0.1:8080/"), true));
        assert!(allowed_url(&u("http://[::1]:8080/"), true));
        assert!(allowed_url(&u("http://localhost:8080/"), true));
        assert!(!allowed_url(&u("http://localhost.example.test/"), true));
        assert!(!allowed_url(&u("ftp://id.example.test/"), true));
        assert!(!allowed_url(&u("file:///etc/passwd"), true));
    }

    #[test]
    fn authorisation_url_carries_pkce_state_and_nonce() {
        let d = Discovery {
            issuer: "https://id.example.test".into(),
            authorization_endpoint: "https://id.example.test/auth?kc_idp_hint=x".into(),
            token_endpoint: "https://id.example.test/token".into(),
            jwks_uri: "https://id.example.test/keys".into(),
        };
        let u = authorization_url(
            &d,
            "probeward",
            "https://mon.example.test/api/v1/auth/oidc/callback",
            &["email".into(), "openid".into()],
            "st",
            "no",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        )
        .unwrap();
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["kc_idp_hint"], "x");
        assert_eq!(q["scope"], "openid email");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(
            q["code_challenge"],
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(q["state"], "st");
        assert_eq!(q["nonce"], "no");
    }
}
