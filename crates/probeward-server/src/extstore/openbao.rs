//! A client for OpenBao, and other servers with the Vault HTTP API, that reads KV version 2
//! secrets.
//!
//! - Logs in with AppRole, a TLS client certificate, or a token another program keeps in a file.
//! - Renews its token at two thirds of its lease, and logs in again when renewal is refused or the
//!   token is near the end of its maximum lifetime. A read refused with 403 is retried once after
//!   a fresh login, because the token may have been revoked.
//! - Follows no redirect: a standby node redirects to the active one, and the token must not be
//!   sent to an address nobody configured.
//! - Reads at most 1 MiB of an answer, keeps it in memory that is overwritten afterwards, and
//!   never puts a token or a value in an error.

use super::config::{AuthConfig, OpenBaoConfig, read_private_text};
use super::{Secret, SecretStore, StoreError};
use async_trait::async_trait;
use chrono::TimeDelta;
use probeward_model::{Timestamp, check_store_path};
use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const MAX_BODY: usize = 1024 * 1024;
/// Error text from the store quoted in a message, at most.
const MAX_QUOTED: usize = 200;

/// The token in use and when to do something about it.
struct Token {
    value: Zeroizing<String>,
    /// When to renew it; `None` for a token that does not expire or that Probeward does not own.
    renew_at: Option<Timestamp>,
    /// When it expires; `None` if it does not.
    expires_at: Option<Timestamp>,
    renewable: bool,
}

pub struct OpenBao {
    cfg: OpenBaoConfig,
    http: reqwest::Client,
    token: Mutex<Option<Token>>,
}

impl std::fmt::Debug for OpenBao {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenBao")
            .field("addr", &self.cfg.addr.as_str())
            .field("auth", &self.cfg.auth)
            .finish_non_exhaustive()
    }
}

/// When to renew a token with a lease of `lease` seconds obtained at `now`.
fn schedule(now: Timestamp, lease: u64) -> (Option<Timestamp>, Option<Timestamp>) {
    if lease == 0 {
        return (None, None);
    }
    let lease = i64::try_from(lease).unwrap_or(i64::MAX / 1000);
    let renew = now + TimeDelta::seconds(lease * 2 / 3);
    let expires = now + TimeDelta::seconds(lease);
    (Some(renew), Some(expires))
}

/// The first error message of a Vault-style error body, shortened, without control characters.
fn quoted_error(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let first = v
        .get("errors")
        .and_then(|e| e.as_array())
        .and_then(|a| a.iter().find_map(Value::as_str))
        .unwrap_or("");
    let clean: String = first
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_QUOTED)
        .collect();
    clean
}

/// What a status code that is not success means for a read.
fn status_error(status: StatusCode, body: &[u8], what: &str) -> StoreError {
    let quoted = quoted_error(body);
    let detail = if quoted.is_empty() {
        format!("{what}: HTTP {}", status.as_u16())
    } else {
        format!("{what}: HTTP {}: {quoted}", status.as_u16())
    };
    match status.as_u16() {
        400 => StoreError::Invalid(detail),
        401 | 403 => StoreError::Denied(detail),
        404 => StoreError::Missing(format!(
            "{detail} (the path holds no secret, or the mount is not a KV version 2 secrets engine)"
        )),
        // 429 and 473 are what standby nodes answer; 503 is a sealed store.
        429 | 473 | 503 => StoreError::Unavailable(detail),
        300..=399 => StoreError::Unavailable(format!(
            "{what}: the store redirected (HTTP {}); point PROBEWARD_OPENBAO_ADDR at the active node \
             or a load balancer, Probeward does not follow redirects with its token",
            status.as_u16()
        )),
        500..=599 => StoreError::Unavailable(detail),
        _ => StoreError::Invalid(detail),
    }
}

/// Turn the answer to a KV version 2 read into the secret's key-value pairs.
fn parse_kv2(body: &[u8], where_: &str) -> Result<Secret, StoreError> {
    let mut v: Value = serde_json::from_slice(body)
        .map_err(|_| StoreError::Invalid(format!("{where_}: the answer is not JSON")))?;
    let data = v.get_mut("data").map(Value::take).unwrap_or(Value::Null);
    super::wipe_value(&mut v);
    let Value::Object(mut outer) = data else {
        return Err(StoreError::Invalid(format!(
            "{where_}: the answer has no data; is the mount KV version 2?"
        )));
    };
    let version = outer
        .get("metadata")
        .and_then(|m| m.get("version"))
        .and_then(Value::as_u64);
    let destroyed = outer
        .get("metadata")
        .is_some_and(|m| m.get("destroyed").and_then(Value::as_bool) == Some(true));
    let deleted = outer.get("metadata").is_some_and(|m| {
        m.get("deletion_time")
            .and_then(Value::as_str)
            .is_some_and(|t| !t.is_empty())
    });
    let inner = outer.remove("data").unwrap_or(Value::Null);
    super::wipe_map(&mut outer);
    match inner {
        Value::Object(m) => Ok(Secret::new(m, version)),
        Value::Null if destroyed || deleted => Err(StoreError::Missing(format!(
            "{where_}: the latest version was {}",
            if destroyed { "destroyed" } else { "deleted" }
        ))),
        Value::Null => Err(StoreError::Missing(format!(
            "{where_}: the secret is empty"
        ))),
        mut other => {
            super::wipe_value(&mut other);
            Err(StoreError::Invalid(format!(
                "{where_}: the secret's data is not an object; is the mount KV version 2?"
            )))
        }
    }
}

impl OpenBao {
    pub fn new(cfg: OpenBaoConfig) -> Result<OpenBao, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(cfg.timeout)
            .connect_timeout(cfg.timeout.min(Duration::from_secs(5)))
            .pool_max_idle_per_host(2)
            .user_agent(concat!("Probeward/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path).map_err(|e| {
                format!(
                    "PROBEWARD_OPENBAO_CA_FILE: cannot read {}: {e}",
                    path.display()
                )
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .ok()
                .filter(|c| !c.is_empty())
                .ok_or("PROBEWARD_OPENBAO_CA_FILE: the file holds no PEM certificate")?;
            b = b.tls_certs_only(certs);
        }
        if let AuthConfig::Cert {
            cert_file,
            key_file,
            ..
        } = &cfg.auth
        {
            let mut pem = Zeroizing::new(std::fs::read(cert_file).map_err(|e| {
                format!(
                    "PROBEWARD_OPENBAO_CLIENT_CERT_FILE: cannot read {}: {e}",
                    cert_file.display()
                )
            })?);
            let key = read_private_text(key_file)
                .map_err(|e| format!("PROBEWARD_OPENBAO_CLIENT_KEY_FILE: {e}"))?;
            pem.push(b'\n');
            pem.extend_from_slice(key.as_bytes());
            let id = reqwest::Identity::from_pem(&pem).map_err(|_| {
                "PROBEWARD_OPENBAO_CLIENT_CERT_FILE and _KEY_FILE do not hold a PEM certificate \
                 and its unencrypted key"
                    .to_owned()
            })?;
            b = b.identity(id);
        }
        let http = b
            .build()
            .map_err(|e| format!("cannot build the OpenBao HTTP client: {e}"))?;
        Ok(OpenBao {
            cfg,
            http,
            token: Mutex::new(None),
        })
    }

    pub fn config(&self) -> &OpenBaoConfig {
        &self.cfg
    }

    fn url(&self, api_path: &str) -> String {
        let base = self.cfg.addr.as_str().trim_end_matches('/');
        format!("{base}/v1/{api_path}")
    }

    fn request(&self, method: reqwest::Method, api_path: &str) -> reqwest::RequestBuilder {
        let mut r = self.http.request(method, self.url(api_path));
        if let Some(ns) = &self.cfg.namespace {
            r = r.header("X-Vault-Namespace", ns);
        }
        r
    }

    /// Send and read the whole answer, at most [`MAX_BODY`] bytes, into memory that is
    /// overwritten when it is dropped.
    async fn send(
        &self,
        r: reqwest::RequestBuilder,
        what: &str,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>), StoreError> {
        let mut resp = r.send().await.map_err(|e| {
            // reqwest's message names the URL, which holds the mount and path but no secret.
            let kind = if e.is_timeout() {
                "no answer in time".to_owned()
            } else if e.is_connect() {
                "connection failed".to_owned()
            } else {
                "request failed".to_owned()
            };
            StoreError::Unreachable(format!("{what}: {kind} ({})", self.cfg.addr))
        })?;
        let status = resp.status();
        let mut body = Zeroizing::new(Vec::new());
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if body.len() + c.len() > MAX_BODY {
                        return Err(StoreError::Invalid(format!(
                            "{what}: the answer is larger than 1 MiB"
                        )));
                    }
                    body.extend_from_slice(&c);
                }
                Ok(None) => break,
                Err(_) => {
                    return Err(StoreError::Unreachable(format!(
                        "{what}: the answer was cut off"
                    )));
                }
            }
        }
        Ok((status, body))
    }

    /// Log in and keep the new token.
    async fn login(&self, now: Timestamp) -> Result<(), StoreError> {
        let token = match &self.cfg.auth {
            AuthConfig::TokenFile { path } => {
                let value = read_private_text(path)
                    .map_err(|e| StoreError::Denied(format!("token file: {e}")))?;
                Token {
                    value,
                    renew_at: None,
                    expires_at: None,
                    renewable: false,
                }
            }
            AuthConfig::AppRole {
                mount,
                role_id,
                secret_id,
            } => {
                let sid = secret_id
                    .secret_id()
                    .await
                    .map_err(|e| StoreError::Denied(format!("AppRole secret id: {e}")))?;
                let body = Zeroizing::new(
                    serde_json::json!({"role_id": role_id, "secret_id": sid.as_str()}).to_string(),
                );
                let r = self
                    .request(reqwest::Method::POST, &format!("auth/{mount}/login"))
                    .header("Content-Type", "application/json")
                    .body(body.as_bytes().to_vec());
                self.login_answer(r, "AppRole login", now).await?
            }
            AuthConfig::Cert { mount, role, .. } => {
                let body = match role {
                    Some(n) => serde_json::json!({ "name": n }),
                    None => serde_json::json!({}),
                };
                let r = self
                    .request(reqwest::Method::POST, &format!("auth/{mount}/login"))
                    .header("Content-Type", "application/json")
                    .body(body.to_string());
                self.login_answer(r, "certificate login", now).await?
            }
        };
        *self.token.lock().await = Some(token);
        Ok(())
    }

    async fn login_answer(
        &self,
        r: reqwest::RequestBuilder,
        what: &str,
        now: Timestamp,
    ) -> Result<Token, StoreError> {
        let (status, body) = self.send(r, what).await?;
        if !status.is_success() {
            return Err(match status_error(status, &body, what) {
                // A login answers 400 for a wrong secret id; it is a refusal all the same.
                StoreError::Invalid(m) if status == StatusCode::BAD_REQUEST => {
                    StoreError::Denied(m)
                }
                e => e,
            });
        }
        let mut v: Value = serde_json::from_slice(&body)
            .map_err(|_| StoreError::Invalid(format!("{what}: the answer is not JSON")))?;
        let auth = v.get_mut("auth").map(Value::take).unwrap_or(Value::Null);
        super::wipe_value(&mut v);
        let value = auth
            .get("client_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.to_owned()))
            .ok_or_else(|| StoreError::Invalid(format!("{what}: no token in the answer")))?;
        let lease = auth
            .get("lease_duration")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let renewable = auth
            .get("renewable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut auth = auth;
        super::wipe_value(&mut auth);
        let (renew_at, expires_at) = schedule(now, lease);
        Ok(Token {
            value,
            renew_at,
            expires_at,
            renewable,
        })
    }

    /// Renew the token if it is due, or log in again if it cannot be renewed. Returns the token.
    async fn token(&self, now: Timestamp) -> Result<Zeroizing<String>, StoreError> {
        let due = {
            let g = self.token.lock().await;
            match g.as_ref() {
                None => Due::Login,
                Some(t) if t.expires_at.is_some_and(|e| now >= e) => Due::Login,
                Some(t) if t.renew_at.is_some_and(|r| now >= r) => {
                    if t.renewable {
                        Due::Renew(t.value.clone())
                    } else {
                        Due::Login
                    }
                }
                Some(t) => return Ok(t.value.clone()),
            }
        };
        match due {
            Due::Login => self.login(now).await?,
            Due::Renew(current) => {
                if !self.renew(&current, now).await {
                    tracing::info!("the OpenBao token could not be renewed; logging in again");
                    self.login(now).await?;
                }
            }
        }
        self.token
            .lock()
            .await
            .as_ref()
            .map(|t| t.value.clone())
            .ok_or_else(|| StoreError::Denied("no token after login".into()))
    }

    /// `true` when the token was renewed for long enough to be worth keeping: a renewal that
    /// gives less than a third of the original lease means the maximum lifetime is near.
    async fn renew(&self, current: &Zeroizing<String>, now: Timestamp) -> bool {
        let r = self
            .request(reqwest::Method::POST, "auth/token/renew-self")
            .header("X-Vault-Token", current.as_str())
            .header("Content-Type", "application/json")
            .body("{}");
        let Ok((status, body)) = self.send(r, "token renewal").await else {
            return false;
        };
        if !status.is_success() {
            return false;
        }
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let lease = v
            .get("auth")
            .and_then(|a| a.get("lease_duration"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut g = self.token.lock().await;
        let Some(t) = g.as_mut() else { return false };
        let previous = t
            .expires_at
            .zip(t.renew_at)
            .map(|(e, r)| ((e - r).num_seconds().max(1) * 3) as u64)
            .unwrap_or(0);
        if lease == 0 || lease * 3 < previous {
            return false;
        }
        let (renew_at, expires_at) = schedule(now, lease);
        t.renew_at = renew_at;
        t.expires_at = expires_at;
        true
    }

    async fn forget_token(&self) {
        *self.token.lock().await = None;
    }

    async fn read_once(
        &self,
        mount: &str,
        path: &str,
        token: &str,
    ) -> Result<Result<Secret, StoreError>, StoreError> {
        let where_ = format!("{mount}/{path}");
        let r = self
            .request(reqwest::Method::GET, &format!("{mount}/data/{path}"))
            .header("X-Vault-Token", token);
        let (status, body) = self.send(r, &where_).await?;
        if status.is_success() {
            return Ok(parse_kv2(&body, &where_));
        }
        if status == StatusCode::NOT_FOUND {
            // A deleted or destroyed latest version is a 404 that still carries its metadata.
            if let Err(e @ StoreError::Missing(_)) = parse_kv2(&body, &where_) {
                return Ok(Err(e));
            }
        }
        Ok(Err(status_error(status, &body, &where_)))
    }
}

enum Due {
    Login,
    Renew(Zeroizing<String>),
}

#[async_trait]
impl SecretStore for OpenBao {
    async fn read(&self, mount: &str, path: &str, now: Timestamp) -> Result<Secret, StoreError> {
        // Checked again here: the reference was checked when saved, but this is the last place
        // before the path goes into a URL.
        check_store_path(mount).map_err(|e| StoreError::Invalid(format!("mount {e}")))?;
        check_store_path(path).map_err(|e| StoreError::Invalid(format!("path {e}")))?;
        let token = self.token(now).await?;
        match self.read_once(mount, path, &token).await? {
            Err(StoreError::Denied(_)) => {
                // The token may have been revoked or the policy changed: one fresh login.
                self.forget_token().await;
                let token = self.token(now).await?;
                self.read_once(mount, path, &token).await?
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t0() -> Timestamp {
        chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
    }

    #[test]
    fn a_kv2_answer_gives_the_inner_data_and_version() {
        let body = serde_json::json!({
            "data": {"data": {"user": "mon", "password": "hunter2"},
                     "metadata": {"version": 3, "deletion_time": "", "destroyed": false}}
        })
        .to_string();
        let s = parse_kv2(body.as_bytes(), "secret/x").unwrap();
        assert_eq!(s.version, Some(3));
        assert_eq!(s.data()["user"], "mon");
        assert!(!format!("{s:?}").contains("hunter2"));
    }

    #[test]
    fn deleted_destroyed_and_v1_answers_are_told_apart() {
        let deleted = serde_json::json!({"data": {"data": null,
            "metadata": {"version": 4, "deletion_time": "2026-01-01T00:00:00Z", "destroyed": false}}});
        let e = parse_kv2(deleted.to_string().as_bytes(), "secret/x").unwrap_err();
        assert!(
            matches!(&e, StoreError::Missing(m) if m.contains("deleted")),
            "{e:?}"
        );
        let destroyed = serde_json::json!({"data": {"data": null,
            "metadata": {"version": 4, "deletion_time": "", "destroyed": true}}});
        let e = parse_kv2(destroyed.to_string().as_bytes(), "secret/x").unwrap_err();
        assert!(
            matches!(&e, StoreError::Missing(m) if m.contains("destroyed")),
            "{e:?}"
        );
        // A KV version 1 mount read through the version 2 path: the value is at the top.
        let v1 = serde_json::json!({"data": {"password": "hunter2"}});
        let e = parse_kv2(v1.to_string().as_bytes(), "secret/x").unwrap_err();
        assert!(!format!("{e:?}").contains("hunter2"));
        assert!(parse_kv2(b"<html>", "secret/x").is_err());
    }

    #[test]
    fn status_codes_map_to_what_they_mean() {
        let b = br#"{"errors":["permission denied"]}"#;
        assert!(matches!(
            status_error(StatusCode::FORBIDDEN, b, "x"),
            StoreError::Denied(m) if m.contains("permission denied")
        ));
        assert!(matches!(
            status_error(StatusCode::NOT_FOUND, b"{\"errors\":[]}", "x"),
            StoreError::Missing(_)
        ));
        assert!(matches!(
            status_error(StatusCode::SERVICE_UNAVAILABLE, b"", "x"),
            StoreError::Unavailable(_)
        ));
        assert!(matches!(
            status_error(StatusCode::from_u16(473).unwrap(), b"", "x"),
            StoreError::Unavailable(_)
        ));
        assert!(matches!(
            status_error(StatusCode::TEMPORARY_REDIRECT, b"", "x"),
            StoreError::Unavailable(m) if m.contains("redirect")
        ));
        let long = format!(r#"{{"errors":["{}\u0007"]}}"#, "a".repeat(1000));
        let m = status_error(StatusCode::BAD_REQUEST, long.as_bytes(), "x").to_string();
        assert!(m.len() < 300 && !m.contains('\u{7}'), "{m}");
    }

    #[test]
    fn tokens_are_renewed_at_two_thirds_of_their_lease() {
        assert_eq!(schedule(t0(), 0), (None, None));
        let (r, e) = schedule(t0(), 3600);
        assert_eq!(r, Some(t0() + TimeDelta::seconds(2400)));
        assert_eq!(e, Some(t0() + TimeDelta::seconds(3600)));
    }
}
