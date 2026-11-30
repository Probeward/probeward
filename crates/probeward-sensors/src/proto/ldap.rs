//! LDAP client behind a trait: connect (plain, StartTLS or LDAPS), bind, one search.
//!
//! The protocol itself is the `ldap3` crate, with its rustls backend and the ring provider the
//! rest of the workspace uses. What is ours is the certificate decision (the pin, or the
//! operating system's trust store, or neither, as in the HTTP sensors), the name a certificate is
//! checked against when the connection goes to an address, and how failures are worded.

use crate::error::{ProtoError, io_error};
use crate::proto::tls::{ChainSlot, capturing_config_for, handshake_error};
use async_trait::async_trait;
use ldap3::{LdapConnAsync, LdapConnSettings, LdapError, ResultEntry, Scope, SearchEntry};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LdapSecurity {
    /// Clear text. Credentials cross the network as they are.
    None,
    /// Plain connection upgraded with the StartTLS operation before anything is bound.
    StartTls,
    /// TLS from the first byte (`ldaps`).
    Ldaps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LdapScope {
    Base,
    OneLevel,
    Subtree,
}

#[derive(Clone)]
pub struct LdapBind {
    pub dn: String,
    pub password: String,
}

impl fmt::Debug for LdapBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LdapBind(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub struct LdapRequest {
    pub server: SocketAddr,
    pub security: LdapSecurity,
    /// The name the certificate has to be valid for, and the name sent for SNI. The address of
    /// the server when it is `None`.
    pub server_name: Option<String>,
    pub verify_tls: bool,
    /// Normalised SHA-256 fingerprint of the one certificate to trust.
    pub tls_fingerprint: Option<String>,
    /// `None` searches without binding, which is anonymous.
    pub bind: Option<LdapBind>,
    pub base: String,
    pub scope: LdapScope,
    pub filter: String,
    /// Attributes to fetch; empty fetches none, which is all a count needs.
    pub attributes: Vec<String>,
    pub size_limit: u32,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LdapEntry {
    pub dn: String,
    /// Requested attributes with their text values, under the names the server sent them.
    pub attributes: HashMap<String, Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct LdapResponse {
    /// Until the connection, and its TLS, were ready.
    pub connect: Duration,
    /// Everything from the first byte sent until the answer was read.
    pub total: Duration,
    /// Entries the search returned; with `size_limit_hit` it is the limit, not the real number.
    pub entries: usize,
    /// The first entries, up to [`KEPT_ENTRIES`], with the attributes asked for.
    pub sample: Vec<LdapEntry>,
    /// The server stopped at the size limit.
    pub size_limit_hit: bool,
    /// The search base does not exist.
    pub base_missing: bool,
    /// The certificates the server presented, leaf first, DER encoded; empty without TLS.
    pub peer_chain: Vec<Vec<u8>>,
}

/// How many entries of a result are kept for the sensor to look at.
pub const KEPT_ENTRIES: usize = 1000;

#[async_trait]
pub trait LdapClient: Send + Sync {
    async fn search(&self, req: &LdapRequest) -> Result<LdapResponse, ProtoError>;
}

pub struct SystemLdap;

fn host_text(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => a.ip().to_string(),
        SocketAddr::V6(a) => format!("[{}]", a.ip()),
    }
}

/// Words for what the library reports. `what` says what was being done.
fn map_error(e: &LdapError, what: &str, req: &LdapRequest) -> ProtoError {
    match e {
        LdapError::LdapResult { result } => {
            let diag = if result.text.is_empty() {
                String::new()
            } else {
                format!(" ({})", result.text.trim())
            };
            match result.rc {
                49 => ProtoError::auth(format!(
                    "the server refused the bind: invalid credentials{diag}; check the name and \
                     password in the credential (LDAP result 49)"
                )),
                50 => ProtoError::auth(format!(
                    "the account is not allowed to {what} (insufficient access, LDAP result 50){diag}"
                )),
                53 | 7 | 8 | 13 => ProtoError::protocol(format!(
                    "the server will not {what} like this (LDAP result {}){diag}; it may require \
                     TLS or a different kind of bind",
                    result.rc
                )),
                rc => ProtoError::protocol(format!(
                    "the server refused to {what}: LDAP result {rc}{diag}"
                )),
            }
        }
        LdapError::Timeout { .. } => ProtoError::timeout(format!(
            "{} did not finish within {} ms ({what})",
            req.server,
            req.timeout.as_millis()
        )),
        LdapError::Io { source } => {
            let text = crate::proto::http::error_chain(source);
            let lower = text.to_ascii_lowercase();
            if req.security != LdapSecurity::None
                && (lower.contains("certificate")
                    || lower.contains("tls")
                    || lower.contains("handshake")
                    || lower.contains("corrupt message")
                    || text.contains(crate::proto::pin::MISMATCH_MARK))
            {
                handshake_error(&text)
            } else {
                io_error(&format!("connect to {}", req.server), source)
            }
        }
        other => ProtoError::protocol(format!("LDAP error while trying to {what}: {other}")),
    }
}

fn read_entry(re: ResultEntry, wanted: bool) -> Option<LdapEntry> {
    if !wanted {
        return Some(LdapEntry::default());
    }
    // The library panics on an entry it cannot parse. A server must not be able to take the
    // poll down with one, so that becomes a missing entry.
    let parsed = std::panic::catch_unwind(AssertUnwindSafe(|| SearchEntry::construct(re))).ok()?;
    Some(LdapEntry {
        dn: parsed.dn,
        attributes: parsed.attrs,
    })
}

#[async_trait]
impl LdapClient for SystemLdap {
    async fn search(&self, req: &LdapRequest) -> Result<LdapResponse, ProtoError> {
        let started = Instant::now();
        let slot = ChainSlot::default();
        let work = run(req, slot.clone(), started);
        let mut out = match tokio::time::timeout(req.timeout, work).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "{} did not finish within {} ms",
                req.server,
                req.timeout.as_millis()
            ))),
        };
        if let Err(e) = out {
            // A refused certificate is explained, and offered as a pin, here and not in the
            // sensor: only this layer knows the address and the name that were used.
            let name = req.server_name.clone();
            out = Err(crate::proto::pin::explain_refused_certificate(
                e,
                req.tls_fingerprint.is_some(),
                req.server,
                name.as_deref(),
                req.timeout,
            )
            .await);
        }
        let mut resp = out?;
        resp.peer_chain = slot.take();
        Ok(resp)
    }
}

async fn run(
    req: &LdapRequest,
    slot: ChainSlot,
    started: Instant,
) -> Result<LdapResponse, ProtoError> {
    let scheme = if req.security == LdapSecurity::Ldaps {
        "ldaps"
    } else {
        "ldap"
    };
    let url = format!(
        "{scheme}://{}:{}",
        host_text(&req.server),
        req.server.port()
    );
    let mut settings = LdapConnSettings::new().set_conn_timeout(req.timeout);
    if req.security != LdapSecurity::None {
        let name = match &req.server_name {
            Some(n) => ServerName::try_from(n.clone())
                .map_err(|_| ProtoError::config(format!("{n:?} is not a valid server name")))?,
            None => ServerName::IpAddress(req.server.ip().into()),
        };
        let config = capturing_config_for(
            req.verify_tls,
            req.tls_fingerprint.as_deref(),
            slot,
            &[],
            Some(name),
            Vec::new(),
        )
        .map_err(ProtoError::internal)?;
        settings = settings
            .set_config(Arc::new(config))
            .set_starttls(req.security == LdapSecurity::StartTls);
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| map_error(&e, "connect", req))?;
    ldap3::drive!(conn);
    let connect = started.elapsed();

    if let Some(b) = &req.bind {
        ldap.simple_bind(&b.dn, &b.password)
            .await
            .and_then(|r| r.success())
            .map_err(|e| map_error(&e, "bind", req))?;
    }

    let scope = match req.scope {
        LdapScope::Base => Scope::Base,
        LdapScope::OneLevel => Scope::OneLevel,
        LdapScope::Subtree => Scope::Subtree,
    };
    // "1.1" asks for no attributes at all, which is all a count needs.
    let attrs: Vec<&str> = if req.attributes.is_empty() {
        vec!["1.1"]
    } else {
        req.attributes.iter().map(String::as_str).collect()
    };
    let limit = i32::try_from(req.size_limit).unwrap_or(i32::MAX);
    ldap.with_search_options(ldap3::SearchOptions::new().sizelimit(limit));
    let found = ldap
        .search(&req.base, scope, &req.filter, attrs)
        .await
        .map_err(|e| map_error(&e, "search", req))?;
    let ldap3::SearchResult(raw, result) = found;
    let _ = ldap.unbind().await;
    let total = started.elapsed();

    let (mut size_limit_hit, mut base_missing) = (false, false);
    match result.rc {
        // 10 is a referral: the entries that came back are still the answer.
        0 | 10 => {}
        4 => size_limit_hit = true,
        32 => base_missing = true,
        _ => {
            return Err(map_error(&LdapError::LdapResult { result }, "search", req));
        }
    }
    let wanted = !req.attributes.is_empty();
    let entries = raw.len();
    let sample = raw
        .into_iter()
        .take(KEPT_ENTRIES)
        .filter_map(|e| read_entry(e, wanted))
        .collect();
    Ok(LdapResponse {
        connect,
        total,
        entries,
        sample,
        size_limit_hit,
        base_missing,
        peer_chain: Vec::new(),
    })
}
