//! External secret stores: credentials that are references to a secret kept elsewhere.
//!
//! A credential in the vault is either a value or a [`CredentialReference`]. A reference is
//! resolved at poll time through a [`SecretStore`] (OpenBao today, see [`openbao`]) and the
//! answer is cached in memory by the [`Resolver`]: re-read after `refresh`, and kept for at most
//! `lifetime` when the store cannot be read. Nothing read from a store is written to the
//! database, a log, an event, an export or an API answer, and errors name the store, the mount,
//! the path and the keys, never a value.
//!
//! The core resolves the references of its own sensors and of notifications. A remote probe that
//! says it can resolves the references of its sensors itself, with its own identity, so the core
//! never sees those secrets; for an older probe the core resolves and ships the value as before.

pub mod config;
mod credentials;
pub mod openbao;
mod resolver;

pub use config::{AuthConfig, OpenBaoConfig, SecretIdSource};
pub use credentials::{CredentialError, VaultSecretId, credential, resolver_from};
pub use resolver::{ResolveError, Resolved, Resolver};

use async_trait::async_trait;
use probeward_model::CredentialReference;
use serde_json::{Map, Value};
use std::fmt;

/// One secret as a store returned it: its keys and values. The strings are overwritten when it is
/// dropped, and `Debug` shows only the keys' count.
pub struct Secret {
    data: Map<String, Value>,
    /// The store's version of the secret, when it has one.
    pub version: Option<u64>,
}

impl Secret {
    pub fn new(data: Map<String, Value>, version: Option<u64>) -> Secret {
        Secret { data, version }
    }

    pub fn data(&self) -> &Map<String, Value> {
        &self.data
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} keys, <redacted>)", self.data.len())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe_map(&mut self.data);
    }
}

/// Overwrite the strings of a JSON map in place, as far as `serde_json` allows.
pub(crate) fn wipe_map(m: &mut Map<String, Value>) {
    for v in m.values_mut() {
        wipe_value(v);
    }
}

pub(crate) fn wipe_value(v: &mut Value) {
    match v {
        Value::String(s) => zeroize::Zeroize::zeroize(s),
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(m) => wipe_map(m),
        _ => {}
    }
}

/// Why a store could not give a secret. No variant carries a value from the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The store could not be reached or did not answer in time.
    Unreachable(String),
    /// The store is sealed, or is a standby that cannot serve reads.
    Unavailable(String),
    /// Probeward's login was refused, or its token may not read the path.
    Denied(String),
    /// The path holds no secret: never written, deleted or destroyed.
    Missing(String),
    /// The store answered in a way that cannot be used.
    Invalid(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Unreachable(m) => write!(f, "cannot reach the store: {m}"),
            StoreError::Unavailable(m) => write!(f, "the store cannot serve reads: {m}"),
            StoreError::Denied(m) => write!(f, "the store refused: {m}"),
            StoreError::Missing(m) => write!(f, "no secret there: {m}"),
            StoreError::Invalid(m) => write!(f, "unexpected answer from the store: {m}"),
        }
    }
}

/// Something that holds secrets. `now` is the caller's clock, used for the store's own token
/// lifetimes, so that behaviour over time can be tested.
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn read(
        &self,
        mount: &str,
        path: &str,
        now: probeward_model::Timestamp,
    ) -> Result<Secret, StoreError>;
}

/// Where a reference points, for messages: `openbao:secret/probeward/site-a`.
pub fn location(r: &CredentialReference) -> String {
    format!("{}:{}/{}", r.store.as_str(), r.mount, r.path)
}
