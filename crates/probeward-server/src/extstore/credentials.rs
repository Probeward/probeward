//! The one way the core gets a credential's value: from the vault, or through the resolver when
//! the vault holds a reference.

use super::Resolver;
use probeward_model::{Credential, CredentialId, Timestamp};
use probeward_store::vault::{Stored, Vault};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Why a credential's value could not be had.
#[derive(Debug)]
pub enum CredentialError {
    /// The vault or the database failed, or the credential does not exist.
    Store(probeward_store::Error),
    /// The credential is a reference that cannot be resolved now. The message names the
    /// location and the cause, never a value.
    Unavailable(String),
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredentialError::Store(e) => write!(f, "{e}"),
            CredentialError::Unavailable(m) => {
                write!(
                    f,
                    "the credential cannot be read from its external store: {m}"
                )
            }
        }
    }
}

impl From<probeward_store::Error> for CredentialError {
    fn from(e: probeward_store::Error) -> Self {
        CredentialError::Store(e)
    }
}

/// The value of credential `id` as of `now`. A reference read from the store just now has the
/// time noted on the credential (never the value).
pub async fn credential(
    vault: &Vault,
    secrets: &Resolver,
    id: CredentialId,
    now: Timestamp,
) -> Result<Credential, CredentialError> {
    match vault.load(id).await? {
        Stored::Held(c) => Ok(c),
        Stored::Reference(r) => {
            let res = secrets
                .resolve(&r, now)
                .await
                .map_err(|e| CredentialError::Unavailable(e.0))?;
            if !res.stale
                && res.read_at == now
                && let Err(e) = vault.mark_resolved(id, now).await
            {
                tracing::debug!(credential = %id, error = %e, "cannot note when a credential was read");
            }
            Ok(res.credential)
        }
    }
}

/// The AppRole secret id kept as a `secret` credential in the vault, named by
/// `PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL`. Read at every login, so a new value saved in the
/// vault is used at the next one.
pub struct VaultSecretId {
    pub vault: Arc<Vault>,
    pub name: String,
}

#[async_trait::async_trait]
impl super::SecretIdSource for VaultSecretId {
    async fn secret_id(&self) -> Result<Zeroizing<String>, String> {
        let metas = self.vault.list().await.map_err(|e| e.to_string())?;
        let m = metas
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&self.name))
            .ok_or_else(|| {
                format!(
                    "PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL: there is no credential named {:?}",
                    self.name
                )
            })?;
        match self.vault.reveal(m.id).await.map_err(|e| e.to_string())? {
            Credential::Secret { value } => Ok(Zeroizing::new(value)),
            other => Err(format!(
                "PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL: {:?} is a {} credential, not a secret",
                self.name,
                other.kind()
            )),
        }
    }
}

/// The resolver for this process from the `PROBEWARD_OPENBAO_*` settings, or one with no store
/// when they are not set. `vault` is given on the core, where the secret id may be kept in it.
pub fn resolver_from(
    get: &dyn Fn(&str) -> Option<String>,
    vault: Option<Arc<Vault>>,
) -> Result<Resolver, String> {
    let from_vault = vault.map(|v| {
        move |name: String| -> Arc<dyn super::SecretIdSource> {
            Arc::new(VaultSecretId {
                vault: v.clone(),
                name,
            })
        }
    });
    let cfg = super::OpenBaoConfig::from_lookup(
        get,
        from_vault
            .as_ref()
            .map(|f| f as &dyn Fn(String) -> Arc<dyn super::SecretIdSource>),
    )?;
    let Some(cfg) = cfg else {
        return Ok(Resolver::none());
    };
    let (refresh, lifetime) = (cfg.refresh, cfg.lifetime);
    tracing::info!(addr = %cfg.addr, auth = ?cfg.auth, "credentials may be read from OpenBao");
    let store = super::openbao::OpenBao::new(cfg)?;
    Ok(Resolver::new(Some(Arc::new(store)), refresh, lifetime))
}
