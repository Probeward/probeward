//! Notifications: the versioned payload, its human-readable renderings, the channels and the
//! delivery worker.
//!
//! The engine loop's journal writer stores each notification as an event plus one delivery
//! per destination in one transaction, then wakes the [`worker::DeliveryWorker`]. The worker
//! claims due deliveries with a lease, sends them through a [`transport::Transport`] and
//! records the outcome only while its lease still holds, so a worker that stalled past its
//! lease cannot overwrite the result of the one that took over. Every status change goes to
//! the timeline and to live clients. Delivery status never touches sensor health.

pub mod payload;
pub mod render;
pub mod transport;
pub mod worker;

use crate::state::AppState;
use probeward_model::{Credential, CredentialId};
use probeward_store::{Destination, DestinationKind};
use transport::{Secret, SendError, SmtpLogin, Target};

/// Webhook config key naming a secret credential used to sign each request.
pub const SIGNING_CREDENTIAL_KEY: &str = "signing_credential_id";

/// Take a credential out of the vault for sending. The plain strings move into [`Secret`]s,
/// which zeroise their buffers when dropped.
async fn reveal(state: &AppState, id: CredentialId) -> Result<Credential, SendError> {
    use crate::extstore::CredentialError;
    match crate::extstore::credential(&state.vault, &state.secrets, id, state.now()).await {
        Ok(c) => Ok(c),
        Err(CredentialError::Store(probeward_store::Error::NotFound { .. })) => Err(
            SendError::permanent("the destination's credential no longer exists"),
        ),
        // The store may answer again before the retries run out.
        Err(e @ CredentialError::Unavailable(_)) => Err(SendError::transient(e.to_string())),
        Err(CredentialError::Store(e)) => Err(SendError::transient(format!(
            "cannot read the credential vault: {}",
            e.sql_state()
                .map(|s| format!("database error {s}"))
                .unwrap_or_else(|| "vault error".into())
        ))),
    }
}

fn secret_of(c: Credential, what: &str) -> Result<Secret, SendError> {
    match c {
        Credential::Secret { value } => Ok(Secret::new(value)),
        other => Err(SendError::permanent(format!(
            "the {what} credential is a {} credential; a secret credential is needed",
            other.kind()
        ))),
    }
}

/// Everything needed to send to `destination`: its secrets, and for email the SMTP server.
pub async fn resolve_target(
    state: &AppState,
    destination: Destination,
) -> Result<Target, SendError> {
    let mut target = Target {
        secret: None,
        signing_key: None,
        smtp: None,
        smtp_login: None,
        destination,
    };
    let d = &target.destination;
    match d.kind {
        DestinationKind::Email => {
            let smtp = state.store.settings().smtp().await.map_err(|_| {
                SendError::transient("cannot read the SMTP settings from the database")
            })?;
            let login_id = d
                .credential_id
                .or_else(|| smtp.as_ref().and_then(|s| s.credential_id));
            if let Some(id) = login_id {
                match reveal(state, id).await? {
                    Credential::Smtp { username, password } => {
                        target.smtp_login = Some(SmtpLogin {
                            username: Secret::new(username),
                            password: Secret::new(password),
                        });
                    }
                    other => {
                        return Err(SendError::permanent(format!(
                            "the SMTP login credential is a {} credential; an smtp credential is needed",
                            other.kind()
                        )));
                    }
                }
            }
            target.smtp = smtp;
        }
        DestinationKind::Webhook
        | DestinationKind::Discord
        | DestinationKind::Telegram
        | DestinationKind::Slack
        | DestinationKind::Teams => {
            let id = d
                .credential_id
                .ok_or_else(|| SendError::permanent("the destination has no credential"))?;
            let signing = d
                .config
                .get(SIGNING_CREDENTIAL_KEY)
                .and_then(|v| v.as_str())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(CredentialId);
            let kind = d.kind;
            target.secret = Some(secret_of(reveal(state, id).await?, kind.as_str())?);
            if let (DestinationKind::Webhook, Some(sid)) = (kind, signing) {
                target.signing_key = Some(secret_of(reveal(state, sid).await?, "signing")?);
            }
        }
    }
    Ok(target)
}
