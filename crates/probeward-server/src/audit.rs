//! The one way handlers write the audit log.
//!
//! Every configuration change, control action, login, logout and setup goes through
//! [`Audit`]. Before and after images are passed through [`redact`], which blanks every field
//! whose name says it holds a secret, so a handler that passes a whole object cannot leak one.
//! Credential handlers never pass values in the first place; redaction is the second guard.
//!
//! Where the store lets the change and the audit entry share a transaction, use
//! [`Audit::write_with`]; otherwise [`Audit::write`] right after the change.

use crate::auth::Ctx;
use crate::error::ApiResult;
use crate::state::AppState;
use probeward_store::{Actor, NewAuditEntry, append_audit_with};
use serde_json::{Map, Value};
use sqlx::PgExecutor;

/// Field names whose values are never written to the audit log.
const SECRET_KEYS: &[&str] = &[
    "password",
    "new_password",
    "current_password",
    "password_hash",
    "community",
    "auth_password",
    "priv_password",
    "private_key",
    "passphrase",
    "secret",
    "value",
    "token",
    "code",
    "recovery_code",
    "totp_secret",
];

pub const REDACTED: &str = "<redacted>";

/// Replace the value of every secret-named field, at any depth.
pub fn redact(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| {
                    if SECRET_KEYS.contains(&k.as_str()) && !v.is_null() {
                        (k, Value::String(REDACTED.into()))
                    } else {
                        (k, redact(v))
                    }
                })
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(redact).collect()),
        other => other,
    }
}

/// An audit entry under construction.
#[derive(Clone, Debug)]
pub struct Audit {
    entry: NewAuditEntry,
}

impl Audit {
    /// `action` is a verb phrase in snake case (`group.create`, `user.password_reset`).
    pub fn new(
        state: &AppState,
        ctx: &Ctx,
        action: &str,
        object_type: &str,
        object_id: Option<String>,
    ) -> Self {
        Audit {
            entry: NewAuditEntry {
                at: state.now(),
                actor: ctx.actor(),
                action: action.to_owned(),
                object_type: object_type.to_owned(),
                object_id,
                before: None,
                after: None,
                source_ip: ctx.ip,
            },
        }
    }

    pub fn actor(mut self, actor: Actor) -> Self {
        self.entry.actor = actor;
        self
    }

    pub fn before(mut self, v: impl serde::Serialize) -> Self {
        self.entry.before = serde_json::to_value(v).ok().map(redact);
        self
    }

    pub fn after(mut self, v: impl serde::Serialize) -> Self {
        self.entry.after = serde_json::to_value(v).ok().map(redact);
        self
    }

    pub async fn write(self, state: &AppState, ctx: &Ctx) -> ApiResult<()> {
        state.store.audit().append(&self.entry).await?;
        ctx.mark_audited();
        Ok(())
    }

    /// Write inside the caller's transaction.
    pub async fn write_with<'e>(self, exec: impl PgExecutor<'e>, ctx: &Ctx) -> ApiResult<()> {
        append_audit_with(exec, &self.entry).await?;
        ctx.mark_audited();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_are_redacted_at_any_depth() {
        let v = redact(json!({
            "name": "core switch",
            "password": "hunter2-marker",
            "nested": [{"community": "public-marker", "kind": "snmp_v2c"}],
            "passphrase": null
        }));
        let s = v.to_string();
        assert!(!s.contains("marker"));
        assert!(s.contains("core switch"));
        assert_eq!(v["passphrase"], Value::Null);
    }
}
