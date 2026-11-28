use crate::vault::VaultError;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors from the store. Messages name objects by id and never carry credential material.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{entity} {id} not found")]
    NotFound { entity: &'static str, id: String },
    /// Optimistic concurrency: the row changed since the caller read it.
    #[error(
        "{entity} {id} was changed by someone else (expected version {expected}); reload and retry"
    )]
    VersionConflict {
        entity: &'static str,
        id: String,
        expected: i64,
    },
    /// A uniqueness rule or state rule would be broken (duplicate name, second open incident, ...).
    #[error("{0}")]
    Conflict(String),
    /// The request itself is invalid (cycle in the group tree, out-of-range setting, ...).
    #[error("{0}")]
    Invalid(String),
    #[error("credential {id} is still used by {count} object(s)")]
    InUse { id: String, count: i64 },
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("stored {what} could not be decoded: {reason}")]
    Decode { what: &'static str, reason: String },
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("database migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl Error {
    pub(crate) fn not_found(entity: &'static str, id: impl ToString) -> Self {
        Error::NotFound {
            entity,
            id: id.to_string(),
        }
    }

    pub(crate) fn decode(what: &'static str, reason: impl ToString) -> Self {
        Error::Decode {
            what,
            reason: reason.to_string(),
        }
    }

    /// The PostgreSQL error code, if this came from the server.
    pub fn sql_state(&self) -> Option<String> {
        match self {
            Error::Database(sqlx::Error::Database(db)) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    }
}

pub(crate) const UNIQUE_VIOLATION: &str = "23505";
pub(crate) const FOREIGN_KEY_VIOLATION: &str = "23503";

/// Turn a unique violation into `Error::Conflict` with a readable message; pass anything else on.
pub(crate) fn on_unique(e: sqlx::Error, message: impl FnOnce() -> String) -> Error {
    match &e {
        sqlx::Error::Database(db) if db.code().as_deref() == Some(UNIQUE_VIOLATION) => {
            Error::Conflict(message())
        }
        _ => Error::Database(e),
    }
}

/// Turn a foreign-key violation into `Error::Invalid` with a readable message.
pub(crate) fn on_foreign_key(e: Error, message: impl FnOnce() -> String) -> Error {
    match &e {
        Error::Database(sqlx::Error::Database(db))
            if db.code().as_deref() == Some(FOREIGN_KEY_VIOLATION) =>
        {
            Error::Invalid(message())
        }
        _ => e,
    }
}
