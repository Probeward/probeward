use probeward_model::{FailureKind, PollOutcome};
use std::fmt;

/// A protocol-level failure, already classified the way the engine wants it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtoError {
    pub kind: FailureKind,
    pub message: String,
}

impl ProtoError {
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Timeout, message)
    }
    pub fn unreachable(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Unreachable, message)
    }
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(FailureKind::AuthFailed, message)
    }
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Protocol, message)
    }
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Config, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Internal, message)
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtoError {}

impl From<ProtoError> for PollOutcome {
    fn from(e: ProtoError) -> Self {
        PollOutcome::Failed {
            kind: e.kind,
            message: e.message,
        }
    }
}

/// Classify an I/O error from a connect or read.
pub(crate) fn io_error(what: &str, e: &std::io::Error) -> ProtoError {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::TimedOut => ProtoError::timeout(format!("{what}: timed out")),
        K::ConnectionRefused => ProtoError::unreachable(format!("{what}: connection refused")),
        // Network and host unreachable have no stable ErrorKind on every platform.
        _ => ProtoError::unreachable(format!("{what}: {e}")),
    }
}
