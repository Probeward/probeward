use crate::{ChannelDescriptor, ChannelKey, Health, SensorEvent};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Where a poll is aimed. Addresses are stored in a type that can hold IPv6,
/// although M1 only polls IPv4 targets.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PollTarget {
    pub address: IpAddr,
    /// Hostname as entered by the operator, used for TLS SNI and HTTP Host when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

/// One channel's value from one scan.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ChannelValue {
    pub key: ChannelKey,
    /// `None` means "unknown for this interval", e.g. a rate right after a counter reset.
    pub value: Option<f64>,
}

impl ChannelValue {
    pub fn new(key: impl Into<ChannelKey>, value: f64) -> Self {
        Self {
            key: key.into(),
            value: Some(value),
        }
    }
    pub fn unknown(key: impl Into<ChannelKey>) -> Self {
        Self {
            key: key.into(),
            value: None,
        }
    }
}

/// Why a poll failed. A failed poll is a collection failure, never a silent degradation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// No answer within the poll timeout.
    Timeout,
    /// The target refused or could not be reached (connection refused, no route, DNS failure).
    Unreachable,
    /// The credential was rejected.
    AuthFailed,
    /// The target answered, but not in a way the sensor could use.
    Protocol,
    /// The sensor is misconfigured (missing credential, invalid parameter).
    Config,
    /// A fault inside Probeward.
    Internal,
    /// The credential is kept in an external store that could not be read, or no longer has
    /// the secret, and the last value read has expired. A configuration problem of Probeward's
    /// own, not a verdict on the target: the engine counts no failure and pages nobody.
    CredentialUnavailable,
}

/// The result of one poll, as produced by a sensor and consumed by the engine.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum PollOutcome {
    Ok {
        channels: Vec<ChannelValue>,
        /// A verdict the sensor reaches itself, beyond numeric limits: for example an HTTP
        /// status outside the expected set. The engine combines it with limit evaluation
        /// and takes the worse of the two.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verdict: Option<Health>,
        /// Short human-readable summary, shown in the UI and in notifications.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        /// Names and units this poll learnt for channels the templates do not describe (a
        /// plugin's performance data, a script's own result, a push sender). Display only: the
        /// key stays the identity. Defaulted so results stored or buffered by an older build
        /// still read.
        #[serde(default, skip_serializing_if = "<[ChannelDescriptor]>::is_empty")]
        descriptors: Box<[ChannelDescriptor]>,
        /// Messages the poll wants kept for the sensor's page (see [`crate::SensorEvent`]).
        /// Defaulted so results stored or buffered by an older build still read. Like
        /// `descriptors`, a boxed slice rather than a `Vec`: almost every poll has none, an empty
        /// one does not allocate, and the smaller size keeps `PollOutput` small enough to be the
        /// error of the sensors' helper functions (clippy's `result_large_err`).
        #[serde(default, skip_serializing_if = "<[SensorEvent]>::is_empty")]
        events: Box<[SensorEvent]>,
    },
    Failed {
        kind: FailureKind,
        message: String,
    },
}

impl PollOutcome {
    pub fn failed(kind: FailureKind, message: impl Into<String>) -> Self {
        PollOutcome::Failed {
            kind,
            message: message.into(),
        }
    }
    pub fn is_ok(&self) -> bool {
        matches!(self, PollOutcome::Ok { .. })
    }
}
