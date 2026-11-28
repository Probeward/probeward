use serde::{Deserialize, Serialize};

/// Health as measured by the last successful poll, evaluated against limits and value maps.
/// Operator handling (acknowledge, pause, suppression, simulation) never changes it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Up,
    Warning,
    Down,
}

impl Health {
    /// The worse of two health values.
    pub fn worst(self, other: Health) -> Health {
        self.max(other)
    }
}

/// How current the observation is. Shown next to health, specified apart from it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// The last poll succeeded and is recent.
    Fresh,
    /// The last poll failed. The last good value stays visible with its age.
    CollectionFailure,
    /// Never sampled, stale, or the probe stopped reporting. Always carries a reason.
    Unknown,
}
