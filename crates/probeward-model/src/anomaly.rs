use serde::{Deserialize, Serialize};

/// Number of 5-minute slots in a UTC week: the length of every stored band profile.
pub const SLOTS_PER_WEEK: usize = 7 * 24 * 12;

/// Which side of the usual range counts as an anomaly.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyDirection {
    #[default]
    Off,
    Above,
    Below,
    Both,
}

/// How wide the usual range is, as a multiple of the scaled median absolute deviation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Low,
    #[default]
    Medium,
    High,
}

impl Sensitivity {
    /// The band half-width in scaled MADs: higher sensitivity, narrower band.
    pub fn k(self) -> f64 {
        match self {
            Sensitivity::Low => 6.0,
            Sensitivity::Medium => 4.5,
            Sensitivity::High => 3.0,
        }
    }
}

/// Anomaly detection for one channel. Anomalies are visible as a warning but never page, never
/// open an incident and never reach derived sensors.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct AnomalySettings {
    #[serde(default)]
    pub direction: AnomalyDirection,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    /// The band is never narrower than this on either side of the usual value, in the channel's
    /// unit, so a nearly idle channel does not flag every small wobble.
    #[serde(default)]
    pub min_deviation: f64,
    /// An anomaly starts when at least `persist_n` of the last `persist_m` evaluated polls fell
    /// outside the band, and ends when fewer do.
    #[serde(default = "default_persist_n")]
    pub persist_n: u8,
    #[serde(default = "default_persist_m")]
    pub persist_m: u8,
}

fn default_persist_n() -> u8 {
    3
}

fn default_persist_m() -> u8 {
    5
}

impl Default for AnomalySettings {
    fn default() -> Self {
        AnomalySettings {
            direction: AnomalyDirection::Off,
            sensitivity: Sensitivity::Medium,
            min_deviation: 0.0,
            persist_n: default_persist_n(),
            persist_m: default_persist_m(),
        }
    }
}

impl AnomalySettings {
    pub fn is_off(&self) -> bool {
        self.direction == AnomalyDirection::Off
    }

    /// Settings the API and config import accept.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.min_deviation.is_finite() || self.min_deviation < 0.0 {
            return Err("min_deviation must be a finite number, zero or more");
        }
        if self.persist_m == 0 || self.persist_m > 20 {
            return Err("persist_m must be between 1 and 20");
        }
        if self.persist_n == 0 || self.persist_n > self.persist_m {
            return Err("persist_n must be between 1 and persist_m");
        }
        Ok(())
    }
}

/// How the band of a channel was learnt.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineMode {
    /// Per 5-minute slot of the UTC week.
    Weekly,
    /// Per 5-minute slot of the UTC day, while there are too few weeks for a weekly profile.
    Daily,
    /// Not enough usable history yet; the channel is not evaluated.
    Learning,
}

/// The usual range of one channel for the current 5-minute slot, as the runtime hands it to the
/// engine. Values are in the channel's unit.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BandState {
    Learning {
        /// Days of usable history so far.
        learned_days: u16,
    },
    Band {
        mode: BaselineMode,
        lower: f64,
        usual: f64,
        upper: f64,
    },
}

/// Which side of the band a value fell on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Breach {
    Above,
    Below,
}

/// Whether a value breaches a band under the given direction. Bounds are exclusive, as with limits.
pub fn breach(value: f64, lower: f64, upper: f64, direction: AnomalyDirection) -> Option<Breach> {
    let above = matches!(direction, AnomalyDirection::Above | AnomalyDirection::Both);
    let below = matches!(direction, AnomalyDirection::Below | AnomalyDirection::Both);
    if above && value > upper {
        Some(Breach::Above)
    } else if below && value < lower {
        Some(Breach::Below)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breach_respects_direction_and_exclusive_bounds() {
        assert_eq!(breach(10.0, 1.0, 10.0, AnomalyDirection::Both), None);
        assert_eq!(
            breach(10.1, 1.0, 10.0, AnomalyDirection::Both),
            Some(Breach::Above)
        );
        assert_eq!(breach(10.1, 1.0, 10.0, AnomalyDirection::Below), None);
        assert_eq!(
            breach(0.5, 1.0, 10.0, AnomalyDirection::Below),
            Some(Breach::Below)
        );
        assert_eq!(breach(0.5, 1.0, 10.0, AnomalyDirection::Off), None);
    }

    #[test]
    fn defaults_and_validation() {
        let s: AnomalySettings = serde_json::from_str(r#"{"direction":"both"}"#).unwrap();
        assert_eq!(s.persist_n, 3);
        assert_eq!(s.persist_m, 5);
        assert!(s.validate().is_ok());
        let bad = AnomalySettings { persist_n: 6, ..s };
        assert!(bad.validate().is_err());
        let bad = AnomalySettings {
            min_deviation: f64::NAN,
            ..s
        };
        assert!(bad.validate().is_err());
    }
}
