use crate::Health;
use serde::{Deserialize, Serialize};

/// Warning and error limits for one channel. Any bound may be absent.
///
/// A value beyond an error bound is `Down`; beyond a warning bound is `Warning`; else `Up`.
/// Bounds are exclusive: a value equal to the bound is still inside it.
#[derive(Clone, Copy, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_max: Option<f64>,
}

impl Limits {
    pub fn is_empty(&self) -> bool {
        *self == Limits::default()
    }
}

/// Evaluate a value against limits. NaN is treated as `Up` here; a sensor that cannot
/// produce a value must report the channel value as absent instead.
pub fn evaluate_limits(value: f64, limits: &Limits) -> Health {
    if limits.error_max.is_some_and(|m| value > m) || limits.error_min.is_some_and(|m| value < m) {
        Health::Down
    } else if limits.warn_max.is_some_and(|m| value > m)
        || limits.warn_min.is_some_and(|m| value < m)
    {
        Health::Warning
    } else {
        Health::Up
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_are_exclusive_and_error_wins() {
        let l = Limits {
            warn_max: Some(80.0),
            error_max: Some(90.0),
            ..Default::default()
        };
        assert_eq!(evaluate_limits(80.0, &l), Health::Up);
        assert_eq!(evaluate_limits(80.1, &l), Health::Warning);
        assert_eq!(evaluate_limits(90.0, &l), Health::Warning);
        assert_eq!(evaluate_limits(90.1, &l), Health::Down);
        let l = Limits {
            warn_min: Some(20.0),
            error_min: Some(10.0),
            ..Default::default()
        };
        assert_eq!(evaluate_limits(20.0, &l), Health::Up);
        assert_eq!(evaluate_limits(15.0, &l), Health::Warning);
        assert_eq!(evaluate_limits(5.0, &l), Health::Down);
        assert_eq!(evaluate_limits(1e9, &Limits::default()), Health::Up);
    }
}
