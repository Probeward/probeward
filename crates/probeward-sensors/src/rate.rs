//! The one place that turns counter samples into rates.

use probeward_model::Timestamp;
use serde::{Deserialize, Serialize};

/// A counter reading with the time it was taken and its width. The width matters: a rate
/// is only meaningful between two readings of the same counter, and switching between the
/// 32-bit and 64-bit variants of an OID makes the interval unknown.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CounterSample {
    pub value: u64,
    /// Unix milliseconds.
    pub at_ms: i64,
    pub bits: u8,
}

impl CounterSample {
    pub fn new(value: u64, at: Timestamp, bits: u8) -> Self {
        Self {
            value,
            at_ms: at.timestamp_millis(),
            bits,
        }
    }
}

/// Units per second between two samples, or `None` when the interval has no honest rate:
/// there is no previous sample, the counter width changed, time did not advance, or the
/// counter went backwards (a reset or a wrap; we do not guess which).
pub fn per_second(prev: Option<&CounterSample>, cur: &CounterSample) -> Option<f64> {
    let prev = prev?;
    if prev.bits != cur.bits || cur.value < prev.value {
        return None;
    }
    let dt_ms = cur.at_ms.checked_sub(prev.at_ms)?;
    if dt_ms <= 0 {
        return None;
    }
    Some((cur.value - prev.value) as f64 * 1000.0 / dt_ms as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(value: u64, at_ms: i64, bits: u8) -> CounterSample {
        CounterSample { value, at_ms, bits }
    }

    #[test]
    fn first_sample_has_no_rate() {
        assert_eq!(per_second(None, &s(100, 0, 64)), None);
    }

    #[test]
    fn steady_growth() {
        let r = per_second(Some(&s(1000, 0, 64)), &s(2000, 10_000, 64));
        assert_eq!(r, Some(100.0));
    }

    #[test]
    fn counter_going_backwards_is_unknown() {
        assert_eq!(per_second(Some(&s(5000, 0, 64)), &s(10, 60_000, 64)), None);
        // A 32-bit wrap looks the same and is deliberately not guessed at.
        assert_eq!(
            per_second(Some(&s(4_294_967_000, 0, 32)), &s(500, 60_000, 32)),
            None
        );
    }

    #[test]
    fn unchanged_counter_is_a_zero_rate() {
        assert_eq!(per_second(Some(&s(7, 0, 32)), &s(7, 1000, 32)), Some(0.0));
    }

    #[test]
    fn width_change_and_clock_problems_are_unknown() {
        assert_eq!(per_second(Some(&s(1, 0, 32)), &s(2, 1000, 64)), None);
        assert_eq!(per_second(Some(&s(1, 1000, 64)), &s(2, 1000, 64)), None);
        assert_eq!(per_second(Some(&s(1, 2000, 64)), &s(2, 1000, 64)), None);
    }
}
