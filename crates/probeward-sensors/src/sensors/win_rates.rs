//! Rates from the raw performance counter classes (`Win32_PerfRawData_*`), shared by the
//! Windows sensors that report them.
//!
//! The formatted classes need two samples inside one WMI session and every poll is a new
//! session, so the sensors keep the raw counters between polls and divide by the time the
//! target itself stamped on them. [`crate::rate`] does the division.

use crate::proto::winrm::WmiObject;
use crate::rate::{CounterSample, per_second};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The properties every raw performance class carries, for the sensors' `SELECT` lists.
pub(crate) const CLOCK_PROPERTIES: &str =
    "Timestamp_Sys100NS,Timestamp_PerfTime,Frequency_PerfTime";

/// When the target took a sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clock {
    /// The target's wall clock in milliseconds, from `Timestamp_Sys100NS`.
    pub at_ms: i64,
    /// Milliseconds since the target started, from `Timestamp_PerfTime` over
    /// `Frequency_PerfTime`. It starts again at zero when the machine restarts, which is how
    /// a restart is told apart from a counter that merely moved on.
    pub up_ms: Option<i64>,
}

impl Clock {
    pub(crate) fn of(o: &WmiObject) -> Option<Clock> {
        let at_ms = i64::try_from(o.u64("Timestamp_Sys100NS")? / 10_000).ok()?;
        let up_ms = o
            .u64("Timestamp_PerfTime")
            .zip(o.u64("Frequency_PerfTime").filter(|f| *f > 0))
            .and_then(|(ticks, hz)| i64::try_from(u128::from(ticks) * 1000 / u128::from(hz)).ok());
        Some(Clock { at_ms, up_ms })
    }
}

/// Counter readings of one instance, kept from the previous poll and extended with this one.
pub(crate) struct Sampler {
    prior: BTreeMap<String, CounterSample>,
    at_ms: i64,
    up_ms: Option<i64>,
    next: BTreeMap<String, CounterSample>,
}

impl Sampler {
    pub(crate) fn new(previous: &Option<Value>, clock: Clock) -> Sampler {
        let up_before = previous.as_ref().and_then(|p| p["up_ms"].as_i64());
        let restarted = matches!((up_before, clock.up_ms), (Some(a), Some(b)) if b < a);
        let prior = if restarted {
            BTreeMap::new()
        } else {
            previous
                .as_ref()
                .and_then(|p| serde_json::from_value(p["samples"].clone()).ok())
                .unwrap_or_default()
        };
        Sampler {
            prior,
            at_ms: clock.at_ms,
            up_ms: clock.up_ms,
            next: BTreeMap::new(),
        }
    }

    /// Whether there was an earlier reading to compare with.
    pub(crate) fn has_prior(&self) -> bool {
        !self.prior.is_empty()
    }

    /// Units per second of one counter since the previous poll, or `None` for the first
    /// reading, a counter that went backwards or a property the target did not report.
    /// `bits` is the width of the counter: a 32-bit counter that wrapped looks the same as
    /// one that was reset and is not guessed at either.
    pub(crate) fn rate(&mut self, key: &str, value: Option<u64>, bits: u8) -> Option<f64> {
        let sample = CounterSample {
            value: value?,
            at_ms: self.at_ms,
            bits,
        };
        let r = per_second(self.prior.get(key), &sample);
        self.next.insert(key.to_owned(), sample);
        r
    }

    /// What to hand back as the state of the poll.
    pub(crate) fn into_state(self) -> Value {
        json!({ "up_ms": self.up_ms, "samples": self.next })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    fn clock(at_ms: i64, up_ms: i64) -> Clock {
        Clock {
            at_ms,
            up_ms: Some(up_ms),
        }
    }

    #[test]
    fn the_clock_reads_the_targets_timestamps() {
        let o = wmi(
            "X",
            &[
                ("Timestamp_Sys100NS", "134405288871234756"),
                ("Timestamp_PerfTime", "5329713346"),
                ("Frequency_PerfTime", "10000000"),
            ],
        );
        let c = Clock::of(&o).unwrap();
        assert_eq!(c.at_ms, 13_440_528_887_123);
        assert_eq!(c.up_ms, Some(532_971));
        assert!(Clock::of(&wmi("X", &[("Frequency_PerfTime", "1")])).is_none());
        // Without the performance clock only the restart check is lost.
        let o = wmi("X", &[("Timestamp_Sys100NS", "10000")]);
        assert_eq!(Clock::of(&o).unwrap().up_ms, None);
    }

    #[test]
    fn rates_need_a_previous_reading_and_a_counter_that_did_not_go_back() {
        let mut first = Sampler::new(&None, clock(0, 1000));
        assert!(!first.has_prior());
        assert_eq!(first.rate("a", Some(100), 64), None);
        assert_eq!(first.rate("missing", None, 64), None);
        let state = Some(first.into_state());

        let mut second = Sampler::new(&state, clock(10_000, 11_000));
        assert!(second.has_prior());
        assert_eq!(second.rate("a", Some(600), 64), Some(50.0));
        assert_eq!(second.rate("a", Some(10), 64), None);
    }

    #[test]
    fn a_restart_discards_the_previous_readings() {
        let mut first = Sampler::new(&None, clock(0, 500_000));
        first.rate("a", Some(100), 64);
        let state = Some(first.into_state());
        // The counter happens to be higher again, but the machine started in between.
        let mut after = Sampler::new(&state, clock(60_000, 20_000));
        assert!(!after.has_prior());
        assert_eq!(after.rate("a", Some(900), 64), None);
    }
}
