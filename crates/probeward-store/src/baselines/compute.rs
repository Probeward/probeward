//! Learning the usual range of a channel from its 5-minute bucket means. Pure: no I/O, no
//! clock. The rules are in `docs/anomaly-detection.md`, "What is learnt".

use chrono::{DateTime, Duration, Utc};
use probeward_model::{AnomalySettings, BaselineMode, SLOTS_PER_WEEK, Timestamp};
use std::collections::BTreeMap;

/// Width of a rollup bucket.
pub const BUCKET_SECS: i64 = 300;
/// How far back learning looks.
pub const LEARNING_WEEKS: i64 = 8;
/// Slots on either side of a slot whose values are pooled with it.
pub const SLOT_REACH: usize = 2;
/// Usable days needed for a weekly profile.
pub const WEEKLY_MIN_DAYS: u32 = 21;
/// Usable days needed for a daily profile.
pub const DAILY_MIN_DAYS: u32 = 7;
/// Samples every slot needs for a weekly profile.
pub const WEEKLY_MIN_SAMPLES: usize = 10;
/// A UTC day counts as learnt when at least this many of its buckets are usable: an hour of
/// 5-minute polling, or half a day of hourly polling.
pub const MIN_BUCKETS_PER_DAY: usize = 12;

const SLOTS_PER_DAY: usize = SLOTS_PER_WEEK / 7;
const DAY_SECS: i64 = 86_400;
/// 1970-01-05 was a Monday, so slot 0 of the week starts 4 days after the epoch.
const MONDAY_OFFSET_SECS: i64 = 4 * DAY_SECS;
const WEEK_SECS: i64 = 7 * DAY_SECS;
/// Scales the median absolute deviation to a standard deviation for normal data.
const MAD_SCALE: f64 = 1.4826;

/// One 5-minute bucket of one channel, as the rollups hold it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bucket {
    pub start: Timestamp,
    /// Mean of the channel's known values in the bucket (sum over count); `None` when it had
    /// none.
    pub mean: Option<f64>,
    pub polls: i64,
    pub failed: i64,
    pub down: i64,
}

/// What learning produced for one channel.
#[derive(Clone, Debug, PartialEq)]
pub struct Baseline {
    pub mode: BaselineMode,
    /// UTC days with enough usable buckets.
    pub learned_days: u32,
    /// Empty when `mode` is `Learning`, else [`SLOTS_PER_WEEK`] values each.
    pub lower: Vec<f32>,
    pub usual: Vec<f32>,
    pub upper: Vec<f32>,
}

impl Baseline {
    fn learning(learned_days: u32) -> Self {
        Baseline {
            mode: BaselineMode::Learning,
            learned_days,
            lower: Vec::new(),
            usual: Vec::new(),
            upper: Vec::new(),
        }
    }
}

/// The slot of the UTC week a moment falls in: 0 is Monday 00:00 UTC.
pub fn slot_of(t: Timestamp) -> usize {
    let secs = (t.timestamp() - MONDAY_OFFSET_SECS).rem_euclid(WEEK_SECS);
    (secs / BUCKET_SECS) as usize
}

/// Start of the 5-minute bucket a moment falls in.
pub fn bucket_start(t: Timestamp) -> Timestamp {
    let secs = t.timestamp().div_euclid(BUCKET_SECS) * BUCKET_SECS;
    DateTime::from_timestamp(secs, 0).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// The first bucket start learning may use at `now`.
pub fn window_start(now: Timestamp) -> Timestamp {
    bucket_start(now) - Duration::weeks(LEARNING_WEEKS)
}

/// Learn the usual range of one channel.
///
/// `buckets` may hold any buckets in any order; those outside the last eight weeks, not yet
/// complete at `now`, or unusable are ignored. `excluded` are the spans in which a maintenance
/// window applied to the sensor. Nothing here reads a clock: `now` is the caller's.
pub fn compute(
    buckets: &[Bucket],
    excluded: &[(Timestamp, Timestamp)],
    now: Timestamp,
    rebaseline_at: Option<Timestamp>,
    settings: &AnomalySettings,
) -> Baseline {
    let from = window_start(now);
    let to = bucket_start(now);
    let width = Duration::seconds(BUCKET_SECS);
    let usable: Vec<(Timestamp, f64)> = buckets
        .iter()
        .filter(|b| b.start >= from && b.start + width <= to)
        .filter(|b| b.polls > 0 && b.failed == 0 && b.down == 0)
        .filter(|b| rebaseline_at.is_none_or(|r| b.start >= r))
        .filter(|b| !overlaps(b.start, excluded))
        .filter_map(|b| b.mean.filter(|m| m.is_finite()).map(|m| (b.start, m)))
        .collect();

    let learned_days = learned_days(&usable);
    if learned_days < DAILY_MIN_DAYS {
        return Baseline::learning(learned_days);
    }

    // Every learning value non-negative: counters, rates and times. A step from 10 to 20 then
    // weighs like one from 100 to 200, and the band cannot go below zero.
    let log_scale = usable.iter().all(|(_, v)| *v >= 0.0);
    let scale = |v: f64| if log_scale { v.ln_1p() } else { v };

    let mut per_slot: Vec<Vec<f64>> = vec![Vec::new(); SLOTS_PER_WEEK];
    for (start, v) in &usable {
        per_slot[slot_of(*start)].push(scale(*v));
    }

    let weekly = learned_days >= WEEKLY_MIN_DAYS
        && (0..SLOTS_PER_WEEK)
            .all(|s| pooled_len(&per_slot, s, SLOTS_PER_WEEK) >= WEEKLY_MIN_SAMPLES);

    // A daily profile is the same 288 values every day, so those are computed once and repeated.
    let daily_slots: Vec<Vec<f64>>;
    let (source, profile_len) = if weekly {
        (&per_slot, SLOTS_PER_WEEK)
    } else {
        let mut d: Vec<Vec<f64>> = vec![Vec::new(); SLOTS_PER_DAY];
        for (s, values) in per_slot.iter().enumerate() {
            d[s % SLOTS_PER_DAY].extend_from_slice(values);
        }
        daily_slots = d;
        (&daily_slots, SLOTS_PER_DAY)
    };

    let k = settings.sensitivity.k();
    let mut lower = Vec::with_capacity(SLOTS_PER_WEEK);
    let mut usual = Vec::with_capacity(SLOTS_PER_WEEK);
    let mut upper = Vec::with_capacity(SLOTS_PER_WEEK);
    for s in 0..profile_len {
        let mut samples = pooled(source, s, profile_len);
        let Some((m, d)) = median_and_spread(&mut samples) else {
            // A slot of the day nothing was ever polled in, for a sensor on a monitoring
            // schedule: there is nothing to say about it, so the channel stays in learning.
            return Baseline::learning(learned_days);
        };
        let (lo, mid, hi) = band(m, d, k, log_scale, settings.min_deviation);
        lower.push(lo);
        usual.push(mid);
        upper.push(hi);
    }
    if !weekly {
        for v in [&mut lower, &mut usual, &mut upper] {
            let day = v.clone();
            for _ in 1..SLOTS_PER_WEEK / SLOTS_PER_DAY {
                v.extend_from_slice(&day);
            }
        }
    }
    Baseline {
        mode: if weekly {
            BaselineMode::Weekly
        } else {
            BaselineMode::Daily
        },
        learned_days,
        lower,
        usual,
        upper,
    }
}

/// `lower`, `usual`, `upper` in the channel's own unit for a median and spread on the learning
/// scale.
fn band(m: f64, d: f64, k: f64, log_scale: bool, min_deviation: f64) -> (f32, f32, f32) {
    let inv = |x: f64| if log_scale { x.exp_m1() } else { x };
    let usual = inv(m);
    let mut lower = inv(m - k * d).min(usual - min_deviation);
    let upper = inv(m + k * d).max(usual + min_deviation);
    if log_scale {
        lower = lower.max(0.0);
    }
    (store_f32(lower), store_f32(usual), store_f32(upper))
}

/// `real` has a smaller range than the means it summarises; clamp rather than store infinity.
fn store_f32(v: f64) -> f32 {
    (v as f32).clamp(f32::MIN, f32::MAX)
}

fn overlaps(start: Timestamp, excluded: &[(Timestamp, Timestamp)]) -> bool {
    let end = start + Duration::seconds(BUCKET_SECS);
    excluded.iter().any(|(a, b)| start < *b && *a < end)
}

fn learned_days(usable: &[(Timestamp, f64)]) -> u32 {
    let mut per_day: BTreeMap<i64, usize> = BTreeMap::new();
    for (t, _) in usable {
        *per_day
            .entry(t.timestamp().div_euclid(DAY_SECS))
            .or_default() += 1;
    }
    per_day
        .values()
        .filter(|n| **n >= MIN_BUCKETS_PER_DAY)
        .count() as u32
}

/// The slots `centre - SLOT_REACH ..= centre + SLOT_REACH`, wrapping around a profile of `len`.
fn neighbours(centre: usize, len: usize) -> impl Iterator<Item = usize> {
    (0..=2 * SLOT_REACH).map(move |i| (centre + len + i - SLOT_REACH) % len)
}

fn pooled_len(slots: &[Vec<f64>], centre: usize, len: usize) -> usize {
    neighbours(centre, len).map(|s| slots[s].len()).sum()
}

fn pooled(slots: &[Vec<f64>], centre: usize, len: usize) -> Vec<f64> {
    neighbours(centre, len)
        .flat_map(|s| slots[s].iter().copied())
        .collect()
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// Median and scaled median absolute deviation; `None` without samples.
fn median_and_spread(values: &mut [f64]) -> Option<(f64, f64)> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let m = median(values);
    let mut dev: Vec<f64> = values.iter().map(|v| (v - m).abs()).collect();
    dev.sort_by(f64::total_cmp);
    Some((m, median(&dev) * MAD_SCALE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use probeward_model::{AnomalyDirection, Sensitivity};

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> Timestamp {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    /// Monday 2026-11-30 00:00 UTC.
    fn monday() -> Timestamp {
        utc(2026, 11, 30, 0, 0)
    }

    /// A Monday midnight nine weeks on: every learning window ends on a day boundary.
    fn now() -> Timestamp {
        monday() + Duration::days(63)
    }

    fn settings() -> AnomalySettings {
        AnomalySettings {
            direction: AnomalyDirection::Both,
            ..AnomalySettings::default()
        }
    }

    fn bucket(start: Timestamp, mean: f64) -> Bucket {
        Bucket {
            start,
            mean: Some(mean),
            polls: 5,
            failed: 0,
            down: 0,
        }
    }

    /// Every bucket of the `days` days before `now`, valued by `f(bucket start)`.
    fn history(now: Timestamp, days: i64, f: impl Fn(Timestamp) -> f64) -> Vec<Bucket> {
        let end = bucket_start(now);
        let mut t = end - Duration::days(days);
        let mut out = Vec::new();
        while t < end {
            out.push(bucket(t, f(t)));
            t += Duration::seconds(BUCKET_SECS);
        }
        out
    }

    /// A wobble of plus or minus 1 around `base`, by slot, so the spread is not zero.
    fn wobble(base: f64, t: Timestamp) -> f64 {
        base + [-1.0, 0.0, 1.0][slot_of(t) % 3]
    }

    #[test]
    fn slots_start_on_monday_utc() {
        assert_eq!(slot_of(monday()), 0);
        assert_eq!(slot_of(monday() + Duration::minutes(5)), 1);
        assert_eq!(slot_of(monday() + Duration::minutes(4)), 0);
        assert_eq!(slot_of(monday() - Duration::minutes(5)), SLOTS_PER_WEEK - 1);
        assert_eq!(slot_of(utc(2026, 12, 6, 23, 55)), SLOTS_PER_WEEK - 1);
    }

    #[test]
    fn thresholds_between_learning_daily_and_weekly() {
        let at = |days| {
            let b = history(now(), days, |t| wobble(100.0, t));
            compute(&b, &[], now(), None, &settings())
        };
        let six = at(6);
        assert_eq!(six.mode, BaselineMode::Learning);
        assert_eq!(six.learned_days, 6);
        assert!(six.usual.is_empty());
        let seven = at(7);
        assert_eq!(seven.mode, BaselineMode::Daily);
        assert_eq!(seven.usual.len(), SLOTS_PER_WEEK);
        assert_eq!(at(20).mode, BaselineMode::Daily);
        let weekly = at(21);
        assert_eq!(weekly.mode, BaselineMode::Weekly);
        assert_eq!(weekly.learned_days, 21);
    }

    #[test]
    fn weekly_needs_ten_samples_in_every_slot() {
        // Three weeks give 15 samples per slot. Keep only the first week of slots 900 to 904,
        // so the slots around 902 have 5 samples: not enough for a weekly profile.
        let first_week = now() - Duration::days(21);
        let mut b = history(now(), 21, |t| wobble(100.0, t));
        b.retain(|x| {
            !(900..=904).contains(&slot_of(x.start)) || x.start < first_week + Duration::days(7)
        });
        let r = compute(&b, &[], now(), None, &settings());
        assert_eq!(r.mode, BaselineMode::Daily);
    }

    #[test]
    fn daily_profile_repeats_every_288_values() {
        // A busy afternoon: the daily profile must know it, and every day must carry it.
        let b = history(now(), 10, |t| {
            let minute = t.timestamp().rem_euclid(DAY_SECS) / 60;
            wobble(
                if (720..1020).contains(&minute) {
                    500.0
                } else {
                    50.0
                },
                t,
            )
        });
        let r = compute(&b, &[], now(), None, &settings());
        assert_eq!(r.mode, BaselineMode::Daily);
        for i in 0..SLOTS_PER_WEEK - SLOTS_PER_DAY {
            assert_eq!(r.usual[i], r.usual[i + SLOTS_PER_DAY]);
            assert_eq!(r.upper[i], r.upper[i + SLOTS_PER_DAY]);
        }
        assert!(r.usual[12 * 12 + 6] > 400.0);
        assert!(r.usual[3 * 12] < 100.0);
    }

    #[test]
    fn failed_down_and_unpolled_buckets_are_not_samples() {
        let mut b = history(now(), 10, |t| wobble(100.0, t));
        // Poison every bucket the three rules should drop: if any leaked, the band would
        // stretch far above 100.
        for (i, x) in b.iter_mut().enumerate() {
            match i % 6 {
                0 => {
                    x.failed = 1;
                    x.mean = Some(1e6);
                }
                1 => {
                    x.down = 1;
                    x.mean = Some(1e6);
                }
                2 => {
                    x.polls = 0;
                    x.mean = Some(1e6);
                }
                _ => {}
            }
        }
        let r = compute(&b, &[], now(), None, &settings());
        assert_eq!(r.mode, BaselineMode::Daily);
        assert!(r.upper.iter().all(|u| *u < 200.0));
        assert!(r.usual.iter().all(|u| (98.0..=102.0).contains(u)));
    }

    #[test]
    fn buckets_before_the_rebaseline_are_forgotten() {
        let rebaseline = now() - Duration::days(8);
        let b = history(now(), 30, |t| {
            if t < rebaseline {
                1e6
            } else {
                wobble(100.0, t)
            }
        });
        let r = compute(&b, &[], now(), Some(rebaseline), &settings());
        assert_eq!(r.mode, BaselineMode::Daily);
        assert_eq!(r.learned_days, 8);
        assert!(r.upper.iter().all(|u| *u < 200.0));
        // Just after it, too little history is left.
        let r = compute(&b, &[], now(), Some(now() - Duration::days(3)), &settings());
        assert_eq!(r.mode, BaselineMode::Learning);
        assert_eq!(r.learned_days, 3);
    }

    #[test]
    fn maintenance_spans_are_excluded_by_overlap() {
        let day = now() - Duration::days(9);
        let b = history(now(), 10, |t| {
            if t >= day && t < day + Duration::days(1) {
                1e6
            } else {
                wobble(100.0, t)
            }
        });
        // The span starts inside the first bucket of the day, which it therefore also drops.
        let span = (day + Duration::minutes(2), day + Duration::days(1));
        let r = compute(&b, &[span], now(), None, &settings());
        assert!(r.upper.iter().all(|u| *u < 200.0));
        assert_eq!(r.learned_days, 9);
    }

    #[test]
    fn scale_is_logarithmic_only_when_nothing_is_negative() {
        let positive = history(now(), 10, |t| wobble(100.0, t));
        let r = compute(&positive, &[], now(), None, &settings());
        // On ln(1 + x) the spread is relative, so the band is wider above the median.
        let (lo, mid, hi) = (r.lower[0], r.usual[0], r.upper[0]);
        assert!(mid - lo < hi - mid, "{lo} {mid} {hi}");
        assert!(lo >= 0.0);

        let mut mixed = positive.clone();
        mixed[0].mean = Some(-5.0);
        let r = compute(&mixed, &[], now(), None, &settings());
        let (lo, mid, hi) = (r.lower[100], r.usual[100], r.upper[100]);
        assert!(((mid - lo) - (hi - mid)).abs() < 1e-3, "{lo} {mid} {hi}");
    }

    #[test]
    fn linear_band_can_go_below_zero_and_log_band_cannot() {
        let wide = |t: Timestamp| [0.0, 1.0, 40.0][slot_of(t) % 3];
        let log = compute(&history(now(), 10, wide), &[], now(), None, &settings());
        assert!(log.lower.iter().all(|v| *v >= 0.0));
        let mut b = history(now(), 10, wide);
        b[3].mean = Some(-1.0);
        let linear = compute(&b, &[], now(), None, &settings());
        assert!(linear.lower.iter().any(|v| *v < 0.0));
    }

    #[test]
    fn min_deviation_widens_a_flat_channel() {
        let flat = history(now(), 10, |_| 100.0);
        let r = compute(&flat, &[], now(), None, &settings());
        assert!(
            r.lower
                .iter()
                .zip(&r.upper)
                .all(|(l, u)| (u - l).abs() < 0.01)
        );
        let wide = AnomalySettings {
            min_deviation: 10.0,
            ..settings()
        };
        let r = compute(&flat, &[], now(), None, &wide);
        for i in 0..SLOTS_PER_WEEK {
            assert!(r.lower[i] <= r.usual[i] - 10.0 + 0.01);
            assert!(r.upper[i] >= r.usual[i] + 10.0 - 0.01);
        }
        // Widening never narrows a band that is already wider.
        let noisy = history(now(), 10, |t| wobble(100.0, t));
        let narrow = compute(&noisy, &[], now(), None, &settings());
        let same = compute(
            &noisy,
            &[],
            now(),
            None,
            &AnomalySettings {
                min_deviation: 0.1,
                ..settings()
            },
        );
        assert_eq!(narrow.upper, same.upper);
    }

    #[test]
    fn sensitivity_sets_the_band_width() {
        let b = history(now(), 10, |t| wobble(100.0, t));
        let width = |s| {
            let r = compute(
                &b,
                &[],
                now(),
                None,
                &AnomalySettings {
                    sensitivity: s,
                    ..settings()
                },
            );
            r.upper[0] - r.lower[0]
        };
        assert!(width(Sensitivity::Low) > width(Sensitivity::Medium));
        assert!(width(Sensitivity::Medium) > width(Sensitivity::High));
    }

    #[test]
    fn one_outlier_week_does_not_move_the_median() {
        let outlier_from = now() - Duration::days(14);
        let b = history(now(), 56, |t| {
            if t >= outlier_from && t < outlier_from + Duration::days(7) {
                10_000.0
            } else {
                wobble(100.0, t)
            }
        });
        let r = compute(&b, &[], now(), None, &settings());
        assert_eq!(r.mode, BaselineMode::Weekly);
        assert!(r.usual.iter().all(|u| (98.0..=102.0).contains(u)));
    }

    #[test]
    fn slots_wrap_around_the_week_boundary() {
        // Sunday 23:50 and 23:55 and Monday 00:00 are busy. Slot 0 pools slots 2014, 2015, 0,
        // 1 and 2, so three of its five samples are busy and its median is the busy level;
        // without the wrap only one of three would be.
        let b = history(now(), 56, |t| {
            let s = slot_of(t);
            wobble(
                if s >= SLOTS_PER_WEEK - 2 || s == 0 {
                    1000.0
                } else {
                    10.0
                },
                t,
            )
        });
        let r = compute(&b, &[], now(), None, &settings());
        assert_eq!(r.mode, BaselineMode::Weekly);
        assert!(r.usual[0] > 500.0, "{}", r.usual[0]);
        assert!(r.usual[SLOTS_PER_WEEK - 1] > 500.0);
        // Two slots from the boundary only two of five are busy.
        assert!(r.usual[1] < 100.0, "{}", r.usual[1]);
        assert!(r.usual[SLOTS_PER_WEEK - 3] < 100.0);
    }

    #[test]
    fn buckets_that_are_not_complete_or_too_old_are_ignored() {
        let at = now() + Duration::minutes(7);
        let mut b = history(at, 10, |t| wobble(100.0, t));
        // The open bucket and a bucket older than eight weeks.
        b.push(bucket(bucket_start(at), 1e6));
        b.push(bucket(at - Duration::weeks(9), 1e6));
        let r = compute(&b, &[], at, None, &settings());
        assert!(r.upper.iter().all(|u| *u < 200.0));
    }
}
