//! Poll spacing: the stable per-sensor offset and the regular grid of due times.

use chrono::TimeDelta;
use probeward_model::{SensorId, Timestamp};

/// Overdue sensors (new, restarted, reconnected) whose next regular slot is further away than
/// this get one catch-up poll spread over this window.
pub(crate) const CATCH_UP_WINDOW_MS: i64 = 30_000;

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A well-mixed 64-bit hash of a sensor id. Fixed algorithm, so it is the same on every build,
/// platform and restart.
pub(crate) fn sensor_hash(id: SensorId) -> u64 {
    let v = id.0.as_u128();
    // Truncation keeps the low and high halves; both feed the mix.
    let lo = v as u64;
    let hi = (v >> 64) as u64;
    splitmix64(lo ^ splitmix64(hi))
}

/// The sensor's offset within its interval, in milliseconds: in `0..interval_ms`.
///
/// Derived from the sensor id alone, so it is chosen when the sensor is created and kept for
/// as long as the interval stays the same, across restarts, without storing anything. Ids are
/// uniformly mixed by the hash, so offsets spread evenly across the interval.
pub fn poll_offset_ms(sensor: SensorId, interval_ms: u64) -> u64 {
    if interval_ms == 0 {
        return 0;
    }
    sensor_hash(sensor) % interval_ms
}

/// The first slot of the regular grid strictly after `t`. The grid is every
/// `offset + k * interval` milliseconds since the Unix epoch.
pub(crate) fn next_slot_after(t: Timestamp, offset_ms: i64, interval_ms: i64) -> Timestamp {
    let tm = t.timestamp_millis();
    let k = (tm - offset_ms).div_euclid(interval_ms) + 1;
    let slot = k * interval_ms + offset_ms;
    t + TimeDelta::milliseconds(slot - tm)
}

pub(crate) fn add_ms(t: Timestamp, ms: i64) -> Timestamp {
    t + TimeDelta::milliseconds(ms)
}

pub(crate) fn duration_ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    #[test]
    fn offset_is_stable_and_within_interval() {
        let id = SensorId(Uuid::from_u128(0x1234));
        let a = poll_offset_ms(id, 60_000);
        assert_eq!(a, poll_offset_ms(id, 60_000));
        assert!(a < 60_000);
        assert_eq!(poll_offset_ms(id, 0), 0);
    }

    #[test]
    fn grid_slots_are_regular() {
        let t = Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap();
        let s1 = next_slot_after(t, 7_000, 60_000);
        assert_eq!(s1, t + TimeDelta::seconds(7));
        let s2 = next_slot_after(s1, 7_000, 60_000);
        assert_eq!(s2 - s1, TimeDelta::seconds(60));
        // Exactly on a slot: the next one is a full interval later.
        assert_eq!(next_slot_after(s1, 7_000, 60_000), s2);
    }
}
