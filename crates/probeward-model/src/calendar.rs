//! Schedules and maintenance windows as plain data.
//!
//! These types only describe calendars. Turning them into instants (time zones, daylight
//! saving) is done by `probeward_engine::calendar`, which also validates them; see
//! `docs/schedules-and-maintenance.md` for the rules.

use crate::{ScheduleId, Timestamp};
use chrono::NaiveDate;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    /// 0 for Monday up to 6 for Sunday.
    pub fn index(self) -> u8 {
        match self {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        }
    }
}

/// A wall-clock time of day in minutes after local midnight, written `HH:MM`. `24:00` is
/// allowed as the end of a range and means the following midnight.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalTime(u16);

impl LocalTime {
    pub const MIDNIGHT: LocalTime = LocalTime(0);
    pub const END_OF_DAY: LocalTime = LocalTime(24 * 60);

    /// `None` unless `hour:minute` is between `00:00` and `24:00`.
    pub fn new(hour: u16, minute: u16) -> Option<Self> {
        let m = hour.checked_mul(60)?.checked_add(minute)?;
        (minute < 60 && m <= 24 * 60).then_some(LocalTime(m))
    }

    pub fn minutes(self) -> u16 {
        self.0
    }
}

impl fmt::Display for LocalTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

impl fmt::Debug for LocalTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocalTime({self})")
    }
}

impl FromStr for LocalTime {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || format!("`{s}` is not a time of day in the form HH:MM");
        let (h, m) = s.split_once(':').ok_or_else(bad)?;
        if h.len() != 2 || m.len() != 2 {
            return Err(bad());
        }
        let h: u16 = h.parse().map_err(|_| bad())?;
        let m: u16 = m.parse().map_err(|_| bad())?;
        LocalTime::new(h, m).ok_or_else(bad)
    }
}

impl Serialize for LocalTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for LocalTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One weekly time range: on each of `days`, from `start` to `end` local time. When `end` is
/// not after `start` the range runs past midnight and ends on the following day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeklyRange {
    pub days: Vec<Weekday>,
    pub start: LocalTime,
    pub end: LocalTime,
}

/// A weekly pattern of time ranges in an IANA time zone, with exception dates on which the
/// schedule is closed all day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleSpec {
    /// An IANA zone name such as `Europe/Sarajevo`, or `UTC`.
    pub time_zone: String,
    pub ranges: Vec<WeeklyRange>,
    /// Local dates on which the schedule is closed from midnight to midnight, whatever the
    /// ranges say (public holidays, for example).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<NaiveDate>,
}

/// How a node's monitoring schedule is set. Absent on a node means "inherit".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleChoice {
    /// Monitor at all times, overriding a schedule set further up.
    Always,
    /// Monitor only while this schedule is open.
    Schedule(ScheduleId),
}

impl ScheduleChoice {
    pub fn schedule(self) -> Option<ScheduleId> {
        match self {
            ScheduleChoice::Always => None,
            ScheduleChoice::Schedule(id) => Some(id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeekOfMonth {
    First,
    Second,
    Third,
    Fourth,
    Last,
}

/// Which day of the month a monthly window starts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonthDay {
    /// Day 1 to 31. In a month that is shorter, the last day of that month.
    Day { day: u8 },
    /// For example the second Tuesday, or the last Sunday.
    Weekday { week: WeekOfMonth, weekday: Weekday },
}

/// When a maintenance window is in force.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WindowTiming {
    Once {
        start: Timestamp,
        end: Timestamp,
    },
    /// On each of `days` at `start` local time, for `duration_minutes` of elapsed time.
    Weekly {
        time_zone: String,
        days: Vec<Weekday>,
        start: LocalTime,
        duration_minutes: u32,
    },
    /// Once a month at `start` local time, for `duration_minutes` of elapsed time.
    Monthly {
        time_zone: String,
        day: MonthDay,
        start: LocalTime,
        duration_minutes: u32,
    },
}

impl WindowTiming {
    pub fn is_recurring(&self) -> bool {
        !matches!(self, WindowTiming::Once { .. })
    }
}

/// End early or extend, applied to one occurrence of a recurring window: the occurrence that
/// starts at `occurrence_start` ends at `end` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceAdjustment {
    pub occurrence_start: Timestamp,
    pub end: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_time_round_trips_and_rejects_nonsense() {
        let t: LocalTime = "08:30".parse().unwrap();
        assert_eq!(t.minutes(), 510);
        assert_eq!(t.to_string(), "08:30");
        assert_eq!("24:00".parse::<LocalTime>().unwrap(), LocalTime::END_OF_DAY);
        for bad in ["24:01", "8:30", "08:60", "ab:cd", "0830", ""] {
            assert!(bad.parse::<LocalTime>().is_err(), "{bad}");
        }
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, "\"08:30\"");
    }

    #[test]
    fn schedule_choice_serialises_compactly() {
        let id = ScheduleId(uuid::Uuid::nil());
        assert_eq!(
            serde_json::to_value(ScheduleChoice::Always).unwrap(),
            serde_json::json!("always")
        );
        assert_eq!(
            serde_json::to_value(ScheduleChoice::Schedule(id)).unwrap(),
            serde_json::json!({"schedule": id})
        );
    }
}
