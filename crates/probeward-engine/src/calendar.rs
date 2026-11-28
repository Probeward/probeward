//! Calendars: weekly schedules and maintenance windows turned into instants.
//!
//! Pure functions of their input and the bundled time zone database, so the engine stays
//! deterministic and independent of the host's `/usr/share/zoneinfo`.
//!
//! # The daylight saving rule
//!
//! A local time of day means *the first moment the local clock reaches or passes that time on
//! that date*:
//!
//! - a time that does not exist (it falls in the hour skipped when clocks go forward) resolves
//!   to the instant the clocks jump, the end of the gap: `02:30` on a spring-forward night in
//!   Europe resolves to `03:00` local;
//! - a time that occurs twice (clocks go back) resolves to its first occurrence: `02:30` on an
//!   autumn night in Europe is the summer-time `02:30`.
//!
//! The same rule applies to the start and the end of a range, so a range that lies entirely in
//! a skipped hour is empty that night and a range that ends in a repeated hour ends the first
//! time the clock shows its end. Window durations are elapsed time: a four-hour window lasts
//! four hours whatever the clocks do.

use crate::config::{DeviceConfig, EngineConfig, GroupConfig, GroupParent};
use crate::inherit::NodeRef;
use chrono::{DateTime, Utc};
use jiff::civil::{Date, DateTime as CivilDateTime};
use jiff::tz::{AmbiguousOffset, TimeZone};
use probeward_model::{DeviceId, GroupId, ScheduleId, SensorId};
use probeward_model::{
    LocalTime, MaintenanceAdjustment, MonthDay, ScheduleSpec, Timestamp, WeekOfMonth, Weekday,
    WeeklyRange, WindowTiming,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// The longest maintenance window occurrence.
pub const MAX_WINDOW_MINUTES: u32 = 31 * 24 * 60;

/// The furthest ahead a transition is looked for. A schedule that neither opens nor closes in
/// this time is treated as never changing.
const MAX_HORIZON_DAYS: i32 = 400;

/// Why a schedule or window definition is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalendarError {
    UnknownTimeZone(String),
    NoRanges,
    NoDays,
    /// A range whose start equals its end (use `00:00` to `24:00` for a whole day).
    EmptyRange {
        index: usize,
    },
    /// A range may not start at `24:00`.
    StartAtEndOfDay,
    ZeroDuration,
    DurationTooLong,
    /// A one-off window must end after it starts.
    EndsBeforeStart,
    DayOutOfRange(u8),
}

impl fmt::Display for CalendarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CalendarError::UnknownTimeZone(z) => write!(f, "`{z}` is not a known IANA time zone"),
            CalendarError::NoRanges => write!(f, "a schedule needs at least one time range"),
            CalendarError::NoDays => write!(f, "pick at least one day of the week"),
            CalendarError::EmptyRange { index } => write!(
                f,
                "time range {} starts and ends at the same time; use 00:00 to 24:00 for a whole day",
                index + 1
            ),
            CalendarError::StartAtEndOfDay => write!(f, "a time range cannot start at 24:00"),
            CalendarError::ZeroDuration => write!(f, "the duration must be at least one minute"),
            CalendarError::DurationTooLong => {
                write!(
                    f,
                    "a window may last at most {} days",
                    MAX_WINDOW_MINUTES / 1440
                )
            }
            CalendarError::EndsBeforeStart => write!(f, "the window must end after it starts"),
            CalendarError::DayOutOfRange(d) => {
                write!(f, "day {d} of the month is not between 1 and 31")
            }
        }
    }
}

impl std::error::Error for CalendarError {}

/// Look a zone up in the bundled database.
pub fn time_zone(name: &str) -> Result<TimeZone, CalendarError> {
    jiff::tz::db()
        .get(name)
        .map_err(|_| CalendarError::UnknownTimeZone(name.to_owned()))
}

/// Every zone name the bundled database knows, sorted.
pub fn time_zone_names() -> Vec<String> {
    let mut v: Vec<String> = jiff::tz::db().available().map(|n| n.to_string()).collect();
    v.sort();
    v
}

fn to_jiff(t: Timestamp) -> Option<jiff::Timestamp> {
    jiff::Timestamp::new(
        t.timestamp(),
        i32::try_from(t.timestamp_subsec_nanos()).ok()?,
    )
    .ok()
}

fn from_jiff(t: jiff::Timestamp) -> Option<Timestamp> {
    DateTime::<Utc>::from_timestamp(t.as_second(), u32::try_from(t.subsec_nanosecond()).ok()?)
}

fn local_date(tz: &TimeZone, t: Timestamp) -> Option<Date> {
    Some(tz.to_datetime(to_jiff(t)?).date())
}

fn add_days(d: Date, n: i32) -> Option<Date> {
    d.checked_add(jiff::Span::new().try_days(n).ok()?).ok()
}

fn weekday(d: Date) -> Weekday {
    Weekday::ALL[usize::from(u8::try_from(d.weekday().to_monday_zero_offset()).unwrap_or(0))]
}

fn jiff_weekday(w: Weekday) -> jiff::civil::Weekday {
    use jiff::civil::Weekday as J;
    match w {
        Weekday::Mon => J::Monday,
        Weekday::Tue => J::Tuesday,
        Weekday::Wed => J::Wednesday,
        Weekday::Thu => J::Thursday,
        Weekday::Fri => J::Friday,
        Weekday::Sat => J::Saturday,
        Weekday::Sun => J::Sunday,
    }
}

/// The instant a local date and time of day stands for, by the rule in the module
/// documentation. `24:00` is the following midnight.
pub fn resolve_local(tz: &TimeZone, date: Date, time: LocalTime) -> Option<Timestamp> {
    let minutes = time.minutes();
    let (date, minutes) = if minutes >= 24 * 60 {
        (date.tomorrow().ok()?, 0)
    } else {
        (date, minutes)
    };
    let dt: CivilDateTime = date.at(
        i8::try_from(minutes / 60).ok()?,
        i8::try_from(minutes % 60).ok()?,
        0,
        0,
    );
    let ts = match tz.to_ambiguous_timestamp(dt).offset() {
        AmbiguousOffset::Unambiguous { offset } => TimeZone::fixed(offset).to_timestamp(dt).ok()?,
        AmbiguousOffset::Fold { before, .. } => TimeZone::fixed(before).to_timestamp(dt).ok()?,
        AmbiguousOffset::Gap { before, after } => {
            // Read with the later offset the time lies just before the jump; the jump is the
            // first transition after that.
            let early = TimeZone::fixed(after).to_timestamp(dt).ok()?;
            match tz.following(early).next() {
                Some(tr) => tr.timestamp(),
                None => TimeZone::fixed(before).to_timestamp(dt).ok()?,
            }
        }
    };
    from_jiff(ts)
}

/// Sort and merge touching or overlapping intervals.
fn merge(mut v: Vec<(Timestamp, Timestamp)>) -> Vec<(Timestamp, Timestamp)> {
    v.retain(|(a, b)| b > a);
    v.sort();
    let mut out: Vec<(Timestamp, Timestamp)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// Remove `cut` from every interval.
fn subtract(
    v: Vec<(Timestamp, Timestamp)>,
    cut: (Timestamp, Timestamp),
) -> Vec<(Timestamp, Timestamp)> {
    let mut out = Vec::with_capacity(v.len() + 1);
    for (a, b) in v {
        if b <= cut.0 || a >= cut.1 {
            out.push((a, b));
            continue;
        }
        if a < cut.0 {
            out.push((a, cut.0));
        }
        if b > cut.1 {
            out.push((cut.1, b));
        }
    }
    out
}

/// Where `now` sits in a calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalendarState {
    /// The schedule is open, or a window occurrence is in force.
    pub active: bool,
    /// The next instant `active` changes. `None` when it never changes within the horizon.
    pub next_change: Option<Timestamp>,
}

/// Evaluate merged intervals generated for a horizon that is complete before `edge`.
fn state_in(
    v: &[(Timestamp, Timestamp)],
    now: Timestamp,
    edge: Timestamp,
) -> Option<CalendarState> {
    for (a, b) in v {
        if *a <= now && now < *b {
            // An interval that reaches the edge may continue beyond it.
            return (*b < edge).then_some(CalendarState {
                active: true,
                next_change: Some(*b),
            });
        }
        if *a > now {
            return (*a < edge).then_some(CalendarState {
                active: false,
                next_change: Some(*a),
            });
        }
    }
    None
}

/// Try growing horizons; `generate(first_date, last_date)` returns the merged intervals that start
/// on those local dates.
fn state_with_horizons(
    tz: &TimeZone,
    now: Timestamp,
    lookback_days: i32,
    generate: impl Fn(Date, Date) -> Vec<(Timestamp, Timestamp)>,
) -> CalendarState {
    let Some(today) = local_date(tz, now) else {
        return CalendarState {
            active: false,
            next_change: None,
        };
    };
    let mut last = Vec::new();
    for horizon in [9, 70, MAX_HORIZON_DAYS] {
        let (Some(first), Some(end)) = (add_days(today, -lookback_days), add_days(today, horizon))
        else {
            break;
        };
        let v = generate(first, end);
        let edge = add_days(end, 1)
            .and_then(|d| resolve_local(tz, d, LocalTime::MIDNIGHT))
            .unwrap_or(now);
        if let Some(st) = state_in(&v, now, edge) {
            return st;
        }
        last = v;
    }
    CalendarState {
        active: last.iter().any(|(a, b)| *a <= now && now < *b),
        next_change: None,
    }
}

fn check_zone(name: &str) -> Result<TimeZone, CalendarError> {
    time_zone(name)
}

fn check_range(i: usize, r: &WeeklyRange) -> Result<(), CalendarError> {
    if r.days.is_empty() {
        return Err(CalendarError::NoDays);
    }
    if r.start == LocalTime::END_OF_DAY {
        return Err(CalendarError::StartAtEndOfDay);
    }
    if r.start == r.end {
        return Err(CalendarError::EmptyRange { index: i });
    }
    Ok(())
}

/// A schedule ready to evaluate.
#[derive(Clone, Debug)]
pub struct CompiledSchedule {
    tz: TimeZone,
    ranges: Vec<WeeklyRange>,
    exceptions: BTreeSet<Date>,
}

impl CompiledSchedule {
    pub fn compile(spec: &ScheduleSpec) -> Result<Self, CalendarError> {
        let tz = check_zone(&spec.time_zone)?;
        if spec.ranges.is_empty() {
            return Err(CalendarError::NoRanges);
        }
        for (i, r) in spec.ranges.iter().enumerate() {
            check_range(i, r)?;
        }
        let exceptions = spec
            .exceptions
            .iter()
            .filter_map(|d| {
                use chrono::Datelike;
                Date::new(
                    i16::try_from(d.year()).ok()?,
                    i8::try_from(d.month()).ok()?,
                    i8::try_from(d.day()).ok()?,
                )
                .ok()
            })
            .collect();
        Ok(CompiledSchedule {
            tz,
            ranges: spec.ranges.clone(),
            exceptions,
        })
    }

    /// The open intervals of ranges that start on local dates `first..=last`, exceptions
    /// removed, merged.
    pub fn intervals(&self, first: Date, last: Date) -> Vec<(Timestamp, Timestamp)> {
        let mut v = Vec::new();
        let mut d = first;
        while d <= last {
            let wd = weekday(d);
            for r in &self.ranges {
                if !r.days.contains(&wd) {
                    continue;
                }
                let end_date = if r.end <= r.start {
                    d.tomorrow().ok()
                } else {
                    Some(d)
                };
                if let (Some(a), Some(b)) = (
                    resolve_local(&self.tz, d, r.start),
                    end_date.and_then(|e| resolve_local(&self.tz, e, r.end)),
                ) {
                    v.push((a, b));
                }
            }
            let Ok(next) = d.tomorrow() else { break };
            d = next;
        }
        // An exception closes its whole local day, including the tail of a range that
        // started the evening before.
        let mut lo = first.yesterday().unwrap_or(first);
        let hi = last.tomorrow().unwrap_or(last);
        while lo <= hi {
            if self.exceptions.contains(&lo)
                && let (Some(a), Some(b)) = (
                    resolve_local(&self.tz, lo, LocalTime::MIDNIGHT),
                    resolve_local(&self.tz, lo, LocalTime::END_OF_DAY),
                )
            {
                v = subtract(v, (a, b));
            }
            let Ok(next) = lo.tomorrow() else { break };
            lo = next;
        }
        merge(v)
    }

    pub fn state_at(&self, now: Timestamp) -> CalendarState {
        state_with_horizons(&self.tz, now, 2, |a, b| self.intervals(a, b))
    }

    pub fn is_open(&self, now: Timestamp) -> bool {
        self.state_at(now).active
    }
}

/// Check a schedule definition without keeping the result.
pub fn validate_schedule(spec: &ScheduleSpec) -> Result<(), CalendarError> {
    CompiledSchedule::compile(spec).map(|_| ())
}

/// A maintenance window's timing ready to evaluate.
#[derive(Clone, Debug)]
pub struct CompiledWindow {
    timing: Timing,
    adjustment: Option<MaintenanceAdjustment>,
}

#[derive(Clone, Debug)]
enum Timing {
    Once(Timestamp, Timestamp),
    Recurring {
        tz: TimeZone,
        rule: Rule,
        start: LocalTime,
        duration_ms: i64,
    },
}

#[derive(Clone, Debug)]
enum Rule {
    Weekly(Vec<Weekday>),
    Monthly(MonthDay),
}

fn month_day_matches(d: Date, md: MonthDay) -> bool {
    match md {
        MonthDay::Day { day } => {
            let wanted = i8::try_from(day).unwrap_or(31).min(d.days_in_month());
            d.day() == wanted
        }
        MonthDay::Weekday { week, weekday } => {
            let nth = match week {
                WeekOfMonth::First => 1,
                WeekOfMonth::Second => 2,
                WeekOfMonth::Third => 3,
                WeekOfMonth::Fourth => 4,
                WeekOfMonth::Last => -1,
            };
            d.nth_weekday_of_month(nth, jiff_weekday(weekday))
                .is_ok_and(|x| x == d)
        }
    }
}

fn check_duration(m: u32) -> Result<i64, CalendarError> {
    if m == 0 {
        return Err(CalendarError::ZeroDuration);
    }
    if m > MAX_WINDOW_MINUTES {
        return Err(CalendarError::DurationTooLong);
    }
    Ok(i64::from(m) * 60_000)
}

impl CompiledWindow {
    pub fn compile(
        timing: &WindowTiming,
        adjustment: Option<MaintenanceAdjustment>,
    ) -> Result<Self, CalendarError> {
        let timing = match timing {
            WindowTiming::Once { start, end } => {
                if end <= start {
                    return Err(CalendarError::EndsBeforeStart);
                }
                Timing::Once(*start, *end)
            }
            WindowTiming::Weekly {
                time_zone,
                days,
                start,
                duration_minutes,
            } => {
                let tz = check_zone(time_zone)?;
                if days.is_empty() {
                    return Err(CalendarError::NoDays);
                }
                if *start == LocalTime::END_OF_DAY {
                    return Err(CalendarError::StartAtEndOfDay);
                }
                Timing::Recurring {
                    tz,
                    rule: Rule::Weekly(days.clone()),
                    start: *start,
                    duration_ms: check_duration(*duration_minutes)?,
                }
            }
            WindowTiming::Monthly {
                time_zone,
                day,
                start,
                duration_minutes,
            } => {
                let tz = check_zone(time_zone)?;
                if let MonthDay::Day { day } = day
                    && !(1..=31).contains(day)
                {
                    return Err(CalendarError::DayOutOfRange(*day));
                }
                if *start == LocalTime::END_OF_DAY {
                    return Err(CalendarError::StartAtEndOfDay);
                }
                Timing::Recurring {
                    tz,
                    rule: Rule::Monthly(*day),
                    start: *start,
                    duration_ms: check_duration(*duration_minutes)?,
                }
            }
        };
        Ok(CompiledWindow { timing, adjustment })
    }

    fn adjust(&self, (a, b): (Timestamp, Timestamp)) -> (Timestamp, Timestamp) {
        match self.adjustment {
            Some(adj) if adj.occurrence_start == a => (a, adj.end),
            _ => (a, b),
        }
    }

    /// Occurrences starting on local dates `first..=last` (every occurrence for a one-off
    /// window), each with its own end after any adjustment. Not merged.
    pub fn occurrences(&self, first: Date, last: Date) -> Vec<(Timestamp, Timestamp)> {
        match &self.timing {
            Timing::Once(a, b) => vec![(*a, *b)],
            Timing::Recurring {
                tz,
                rule,
                start,
                duration_ms,
            } => {
                let mut v = Vec::new();
                let mut d = first;
                while d <= last {
                    let hit = match rule {
                        Rule::Weekly(days) => days.contains(&weekday(d)),
                        Rule::Monthly(md) => month_day_matches(d, *md),
                    };
                    if hit && let Some(a) = resolve_local(tz, d, *start) {
                        let b = a + chrono::Duration::milliseconds(*duration_ms);
                        v.push(self.adjust((a, b)));
                    }
                    let Ok(next) = d.tomorrow() else { break };
                    d = next;
                }
                v
            }
        }
    }

    /// The occurrence in force at `now`, if any, as `(start, end)`. Of overlapping
    /// occurrences the one that ends last.
    pub fn current(&self, now: Timestamp) -> Option<(Timestamp, Timestamp)> {
        let (first, last) = self.window_dates(now)?;
        self.occurrences(first, last)
            .into_iter()
            .filter(|(a, b)| *a <= now && now < *b)
            .max_by_key(|(_, b)| *b)
    }

    /// The local dates whose occurrences may be in force at `now`.
    fn window_dates(&self, now: Timestamp) -> Option<(Date, Date)> {
        match &self.timing {
            Timing::Once(..) => Some((Date::MIN, Date::MIN)),
            Timing::Recurring {
                tz, duration_ms, ..
            } => {
                let today = local_date(tz, now)?;
                Some((
                    add_days(today, -self.lookback_days(tz, today, *duration_ms))?,
                    today,
                ))
            }
        }
    }

    fn lookback_days(&self, tz: &TimeZone, today: Date, duration_ms: i64) -> i32 {
        let mut back = i32::try_from(duration_ms / 86_400_000).unwrap_or(31) + 2;
        // An extended occurrence can outlast the usual look-back.
        if let Some(adj) = self.adjustment
            && let Some(d) = local_date(tz, adj.occurrence_start)
            && let Ok(span) = today.since(d)
        {
            back = back.max(span.get_days() + 1);
        }
        back
    }

    pub fn state_at(&self, now: Timestamp) -> CalendarState {
        match &self.timing {
            Timing::Once(a, b) => {
                let v = merge(vec![(*a, *b)]);
                state_in(&v, now, DateTime::<Utc>::MAX_UTC).unwrap_or(CalendarState {
                    active: false,
                    next_change: None,
                })
            }
            Timing::Recurring {
                tz, duration_ms, ..
            } => {
                let back = local_date(tz, now)
                    .map(|today| self.lookback_days(tz, today, *duration_ms))
                    .unwrap_or(33);
                state_with_horizons(tz, now, back, |a, b| merge(self.occurrences(a, b)))
            }
        }
    }
}

/// Check a window definition without keeping the result.
pub fn validate_window(timing: &WindowTiming) -> Result<(), CalendarError> {
    CompiledWindow::compile(timing, None).map(|_| ())
}

/// The next occurrences of a window that end after `now`, at most `n`, for display.
pub fn upcoming_occurrences(
    timing: &WindowTiming,
    adjustment: Option<MaintenanceAdjustment>,
    now: Timestamp,
    n: usize,
) -> Vec<(Timestamp, Timestamp)> {
    let Ok(w) = CompiledWindow::compile(timing, adjustment) else {
        return Vec::new();
    };
    let mut v: Vec<(Timestamp, Timestamp)> = match &w.timing {
        Timing::Once(..) => w.occurrences(Date::MIN, Date::MIN),
        Timing::Recurring { tz, .. } => {
            let Some(today) = local_date(tz, now) else {
                return Vec::new();
            };
            let (Some(first), Some(last)) = (add_days(today, -33), add_days(today, 400)) else {
                return Vec::new();
            };
            w.occurrences(first, last)
        }
    };
    v.retain(|(a, b)| *b > now && b > a);
    v.sort();
    v.truncate(n);
    v
}

/// Where a calendar is in the state `want` within `[from, to)`, walked from one change to the
/// next, merged and clipped to the range.
fn spans_where(
    state_at: impl Fn(Timestamp) -> CalendarState,
    want: bool,
    from: Timestamp,
    to: Timestamp,
) -> Vec<(Timestamp, Timestamp)> {
    let mut out: Vec<(Timestamp, Timestamp)> = Vec::new();
    let mut t = from;
    // Each step moves to the next change, so this only bounds a calendar that misbehaves.
    for _ in 0..10_000 {
        if t >= to {
            break;
        }
        let st = state_at(t);
        let end = st.next_change.filter(|n| *n > t).unwrap_or(to).min(to);
        if st.active == want {
            match out.last_mut() {
                Some(last) if last.1 >= t => last.1 = end,
                _ => out.push((t, end)),
            }
        }
        t = end;
    }
    out
}

fn merge_spans(mut v: Vec<(Timestamp, Timestamp)>) -> Vec<(Timestamp, Timestamp)> {
    v.sort();
    let mut out: Vec<(Timestamp, Timestamp)> = Vec::new();
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// For each sensor, the spans within `[from, to)` in which it is not polled because it is
/// outside its monitoring schedule or inside a window that stops polling. A remote probe uses
/// them to hold its own polling while it has no session with the core. Pauses are not
/// included: they are sent separately and can be lifted at any moment.
pub fn halted_spans(
    config: &EngineConfig,
    from: Timestamp,
    to: Timestamp,
) -> BTreeMap<SensorId, Vec<(Timestamp, Timestamp)>> {
    let mut schedule_spans: HashMap<ScheduleId, Vec<(Timestamp, Timestamp)>> = HashMap::new();
    for sc in &config.schedules {
        if let Ok(c) = CompiledSchedule::compile(&sc.spec) {
            schedule_spans.insert(sc.id, spans_where(|t| c.state_at(t), false, from, to));
        }
    }
    let mut node_spans: HashMap<NodeRef, Vec<(Timestamp, Timestamp)>> = HashMap::new();
    for w in config.windows.iter().filter(|w| w.stop_polling) {
        if let Ok(c) = CompiledWindow::compile(&w.timing, w.adjustment) {
            node_spans.entry(w.node).or_default().extend(spans_where(
                |t| c.state_at(t),
                true,
                from,
                to,
            ));
        }
    }
    let devices: HashMap<DeviceId, &DeviceConfig> =
        config.devices.iter().map(|d| (d.id, d)).collect();
    let groups: HashMap<GroupId, &GroupConfig> = config.groups.iter().map(|g| (g.id, g)).collect();
    let mut out = BTreeMap::new();
    for s in &config.sensors {
        let mut v = s
            .monitoring_schedule
            .and_then(|id| schedule_spans.get(&id))
            .cloned()
            .unwrap_or_default();
        if !node_spans.is_empty() {
            let mut path = vec![NodeRef::Sensor(s.id), NodeRef::Device(s.device)];
            let dev = devices.get(&s.device);
            let mut group = dev.and_then(|d| d.group);
            for _ in 0..=groups.len() {
                let Some(g) = group.and_then(|g| groups.get(&g)) else {
                    break;
                };
                path.push(NodeRef::Group(g.id));
                group = match g.parent {
                    GroupParent::Group(p) => Some(p),
                    GroupParent::Probe(_) => None,
                };
            }
            if let Some(d) = dev {
                path.push(NodeRef::Probe(d.probe));
            }
            for n in &path {
                if let Some(spans) = node_spans.get(n) {
                    v.extend(spans.iter().copied());
                }
            }
        }
        let v = merge_spans(v);
        if !v.is_empty() {
            out.insert(s.id, v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> Timestamp {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }
    fn t(s: &str) -> LocalTime {
        s.parse().unwrap()
    }
    fn date(y: i16, m: i8, d: i8) -> Date {
        Date::new(y, m, d).unwrap()
    }
    fn sched(zone: &str, days: &[Weekday], start: &str, end: &str) -> CompiledSchedule {
        CompiledSchedule::compile(&ScheduleSpec {
            time_zone: zone.into(),
            ranges: vec![WeeklyRange {
                days: days.to_vec(),
                start: t(start),
                end: t(end),
            }],
            exceptions: vec![],
        })
        .unwrap()
    }

    #[test]
    fn plain_times_resolve_with_the_offset_in_force() {
        let tz = time_zone("Europe/Sarajevo").unwrap();
        // Winter: UTC+1. Summer: UTC+2.
        assert_eq!(
            resolve_local(&tz, date(2026, 1, 12), t("08:00")),
            Some(utc(2026, 1, 12, 7, 0))
        );
        assert_eq!(
            resolve_local(&tz, date(2026, 7, 13), t("08:00")),
            Some(utc(2026, 7, 13, 6, 0))
        );
        assert_eq!(
            resolve_local(&tz, date(2026, 7, 13), LocalTime::END_OF_DAY),
            Some(utc(2026, 7, 13, 22, 0))
        );
    }

    #[test]
    fn skipped_times_resolve_to_the_end_of_the_gap_in_two_zones() {
        // Europe: clocks go from 02:00 to 03:00 on 29 March 2026 (01:00 UTC).
        let sa = time_zone("Europe/Sarajevo").unwrap();
        let jump = utc(2026, 3, 29, 1, 0);
        assert_eq!(
            resolve_local(&sa, date(2026, 3, 29), t("02:30")),
            Some(jump)
        );
        assert_eq!(
            resolve_local(&sa, date(2026, 3, 29), t("02:00")),
            Some(jump)
        );
        assert_eq!(
            resolve_local(&sa, date(2026, 3, 29), t("03:00")),
            Some(jump)
        );
        // New York: 02:00 to 03:00 on 8 March 2026 (07:00 UTC).
        let ny = time_zone("America/New_York").unwrap();
        let jump = utc(2026, 3, 8, 7, 0);
        assert_eq!(resolve_local(&ny, date(2026, 3, 8), t("02:15")), Some(jump));
        assert_eq!(
            resolve_local(&ny, date(2026, 3, 8), t("03:30")),
            Some(utc(2026, 3, 8, 7, 30))
        );
    }

    #[test]
    fn repeated_times_resolve_to_their_first_occurrence_in_two_zones() {
        // Europe: 03:00 goes back to 02:00 on 25 October 2026 (01:00 UTC).
        let sa = time_zone("Europe/Sarajevo").unwrap();
        assert_eq!(
            resolve_local(&sa, date(2026, 10, 25), t("02:30")),
            Some(utc(2026, 10, 25, 0, 30)),
            "the summer-time 02:30 (UTC+2)"
        );
        // New York: 02:00 goes back to 01:00 on 1 November 2026 (06:00 UTC).
        let ny = time_zone("America/New_York").unwrap();
        assert_eq!(
            resolve_local(&ny, date(2026, 11, 1), t("01:30")),
            Some(utc(2026, 11, 1, 5, 30)),
            "the daylight-time 01:30 (UTC-4)"
        );
    }

    #[test]
    fn night_range_across_spring_forward_is_an_hour_shorter() {
        let s = sched("Europe/Sarajevo", &Weekday::ALL, "01:00", "05:00");
        let v = s.intervals(date(2026, 3, 29), date(2026, 3, 29));
        assert_eq!(v, vec![(utc(2026, 3, 29, 0, 0), utc(2026, 3, 29, 3, 0))]);
        // A range wholly inside the skipped hour is empty that night only.
        let s = sched("Europe/Sarajevo", &Weekday::ALL, "02:00", "02:45");
        assert!(s.intervals(date(2026, 3, 29), date(2026, 3, 29)).is_empty());
        assert_eq!(s.intervals(date(2026, 3, 30), date(2026, 3, 30)).len(), 1);
    }

    #[test]
    fn night_range_across_fall_back_is_an_hour_longer() {
        let s = sched("America/New_York", &Weekday::ALL, "00:00", "03:00");
        let v = s.intervals(date(2026, 11, 1), date(2026, 11, 1));
        // 00:00 EDT (04:00 UTC) to 03:00 EST (08:00 UTC): four hours of elapsed time.
        assert_eq!(v, vec![(utc(2026, 11, 1, 4, 0), utc(2026, 11, 1, 8, 0))]);
        // Ending inside the repeated hour ends at its first occurrence.
        let s = sched("America/New_York", &Weekday::ALL, "00:00", "01:30");
        let v = s.intervals(date(2026, 11, 1), date(2026, 11, 1));
        assert_eq!(v, vec![(utc(2026, 11, 1, 4, 0), utc(2026, 11, 1, 5, 30))]);
    }

    #[test]
    fn office_hours_state_and_next_change() {
        use Weekday::*;
        let s = sched(
            "Europe/Sarajevo",
            &[Mon, Tue, Wed, Thu, Fri],
            "08:00",
            "18:00",
        );
        // Monday 12 January 2026, 10:00 local = 09:00 UTC.
        let st = s.state_at(utc(2026, 1, 12, 9, 0));
        assert!(st.active);
        assert_eq!(st.next_change, Some(utc(2026, 1, 12, 17, 0)));
        // Friday evening: next opening is Monday 08:00.
        let st = s.state_at(utc(2026, 1, 16, 18, 0));
        assert!(!st.active);
        assert_eq!(st.next_change, Some(utc(2026, 1, 19, 7, 0)));
        // The end is exclusive, the start inclusive.
        assert!(!s.is_open(utc(2026, 1, 12, 17, 0)));
        assert!(s.is_open(utc(2026, 1, 12, 7, 0)));
    }

    #[test]
    fn range_past_midnight_runs_into_the_next_day() {
        let s = sched("UTC", &[Weekday::Fri], "22:00", "06:00");
        // Friday 16 January 2026 22:00 to Saturday 06:00.
        assert!(s.is_open(utc(2026, 1, 17, 3, 0)));
        assert!(!s.is_open(utc(2026, 1, 17, 6, 0)));
        assert!(!s.is_open(utc(2026, 1, 16, 21, 59)));
    }

    #[test]
    fn whole_week_never_changes_and_exceptions_close_a_day() {
        let mut spec = ScheduleSpec {
            time_zone: "UTC".into(),
            ranges: vec![WeeklyRange {
                days: Weekday::ALL.to_vec(),
                start: LocalTime::MIDNIGHT,
                end: LocalTime::END_OF_DAY,
            }],
            exceptions: vec![],
        };
        let s = CompiledSchedule::compile(&spec).unwrap();
        let st = s.state_at(utc(2026, 1, 12, 9, 0));
        assert!(st.active);
        assert_eq!(st.next_change, None);
        spec.exceptions = vec![chrono::NaiveDate::from_ymd_opt(2026, 1, 14).unwrap()];
        let s = CompiledSchedule::compile(&spec).unwrap();
        let st = s.state_at(utc(2026, 1, 12, 9, 0));
        assert_eq!(st.next_change, Some(utc(2026, 1, 14, 0, 0)));
        let st = s.state_at(utc(2026, 1, 14, 12, 0));
        assert!(!st.active);
        assert_eq!(st.next_change, Some(utc(2026, 1, 15, 0, 0)));
    }

    #[test]
    fn exception_cuts_the_tail_of_a_night_range() {
        let s = CompiledSchedule::compile(&ScheduleSpec {
            time_zone: "UTC".into(),
            ranges: vec![WeeklyRange {
                days: Weekday::ALL.to_vec(),
                start: t("20:00"),
                end: t("04:00"),
            }],
            exceptions: vec![chrono::NaiveDate::from_ymd_opt(2026, 1, 14).unwrap()],
        })
        .unwrap();
        assert!(s.is_open(utc(2026, 1, 13, 23, 0)));
        assert!(!s.is_open(utc(2026, 1, 14, 1, 0)));
        assert!(!s.is_open(utc(2026, 1, 14, 21, 0)));
        assert!(
            s.is_open(utc(2026, 1, 15, 1, 0)),
            "the evening of the 14th belongs to the 14th"
        );
    }

    #[test]
    fn validation_names_the_problem() {
        let bad_zone = ScheduleSpec {
            time_zone: "Mars/Olympus".into(),
            ranges: vec![],
            exceptions: vec![],
        };
        assert_eq!(
            validate_schedule(&bad_zone),
            Err(CalendarError::UnknownTimeZone("Mars/Olympus".into()))
        );
        let empty = ScheduleSpec {
            time_zone: "UTC".into(),
            ranges: vec![WeeklyRange {
                days: vec![Weekday::Mon],
                start: t("08:00"),
                end: t("08:00"),
            }],
            exceptions: vec![],
        };
        assert_eq!(
            validate_schedule(&empty),
            Err(CalendarError::EmptyRange { index: 0 })
        );
        assert_eq!(
            validate_window(&WindowTiming::Once {
                start: utc(2026, 1, 1, 1, 0),
                end: utc(2026, 1, 1, 1, 0)
            }),
            Err(CalendarError::EndsBeforeStart)
        );
        assert!(time_zone_names().iter().any(|z| z == "Europe/Sarajevo"));
    }

    #[test]
    fn weekly_window_duration_is_elapsed_time_across_dst() {
        let w = CompiledWindow::compile(
            &WindowTiming::Weekly {
                time_zone: "Europe/Sarajevo".into(),
                days: vec![Weekday::Sat],
                start: t("23:00"),
                duration_minutes: 240,
            },
            None,
        )
        .unwrap();
        // Saturday 28 March 2026 23:00 CET = 22:00 UTC, four hours later 02:00 UTC.
        assert_eq!(
            w.current(utc(2026, 3, 29, 1, 30)),
            Some((utc(2026, 3, 28, 22, 0), utc(2026, 3, 29, 2, 0)))
        );
        let st = w.state_at(utc(2026, 3, 29, 1, 30));
        assert!(st.active);
        assert_eq!(st.next_change, Some(utc(2026, 3, 29, 2, 0)));
        let st = w.state_at(utc(2026, 3, 29, 2, 0));
        assert!(!st.active);
        // Next Saturday is summer time: 23:00 CEST = 21:00 UTC.
        assert_eq!(st.next_change, Some(utc(2026, 4, 4, 21, 0)));
    }

    #[test]
    fn monthly_windows_by_day_and_by_weekday() {
        let second_tuesday = CompiledWindow::compile(
            &WindowTiming::Monthly {
                time_zone: "UTC".into(),
                day: MonthDay::Weekday {
                    week: WeekOfMonth::Second,
                    weekday: Weekday::Tue,
                },
                start: t("20:00"),
                duration_minutes: 120,
            },
            None,
        )
        .unwrap();
        let st = second_tuesday.state_at(utc(2026, 1, 1, 0, 0));
        assert_eq!(st.next_change, Some(utc(2026, 1, 13, 20, 0)));
        let st = second_tuesday.state_at(utc(2026, 1, 13, 23, 0));
        assert_eq!(st.next_change, Some(utc(2026, 2, 10, 20, 0)));

        let day31 = CompiledWindow::compile(
            &WindowTiming::Monthly {
                time_zone: "UTC".into(),
                day: MonthDay::Day { day: 31 },
                start: t("01:00"),
                duration_minutes: 60,
            },
            None,
        )
        .unwrap();
        let st = day31.state_at(utc(2026, 2, 1, 0, 0));
        assert_eq!(
            st.next_change,
            Some(utc(2026, 2, 28, 1, 0)),
            "the last day of a shorter month"
        );
    }

    #[test]
    fn adjustment_ends_one_occurrence_early_or_late() {
        let timing = WindowTiming::Weekly {
            time_zone: "UTC".into(),
            days: vec![Weekday::Mon],
            start: t("01:00"),
            duration_minutes: 60,
        };
        let start = utc(2026, 1, 12, 1, 0);
        let early = CompiledWindow::compile(
            &timing,
            Some(MaintenanceAdjustment {
                occurrence_start: start,
                end: utc(2026, 1, 12, 1, 20),
            }),
        )
        .unwrap();
        assert!(early.current(utc(2026, 1, 12, 1, 30)).is_none());
        assert!(
            early.current(utc(2026, 1, 19, 1, 30)).is_some(),
            "later occurrences keep their length"
        );
        let late = CompiledWindow::compile(
            &timing,
            Some(MaintenanceAdjustment {
                occurrence_start: start,
                end: utc(2026, 1, 12, 5, 0),
            }),
        )
        .unwrap();
        assert_eq!(
            late.state_at(utc(2026, 1, 12, 4, 0)).next_change,
            Some(utc(2026, 1, 12, 5, 0))
        );
        let up = upcoming_occurrences(&timing, None, utc(2026, 1, 12, 1, 30), 2);
        assert_eq!(
            up,
            vec![
                (start, utc(2026, 1, 12, 2, 0)),
                (utc(2026, 1, 19, 1, 0), utc(2026, 1, 19, 2, 0))
            ]
        );
    }

    #[test]
    fn one_off_window() {
        let w = CompiledWindow::compile(
            &WindowTiming::Once {
                start: utc(2026, 1, 12, 1, 0),
                end: utc(2026, 1, 12, 3, 0),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            w.state_at(utc(2026, 1, 12, 0, 0)),
            CalendarState {
                active: false,
                next_change: Some(utc(2026, 1, 12, 1, 0))
            }
        );
        assert_eq!(
            w.state_at(utc(2026, 1, 12, 2, 0)).next_change,
            Some(utc(2026, 1, 12, 3, 0))
        );
        assert_eq!(
            w.state_at(utc(2026, 1, 12, 3, 0)),
            CalendarState {
                active: false,
                next_change: None
            }
        );
    }
}
