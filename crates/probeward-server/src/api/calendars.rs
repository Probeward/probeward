//! Schedules and maintenance windows.
//!
//! A schedule is shared by every node that names it, so changing or deleting one changes how
//! many sensors are monitored or notified at once: only admins edit schedules. Operators
//! already change node settings, so they attach schedules to nodes, and they run maintenance:
//! creating windows, ending them early and extending them are everyday operational work.
//!
//! The engine evaluates both from the configuration it is given; these handlers only store
//! definitions and bump the configuration revision, so a change reaches the engine like any
//! other settings change.

use crate::api::{VersionParam, publish_tree_changed, with_current_version};
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Authz, Node};
use crate::dto::{NodeKind, NodeRefDto};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError, UsageRef};
use crate::extract::{Json, Path, Query};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use probeward_engine::calendar::{
    CalendarError, CompiledSchedule, CompiledWindow, MAX_WINDOW_MINUTES, time_zone_names,
    upcoming_occurrences, validate_schedule, validate_window,
};
use probeward_model::{
    LocalTime, MaintenanceAdjustment, MaintenanceWindowId, MonthDay, ScheduleId, ScheduleSpec,
    WeekOfMonth, Weekday, WeeklyRange, WindowTiming,
};
use probeward_store::{
    MaintenanceWindow, MaintenanceWindowUpdate, NewMaintenanceWindow, NewSchedule, NodeRef,
    Schedule,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// How many upcoming occurrences a window lists.
const UPCOMING: usize = 5;
pub(crate) const MAX_REASON: usize = 500;
pub(crate) const MAX_EXCEPTIONS: usize = 366;
pub(crate) const MAX_RANGES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Weekday)]
pub enum WeekdayDto {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl From<Weekday> for WeekdayDto {
    fn from(d: Weekday) -> Self {
        match d {
            Weekday::Mon => WeekdayDto::Mon,
            Weekday::Tue => WeekdayDto::Tue,
            Weekday::Wed => WeekdayDto::Wed,
            Weekday::Thu => WeekdayDto::Thu,
            Weekday::Fri => WeekdayDto::Fri,
            Weekday::Sat => WeekdayDto::Sat,
            Weekday::Sun => WeekdayDto::Sun,
        }
    }
}

impl From<WeekdayDto> for Weekday {
    fn from(d: WeekdayDto) -> Self {
        match d {
            WeekdayDto::Mon => Weekday::Mon,
            WeekdayDto::Tue => Weekday::Tue,
            WeekdayDto::Wed => Weekday::Wed,
            WeekdayDto::Thu => Weekday::Thu,
            WeekdayDto::Fri => Weekday::Fri,
            WeekdayDto::Sat => Weekday::Sat,
            WeekdayDto::Sun => Weekday::Sun,
        }
    }
}

/// One weekly time range. When `end` is not after `start` the range runs past midnight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WeeklyRange)]
pub struct WeeklyRangeDto {
    pub days: Vec<WeekdayDto>,
    /// Local time `HH:MM`.
    #[schema(example = "08:00")]
    pub start: String,
    /// Local time `HH:MM`; `24:00` is the following midnight.
    #[schema(example = "17:00")]
    pub end: String,
}

/// A weekly pattern of time ranges in an IANA time zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ScheduleSpec)]
pub struct ScheduleSpecDto {
    #[schema(example = "Europe/Sarajevo")]
    pub time_zone: String,
    pub ranges: Vec<WeeklyRangeDto>,
    /// Local dates on which the schedule is closed all day.
    #[serde(default)]
    pub exceptions: Vec<NaiveDate>,
}

impl From<&ScheduleSpec> for ScheduleSpecDto {
    fn from(s: &ScheduleSpec) -> Self {
        ScheduleSpecDto {
            time_zone: s.time_zone.clone(),
            ranges: s
                .ranges
                .iter()
                .map(|r| WeeklyRangeDto {
                    days: r.days.iter().map(|d| (*d).into()).collect(),
                    start: r.start.to_string(),
                    end: r.end.to_string(),
                })
                .collect(),
            exceptions: s.exceptions.clone(),
        }
    }
}

fn parse_time(errors: &mut Vec<FieldError>, field: String, s: &str) -> LocalTime {
    match s.parse::<LocalTime>() {
        Ok(t) => t,
        Err(_) => {
            errors.push(FieldError::new(
                field,
                "must be a time HH:MM from 00:00 to 24:00",
            ));
            LocalTime::MIDNIGHT
        }
    }
}

fn calendar_field(e: &CalendarError) -> &'static str {
    match e {
        CalendarError::UnknownTimeZone(_) => "time_zone",
        CalendarError::NoRanges | CalendarError::EmptyRange { .. } => "ranges",
        CalendarError::NoDays => "days",
        CalendarError::StartAtEndOfDay => "start",
        CalendarError::ZeroDuration | CalendarError::DurationTooLong => "duration_minutes",
        CalendarError::EndsBeforeStart => "end",
        CalendarError::DayOutOfRange(_) => "day",
    }
}

fn spec_from_dto(field: &str, d: &ScheduleSpecDto) -> ApiResult<ScheduleSpec> {
    let mut e = Vec::new();
    if d.ranges.len() > MAX_RANGES {
        e.push(FieldError::new(
            format!("{field}.ranges"),
            format!("may hold at most {MAX_RANGES} ranges"),
        ));
    }
    if d.exceptions.len() > MAX_EXCEPTIONS {
        e.push(FieldError::new(
            format!("{field}.exceptions"),
            format!("may hold at most {MAX_EXCEPTIONS} dates"),
        ));
    }
    let mut ranges = Vec::with_capacity(d.ranges.len());
    for (i, r) in d.ranges.iter().enumerate() {
        if r.days.is_empty() {
            e.push(FieldError::new(
                format!("{field}.ranges[{i}].days"),
                "pick at least one day of the week",
            ));
        }
        let start = parse_time(&mut e, format!("{field}.ranges[{i}].start"), &r.start);
        let end = parse_time(&mut e, format!("{field}.ranges[{i}].end"), &r.end);
        let mut days: Vec<Weekday> = r.days.iter().map(|d| (*d).into()).collect();
        days.sort();
        days.dedup();
        ranges.push(WeeklyRange { days, start, end });
    }
    let mut exceptions = d.exceptions.clone();
    exceptions.sort();
    exceptions.dedup();
    let spec = ScheduleSpec {
        time_zone: d.time_zone.trim().to_owned(),
        ranges,
        exceptions,
    };
    if e.is_empty()
        && let Err(err) = validate_schedule(&spec)
    {
        let sub = match err {
            CalendarError::EmptyRange { index } => format!("ranges[{index}]"),
            ref other => calendar_field(other).to_owned(),
        };
        e.push(FieldError::new(format!("{field}.{sub}"), err.to_string()));
    }
    if e.is_empty() {
        Ok(spec)
    } else {
        Err(ApiError::validation(e))
    }
}

/// A node that names a schedule in its own settings.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = ScheduleUser)]
pub struct ScheduleUserDto {
    pub node: NodeRefDto,
    pub name: String,
    /// Used as the node's monitoring schedule.
    pub monitoring: bool,
    /// Used by at least one of the node's notification rules.
    pub notification: bool,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Schedule)]
pub struct ScheduleDto {
    pub id: Uuid,
    #[schema(example = "Office hours")]
    pub name: String,
    pub spec: ScheduleSpecDto,
    /// Open at the time of the request.
    pub open_now: bool,
    /// When it next opens or closes; `null` if it never changes.
    pub next_change: Option<DateTime<Utc>>,
    /// The nodes whose own settings name it.
    pub used_by: Vec<ScheduleUserDto>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

fn schedule_dto(s: &Schedule, now: DateTime<Utc>, users: Vec<ScheduleUserDto>) -> ScheduleDto {
    let st = CompiledSchedule::compile(&s.spec)
        .map(|c| c.state_at(now))
        .ok();
    ScheduleDto {
        id: s.id.0,
        name: s.name.clone(),
        spec: (&s.spec).into(),
        open_now: st.is_some_and(|x| x.active),
        next_change: st.and_then(|x| x.next_change),
        used_by: users,
        created_at: s.created_at,
        updated_at: s.updated_at,
        version: s.version,
    }
}

/// The nodes naming schedule `id`; with `az`, only those the caller can see.
async fn schedule_users(
    state: &AppState,
    id: ScheduleId,
    az: Option<&Authz>,
) -> ApiResult<Vec<ScheduleUserDto>> {
    Ok(state
        .store
        .schedules()
        .users(id)
        .await?
        .into_iter()
        .filter(|u| az.is_none_or(|az| az.sees(Node::from(u.node))))
        .map(|u| ScheduleUserDto {
            node: u.node.into(),
            name: u.name,
            monitoring: u.monitoring,
            notification: u.notification,
        })
        .collect())
}

/// The audited form: the definition without the derived fields.
#[derive(Serialize)]
struct ScheduleAudit<'a> {
    name: &'a str,
    spec: ScheduleSpecDto,
    version: i64,
}

fn schedule_audit(s: &Schedule) -> ScheduleAudit<'_> {
    ScheduleAudit {
        name: &s.name,
        spec: (&s.spec).into(),
        version: s.version,
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSchedule {
    pub name: String,
    pub spec: ScheduleSpecDto,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSchedule {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    /// Replaces the whole definition.
    #[serde(default)]
    pub spec: Option<ScheduleSpecDto>,
}

#[utoipa::path(get, path = "/api/v1/schedules", tag = "schedules",
    responses((status = 200, body = [ScheduleDto])))]
pub async fn list_schedules(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<Vec<ScheduleDto>>> {
    let az = ctx.authz()?;
    let now = state.now();
    let mut out = Vec::new();
    for s in state.store.schedules().list().await? {
        let users = schedule_users(&state, s.id, Some(az)).await?;
        out.push(schedule_dto(&s, now, users));
    }
    Ok(axum::Json(out))
}

#[utoipa::path(get, path = "/api/v1/schedules/{id}", tag = "schedules",
    params(("id" = Uuid, Path, description = "Schedule id")),
    responses((status = 200, body = ScheduleDto), (status = 404, body = ErrorBody)))]
pub async fn get_schedule(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<ScheduleDto>> {
    let az = ctx.authz()?;
    let s = state.store.schedules().get(ScheduleId(id)).await?;
    let users = schedule_users(&state, s.id, Some(az)).await?;
    Ok(axum::Json(schedule_dto(&s, state.now(), users)))
}

#[utoipa::path(post, path = "/api/v1/schedules", tag = "schedules", request_body = CreateSchedule,
    responses((status = 201, body = ScheduleDto), (status = 400, body = ErrorBody),
              (status = 409, description = "The name is taken", body = ErrorBody)))]
pub async fn create_schedule(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateSchedule>,
) -> ApiResult<(StatusCode, axum::Json<ScheduleDto>)> {
    let name = crate::api::nodes::check_name("name", &body.name)
        .map_err(|f| ApiError::validation(vec![f]))?;
    let spec = spec_from_dto("spec", &body.spec)?;
    let s = state
        .store
        .schedules()
        .create(&NewSchedule {
            id: ScheduleId::new(),
            name,
            spec,
        })
        .await?;
    Audit::new(
        &state,
        &ctx,
        "schedule.create",
        "schedule",
        Some(s.id.to_string()),
    )
    .after(schedule_audit(&s))
    .write(&state, &ctx)
    .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(schedule_dto(&s, state.now(), Vec::new())),
    ))
}

#[utoipa::path(patch, path = "/api/v1/schedules/{id}", tag = "schedules", request_body = UpdateSchedule,
    params(("id" = Uuid, Path, description = "Schedule id")),
    responses((status = 200, body = ScheduleDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_schedule(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateSchedule>,
) -> ApiResult<axum::Json<ScheduleDto>> {
    let id = ScheduleId(id);
    let before = state.store.schedules().get(id).await?;
    let name = match &body.name {
        Some(n) => {
            crate::api::nodes::check_name("name", n).map_err(|f| ApiError::validation(vec![f]))?
        }
        None => before.name.clone(),
    };
    let spec = match &body.spec {
        Some(s) => spec_from_dto("spec", s)?,
        None => before.spec.clone(),
    };
    let after = match state
        .store
        .schedules()
        .update(id, body.version, &name, &spec)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            let current = state
                .store
                .schedules()
                .get(id)
                .await
                .ok()
                .map(|s| s.version);
            return Err(with_current_version(e, current));
        }
    };
    Audit::new(
        &state,
        &ctx,
        "schedule.update",
        "schedule",
        Some(id.to_string()),
    )
    .before(schedule_audit(&before))
    .after(schedule_audit(&after))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    let users = schedule_users(&state, id, None).await?;
    Ok(axum::Json(schedule_dto(&after, state.now(), users)))
}

#[utoipa::path(delete, path = "/api/v1/schedules/{id}", tag = "schedules",
    params(("id" = Uuid, Path, description = "Schedule id"), VersionParam),
    responses((status = 204, description = "Deleted"), (status = 404, body = ErrorBody),
              (status = 409, description = "Still named in node settings (see `usage`), or a version conflict", body = ErrorBody)))]
pub async fn delete_schedule(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Query(v): Query<VersionParam>,
) -> ApiResult<StatusCode> {
    let id = ScheduleId(id);
    let before = state.store.schedules().get(id).await?;
    if before.version != v.version {
        return Err(ApiError::version_conflict(
            "the schedule was changed by someone else; reload it and try again",
            Some(before.version),
        ));
    }
    let used = state.store.schedules().users(id).await?;
    if !used.is_empty() {
        let n = used.len();
        let usage = used
            .into_iter()
            .map(|u| {
                let r: NodeRefDto = u.node.into();
                UsageRef {
                    object_type: r.kind.as_str().to_owned(),
                    object_id: Some(r.id.to_string()),
                    name: u.name,
                    field: match (u.monitoring, u.notification) {
                        (true, true) => "settings.monitoring_schedule, settings.notify",
                        (true, false) => "settings.monitoring_schedule",
                        _ => "settings.notify",
                    }
                    .into(),
                }
            })
            .collect();
        return Err(ApiError::conflict(
            "in_use",
            format!(
                "the schedule is used in the settings of {n} node{}; change those first",
                if n == 1 { "" } else { "s" }
            ),
        )
        .with_usage(usage));
    }
    state.store.schedules().delete(id).await?;
    Audit::new(
        &state,
        &ctx,
        "schedule.delete",
        "schedule",
        Some(id.to_string()),
    )
    .before(schedule_audit(&before))
    .write(&state, &ctx)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/time-zones", tag = "schedules",
    responses((status = 200, description = "Every IANA time zone name the server knows, sorted", body = [String])))]
pub async fn time_zones() -> axum::Json<Vec<String>> {
    axum::Json(time_zone_names())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = WeekOfMonth)]
pub enum WeekOfMonthDto {
    First,
    Second,
    Third,
    Fourth,
    Last,
}

/// Which day of the month a monthly window starts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = MonthDay)]
pub enum MonthDayDto {
    /// Day 1 to 31; in a shorter month, its last day.
    Day { day: u8 },
    /// For example the second Tuesday or the last Sunday.
    Weekday {
        week: WeekOfMonthDto,
        weekday: WeekdayDto,
    },
}

/// When a maintenance window is in force.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = WindowTiming)]
pub enum WindowTimingDto {
    /// One-off, between two instants.
    Once {
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    },
    /// On each of `days` at `start` local time, for `duration_minutes` of elapsed time.
    Weekly {
        time_zone: String,
        days: Vec<WeekdayDto>,
        #[schema(example = "22:00")]
        start: String,
        duration_minutes: u32,
    },
    /// Once a month at `start` local time, for `duration_minutes` of elapsed time.
    Monthly {
        time_zone: String,
        day: MonthDayDto,
        #[schema(example = "02:00")]
        start: String,
        duration_minutes: u32,
    },
}

fn week_to(w: WeekOfMonth) -> WeekOfMonthDto {
    match w {
        WeekOfMonth::First => WeekOfMonthDto::First,
        WeekOfMonth::Second => WeekOfMonthDto::Second,
        WeekOfMonth::Third => WeekOfMonthDto::Third,
        WeekOfMonth::Fourth => WeekOfMonthDto::Fourth,
        WeekOfMonth::Last => WeekOfMonthDto::Last,
    }
}

fn week_from(w: WeekOfMonthDto) -> WeekOfMonth {
    match w {
        WeekOfMonthDto::First => WeekOfMonth::First,
        WeekOfMonthDto::Second => WeekOfMonth::Second,
        WeekOfMonthDto::Third => WeekOfMonth::Third,
        WeekOfMonthDto::Fourth => WeekOfMonth::Fourth,
        WeekOfMonthDto::Last => WeekOfMonth::Last,
    }
}

impl From<&WindowTiming> for WindowTimingDto {
    fn from(t: &WindowTiming) -> Self {
        match t {
            WindowTiming::Once { start, end } => WindowTimingDto::Once {
                start: *start,
                end: *end,
            },
            WindowTiming::Weekly {
                time_zone,
                days,
                start,
                duration_minutes,
            } => WindowTimingDto::Weekly {
                time_zone: time_zone.clone(),
                days: days.iter().map(|d| (*d).into()).collect(),
                start: start.to_string(),
                duration_minutes: *duration_minutes,
            },
            WindowTiming::Monthly {
                time_zone,
                day,
                start,
                duration_minutes,
            } => WindowTimingDto::Monthly {
                time_zone: time_zone.clone(),
                day: match day {
                    MonthDay::Day { day } => MonthDayDto::Day { day: *day },
                    MonthDay::Weekday { week, weekday } => MonthDayDto::Weekday {
                        week: week_to(*week),
                        weekday: (*weekday).into(),
                    },
                },
                start: start.to_string(),
                duration_minutes: *duration_minutes,
            },
        }
    }
}

fn timing_from_dto(d: &WindowTimingDto) -> ApiResult<WindowTiming> {
    let mut e = Vec::new();
    let t = match d {
        WindowTimingDto::Once { start, end } => WindowTiming::Once {
            start: *start,
            end: *end,
        },
        WindowTimingDto::Weekly {
            time_zone,
            days,
            start,
            duration_minutes,
        } => {
            let mut days: Vec<Weekday> = days.iter().map(|d| (*d).into()).collect();
            days.sort();
            days.dedup();
            WindowTiming::Weekly {
                time_zone: time_zone.trim().to_owned(),
                days,
                start: parse_time(&mut e, "timing.start".into(), start),
                duration_minutes: *duration_minutes,
            }
        }
        WindowTimingDto::Monthly {
            time_zone,
            day,
            start,
            duration_minutes,
        } => WindowTiming::Monthly {
            time_zone: time_zone.trim().to_owned(),
            day: match day {
                MonthDayDto::Day { day } => MonthDay::Day { day: *day },
                MonthDayDto::Weekday { week, weekday } => MonthDay::Weekday {
                    week: week_from(*week),
                    weekday: (*weekday).into(),
                },
            },
            start: parse_time(&mut e, "timing.start".into(), start),
            duration_minutes: *duration_minutes,
        },
    };
    if e.is_empty()
        && let Err(err) = validate_window(&t)
    {
        e.push(FieldError::new(
            format!("timing.{}", calendar_field(&err)),
            err.to_string(),
        ));
    }
    if let WindowTiming::Once { start, end } = &t
        && e.is_empty()
        && *end - *start > TimeDelta::minutes(i64::from(MAX_WINDOW_MINUTES))
    {
        e.push(FieldError::new(
            "timing.end",
            CalendarError::DurationTooLong.to_string(),
        ));
    }
    if e.is_empty() {
        Ok(t)
    } else {
        Err(ApiError::validation(e))
    }
}

/// One occurrence of a window.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[schema(as = WindowOccurrence)]
pub struct OccurrenceDto {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = MaintenanceWindow)]
pub struct MaintenanceWindowDto {
    pub id: Uuid,
    #[schema(example = "Firmware upgrade")]
    pub name: String,
    pub reason: String,
    /// The node it applies to, with everything below it.
    pub node: NodeRefDto,
    /// The node's name; `null` if it has just been deleted.
    pub node_name: Option<String>,
    pub timing: WindowTimingDto,
    /// Stop polling during the window as well, instead of only keeping quiet.
    pub stop_polling: bool,
    pub created_by: Option<Uuid>,
    /// The creating user's name; `null` if that user was deleted.
    pub created_by_name: Option<String>,
    /// In force at the time of the request.
    pub active: bool,
    /// The occurrence in force now, after any end-early or extension.
    pub current: Option<OccurrenceDto>,
    /// The next occurrences that have not ended yet, the current one first.
    pub upcoming: Vec<OccurrenceDto>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

async fn node_name(state: &AppState, node: NodeRef) -> Option<String> {
    let t = state.store.tree();
    match node {
        NodeRef::Probe(i) => t.probe(i).await.ok().map(|n| n.name),
        NodeRef::Group(i) => t.group(i).await.ok().map(|n| n.name),
        NodeRef::Device(i) => t.device(i).await.ok().map(|n| n.name),
        NodeRef::Sensor(i) => t.sensor(i).await.ok().map(|n| n.name),
    }
}

fn current_occurrence(
    w: &MaintenanceWindow,
    now: DateTime<Utc>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    CompiledWindow::compile(&w.timing, w.adjustment)
        .ok()
        .and_then(|c| c.current(now))
}

async fn window_dto(state: &AppState, w: &MaintenanceWindow) -> MaintenanceWindowDto {
    let now = state.now();
    let current = current_occurrence(w, now);
    let created_by_name = match w.created_by {
        Some(u) => state.store.users().get(u).await.ok().map(|u| u.username),
        None => None,
    };
    MaintenanceWindowDto {
        id: w.id.0,
        name: w.name.clone(),
        reason: w.reason.clone(),
        node: w.node.into(),
        node_name: node_name(state, w.node).await,
        timing: (&w.timing).into(),
        stop_polling: w.stop_polling,
        created_by: w.created_by.map(|u| u.0),
        created_by_name,
        active: current.is_some(),
        current: current.map(|(start, end)| OccurrenceDto { start, end }),
        upcoming: upcoming_occurrences(&w.timing, w.adjustment, now, UPCOMING)
            .into_iter()
            .map(|(start, end)| OccurrenceDto { start, end })
            .collect(),
        created_at: w.created_at,
        updated_at: w.updated_at,
        version: w.version,
    }
}

/// The audited form: the definition without the derived fields.
#[derive(Serialize)]
struct WindowAudit<'a> {
    name: &'a str,
    reason: &'a str,
    node: NodeRefDto,
    timing: WindowTimingDto,
    adjustment: Option<MaintenanceAdjustment>,
    stop_polling: bool,
    version: i64,
}

fn window_audit(w: &MaintenanceWindow) -> WindowAudit<'_> {
    WindowAudit {
        name: &w.name,
        reason: &w.reason,
        node: w.node.into(),
        timing: (&w.timing).into(),
        adjustment: w.adjustment,
        stop_polling: w.stop_polling,
        version: w.version,
    }
}

fn check_reason(r: &str) -> ApiResult<String> {
    let r = r.trim();
    if r.is_empty() || r.chars().count() > MAX_REASON {
        return Err(ApiError::field(
            "reason",
            format!("must be 1 to {MAX_REASON} characters"),
        ));
    }
    Ok(r.to_owned())
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateMaintenanceWindow {
    pub name: String,
    /// Why the window exists, shown with it everywhere.
    pub reason: String,
    pub node: NodeRefDto,
    pub timing: WindowTimingDto,
    /// Defaults to false: polling and history continue.
    #[serde(default)]
    pub stop_polling: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateMaintenanceWindow {
    pub version: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Replaces the timing, and drops any end-early or extension of a recurring window.
    #[serde(default)]
    pub timing: Option<WindowTimingDto>,
    #[serde(default)]
    pub stop_polling: Option<bool>,
}

/// Which windows to list.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct WindowFilter {
    /// Only windows attached to this kind of node; give with `node_id`.
    #[serde(default)]
    pub node_type: Option<NodeKind>,
    #[serde(default)]
    pub node_id: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/v1/maintenance-windows", tag = "schedules",
    params(WindowFilter),
    responses((status = 200, description = "Windows in force first, then by their next start", body = [MaintenanceWindowDto])))]
pub async fn list_windows(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(f): Query<WindowFilter>,
) -> ApiResult<axum::Json<Vec<MaintenanceWindowDto>>> {
    let az = ctx.authz()?;
    let only = match (f.node_type, f.node_id) {
        (Some(k), Some(id)) => Some(k.node_ref(id)),
        (None, None) => None,
        _ => {
            return Err(ApiError::field(
                "node_id",
                "give node_type and node_id together",
            ));
        }
    };
    if let Some(n) = only {
        az.require(Action::Read, Node::from(n))?;
    } else {
        az.mark();
    }
    let mut out = Vec::new();
    for w in state.store.maintenance_windows().list().await? {
        if only.is_some_and(|n| n != w.node) || !az.sees(Node::from(w.node)) {
            continue;
        }
        out.push(window_dto(&state, &w).await);
    }
    out.sort_by_key(|w| {
        (
            !w.active,
            w.upcoming.first().map(|o| o.start),
            w.name.to_lowercase(),
        )
    });
    Ok(axum::Json(out))
}

#[utoipa::path(get, path = "/api/v1/maintenance-windows/{id}", tag = "schedules",
    params(("id" = Uuid, Path, description = "Window id")),
    responses((status = 200, body = MaintenanceWindowDto), (status = 404, body = ErrorBody)))]
pub async fn get_window(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<MaintenanceWindowDto>> {
    let w = state
        .store
        .maintenance_windows()
        .get(MaintenanceWindowId(id))
        .await?;
    Ok(axum::Json(window_dto(&state, &w).await))
}

#[utoipa::path(post, path = "/api/v1/maintenance-windows", tag = "schedules", request_body = CreateMaintenanceWindow,
    responses((status = 201, body = MaintenanceWindowDto), (status = 400, body = ErrorBody)))]
pub async fn create_window(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateMaintenanceWindow>,
) -> ApiResult<(StatusCode, axum::Json<MaintenanceWindowDto>)> {
    let user = ctx.user()?.id;
    let node = body.node.kind.node_ref(body.node.id);
    let az = ctx.authz()?;
    // A node the caller cannot see is answered exactly like one that does not exist.
    if !az.sees(Node::from(node)) {
        return Err(ApiError::field(
            "node",
            "refers to a node that does not exist",
        ));
    }
    az.require(Action::Configure, Node::from(node))?;
    let name = crate::api::nodes::check_name("name", &body.name)
        .map_err(|f| ApiError::validation(vec![f]))?;
    let reason = check_reason(&body.reason)?;
    let timing = timing_from_dto(&body.timing)?;
    if let WindowTiming::Once { end, .. } = &timing
        && *end <= state.now()
    {
        return Err(ApiError::field("timing.end", "is in the past"));
    }
    let w = state
        .store
        .maintenance_windows()
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name,
            reason,
            node,
            timing,
            stop_polling: body.stop_polling,
            created_by: Some(user),
        })
        .await?;
    Audit::new(
        &state,
        &ctx,
        "maintenance_window.create",
        "maintenance_window",
        Some(w.id.to_string()),
    )
    .after(window_audit(&w))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok((
        StatusCode::CREATED,
        axum::Json(window_dto(&state, &w).await),
    ))
}

async fn save_window(
    state: &AppState,
    ctx: &Ctx,
    before: &MaintenanceWindow,
    version: i64,
    u: &MaintenanceWindowUpdate,
    action: &str,
) -> ApiResult<MaintenanceWindowDto> {
    let id = before.id;
    let after = match state
        .store
        .maintenance_windows()
        .update(id, version, u)
        .await
    {
        Ok(w) => w,
        Err(e) => {
            let current = state
                .store
                .maintenance_windows()
                .get(id)
                .await
                .ok()
                .map(|w| w.version);
            return Err(with_current_version(e, current));
        }
    };
    Audit::new(
        state,
        ctx,
        action,
        "maintenance_window",
        Some(id.to_string()),
    )
    .before(window_audit(before))
    .after(window_audit(&after))
    .write(state, ctx)
    .await?;
    publish_tree_changed(state).await;
    Ok(window_dto(state, &after).await)
}

fn update_of(w: &MaintenanceWindow) -> MaintenanceWindowUpdate {
    MaintenanceWindowUpdate {
        name: w.name.clone(),
        reason: w.reason.clone(),
        timing: w.timing.clone(),
        adjustment: w.adjustment,
        stop_polling: w.stop_polling,
    }
}

#[utoipa::path(patch, path = "/api/v1/maintenance-windows/{id}", tag = "schedules", request_body = UpdateMaintenanceWindow,
    params(("id" = Uuid, Path, description = "Window id")),
    responses((status = 200, body = MaintenanceWindowDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update_window(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateMaintenanceWindow>,
) -> ApiResult<axum::Json<MaintenanceWindowDto>> {
    let before = state
        .store
        .maintenance_windows()
        .get(MaintenanceWindowId(id))
        .await?;
    let mut u = update_of(&before);
    if let Some(n) = &body.name {
        u.name =
            crate::api::nodes::check_name("name", n).map_err(|f| ApiError::validation(vec![f]))?;
    }
    if let Some(r) = &body.reason {
        u.reason = check_reason(r)?;
    }
    if let Some(t) = &body.timing {
        let t = timing_from_dto(t)?;
        if t != before.timing {
            u.adjustment = None;
        }
        u.timing = t;
    }
    if let Some(s) = body.stop_polling {
        u.stop_polling = s;
    }
    let dto = save_window(
        &state,
        &ctx,
        &before,
        body.version,
        &u,
        "maintenance_window.update",
    )
    .await?;
    Ok(axum::Json(dto))
}

#[utoipa::path(delete, path = "/api/v1/maintenance-windows/{id}", tag = "schedules",
    params(("id" = Uuid, Path, description = "Window id"), VersionParam),
    responses((status = 204, description = "Deleted"), (status = 404, body = ErrorBody),
              (status = 409, body = ErrorBody)))]
pub async fn delete_window(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Query(v): Query<VersionParam>,
) -> ApiResult<StatusCode> {
    let id = MaintenanceWindowId(id);
    let before = state.store.maintenance_windows().get(id).await?;
    if before.version != v.version {
        return Err(ApiError::version_conflict(
            "the window was changed by someone else; reload it and try again",
            Some(before.version),
        ));
    }
    state.store.maintenance_windows().delete(id).await?;
    Audit::new(
        &state,
        &ctx,
        "maintenance_window.delete",
        "maintenance_window",
        Some(id.to_string()),
    )
    .before(window_audit(&before))
    .write(&state, &ctx)
    .await?;
    publish_tree_changed(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Move the end of the occurrence in force now.
fn set_current_end(u: &mut MaintenanceWindowUpdate, start: DateTime<Utc>, end: DateTime<Utc>) {
    match &mut u.timing {
        WindowTiming::Once { end: e, .. } => *e = end,
        _ => {
            u.adjustment = Some(MaintenanceAdjustment {
                occurrence_start: start,
                end,
            })
        }
    }
}

fn not_active() -> ApiError {
    ApiError::conflict(
        "not_active",
        "the window is not in force now; edit or delete it instead",
    )
}

#[utoipa::path(post, path = "/api/v1/maintenance-windows/{id}/end", tag = "schedules", request_body = crate::api::VersionBody,
    params(("id" = Uuid, Path, description = "Window id")),
    responses((status = 200, description = "The occurrence in force ended now; a recurring window still starts again at its next occurrence", body = MaintenanceWindowDto),
              (status = 404, body = ErrorBody),
              (status = 409, description = "Not in force now, or a version conflict", body = ErrorBody)))]
pub async fn end_window(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<crate::api::VersionBody>,
) -> ApiResult<axum::Json<MaintenanceWindowDto>> {
    let before = state
        .store
        .maintenance_windows()
        .get(MaintenanceWindowId(id))
        .await?;
    let now = state.now();
    let Some((start, _)) = current_occurrence(&before, now) else {
        return Err(not_active());
    };
    let mut u = update_of(&before);
    set_current_end(&mut u, start, now);
    let dto = save_window(
        &state,
        &ctx,
        &before,
        body.version,
        &u,
        "maintenance_window.end_early",
    )
    .await?;
    Ok(axum::Json(dto))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtendWindow {
    pub version: i64,
    /// Added to the end of the occurrence in force now.
    #[schema(example = 30)]
    pub minutes: u32,
}

#[utoipa::path(post, path = "/api/v1/maintenance-windows/{id}/extend", tag = "schedules", request_body = ExtendWindow,
    params(("id" = Uuid, Path, description = "Window id")),
    responses((status = 200, description = "The occurrence in force now ends later", body = MaintenanceWindowDto),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 409, description = "Not in force now, or a version conflict", body = ErrorBody)))]
pub async fn extend_window(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
    Json(body): Json<ExtendWindow>,
) -> ApiResult<axum::Json<MaintenanceWindowDto>> {
    if body.minutes == 0 || body.minutes > MAX_WINDOW_MINUTES {
        return Err(ApiError::field(
            "minutes",
            format!("must be between 1 and {MAX_WINDOW_MINUTES}"),
        ));
    }
    let before = state
        .store
        .maintenance_windows()
        .get(MaintenanceWindowId(id))
        .await?;
    let now = state.now();
    let Some((start, end)) = current_occurrence(&before, now) else {
        return Err(not_active());
    };
    let new_end = end + TimeDelta::minutes(i64::from(body.minutes));
    if new_end - start > TimeDelta::minutes(i64::from(MAX_WINDOW_MINUTES)) {
        return Err(ApiError::field(
            "minutes",
            CalendarError::DurationTooLong.to_string(),
        ));
    }
    let mut u = update_of(&before);
    set_current_end(&mut u, start, new_end);
    let dto = save_window(
        &state,
        &ctx,
        &before,
        body.version,
        &u,
        "maintenance_window.extend",
    )
    .await?;
    Ok(axum::Json(dto))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_dto_round_trips_through_the_model() {
        let d = ScheduleSpecDto {
            time_zone: "Europe/Sarajevo".into(),
            ranges: vec![WeeklyRangeDto {
                days: vec![WeekdayDto::Tue, WeekdayDto::Mon, WeekdayDto::Mon],
                start: "08:00".into(),
                end: "24:00".into(),
            }],
            exceptions: vec![],
        };
        let spec = spec_from_dto("spec", &d).unwrap();
        assert_eq!(spec.ranges[0].days, vec![Weekday::Mon, Weekday::Tue]);
        let back = ScheduleSpecDto::from(&spec);
        assert_eq!(back.ranges[0].end, "24:00");
        // The API always lists exceptions, even none; the stored form leaves an empty list out.
        assert_eq!(spec_from_dto("spec", &back).unwrap(), spec);
        assert_eq!(
            serde_json::to_value(&back).unwrap()["exceptions"],
            serde_json::json!([])
        );
    }

    #[test]
    fn bad_specs_name_the_field() {
        let mut d = ScheduleSpecDto {
            time_zone: "Mars/Olympus".into(),
            ranges: vec![WeeklyRangeDto {
                days: vec![WeekdayDto::Mon],
                start: "08:00".into(),
                end: "17:00".into(),
            }],
            exceptions: vec![],
        };
        let e = spec_from_dto("spec", &d).unwrap_err();
        let fields = e.detail.fields.unwrap();
        assert_eq!(fields[0].field, "spec.time_zone");
        d.time_zone = "UTC".into();
        d.ranges[0].start = "25:00".into();
        let e = spec_from_dto("spec", &d).unwrap_err();
        assert_eq!(e.detail.fields.unwrap()[0].field, "spec.ranges[0].start");
    }

    #[test]
    fn timing_dto_matches_the_model_json() {
        let d = WindowTimingDto::Monthly {
            time_zone: "America/New_York".into(),
            day: MonthDayDto::Weekday {
                week: WeekOfMonthDto::Second,
                weekday: WeekdayDto::Tue,
            },
            start: "02:00".into(),
            duration_minutes: 120,
        };
        let t = timing_from_dto(&d).unwrap();
        assert_eq!(
            serde_json::to_value(&d).unwrap(),
            serde_json::to_value(&t).unwrap()
        );
        let bad = WindowTimingDto::Weekly {
            time_zone: "UTC".into(),
            days: vec![],
            start: "02:00".into(),
            duration_minutes: 60,
        };
        let e = timing_from_dto(&bad).unwrap_err();
        assert_eq!(e.detail.fields.unwrap()[0].field, "timing.days");
    }
}
