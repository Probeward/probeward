//! The versioned webhook payload, `schema_version` 1.
//!
//! [`build`] turns an engine [`NotificationEvent`] into a [`Payload`], [`build_test`] makes
//! the payload of a test notification and [`build_warden`] that of a Warden session's result. Both are pure: everything the engine does not know
//! (device address, channel names and units, user names, the public URL) comes in through
//! [`Lookup`]. The same [`Payload`] is stored with the event, posted to webhooks as is, and
//! rendered for email, Discord and Telegram by [`super::render`], so every channel says the
//! same thing.
//!
//! Credential values are never part of the input, so they cannot be part of the output. The
//! field reference is `docs/webhook.md`; `docs/webhook-payload.schema.json` is checked against
//! real payloads by a test.

use probeward_engine::{
    Acknowledgement, DependencyKind, EventKind, LimitBound, NotificationEvent, SensorStatus,
    Severity, Trigger, UnknownReason,
};
use probeward_model::{
    ChannelKey, DeviceId, EventId, FailureKind, Freshness, Health, IncidentId, Timestamp, UserId,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

pub const SCHEMA_VERSION: u32 = 1;

/// What the payload builder needs to know beyond the event.
pub trait Lookup {
    /// Name and unit of a channel of a sensor kind. The unit is empty for a plain number.
    fn channel(&self, kind: &str, key: &ChannelKey) -> Option<(String, String)>;
    /// The label a channel of the event's sensor gives a value, when it has one.
    fn value_label(&self, _key: &ChannelKey, _value: f64) -> Option<String> {
        None
    }
    fn device_address(&self, device: DeviceId) -> Option<IpAddr>;
    fn user_name(&self, user: UserId) -> Option<String>;
    /// The base URL users reach, without a trailing slash.
    fn public_url(&self) -> &str;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Opened,
    Repeated,
    Recovered,
    Test,
    Simulated,
    /// A Warden session finished with a report.
    WardenReport,
    /// A Warden session proposes an action and waits for an administrator.
    WardenProposal,
    /// A Warden session failed or expired.
    WardenFailed,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::Opened => "opened",
            EventType::Repeated => "repeated",
            EventType::Recovered => "recovered",
            EventType::Test => "test",
            EventType::Simulated => "simulated",
            EventType::WardenReport => "warden_report",
            EventType::WardenProposal => "warden_proposal",
            EventType::WardenFailed => "warden_failed",
        }
    }

    pub fn is_warden(self) -> bool {
        matches!(
            self,
            EventType::WardenReport | EventType::WardenProposal | EventType::WardenFailed
        )
    }
}

/// The payload. Field order is the order receivers see.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Payload {
    pub schema_version: u32,
    /// Stable across retries of the same notification; receivers deduplicate on it.
    pub event_id: Uuid,
    pub event_type: EventType,
    /// For a `simulated` event, what the simulated notification stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulated_event: Option<SimulatedEvent>,
    /// True for anything caused by Simulate Error. Nothing real is wrong.
    pub simulated: bool,
    /// True for a test notification. Nothing is wrong.
    pub test: bool,
    /// An opening sent late, when the destination's notification schedule opened on an
    /// incident that was already open. Present only when true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delayed: bool,
    pub occurred_at: Timestamp,
    /// One line for humans, e.g. `DOWN web1 / HTTP — connection refused`.
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<IncidentInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceInfo>,
    /// Outermost group first.
    pub group_path: Vec<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<SensorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<TriggerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good: Option<LastGoodInfo>,
    /// Nearest dependency first.
    pub dependency_path: Vec<DependencyInfo>,
    pub suppressed: Vec<SuppressedInfo>,
    /// The device's most recent state changes, oldest first.
    pub recent_changes: Vec<ChangeInfo>,
    /// On the `warden_*` events: the session and what it found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warden: Option<WardenInfo>,
    pub links: Links,
}

/// A Warden session's result. The report, the reason and the proposal are the stored texts,
/// which the core scrubbed of the released credentials' values when the Warden sent them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardenInfo {
    pub session_id: Uuid,
    /// `finished`, `awaiting_approval`, `failed` or `expired`.
    pub state: String,
    /// `report`, `propose` or `fix`.
    pub mode: String,
    /// `reported`, `proposed`, `fixed` or `not_fixed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// The report in Markdown; absent when the session ended without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// Why a session failed or expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<WardenProposalInfo>,
}

/// The playbook action a session proposes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardenProposalInfo {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The role of the host it runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The harness's own words.
    pub reason: String,
}

/// What a simulated notification stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatedEvent {
    Opened,
    Repeated,
    Recovered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorInfo {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IncidentInfo {
    pub id: Uuid,
    pub severity: Severity,
    pub opened_at: Timestamp,
    /// Set on `recovered`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    /// Seconds from opening to `occurred_at` (to recovery, on `recovered`).
    pub duration_secs: i64,
    /// 1 for the first repeat, 0 otherwise.
    pub repeat_number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<AckInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckInfo {
    pub by_user_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_name: Option<String>,
    pub at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// From the last successful poll; absent until one succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
    pub freshness: Freshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<UnknownReason>,
    pub failing: bool,
    pub handling: HandlingInfo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlingInfo {
    pub acknowledged: bool,
    pub paused: bool,
    pub simulated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by_sensor_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awaiting_dependency_sensor_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<MaintenanceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_schedule: Option<OutsideScheduleInfo>,
}

/// The maintenance window a sensor is in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceInfo {
    pub window_id: Uuid,
    pub name: String,
    pub until: Timestamp,
    pub stop_polling: bool,
}

/// The monitoring schedule that is closed for a sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutsideScheduleInfo {
    pub schedule_id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub key: String,
    pub name: String,
    /// Empty for a plain number.
    pub unit: String,
}

/// Why the incident exists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TriggerInfo {
    /// A channel crossed a limit.
    Limit {
        channel: ChannelInfo,
        value: f64,
        /// What the value stands for on a channel that reports a state, when it has a label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_label: Option<String>,
        limit: f64,
        bound: LimitBound,
        health: Health,
    },
    /// The poll failed.
    Failure {
        kind: FailureKind,
        message: String,
    },
    /// The sensor's own verdict, e.g. an unexpected HTTP status.
    Verdict {
        health: Health,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// Simulate Error.
    Simulated {
        by_user_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by_name: Option<String>,
    },
    ProbeNotReporting,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastGoodInfo {
    pub started: Timestamp,
    pub finished: Timestamp,
    /// Seconds between the sample finishing and `occurred_at`.
    pub age_secs: i64,
    pub health: Health,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub channels: Vec<ValueInfo>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ValueInfo {
    pub key: String,
    pub name: String,
    pub unit: String,
    /// `null` when unknown for that poll (e.g. a rate just after a counter reset).
    pub value: Option<f64>,
    /// What the value stands for on a channel that reports a state (`Running`), when the
    /// channel has a label for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyInfo {
    pub sensor: SensorInfo,
    pub device: Named,
    /// `master_check`, `device` or `sensor`.
    pub kind: DependencyKind,
    pub status: StatusInfo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedInfo {
    pub sensor: SensorInfo,
    pub device: Named,
    pub by_sensor_id: Uuid,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeInfo {
    pub at: Timestamp,
    pub sensor_id: Uuid,
    pub sensor_name: String,
    pub before: StatusInfo,
    pub after: StatusInfo,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Links {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_incident: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_sensor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_incident: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_sensor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_deliveries: Option<String>,
}

fn status_info(s: &SensorStatus) -> StatusInfo {
    StatusInfo {
        health: s.health,
        freshness: s.freshness,
        unknown_reason: s.unknown_reason,
        failing: s.failing,
        handling: HandlingInfo {
            acknowledged: s.handling.acknowledged,
            paused: s.handling.paused,
            simulated: s.handling.simulated,
            suppressed_by_sensor_id: s.handling.suppressed_by.map(|x| x.0),
            awaiting_dependency_sensor_id: s.handling.awaiting_dependency.map(|x| x.0),
            maintenance: s.handling.maintenance.as_ref().map(|m| MaintenanceInfo {
                window_id: m.window.0,
                name: m.name.clone(),
                until: m.until,
                stop_polling: m.stop_polling,
            }),
            outside_schedule: s
                .handling
                .outside_schedule
                .as_ref()
                .map(|o| OutsideScheduleInfo {
                    schedule_id: o.schedule.0,
                    name: o.name.clone(),
                    until: o.until,
                }),
        },
    }
}

fn channel_info(lookup: &dyn Lookup, kind: &str, key: &ChannelKey) -> ChannelInfo {
    let (name, unit) = lookup
        .channel(kind, key)
        .unwrap_or_else(|| (key.0.clone(), String::new()));
    ChannelInfo {
        key: key.0.clone(),
        name,
        unit,
    }
}

fn ack_info(lookup: &dyn Lookup, a: &Acknowledgement) -> AckInfo {
    AckInfo {
        by_user_id: a.by.0,
        by_name: lookup.user_name(a.by),
        at: a.at,
        note: a.note.clone(),
    }
}

/// A number as people read it: no trailing `.0`, at most two decimals.
pub fn fmt_number(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

pub fn with_unit(v: f64, unit: &str) -> String {
    match unit {
        "" => fmt_number(v),
        "%" => format!("{}%", fmt_number(v)),
        u => format!("{} {u}", fmt_number(v)),
    }
}

/// What is wrong, in a few words.
pub fn trigger_text(t: &TriggerInfo) -> String {
    match t {
        TriggerInfo::Limit {
            channel,
            value,
            value_label,
            limit,
            bound,
            ..
        } => {
            let which = match bound {
                LimitBound::ErrorMax => "above the error limit",
                LimitBound::ErrorMin => "below the error limit",
                LimitBound::WarnMax => "above the warning limit",
                LimitBound::WarnMin => "below the warning limit",
            };
            format!(
                "{} {} {which} of {}",
                channel.name,
                value_label
                    .clone()
                    .unwrap_or_else(|| with_unit(*value, &channel.unit)),
                with_unit(*limit, &channel.unit)
            )
        }
        TriggerInfo::Failure { message, .. } => message.clone(),
        TriggerInfo::Verdict { message, health } => message.clone().unwrap_or_else(|| {
            match health {
                Health::Up => "the check reports up",
                Health::Warning => "the check reports a warning",
                Health::Down => "the check reports down",
            }
            .to_owned()
        }),
        TriggerInfo::Simulated { by_name, .. } => match by_name {
            Some(n) => format!("error simulated by {n}"),
            None => "simulated error".to_owned(),
        },
        TriggerInfo::ProbeNotReporting => "the probe stopped reporting".to_owned(),
    }
}

/// `5 min`, `2 h 10 min`, `3 d 4 h`.
pub fn fmt_duration(secs: i64) -> String {
    let s = secs.max(0);
    // Rounded to the smallest unit shown, so 179 s reads "3 min" rather than "2 min".
    let hours = (s + 1800) / 3600;
    let minutes = (s + 30) / 60;
    if hours >= 24 {
        format!("{} d {} h", hours / 24, hours % 24)
    } else if minutes >= 60 {
        format!("{} h {} min", minutes / 60, minutes % 60)
    } else if s >= 60 {
        format!("{minutes} min")
    } else {
        format!("{s} s")
    }
}

fn links(public: &str, incident: Option<IncidentId>, sensor: Option<Uuid>) -> Links {
    let public = public.trim_end_matches('/');
    Links {
        ui_incident: incident.map(|i| format!("{public}/incidents/{i}")),
        ui_sensor: sensor.map(|s| format!("{public}/sensors/{s}")),
        api_incident: incident.map(|i| format!("{public}/api/v1/incidents/{i}")),
        api_sensor: sensor.map(|s| format!("{public}/api/v1/sensors/{s}")),
        // The incident itself lists its deliveries; this is the list of failing ones.
        api_deliveries: Some(format!("{public}/api/v1/deliveries/attention")),
    }
}

/// The trigger as receivers see it. `kind` is the sensor's kind, for channel names.
pub fn trigger_info(t: &Trigger, kind: &str, lookup: &dyn Lookup) -> TriggerInfo {
    match t {
        Trigger::Failure { kind, message } => TriggerInfo::Failure {
            kind: *kind,
            message: message.clone(),
        },
        Trigger::Limit {
            channel,
            value,
            bound,
            limit,
            health,
        } => TriggerInfo::Limit {
            channel: channel_info(lookup, kind, channel),
            value: *value,
            value_label: lookup.value_label(channel, *value),
            limit: *limit,
            bound: *bound,
            health: *health,
        },
        Trigger::Verdict { health, message } => TriggerInfo::Verdict {
            health: *health,
            message: message.clone(),
        },
        Trigger::Simulated { by } => TriggerInfo::Simulated {
            by_user_id: by.0,
            by_name: lookup.user_name(*by),
        },
        Trigger::ProbeNotReporting => TriggerInfo::ProbeNotReporting,
    }
}

/// Build the payload of an engine notification. Pure.
pub fn build(ev: &NotificationEvent, lookup: &dyn Lookup) -> Payload {
    let event_type = if ev.simulated {
        EventType::Simulated
    } else {
        match ev.kind {
            EventKind::Opened => EventType::Opened,
            EventKind::Repeated => EventType::Repeated,
            EventKind::Recovered => EventType::Recovered,
        }
    };
    let simulated_event = ev.simulated.then_some(match ev.kind {
        EventKind::Opened => SimulatedEvent::Opened,
        EventKind::Repeated => SimulatedEvent::Repeated,
        EventKind::Recovered => SimulatedEvent::Recovered,
    });
    let kind = ev.sensor.as_ref().map(|s| s.kind.as_str()).unwrap_or("");
    let trigger = trigger_info(&ev.trigger, kind, lookup);
    let recovered = ev.kind == EventKind::Recovered;
    let duration_secs = (ev.at - ev.opened_at).num_seconds().max(0);
    let incident = IncidentInfo {
        id: ev.incident.0,
        severity: ev.severity,
        opened_at: ev.opened_at,
        closed_at: recovered.then_some(ev.at),
        duration_secs,
        repeat_number: ev.repeat_number,
        acknowledged: ev.acknowledged.as_ref().map(|a| ack_info(lookup, a)),
    };
    let last_good = ev.last_good.as_ref().map(|lg| LastGoodInfo {
        started: lg.sample.started,
        finished: lg.sample.finished,
        age_secs: (ev.at - lg.sample.finished).num_seconds().max(0),
        health: lg.sample.health,
        message: lg.sample.message.clone(),
        channels: lg
            .sample
            .channels
            .iter()
            .map(|c| {
                let info = channel_info(lookup, kind, &c.key);
                ValueInfo {
                    key: info.key,
                    name: info.name,
                    unit: info.unit,
                    value: c.value,
                    label: c.value.and_then(|v| lookup.value_label(&c.key, v)),
                }
            })
            .collect(),
    });
    let device = ev.device.as_ref().map(|d| DeviceInfo {
        id: d.id.0,
        name: d.name.clone(),
        address: lookup.device_address(d.id),
    });
    let sensor = ev.sensor.as_ref().map(|s| SensorInfo {
        id: s.id.0,
        name: s.name.clone(),
        kind: s.kind.clone(),
    });
    let mut summary = summary_line(
        event_type,
        simulated_event,
        ev.severity,
        ev.repeat_number,
        device.as_ref().map(|d| d.name.as_str()),
        sensor
            .as_ref()
            .map(|s| s.name.as_str())
            .unwrap_or(ev.probe.name.as_str()),
        &trigger,
        duration_secs,
    );
    if ev.delayed {
        summary.push_str(&format!(
            " (delayed, open for {})",
            fmt_duration(duration_secs)
        ));
    }
    Payload {
        schema_version: SCHEMA_VERSION,
        event_id: ev.event_id.0,
        event_type,
        simulated_event,
        simulated: ev.simulated,
        test: false,
        delayed: ev.delayed,
        occurred_at: ev.at,
        summary,
        incident: Some(incident),
        probe: Some(Named {
            id: ev.probe.id.0,
            name: ev.probe.name.clone(),
        }),
        device,
        group_path: ev
            .group_path
            .iter()
            .map(|g| Named {
                id: g.id.0,
                name: g.name.clone(),
            })
            .collect(),
        warden: None,
        links: links(
            lookup.public_url(),
            Some(ev.incident),
            sensor.as_ref().map(|s| s.id),
        ),
        sensor,
        status: ev.status.as_ref().map(status_info),
        trigger: Some(trigger),
        last_good,
        dependency_path: ev
            .dependency_path
            .iter()
            .map(|l| DependencyInfo {
                sensor: SensorInfo {
                    id: l.sensor.id.0,
                    name: l.sensor.name.clone(),
                    kind: l.sensor.kind.clone(),
                },
                device: Named {
                    id: l.device.id.0,
                    name: l.device.name.clone(),
                },
                kind: l.kind,
                status: status_info(&l.status),
            })
            .collect(),
        suppressed: ev
            .suppressed
            .iter()
            .map(|s| SuppressedInfo {
                sensor: SensorInfo {
                    id: s.sensor.id.0,
                    name: s.sensor.name.clone(),
                    kind: s.sensor.kind.clone(),
                },
                device: Named {
                    id: s.device.id.0,
                    name: s.device.name.clone(),
                },
                by_sensor_id: s.by.0,
                reason: s.reason.clone(),
            })
            .collect(),
        recent_changes: ev
            .recent_changes
            .iter()
            .map(|c| ChangeInfo {
                at: c.at,
                sensor_id: c.sensor.0,
                sensor_name: c.sensor_name.clone(),
                before: status_info(&c.before),
                after: status_info(&c.after),
            })
            .collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn summary_line(
    event_type: EventType,
    simulated: Option<SimulatedEvent>,
    severity: Severity,
    repeat: u32,
    device: Option<&str>,
    subject: &str,
    trigger: &TriggerInfo,
    duration_secs: i64,
) -> String {
    let sev = match severity {
        Severity::Down => "DOWN",
        Severity::Warning => "WARNING",
    };
    let what = match device {
        Some(d) => format!("{d} / {subject}"),
        None => subject.to_owned(),
    };
    let recovered = |prefix: &str| {
        format!(
            "{prefix}RECOVERED {what} — after {}",
            fmt_duration(duration_secs)
        )
    };
    match (event_type, simulated) {
        (EventType::Recovered, _) => recovered(""),
        (EventType::Simulated, Some(SimulatedEvent::Recovered)) => recovered("SIMULATED "),
        (EventType::Repeated, _) => {
            format!(
                "{sev} {what} — {} (reminder {repeat})",
                trigger_text(trigger)
            )
        }
        (EventType::Simulated, Some(SimulatedEvent::Repeated)) => format!(
            "SIMULATED {sev} {what} — {} (reminder {repeat})",
            trigger_text(trigger)
        ),
        (EventType::Simulated, _) => {
            format!("SIMULATED {sev} {what} — {}", trigger_text(trigger))
        }
        _ => format!("{sev} {what} — {}", trigger_text(trigger)),
    }
}

/// The payload of a test notification to one destination. Pure.
pub fn build_test(
    event_id: EventId,
    at: Timestamp,
    destination_name: &str,
    by_name: Option<&str>,
    public_url: &str,
) -> Payload {
    let by = by_name
        .map(|n| format!(", sent by {n}"))
        .unwrap_or_default();
    Payload {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.0,
        event_type: EventType::Test,
        simulated_event: None,
        simulated: false,
        test: true,
        delayed: false,
        occurred_at: at,
        summary: format!("TEST notification to {destination_name}{by} — nothing is wrong"),
        incident: None,
        probe: None,
        device: None,
        group_path: Vec::new(),
        sensor: None,
        status: None,
        trigger: None,
        last_good: None,
        dependency_path: Vec::new(),
        suppressed: Vec::new(),
        recent_changes: Vec::new(),
        warden: None,
        links: Links {
            ui_incident: None,
            ui_sensor: None,
            api_incident: None,
            api_sensor: None,
            api_deliveries: Some(format!(
                "{}/api/v1/deliveries/attention",
                public_url.trim_end_matches('/')
            )),
        },
    }
}

/// A Warden session's result, with what the payload needs about its incident. The texts are
/// the stored, scrubbed ones.
#[derive(Clone, Debug)]
pub struct WardenEvent {
    pub event_id: EventId,
    pub event_type: EventType,
    pub at: Timestamp,
    pub incident: IncidentId,
    pub severity: Severity,
    pub opened_at: Timestamp,
    pub closed_at: Option<Timestamp>,
    pub trigger: TriggerInfo,
    pub probe: Named,
    pub device: DeviceInfo,
    pub group_path: Vec<Named>,
    pub sensor: SensorInfo,
    pub warden: WardenInfo,
}

/// What a session's state means for the summary line.
fn warden_headline(w: &WardenEvent) -> String {
    let info = &w.warden;
    match w.event_type {
        EventType::WardenProposal => {
            let what = info
                .proposal
                .as_ref()
                .map(|p| p.title.clone().unwrap_or_else(|| p.action.clone()))
                .unwrap_or_default();
            format!("proposes `{what}`, approval needed")
        }
        EventType::WardenFailed => {
            let word = if info.state == "expired" {
                "expired"
            } else {
                "failed"
            };
            let reason = info.reason.as_deref().unwrap_or("no reason given");
            // A reason can quote a harness; it is cut to one line.
            let first: String = reason
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(200)
                .collect();
            format!("session {word}: {first}")
        }
        _ => match info.outcome.as_deref() {
            Some("fixed") => "fixed it, the incident closed".to_owned(),
            Some("not_fixed") => "ran the action, the incident is still open".to_owned(),
            _ => "report".to_owned(),
        },
    }
}

/// The payload of a Warden session's result. Pure.
pub fn build_warden(w: &WardenEvent, public_url: &str) -> Payload {
    let summary = format!(
        "WARDEN {} / {} — {}",
        w.device.name,
        w.sensor.name,
        warden_headline(w)
    );
    let duration_secs = (w.closed_at.unwrap_or(w.at) - w.opened_at)
        .num_seconds()
        .max(0);
    Payload {
        schema_version: SCHEMA_VERSION,
        event_id: w.event_id.0,
        event_type: w.event_type,
        simulated_event: None,
        simulated: false,
        test: false,
        delayed: false,
        occurred_at: w.at,
        summary,
        incident: Some(IncidentInfo {
            id: w.incident.0,
            severity: w.severity,
            opened_at: w.opened_at,
            closed_at: w.closed_at,
            duration_secs,
            repeat_number: 0,
            acknowledged: None,
        }),
        probe: Some(w.probe.clone()),
        device: Some(w.device.clone()),
        group_path: w.group_path.clone(),
        sensor: Some(w.sensor.clone()),
        status: None,
        trigger: Some(w.trigger.clone()),
        last_good: None,
        dependency_path: Vec::new(),
        suppressed: Vec::new(),
        recent_changes: Vec::new(),
        warden: Some(w.warden.clone()),
        links: links(public_url, Some(w.incident), Some(w.sensor.id)),
    }
}

/// How long ago, for the last good sample.
pub fn age_text(secs: i64) -> String {
    format!("{} ago", fmt_duration(secs))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chrono::TimeDelta;
    use chrono::{TimeZone, Utc};
    use probeward_engine::{
        DependencyLink, DeviceRef, GoodSample, GroupRef, Handling, LastGood, ProbeRef, SensorRef,
        StateChangeSummary, SuppressedCheck,
    };
    use probeward_model::{ChannelValue, DestinationId, GroupId, ProbeId, SensorId};

    pub struct FixedLookup;

    impl Lookup for FixedLookup {
        fn channel(&self, kind: &str, key: &ChannelKey) -> Option<(String, String)> {
            match (kind, key.as_str()) {
                ("http_status", "response_ms") => Some(("Response time".into(), "ms".into())),
                ("http_status", "status_code") => Some(("Status code".into(), String::new())),
                ("snmp_cpu", "cpu_pct") => Some(("CPU load".into(), "%".into())),
                _ => None,
            }
        }
        fn device_address(&self, _: DeviceId) -> Option<IpAddr> {
            Some(IpAddr::from([192, 0, 2, 10]))
        }
        fn user_name(&self, _: UserId) -> Option<String> {
            Some("alice".into())
        }
        fn public_url(&self) -> &str {
            "https://probeward.example/"
        }
    }

    fn t(s: i64) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 11, 27, 12, 0, 0).unwrap() + TimeDelta::seconds(s)
    }

    fn up() -> SensorStatus {
        SensorStatus {
            health: Some(Health::Up),
            freshness: Freshness::Fresh,
            unknown_reason: None,
            failing: false,
            handling: Handling::default(),
        }
    }

    fn down() -> SensorStatus {
        SensorStatus {
            failing: true,
            freshness: Freshness::CollectionFailure,
            ..up()
        }
    }

    /// A full opened event on `web1 / HTTP`, the shape every channel test starts from.
    pub fn event(kind: EventKind, simulated: bool, trigger: Trigger) -> NotificationEvent {
        let sensor = SensorId(Uuid::from_u128(3));
        let device = DeviceId(Uuid::from_u128(2));
        NotificationEvent {
            event_id: EventId(Uuid::from_u128(99)),
            kind,
            simulated,
            at: t(600),
            incident: IncidentId(Uuid::from_u128(7)),
            severity: Severity::Down,
            opened_at: t(0),
            repeat_number: if kind == EventKind::Repeated { 2 } else { 0 },
            delayed: false,
            probe: ProbeRef {
                id: ProbeId(Uuid::from_u128(1)),
                name: "Local probe".into(),
            },
            device: Some(DeviceRef {
                id: device,
                name: "web1".into(),
            }),
            group_path: vec![
                GroupRef {
                    id: GroupId(Uuid::from_u128(10)),
                    name: "Berlin".into(),
                },
                GroupRef {
                    id: GroupId(Uuid::from_u128(11)),
                    name: "Servers".into(),
                },
            ],
            sensor: Some(SensorRef {
                id: sensor,
                name: "HTTP".into(),
                kind: "http_status".into(),
            }),
            status: Some(down()),
            trigger,
            last_good: Some(LastGood {
                sample: GoodSample {
                    started: t(-60),
                    finished: t(-59),
                    channels: vec![
                        ChannelValue::new("response_ms", 42.5),
                        ChannelValue::new("status_code", 200.0),
                        ChannelValue::unknown("mystery"),
                    ],
                    health: Health::Up,
                    message: Some("HTTP 200".into()),
                },
                age_secs: 659,
            }),
            dependency_path: vec![DependencyLink {
                from: sensor,
                sensor: SensorRef {
                    id: SensorId(Uuid::from_u128(4)),
                    name: "Ping".into(),
                    kind: "ping".into(),
                },
                device: DeviceRef {
                    id: device,
                    name: "web1".into(),
                },
                kind: DependencyKind::MasterCheck,
                status: up(),
            }],
            suppressed: vec![SuppressedCheck {
                sensor: SensorRef {
                    id: SensorId(Uuid::from_u128(5)),
                    name: "Disk".into(),
                    kind: "ssh_disk".into(),
                },
                device: DeviceRef {
                    id: DeviceId(Uuid::from_u128(6)),
                    name: "db1".into(),
                },
                by: sensor,
                reason: "HTTP on web1 is down".into(),
            }],
            recent_changes: vec![StateChangeSummary {
                at: t(0),
                sensor,
                sensor_name: "HTTP".into(),
                before: up(),
                after: down(),
            }],
            acknowledged: (kind == EventKind::Recovered).then(|| Acknowledgement {
                by: UserId(Uuid::from_u128(8)),
                at: t(30),
                note: Some("on it".into()),
            }),
            destinations: vec![DestinationId(Uuid::from_u128(50))],
        }
    }

    pub fn refused() -> Trigger {
        Trigger::Failure {
            kind: FailureKind::Unreachable,
            message: "connection refused".into(),
        }
    }

    #[test]
    fn opened_failure_carries_everything() {
        let p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        assert_eq!(p.schema_version, 1);
        assert_eq!(p.event_type, EventType::Opened);
        assert_eq!(p.summary, "DOWN web1 / HTTP — connection refused");
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["event_type"], "opened");
        assert_eq!(v["event_id"], Uuid::from_u128(99).to_string());
        assert_eq!(v["device"]["address"], "192.0.2.10");
        assert_eq!(v["group_path"][1]["name"], "Servers");
        assert_eq!(v["trigger"]["type"], "failure");
        assert_eq!(v["trigger"]["kind"], "unreachable");
        assert_eq!(v["status"]["freshness"], "collection_failure");
        assert_eq!(v["last_good"]["age_secs"], 659);
        assert_eq!(v["last_good"]["channels"][0]["unit"], "ms");
        assert_eq!(v["last_good"]["channels"][0]["name"], "Response time");
        assert!(v["last_good"]["channels"][2]["value"].is_null());
        assert_eq!(v["dependency_path"][0]["kind"], "master_check");
        assert_eq!(v["suppressed"][0]["device"]["name"], "db1");
        assert_eq!(v["recent_changes"][0]["after"]["failing"], true);
        assert_eq!(
            v["links"]["ui_incident"],
            format!("https://probeward.example/incidents/{}", Uuid::from_u128(7))
        );
        assert_eq!(v["incident"]["duration_secs"], 600);
        assert!(v["incident"].get("closed_at").is_none());
        assert_eq!(v["simulated"], false);
        assert_eq!(v["test"], false);
    }

    #[test]
    fn limit_trigger_has_channel_value_unit_and_limit() {
        let trig = Trigger::Limit {
            channel: ChannelKey::new("response_ms"),
            value: 1500.0,
            bound: LimitBound::ErrorMax,
            limit: 1000.0,
            health: Health::Down,
        };
        let p = build(&event(EventKind::Opened, false, trig), &FixedLookup);
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["trigger"]["type"], "limit");
        assert_eq!(v["trigger"]["channel"]["key"], "response_ms");
        assert_eq!(v["trigger"]["channel"]["unit"], "ms");
        assert_eq!(v["trigger"]["value"], 1500.0);
        assert_eq!(v["trigger"]["limit"], 1000.0);
        assert_eq!(v["trigger"]["bound"], "error_max");
        assert_eq!(
            p.summary,
            "DOWN web1 / HTTP — Response time 1500 ms above the error limit of 1000 ms"
        );
    }

    #[test]
    fn recovered_states_duration_and_acknowledgement() {
        let p = build(&event(EventKind::Recovered, false, refused()), &FixedLookup);
        assert_eq!(p.event_type, EventType::Recovered);
        assert_eq!(p.summary, "RECOVERED web1 / HTTP — after 10 min");
        let i = p.incident.unwrap();
        assert_eq!(i.closed_at, Some(t(600)));
        let a = i.acknowledged.unwrap();
        assert_eq!(a.by_name.as_deref(), Some("alice"));
        assert_eq!(a.note.as_deref(), Some("on it"));
    }

    #[test]
    fn repeated_is_numbered() {
        let p = build(&event(EventKind::Repeated, false, refused()), &FixedLookup);
        assert_eq!(p.event_type, EventType::Repeated);
        assert_eq!(p.incident.unwrap().repeat_number, 2);
        assert!(p.summary.ends_with("(reminder 2)"), "{}", p.summary);
    }

    #[test]
    fn simulated_is_unmistakable() {
        let trig = Trigger::Simulated {
            by: UserId(Uuid::from_u128(8)),
        };
        let p = build(&event(EventKind::Opened, true, trig), &FixedLookup);
        assert_eq!(p.event_type, EventType::Simulated);
        assert_eq!(p.simulated_event, Some(SimulatedEvent::Opened));
        assert!(p.simulated);
        assert_eq!(
            p.summary,
            "SIMULATED DOWN web1 / HTTP — error simulated by alice"
        );
        let r = build(&event(EventKind::Recovered, true, refused()), &FixedLookup);
        assert_eq!(r.event_type, EventType::Simulated);
        assert_eq!(r.simulated_event, Some(SimulatedEvent::Recovered));
        assert!(
            r.summary.starts_with("SIMULATED RECOVERED"),
            "{}",
            r.summary
        );
    }

    #[test]
    fn test_payload_says_nothing_is_wrong() {
        let p = build_test(
            EventId(Uuid::from_u128(1)),
            t(0),
            "Ops webhook",
            Some("alice"),
            "http://localhost:8080",
        );
        assert!(p.test);
        assert_eq!(p.event_type, EventType::Test);
        assert!(p.summary.starts_with("TEST"));
        assert!(p.summary.contains("nothing is wrong"));
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["event_type"], "test");
        assert!(v.get("incident").is_none());
    }

    #[test]
    fn payload_round_trips() {
        let p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        let v = serde_json::to_value(&p).unwrap();
        let back: Payload = serde_json::from_value(v).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn numbers_and_durations_read_well() {
        assert_eq!(fmt_number(42.0), "42");
        assert_eq!(fmt_number(42.5), "42.5");
        assert_eq!(fmt_number(0.123456), "0.12");
        assert_eq!(fmt_duration(59), "59 s");
        assert_eq!(fmt_duration(600), "10 min");
        assert_eq!(fmt_duration(7800), "2 h 10 min");
        assert_eq!(fmt_duration(90_000), "1 d 1 h");
        // Rounded to the nearest unit shown, not down.
        assert_eq!(fmt_duration(179), "3 min");
        assert_eq!(fmt_duration(149), "2 min");
        assert_eq!(fmt_duration(150), "3 min");
        assert_eq!(fmt_duration(60), "1 min");
        assert_eq!(fmt_duration(3599), "1 h 0 min");
        assert_eq!(fmt_duration(7_769), "2 h 9 min");
        assert_eq!(fmt_duration(7_770), "2 h 10 min");
        assert_eq!(fmt_duration(88_199), "1 d 0 h");
        assert_eq!(fmt_duration(88_200), "1 d 1 h");
        assert_eq!(fmt_duration(86_370), "1 d 0 h");
        assert_eq!(fmt_duration(-5), "0 s");
    }
}
