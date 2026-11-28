use super::win_common::{self as common, Conn};
use crate::proto::winrm::{MAX_OBJECTS, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventLevel {
    Error,
    Warning,
    Information,
    AuditSuccess,
    AuditFailure,
}

impl EventLevel {
    /// `Win32_NTLogEvent.EventType`.
    fn event_type(self) -> u8 {
        match self {
            EventLevel::Error => 1,
            EventLevel::Warning => 2,
            EventLevel::Information => 3,
            EventLevel::AuditSuccess => 4,
            EventLevel::AuditFailure => 5,
        }
    }
}

fn default_log() -> String {
    "System".into()
}

fn default_levels() -> Vec<EventLevel> {
    vec![EventLevel::Error]
}

/// Parameters of the `win_eventlog` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinEventLogParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The classic event log to read: `System`, `Application`, `Security` or another log
    /// that `Win32_NTLogEvent` exposes.
    #[serde(default = "default_log")]
    pub log: String,
    /// Levels to count. An empty list counts every level.
    #[serde(default = "default_levels")]
    pub levels: Vec<EventLevel>,
    /// Count only events from this source (provider name), when set.
    #[serde(default)]
    pub source: Option<String>,
    /// Count only events with this event id, when set.
    #[serde(default)]
    pub event_id: Option<u32>,
}

pub struct WinEventLog;

impl KindSpec for WinEventLog {
    const KIND: &'static str = "win_eventlog";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinEventLogParams;

    fn validate(p: &WinEventLogParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_name("log", &p.log, "the log name")?;
        if let Some(s) = &p.source {
            common::validate_name("source", s, "the source")?;
        }
        Ok(())
    }

    fn identity(p: &WinEventLogParams) -> String {
        let mut levels: Vec<u8> = p.levels.iter().map(|l| l.event_type()).collect();
        levels.sort_unstable();
        levels.dedup();
        format!(
            "win_eventlog:{}:{}:{}:{}",
            p.log.trim().to_lowercase(),
            levels
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(","),
            p.source.as_deref().unwrap_or("").trim().to_lowercase(),
            p.event_id.map(|i| i.to_string()).unwrap_or_default()
        )
    }

    fn build(p: WinEventLogParams) -> Box<dyn Sensor> {
        Box::new(EventLogSensor(p))
    }
}

struct EventLogSensor(WinEventLogParams);

impl EventLogSensor {
    fn log(&self) -> String {
        common::wql_string(self.0.log.trim())
    }

    /// The newest record of the log. WMI returns the newest record first, so one object
    /// is enough and the rest of the log is never read.
    fn newest_query(&self) -> WqlQuery {
        WqlQuery::cimv2(format!(
            "SELECT RecordNumber FROM Win32_NTLogEvent WHERE Logfile='{}'",
            self.log()
        ))
        .limit(1)
    }

    fn matching_query(&self, after: u64) -> WqlQuery {
        let mut wql = format!(
            "SELECT RecordNumber,EventCode,EventType,SourceName FROM Win32_NTLogEvent WHERE \
             Logfile='{}' AND RecordNumber > {after}",
            self.log()
        );
        let mut types: Vec<u8> = self.0.levels.iter().map(|l| l.event_type()).collect();
        types.sort_unstable();
        types.dedup();
        if !types.is_empty() && types.len() < 5 {
            let any: Vec<String> = types.iter().map(|t| format!("EventType={t}")).collect();
            wql.push_str(&format!(" AND ({})", any.join(" OR ")));
        }
        if let Some(s) = &self.0.source {
            wql.push_str(&format!(
                " AND SourceName='{}'",
                common::wql_string(s.trim())
            ));
        }
        if let Some(id) = self.0.event_id {
            wql.push_str(&format!(" AND EventCode={id}"));
        }
        WqlQuery::cimv2(wql).limit(MAX_OBJECTS)
    }
}

#[async_trait]
impl Sensor for EventLogSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let log_key = self.0.log.trim().to_lowercase();
        let position = previous
            .as_ref()
            .filter(|p| p["log"].as_str() == Some(log_key.as_str()))
            .and_then(|p| p["position"].as_u64());

        // The newest record is read before the matching events, so an event written in
        // between is counted now rather than skipped: the new position is the larger of
        // the two.
        let mut queries = vec![self.newest_query()];
        if let Some(after) = position {
            queries.push(self.matching_query(after));
        }
        let results = match common::run(ctx, &conn, &queries, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let newest = results[0]
            .first()
            .and_then(|o| o.u64("RecordNumber"))
            .unwrap_or(0);
        if results[0].is_empty() && position.is_none() {
            // An empty or unknown log. WMI returns nothing for a log name it does not have,
            // so say both.
            return PollOutput::ok(
                vec![ChannelValue::unknown("events")],
                None,
                Some(format!(
                    "the {} log is empty or does not exist; counting starts once it has \
                     records",
                    self.0.log.trim()
                )),
                Some(json!({ "log": log_key, "position": 0 })),
            );
        }

        let Some(after) = position else {
            // The first poll only finds the starting point: events already in the log are
            // history, not something that happened since the last poll.
            return PollOutput::ok(
                vec![ChannelValue::unknown("events")],
                None,
                Some(format!(
                    "starting position recorded at record {newest} of the {} log; events \
                     are counted from the next poll",
                    self.0.log.trim()
                )),
                Some(json!({ "log": log_key, "position": newest })),
            );
        };
        if newest < after {
            return PollOutput::ok(
                vec![ChannelValue::unknown("events")],
                None,
                Some(format!(
                    "the {} log was cleared (record numbers went back from {after} to \
                     {newest}); counting starts again from here",
                    self.0.log.trim()
                )),
                Some(json!({ "log": log_key, "position": newest })),
            );
        }
        let Some(events) = results.get(1) else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the matching events query was not answered",
                previous,
            );
        };
        let count = events.len();
        let highest = events
            .iter()
            .filter_map(|o| o.u64("RecordNumber"))
            .max()
            .unwrap_or(0);
        let mut message = match events.first() {
            None => "no matching events since the last poll".to_owned(),
            Some(latest) => format!(
                "{count}{} matching event(s) since the last poll; latest: id {} from {}",
                if count >= MAX_OBJECTS { " or more" } else { "" },
                latest.text("EventCode").unwrap_or("?"),
                latest.text("SourceName").unwrap_or("an unknown source")
            ),
        };
        if count >= MAX_OBJECTS {
            message.push_str(&format!("; only the newest {MAX_OBJECTS} were read"));
        }
        PollOutput::ok(
            vec![ChannelValue::new("events", count as f64)],
            None,
            Some(message),
            Some(json!({ "log": log_key, "position": newest.max(highest) })),
        )
    }
}
