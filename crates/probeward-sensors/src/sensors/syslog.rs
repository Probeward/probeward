//! The `syslog` sensor: counts the syslog messages a device sent, with filters on facility,
//! severity, program and message text.
//!
//! It listens through the process's receiver (see [`crate::proto::receiver`]); the poll only
//! counts what the receiver stored for the device in the sensor's window. See
//! `docs/sensors/syslog.md`.

use super::receiver_common::{
    self as common, OnMatch, Spec, compile, default_window, validate_sources, validate_window,
};
use crate::proto::receiver::syslog::{SyslogMessage, facility_number, severity_number};
use crate::proto::receiver::{Body, Received, ReceiverKind};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::Health;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

/// Most facilities one sensor lists.
pub const MAX_FACILITIES: usize = 24;

/// Parameters of the `syslog` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyslogParams {
    /// How far back the poll counts, in seconds. A message counts at every poll until it is
    /// older than this, so keep it at least as long as the poll interval.
    #[serde(default = "default_window")]
    pub window_secs: u32,
    /// Count only messages of these facilities, by name (`auth`, `authpriv`, `daemon`,
    /// `local0` to `local7`, ...) or number. Empty counts every facility.
    #[serde(default)]
    pub facilities: Vec<String>,
    /// Count only messages at least this severe, by name (`emerg`, `alert`, `crit`, `err`,
    /// `warning`, `notice`, `info`, `debug`) or number: `err` counts emerg, alert, crit and err.
    #[serde(default)]
    pub severity_at_least: Option<String>,
    /// Count only messages from this program (the tag or APP-NAME), compared without regard to
    /// case.
    #[serde(default)]
    pub program: Option<String>,
    /// A regular expression the message text must match.
    #[serde(default)]
    pub pattern: Option<String>,
    /// A regular expression that, when the message text matches it, takes the message out.
    #[serde(default)]
    pub exclude_pattern: Option<String>,
    /// More addresses the device sends from, besides the one the sensor's device has.
    #[serde(default)]
    pub extra_sources: Vec<IpAddr>,
    /// What a match does to the sensor's state besides the counts: nothing, a warning or Down,
    /// for as long as a match is in the window.
    #[serde(default)]
    pub state_on_match: OnMatch,
}

pub struct Syslog;

impl KindSpec for Syslog {
    const KIND: &'static str = "syslog";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = SyslogParams;

    fn validate(p: &SyslogParams) -> Result<(), ParamError> {
        validate_window(p.window_secs)?;
        validate_sources(&p.extra_sources)?;
        if p.facilities.len() > MAX_FACILITIES {
            return Err(ParamError::field("facilities", "too many facilities"));
        }
        for f in &p.facilities {
            if facility_number(f).is_none() {
                return Err(ParamError::field(
                    "facilities",
                    format!(
                        "`{f}` is not a syslog facility (kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, security, console, local0 to local7, or 0 to 23)"
                    ),
                ));
            }
        }
        if let Some(s) = &p.severity_at_least
            && severity_number(s).is_none()
        {
            return Err(ParamError::field(
                "severity_at_least",
                format!(
                    "`{s}` is not a syslog severity (emerg, alert, crit, err, warning, notice, info, debug, or 0 to 7)"
                ),
            ));
        }
        if let Some(prog) = &p.program
            && (prog.is_empty() || prog.chars().count() > 64)
        {
            return Err(ParamError::field("program", "must be 1 to 64 characters"));
        }
        if let Some(pat) = &p.pattern {
            compile("pattern", pat)?;
        }
        if let Some(pat) = &p.exclude_pattern {
            compile("exclude_pattern", pat)?;
        }
        Ok(())
    }

    fn identity(_: &SyslogParams) -> String {
        "syslog".to_owned()
    }

    fn build(p: SyslogParams) -> Box<dyn Sensor> {
        Box::new(SyslogSensor::new(p))
    }
}

struct SyslogSensor {
    params: SyslogParams,
    facilities: Vec<u8>,
    /// Matches this severity number or a lower (more severe) one.
    severity: Option<u8>,
    pattern: Option<regex::Regex>,
    exclude: Option<regex::Regex>,
}

impl SyslogSensor {
    fn new(params: SyslogParams) -> Self {
        SyslogSensor {
            facilities: params
                .facilities
                .iter()
                .filter_map(|f| facility_number(f))
                .collect(),
            severity: params
                .severity_at_least
                .as_deref()
                .and_then(severity_number),
            pattern: params
                .pattern
                .as_deref()
                .and_then(|p| compile("pattern", p).ok()),
            exclude: params
                .exclude_pattern
                .as_deref()
                .and_then(|p| compile("exclude_pattern", p).ok()),
            params,
        }
    }

    fn matches(&self, m: &Received) -> bool {
        let Body::Syslog(s) = &m.body else {
            return false;
        };
        if !self.facilities.is_empty() && !self.facilities.contains(&s.facility) {
            return false;
        }
        if self.severity.is_some_and(|max| s.severity > max) {
            return false;
        }
        if let Some(prog) = &self.params.program
            && !s
                .app
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(prog))
        {
            return false;
        }
        if self
            .pattern
            .as_ref()
            .is_some_and(|re| !re.is_match(&s.message))
        {
            return false;
        }
        !self
            .exclude
            .as_ref()
            .is_some_and(|re| re.is_match(&s.message))
    }
}

/// What the sender says about how serious it is, as the sensor's own scale: emerg to err is
/// Down, warning is Warning, the rest is Up.
fn level(severity: u8) -> Health {
    match severity {
        0..=3 => Health::Down,
        4 => Health::Warning,
        _ => Health::Up,
    }
}

fn summary(s: &SyslogMessage) -> String {
    let who = s.app.as_deref().map_or(String::new(), |a| format!(" {a}:"));
    format!(
        "{}.{}{} {}",
        s.facility_name(),
        s.severity_name(),
        who,
        s.message
    )
}

#[async_trait]
impl Sensor for SyslogSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let spec = Spec {
            kind: ReceiverKind::Syslog,
            window_secs: self.params.window_secs,
            extra_sources: &self.params.extra_sources,
            on_match: self.params.state_on_match,
            noun: "message",
        };
        common::poll(
            &spec,
            ctx,
            previous,
            &|m| self.matches(m),
            &|m| match &m.body {
                Body::Syslog(s) => (
                    Some(level(s.severity)),
                    summary(s),
                    json!({
                        "source": m.source.to_string(),
                        "facility": s.facility_name(),
                        "severity": s.severity_name(),
                        "message": s,
                    }),
                ),
                Body::Trap(_) => (None, String::new(), Value::Null),
            },
        )
        .await
    }
}
