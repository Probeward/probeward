use super::snmp_common::{self as common, oids};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Parameters of the `snmp_uptime` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpUptimeParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SnmpUptime;

impl KindSpec for SnmpUptime {
    const KIND: &'static str = "snmp_uptime";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpUptimeParams;

    fn validate(p: &SnmpUptimeParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SnmpUptimeParams) -> String {
        "snmp_uptime".into()
    }
    fn build(p: SnmpUptimeParams) -> Box<dyn Sensor> {
        Box::new(UptimeSensor(p))
    }
}

struct UptimeSensor(SnmpUptimeParams);

/// Where an uptime figure came from. A restart is only detected between two readings of
/// the same source, because the sources do not agree with each other: `sysUpTime` counts
/// from the agent's start, `hrSystemUptime` from the host's boot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    HostResources,
    EngineTime,
    SysUpTime,
}

impl Source {
    fn tag(self) -> &'static str {
        match self {
            Source::HostResources => "hrSystemUptime",
            Source::EngineTime => "snmpEngineTime",
            Source::SysUpTime => "sysUpTime",
        }
    }
}

#[async_trait]
impl Sensor for UptimeSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let session = match common::open(ctx, self.0.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let wanted = [
            oids::hr_system_uptime(),
            oids::snmp_engine_time(),
            oids::sys_uptime(),
        ];
        let got = match common::get_present(session.as_ref(), &wanted).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // hrSystemUptime and sysUpTime are centiseconds; snmpEngineTime is seconds.
        let reading = got
            .get(&wanted[0])
            .and_then(|v| v.as_u64())
            .map(|t| (Source::HostResources, t / 100))
            .or_else(|| {
                got.get(&wanted[1])
                    .and_then(|v| v.as_u64())
                    .map(|t| (Source::EngineTime, t))
            })
            .or_else(|| {
                got.get(&wanted[2])
                    .and_then(|v| v.as_u64())
                    .map(|t| (Source::SysUpTime, t / 100))
            });
        let Some((source, secs)) = reading else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the device returned none of hrSystemUptime, snmpEngineTime or sysUpTime",
                previous,
            );
        };

        let prev_secs = previous
            .as_ref()
            .filter(|p| p["source"] == source.tag())
            .and_then(|p| p["uptime_s"].as_u64());
        let restarted = prev_secs.is_some_and(|p| secs < p);
        let message = if restarted {
            format!(
                "restarted: uptime fell from {} s to {secs} s",
                prev_secs.unwrap_or_default()
            )
        } else {
            format!("up for {} ({})", human(secs), source.tag())
        };
        PollOutput::ok(
            vec![
                ChannelValue::new("uptime_s", secs as f64),
                ChannelValue::new("restarted", if restarted { 1.0 } else { 0.0 }),
            ],
            None,
            Some(message),
            Some(json!({ "uptime_s": secs, "source": source.tag() })),
        )
    }
}

fn human(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min {} s", secs % 60)
    }
}
