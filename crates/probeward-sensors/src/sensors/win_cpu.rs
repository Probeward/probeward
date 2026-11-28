use super::win_common::{self as common, Conn};
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Parameters of the `win_cpu` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinCpuParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Also report the busiest and the least busy processor.
    #[serde(default)]
    pub per_core: bool,
}

pub struct WinCpu;

impl KindSpec for WinCpu {
    const KIND: &'static str = "win_cpu";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinCpuParams;

    fn validate(p: &WinCpuParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)
    }

    fn identity(_: &WinCpuParams) -> String {
        "win_cpu".into()
    }

    fn build(p: WinCpuParams) -> Box<dyn Sensor> {
        Box::new(CpuSensor(p))
    }
}

struct CpuSensor(WinCpuParams);

/// The raw counter, not the formatted class: formatted values need two samples inside one
/// WMI session, and every poll is a new session, so they read 0 or 100. The raw idle time
/// and its timestamp give the true average between two polls.
const WQL: &str =
    "SELECT Name,PercentProcessorTime,Timestamp_Sys100NS FROM Win32_PerfRawData_PerfOS_Processor";

/// One processor's raw sample: idle time (`PercentProcessorTime` counts idle for this
/// inverse timer) and the clock it was read against, both in 100 ns units.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
struct Sample {
    idle: u64,
    at: u64,
}

fn samples(objects: &[WmiObject]) -> BTreeMap<String, Sample> {
    objects
        .iter()
        .filter_map(|o| {
            Some((
                o.text("Name")?.to_owned(),
                Sample {
                    idle: o.u64("PercentProcessorTime")?,
                    at: o.u64("Timestamp_Sys100NS")?,
                },
            ))
        })
        .collect()
}

/// Busy percentage between two samples, or `None` when there is no honest answer (no time
/// passed, or a counter went backwards after a restart).
fn busy_pct(prev: &Sample, cur: &Sample) -> Option<f64> {
    let dt = cur.at.checked_sub(prev.at).filter(|d| *d > 0)?;
    let idle = cur.idle.checked_sub(prev.idle)?;
    Some((100.0 * (1.0 - idle as f64 / dt as f64)).clamp(0.0, 100.0))
}

#[async_trait]
impl Sensor for CpuSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(WQL)], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let cur = samples(&results[0]);
        let Some(total) = cur.get("_Total") else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "Win32_PerfRawData_PerfOS_Processor returned no _Total instance",
                previous,
            );
        };
        let state = Some(json!({ "samples": cur }));
        let prev: BTreeMap<String, Sample> = previous
            .as_ref()
            .and_then(|p| serde_json::from_value(p["samples"].clone()).ok())
            .unwrap_or_default();

        let cores: Vec<(String, f64)> = cur
            .iter()
            .filter(|(name, _)| name.as_str() != "_Total")
            .filter_map(|(name, s)| Some((name.clone(), busy_pct(prev.get(name)?, s)?)))
            .collect();
        let pct = prev.get("_Total").and_then(|p| busy_pct(p, total));
        let core_count = cur.len().saturating_sub(1);

        let mut channels = vec![match pct {
            Some(v) => ChannelValue::new("cpu_pct", v),
            None => ChannelValue::unknown("cpu_pct"),
        }];
        if self.0.per_core {
            let max = cores.iter().map(|(_, v)| *v).reduce(f64::max);
            let min = cores.iter().map(|(_, v)| *v).reduce(f64::min);
            channels.push(max.map_or_else(
                || ChannelValue::unknown("core_max_pct"),
                |v| ChannelValue::new("core_max_pct", v),
            ));
            channels.push(min.map_or_else(
                || ChannelValue::unknown("core_min_pct"),
                |v| ChannelValue::new("core_min_pct", v),
            ));
        }
        let message = match pct {
            None => format!(
                "first reading of {core_count} processor(s) taken; the load is known from the \
                 next poll"
            ),
            Some(v) if self.0.per_core && !cores.is_empty() => {
                let list: Vec<String> = cores
                    .iter()
                    .take(64)
                    .map(|(n, c)| format!("{n}: {c:.0}%"))
                    .collect();
                format!(
                    "{v:.1}% across {core_count} processor(s) ({})",
                    list.join(", ")
                )
            }
            Some(v) => format!("{v:.1}% across {core_count} processor(s)"),
        };
        PollOutput::ok(channels, None, Some(message), state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_is_the_complement_of_idle() {
        let a = Sample { idle: 0, at: 0 };
        let b = Sample {
            idle: 7_500_000,
            at: 10_000_000,
        };
        assert_eq!(busy_pct(&a, &b), Some(25.0));
        assert_eq!(busy_pct(&b, &a), None);
        assert_eq!(busy_pct(&b, &b), None);
    }
}
