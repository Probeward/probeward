use super::snmp_common::{self as common, oids};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `snmp_cpu` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpCpuParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SnmpCpu;

impl KindSpec for SnmpCpu {
    const KIND: &'static str = "snmp_cpu";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpCpuParams;

    fn validate(p: &SnmpCpuParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SnmpCpuParams) -> String {
        "snmp_cpu".into()
    }
    fn build(p: SnmpCpuParams) -> Box<dyn Sensor> {
        Box::new(CpuSensor(p))
    }
}

struct CpuSensor(SnmpCpuParams);

#[async_trait]
impl Sensor for CpuSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let session = match common::open(ctx, self.0.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let rows = match session.walk(&oids::hr_processor_load()).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // hrProcessorLoad is a percentage; anything outside 0..=100 is a broken row, not a load.
        let loads: Vec<i64> = common::column(&rows, &oids::hr_processor_load())
            .values()
            .filter_map(|v| v.as_i64())
            .filter(|l| (0..=100).contains(l))
            .collect();
        if !loads.is_empty() {
            let avg = loads.iter().sum::<i64>() as f64 / loads.len() as f64;
            return PollOutput::ok(
                vec![ChannelValue::new("cpu_pct", avg)],
                None,
                Some(format!(
                    "{avg:.0}% averaged over {} processor(s) (hrProcessorLoad)",
                    loads.len()
                )),
                previous,
            );
        }

        let idle_oid = oids::ss_cpu_idle();
        let got = match common::get_present(session.as_ref(), std::slice::from_ref(&idle_oid)).await
        {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        match got.get(&idle_oid).and_then(|v| v.as_i64()) {
            Some(idle) if (0..=100).contains(&idle) => {
                let load = (100 - idle) as f64;
                PollOutput::ok(
                    vec![ChannelValue::new("cpu_pct", load)],
                    None,
                    Some(format!("{load:.0}% (100 minus ssCpuIdle)")),
                    previous,
                )
            }
            _ => PollOutput::failed(
                FailureKind::Protocol,
                "the device offers no usable CPU figure: neither hrProcessorLoad nor ssCpuIdle, or values outside 0 to 100 \
                 (net-snmp serves none for about a minute after the agent starts)",
                previous,
            ),
        }
    }
}
