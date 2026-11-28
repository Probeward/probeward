use super::ssh_common as common;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `ssh_load` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshLoadParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SshLoad;

impl KindSpec for SshLoad {
    const KIND: &'static str = "ssh_load";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshLoadParams;

    fn validate(p: &SshLoadParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SshLoadParams) -> String {
        "ssh_load".into()
    }
    fn build(p: SshLoadParams) -> Box<dyn Sensor> {
        Box::new(LoadSensor(p))
    }
}

struct LoadSensor(SshLoadParams);

/// Line one is `/proc/loadavg`, line two the number of online processors. `getconf` is
/// everywhere glibc and musl are; counting `processor` lines covers the rest.
pub(crate) const LOAD_COMMAND: &str = "cat /proc/loadavg; getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c '^processor' /proc/cpuinfo";

#[derive(Debug, PartialEq)]
pub struct LoadReading {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub cores: Option<u32>,
}

pub fn parse_load(output: &str) -> Option<LoadReading> {
    let mut lines = output.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?;
    let mut f = first.split_whitespace();
    let mut next_load = || {
        f.next()
            .and_then(|t| t.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
    };
    let (load1, load5, load15) = (next_load()?, next_load()?, next_load()?);
    let cores = lines
        .next()
        .and_then(|l| l.parse::<u32>().ok())
        .filter(|c| *c > 0);
    Some(LoadReading {
        load1,
        load5,
        load15,
        cores,
    })
}

#[async_trait]
impl Sensor for LoadSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let (result, state) = match common::run(ctx, self.0.port, LOAD_COMMAND, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(r) = parse_load(&result.stdout) else {
            if result.exit_status.is_some_and(|s| s != 0) {
                return common::command_failed(&result, "reading /proc/loadavg", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "/proc/loadavg did not contain three load figures (is the target a Linux host?)",
                Some(state),
            );
        };
        // The five-minute figure per core: steady enough not to flap on a short burst.
        let per_core = match r.cores {
            Some(c) => ChannelValue::new("load_per_core", r.load5 / f64::from(c)),
            None => ChannelValue::unknown("load_per_core"),
        };
        PollOutput::ok(
            vec![
                ChannelValue::new("load1", r.load1),
                ChannelValue::new("load5", r.load5),
                ChannelValue::new("load15", r.load15),
                per_core,
            ],
            None,
            Some(format!(
                "load {:.2} {:.2} {:.2}{}",
                r.load1,
                r.load5,
                r.load15,
                r.cores
                    .map_or(String::new(), |c| format!(" on {c} core(s)"))
            )),
            Some(state),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_loadavg_and_cores() {
        let r = parse_load("0.52 0.58 0.59 1/467 12345\n8\n").unwrap();
        assert_eq!(
            (r.load1, r.load5, r.load15, r.cores),
            (0.52, 0.58, 0.59, Some(8))
        );
    }

    #[test]
    fn missing_core_count_is_tolerated() {
        let r = parse_load("1.00 2.00 3.00 1/2 3\n").unwrap();
        assert_eq!(r.cores, None);
        let r = parse_load("1.00 2.00 3.00 1/2 3\nnot-a-number\n").unwrap();
        assert_eq!(r.cores, None);
        let r = parse_load("1.00 2.00 3.00 1/2 3\n0\n").unwrap();
        assert_eq!(r.cores, None);
    }

    #[test]
    fn garbage_is_rejected() {
        for bad in [
            "",
            "cat: /proc/loadavg: No such file",
            "1.0 2.0\n4",
            "-1 0 0\n",
            "NaN 1 1",
        ] {
            assert_eq!(parse_load(bad), None, "{bad:?}");
        }
    }
}
