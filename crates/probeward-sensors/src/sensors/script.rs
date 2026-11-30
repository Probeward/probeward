//! The `script` and `nagios_plugin` sensors: programs from the designated script directory.

use super::script_result::{
    self as result, Reading, parse_incumbent_json, parse_incumbent_xml, parse_native,
    parse_plugin_output, readings_from_perf, truncate,
};
use crate::error::ProtoError;
use crate::proto::exec::{ExecRequest, ExecResult, validate_args, validate_file_name};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Credential, FailureKind, Health, PollOutcome};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Reported by both kinds, so a script cannot use the key.
const RUN_KEY: &str = "run_ms";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    /// Probeward's own JSON result format.
    NativeJson,
    /// The incumbent's custom sensor result format, as JSON.
    IncumbentJson,
    /// The incumbent's custom sensor result format, as XML.
    IncumbentXml,
}

fn validate_common(file: &str, args: &[String]) -> Result<(), ParamError> {
    validate_file_name(file).map_err(|m| ParamError::field("file", m))?;
    validate_args(args).map_err(|m| ParamError::field("args", m))?;
    Ok(())
}

/// Replace `{address}` and `{hostname}` in the arguments. The program receives each argument
/// as one element of an argument vector, so nothing in a value can break out of it.
fn expand_args(ctx: &PollContext, args: &[String]) -> Result<Vec<String>, ProtoError> {
    let address = ctx.target.address.to_string();
    let hostname = ctx
        .target
        .hostname
        .clone()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| address.clone());
    if hostname.starts_with('-')
        || hostname
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProtoError::config(
            "the device's host name cannot be passed to a program (it starts with `-` or has \
             whitespace or control characters)",
        ));
    }
    Ok(args
        .iter()
        .map(|a| {
            a.replace("{address}", &address)
                .replace("{hostname}", &hostname)
        })
        .collect())
}

fn request(
    ctx: &PollContext,
    file: &str,
    args: &[String],
    pass_secret: bool,
) -> Result<ExecRequest, ProtoError> {
    let mut env = vec![
        (
            "PROBEWARD_ADDRESS".to_owned(),
            ctx.target.address.to_string(),
        ),
        (
            "PROBEWARD_HOSTNAME".to_owned(),
            ctx.target.hostname.clone().unwrap_or_default(),
        ),
    ];
    if pass_secret {
        match &ctx.credential {
            Some(Credential::Secret { value }) => {
                env.push(("PROBEWARD_SECRET".to_owned(), value.clone()));
            }
            Some(other) => {
                return Err(ProtoError::config(format!(
                    "this sensor passes a secret credential to the program but the one \
                     assigned is {}",
                    other.kind()
                )));
            }
            None => {
                return Err(ProtoError::config(
                    "`pass_secret` is on and no secret credential is assigned to the sensor \
                     or inherited",
                ));
            }
        }
    }
    Ok(ExecRequest {
        file: file.to_owned(),
        args: expand_args(ctx, args)?,
        env,
        timeout: step_timeout(ctx),
    })
}

/// Give readings unique keys that avoid the reserved ones.
fn dedupe(readings: &mut [Reading], reserved: &[&str]) {
    let mut used: BTreeSet<String> = reserved.iter().map(|s| (*s).to_owned()).collect();
    for r in readings {
        let base = r.key.clone();
        let mut n = 2;
        while !used.insert(r.key.clone()) {
            r.key = format!("{base}_{n}");
            n += 1;
        }
    }
}

fn first_line(r: &ExecResult) -> String {
    let line = r
        .stderr
        .lines()
        .chain(r.stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no output");
    truncate(line, 160)
}

// ------------------------------------------------------------------------------- script

/// Parameters of the `script` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptParams {
    /// The program's file name inside the script directory the administrator configured on
    /// the Probeward host. A name only: no path.
    pub file: String,
    /// Arguments, passed one by one, never through a shell. `{address}` and `{hostname}` are
    /// replaced by the device's address and host name.
    #[serde(default)]
    pub args: Vec<String>,
    /// How the program writes its result.
    pub output: OutputFormat,
    /// Hand the sensor's `secret` credential to the program in the environment variable
    /// `PROBEWARD_SECRET`.
    #[serde(default)]
    pub pass_secret: bool,
}

pub struct Script;

impl KindSpec for Script {
    const KIND: &'static str = "script";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    const ADMIN_ONLY: bool = true;
    type Params = ScriptParams;

    fn validate(p: &ScriptParams) -> Result<(), ParamError> {
        validate_common(&p.file, &p.args)
    }
    fn identity(p: &ScriptParams) -> String {
        format!("script:{}:{}", p.file, p.args.join(" "))
    }
    fn build(p: ScriptParams) -> Box<dyn Sensor> {
        Box::new(ScriptSensor(p))
    }
}

struct ScriptSensor(ScriptParams);

#[async_trait]
impl Sensor for ScriptSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let req = match request(ctx, &p.file, &p.args, p.pass_secret) {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let run = match ctx.clients.exec.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let parsed = match p.output {
            OutputFormat::NativeJson => parse_native(&run.stdout),
            OutputFormat::IncumbentJson => parse_incumbent_json(&run.stdout),
            OutputFormat::IncumbentXml => parse_incumbent_xml(&run.stdout),
        };
        let mut report = match parsed {
            Ok(r) => r,
            Err(e) => {
                let why = if run.exit_code != Some(0) {
                    format!(
                        "{} exited with status {} and its output could not be read ({e}): {}",
                        p.file,
                        run.exit_code
                            .map_or("unknown (a signal)".into(), |c| c.to_string()),
                        first_line(&run)
                    )
                } else {
                    format!("the output of {} could not be read: {e}", p.file)
                };
                return PollOutput::failed(FailureKind::Protocol, why, previous);
            }
        };
        if report.error.is_none() && run.exit_code != Some(0) {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "{} exited with status {}: {}",
                    p.file,
                    run.exit_code
                        .map_or("unknown (a signal)".into(), |c| c.to_string()),
                    first_line(&run)
                ),
                previous,
            );
        }
        if report.readings.iter().any(|r| r.key == RUN_KEY) {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the channel key `{RUN_KEY}` is reserved for the run time"),
                previous,
            );
        }
        report.readings.push(Reading {
            key: RUN_KEY.into(),
            name: "Run time".into(),
            value: Some(ms(run.elapsed)),
            unit: "ms".into(),
        });
        let message = report
            .message
            .clone()
            .filter(|m| !m.trim().is_empty())
            .or_else(|| {
                Some(format!(
                    "{} channel(s) from {}",
                    report.readings.len() - 1,
                    p.file
                ))
            });
        report.message = message;
        PollOutput {
            outcome: report.into_outcome(&p.file),
            state: previous,
        }
    }
}

// ------------------------------------------------------------------------ nagios plugin

/// Parameters of the `nagios_plugin` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NagiosParams {
    /// The plugin's file name inside the script directory, for example `check_disk`.
    pub file: String,
    /// Arguments, passed one by one, never through a shell: `["-H", "{address}", "-p", "22"]`.
    /// `{address}` and `{hostname}` are replaced by the device's address and host name.
    #[serde(default)]
    pub args: Vec<String>,
    /// Hand the sensor's `secret` credential to the plugin in the environment variable
    /// `PROBEWARD_SECRET`.
    #[serde(default)]
    pub pass_secret: bool,
}

pub struct NagiosPlugin;

impl KindSpec for NagiosPlugin {
    const KIND: &'static str = "nagios_plugin";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    const ADMIN_ONLY: bool = true;
    type Params = NagiosParams;

    fn validate(p: &NagiosParams) -> Result<(), ParamError> {
        validate_common(&p.file, &p.args)
    }
    fn identity(p: &NagiosParams) -> String {
        format!("nagios_plugin:{}:{}", p.file, p.args.join(" "))
    }
    fn build(p: NagiosParams) -> Box<dyn Sensor> {
        Box::new(NagiosSensor(p))
    }
}

struct NagiosSensor(NagiosParams);

#[async_trait]
impl Sensor for NagiosSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let req = match request(ctx, &p.file, &p.args, p.pass_secret) {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let run = match ctx.clients.exec.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let out = parse_plugin_output(&run.stdout);
        let text = if out.message.is_empty() {
            first_line(&run)
        } else {
            truncate(&out.message, 300)
        };
        let (status, verdict) = match run.exit_code {
            Some(0) => (0.0, None),
            Some(1) => (1.0, Some(Health::Warning)),
            Some(2) => (2.0, Some(Health::Down)),
            Some(3) => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("{} reported UNKNOWN: {text}", p.file),
                    previous,
                );
            }
            Some(other) => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!(
                        "{} exited with status {other}, which is not a plugin status: {text}",
                        p.file
                    ),
                    previous,
                );
            }
            None => {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    format!("{} was ended by a signal: {text}", p.file),
                    previous,
                );
            }
        };
        let mut readings = readings_from_perf(&out.perfdata);
        dedupe(&mut readings, &["exit_status", RUN_KEY]);
        let mut channels = vec![
            ChannelValue::new("exit_status", status),
            ChannelValue::new(RUN_KEY, ms(run.elapsed)),
        ];
        channels.extend(
            readings
                .iter()
                .take(result::MAX_CHANNELS)
                .map(|r| ChannelValue {
                    key: r.key.as_str().into(),
                    value: r.value,
                }),
        );
        let mut message = text;
        if out.skipped > 0 {
            message.push_str(&format!(
                " ({} performance data entries ignored)",
                out.skipped
            ));
        }
        PollOutput {
            outcome: PollOutcome::Ok {
                channels,
                verdict,
                message: Some(message),
                descriptors: result::descriptors_of(
                    &readings[..readings.len().min(result::MAX_CHANNELS)],
                ),
                events: Box::default(),
            },
            state: previous,
        }
    }
}
