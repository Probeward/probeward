//! Count, CPU and memory of the Windows processes that match a name or a pattern, like the
//! Linux `ssh_process` sensor.
//!
//! The pattern is applied to the process list here. A name is the one thing that also goes into
//! the WQL (`WHERE Name='...'`, escaped and free of wildcards, so the target sends fewer rows);
//! a regular expression never does.

use super::win_common::{self as common, Conn};
use crate::error::ProtoError;
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchBy {
    /// The image name (`sqlservr.exe`), compared exactly and without regard to case.
    Name,
    /// A regular expression searched in the image name. Case is ignored unless the expression
    /// says otherwise (`(?-i)`).
    NamePattern,
    /// A regular expression searched in the whole command line, or in the image name for the
    /// few processes that have no command line. Case is ignored unless the expression says
    /// otherwise.
    Command,
}

/// Parameters of the `win_process` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinProcessParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// What `pattern` is compared with.
    pub match_by: MatchBy,
    /// An image name, or a regular expression (Rust syntax). It is applied to the process list
    /// here; a regular expression is never sent to the target.
    pub pattern: String,
}

pub struct WinProcess;

fn compile(p: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(p)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .nest_limit(50)
        .build()
}

/// Characters no Windows image name can hold. A pattern with one of them is a wish for a
/// wildcard or a path, which an exact name cannot express.
const NOT_IN_A_NAME: &[char] = &['\\', '/', '*', '?', '<', '>', '|', '"', ':'];

impl KindSpec for WinProcess {
    const KIND: &'static str = "win_process";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinProcessParams;

    fn validate(p: &WinProcessParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if p.pattern.trim().is_empty()
            || p.pattern.len() > 300
            || p.pattern.chars().any(char::is_control)
        {
            return Err(ParamError::field(
                "pattern",
                "must be 1 to 300 characters without control characters",
            ));
        }
        match p.match_by {
            MatchBy::Name => {
                if p.pattern.contains(NOT_IN_A_NAME) {
                    return Err(ParamError::field(
                        "pattern",
                        "an image name has no path or wildcard, such as `sqlservr.exe`; \
                         use name_pattern or command for a pattern",
                    ));
                }
            }
            MatchBy::NamePattern | MatchBy::Command => {
                compile(&p.pattern).map_err(|e| {
                    ParamError::field("pattern", format!("not a usable regular expression: {e}"))
                })?;
            }
        }
        Ok(())
    }

    fn identity(p: &WinProcessParams) -> String {
        match p.match_by {
            MatchBy::Name => format!("win_process:name:{}", p.pattern.trim().to_lowercase()),
            other => format!("win_process:{other:?}:{}", p.pattern),
        }
    }

    fn build(p: WinProcessParams) -> Box<dyn Sensor> {
        Box::new(ProcessSensor(p))
    }
}

struct ProcessSensor(WinProcessParams);

/// The raw counter, not the formatted class, for the reason `win_cpu` gives: the formatted
/// value needs two samples inside one WMI session. Every instance of every process is read
/// because the counter instance names (`svchost#12`) cannot be matched to a process by name.
const PERF_WQL: &str = "SELECT IDProcess,PercentProcessorTime,Timestamp_Sys100NS FROM Win32_PerfRawData_PerfProc_Process";

/// A process that matched, as far as the sensor needs it.
struct Matched {
    /// The process id and its start time together, so a reused id is not mistaken for the
    /// process that had it before.
    key: String,
    pid: u64,
    working_set: u64,
}

/// One raw CPU reading: the process's CPU time and the clock it was read against, both in
/// 100 ns units.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
struct Sample {
    cpu: u64,
    at: u64,
}

/// Share of one processor used between two readings, or `None` when there is no honest answer
/// (no time passed, or the counter went backwards).
fn cpu_pct(prev: &Sample, cur: &Sample) -> Option<f64> {
    let dt = cur.at.checked_sub(prev.at).filter(|d| *d > 0)?;
    let used = cur.cpu.checked_sub(prev.cpu)?;
    Some(100.0 * used as f64 / dt as f64)
}

fn matching(
    p: &WinProcessParams,
    re: Option<&Regex>,
    objects: &[WmiObject],
) -> Vec<(Matched, String)> {
    let want = p.pattern.trim().to_lowercase();
    objects
        .iter()
        .filter_map(|o| {
            let name = o.text("Name")?;
            let hit = match (p.match_by, re) {
                (MatchBy::Name, _) => name.to_lowercase() == want,
                (MatchBy::NamePattern, Some(re)) => re.is_match(name),
                // Command lines can hold secrets: they are matched here and kept nowhere.
                (MatchBy::Command, Some(re)) => re.is_match(o.text("CommandLine").unwrap_or(name)),
                _ => false,
            };
            if !hit {
                return None;
            }
            let pid = o.u64("ProcessId")?;
            let started = o.text("CreationDate").unwrap_or("");
            Some((
                Matched {
                    key: format!("{pid}@{started}"),
                    pid,
                    working_set: o.u64("WorkingSetSize").unwrap_or(0),
                },
                name.to_owned(),
            ))
        })
        .collect()
}

fn samples(objects: &[WmiObject]) -> BTreeMap<u64, Sample> {
    objects
        .iter()
        .filter_map(|o| {
            Some((
                o.u64("IDProcess")?,
                Sample {
                    cpu: o.u64("PercentProcessorTime")?,
                    at: o.u64("Timestamp_Sys100NS")?,
                },
            ))
        })
        .collect()
}

#[async_trait]
impl Sensor for ProcessSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let list = match p.match_by {
            MatchBy::Name => format!(
                "SELECT ProcessId,Name,WorkingSetSize,CreationDate FROM Win32_Process \
                 WHERE Name='{}'",
                common::wql_string(p.pattern.trim())
            ),
            MatchBy::NamePattern => {
                "SELECT ProcessId,Name,WorkingSetSize,CreationDate FROM Win32_Process".to_owned()
            }
            MatchBy::Command => "SELECT ProcessId,Name,WorkingSetSize,CreationDate,CommandLine \
                                 FROM Win32_Process"
                .to_owned(),
        };
        let queries = [WqlQuery::cimv2(list), WqlQuery::cimv2(PERF_WQL)];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (Some(procs), Some(perf)) = (results.next(), results.next()) else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the WinRM client returned fewer answers than queries",
                previous,
            );
        };
        let procs = match procs {
            Ok(p) => p,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // A pattern can match nothing, but a machine always runs some processes: an empty
        // list means the account cannot see them, or WMI is not answering properly.
        if procs.is_empty() && p.match_by != MatchBy::Name {
            return PollOutput::failed(
                FailureKind::Protocol,
                "Win32_Process returned no processes",
                previous,
            );
        }
        let re = (p.match_by != MatchBy::Name)
            .then(|| compile(&p.pattern).ok())
            .flatten();
        let found = matching(p, re.as_ref(), &procs);
        let count = found.len();
        // The sum of nothing is negative zero, which would print as "-0 MiB" and chart as -0.
        let working_set = found.iter().map(|(m, _)| m.working_set as f64).sum::<f64>() + 0.0;

        let (cpu, state, cpu_note) = self.cpu(&found, perf, &previous);
        let mib = working_set / (1024.0 * 1024.0);
        let mut message = format!(
            "{count} process(es) match {:?}, {mib:.0} MiB working set",
            p.pattern
        );
        if let Some(note) = cpu_note {
            message.push_str(" (");
            message.push_str(&note);
            message.push(')');
        }
        PollOutput::ok(
            vec![
                ChannelValue::new("count", count as f64),
                cpu.map_or_else(
                    || ChannelValue::unknown("cpu_pct"),
                    |v| ChannelValue::new("cpu_pct", v),
                ),
                ChannelValue::new("working_set_bytes", working_set),
            ],
            None,
            Some(message),
            state,
        )
    }
}

impl ProcessSensor {
    /// The CPU share of the matching processes since the previous poll, the state to keep, and
    /// a remark for the message when the figure is missing for a reason worth saying.
    fn cpu(
        &self,
        found: &[(Matched, String)],
        perf: Result<Vec<WmiObject>, ProtoError>,
        previous: &Option<Value>,
    ) -> (Option<f64>, Option<Value>, Option<String>) {
        let perf = match perf {
            Ok(objects) => samples(&objects),
            // Corrupt or disabled performance counters are common enough that the count and
            // the memory are still worth reporting. The old baseline is kept for the day they
            // work again.
            Err(e) => {
                return (
                    None,
                    previous.clone(),
                    Some(format!("CPU unavailable: {}", e.message)),
                );
            }
        };
        let now: BTreeMap<String, Sample> = found
            .iter()
            .filter_map(|(m, _)| Some((m.key.clone(), *perf.get(&m.pid)?)))
            .collect();
        let state = Some(json!({ "samples": now }));
        let before: BTreeMap<String, Sample> = previous
            .as_ref()
            .and_then(|p| serde_json::from_value(p["samples"].clone()).ok())
            .unwrap_or_default();
        if found.is_empty() {
            return (Some(0.0), state, None);
        }
        let known: Vec<f64> = now
            .iter()
            .filter_map(|(key, cur)| cpu_pct(before.get(key)?, cur))
            .collect();
        if known.is_empty() {
            let note = if previous.is_none() {
                "first reading taken; CPU is known from the next poll"
            } else {
                "no matching process was running at the previous poll, so CPU is not known yet"
            };
            return (None, state, Some(note.to_owned()));
        }
        let total = known.iter().sum::<f64>() + 0.0;
        let note = (known.len() < found.len()).then(|| {
            format!(
                "CPU counted for {} of {} processes, the others are new",
                known.len(),
                found.len()
            )
        });
        (Some(total), state, note)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_is_the_used_share_of_the_elapsed_time() {
        let a = Sample { cpu: 0, at: 0 };
        let b = Sample {
            cpu: 5_000_000,
            at: 10_000_000,
        };
        assert_eq!(cpu_pct(&a, &b), Some(50.0));
        // Two busy threads show as more than one processor, like the formatted class.
        let c = Sample {
            cpu: 25_000_000,
            at: 10_000_000,
        };
        assert_eq!(cpu_pct(&a, &c), Some(250.0));
        assert_eq!(cpu_pct(&b, &a), None);
        assert_eq!(cpu_pct(&b, &b), None);
    }
}
