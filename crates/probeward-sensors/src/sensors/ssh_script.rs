//! The `ssh_script` sensor: run one program on the target over SSH and read what it prints in
//! Probeward's native format or in the incumbent's custom sensor format, with the parsers of the
//! `script` sensor.
//!
//! What runs is fixed by the sensor: an absolute path of a program that already exists on the
//! target, and arguments that are sent each as one single-quoted word of one `exec` request. No
//! parameter is ever spliced into the command line unquoted, and the command line has no other
//! part than the path and the quoted words. Only administrators can create the sensor.

use super::script::OutputFormat;
use super::script_result::{
    Reading, parse_incumbent_json, parse_incumbent_xml, parse_native, truncate,
};
use super::ssh_common as common;
use crate::error::ProtoError;
use crate::proto::ssh::{HOST_KEY_CHANGED, SshExecRequest, SshExecResult};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::FailureKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Instant;

/// Reported by the sensor, so a script cannot use the key.
const RUN_KEY: &str = "run_ms";
const MAX_ARGS: usize = 32;
const MAX_ARG_LEN: usize = 1024;
const MAX_COMMAND_LEN: usize = 256;
/// The same bound as the `script` sensor puts on a program's standard output.
const MAX_STDOUT: usize = 256 * 1024;

/// Parameters of the `ssh_script` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshScriptParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// The absolute path of the program on the target, for example `/usr/local/bin/queue-depth`.
    /// A path only: letters, digits, `.`, `_`, `-`, `+` and `/`, with no `..`. It is not a
    /// command line; the arguments go in `args`.
    pub command: String,
    /// Arguments, sent one by one, each as one quoted word. `{address}` and `{hostname}` are
    /// replaced by the device's address and host name.
    #[serde(default)]
    pub args: Vec<String>,
    /// How the program writes its result.
    pub output: OutputFormat,
    /// The SHA-256 fingerprint of the server's host key, as `ssh-keygen -lf` prints it
    /// (`SHA256:...`). The poll fails, before any credential is sent, when the server shows
    /// another key. Set this or `trust_on_first_use`.
    #[serde(default)]
    pub host_key: Option<String>,
    /// Without `host_key`: accept the key the server shows on the first poll and insist on the
    /// same key afterwards. A server that is impersonated on that first poll is trusted from
    /// then on, and every poll says so. Set `host_key` instead where you can.
    #[serde(default)]
    pub trust_on_first_use: bool,
}

/// `SHA256:` and 43 characters of unpadded base64, the way OpenSSH writes a fingerprint.
fn valid_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|rest| {
        rest.len() == 43
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
    })
}

/// A path that cannot mean anything but itself, even to a shell: no quoting is needed for it.
fn validate_command(command: &str) -> Result<(), String> {
    if !command.starts_with('/') {
        return Err("must be an absolute path, starting with `/`".into());
    }
    if command.len() > MAX_COMMAND_LEN {
        return Err(format!("is longer than {MAX_COMMAND_LEN} characters"));
    }
    if !command
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
    {
        return Err(
            "may hold only letters, digits, `.`, `_`, `-`, `+` and `/`: it is a path, not a \
             command line; put the arguments in `args`"
                .into(),
        );
    }
    if command.ends_with('/')
        || command
            .split('/')
            .skip(1)
            .any(|s| matches!(s, "" | "." | ".."))
    {
        return Err("must name a file, without empty, `.` or `..` segments".into());
    }
    Ok(())
}

fn validate_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_ARGS {
        return Err(format!("at most {MAX_ARGS} arguments are allowed"));
    }
    for a in args {
        if a.len() > MAX_ARG_LEN {
            return Err(format!("an argument is longer than {MAX_ARG_LEN} bytes"));
        }
        // A line break inside quotes is legal, but a control character in an argument is
        // never what an administrator meant, and the login shell of a target may treat it
        // in ways the quoting does not cover.
        if a.chars().any(char::is_control) {
            return Err("an argument contains a control character".into());
        }
    }
    Ok(())
}

/// The one command line that is sent: the program's path, then each argument as a quoted word.
fn command_line(command: &str, args: &[String]) -> String {
    let mut line = command.to_owned();
    for a in args {
        line.push(' ');
        line.push_str(&common::quote(a));
    }
    line
}

/// Replace `{address}` and `{hostname}` in the arguments, as the `script` sensor does.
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

pub struct SshScript;

impl KindSpec for SshScript {
    const KIND: &'static str = "ssh_script";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    const ADMIN_ONLY: bool = true;
    type Params = SshScriptParams;

    fn validate(p: &SshScriptParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        validate_command(&p.command).map_err(|m| ParamError::field("command", m))?;
        validate_args(&p.args).map_err(|m| ParamError::field("args", m))?;
        match (&p.host_key, p.trust_on_first_use) {
            (Some(k), false) => {
                if !valid_fingerprint(k.trim()) {
                    return Err(ParamError::field(
                        "host_key",
                        "must be a fingerprint as `ssh-keygen -lf` prints it: `SHA256:` and 43 \
                         base64 characters",
                    ));
                }
                Ok(())
            }
            (Some(_), true) => Err(ParamError::field(
                "trust_on_first_use",
                "cannot be combined with host_key: either pin the key or trust the first one \
                 seen",
            )),
            (None, true) => Ok(()),
            (None, false) => Err(ParamError::field(
                "host_key",
                "is required: give the server's host key fingerprint, or turn on \
                 trust_on_first_use to accept the first key the server shows",
            )),
        }
    }

    fn identity(p: &SshScriptParams) -> String {
        format!("ssh_script:{}:{}", p.command, p.args.join(" "))
    }

    fn build(p: SshScriptParams) -> Box<dyn Sensor> {
        Box::new(SshScriptSensor(p))
    }
}

struct SshScriptSensor(SshScriptParams);

fn first_line(r: &SshExecResult) -> String {
    let line = r
        .stderr
        .lines()
        .chain(r.stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no output");
    truncate(line, 160)
}

/// The key-changed message of the SSH client speaks of a recorded key. For a pinned key the
/// remedy is another one, so say that.
fn pinned_mismatch(e: ProtoError, pinned: &str) -> ProtoError {
    if !e.message.starts_with(HOST_KEY_CHANGED) {
        return e;
    }
    let cut = e.message.find(" but ").unwrap_or(e.message.len());
    ProtoError::protocol(format!(
        "{} but host_key pins {pinned}. Nothing was sent. If the server's key was changed on \
         purpose, set host_key to the new fingerprint.",
        &e.message[..cut]
    ))
}

/// Give readings unique keys.
fn dedupe(readings: &mut [Reading]) {
    let mut used: BTreeSet<String> = BTreeSet::from([RUN_KEY.to_owned()]);
    for r in readings {
        let base = r.key.clone();
        let mut n = 2;
        while !used.insert(r.key.clone()) {
            r.key = format!("{base}_{n}");
            n += 1;
        }
    }
}

#[async_trait]
impl Sensor for SshScriptSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let credential = match common::ssh_credential(ctx, &previous) {
            Ok(c) => c,
            Err(out) => return out,
        };
        let args = match expand_args(ctx, &p.args) {
            Ok(a) => a,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let pinned = p.host_key.as_deref().map(str::trim);
        let expected = pinned
            .map(str::to_owned)
            .or_else(|| common::recorded_host_key(previous.as_ref()));
        let req = SshExecRequest {
            addr: ctx.socket(p.port),
            credential,
            expected_host_key: expected.clone(),
            command: common::wrap(&command_line(&p.command, &args)),
            timeout: step_timeout(ctx),
        };
        let started = Instant::now();
        let mut run = match ctx.clients.ssh.exec(&req).await {
            Ok(r) => r,
            Err(e) => {
                let e = match pinned {
                    Some(k) => pinned_mismatch(e, k),
                    None => e,
                };
                return PollOutput::from_error(e, previous);
            }
        };
        let elapsed = started.elapsed();
        run.stdout = common::clean(&run.stdout);
        // A faulty client could return another key than it was told to expect.
        if let Some(exp) = &expected
            && *exp != run.host_key
        {
            let e = ProtoError::protocol(format!(
                "{HOST_KEY_CHANGED}: expected {exp}, got {}",
                run.host_key
            ));
            return PollOutput::from_error(e, previous);
        }
        let state = Some(json!({ "host_key": run.host_key }));
        if run.stdout.len() > MAX_STDOUT {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("{} wrote more than {} KiB", p.command, MAX_STDOUT / 1024),
                state,
            );
        }
        let parsed = match p.output {
            OutputFormat::NativeJson => parse_native(&run.stdout),
            OutputFormat::IncumbentJson => parse_incumbent_json(&run.stdout),
            OutputFormat::IncumbentXml => parse_incumbent_xml(&run.stdout),
        };
        let status = run
            .exit_status
            .map_or("unknown (a signal)".to_owned(), |c| c.to_string());
        let mut report = match parsed {
            Ok(r) => r,
            Err(e) => {
                let why = if run.exit_status != Some(0) {
                    // 126 and 127 are the shell's: the file is not executable, or not there.
                    format!(
                        "{} exited with status {status} and its output could not be read \
                         ({e}): {}",
                        p.command,
                        first_line(&run)
                    )
                } else {
                    format!("the output of {} could not be read: {e}", p.command)
                };
                return PollOutput::failed(FailureKind::Protocol, why, state);
            }
        };
        if report.error.is_none() && run.exit_status != Some(0) {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "{} exited with status {status}: {}",
                    p.command,
                    first_line(&run)
                ),
                state,
            );
        }
        if report.readings.iter().any(|r| r.key == RUN_KEY) {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the channel key `{RUN_KEY}` is reserved for the run time"),
                state,
            );
        }
        dedupe(&mut report.readings);
        report.readings.push(Reading {
            key: RUN_KEY.into(),
            name: "Run time".into(),
            value: Some(ms(elapsed)),
            unit: "ms".into(),
        });
        let mut message = report
            .message
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "{} channel(s) from {}",
                    report.readings.len() - 1,
                    p.command
                )
            });
        if pinned.is_none() {
            message.push_str(&format!(
                " [warning: host key {} was trusted on first use; set host_key to pin it]",
                run.host_key
            ));
        }
        report.message = Some(message);
        PollOutput {
            outcome: report.into_outcome(&p.command),
            state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_must_be_a_plain_absolute_path() {
        assert!(validate_command("/usr/local/bin/queue-depth").is_ok());
        assert!(validate_command("/opt/x_1.2+b/run.sh").is_ok());
        for bad in [
            "queue",
            "./queue",
            "/bin/sh -c id",
            "/bin/x;id",
            "/bin/$(id)",
            "/bin/`id`",
            "/bin/x\n/bin/y",
            "/bin/../etc/x",
            "/bin/./x",
            "/bin/",
            "//bin/x",
            "/bin//x",
            "/bin/x|y",
            "/bin/'x'",
            "~/x",
            "/bin/\u{fc}",
            "/",
        ] {
            assert!(validate_command(bad).is_err(), "{bad:?}");
        }
        assert!(validate_command(&format!("/{}", "a".repeat(300))).is_err());
    }

    #[test]
    fn arguments_become_quoted_words() {
        let line = command_line(
            "/usr/bin/check",
            &[
                "plain".into(),
                "a b".into(),
                "; reboot".into(),
                "$(id)".into(),
                "`id`".into(),
                "it's".into(),
                "-n".into(),
                String::new(),
            ],
        );
        assert_eq!(
            line,
            r#"/usr/bin/check 'plain' 'a b' '; reboot' '$(id)' '`id`' 'it'\''s' '-n' ''"#
        );
    }

    #[test]
    fn control_characters_in_arguments_are_refused() {
        assert!(validate_args(&["a\nb".into()]).is_err());
        assert!(validate_args(&["a\0b".into()]).is_err());
        assert!(validate_args(&["a\u{7f}".into()]).is_err());
        assert!(validate_args(&["tab\there".into()]).is_err());
        assert!(validate_args(&["x".repeat(MAX_ARG_LEN + 1)]).is_err());
        assert!(validate_args(&vec!["x".to_owned(); MAX_ARGS + 1]).is_err());
        assert!(validate_args(&["\u{fc}ber ok".into()]).is_ok());
    }

    #[test]
    fn fingerprints_are_the_openssh_form() {
        assert!(valid_fingerprint(
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ));
        assert!(!valid_fingerprint("SHA256:short"));
        assert!(!valid_fingerprint(
            "MD5:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ));
        assert!(!valid_fingerprint(
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2="
        ));
    }
}
