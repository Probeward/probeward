//! Running a command over SSH with trust-on-first-use host keys.

use crate::error::ProtoError;
use crate::proto::ssh::{SshExecRequest, SshExecResult};
use crate::sensor::{PollContext, PollOutput, step_timeout};
use probeward_model::{Credential, FailureKind};
use serde_json::{Value, json};

pub(crate) fn default_port() -> u16 {
    22
}

pub(crate) fn validate_port(port: u16) -> Result<(), crate::registry::ParamError> {
    if port == 0 {
        return Err(crate::registry::ParamError::field(
            "port",
            "must be between 1 and 65535",
        ));
    }
    Ok(())
}

/// Printed before the real command. A login shell may greet the session with text of its own
/// (a profile that prints a banner, a version manager announcing itself); everything before
/// this marker is that noise and is dropped.
const MARKER: &str = "probeward-begin";

/// The command line to send: the marker, then the command. Works in POSIX shells and fish.
pub(crate) fn wrap(command: &str) -> String {
    format!("echo {MARKER}; {command}")
}

/// Output of a wrapped command without whatever the shell printed before it.
pub(crate) fn clean(stdout: &str) -> String {
    match stdout.find(MARKER) {
        Some(i) => {
            let rest = &stdout[i + MARKER.len()..];
            rest.strip_prefix("\r\n")
                .or_else(|| rest.strip_prefix('\n'))
                .unwrap_or(rest)
                .to_owned()
        }
        None => stdout.to_owned(),
    }
}

/// A value as one single-quoted shell word. Inside single quotes nothing is special except the
/// quote itself, which is closed, escaped and reopened.
pub(crate) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// The host key fingerprint recorded in a sensor's state, if any.
pub(crate) fn recorded_host_key(state: Option<&Value>) -> Option<String> {
    state?["host_key"].as_str().map(str::to_owned)
}

/// The SSH credential of the poll, or the failure to report when there is none or it is of
/// another kind.
pub(crate) fn ssh_credential(
    ctx: &PollContext,
    previous: &Option<Value>,
) -> Result<Credential, PollOutput> {
    match &ctx.credential {
        Some(c @ (Credential::SshPassword { .. } | Credential::SshKey { .. })) => Ok(c.clone()),
        Some(other) => Err(PollOutput::failed(
            FailureKind::Config,
            format!(
                "this sensor needs an SSH credential but the one assigned is {}",
                other.kind()
            ),
            previous.clone(),
        )),
        None => Err(PollOutput::failed(
            FailureKind::Config,
            "this sensor needs an SSH credential and none is assigned to it or inherited",
            previous.clone(),
        )),
    }
}

/// Run `command` and return its output plus the state to store. The first successful
/// connection records the server's host key; later ones must present the same key, and a
/// different key fails the poll before any credential is sent.
pub(crate) async fn run(
    ctx: &PollContext,
    port: u16,
    command: &str,
    previous: &Option<Value>,
) -> Result<(SshExecResult, Value), PollOutput> {
    let credential = ssh_credential(ctx, previous)?;
    let expected = recorded_host_key(previous.as_ref());
    let req = SshExecRequest {
        addr: ctx.socket(port),
        credential,
        expected_host_key: expected.clone(),
        command: wrap(command),
        timeout: step_timeout(ctx),
    };
    let mut result = ctx
        .clients
        .ssh
        .exec(&req)
        .await
        .map_err(|e| PollOutput::from_error(e, previous.clone()))?;
    result.stdout = clean(&result.stdout);
    // A fake or a faulty client could return a different key than it was told to expect.
    if let Some(exp) = &expected
        && *exp != result.host_key
    {
        return Err(PollOutput::from_error(
            ProtoError::protocol(format!(
                "{}: expected {exp}, got {}",
                crate::proto::ssh::HOST_KEY_CHANGED,
                result.host_key
            )),
            previous.clone(),
        ));
    }
    let state = json!({ "host_key": result.host_key });
    Ok((result, state))
}

/// A command that ran but failed, with whatever it said about it.
pub(crate) fn command_failed(
    result: &SshExecResult,
    what: &str,
    previous: &Option<Value>,
) -> PollOutput {
    let detail: String = result
        .stderr
        .lines()
        .chain(result.stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no output")
        .chars()
        .take(160)
        .collect();
    PollOutput::failed(
        FailureKind::Protocol,
        format!(
            "{what} failed on the target (exit status {}): {detail}",
            result
                .exit_status
                .map_or("unknown".to_owned(), |s| s.to_string())
        ),
        previous.clone(),
    )
}
