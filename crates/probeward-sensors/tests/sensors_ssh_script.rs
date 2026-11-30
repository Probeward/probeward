//! The `ssh_script` sensor against a scripted SSH host: the three output formats, the command
//! line that is sent, the host key rules and the parameter checks.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::proto::ssh::SshExecResult;
use probeward_sensors::testing::{FakeSsh, Fakes, ssh_password};
use probeward_sensors::{PollOutput, ProtoError, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

const KEY: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

fn host(program: &str, stdout: &str) -> Fakes {
    let mut f = Fakes::new();
    f.ssh = Arc::new(FakeSsh::new(KEY).on(program, stdout));
    f
}

fn params(output: &str) -> Value {
    json!({"command": "/opt/pw/report", "output": output, "host_key": KEY})
}

async fn run(p: Value, f: &Fakes, cred: Option<Credential>, prev: Option<Value>) -> PollOutput {
    build("ssh_script", p).poll(&f.ctx(cred, t0()), prev).await
}

#[tokio::test]
async fn native_json_channels_status_and_run_time() {
    let out = r#"{"status":"warning","message":"3 jobs late","channels":[
        {"key":"late_jobs","name":"Late jobs","value":3,"unit":"jobs"}]}"#;
    let f = host("/opt/pw/report", out);
    let o = run(params("native_json"), &f, Some(ssh_password()), None).await;
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert_eq!(message(&o), "3 jobs late");
    assert_eq!(value(&o, "late_jobs"), 3.0);
    assert!(value(&o, "run_ms") >= 0.0);
}

#[tokio::test]
async fn incumbent_json_and_xml_are_read_with_the_script_parsers() {
    let json_out = r#"{"prtg":{"result":[{"channel":"Queue depth","value":12}],"text":"ok"}}"#;
    let f = host("/opt/pw/report", json_out);
    let o = run(params("incumbent_json"), &f, Some(ssh_password()), None).await;
    assert_eq!(value(&o, "queue_depth"), 12.0);

    let xml = "<prtg><result><channel>Queue depth</channel><value>7</value></result></prtg>";
    let f = host("/opt/pw/report", xml);
    let o = run(params("incumbent_xml"), &f, Some(ssh_password()), None).await;
    assert_eq!(value(&o, "queue_depth"), 7.0);
}

#[tokio::test]
async fn banner_noise_before_the_output_is_dropped() {
    let f = host(
        "/opt/pw/report",
        "Welcome to host\nprobeward-begin\n{\"channels\":[{\"key\":\"x\",\"value\":1}]}\n",
    );
    let o = run(params("native_json"), &f, Some(ssh_password()), None).await;
    assert_eq!(value(&o, "x"), 1.0);
}

#[tokio::test]
async fn the_command_line_is_the_path_and_quoted_words() {
    let f = host("/opt/pw/report", r#"{"channels":[]}"#);
    let mut p = params("native_json");
    p["args"] = json!(["--site", "{address}", "a b", "; reboot", "$(id)", "it's"]);
    let _ = run(p, &f, Some(ssh_password()), None).await;
    let ran = f.ssh.executed.lock().expect("lock").clone();
    assert_eq!(
        ran,
        [
            r#"echo probeward-begin; /opt/pw/report '--site' '192.0.2.10' 'a b' '; reboot' '$(id)' 'it'\''s'"#
        ]
    );
}

#[tokio::test]
async fn a_wrong_pin_fails_before_anything_runs() {
    let f = host("/opt/pw/report", r#"{"channels":[]}"#);
    let mut p = params("native_json");
    p["host_key"] = json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let (kind, msg) = failure(&run(p, &f, Some(ssh_password()), None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("SSH host key changed"), "{msg}");
    assert!(msg.contains("host_key pins"), "{msg}");
    assert!(!msg.contains("Forget stored state"), "{msg}");
    assert!(f.ssh.executed.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_pin_wins_over_the_recorded_state_and_no_warning_is_added() {
    let f = host("/opt/pw/report", r#"{"message":"fine","channels":[]}"#);
    let stale = json!({"host_key": "SHA256:old"});
    let o = run(params("native_json"), &f, Some(ssh_password()), Some(stale)).await;
    assert_eq!(message(&o), "fine");
}

#[tokio::test]
async fn trust_on_first_use_records_the_key_warns_and_then_insists_on_it() {
    let f = host("/opt/pw/report", r#"{"message":"fine","channels":[]}"#);
    let p =
        json!({"command": "/opt/pw/report", "output": "native_json", "trust_on_first_use": true});
    let o = run(p.clone(), &f, Some(ssh_password()), None).await;
    let m = message(&o);
    assert!(m.starts_with("fine"), "{m}");
    assert!(m.contains("trusted on first use") && m.contains(KEY), "{m}");
    let state = o.state.clone().expect("state");
    assert_eq!(state["host_key"], KEY);

    // The next poll must see the same key.
    f.ssh.set_host_key("SHA256:another");
    let (kind, msg) = failure(&run(p, &f, Some(ssh_password()), Some(state)).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("SSH host key changed"), "{msg}");
}

#[tokio::test]
async fn exit_status_and_unreadable_output_are_failures() {
    let mut f = Fakes::new();
    f.ssh = Arc::new(FakeSsh::new(KEY).on_result(
        "/opt/pw/report",
        Ok(SshExecResult {
            stdout: String::new(),
            stderr: "sh: /opt/pw/report: Permission denied".into(),
            exit_status: Some(126),
            host_key: KEY.into(),
        }),
    ));
    let (kind, msg) = failure(&run(params("native_json"), &f, Some(ssh_password()), None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("126") && msg.contains("Permission denied"),
        "{msg}"
    );

    let f = host("/opt/pw/report", "not json at all");
    let (_, msg) = failure(&run(params("native_json"), &f, Some(ssh_password()), None).await);
    assert!(msg.contains("could not be read"), "{msg}");

    // A script that says it has an error is a failed poll with its own words.
    let f = host("/opt/pw/report", r#"{"error":"queue file unreadable"}"#);
    let (_, msg) = failure(&run(params("native_json"), &f, Some(ssh_password()), None).await);
    assert!(msg.contains("queue file unreadable"), "{msg}");
}

#[tokio::test]
async fn the_run_time_key_is_reserved() {
    let f = host(
        "/opt/pw/report",
        r#"{"channels":[{"key":"run_ms","value":1}]}"#,
    );
    let (_, msg) = failure(&run(params("native_json"), &f, Some(ssh_password()), None).await);
    assert!(msg.contains("reserved"), "{msg}");
}

#[tokio::test]
async fn a_missing_or_wrong_credential_is_a_configuration_failure() {
    let f = host("/opt/pw/report", r#"{"channels":[]}"#);
    let (kind, msg) = failure(&run(params("native_json"), &f, None, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("SSH credential"), "{msg}");
    let secret = Credential::Secret { value: "x".into() };
    let (kind, _) = failure(&run(params("native_json"), &f, Some(secret), None).await);
    assert_eq!(kind, FailureKind::Config);
}

#[tokio::test]
async fn an_unreachable_host_is_reported_as_it_is() {
    let mut f = Fakes::new();
    f.ssh = Arc::new(FakeSsh::new(KEY).on_result(
        "/opt/pw/report",
        Err(ProtoError::unreachable("connection refused")),
    ));
    let (kind, _) = failure(&run(params("native_json"), &f, Some(ssh_password()), None).await);
    assert_eq!(kind, FailureKind::Unreachable);
}

#[test]
fn parameters_are_checked_when_the_sensor_is_saved() {
    let r = Registry::new();
    let check = |p: Value| r.validate("ssh_script", &p);
    assert!(check(params("native_json")).is_ok());
    assert!(r.requires_admin("ssh_script"));

    // The host key is required, or trust on first use must be asked for by name.
    let e = check(json!({"command": "/opt/x", "output": "native_json"})).unwrap_err();
    assert_eq!(e.field.as_deref(), Some("host_key"));
    assert!(
        check(json!({"command": "/opt/x", "output": "native_json", "trust_on_first_use": true}))
            .is_ok()
    );
    let e = check(
        json!({"command": "/opt/x", "output": "native_json", "host_key": KEY,
                         "trust_on_first_use": true}),
    )
    .unwrap_err();
    assert_eq!(e.field.as_deref(), Some("trust_on_first_use"));
    let e =
        check(json!({"command": "/opt/x", "output": "native_json", "host_key": "SHA256:short"}))
            .unwrap_err();
    assert_eq!(e.field.as_deref(), Some("host_key"));

    // The command is a path, never a command line.
    for bad in [
        "x",
        "/bin/sh -c id",
        "/opt/x;id",
        "/opt/../x",
        "$(id)",
        "/opt/x\n/opt/y",
    ] {
        let e =
            check(json!({"command": bad, "output": "native_json", "host_key": KEY})).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("command"), "{bad:?}");
    }
    // Arguments with control characters are refused.
    let e = check(
        json!({"command": "/opt/x", "output": "native_json", "host_key": KEY,
                         "args": ["a\nb"]}),
    )
    .unwrap_err();
    assert_eq!(e.field.as_deref(), Some("args"));
    // Unknown fields are refused.
    assert!(
        check(
            json!({"command": "/opt/x", "output": "native_json", "host_key": KEY, "shell": true})
        )
        .is_err()
    );
}
