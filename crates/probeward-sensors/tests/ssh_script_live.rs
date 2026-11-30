//! The `ssh_script` sensor against a real SSH server. It runs only when its variables are set
//! and prints one line saying so when they are not.
//!
//! - `PROBEWARD_TEST_SSH_SCRIPT_HOST`: the server's address.
//! - `PROBEWARD_TEST_SSH_SCRIPT_USER`, `PROBEWARD_TEST_SSH_SCRIPT_PASSWORD`: an account with a
//!   normal shell.
//! - `PROBEWARD_TEST_SSH_SCRIPT_COMMAND`: the absolute path of the test program on the server.
//!   It takes a format (`native`, `incumbent-json`, `incumbent-xml` or `fail`) as its first
//!   argument, reports the number of its further arguments as the channel `args` and says them
//!   in the message of the native format as `[one][two]`, and reports the files of a queue
//!   folder as the channel `queue`.
//! - `PROBEWARD_TEST_SSH_SCRIPT_HOST_KEY`: the server's host key fingerprint, `SHA256:...`.

mod common;

use chrono::Utc;
use common::{channels, failure, message, value};
use probeward_model::{Credential, FailureKind, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

struct Server {
    ip: IpAddr,
    user: String,
    password: String,
    command: String,
    host_key: String,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn server(test: &str) -> Option<Server> {
    let get = |s: &str| var(&format!("PROBEWARD_TEST_SSH_SCRIPT_{s}"));
    let (Some(host), Some(user), Some(password), Some(command), Some(host_key)) = (
        get("HOST"),
        get("USER"),
        get("PASSWORD"),
        get("COMMAND"),
        get("HOST_KEY"),
    ) else {
        println!("{test}: PROBEWARD_TEST_SSH_SCRIPT_* not set, live test not run");
        return None;
    };
    Some(Server {
        ip: host
            .parse()
            .expect("PROBEWARD_TEST_SSH_SCRIPT_HOST is an address"),
        user,
        password,
        command,
        host_key,
    })
}

fn ctx(s: &Server, password: &str) -> PollContext {
    PollContext {
        target: PollTarget {
            address: s.ip,
            hostname: None,
        },
        credential: Some(Credential::SshPassword {
            username: s.user.clone(),
            password: password.to_owned(),
        }),
        timeout: Duration::from_secs(20),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(s: &Server, params: Value, prev: Option<Value>) -> PollOutput {
    let sensor = Registry::new()
        .build("ssh_script", &params)
        .unwrap_or_else(|e| panic!("{e}"));
    sensor.poll(&ctx(s, &s.password), prev).await
}

fn params(s: &Server, args: &[&str], output: &str) -> Value {
    json!({"command": s.command, "args": args, "output": output, "host_key": s.host_key})
}

#[tokio::test]
async fn the_three_output_formats_are_read() {
    let Some(s) = server("the_three_output_formats_are_read") else {
        return;
    };
    let out = poll(&s, params(&s, &["native"], "native_json"), None).await;
    let ch = channels(&out);
    assert!(
        ch.contains_key("queue") && ch.contains_key("run_ms"),
        "{ch:?}"
    );
    assert_eq!(value(&out, "args"), 0.0);

    let out = poll(&s, params(&s, &["incumbent-json"], "incumbent_json"), None).await;
    let ch = channels(&out);
    assert!(ch.contains_key("queue_depth"), "{ch:?}");

    let out = poll(&s, params(&s, &["incumbent-xml"], "incumbent_xml"), None).await;
    let ch = channels(&out);
    assert!(ch.contains_key("queue_depth"), "{ch:?}");
}

#[tokio::test]
async fn arguments_arrive_as_they_were_written_and_are_never_run() {
    let Some(s) = server("arguments_arrive_as_they_were_written_and_are_never_run") else {
        return;
    };
    let nasty = [
        "a b",
        "; touch /tmp/probeward-injected",
        "$(touch /tmp/probeward-injected)",
        "`touch /tmp/probeward-injected`",
        "it's",
        "*",
        "-n",
        "",
    ];
    let mut all = vec!["native"];
    all.extend(nasty);
    let out = poll(&s, params(&s, &all, "native_json"), None).await;
    assert_eq!(value(&out, "args"), nasty.len() as f64);
    let m = message(&out);
    assert!(
        m.contains("[a b][; touch /tmp/probeward-injected][$(touch /tmp/probeward-injected)]")
            && m.contains("[it's][*][-n][]"),
        "{m}"
    );
}

#[tokio::test]
async fn the_host_key_is_pinned_and_a_wrong_pin_stops_before_the_login() {
    let Some(s) = server("the_host_key_is_pinned_and_a_wrong_pin_stops_before_the_login") else {
        return;
    };
    let mut p = params(&s, &["native"], "native_json");
    p["host_key"] = json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let (kind, msg) = failure(&poll(&s, p, None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("SSH host key changed"), "{msg}");

    // A wrong pin is refused even with a wrong password: the key is checked first.
    let sensor = Registry::new()
        .build(
            "ssh_script",
            &json!({"command": s.command, "output": "native_json",
                    "host_key": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
        )
        .expect("params");
    let out = sensor.poll(&ctx(&s, "not-the-password"), None).await;
    let (_, msg) = failure(&out);
    assert!(msg.contains("SSH host key changed"), "{msg}");
}

#[tokio::test]
async fn trust_on_first_use_records_the_key_and_warns() {
    let Some(s) = server("trust_on_first_use_records_the_key_and_warns") else {
        return;
    };
    let p = json!({"command": s.command, "args": ["native"], "output": "native_json",
                   "trust_on_first_use": true});
    let out = poll(&s, p.clone(), None).await;
    assert!(
        message(&out).contains("trusted on first use"),
        "{}",
        message(&out)
    );
    let state = out.state.clone().expect("state");
    assert_eq!(state["host_key"], s.host_key);

    let mut other = state;
    other["host_key"] = json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let (_, msg) = failure(&poll(&s, p, Some(other)).await);
    assert!(msg.contains("SSH host key changed"), "{msg}");
}

#[tokio::test]
async fn failures_of_the_program_and_of_the_login_are_told_apart() {
    let Some(s) = server("failures_of_the_program_and_of_the_login_are_told_apart") else {
        return;
    };
    let (kind, msg) = failure(&poll(&s, params(&s, &["fail"], "native_json"), None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(
        msg.contains("status 3") && msg.contains("deliberate failure"),
        "{msg}"
    );

    let mut missing = params(&s, &[], "native_json");
    missing["command"] = json!("/nonexistent/pw-report");
    let (kind, msg) = failure(&poll(&s, missing, None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("127"), "{msg}");

    let sensor = Registry::new()
        .build("ssh_script", &params(&s, &["native"], "native_json"))
        .expect("params");
    let (kind, _) = failure(&sensor.poll(&ctx(&s, "not-the-password"), None).await);
    assert_eq!(kind, FailureKind::AuthFailed);
}
