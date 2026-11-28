//! The script, Nagios plugin and incumbent-format sensors: scripted programs for the parsing
//! and mapping, and real programs in a temporary script directory for the security rules.

// Script and plugin execution, and the Linux daemons used here, exist only on Unix; a Windows
// probe refuses scripts with a configuration failure, tested in the library.
#![cfg(unix)]

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::proto::exec::{ExecClient, ExecRequest, SystemExec};
use probeward_sensors::testing::{FakeExec, Fakes};
use probeward_sensors::{Clients, PollContext, PollOutput, ProtoError};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn wrapper() -> String {
    ["pr", "tg"].concat()
}

async fn run(kind: &str, params: Value, f: &Fakes, cred: Option<Credential>) -> PollOutput {
    build(kind, params).poll(&f.ctx(cred, t0()), None).await
}

/// The channels a sensor always reports must be in its template; the rest are the script's.
fn fixed_declared(kind: &str, keys: &[&str]) {
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    for k in keys {
        assert!(t.channel(kind, k).is_some(), "{kind}: {k}");
    }
}

fn with(exec: FakeExec) -> Fakes {
    let mut f = Fakes::new();
    f.exec = Arc::new(exec);
    f
}

// ------------------------------------------------------------------ native JSON

#[tokio::test]
async fn script_native_json_channels_status_and_run_time() {
    let out = r#"{"status":"warning","message":"3 jobs late","channels":[
        {"key":"late_jobs","name":"Late jobs","value":3,"unit":"jobs"},
        {"key":"oldest_s","value":null}]}"#;
    let f = with(FakeExec::default().program("jobs.sh", out, 0));
    let p = json!({"file": "jobs.sh", "output": "native_json", "args": ["--site", "{address}"]});
    let o = run("script", p, &f, None).await;
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert_eq!(message(&o), "3 jobs late");
    assert_eq!(value(&o, "late_jobs"), 3.0);
    assert!(is_unknown(&o, "oldest_s"));
    assert_eq!(value(&o, "run_ms"), 20.0);
    // The argument vector is built, with the address substituted, and nothing else.
    let req = &f.exec.requests()[0];
    assert_eq!(req.args, ["--site", "192.0.2.10"]);
    assert!(
        req.env
            .iter()
            .any(|(k, v)| k == "PROBEWARD_ADDRESS" && v == "192.0.2.10")
    );
    assert!(req.env.iter().all(|(k, _)| k != "PROBEWARD_SECRET"));
}

#[tokio::test]
async fn script_failure_modes_are_collection_failures_with_a_reason() {
    let p = json!({"file": "x.sh", "output": "native_json"});
    // A non-zero exit, with the first line of what it said.
    let f = with(FakeExec::default().program("x.sh", "boom\n", 3));
    let (k, m) = failure(&run("script", p.clone(), &f, None).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("status 3") && m.contains("could not be read"),
        "{m}"
    );
    // Exit 0 with output that is not JSON.
    let f = with(FakeExec::default().program("x.sh", "all fine\n", 0));
    let (_, m) = failure(&run("script", p.clone(), &f, None).await);
    assert!(
        m.contains("could not be read") && m.contains("not valid JSON"),
        "{m}"
    );
    // Valid output but a failing exit status.
    let f = with(FakeExec::default().program("x.sh", r#"{"channels":[]}"#, 1));
    assert!(
        failure(&run("script", p.clone(), &f, None).await)
            .1
            .contains("exited with status 1")
    );
    // The script says it failed.
    let f = with(FakeExec::default().program("x.sh", r#"{"error":"db is unreachable"}"#, 0));
    let (k, m) = failure(&run("script", p.clone(), &f, None).await);
    assert_eq!(
        (k, m.contains("db is unreachable")),
        (FailureKind::Protocol, true),
        "{m}"
    );
    // A reserved key.
    let f = with(FakeExec::default().program(
        "x.sh",
        r#"{"channels":[{"key":"run_ms","value":1}]}"#,
        0,
    ));
    assert!(
        failure(&run("script", p.clone(), &f, None).await)
            .1
            .contains("reserved")
    );
    // The program is missing, or running programs is off: what the client says is passed on.
    let f = with(FakeExec::default().fail(
        "x.sh",
        ProtoError::config("running scripts and plugins is switched off: set PROBEWARD_SCRIPT_DIR"),
    ));
    let (k, m) = failure(&run("script", p, &f, None).await);
    assert_eq!(k, FailureKind::Config);
    assert!(m.contains("PROBEWARD_SCRIPT_DIR"));
}

#[tokio::test]
async fn script_secret_goes_to_the_environment_only_when_asked_and_never_into_output() {
    let f = with(FakeExec::default().program("x.sh", r#"{"channels":[{"key":"a","value":1}]}"#, 0));
    let p = json!({"file": "x.sh", "output": "native_json", "pass_secret": true});
    let o = run(
        "script",
        p.clone(),
        &f,
        Some(Credential::Secret {
            value: "hunter2".into(),
        }),
    )
    .await;
    assert_eq!(value(&o, "a"), 1.0);
    let req = &f.exec.requests()[0];
    assert!(
        req.env
            .contains(&("PROBEWARD_SECRET".into(), "hunter2".into()))
    );
    assert!(
        !format!("{req:?}").contains("hunter2"),
        "Debug must hide it"
    );
    assert!(!format!("{o:?}").contains("hunter2"));
    // Asked for and not there, or the wrong kind.
    assert_eq!(
        failure(&run("script", p.clone(), &f, None).await).0,
        FailureKind::Config
    );
    let wrong = run(
        "script",
        p,
        &f,
        Some(probeward_sensors::testing::ssh_password()),
    )
    .await;
    assert_eq!(failure(&wrong).0, FailureKind::Config);
    // Not asked for: a secret that happens to be assigned is not handed over.
    let f = with(FakeExec::default().program("x.sh", r#"{"channels":[]}"#, 0));
    let p = json!({"file": "x.sh", "output": "native_json"});
    let _ = run(
        "script",
        p,
        &f,
        Some(Credential::Secret {
            value: "hunter2".into(),
        }),
    )
    .await;
    assert!(
        f.exec.requests()[0]
            .env
            .iter()
            .all(|(k, _)| k != "PROBEWARD_SECRET")
    );
}

#[tokio::test]
async fn script_with_a_hostile_host_name_is_refused_before_anything_runs() {
    let f = with(FakeExec::default().program("x.sh", r#"{"channels":[]}"#, 0));
    let p = json!({"file": "x.sh", "output": "native_json", "args": ["{hostname}"]});
    for bad in ["-oProxyCommand=evil", "a b", "x\ny"] {
        let mut ctx: PollContext = f.ctx(None, t0());
        ctx.target.hostname = Some(bad.into());
        let o = build("script", p.clone()).poll(&ctx, None).await;
        assert_eq!(failure(&o).0, FailureKind::Config, "{bad}");
    }
    assert!(f.exec.requests().is_empty());
}

// ------------------------------------------------- the incumbent's result format

#[tokio::test]
async fn incumbent_json_through_the_script_sensor() {
    let doc = format!(
        r#"{{"{}":{{"result":[
            {{"channel":"Free space","value":12.5,"float":1,"unit":"Percent","limitmode":1,"limitminerror":5,"limitminwarning":15,"limitwarningmsg":"space is low"}},
            {{"channel":"Jobs","value":7,"unit":"Custom","customunit":"jobs"}}],"text":"backup finished"}}}}"#,
        wrapper()
    );
    let f = with(FakeExec::default().program("backup.sh", &doc, 0));
    let o = run(
        "script",
        json!({"file": "backup.sh", "output": "incumbent_json"}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&o, "free_space"), 12.5);
    assert_eq!(value(&o, "jobs"), 7.0);
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert!(
        message(&o).starts_with("backup finished") && message(&o).contains("space is low"),
        "{}",
        message(&o)
    );
    fixed_declared("script", &["run_ms"]);
}

#[tokio::test]
async fn incumbent_xml_and_error_form() {
    let w = wrapper();
    let doc = format!(
        "<?xml version=\"1.0\"?><{w}><result><channel>Temp</channel><value>21.5</value><float>1</float><unit>Temperature</unit></result><text>ok</text></{w}>"
    );
    let f = with(FakeExec::default().program("t.sh", &doc, 0));
    let o = run(
        "script",
        json!({"file": "t.sh", "output": "incumbent_xml"}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&o, "temp"), 21.5);
    assert_eq!(message(&o), "ok");

    let err = format!("<{w}><error>1</error><text>sensor offline</text></{w}>");
    let f = with(FakeExec::default().program("t.sh", &err, 0));
    let (_, m) = failure(
        &run(
            "script",
            json!({"file": "t.sh", "output": "incumbent_xml"}),
            &f,
            None,
        )
        .await,
    );
    assert!(m.contains("sensor offline"), "{m}");

    let err = format!(r#"{{"{w}":{{"error":1,"text":"no route"}}}}"#);
    let f = with(FakeExec::default().program("t.sh", &err, 0));
    let (_, m) = failure(
        &run(
            "script",
            json!({"file": "t.sh", "output": "incumbent_json"}),
            &f,
            None,
        )
        .await,
    );
    assert!(m.contains("no route"), "{m}");
}

// ----------------------------------------------------------------------- Nagios

#[tokio::test]
async fn nagios_exit_codes_map_to_health_and_unknown_is_a_collection_failure() {
    let line = "DISK %s - free space: / 325748MiB (33%)| /=672241025024B;917920913817;968916520140;0;1019912126464\n";
    for (code, word, want) in [
        (0, "OK", None),
        (1, "WARNING", Some(Health::Warning)),
        (2, "CRITICAL", Some(Health::Down)),
    ] {
        let f = with(FakeExec::default().program("check_disk", &line.replace("%s", word), code));
        let o = run(
            "nagios_plugin",
            json!({"file": "check_disk", "args": ["-w", "10%", "-p", "/"]}),
            &f,
            None,
        )
        .await;
        assert_eq!(verdict(&o), want, "exit {code}");
        assert_eq!(value(&o, "exit_status"), f64::from(code));
        assert_eq!(value(&o, "root"), 672241025024.0);
        assert!(
            message(&o).starts_with(&format!("DISK {word}")),
            "{}",
            message(&o)
        );
    }
    for (code, needle) in [
        (3, "UNKNOWN"),
        (4, "not a plugin status"),
        (127, "not a plugin status"),
    ] {
        let f = with(FakeExec::default().program("check_x", "UNKNOWN - could not read\n", code));
        let (k, m) = failure(&run("nagios_plugin", json!({"file": "check_x"}), &f, None).await);
        assert_eq!(k, FailureKind::Protocol);
        assert!(m.contains(needle), "{m}");
    }
}

#[tokio::test]
async fn nagios_perfdata_with_units_quotes_and_several_lines() {
    let out = "WARNING - things | 'free space'=12MB;;;0;100 time=0.25s;1;2;0 load1=1.5\nlong text line\n| extra=3c 'it''s'=4%\n";
    let f = with(FakeExec::default().program("check_things", out, 1));
    let o = run("nagios_plugin", json!({"file": "check_things"}), &f, None).await;
    assert_eq!(value(&o, "free_space"), 12.0 * 1024.0 * 1024.0);
    assert_eq!(value(&o, "time"), 0.25);
    assert_eq!(value(&o, "load1"), 1.5);
    assert_eq!(value(&o, "extra"), 3.0);
    assert_eq!(value(&o, "it_s"), 4.0);
    assert_eq!(verdict(&o), Some(Health::Warning));
    assert_eq!(message(&o), "WARNING - things");
    // A perfdata label cannot overwrite the sensor's own channels.
    let f = with(FakeExec::default().program("check_a", "OK | run_ms=5 exit_status=9\n", 0));
    let o = run("nagios_plugin", json!({"file": "check_a"}), &f, None).await;
    let c = channels(&o);
    assert_eq!(c["exit_status"], Some(0.0));
    assert_eq!(c["exit_status_2"], Some(9.0));
    assert_eq!(c["run_ms_2"], Some(5.0));
    fixed_declared("nagios_plugin", &["exit_status", "run_ms"]);
}

#[tokio::test]
async fn nagios_garbage_perfdata_is_counted_not_fatal() {
    let f = with(FakeExec::default().program("check_a", "OK - fine | good=1 bad=xyz also=\n", 0));
    let o = run("nagios_plugin", json!({"file": "check_a"}), &f, None).await;
    assert_eq!(value(&o, "good"), 1.0);
    assert!(message(&o).contains("ignored"), "{}", message(&o));
}

fn pair(name: &str, unit: &str) -> (String, String) {
    (name.to_owned(), unit.to_owned())
}

#[tokio::test]
async fn nagios_perfdata_labels_and_units_become_channel_names_and_units() {
    let out = "OK | 'free space'=12MB;;;0;100 time=0.25s;1;2;0 lat=1500us qlen=7 hits=3c pct=4% odd=2furlongs\n";
    let f = with(FakeExec::default().program("check_things", out, 0));
    let o = run("nagios_plugin", json!({"file": "check_things"}), &f, None).await;
    let d = descriptors(&o);
    // Sizes are scaled to bytes, microseconds to milliseconds, counters are plain counts.
    assert_eq!(d["free_space"], pair("free space", "B"));
    assert_eq!(d["time"], pair("time", "s"));
    assert_eq!(d["lat"], pair("lat", "ms"));
    assert_eq!(value(&o, "lat"), 1.5);
    assert_eq!(d["qlen"], pair("qlen", ""));
    assert_eq!(d["hits"], pair("hits", "#"));
    assert_eq!(d["pct"], pair("pct", "%"));
    // A unit nobody knows is shown as written, not dropped.
    assert_eq!(d["odd"], pair("odd", "furlongs"));
    assert_eq!(value(&o, "free_space"), 12.0 * 1024.0 * 1024.0);
}

#[tokio::test]
async fn hostile_perfdata_labels_are_bounded_and_cleaned() {
    let label = "x".repeat(300);
    let out = format!("OK | '{label}\u{7}'=1 y=2\n");
    let f = with(FakeExec::default().program("check_a", &out, 0));
    let o = run("nagios_plugin", json!({"file": "check_a"}), &f, None).await;
    for (name, _) in descriptors(&o).values() {
        assert!(name.chars().count() <= 80 && !name.chars().any(char::is_control));
    }
}

#[tokio::test]
async fn script_native_and_incumbent_formats_report_names_and_units() {
    let native = r#"{"channels":[{"key":"late_jobs","name":"Late jobs","value":3,"unit":"jobs"},
        {"key":"age","value":1,"unit":"seconds"},{"key":"plain","value":2}]}"#;
    let f = with(FakeExec::default().program("jobs.sh", native, 0));
    let o = run(
        "script",
        json!({"file": "jobs.sh", "output": "native_json"}),
        &f,
        None,
    )
    .await;
    let d = descriptors(&o);
    assert_eq!(d["late_jobs"], pair("Late jobs", "jobs"));
    assert_eq!(d["age"], pair("age", "s"));
    assert_eq!(d["plain"], pair("plain", ""));
    assert_eq!(d["run_ms"], pair("Run time", "ms"));

    let doc = format!(
        r#"{{"{}":{{"result":[
            {{"channel":"Free space","value":12.5,"unit":"Percent"}},
            {{"channel":"Latency","value":7,"unit":"TimeResponse"}},
            {{"channel":"Jobs","value":7,"unit":"Custom","customunit":"jobs"}}]}}}}"#,
        wrapper()
    );
    let f = with(FakeExec::default().program("backup.sh", &doc, 0));
    let o = run(
        "script",
        json!({"file": "backup.sh", "output": "incumbent_json"}),
        &f,
        None,
    )
    .await;
    let d = descriptors(&o);
    assert_eq!(d["free_space"], pair("Free space", "%"));
    assert_eq!(d["latency"], pair("Latency", "ms"));
    assert_eq!(d["jobs"], pair("Jobs", "jobs"));
}

#[test]
fn script_parameters_are_validated() {
    let r = probeward_sensors::Registry::new();
    for (kind, bad) in [
        (
            "script",
            json!({"file": "../x.sh", "output": "native_json"}),
        ),
        (
            "script",
            json!({"file": "/bin/sh", "output": "native_json"}),
        ),
        ("script", json!({"file": "a b", "output": "native_json"})),
        (
            "script",
            json!({"file": ".hidden", "output": "native_json"}),
        ),
        ("script", json!({"file": "x.sh"})),
        ("script", json!({"file": "x.sh", "output": "yaml"})),
        (
            "script",
            json!({"file": "x.sh", "output": "native_json", "args": ["a\u{0}b"]}),
        ),
        (
            "script",
            json!({"file": "x.sh", "output": "native_json", "args": vec!["a"; 40]}),
        ),
        (
            "script",
            json!({"file": "x.sh", "output": "native_json", "shell": true}),
        ),
        ("nagios_plugin", json!({"file": "dir/check_x"})),
        ("nagios_plugin", json!({"file": ""})),
    ] {
        assert!(r.validate(kind, &bad).is_err(), "{kind} {bad}");
    }
    r.validate(
        "nagios_plugin",
        &json!({"file": "check_http", "args": ["-H", "{address}", "-u", "/a b;c"]}),
    )
    .expect("valid");
}

// ------------------------------------------------ the real runner, in a temp directory

fn script(dir: &Path, name: &str, body: &str, mode: u32) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn req(file: &str, args: &[&str]) -> ExecRequest {
    ExecRequest {
        file: file.into(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        env: vec![],
        timeout: Duration::from_secs(5),
    }
}

fn root_user() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
        s.lines()
            .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0"))
    })
}

#[tokio::test]
async fn the_feature_is_off_until_a_directory_is_configured() {
    let e = SystemExec::new(None);
    let err = e.run(&req("x.sh", &[])).await.expect_err("off");
    assert_eq!(err.kind, FailureKind::Config);
    assert!(
        err.message.contains("PROBEWARD_SCRIPT_DIR"),
        "{}",
        err.message
    );
    assert!(!e.is_enabled());
}

#[tokio::test]
async fn real_programs_get_an_argument_vector_and_a_cleaned_environment() {
    if root_user() {
        eprintln!("skipped: running as root, which the runner refuses");
        return;
    }
    let d = tempfile::tempdir().expect("dir");
    script(
        d.path(),
        "show.sh",
        "printf '%s|' \"$@\"; echo; env | sort",
        0o755,
    );
    let e = SystemExec::new(Some(d.path().to_path_buf()));
    // A hostile argument is one argument: no shell sees it.
    let evil = "x; touch pwned; $(touch pwned2) `touch pwned3` | cat";
    let mut r = req("show.sh", &["a b", evil]);
    r.env = vec![("PROBEWARD_SECRET".into(), "s3".into())];
    let out = e.run(&r).await.expect("runs");
    assert_eq!(out.exit_code, Some(0));
    let first = out.stdout.lines().next().expect("line");
    assert_eq!(first, format!("a b|{evil}|"));
    for f in ["pwned", "pwned2", "pwned3"] {
        assert!(!d.path().join(f).exists(), "{f} must not exist");
    }
    // Only the fixed variables and the ones the sensor passes. The test process's own
    // environment (HOME, USER, CARGO_*, ...) is gone.
    let vars: Vec<&str> = out
        .stdout
        .lines()
        .skip(1)
        .filter_map(|l| l.split('=').next())
        .collect();
    for v in &vars {
        assert!(
            [
                "PATH",
                "LC_ALL",
                "LANG",
                "PWD",
                "SHLVL",
                "_",
                "OLDPWD",
                "PROBEWARD_SECRET"
            ]
            .contains(v),
            "unexpected variable {v}: {vars:?}"
        );
    }
    assert!(out.stdout.contains("PROBEWARD_SECRET=s3"));
    assert!(out.stdout.contains("LC_ALL=C"));
}

#[tokio::test]
async fn names_with_paths_links_out_of_the_directory_and_plain_files_are_refused() {
    if root_user() {
        return;
    }
    let outer = tempfile::tempdir().expect("dir");
    let dir = outer.path().join("scripts");
    std::fs::create_dir(&dir).expect("mkdir");
    script(&dir, "ok.sh", "echo fine", 0o755);
    script(&dir, "noexec.sh", "echo no", 0o644);
    script(outer.path(), "outside.sh", "echo escaped", 0o755);
    std::os::unix::fs::symlink(outer.path().join("outside.sh"), dir.join("link.sh"))
        .expect("symlink");
    std::os::unix::fs::symlink(dir.join("ok.sh"), dir.join("inside_link.sh")).expect("symlink");
    std::fs::create_dir(dir.join("sub")).expect("mkdir");
    let e = SystemExec::new(Some(dir.clone()));

    assert_eq!(
        e.run(&req("ok.sh", &[])).await.expect("ok").stdout.trim(),
        "fine"
    );
    assert_eq!(
        e.run(&req("inside_link.sh", &[]))
            .await
            .expect("link inside")
            .stdout
            .trim(),
        "fine"
    );
    for (name, needle) in [
        ("../outside.sh", "file name only"),
        ("/bin/sh", "file name only"),
        ("sub/x", "file name only"),
        ("link.sh", "leaves the script directory"),
        ("noexec.sh", "not executable"),
        ("sub", "not a regular file"),
        ("missing.sh", "no file named"),
        (".hidden", "must not start with a dot"),
    ] {
        let err = e.run(&req(name, &[])).await.expect_err(name);
        assert_eq!(err.kind, FailureKind::Config, "{name}");
        assert!(err.message.contains(needle), "{name}: {}", err.message);
    }
    assert!(!outer.path().join("escaped").exists());
}

#[tokio::test]
async fn a_program_that_runs_too_long_is_killed_with_what_it_started() {
    if root_user() {
        return;
    }
    let d = tempfile::tempdir().expect("dir");
    let marker = d.path().join("child-survived");
    script(
        d.path(),
        "slow.sh",
        &format!("(sleep 3; touch {}) &\nsleep 30", marker.display()),
        0o755,
    );
    let e = SystemExec::new(Some(d.path().to_path_buf()));
    let mut r = req("slow.sh", &[]);
    r.timeout = Duration::from_millis(400);
    let started = std::time::Instant::now();
    let err = e.run(&r).await.expect_err("timeout");
    assert_eq!(err.kind, FailureKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(3));
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(
        !marker.exists(),
        "the background child must have been killed with the group"
    );
}

#[tokio::test]
async fn output_over_the_limit_stops_the_program() {
    if root_user() {
        return;
    }
    let d = tempfile::tempdir().expect("dir");
    script(
        d.path(),
        "flood.sh",
        "while true; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done",
        0o755,
    );
    let e = SystemExec::new(Some(d.path().to_path_buf()));
    let started = std::time::Instant::now();
    let err = e.run(&req("flood.sh", &[])).await.expect_err("flood");
    assert_eq!(err.kind, FailureKind::Protocol);
    assert!(err.message.contains("more than 256 KiB"), "{}", err.message);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn the_real_runner_through_the_sensors() {
    if root_user() {
        return;
    }
    let d = tempfile::tempdir().expect("dir");
    script(
        d.path(),
        "native.sh",
        r#"echo '{"channels":[{"key":"n","value":42}]}'"#,
        0o755,
    );
    script(
        d.path(),
        "check_demo",
        r#"echo "DEMO CRITICAL - $1 | v=9;5;8;0;10"; exit 2"#,
        0o755,
    );
    let mut clients = Clients::system();
    clients.exec = Arc::new(SystemExec::new(Some(d.path().to_path_buf())));
    let mut f = Fakes::new();
    f.exec = Arc::new(FakeExec::default());
    let mut ctx = f.ctx(None, t0());
    ctx.clients = clients;
    let o = build(
        "script",
        json!({"file": "native.sh", "output": "native_json"}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(value(&o, "n"), 42.0);
    let o = build(
        "nagios_plugin",
        json!({"file": "check_demo", "args": ["{address}"]}),
    )
    .poll(&ctx, None)
    .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(message(&o), "DEMO CRITICAL - 192.0.2.10");
    assert_eq!(value(&o, "v"), 9.0);
}
