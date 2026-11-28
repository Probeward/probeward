//! The WinRM sensors against WS-Man responses recorded from a Windows 11 machine (scrubbed,
//! see `fixtures/README.md`), plus scripted failures.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::proto::winrm::WmiValue;
use probeward_sensors::testing::{FakeWinrm, Fakes, snmp_v2c, windows_ntlm, wmi};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn rec(name: &str) -> String {
    fixture(&format!("winrm/{name}"))
}

fn fakes(w: FakeWinrm) -> Fakes {
    let mut f = Fakes::new();
    f.winrm = Arc::new(w);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes, secs: i64, prev: Option<Value>) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(windows_ntlm()), at(secs)), prev)
        .await
}

const MEMORY: &str = "FROM Win32_OperatingSystem";

#[tokio::test]
async fn memory_from_a_recorded_operating_system_object() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("os-memory.xml")));
    let out = run("win_memory", json!({}), &f, 0, None).await;
    let kib = 1024.0;
    assert_eq!(value(&out, "total_bytes"), 32_895_404.0 * kib);
    assert_eq!(value(&out, "free_bytes"), 29_041_388.0 * kib);
    let used = (32_895_404.0 - 29_041_388.0) / 32_895_404.0 * 100.0;
    assert!((value(&out, "used_pct") - used).abs() < 1e-9);
    assert_eq!(value(&out, "commit_limit_bytes"), 37_876_140.0 * kib);
    assert_eq!(
        value(&out, "commit_bytes"),
        (37_876_140.0 - 35_604_548.0) * kib
    );
    assert_channels_declared("win_memory", &out);
    // The query goes to the right place, on the default port, over HTTP.
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0.addr.port(), 5985);
    assert!(!seen[0].0.https);
    assert_eq!(seen[0].1.namespace, "root/cimv2");
}

#[tokio::test]
async fn memory_failures_keep_their_kind_and_state() {
    let f = fakes(FakeWinrm::default());
    f.winrm.fail_with(Some(ProtoError::auth(
        "192.0.2.10:5985 rejected the Windows credential for monitor (NTLM)",
    )));
    let prev = Some(json!({"keep": 1}));
    let out = run("win_memory", json!({}), &f, 0, prev.clone()).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
    assert_eq!(out.state, prev);

    let f = fakes(FakeWinrm::default().on(MEMORY, vec![]));
    let out = run("win_memory", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn a_missing_or_wrong_credential_is_a_configuration_failure() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("os-memory.xml")));
    let s = build("win_memory", json!({}));
    let out = s.poll(&f.ctx(None, at(0)), None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("needs a Windows credential"), "{msg}");
    let out = s.poll(&f.ctx(Some(snmp_v2c()), at(0)), None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("snmp_v2c"), "{msg}");
    assert!(f.winrm.queries().is_empty());
}

#[tokio::test]
async fn https_and_a_custom_port_reach_the_client() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("os-memory.xml")));
    run(
        "win_memory",
        json!({"https": true, "accept_self_signed": true}),
        &f,
        0,
        None,
    )
    .await;
    run("win_memory", json!({"port": 15985}), &f, 0, None).await;
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen[0].0.addr.port(), 5986);
    assert!(seen[0].0.https && seen[0].0.accept_self_signed);
    assert_eq!(seen[1].0.addr.port(), 15985);
    assert!(!seen[1].0.https);
}

const CPU: &str = "Win32_PerfRawData_PerfOS_Processor";

#[tokio::test]
async fn cpu_load_between_two_recorded_samples() {
    let f = fakes(FakeWinrm::default().on_fixture(CPU, &rec("cpu-raw-1.xml")));
    let first = run("win_cpu", json!({"per_core": true}), &f, 0, None).await;
    assert!(is_unknown(&first, "cpu_pct"));
    assert!(is_unknown(&first, "core_max_pct"));
    assert!(message(&first).contains("first reading of 2 processor(s)"));

    let second_objects =
        probeward_sensors::proto::winrm::parse_recording(&rec("cpu-raw-2.xml")).unwrap();
    f.winrm.set(CPU, second_objects);
    let second = run(
        "win_cpu",
        json!({"per_core": true}),
        &f,
        3,
        first.state.clone(),
    )
    .await;
    let busy = |i0: f64, i1: f64| {
        100.0
            * (1.0 - (i1 - i0) / (134_403_063_293_512_564_u64 - 134_403_063_261_917_965_u64) as f64)
    };
    let total = busy(71_911_562_500.0, 71_941_484_375.0);
    let core0 = busy(70_789_375_000.0, 70_818_750_000.0);
    let core1 = busy(73_033_750_000.0, 73_064_218_750.0);
    assert!(
        (value(&second, "cpu_pct") - total).abs() < 1e-6,
        "{} {total}",
        message(&second)
    );
    assert!((value(&second, "core_max_pct") - core0.max(core1)).abs() < 1e-6);
    assert!((value(&second, "core_min_pct") - core0.min(core1)).abs() < 1e-6);
    assert_channels_declared("win_cpu", &second);

    // Without per_core only the total is reported.
    let plain = run("win_cpu", json!({}), &f, 6, first.state.clone()).await;
    assert_eq!(channels(&plain).len(), 1);
}

#[tokio::test]
async fn cpu_counters_going_backwards_give_an_unknown_load_not_a_wrong_one() {
    let f = fakes(FakeWinrm::default().on_fixture(CPU, &rec("cpu-raw-2.xml")));
    let later = run("win_cpu", json!({}), &f, 0, None).await;
    f.winrm.set(
        CPU,
        probeward_sensors::proto::winrm::parse_recording(&rec("cpu-raw-1.xml")).unwrap(),
    );
    let out = run("win_cpu", json!({}), &f, 3, later.state).await;
    assert!(is_unknown(&out, "cpu_pct"));
    let f = fakes(FakeWinrm::default().on(CPU, vec![wmi("XmlFragment", &[("Name", "0")])]));
    let out = run("win_cpu", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

#[tokio::test]
async fn disk_space_of_the_recorded_system_volume() {
    let f = fakes(FakeWinrm::default().on_fixture("Win32_LogicalDisk", &rec("disk-c.xml")));
    let out = run("win_disk", json!({"volume": "c:"}), &f, 0, None).await;
    assert_eq!(value(&out, "total_bytes"), 136_298_098_688.0);
    assert_eq!(value(&out, "free_bytes"), 55_952_916_480.0);
    let used = (136_298_098_688.0 - 55_952_916_480.0) / 136_298_098_688.0 * 100.0;
    assert!((value(&out, "used_pct") - used).abs() < 1e-9);
    assert!(message(&out).starts_with("C: (NTFS)"));
    assert_channels_declared("win_disk", &out);
    // The drive letter is normalised before it goes into the query.
    assert!(f.winrm.queries()[0].contains("DeviceID='C:'"));
}

#[tokio::test]
async fn a_volume_that_is_gone_is_a_configuration_failure() {
    let f = fakes(FakeWinrm::default().on("Win32_LogicalDisk", vec![]));
    let out = run("win_disk", json!({"volume": "E:"}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("E: does not exist"), "{msg}");
}

#[tokio::test]
async fn service_running_and_stopped() {
    let f = fakes(FakeWinrm::default().on_fixture("Win32_Service", &rec("service-winrm.xml")));
    let out = run("win_service", json!({"name": "WinRM"}), &f, 0, None).await;
    assert_eq!(value(&out, "state"), 4.0);
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("Windows Remote Management (WS-Management) (WinRM) is running"));
    assert_channels_declared("win_service", &out);

    f.winrm.set(
        "Win32_Service",
        vec![wmi(
            "XmlFragment",
            &[
                ("Name", "Spooler"),
                ("DisplayName", "Print Spooler"),
                ("State", "Stopped"),
                ("StartMode", "Auto"),
            ],
        )],
    );
    let out = run("win_service", json!({"name": "Spooler"}), &f, 0, None).await;
    assert_eq!(value(&out, "state"), 1.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    f.winrm.set(
        "Win32_Service",
        vec![wmi(
            "XmlFragment",
            &[("Name", "X"), ("State", "Start Pending")],
        )],
    );
    let out = run("win_service", json!({"name": "X"}), &f, 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
}

#[tokio::test]
async fn a_service_name_that_does_not_exist_and_quotes_in_names() {
    let f = fakes(FakeWinrm::default().on_fixture("Win32_Service", &rec("service-missing.xml")));
    let out = run(
        "win_service",
        json!({"name": "NoSuchServiceHere"}),
        &f,
        0,
        None,
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("no service named NoSuchServiceHere"), "{msg}");
    run("win_service", json!({"name": "it's"}), &f, 0, None).await;
    assert!(f.winrm.queries()[1].ends_with(r"WHERE Name='it\'s'"));
}

const AUTO_SERVICES: &str = "FROM Win32_Service WHERE StartMode='Auto'";

#[tokio::test]
async fn automatic_services_from_a_recorded_desktop() {
    let f = fakes(FakeWinrm::default().on_fixture(AUTO_SERVICES, &rec("services-auto.xml")));
    let out = run("win_services", json!({}), &f, 0, None).await;
    assert_channels_declared("win_services", &out);
    // 71 automatic services, seven stopped: four start delayed, and of the other three two
    // are on the default exclusion list (AppXSvc, gpsvc) and one is a stopped third-party
    // agent that is worth knowing about.
    assert_eq!(value(&out, "running"), 64.0);
    assert_eq!(value(&out, "not_running"), 1.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(
        message(&out),
        "1 automatic service(s) not running: Example Backup Agent (ExampleBackupAgent, \
         stopped); 64 running; 6 left out by the exclusions"
    );
    // One query per poll, and it asks for the delayed-start flag.
    let q = f.winrm.queries();
    assert_eq!(q.len(), 1);
    assert!(q[0].contains("DelayedAutoStart"), "{}", q[0]);

    // A threshold of one tolerates it.
    let out = run("win_services", json!({"max_not_running": 1}), &f, 0, None).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "not_running"), 1.0);

    // Counting delayed services and an empty exclusion list shows all seven; wildcards
    // match whole names without regard to case.
    let out = run(
        "win_services",
        json!({"include_delayed": true, "exclude": []}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "not_running"), 7.0);
    assert!(!message(&out).contains("left out"), "{}", message(&out));
    let out = run(
        "win_services",
        json!({"include_delayed": true, "exclude": ["example*", "APPXSVC", "gp*", "sppsvc"]}),
        &f,
        0,
        None,
    )
    .await;
    assert_eq!(value(&out, "not_running"), 3.0);
    assert!(
        message(&out).starts_with(
            "3 automatic service(s) not running: Brave Update Service (brave) (brave, stopped), \
             Microsoft Edge Update Service (edgeupdate) (edgeupdate, stopped), Downloaded Maps \
             Manager (MapsBroker, stopped)"
        ),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn automatic_services_name_at_most_ten_and_skip_per_user_instances() {
    let mut objects: Vec<_> = (0..14)
        .map(|i| {
            wmi(
                "XmlFragment",
                &[
                    ("Name", format!("Svc{i:02}").as_str()),
                    ("State", "Stopped"),
                    ("DelayedAutoStart", "false"),
                ],
            )
        })
        .collect();
    objects.push(wmi(
        "XmlFragment",
        &[("Name", "CDPUserSvc_4f2a1"), ("State", "Stopped")],
    ));
    objects.push(wmi(
        "XmlFragment",
        &[("Name", "Running1"), ("State", "Running")],
    ));
    let f = fakes(FakeWinrm::default().on(AUTO_SERVICES, objects));
    let out = run("win_services", json!({"exclude": []}), &f, 0, None).await;
    assert_eq!(value(&out, "not_running"), 14.0);
    assert_eq!(value(&out, "running"), 1.0);
    let m = message(&out);
    assert!(m.contains("Svc09 (stopped) and 4 more; 1 running"), "{m}");
    assert!(!m.contains("Svc10"), "{m}");
    assert!(m.ends_with("1 left out by the exclusions"), "{m}");

    // None stopped.
    f.winrm.set(
        AUTO_SERVICES,
        vec![wmi("XmlFragment", &[("Name", "A"), ("State", "Running")])],
    );
    let out = run("win_services", json!({}), &f, 0, None).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(
        message(&out),
        "all 1 counted automatic services are running"
    );
}

#[tokio::test]
async fn automatic_services_on_a_windows_without_the_delayed_start_property() {
    let f = fakes(
        FakeWinrm::default()
            .on_error(
                "DelayedAutoStart",
                ProtoError::config("the WQL query was rejected: Invalid query"),
            )
            .on(
                AUTO_SERVICES,
                vec![wmi(
                    "XmlFragment",
                    &[("Name", "MapsBroker"), ("State", "Stopped")],
                )],
            ),
    );
    let out = run("win_services", json!({"exclude": []}), &f, 0, None).await;
    assert_eq!(value(&out, "not_running"), 1.0);
    assert!(
        message(&out).ends_with("does not say which services start delayed, so they are counted"),
        "{}",
        message(&out)
    );
    assert_eq!(f.winrm.queries().len(), 2);

    // Any other failure is reported as it is, without a second query.
    let f = fakes(FakeWinrm::default());
    f.winrm
        .fail_with(Some(ProtoError::auth("rejected the Windows credential")));
    let out = run("win_services", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
    assert_eq!(f.winrm.queries().len(), 0);
}

#[tokio::test]
async fn automatic_services_parameters_are_checked() {
    let registry = probeward_sensors::Registry::new();
    for bad in [
        json!({"exclude": [""]}),
        json!({"exclude": ["a\u{7}b"]}),
        json!({"max_not_running": -1}),
        json!({"port": 0}),
        json!({"name": "WinRM"}),
    ] {
        assert!(registry.validate("win_services", &bad).is_err(), "{bad}");
    }
    registry
        .validate("win_services", &json!({}))
        .expect("the defaults are valid");
}

#[tokio::test]
async fn uptime_is_measured_on_the_target_clock_and_a_reboot_is_noticed() {
    let f = fakes(FakeWinrm::default().on_fixture(MEMORY, &rec("os-uptime.xml")));
    // Our clock is a year off; it must not matter.
    let out = run("win_uptime", json!({}), &f, 0, None).await;
    // 01:19:23.5 to 03:25:11.428, both +01:00.
    assert_eq!(value(&out, "uptime_s"), 7547.0);
    let boot = chrono::DateTime::parse_from_rfc3339("2026-11-28T00:19:23.5Z").unwrap();
    assert_eq!(value(&out, "last_boot"), boot.timestamp() as f64);
    assert_eq!(value(&out, "restarted"), 0.0);
    assert_channels_declared("win_uptime", &out);

    let again = run("win_uptime", json!({}), &f, 300, out.state.clone()).await;
    assert_eq!(value(&again, "restarted"), 0.0);
    f.winrm.set(
        MEMORY,
        vec![wmi(
            "XmlFragment",
            &[
                ("LastBootUpTime", "2026-11-28T05:00:00Z"),
                ("LocalDateTime", "2026-11-28T05:10:00Z"),
            ],
        )],
    );
    let rebooted = run("win_uptime", json!({}), &f, 600, again.state).await;
    assert_eq!(value(&rebooted, "restarted"), 1.0);
    assert_eq!(value(&rebooted, "uptime_s"), 600.0);
    assert!(message(&rebooted).starts_with("restarted at 2026-11-28 05:00:00 UTC"));
}

#[tokio::test]
async fn uptime_without_a_readable_boot_time_fails() {
    let f = fakes(FakeWinrm::default().on(
        MEMORY,
        vec![wmi("XmlFragment", &[("LastBootUpTime", "not a date")])],
    ));
    let out = run("win_uptime", json!({}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::Protocol);
}

const NEWEST: &str = "SELECT RecordNumber FROM Win32_NTLogEvent";
const MATCHING: &str = "SELECT RecordNumber,EventCode";

fn event(record: u64, code: u32, source: &str) -> probeward_sensors::proto::winrm::WmiObject {
    wmi(
        "XmlFragment",
        &[
            ("RecordNumber", &record.to_string()),
            ("EventCode", &code.to_string()),
            ("EventType", "1"),
            ("SourceName", source),
        ],
    )
}

#[tokio::test]
async fn event_log_counts_only_what_arrived_since_the_last_poll() {
    let recorded =
        probeward_sensors::proto::winrm::parse_recording(&rec("events-system-recent.xml")).unwrap();
    assert!(recorded.len() > 30);
    let f = fakes(
        FakeWinrm::default()
            .on(NEWEST, recorded.clone())
            .on(MATCHING, recorded),
    );
    let params = json!({"log": "System", "levels": ["error", "warning"]});
    // The first poll only records the position, however much history the log holds.
    let first = run("win_eventlog", params.clone(), &f, 0, None).await;
    assert!(is_unknown(&first, "events"));
    assert_eq!(
        first.state,
        Some(json!({"log": "system", "position": 6897}))
    );
    assert_eq!(f.winrm.queries().len(), 1);
    assert_channels_declared("win_eventlog", &first);

    f.winrm
        .set(NEWEST, vec![event(6901, 7031, "Service Control Manager")]);
    f.winrm.set(
        MATCHING,
        vec![
            event(6901, 7031, "Service Control Manager"),
            event(6899, 153, "disk"),
        ],
    );
    let second = run("win_eventlog", params.clone(), &f, 300, first.state).await;
    assert_eq!(value(&second, "events"), 2.0);
    assert!(message(&second).contains("latest: id 7031 from Service Control Manager"));
    assert_eq!(
        second.state,
        Some(json!({"log": "system", "position": 6901}))
    );
    let q = f.winrm.queries();
    assert!(
        q[2].contains("Logfile='System' AND RecordNumber > 6897"),
        "{}",
        q[2]
    );
    assert!(
        q[2].contains("AND (EventType=1 OR EventType=2)"),
        "{}",
        q[2]
    );

    // Nothing new: zero, and the position stays.
    f.winrm.set(MATCHING, vec![]);
    let third = run("win_eventlog", params, &f, 600, second.state).await;
    assert_eq!(value(&third, "events"), 0.0);
    assert_eq!(
        third.state,
        Some(json!({"log": "system", "position": 6901}))
    );
}

#[tokio::test]
async fn event_log_filters_cleared_logs_and_changed_parameters() {
    let f = fakes(
        FakeWinrm::default()
            .on(NEWEST, vec![event(12, 1, "x")])
            .on(MATCHING, vec![]),
    );
    let params =
        json!({"log": "Application", "levels": [], "source": "MSSQLSERVER", "event_id": 17053});
    let prev = Some(json!({"log": "application", "position": 5000}));
    let out = run("win_eventlog", params.clone(), &f, 0, prev).await;
    assert!(is_unknown(&out, "events"));
    assert!(message(&out).contains("was cleared"), "{}", message(&out));
    assert_eq!(
        out.state,
        Some(json!({"log": "application", "position": 12}))
    );

    run("win_eventlog", params, &f, 300, out.state).await;
    let q = f.winrm.queries().last().cloned().unwrap();
    assert!(!q.contains("EventType="), "{q}");
    assert!(
        q.contains("AND SourceName='MSSQLSERVER' AND EventCode=17053"),
        "{q}"
    );

    // State for another log is not reused.
    let prev = Some(json!({"log": "system", "position": 5}));
    let out = run("win_eventlog", json!({"log": "Application"}), &f, 0, prev).await;
    assert!(message(&out).starts_with("starting position recorded at record 12"));

    let f = fakes(FakeWinrm::default().on_error(
        NEWEST,
        ProtoError::auth("access denied: reading the Security log"),
    ));
    let out = run("win_eventlog", json!({"log": "Security"}), &f, 0, None).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
}

#[tokio::test]
async fn update_age_from_the_recorded_hotfix_list() {
    let f =
        fakes(FakeWinrm::default().on_fixture("Win32_QuickFixEngineering", &rec("hotfixes.xml")));
    // at(0) is 2027-01-15; the newest recorded update went in on 2026-11-28.
    let out = run("win_update_age", json!({}), &f, 0, None).await;
    assert_eq!(value(&out, "days_since_update"), 48.0);
    assert_eq!(value(&out, "installed_updates"), 6.0);
    let msg = message(&out);
    assert!(msg.contains("on 2026-11-28"), "{msg}");
    assert!(msg.contains("cannot be seen through WQL"), "{msg}");
    assert_channels_declared("win_update_age", &out);

    f.winrm.set(
        "Win32_QuickFixEngineering",
        vec![wmi(
            "XmlFragment",
            &[("HotFixID", "KB1"), ("InstalledOn", "")],
        )],
    );
    let out = run("win_update_age", json!({}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("readable installation date"), "{msg}");
}

#[tokio::test]
async fn a_class_the_target_does_not_have_is_a_configuration_failure() {
    let f = fakes(
        FakeWinrm::default().on_error(
            "Win32_QuickFixEngineering",
            probeward_sensors::proto::winrm::parse_recording(&rec("fault-no-such-class.xml"))
                .unwrap_err(),
        ),
    );
    let out = run("win_update_age", json!({}), &f, 0, None).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("class does not exist"), "{msg}");
}

#[test]
fn array_values_read_as_their_first_element() {
    let mut o = wmi("X", &[]);
    o.props.insert(
        "IPAddress".into(),
        WmiValue::Array(vec!["a".into(), "b".into()]),
    );
    o.props.insert("Nothing".into(), WmiValue::Null);
    assert_eq!(o.text("IPAddress"), Some("a"));
    assert_eq!(o.text("Nothing"), None);
}
