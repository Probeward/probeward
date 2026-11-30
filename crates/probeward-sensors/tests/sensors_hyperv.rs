//! The Hyper-V sensors: the host, a virtual machine and the virtual disks.
//!
//! The recordings (`fixtures/winrm/hyperv-*.xml`) come from a real Windows Server 2022 Hyper-V
//! host running one small Linux guest, once with the guest running (`hyperv-*.xml`) and once
//! with it turned off (`hyperv-*-off.xml`), scrubbed of the host's and the guest's names. The
//! rate counters were read twice, a few seconds apart. Everything the recordings cannot show
//! (a failed health, a lost heartbeat, replication, a stopped service) is written by hand and
//! says so.

mod common;

use chrono::{DateTime, Utc};
use common::*;
use probeward_model::{FailureKind, Health, evaluate_limits};
use probeward_sensors::proto::winrm::{WmiObject, parse_recording};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeWinrm, Fakes, windows_ntlm, wmi};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn rec(name: &str) -> String {
    fixture(&format!("winrm/{name}"))
}

fn objects(name: &str) -> Vec<WmiObject> {
    parse_recording(&rec(name)).expect("recording")
}

const VMMS: &str = "name='vmms'";
const SYSTEMS: &str = "from msvm_computersystem";
const HEARTBEAT: &str = "msvm_heartbeatcomponent";
const MEMORY: &str = "from msvm_memory";
const COUNTERS: &str = "hypervdynamicmemoryvm";
const VP: &str = "hypervhypervisorvirtualprocessor";
const LP: &str = "hypervhypervisorlogicalprocessor";
const OS: &str = "freephysicalmemory";
const CLOCK: &str = "localdatetime";
const DISKS: &str = "msvm_storageallocationsettingdata";
const LOGICAL: &str = "msvm_logicaldisk";
const VOLUMES: &str = "win32_volume";
const FILE: &str = "app-guest.vhdx";

/// The host with its guest running, as recorded.
fn running() -> FakeWinrm {
    FakeWinrm::default()
        .on_fixture(VMMS, &rec("hyperv-vmms.xml"))
        .on_fixture(SYSTEMS, &rec("hyperv-systems.xml"))
        .on_fixture(HEARTBEAT, &rec("hyperv-heartbeat.xml"))
        .on_fixture(MEMORY, &rec("hyperv-memory.xml"))
        .on_fixture(COUNTERS, &rec("hyperv-memory-counters.xml"))
        .on_fixture(VP, &rec("hyperv-vp-1.xml"))
        .on_fixture(LP, &rec("hyperv-lp-1.xml"))
        .on_fixture(OS, &rec("hyperv-os.xml"))
        .on_fixture(CLOCK, &rec("hyperv-clock.xml"))
        .on_fixture(DISKS, &rec("hyperv-disks.xml"))
        .on_fixture(LOGICAL, &rec("hyperv-logical-disks.xml"))
        .on_fixture(VOLUMES, &rec("hyperv-volumes.xml"))
        .on_fixture(FILE, &rec("hyperv-datafile.xml"))
}

/// The same host with the guest turned off, as recorded.
fn off() -> FakeWinrm {
    let f = running();
    for (needle, file) in [
        (SYSTEMS, "hyperv-systems-off.xml"),
        (HEARTBEAT, "hyperv-heartbeat-off.xml"),
        (MEMORY, "hyperv-memory-off.xml"),
        (COUNTERS, "hyperv-memory-counters-off.xml"),
        (VP, "hyperv-vp-off-1.xml"),
        (LOGICAL, "hyperv-logical-disks-off.xml"),
    ] {
        f.set(needle, objects(file));
    }
    f
}

fn fakes(w: FakeWinrm) -> Fakes {
    let mut f = Fakes::new();
    f.winrm = Arc::new(w);
    f
}

async fn run_at(
    kind: &str,
    params: Value,
    f: &Fakes,
    now: DateTime<Utc>,
    prev: Option<Value>,
) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(windows_ntlm()), now), prev)
        .await
}

async fn run(kind: &str, params: Value, f: &Fakes, prev: Option<Value>) -> PollOutput {
    run_at(kind, params, f, at(0), prev).await
}

fn limit_health(kind: &str, key: &str, v: f64) -> Health {
    let t = Templates::load_embedded().expect("templates");
    evaluate_limits(v, &t.channel(kind, key).expect("channel").limits)
}

fn close(got: f64, want: f64) {
    assert!(
        (got - want).abs() <= want.abs() * 1e-9 + 1e-9,
        "got {got}, wanted {want}"
    );
}

const VM: &str = "6A1C0E55-3B2D-4F7A-9C11-2D8E5B7A4F90";

fn machine(state: &str, health: &str, extra: &[(&str, &str)]) -> WmiObject {
    let mut props = vec![
        ("Name", VM),
        ("ElementName", "app-guest"),
        ("Caption", "Virtual Machine"),
        ("EnabledState", state),
        ("HealthState", health),
        ("OnTimeInMilliseconds", "60000"),
        ("ReplicationState", "0"),
        ("ReplicationHealth", "0"),
    ];
    props.extend_from_slice(extra);
    wmi("Msvm_ComputerSystem", &props)
}

fn host(health: &str) -> WmiObject {
    wmi(
        "Msvm_ComputerSystem",
        &[
            ("Name", "HV-HOST"),
            ("ElementName", "HV-HOST"),
            ("Caption", "Hosting Computer System"),
            ("EnabledState", "2"),
            ("HealthState", health),
        ],
    )
}

fn beat(status: &str) -> WmiObject {
    wmi(
        "Msvm_HeartbeatComponent",
        &[("SystemName", VM), ("OperationalStatus", status)],
    )
}

fn service(state: &str) -> WmiObject {
    wmi("Win32_Service", &[("Name", "vmms"), ("State", state)])
}

// The host --------------------------------------------------------------------------------------

#[tokio::test]
async fn the_host_reports_machines_memory_and_a_load_from_recorded_answers() {
    let f = fakes(running());
    let first = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(value(&first, "vmms_state"), 4.0);
    assert_eq!(value(&first, "health"), 5.0);
    assert_eq!(value(&first, "vms"), 1.0);
    assert_eq!(value(&first, "vms_running"), 1.0);
    assert_eq!(value(&first, "vms_unhealthy"), 0.0);
    // The guest holds 512 MB; the host's own NUMA node is not a machine.
    close(value(&first, "vm_memory_mb"), 512.0);
    let used = value(&first, "mem_used_pct");
    assert!(used > 0.0 && used < 100.0, "{used}");
    assert!(value(&first, "mem_free_mb") > 0.0);
    assert!(is_unknown(&first, "cpu_pct"));
    assert!(
        message(&first).contains("1 of 1 virtual machines running"),
        "{}",
        message(&first)
    );
    assert_channels_declared("win_hyperv_host", &first);

    f.winrm.set(LP, objects("hyperv-lp-2.xml"));
    let second = run("win_hyperv_host", json!({}), &f, first.state.clone()).await;
    let cpu = value(&second, "cpu_pct");
    assert!((0.0..=100.0).contains(&cpu), "{cpu}");
    assert!(
        message(&second).contains("hypervisor"),
        "{}",
        message(&second)
    );
    assert_eq!(verdict(&second), None);
    assert_channels_declared("win_hyperv_host", &second);
}

#[tokio::test]
async fn a_host_whose_machines_are_all_off_holds_no_machine_memory() {
    let f = fakes(off());
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(value(&out, "vms_running"), 0.0);
    assert!(value(&out, "vm_memory_mb").is_sign_positive());
    assert_eq!(value(&out, "vm_memory_mb"), 0.0);
}

#[tokio::test]
async fn the_host_rates_a_failed_health_and_an_unhealthy_machine() {
    // Written by hand: the recorded host and guest are healthy.
    let f = fakes(running());
    f.winrm
        .set(SYSTEMS, vec![host("25"), machine("2", "5", &[])]);
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("critical failure"),
        "{}",
        message(&out)
    );

    f.winrm
        .set(SYSTEMS, vec![host("5"), machine("2", "20", &[])]);
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert_eq!(value(&out, "vms_unhealthy"), 1.0);
    assert!(message(&out).contains("app-guest"), "{}", message(&out));
    assert_eq!(
        limit_health("win_hyperv_host", "vms_unhealthy", 1.0),
        Health::Warning
    );
}

#[tokio::test]
async fn the_host_with_a_stopped_management_service_reports_only_that() {
    let f = fakes(running());
    f.winrm.set(VMMS, vec![service("Stopped")]);
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(value(&out, "vmms_state"), 1.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "vms"));
    assert!(message(&out).contains("management service is stopped"));
    assert_channels_declared("win_hyperv_host", &out);

    f.winrm.set(VMMS, vec![service("Start Pending")]);
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Warning));

    f.winrm.set(VMMS, vec![]);
    let (kind, text) = failure(&run("win_hyperv_host", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("role is not installed"), "{text}");
}

#[tokio::test]
async fn the_host_survives_counters_that_are_not_listed() {
    // WMI lists no instances of a counter class until it has resynchronised its counters.
    let f = fakes(running());
    f.winrm.set(LP, vec![]);
    let out = run("win_hyperv_host", json!({}), &f, None).await;
    assert!(is_unknown(&out, "cpu_pct"));
    assert_eq!(value(&out, "vms"), 1.0);
    assert!(message(&out).contains("not available"), "{}", message(&out));
}

#[tokio::test]
async fn the_host_keeps_its_state_when_the_target_does_not_answer() {
    let f = fakes(running());
    let first = run("win_hyperv_host", json!({}), &f, None).await;
    f.winrm.fail_with(Some(ProtoError::auth(
        "192.0.2.10:5985 rejected the Windows credential for monitor (NTLM)",
    )));
    let out = run("win_hyperv_host", json!({}), &f, first.state.clone()).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
    assert_eq!(out.state, first.state);
}

// A virtual machine -----------------------------------------------------------------------------

#[tokio::test]
async fn a_running_machine_reports_state_uptime_memory_and_heartbeat() {
    let f = fakes(running());
    let first = run("win_hyperv_vm", json!({"vm": "App-Guest"}), &f, None).await;
    assert_eq!(value(&first, "state"), 2.0);
    assert_eq!(value(&first, "health"), 5.0);
    close(value(&first, "uptime_s"), 683.609);
    close(value(&first, "mem_assigned_mb"), 512.0);
    // The guest has 327 of 512 MB free.
    close(
        value(&first, "mem_used_pct"),
        (512.0 - 327.0) / 512.0 * 100.0,
    );
    assert_eq!(value(&first, "mem_pressure_pct"), 30.0);
    assert_eq!(value(&first, "heartbeat"), 1.0);
    // Replication is not set up on the recorded machine.
    assert_eq!(value(&first, "replication_health"), 0.0);
    assert!(is_unknown(&first, "replication_age_s"));
    assert!(is_unknown(&first, "cpu_pct"));
    assert_eq!(verdict(&first), None);
    assert!(
        message(&first).contains("app-guest is running"),
        "{}",
        message(&first)
    );
    assert_channels_declared("win_hyperv_vm", &first);

    f.winrm.set(VP, objects("hyperv-vp-2.xml"));
    let second = run(
        "win_hyperv_vm",
        json!({"vm": "app-guest"}),
        &f,
        first.state.clone(),
    )
    .await;
    let cpu = value(&second, "cpu_pct");
    assert!((0.0..=100.0).contains(&cpu), "{cpu}");
    assert!(message(&second).contains("CPU"), "{}", message(&second));
    assert_eq!(verdict(&second), None);
}

#[tokio::test]
async fn a_machine_is_found_by_its_identifier() {
    let f = fakes(running());
    let out = run("win_hyperv_vm", json!({"vm": VM.to_lowercase()}), &f, None).await;
    assert_eq!(value(&out, "state"), 2.0);
}

#[tokio::test]
async fn a_stopped_machine_is_down_unless_it_is_expected_off() {
    let f = fakes(off());
    let out = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&out, "state"), 3.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    // No reading is made up for a machine that has none.
    for key in [
        "uptime_s",
        "cpu_pct",
        "mem_assigned_mb",
        "heartbeat",
        "mem_used_pct",
    ] {
        assert!(is_unknown(&out, key), "{key}");
    }
    assert!(
        message(&out).contains("app-guest is off"),
        "{}",
        message(&out)
    );
    assert_channels_declared("win_hyperv_vm", &out);

    let parked = run(
        "win_hyperv_vm",
        json!({"vm": "app-guest", "expect_running": false}),
        &f,
        None,
    )
    .await;
    assert_eq!(verdict(&parked), None);
    assert_eq!(value(&parked, "state"), 3.0);
}

#[tokio::test]
async fn an_unknown_machine_names_the_ones_that_exist() {
    let f = fakes(running());
    let (kind, text) = failure(&run("win_hyperv_vm", json!({"vm": "nope"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(
        text.contains("nope") && text.contains("app-guest"),
        "{text}"
    );
    // The host's own row is not a machine.
    let (kind, _) = failure(&run("win_hyperv_vm", json!({"vm": "HV-HOST"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
}

#[tokio::test]
async fn heartbeat_and_health_rate_a_running_machine() {
    // Written by hand: the recorded guest answers its heartbeat and is healthy. The status
    // codes are those of `Msvm_HeartbeatComponent`: 2 OK, 12 no contact, 13 lost communication.
    let f = fakes(running());
    f.winrm.set(HEARTBEAT, vec![beat("12")]);
    let out = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&out, "heartbeat"), 2.0);
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(
        message(&out).contains("integration services"),
        "{}",
        message(&out)
    );

    f.winrm.set(HEARTBEAT, vec![beat("13")]);
    let out = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&out, "heartbeat"), 3.0);
    assert_eq!(verdict(&out), Some(Health::Down));

    // A guest without integration services never has a heartbeat; the switch keeps it quiet.
    f.winrm.set(HEARTBEAT, vec![beat("12")]);
    let quiet = run(
        "win_hyperv_vm",
        json!({"vm": "app-guest", "expect_heartbeat": false}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&quiet, "heartbeat"), 2.0);
    assert_eq!(verdict(&quiet), None);

    // A running machine with no heartbeat component at all reads as not available.
    f.winrm.set(HEARTBEAT, vec![]);
    let none = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&none, "heartbeat"), 0.0);
    assert_eq!(verdict(&none), None);

    f.winrm.set(HEARTBEAT, vec![beat("2")]);
    f.winrm
        .set(SYSTEMS, vec![host("5"), machine("2", "25", &[])]);
    let bad = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    assert!(
        message(&bad).contains("critical failure"),
        "{}",
        message(&bad)
    );
}

#[tokio::test]
async fn transitional_states_are_a_warning() {
    let f = fakes(running());
    for state in ["32770", "32774", "32768"] {
        f.winrm
            .set(SYSTEMS, vec![host("5"), machine(state, "5", &[])]);
        let out = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
        assert_eq!(verdict(&out), Some(Health::Warning), "{state}");
    }
    f.winrm
        .set(SYSTEMS, vec![host("5"), machine("32769", "5", &[])]);
    let saved = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(verdict(&saved), Some(Health::Down));
}

#[tokio::test]
async fn replication_health_and_age_are_read_when_replication_is_set_up() {
    // Written by hand: no replication was set up on the lab host. The clock of the target is
    // 2026-11-30 15:00:00 and the last replication 20 minutes before.
    let f = fakes(running());
    f.winrm.set(
        CLOCK,
        vec![wmi(
            "Win32_OperatingSystem",
            &[("LocalDateTime", "2026-11-30T15:00:00Z")],
        )],
    );
    let replicated = |health: &str| {
        vec![
            host("5"),
            machine(
                "2",
                "5",
                &[
                    ("ReplicationState", "1"),
                    ("ReplicationHealth", health),
                    ("LastReplicationTime", "2026-11-30T14:40:00Z"),
                ],
            ),
        ]
    };
    f.winrm.set(SYSTEMS, replicated("1"));
    let ok = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&ok, "replication_health"), 1.0);
    close(value(&ok, "replication_age_s"), 1200.0);
    assert_eq!(verdict(&ok), None);

    f.winrm.set(SYSTEMS, replicated("2"));
    let warn = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(verdict(&warn), Some(Health::Warning));
    f.winrm.set(SYSTEMS, replicated("3"));
    let crit = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(verdict(&crit), Some(Health::Down));
    assert!(message(&crit).contains("replication"), "{}", message(&crit));
    assert_eq!(
        limit_health("win_hyperv_vm", "replication_age_s", 2.0 * 86_400.0),
        Health::Down
    );
}

#[tokio::test]
async fn a_machine_sensor_needs_the_management_service() {
    let f = fakes(running());
    f.winrm.set(VMMS, vec![service("Stopped")]);
    let out = run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "state"));
    assert_channels_declared("win_hyperv_vm", &out);
    f.winrm.set(VMMS, vec![]);
    let (kind, _) = failure(&run("win_hyperv_vm", json!({"vm": "app-guest"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
}

// The virtual disks -----------------------------------------------------------------------------

#[tokio::test]
async fn disks_report_file_size_maximum_and_the_room_on_the_volume() {
    let f = fakes(running());
    let out = run("win_hyperv_storage", json!({}), &f, None).await;
    assert_eq!(value(&out, "disks"), 1.0);
    assert_eq!(value(&out, "disks_missing"), 0.0);
    // A 4 MiB file for a disk that may grow to 2 GiB.
    assert_eq!(value(&out, "file_size_bytes"), 4_194_304.0);
    assert_eq!(value(&out, "max_size_bytes"), 2_147_483_648.0);
    close(
        value(&out, "fill_pct"),
        4_194_304.0 / 2_147_483_648.0 * 100.0,
    );
    close(
        value(&out, "volume_free_pct"),
        72_788_148_224.0 / 85_897_244_672.0 * 100.0,
    );
    assert_eq!(value(&out, "volume_free_bytes"), 72_788_148_224.0);
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("1 virtual disk"),
        "{}",
        message(&out)
    );
    assert!(message(&out).contains("app-guest"), "{}", message(&out));
    assert_channels_declared("win_hyperv_storage", &out);
}

#[tokio::test]
async fn a_stopped_machines_disk_has_a_file_but_no_known_maximum() {
    let f = fakes(off());
    let out = run("win_hyperv_storage", json!({"vm": "app-guest"}), &f, None).await;
    assert_eq!(value(&out, "disks"), 1.0);
    assert_eq!(value(&out, "file_size_bytes"), 4_194_304.0);
    assert!(is_unknown(&out, "max_size_bytes"));
    assert!(is_unknown(&out, "fill_pct"));
    assert!(value(&out, "volume_free_pct") > 0.0);
}

#[tokio::test]
async fn a_missing_disk_file_is_counted_and_the_template_makes_it_an_error() {
    let f = fakes(running());
    f.winrm.set(FILE, objects("hyperv-datafile-none.xml"));
    let out = run("win_hyperv_storage", json!({}), &f, None).await;
    assert_eq!(value(&out, "disks_missing"), 1.0);
    assert!(is_unknown(&out, "file_size_bytes"));
    assert!(message(&out).contains("no file for"), "{}", message(&out));
    assert_eq!(
        limit_health("win_hyperv_storage", "disks_missing", 1.0),
        Health::Down
    );
    assert_eq!(
        limit_health("win_hyperv_storage", "volume_free_pct", 4.0),
        Health::Down
    );
    assert_eq!(
        limit_health("win_hyperv_storage", "volume_free_pct", 10.0),
        Health::Warning
    );
}

#[tokio::test]
async fn disks_on_a_share_get_no_file_query_and_are_not_missing() {
    // Written by hand: a disk on a file share, which `CIM_DataFile` cannot see.
    let f = fakes(running());
    let mut share = objects("hyperv-disks.xml");
    for o in &mut share {
        if let Some(v) = o.props.get_mut("HostResource") {
            *v = probeward_sensors::proto::winrm::WmiValue::Text(
                "\\\\files\\vms\\app-guest.vhdx".into(),
            );
        }
    }
    f.winrm.set(DISKS, share);
    let out = run("win_hyperv_storage", json!({}), &f, None).await;
    assert_eq!(value(&out, "disks"), 1.0);
    assert_eq!(value(&out, "disks_missing"), 0.0);
    assert!(is_unknown(&out, "file_size_bytes"));
    assert!(is_unknown(&out, "volume_free_pct"));
    assert!(
        !f.winrm.queries().iter().any(|q| q.contains("CIM_DataFile")),
        "{:?}",
        f.winrm.queries()
    );
}

#[tokio::test]
async fn disks_can_be_limited_to_one_machine_that_must_exist() {
    let f = fakes(running());
    let (kind, text) = failure(&run("win_hyperv_storage", json!({"vm": "nope"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("app-guest"), "{text}");
    let out = run("win_hyperv_storage", json!({"vm": "APP-GUEST"}), &f, None).await;
    assert_eq!(value(&out, "disks"), 1.0);
}

#[tokio::test]
async fn disk_file_names_in_queries_are_escaped() {
    let f = fakes(running());
    let _ = run("win_hyperv_storage", json!({}), &f, None).await;
    let q = f
        .winrm
        .queries()
        .into_iter()
        .find(|q| q.contains("CIM_DataFile"))
        .expect("a file query");
    assert!(q.contains("C:\\\\VMs\\\\Disks\\\\app-guest.vhdx"), "{q}");
}

#[tokio::test]
async fn the_storage_sensor_needs_the_management_service() {
    let f = fakes(running());
    f.winrm.set(VMMS, vec![service("Stopped")]);
    let out = run("win_hyperv_storage", json!({}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "disks"));
    assert_channels_declared("win_hyperv_storage", &out);
}
