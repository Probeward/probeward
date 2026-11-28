//! The conversion against a hand-written checkout of invented systems, and the converted
//! template at work against a hand-written recording of the invented device.

use chrono::{TimeZone, Utc};
use probeward_librenms::import::Action;
use probeward_librenms::{Checkout, ImportOptions, Status, apply, convert_all, plan};
use probeward_model::{Credential, CredentialId, Health, Limits, PollOutcome, Timestamp};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryRequest, ProposedSensor, enrich, fingerprint, propose,
};
use probeward_sensors::proto::snmp::SnmpValue;
use probeward_sensors::templates::{CompareOp, Condition, Templates};
use probeward_sensors::testing::{
    CountingSnmp, FakeIcmp, FakeSnmp, Fakes, parse_snmprec, snmp_v2c,
};
use probeward_sensors::{PollOutput, Registry};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn checkout() -> Checkout {
    Checkout::open(&fixtures().join("checkout")).expect("checkout")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read dir") {
        let e = e.expect("entry");
        let p = e.path();
        let target = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &target);
        } else {
            std::fs::copy(&p, &target).expect("copy");
        }
    }
}

fn t0() -> Timestamp {
    Utc.timestamp_opt(1_800_000_000, 0)
        .single()
        .expect("valid timestamp")
}

fn device() -> FakeSnmp {
    let text = std::fs::read_to_string(fixtures().join("example-env.snmprec")).expect("fixture");
    FakeSnmp::new(parse_snmprec(&text))
}

fn request() -> DiscoveryRequest {
    let mut r = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    r.check_timeout = Duration::from_millis(500);
    r.banner_wait = Duration::from_millis(20);
    r.tcp_ports = Vec::new();
    r.snmp_credentials = vec![DiscoveryCredential {
        id: "00000000-0000-0000-0000-000000000001"
            .parse::<CredentialId>()
            .expect("uuid"),
        credential: Credential::SnmpV2c {
            community: "test-community".into(),
        },
    }];
    r
}

/// Import the fixture checkout into a fresh directory and load it as the server does.
fn imported() -> (tempfile::TempDir, Templates) {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = dir.path().join("librenms");
    let p = plan(
        &checkout(),
        &ImportOptions {
            out_dir: out,
            only: Vec::new(),
        },
    )
    .expect("plan");
    apply(&p).expect("apply");
    let (t, problems) = Templates::load_embedded()
        .expect("shipped")
        .with_site_dir(dir.path());
    assert!(problems.is_empty(), "{problems:?}");
    (dir, t)
}

async fn discover(
    snmp: FakeSnmp,
    t: &Templates,
) -> (Vec<ProposedSensor>, Option<String>, Arc<CountingSnmp>) {
    let counting = Arc::new(CountingSnmp::new(Arc::new(snmp)));
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1))])]));
    let mut c = f.clients();
    c.snmp = counting.clone();
    let req = request();
    let mut fp = fingerprint(&c, &req).await;
    counting.reset();
    enrich(&c, &req, t, &mut fp).await;
    let p = propose(t, &Registry::new(), &fp);
    (p.sensors, p.template.map(|t| t.id), counting)
}

async fn poll(s: &ProposedSensor, snmp: FakeSnmp) -> PollOutput {
    let mut f = Fakes::new();
    f.snmp = Arc::new(snmp);
    let ctx = f.ctx(Some(snmp_v2c()), t0());
    Registry::new()
        .build(&s.kind, &s.params)
        .unwrap_or_else(|e| panic!("{e}"))
        .poll(&ctx, None)
        .await
}

fn reading(out: &PollOutput) -> (Option<f64>, Option<Health>) {
    match &out.outcome {
        PollOutcome::Ok {
            channels, verdict, ..
        } => (
            channels
                .iter()
                .find(|c| c.key.0 == "value")
                .and_then(|c| c.value),
            *verdict,
        ),
        PollOutcome::Failed { message, .. } => panic!("poll failed: {message}"),
    }
}

#[test]
fn each_system_gets_an_honest_status() {
    let (conversions, report) = convert_all(&checkout(), &[]);
    let status = |os: &str| {
        report
            .systems
            .iter()
            .find(|s| s.os == os)
            .map(|s| s.status)
            .unwrap_or_else(|| panic!("{os} missing"))
    };
    assert_eq!(status("simpleos"), Status::Full);
    // Converted, but LibreNMS has PHP that discovers more for it.
    assert_eq!(status("plainos"), Status::Partial);
    // Converted, with parts left out.
    assert_eq!(status("exampleos"), Status::Partial);
    // snmpwalk and look-ahead: no group converts, so no template at all.
    assert_eq!(status("otheros"), Status::None);
    assert!(
        conversions
            .iter()
            .any(|c| c.os == "otheros" && c.template.is_none())
    );
    assert_eq!(report.upstream_version.as_deref(), Some("0.0.1-example"));
    assert_eq!(
        (
            report.count(Status::Full),
            report.count(Status::Partial),
            report.count(Status::None)
        ),
        (1, 2, 1)
    );

    let plain = report
        .systems
        .iter()
        .find(|s| s.os == "plainos")
        .expect("plainos");
    assert_eq!(
        plain.php_discovery,
        ["includes/discovery/sensors/temperature/plainos.inc.php"]
    );
    let other = report
        .systems
        .iter()
        .find(|s| s.os == "otheros")
        .expect("otheros");
    let why: Vec<&str> = other
        .detection
        .iter()
        .filter_map(|i| i.skipped.as_deref())
        .collect();
    assert!(why[0].contains("snmpwalk"), "{why:?}");
    assert!(why[1].contains("look-ahead"), "{why:?}");

    // Every part of the example definition is accounted for, with the reason when skipped.
    let ex = report
        .systems
        .iter()
        .find(|s| s.os == "exampleos")
        .expect("exampleos");
    let skipped: Vec<(&str, &str)> = ex
        .sensors
        .iter()
        .filter_map(|i| i.skipped.as_deref().map(|w| (i.at.as_str(), w)))
        .collect();
    assert_eq!(skipped.len(), 3, "{skipped:?}");
    assert!(
        skipped
            .iter()
            .any(|(at, w)| *at == "mempools[1]" && w.contains("used, free and total"))
    );
    assert!(
        skipped
            .iter()
            .any(|(at, w)| *at == "sensors.airflow[0]" && w.contains("COUNTER"))
    );
    assert!(
        skipped
            .iter()
            .any(|(at, w)| *at == "sensors.humidity[0]" && w.contains("envMissing"))
    );
    assert_eq!(ex.sensors_converted(), 5);
    assert!(ex.not_imported.iter().any(|n| n.contains("inventory")));
    let text = report.text(true);
    assert!(
        text.contains("4 systems: 1 converted fully, 2 partly, 1 not at all"),
        "{text}"
    );
}

#[test]
fn detection_keeps_the_definitions_meaning() {
    let (conversions, _) = convert_all(&checkout(), &[]);
    let rules = |os: &str| {
        conversions
            .iter()
            .find(|c| c.os == os)
            .and_then(|c| c.template.as_ref())
            .map(|t| (t.rules.any.clone(), t.priority))
            .unwrap_or_else(|| panic!("{os}"))
    };
    let (example, prio) = rules("exampleos");
    assert_eq!(prio, probeward_librenms::convert::PRIORITY_SLOW);
    match &example[..] {
        [Condition::AllOf(all)] => {
            assert_eq!(
                all[0],
                Condition::SysObjectIdStartsWith(".1.3.6.1.4.1.32473.2".into())
            );
            match &all[1] {
                Condition::SnmpGet(g) => {
                    // The MIB name resolved through the definition's MIB directory.
                    assert_eq!(g.oid, "1.3.6.1.4.1.32473.2.2.0");
                    assert_eq!(g.op, CompareOp::Starts);
                    assert_eq!(g.value, ["ExampleOS"]);
                }
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
    let (plain, prio) = rules("plainos");
    assert_eq!(prio, probeward_librenms::convert::PRIORITY_FAST);
    // The next system in file name order ranks just below, as LibreNMS tries it later; the
    // order is the same when only that system is converted.
    assert_eq!(
        rules("simpleos").1,
        probeward_librenms::convert::PRIORITY_FAST - 1
    );
    let (alone, _) = convert_all(&checkout(), &["simpleos".into()]);
    assert_eq!(
        alone[0].template.as_ref().map(|t| t.priority),
        Some(probeward_librenms::convert::PRIORITY_FAST - 1)
    );
    assert_eq!(plain.len(), 2, "{plain:?}");
    assert_eq!(
        plain[0],
        Condition::AllOf(vec![
            Condition::AnyOf(vec![
                Condition::SysDescrContains("PlainOS".into()),
                Condition::SysDescrContains("Plain OS".into()),
            ]),
            Condition::Not(Box::new(Condition::SysObjectIdStartsWith(
                ".1.3.6.1.4.1.32473.2".into()
            ))),
        ])
    );
    match &plain[1] {
        Condition::SysDescrRegex(r) => {
            let re = regex::Regex::new(r).expect("compiles");
            assert!(re.is_match("PLAIN 7 server"));
            assert!(!re.is_match("plain x"));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_imported_template_discovers_and_polls_the_device() {
    let (_dir, t) = imported();
    let source = t
        .device_by_id("device.librenms.exampleos")
        .and_then(|d| d.source.clone())
        .expect("source");
    assert_eq!(source.origin, "librenms");
    assert_eq!(source.upstream_version.as_deref(), Some("0.0.1-example"));
    assert_eq!(source.licence.as_deref(), Some("GPL-3.0-or-later"));
    assert!(t.site_file("device.librenms.exampleos").is_some());

    let (sensors, template, counting) = discover(device(), &t).await;
    assert_eq!(template.as_deref(), Some("device.librenms.exampleos"));
    let seen = counting.requests();
    // One session: one GET for the detection object, then walks of the template's columns.
    assert_eq!(seen.sessions, 1);
    assert_eq!(seen.gets, 1);

    let custom: Vec<(&str, &str)> = sensors
        .iter()
        .filter(|s| s.kind == "snmp_custom_oid")
        .map(|s| (s.name.as_str(), s.params["oid"].as_str().unwrap_or("")))
        .collect();
    assert_eq!(
        custom,
        [
            ("CPU 1", "1.3.6.1.4.1.32473.2.5.1.2.1"),
            ("CPU 2", "1.3.6.1.4.1.32473.2.5.1.2.2"),
            ("Main Memory", "1.3.6.1.4.1.32473.2.6.0"),
            ("Inlet temperature", "1.3.6.1.4.1.32473.2.3.1.3.1"),
            ("Outlet temperature", "1.3.6.1.4.1.32473.2.3.1.3.2"),
            ("Ambient", "1.3.6.1.4.1.32473.2.4.0"),
            ("Inlet status", "1.3.6.1.4.1.32473.2.3.1.5.1"),
            ("Outlet status", "1.3.6.1.4.1.32473.2.3.1.5.2"),
            ("Spare status", "1.3.6.1.4.1.32473.2.3.1.5.3"),
        ],
        "the spare probe reads -1 and is skipped as the definition says"
    );
    let by_name = |n: &str| sensors.iter().find(|s| s.name == n).expect(n).clone();

    // Divisor from the class options; the high limit read from the row and scaled like the
    // value; the fixed warning limit as written.
    let inlet = by_name("Inlet temperature");
    assert_eq!(inlet.params["unit"], "°C");
    assert_eq!(
        inlet.channel_limits.get("value"),
        Some(&Limits {
            warn_max: Some(40.0),
            error_max: Some(45.0),
            ..Limits::default()
        })
    );
    assert_eq!(reading(&poll(&inlet, device()).await).0, Some(21.5));
    // The device's 30 is under the definition's 40: only the device's limit is kept.
    assert_eq!(
        by_name("Outlet temperature").channel_limits.get("value"),
        Some(&Limits {
            error_max: Some(30.0),
            ..Limits::default()
        })
    );
    // The entry's own divisor replaces the class option; the value is a number in text.
    assert_eq!(
        reading(&poll(&by_name("Ambient"), device()).await).0,
        Some(17.5)
    );
    // Processor precision 10.
    let cpu = by_name("CPU 1");
    assert_eq!(cpu.params["unit"], "%");
    assert_eq!(reading(&poll(&cpu, device()).await).0, Some(12.5));
    assert_eq!(
        cpu.channel_limits.get("value").and_then(|l| l.warn_max),
        Some(75.0)
    );
    let mem = by_name("Main Memory");
    assert_eq!(reading(&poll(&mem, device()).await).0, Some(42.0));
    assert_eq!(
        mem.channel_limits.get("value").and_then(|l| l.warn_max),
        Some(90.0)
    );
    // States: generic 1 is a warning, 2 is down, and a state given as its name is read.
    assert_eq!(
        reading(&poll(&by_name("Outlet status"), device()).await),
        (Some(2.0), Some(Health::Warning))
    );
    assert_eq!(
        reading(&poll(&by_name("Spare status"), device()).await),
        (Some(3.0), Some(Health::Down))
    );
    assert_eq!(
        reading(&poll(&by_name("Inlet status"), device()).await).1,
        Some(Health::Up)
    );
    // Identities are stable across runs.
    let (again, _, _) = discover(device(), &t).await;
    assert_eq!(again, sensors);
}

#[tokio::test]
async fn a_failed_detection_object_falls_back_to_a_shipped_template() {
    let (_dir, t) = imported();
    let snmp = device();
    snmp.set(
        "1.3.6.1.4.1.32473.2.2.0",
        SnmpValue::OctetString(b"OtherOS".to_vec()),
    );
    let (_, template, counting) = discover(snmp, &t).await;
    assert_eq!(template.as_deref(), Some("device.generic-snmp"));
    // The object was read once; nothing else was asked for.
    let seen = counting.requests();
    assert_eq!(seen.gets, 1);
    assert!(seen.walks.is_empty(), "{seen:?}");
}

#[test]
fn a_reimport_is_previewed_and_versioned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("checkout");
    copy_dir(&fixtures().join("checkout"), &src);
    let out = dir.path().join("templates/librenms");
    let opts = ImportOptions {
        out_dir: out.clone(),
        only: Vec::new(),
    };
    let first = plan(&Checkout::open(&src).expect("open"), &opts).expect("plan");
    assert_eq!(first.count(Action::New), 3);
    assert!(!out.exists(), "a plan writes nothing");
    apply(&first).expect("apply");
    assert!(out.join("import-report.json").is_file());
    let written = std::fs::read_to_string(out.join("exampleos.yaml")).expect("written");
    assert!(written.starts_with("# Generated on this machine"));
    assert!(written.contains("GPL-3.0-or-later"));

    let same = plan(&Checkout::open(&src).expect("open"), &opts).expect("plan");
    assert_eq!(same.count(Action::Unchanged), 3);

    // A newer definition: a different limit, and one system gone.
    let def = src.join("resources/definitions/os_discovery/exampleos.yaml");
    let text = std::fs::read_to_string(&def).expect("read");
    std::fs::write(&def, text.replace("warn_limit: 40", "warn_limit: 35")).expect("write");
    std::fs::remove_file(src.join("resources/definitions/os_detection/simpleos.yaml"))
        .expect("remove");
    let next = plan(&Checkout::open(&src).expect("open"), &opts).expect("plan");
    let changed = next
        .files
        .iter()
        .find(|f| f.os == "exampleos")
        .expect("exampleos");
    assert_eq!(changed.action, Action::Changed);
    assert!(
        changed
            .changes
            .iter()
            .any(|c| c.contains("sensor changed (limits)")),
        "{:?}",
        changed.changes
    );
    assert!(changed.yaml.contains("version: 2"));
    assert_eq!(next.stale, [out.join("simpleos.yaml")]);
    let preview = next.text();
    assert!(preview.contains("changed"), "{preview}");
    assert!(preview.contains("stale"), "{preview}");
    // Still the old file until the change is applied; a stale file is never removed.
    assert_eq!(
        std::fs::read_to_string(out.join("exampleos.yaml")).expect("read"),
        written
    );
    apply(&next).expect("apply");
    assert!(
        std::fs::read_to_string(out.join("exampleos.yaml"))
            .expect("read")
            .contains("warn_max: 35")
    );
    assert!(out.join("simpleos.yaml").is_file());
}

#[test]
fn only_the_named_systems_are_converted() {
    let (conversions, report) = convert_all(&checkout(), &["plainos".into(), "nosuch".into()]);
    assert_eq!(conversions.len(), 1);
    assert_eq!(
        report.unreadable,
        ["nosuch: no such system in the checkout"]
    );
}

#[test]
fn a_directory_that_is_not_a_checkout_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let e = Checkout::open(dir.path()).err().expect("refused");
    assert!(e.contains("not a LibreNMS checkout"), "{e}");
}
