//! Templates that read further objects at discovery: `snmp_get` conditions and `snmp_table`
//! expansions, against a hand-written recording of an invented device.

mod common;

use common::*;
use probeward_model::{Credential, CredentialId, Health, Limits};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryRequest, Fingerprint, enrich, fingerprint, propose,
};
use probeward_sensors::proto::snmp::Oid;
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{CountingSnmp, FakeIcmp, FakeSnmp, Fakes, parse_snmprec};
use probeward_sensors::{Clients, Registry};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const TEMPLATE: &str = r#"
id: device.example-env
version: 1
name: Example environmental monitor
description: An invented device for tests.
role: primary
priority: 61
match:
  any:
    - all_of:
        - sys_object_id_starts_with: ".1.3.6.1.4.1.32473.2"
        - snmp_get:
            oid: "1.3.6.1.4.1.32473.2.2.0"
            op: starts
            value: ["ExampleOS"]
protocol_chain: [snmp, icmp]
sensors:
  - kind: snmp_uptime
    name: Uptime
    when:
      - snmp_supports: uptime
  - kind: snmp_custom_oid
    name: "{descr} temperature"
    params: { unit: "°C", scale: 0.1, class: temperature }
    channel_limits:
      value: { warn_max: 40 }
    expand:
      snmp_table:
        value_column: "1.3.6.1.4.1.32473.2.3.1.3"
        columns:
          descr: "1.3.6.1.4.1.32473.2.3.1.2"
          high: "1.3.6.1.4.1.32473.2.3.1.4"
        row_params: { oid: "1.3.6.1.4.1.32473.2.3.1.3.{index}" }
        skip:
          - { op: eq, value: ["-1"] }
        limits: { error_max: high, scale: 0.1 }
  - kind: snmp_custom_oid
    name: "{descr} status"
    params:
      class: state
      value_map:
        - { value: 1, label: normal, health: up }
        - { value: 2, label: warning, health: warning }
        - { value: 3, label: critical, health: down }
    expand:
      snmp_table:
        value_column: "1.3.6.1.4.1.32473.2.3.1.5"
        columns: { descr: "1.3.6.1.4.1.32473.2.3.1.2" }
        row_params: { oid: "1.3.6.1.4.1.32473.2.3.1.5.{index}" }
        value: state
  - kind: snmp_custom_oid
    name: "{label}"
    params: { unit: "°C", number_in_text: true, class: temperature }
    expand:
      snmp_table:
        value_column: "1.3.6.1.4.1.32473.2.4.0"
        columns: { label: "1.3.6.1.4.1.32473.2.9.0" }
        row_params: { oid: "1.3.6.1.4.1.32473.2.4.0" }
        fallback_name: Ambient temperature
"#;

/// A template that could only match some other vendor: its object must never be read.
const OTHER: &str = r#"
id: device.other-vendor
version: 1
name: Other vendor
description: Another invented device.
role: primary
priority: 61
match:
  all:
    - sys_object_id_starts_with: ".1.3.6.1.4.1.32473.9"
    - snmp_get: { oid: "1.3.6.1.4.1.32473.9.1.0", op: exists, value: ["true"] }
protocol_chain: [snmp]
sensors:
  - kind: snmp_uptime
    name: Uptime
"#;

fn id(n: u128) -> CredentialId {
    format!("00000000-0000-0000-0000-{n:012}")
        .parse()
        .expect("valid uuid")
}

fn request() -> DiscoveryRequest {
    let mut r = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    r.check_timeout = Duration::from_millis(500);
    r.banner_wait = Duration::from_millis(20);
    r.tcp_ports = Vec::new();
    r.snmp_credentials = vec![DiscoveryCredential {
        id: id(1),
        credential: Credential::SnmpV2c {
            community: "test-community".into(),
        },
    }];
    r
}

fn device() -> FakeSnmp {
    FakeSnmp::new(parse_snmprec(&fixture("snmprec/example-env.snmprec")))
}

fn templates() -> Templates {
    Templates::load_embedded()
        .and_then(|t| t.with_device_template_yaml(TEMPLATE))
        .and_then(|t| t.with_device_template_yaml(OTHER))
        .unwrap_or_else(|e| panic!("{}: {}", e.file, e.message))
}

fn clients(snmp: Arc<CountingSnmp>) -> (Clients, Fakes) {
    let mut f = Fakes::new();
    f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1))])]));
    let mut c = f.clients();
    c.snmp = snmp;
    (c, f)
}

async fn discover(snmp: FakeSnmp, t: &Templates) -> (Fingerprint, Arc<CountingSnmp>) {
    let counting = Arc::new(CountingSnmp::new(Arc::new(snmp)));
    let (c, _f) = clients(counting.clone());
    let req = request();
    let mut fp = fingerprint(&c, &req).await;
    counting.reset();
    enrich(&c, &req, t, &mut fp).await;
    (fp, counting)
}

fn oid(s: &str) -> Oid {
    Oid::parse(s).expect("oid")
}

#[test]
fn snmprec_recordings_parse() {
    let rows = parse_snmprec(&fixture("snmprec/example-env.snmprec"));
    assert_eq!(rows.len(), 18);
    let more = parse_snmprec(
        "1.3.6.1.2.1.1.9.0|4x|414243\n1.3.6.1.2.1.4.20.1.1.1|64|192.0.2.1\nbad line\n\
         1.3.6.1.2.1.1.8.0|70|18446744073709551615\n1.3.6.1.2.1.1.7.0|99|x\n",
    );
    assert_eq!(more.len(), 3);
    assert_eq!(
        more[0].1,
        probeward_sensors::proto::snmp::SnmpValue::OctetString(b"ABC".to_vec())
    );
}

#[tokio::test]
async fn conditional_detection_reads_only_the_candidates_objects() {
    let t = templates();
    let (fp, counting) = discover(device(), &t).await;
    let seen = counting.requests();
    assert!(
        seen.objects.contains(&oid("1.3.6.1.4.1.32473.2.2.0")),
        "{seen:?}"
    );
    // The other vendor's template was ruled out by sysObjectID before any request.
    assert!(!seen.objects.contains(&oid("1.3.6.1.4.1.32473.9.1.0")));
    // One session, one GET for the condition, and walks of only the selected template's columns.
    assert_eq!(seen.sessions, 1);
    let mut walked: Vec<String> = seen.walks.iter().map(|o| o.to_string()).collect();
    walked.sort();
    assert_eq!(
        walked,
        [
            "1.3.6.1.4.1.32473.2.3.1.2",
            "1.3.6.1.4.1.32473.2.3.1.3",
            "1.3.6.1.4.1.32473.2.3.1.4",
            "1.3.6.1.4.1.32473.2.3.1.5",
            "1.3.6.1.4.1.32473.2.4.0",
            "1.3.6.1.4.1.32473.2.9.0",
        ]
    );
    let checks: Vec<&str> = fp.checks.iter().map(|c| c.check.as_str()).collect();
    assert!(checks.contains(&"snmp:template-gets"), "{checks:?}");
    assert!(checks.contains(&"snmp:tables"), "{checks:?}");
}

#[tokio::test]
async fn shipped_templates_cost_no_further_requests() {
    let t = Templates::load_embedded().expect("templates");
    let (fp, counting) = discover(device(), &t).await;
    assert_eq!(counting.requests(), Default::default());
    assert!(
        fp.snmp
            .as_ref()
            .is_some_and(|s| s.objects.is_empty() && s.columns.is_empty())
    );
    let linux = FakeSnmp::from_walk(&fixture("net-snmp-linux.walk"));
    let (_, counting) = discover(linux, &templates()).await;
    assert_eq!(counting.requests(), Default::default());
}

#[tokio::test]
async fn a_failed_condition_falls_back_to_the_generic_template() {
    let snmp = device();
    snmp.set(
        "1.3.6.1.4.1.32473.2.2.0",
        probeward_sensors::proto::snmp::SnmpValue::OctetString(b"OtherOS".to_vec()),
    );
    let t = templates();
    let (fp, counting) = discover(snmp, &t).await;
    // The condition was read, did not hold, and no table was walked.
    assert_eq!(counting.requests().gets, 1);
    assert!(counting.requests().walks.is_empty());
    let p = propose(&t, &Registry::new(), &fp);
    assert_eq!(
        p.template.map(|t| t.id).as_deref(),
        Some("device.generic-snmp")
    );
}

#[tokio::test]
async fn table_rows_become_sensors_with_names_limits_and_skips() {
    let t = templates();
    let snmp = device();
    let (fp, _) = discover(snmp.clone(), &t).await;
    let p = propose(&t, &Registry::new(), &fp);
    assert_eq!(
        p.template.as_ref().map(|t| t.id.as_str()),
        Some("device.example-env")
    );
    let custom: Vec<(&str, &str)> = p
        .sensors
        .iter()
        .filter(|s| s.kind == "snmp_custom_oid")
        .map(|s| (s.name.as_str(), s.params["oid"].as_str().unwrap_or("")))
        .collect();
    // The spare probe reads -1 and is skipped; the status column has a text state on row 3,
    // which is one of the labels and is kept.
    assert_eq!(
        custom,
        [
            ("Inlet temperature", "1.3.6.1.4.1.32473.2.3.1.3.1"),
            ("Outlet temperature", "1.3.6.1.4.1.32473.2.3.1.3.2"),
            ("Inlet status", "1.3.6.1.4.1.32473.2.3.1.5.1"),
            ("Outlet status", "1.3.6.1.4.1.32473.2.3.1.5.2"),
            ("Spare status", "1.3.6.1.4.1.32473.2.3.1.5.3"),
            ("Ambient temperature", "1.3.6.1.4.1.32473.2.4.0"),
        ]
    );
    let inlet = &p
        .sensors
        .iter()
        .find(|s| s.name == "Inlet temperature")
        .expect("inlet");
    assert_eq!(
        inlet.channel_limits.get("value"),
        Some(&Limits {
            warn_max: Some(40.0),
            error_max: Some(45.0),
            ..Limits::default()
        })
    );
    // The device's own threshold (30) is below the template's warning (40): only the
    // device's is kept, so the limits still nest.
    let outlet = p
        .sensors
        .iter()
        .find(|s| s.name == "Outlet temperature")
        .expect("outlet");
    assert_eq!(
        outlet.channel_limits.get("value"),
        Some(&Limits {
            error_max: Some(30.0),
            ..Limits::default()
        })
    );
    // The same object read as two things keeps two identities.
    assert!(
        inlet.identity_key.contains("temperature"),
        "{}",
        inlet.identity_key
    );

    // The proposed sensors poll the values the device holds.
    let mut f = Fakes::new();
    f.snmp = Arc::new(snmp);
    let poll = |name: &str| {
        let s = p
            .sensors
            .iter()
            .find(|s| s.name == name)
            .expect(name)
            .clone();
        let ctx = f.ctx(Some(probeward_sensors::testing::snmp_v2c()), t0());
        async move { build(&s.kind, s.params.clone()).poll(&ctx, None).await }
    };
    assert!((value(&poll("Inlet temperature").await, "value") - 21.5).abs() < 1e-9);
    let outlet = poll("Outlet status").await;
    assert_eq!(verdict(&outlet), Some(Health::Warning));
    let spare = poll("Spare status").await;
    assert_eq!(verdict(&spare), Some(Health::Down));
    assert!((value(&spare, "value") - 3.0).abs() < 1e-9);
    assert!((value(&poll("Ambient temperature").await, "value") - 17.5).abs() < 1e-9);

    // A second run proposes the same sensors.
    let (again, _) = discover(device(), &t).await;
    assert_eq!(propose(&t, &Registry::new(), &again).sensors, p.sensors);
}

#[test]
fn a_template_directory_never_replaces_a_shipped_template() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub = dir.path().join("librenms");
    std::fs::create_dir(&sub).expect("mkdir");
    std::fs::write(sub.join("example-env.yaml"), TEMPLATE).expect("write");
    std::fs::write(
        sub.join("shadow.yaml"),
        TEMPLATE.replace("device.example-env", "device.generic-snmp"),
    )
    .expect("write");
    std::fs::write(dir.path().join("broken.yaml"), "id: [").expect("write");
    std::fs::write(
        dir.path().join("bad-kind.yaml"),
        OTHER
            .replace("device.other-vendor", "device.bad-kind")
            .replace("kind: snmp_uptime", "kind: script"),
    )
    .expect("write");
    std::fs::write(dir.path().join("notes.txt"), "not a template").expect("write");

    let (t, problems) = Templates::load_embedded()
        .expect("templates")
        .with_site_dir(dir.path());
    let mut why: Vec<String> = problems
        .iter()
        .map(|p| {
            format!(
                "{}: {}",
                std::path::Path::new(&p.file)
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                p.message
            )
        })
        .collect();
    why.sort();
    assert_eq!(why.len(), 3, "{why:?}");
    assert!(why[0].starts_with("bad-kind.yaml: "), "{why:?}");
    assert!(why[1].starts_with("broken.yaml: "), "{why:?}");
    assert!(
        why[2].starts_with("shadow.yaml: id device.generic-snmp is already used by a shipped"),
        "{why:?}"
    );
    assert!(
        t.site_file("device.example-env")
            .is_some_and(|f| f.ends_with("example-env.yaml"))
    );
    assert_eq!(t.site_file("device.generic-snmp"), None);
    let generic = t
        .device_templates()
        .iter()
        .find(|d| d.id == "device.generic-snmp")
        .expect("generic");
    assert_eq!(generic.name, "SNMP device");

    let (_, missing) = Templates::load_embedded()
        .expect("templates")
        .with_site_dir(&dir.path().join("nowhere"));
    assert_eq!(missing.len(), 1);
}

#[test]
fn template_checks_refuse_what_discovery_could_not_run() {
    let base = Templates::load_embedded().expect("templates");
    let refuse = |from: &str, to: &str| {
        let yaml = TEMPLATE.replacen(from, to, 1);
        assert_ne!(yaml, TEMPLATE, "{from} not found");
        let e = base
            .clone()
            .with_device_template_yaml(&yaml)
            .err()
            .unwrap_or_else(|| panic!("{to} was accepted"));
        e.message
    };
    assert!(refuse("\".1.3.6.1.4.1.32473.2\"", "\"1.3.6.1.4.1.32473.2\"").contains("leading dot"));
    assert!(refuse("op: starts", "op: starts\n            x: 1").contains("unknown field"));
    assert!(refuse("value: [\"ExampleOS\"]", "value: []").contains("1 to 64 values"));
    assert!(refuse("error_max: high", "error_max: nothere").contains("not listed"));
    assert!(
        refuse(
            "value_column: \"1.3.6.1.4.1.32473.2.3.1.3\"",
            "value_column: \"x\""
        )
        .contains("not a dotted OID")
    );
    assert!(
        refuse(
            "{ op: eq, value: [\"-1\"] }",
            "{ op: regex, value: [\"(\"] }"
        )
        .contains("bad regular expression")
    );
    assert!(
        refuse(
            "descr: \"1.3.6.1.4.1.32473.2.3.1.2\"\n          high",
            "index: \"1.3.6.1.4.1.32473.2.3.1.2\"\n          high"
        )
        .contains("reserved")
    );

    // Discovery only looks for the role services it knows, so a template cannot ask about
    // another one and silently never match.
    let unknown = TEMPLATE.replacen(
        "    - all_of:",
        "    - windows_service: NoSuchService\n    - all_of:",
        1,
    );
    let e = base
        .clone()
        .with_device_template_yaml(&unknown)
        .expect_err("refused");
    assert!(e.message.contains("role services"), "{}", e.message);
    assert!(
        base.clone()
            .with_device_template_yaml(&TEMPLATE.replacen(
                "    - all_of:",
                "    - windows_service: w3svc\n    - all_of:",
                1,
            ))
            .is_ok()
    );

    let mut nested = String::from("{sys_descr_contains: x}");
    for _ in 0..20 {
        nested = format!("{{not: {nested}}}");
    }
    let deep = TEMPLATE.replacen(
        "    - all_of:",
        &format!("    - {nested}\n    - all_of:"),
        1,
    );
    let e = base.with_device_template_yaml(&deep).expect_err("refused");
    assert!(e.message.contains("nested"), "{}", e.message);
}
