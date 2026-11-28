//! Evidence against LibreNMS's own recordings: convert a real checkout, then replay each
//! recorded device (`tests/snmpsim/*.snmprec`) through Probeward's discovery and compare what
//! is detected, proposed and read with what LibreNMS recorded for it (`tests/data/*.json`).
//!
//! Nothing here is part of the repository: the checkout is fetched by
//! `scripts/fetch-librenms.sh` into a cache, and the test only runs when
//! `PROBEWARD_LIBRENMS_DIR` names it. `just librenms-evidence` does both.
//! `PROBEWARD_EVIDENCE_OUT` names a file for the numbers as JSON.

use chrono::{TimeZone, Utc};
use probeward_librenms::{Checkout, ImportOptions, Status, apply, plan};
use probeward_model::{Credential, CredentialId, PollOutcome};
use probeward_sensors::Registry;
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryRequest, ProposedSensor, enrich, fingerprint, propose,
};
use probeward_sensors::templates::{Condition, Templates};
use probeward_sensors::testing::{FakeIcmp, FakeSnmp, Fakes, parse_snmprec, snmp_v2c};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn request() -> DiscoveryRequest {
    let mut r = DiscoveryRequest::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    r.check_timeout = Duration::from_millis(500);
    r.banner_wait = Duration::from_millis(1);
    r.tcp_ports = Vec::new();
    r.snmp_credentials = vec![DiscoveryCredential {
        id: "00000000-0000-0000-0000-000000000001"
            .parse::<CredentialId>()
            .expect("uuid"),
        credential: Credential::SnmpV2c {
            community: "public".into(),
        },
    }];
    r
}

fn uses_snmp_get(c: &Condition) -> bool {
    match c {
        Condition::SnmpGet(_) => true,
        Condition::Not(c) => uses_snmp_get(c),
        Condition::AllOf(l) | Condition::AnyOf(l) => l.iter().any(uses_snmp_get),
        _ => false,
    }
}

/// Same reading: LibreNMS keeps what it read as a float, so allow for its rounding.
fn same(a: f64, b: f64) -> bool {
    (a - b).abs() <= 0.006_f64.max(b.abs() * 1e-4)
}

#[derive(Default, Debug)]
struct Tally {
    /// Recorded by LibreNMS.
    expected: usize,
    /// A Probeward sensor proposed for the same object.
    proposed: usize,
    /// ... that reads the same value.
    value: usize,
    /// ... with the same name.
    name: usize,
}

impl Tally {
    fn json(&self) -> Value {
        json!({
            "expected": self.expected,
            "proposed": self.proposed,
            "value_matches": self.value,
            "name_matches": self.name,
        })
    }
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

async fn reading(s: &ProposedSensor, snmp: &Arc<FakeSnmp>) -> Option<f64> {
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    let ctx = f.ctx(
        Some(snmp_v2c()),
        Utc.timestamp_opt(1_800_000_000, 0).single()?,
    );
    let out = Registry::new()
        .build(&s.kind, &s.params)
        .ok()?
        .poll(&ctx, None)
        .await;
    match out.outcome {
        PollOutcome::Ok { channels, .. } => channels
            .iter()
            .find(|c| c.key.0 == "value")
            .and_then(|c| c.value),
        PollOutcome::Failed { .. } => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn librenms_recordings() {
    let Some(root) = std::env::var_os("PROBEWARD_LIBRENMS_DIR") else {
        eprintln!(
            "PROBEWARD_LIBRENMS_DIR is not set: the evidence test is skipped. \
             Run `just librenms-evidence` to fetch the pinned release and run it."
        );
        return;
    };
    let root = Path::new(&root);
    let co = Checkout::open(root).expect("checkout");

    // Convert everything, write it as the admin command does, and load it as the server does.
    let dir = tempfile::tempdir().expect("tempdir");
    let p = plan(
        &co,
        &ImportOptions {
            out_dir: dir.path().join("librenms"),
            only: Vec::new(),
        },
    )
    .expect("plan");
    let invalid: Vec<String> = p
        .files
        .iter()
        .filter(|f| f.action == probeward_librenms::import::Action::Invalid)
        .map(|f| format!("{}: {:?}", f.os, f.changes))
        .collect();
    assert!(
        invalid.is_empty(),
        "converted templates that fail validation: {invalid:?}"
    );
    apply(&p).expect("apply");
    let (templates, problems) = Templates::load_embedded()
        .expect("shipped")
        .with_site_dir(dir.path());
    assert!(problems.is_empty(), "{problems:?}");
    let report = &p.report;
    let conditional: BTreeSet<String> = templates
        .device_templates()
        .iter()
        .filter(|t| t.rules.any.iter().chain(&t.rules.all).any(uses_snmp_get))
        .map(|t| t.id.clone())
        .collect();

    let mut data: Vec<_> = std::fs::read_dir(root.join("tests/data"))
        .expect("tests/data")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    data.sort();
    if let Some(n) = std::env::var("PROBEWARD_EVIDENCE_LIMIT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        data.truncate(n);
    }

    let mut devices = 0usize;
    let mut detected = BTreeMap::<&str, usize>::new();
    let mut conditional_devices = 0usize;
    let mut conditional_right = 0usize;
    let mut wrong = Vec::new();
    let mut sensors = Tally::default();
    let mut converted = Tally::default();
    let mut divided = Tally::default();
    let mut states = Tally::default();
    let mut processors = Tally::default();
    let mut mempools = Tally::default();
    let mut misses = BTreeMap::<String, usize>::new();
    let mut name_differences = Vec::new();
    let mut value_differences = Vec::new();
    // The objects each system's converted entries read, by the part of the definition.
    let columns = |os: &str, part: &str| -> Vec<String> {
        report
            .systems
            .iter()
            .find(|s| s.os == os)
            .map(|s| {
                s.sensors
                    .iter()
                    .filter(|i| !i.is_skipped() && i.at.starts_with(part))
                    .filter_map(|i| i.oid.clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    let under = |oid: &str, cols: &[String]| {
        cols.iter().any(|c| {
            oid == c
                || oid
                    .strip_prefix(c.as_str())
                    .is_some_and(|r| r.starts_with('.'))
        })
    };

    for path in &data {
        let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
            continue;
        };
        let rec = root.join("tests/snmpsim").join(format!("{stem}.snmprec"));
        let (Ok(json_text), Ok(rec_text)) =
            (std::fs::read_to_string(path), std::fs::read_to_string(&rec))
        else {
            continue;
        };
        let Ok(d) = serde_json::from_str::<Value>(&json_text) else {
            continue;
        };
        let Some(os) = d["os"]["discovery"]["devices"][0]["os"].as_str() else {
            continue;
        };
        devices += 1;
        let want = probeward_librenms::template_id(os);
        let has_template = templates.device_by_id(&want).is_some();

        let snmp = Arc::new(FakeSnmp::new(parse_snmprec(&rec_text)));
        let mut f = Fakes::new();
        f.icmp = Arc::new(FakeIcmp::new([Ok(vec![Some(Duration::from_millis(1))])]));
        f.snmp = snmp.clone();
        let c = f.clients();
        let req = request();
        let mut fp = fingerprint(&c, &req).await;
        enrich(&c, &req, &templates, &mut fp).await;
        let proposal = propose(&templates, &Registry::new(), &fp);
        let got = proposal.template.as_ref().map(|t| t.id.clone());

        let recorded_id = rec_text
            .lines()
            .any(|l| l.starts_with("1.3.6.1.2.1.1.2.0|"));
        let outcome = match &got {
            Some(g) if *g == want => "the converted template for its system",
            _ if !recorded_id => "the recording has no sysObjectID",
            _ if !has_template => "no converted template exists for its system",
            Some(g) if g.starts_with("device.librenms.") => "another converted template",
            Some(_) => "a shipped template",
            None => "no template",
        };
        *detected.entry(outcome).or_default() += 1;
        if conditional.contains(&want) {
            conditional_devices += 1;
            if got.as_deref() == Some(want.as_str()) {
                conditional_right += 1;
            }
        }
        if has_template && recorded_id && got.as_deref() != Some(want.as_str()) {
            wrong.push(format!(
                "{stem}: {os} detected as {}",
                got.as_deref().unwrap_or("nothing")
            ));
        }

        // Compare objects only when the right template was chosen: otherwise the comparison
        // measures detection twice.
        if got.as_deref() != Some(want.as_str()) {
            continue;
        }
        let by_oid: BTreeMap<String, &ProposedSensor> = proposal
            .sensors
            .iter()
            .filter(|s| s.kind == "snmp_custom_oid")
            .filter_map(|s| s.params["oid"].as_str().map(|o| (o.to_owned(), s)))
            .collect();

        let sensor_cols = columns(os, "sensors.");
        let processor_cols = columns(os, "processors");
        let mempool_cols = columns(os, "mempools");
        let polled = d["sensors"]["poller"]["sensors"].as_array();
        for s in d["sensors"]["discovery"]["sensors"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let oid = s["sensor_oid"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches('.');
            let class = s["sensor_class"].as_str().unwrap_or("");
            let current = polled
                .and_then(|p| {
                    p.iter().find(|x| {
                        x["sensor_oid"] == s["sensor_oid"]
                            && x["sensor_class"] == s["sensor_class"]
                            && x["sensor_index"] == s["sensor_index"]
                    })
                })
                .and_then(|x| num(&x["sensor_current"]))
                .or_else(|| num(&s["sensor_current"]));
            // Read by an entry of the definition that was converted; the rest come from PHP
            // discovery or from entries the importer left out.
            let from_converted = under(oid, &sensor_cols);
            let divisor = num(&s["sensor_divisor"]).unwrap_or(1.0);
            let mut tallies: Vec<&mut Tally> = vec![&mut sensors];
            if from_converted {
                tallies.push(&mut converted);
                if divisor != 1.0 && class != "state" {
                    tallies.push(&mut divided);
                }
                if class == "state" {
                    tallies.push(&mut states);
                }
            }
            let mine = by_oid
                .get(oid)
                .filter(|m| m.params["class"].as_str() == Some(class))
                .copied();
            let value = match mine {
                Some(m) => reading(m, &snmp).await,
                None => None,
            };
            for t in tallies.iter_mut() {
                t.expected += 1;
            }
            let Some(m) = mine else {
                if from_converted {
                    *misses.entry(format!("{os} {class}")).or_default() += 1;
                }
                continue;
            };
            let descr = s["sensor_descr"].as_str().unwrap_or("").trim();
            let name_ok = m.name.trim() == descr;
            let value_ok = matches!((value, current), (Some(a), Some(b)) if same(a, b));
            if !name_ok && name_differences.len() < 200 {
                name_differences.push(format!("{stem} {oid}: {:?} for {descr:?}", m.name));
            }
            if !value_ok && value_differences.len() < 200 {
                value_differences.push(format!("{stem} {oid}: {value:?} for {current:?}"));
            }
            for t in tallies.iter_mut() {
                t.proposed += 1;
                t.value += usize::from(value_ok);
                t.name += usize::from(name_ok);
            }
        }

        for p in d["processors"]["discovery"]["processors"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let oid = p["processor_oid"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches('.');
            if !under(oid, &processor_cols) {
                continue;
            }
            processors.expected += 1;
            let Some(m) = by_oid
                .get(oid)
                .filter(|m| m.params["class"].as_str() == Some("processor"))
            else {
                continue;
            };
            processors.proposed += 1;
            let got = reading(m, &snmp).await;
            // LibreNMS stores the processor load as a whole number.
            if let (Some(a), Some(b)) = (got, num(&p["processor_usage"]))
                && (a - b).abs() <= 1.0
            {
                processors.value += 1;
            }
            if m.name == p["processor_descr"].as_str().unwrap_or("") {
                processors.name += 1;
            }
        }

        for p in d["mempools"]["discovery"]["mempools"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(oid) = p["mempool_perc_oid"]
                .as_str()
                .map(|o| o.trim_start_matches('.'))
            else {
                continue;
            };
            if !under(oid, &mempool_cols) {
                continue;
            }
            mempools.expected += 1;
            let Some(m) = by_oid
                .get(oid)
                .filter(|m| m.params["class"].as_str() == Some("memory"))
            else {
                continue;
            };
            mempools.proposed += 1;
            if let (Some(a), Some(b)) = (reading(m, &snmp).await, num(&p["mempool_perc"]))
                && (a - b).abs() <= 1.0
            {
                mempools.value += 1;
            }
            if m.name == p["mempool_descr"].as_str().unwrap_or("") {
                mempools.name += 1;
            }
        }
    }

    let mut top_misses: Vec<(String, usize)> = misses.into_iter().collect();
    top_misses.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_misses.truncate(25);
    let summary = json!({
        "librenms": co.version,
        "systems": {
            "total": report.systems.len(),
            "full": report.count(Status::Full),
            "partial": report.count(Status::Partial),
            "none": report.count(Status::None),
            "unreadable": report.unreadable,
        },
        "devices": devices,
        "detection": detected,
        "conditional_detection": { "devices": conditional_devices, "right": conditional_right },
        "sensors_all": sensors.json(),
        "sensors_from_converted_entries": converted.json(),
        "sensors_with_divisor": divided.json(),
        "state_sensors": states.json(),
        "processors": processors.json(),
        "mempools": mempools.json(),
        "detected_otherwise": wrong,
        "converted_entries_not_proposed_most": top_misses,
        "name_differences_first": name_differences,
        "value_differences_first": value_differences,
    });
    let text = serde_json::to_string_pretty(&summary).expect("json");
    println!("{text}");
    if let Some(out) = std::env::var_os("PROBEWARD_EVIDENCE_OUT") {
        std::fs::write(out, &text).expect("write the evidence");
    }
    assert!(
        devices > 0,
        "no recorded devices found under {}",
        root.display()
    );
}
