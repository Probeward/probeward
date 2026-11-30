//! The SNMP disk, custom OID, custom table and UPS sensors, against a replay of a recorded
//! net-snmp walk (disk, custom) and against a UPS-MIB agent built from RFC 1628 (UPS).

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::proto::snmp::{Oid, SnmpValue};
use probeward_sensors::testing::{FakeSnmp, Fakes, snmp_v2c, ssh_password};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn agent() -> (Fakes, Arc<FakeSnmp>) {
    let snmp = Arc::new(FakeSnmp::from_walk(&fixture("net-snmp-linux.walk")));
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    (f, snmp)
}

async fn run(kind: &str, params: Value, f: &Fakes) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(snmp_v2c()), t0()), None)
        .await
}

#[tokio::test]
async fn the_new_snmp_sensors_need_an_snmp_credential() {
    let (f, _) = agent();
    let params = [
        (
            "snmp_disk",
            json!({"storage_index": 31, "storage_descr": "/"}),
        ),
        ("snmp_custom_oid", json!({"oid": "1.3.6.1.2.1.1.3.0"})),
        (
            "snmp_custom_table",
            json!({"row_index": "1", "columns": [{"key": "a", "oid": "1.3.6.1.2.1.2.2.1.10"}]}),
        ),
        ("snmp_ups", json!({})),
    ];
    for (kind, p) in params {
        let wrong = build(kind, p.clone())
            .poll(&f.ctx(Some(ssh_password()), t0()), None)
            .await;
        assert_eq!(failure(&wrong).0, FailureKind::Config, "{kind}");
        let none = build(kind, p).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(failure(&none).0, FailureKind::Config, "{kind}");
    }
}

// ---------------------------------------------------------------------------- disk

#[tokio::test]
async fn disk_reads_one_storage_entry() {
    let (f, snmp) = agent();
    let out = run(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
    )
    .await;
    let total = value(&out, "total_bytes");
    let free = value(&out, "free_bytes");
    assert!(total > 0.0 && free > 0.0 && free < total);
    let pct = value(&out, "used_pct");
    assert!((pct - (total - free) / total * 100.0).abs() < 1e-6, "{pct}");
    assert_channels_declared("snmp_disk", &out);

    // The agent renumbers its table: the entry is found again by its description.
    for col in ["3", "4", "5", "6"] {
        let old = format!("1.3.6.1.2.1.25.2.3.1.{col}.31");
        let new = format!("1.3.6.1.2.1.25.2.3.1.{col}.99");
        if let Some(v) = snmp.get_value(&old) {
            snmp.set(&new, v);
            snmp.remove(&old);
        }
    }
    let moved = run(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
    )
    .await;
    assert!(message(&moved).contains("index 99"), "{}", message(&moved));
    assert_eq!(value(&moved, "total_bytes"), total);

    // The entry is gone.
    snmp.remove("1.3.6.1.2.1.25.2.3.1.3.99");
    let gone = run(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
    )
    .await;
    let (k, m) = failure(&gone);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no longer listed"), "{m}");
}

#[tokio::test]
async fn disk_with_two_entries_of_the_same_description_is_ambiguous_not_guessed() {
    let (f, snmp) = agent();
    snmp.set(
        "1.3.6.1.2.1.25.2.3.1.3.77",
        SnmpValue::OctetString(b"/".to_vec()),
    );
    snmp.set(
        "1.3.6.1.2.1.25.2.3.1.3.31",
        SnmpValue::OctetString(b"/renamed".to_vec()),
    );
    snmp.set(
        "1.3.6.1.2.1.25.2.3.1.3.32",
        SnmpValue::OctetString(b"/".to_vec()),
    );
    let out = run(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
    )
    .await;
    assert!(
        failure(&out).1.contains("cannot tell which one"),
        "{}",
        failure(&out).1
    );
}

#[tokio::test]
async fn disk_failures_and_validation() {
    let (f, snmp) = agent();
    snmp.fail_with(Some(ProtoError::timeout("no SNMP answer")));
    let out = run(
        "snmp_disk",
        json!({"storage_index": 31, "storage_descr": "/"}),
        &f,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    let r = probeward_sensors::Registry::new();
    for bad in [
        json!({"storage_index": 0, "storage_descr": "/"}),
        json!({"storage_index": 1, "storage_descr": " "}),
        json!({"storage_index": 1}),
        json!({"storage_index": 1, "storage_descr": "/", "port": 0}),
    ] {
        assert!(r.validate("snmp_disk", &bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------------------ custom OID

#[tokio::test]
async fn custom_oid_numeric_scale_and_unit() {
    let (f, snmp) = agent();
    snmp.set("1.3.6.1.4.1.9999.1.0", SnmpValue::Integer(235));
    let out = run(
        "snmp_custom_oid",
        json!({"oid": ".1.3.6.1.4.1.9999.1.0", "scale": 0.1, "unit": "C"}),
        &f,
    )
    .await;
    assert!((value(&out, "value") - 23.5).abs() < 1e-9);
    assert_eq!(message(&out), "23.5 C");
    assert_eq!(verdict(&out), None);
    assert_channels_declared("snmp_custom_oid", &out);
    // Counters, gauges and numeric text are numbers too.
    snmp.set("1.3.6.1.4.1.9999.2.0", SnmpValue::Gauge32(7));
    snmp.set(
        "1.3.6.1.4.1.9999.3.0",
        SnmpValue::OctetString(b" 12.5 ".to_vec()),
    );
    assert_eq!(
        value(
            &run(
                "snmp_custom_oid",
                json!({"oid": "1.3.6.1.4.1.9999.2.0"}),
                &f
            )
            .await,
            "value"
        ),
        7.0
    );
    assert_eq!(
        value(
            &run(
                "snmp_custom_oid",
                json!({"oid": "1.3.6.1.4.1.9999.3.0"}),
                &f
            )
            .await,
            "value"
        ),
        12.5
    );
}

#[tokio::test]
async fn custom_oid_value_map_gives_names_and_health() {
    let (f, snmp) = agent();
    let p = json!({"oid": "1.3.6.1.4.1.9999.5.0", "value_map": [
        {"value": 1, "label": "ok", "health": "up"},
        {"value": 2, "label": "degraded", "health": "warning"},
        {"value": 3, "label": "failed", "health": "down"},
        {"value": 4, "label": "maintenance"}]});
    for (raw, health, label) in [
        (1, Some(Health::Up), "ok"),
        (2, Some(Health::Warning), "degraded"),
        (3, Some(Health::Down), "failed"),
        (4, None, "maintenance"),
    ] {
        snmp.set("1.3.6.1.4.1.9999.5.0", SnmpValue::Integer(raw));
        let out = run("snmp_custom_oid", p.clone(), &f).await;
        assert_eq!(verdict(&out), health, "{raw}");
        assert!(message(&out).starts_with(label), "{}", message(&out));
        assert_eq!(value(&out, "value"), raw as f64);
    }
    // An unlisted value is shown as a number and changes nothing.
    snmp.set("1.3.6.1.4.1.9999.5.0", SnmpValue::Integer(9));
    let out = run("snmp_custom_oid", p, &f).await;
    assert_eq!((verdict(&out), message(&out).as_str()), (None, "9"));
}

#[tokio::test]
async fn custom_oid_text_with_and_without_an_expected_value() {
    let (f, snmp) = agent();
    snmp.set(
        "1.3.6.1.4.1.9999.6.0",
        SnmpValue::OctetString(b"RUNNING".to_vec()),
    );
    let plain = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.6.0"}),
        &f,
    )
    .await;
    assert_eq!(message(&plain), "RUNNING");
    assert!(is_unknown(&plain, "value"));
    let ok = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.6.0", "expected_text": "RUNNING"}),
        &f,
    )
    .await;
    assert_eq!((verdict(&ok), value(&ok, "matches")), (None, 1.0));
    let bad = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.6.0", "expected_text": "STOPPED"}),
        &f,
    )
    .await;
    assert_eq!(
        (verdict(&bad), value(&bad, "matches")),
        (Some(Health::Down), 0.0)
    );
    assert!(message(&bad).contains("\"RUNNING\"") && message(&bad).contains("\"STOPPED\""));
}

#[tokio::test]
async fn custom_oid_missing_object_and_validation() {
    let (f, _) = agent();
    let out = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.99.0"}),
        &f,
    )
    .await;
    let (k, m) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no object 1.3.6.1.4.1.9999.99.0"), "{m}");
    let r = probeward_sensors::Registry::new();
    for bad in [
        json!({}),
        json!({"oid": "not.an.oid"}),
        json!({"oid": "1.3"}),
        json!({"oid": "1.3.6.1.2.1.1.3.0", "scale": 0}),
        json!({"oid": "1.3.6.1.2.1.1.3.0", "value_map": [{"value": 1, "label": "a"}, {"value": 1, "label": "b"}]}),
        json!({"oid": "1.3.6.1.2.1.1.3.0", "expected_text": ""}),
        json!({"oid": "1.3.6.1.2.1.1.3.0", "class": "Not A Key"}),
    ] {
        assert!(r.validate("snmp_custom_oid", &bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn custom_oid_offset_class_text_numbers_and_state_names() {
    let (f, snmp) = agent();
    // Fahrenheit to Celsius: (value - 32) * 5/9.
    snmp.set("1.3.6.1.4.1.9999.7.0", SnmpValue::Integer(212));
    let out = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.7.0", "scale": 5.0 / 9.0, "offset": -160.0 / 9.0}),
        &f,
    )
    .await;
    assert!((value(&out, "value") - 100.0).abs() < 1e-9);

    // A number inside text is read only when asked for.
    snmp.set(
        "1.3.6.1.4.1.9999.8.0",
        SnmpValue::OctetString(b"23.5 C".to_vec()),
    );
    let strict = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.8.0"}),
        &f,
    )
    .await;
    assert!(is_unknown(&strict, "value"));
    let lenient = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.8.0", "number_in_text": true}),
        &f,
    )
    .await;
    assert!((value(&lenient, "value") - 23.5).abs() < 1e-9);

    // A state reported by name takes the value and health of that name.
    snmp.set(
        "1.3.6.1.4.1.9999.9.0",
        SnmpValue::OctetString(b"degraded".to_vec()),
    );
    let out = run(
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.9.0", "value_map": [
            {"value": 1, "label": "ok", "health": "up"},
            {"value": 2, "label": "degraded", "health": "warning"}]}),
        &f,
    )
    .await;
    assert_eq!(
        (verdict(&out), value(&out, "value")),
        (Some(Health::Warning), 2.0)
    );

    // The class is part of the identity, so one object can be read as two things.
    let r = probeward_sensors::Registry::new();
    let a = r
        .identity_key(
            "snmp_custom_oid",
            &json!({"oid": "1.3.6.1.4.1.9999.7.0", "class": "temperature"}),
        )
        .expect("key");
    let b = r
        .identity_key("snmp_custom_oid", &json!({"oid": "1.3.6.1.4.1.9999.7.0"}))
        .expect("key");
    assert_ne!(a, b);
    assert_eq!(b, "snmp_custom_oid:1.3.6.1.4.1.9999.7.0");
}

// ----------------------------------------------------------------------- custom table

const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
const IF_IN: &str = "1.3.6.1.2.1.2.2.1.10";
const IF_OUT: &str = "1.3.6.1.2.1.2.2.1.16";

fn ifaces() -> (Fakes, Arc<FakeSnmp>) {
    let snmp = Arc::new(FakeSnmp::new([]));
    for (i, name) in [(1u32, "lo"), (2, "eth0"), (3, "eth1")] {
        snmp.set(
            &format!("{IF_DESCR}.{i}"),
            SnmpValue::OctetString(name.as_bytes().to_vec()),
        );
        snmp.set(&format!("{IF_IN}.{i}"), SnmpValue::Counter32(i * 1000));
        snmp.set(&format!("{IF_OUT}.{i}"), SnmpValue::Counter32(i * 10));
    }
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    (f, snmp)
}

#[tokio::test]
async fn custom_table_picks_a_row_by_index_or_by_name() {
    let (f, snmp) = ifaces();
    let cols = json!([{"key": "in_octets", "oid": IF_IN}, {"key": "out_x100", "oid": IF_OUT, "scale": 100}]);
    let by_index = run(
        "snmp_custom_table",
        json!({"row_index": "2", "columns": cols}),
        &f,
    )
    .await;
    assert_eq!(value(&by_index, "in_octets"), 2000.0);
    assert_eq!(value(&by_index, "out_x100"), 2000.0);
    assert_eq!(value(&by_index, "columns_read"), 2.0);
    let t = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    assert!(t.channel("snmp_custom_table", "columns_read").is_some());
    let by_name = run(
        "snmp_custom_table",
        json!({"name_column": IF_DESCR, "row_name": "eth1", "columns": cols}),
        &f,
    )
    .await;
    assert_eq!(value(&by_name, "in_octets"), 3000.0);

    // The device renumbers: the named row is followed, the indexed one is not.
    for col in [IF_DESCR, IF_IN, IF_OUT] {
        let v = snmp.get_value(&format!("{col}.3")).expect("row");
        snmp.set(&format!("{col}.7"), v);
        snmp.remove(&format!("{col}.3"));
    }
    let moved = run(
        "snmp_custom_table",
        json!({"name_column": IF_DESCR, "row_name": "eth1", "columns": cols}),
        &f,
    )
    .await;
    assert_eq!(value(&moved, "in_octets"), 3000.0);
    let stale = run(
        "snmp_custom_table",
        json!({"row_index": "3", "columns": cols}),
        &f,
    )
    .await;
    assert!(
        failure(&stale).1.contains("no numeric value"),
        "{}",
        failure(&stale).1
    );
}

#[tokio::test]
async fn custom_table_missing_ambiguous_and_partial_rows() {
    let (f, snmp) = ifaces();
    let cols = json!([{"key": "in_octets", "oid": IF_IN}]);
    let missing = run(
        "snmp_custom_table",
        json!({"name_column": IF_DESCR, "row_name": "eth9", "columns": cols}),
        &f,
    )
    .await;
    let (k, m) = failure(&missing);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("no row is named \"eth9\"") && m.contains("eth0"),
        "{m}"
    );
    snmp.set(
        &format!("{IF_DESCR}.9"),
        SnmpValue::OctetString(b"eth0".to_vec()),
    );
    let dup = run(
        "snmp_custom_table",
        json!({"name_column": IF_DESCR, "row_name": "eth0", "columns": cols}),
        &f,
    )
    .await;
    assert!(failure(&dup).1.contains("cannot tell which one"));
    // One column present, one not: the sensor works and says which.
    let part = run("snmp_custom_table", json!({"row_index": "1", "columns": [{"key": "a", "oid": IF_IN}, {"key": "b", "oid": "1.3.6.1.2.1.2.2.1.99"}]}), &f).await;
    assert_eq!(value(&part, "a"), 1000.0);
    assert!(is_unknown(&part, "b"));
    assert!(
        message(&part).contains("no value for b"),
        "{}",
        message(&part)
    );
}

#[test]
fn custom_table_validation() {
    let r = probeward_sensors::Registry::new();
    let cols = json!([{"key": "a", "oid": IF_IN}]);
    for bad in [
        json!({"columns": cols}),
        json!({"row_index": "1", "name_column": IF_DESCR, "columns": cols}),
        json!({"name_column": IF_DESCR, "columns": cols}),
        json!({"row_index": "x", "columns": cols}),
        json!({"row_index": "1", "columns": []}),
        json!({"row_index": "1", "columns": [{"key": "A", "oid": IF_IN}]}),
        json!({"row_index": "1", "columns": [{"key": "columns_read", "oid": IF_IN}]}),
        json!({"row_index": "1", "columns": [{"key": "a", "oid": IF_IN}, {"key": "a", "oid": IF_OUT}]}),
        json!({"row_index": "1", "columns": [{"key": "a", "oid": "garbage"}]}),
    ] {
        assert!(r.validate("snmp_custom_table", &bad).is_err(), "{bad}");
    }
}

// ----------------------------------------------------------------------------- UPS

/// An agent that answers the RFC 1628 objects the sensor reads, with values of a healthy
/// single-phase UPS on mains power.
fn ups(on_battery: bool, status: i64) -> (Fakes, Arc<FakeSnmp>) {
    let base = "1.3.6.1.2.1.33.1";
    let rows: Vec<(String, SnmpValue)> = vec![
        (format!("{base}.2.1.0"), SnmpValue::Integer(status)),
        (
            format!("{base}.2.2.0"),
            SnmpValue::Integer(if on_battery { 120 } else { 0 }),
        ),
        (
            format!("{base}.2.3.0"),
            SnmpValue::Integer(if on_battery { 14 } else { 52 }),
        ),
        (
            format!("{base}.2.4.0"),
            SnmpValue::Integer(if on_battery { 63 } else { 100 }),
        ),
        (format!("{base}.2.5.0"), SnmpValue::Integer(544)),
        (format!("{base}.2.7.0"), SnmpValue::Integer(27)),
        (format!("{base}.3.2.0"), SnmpValue::Integer(1)),
        (format!("{base}.3.3.1.2.1"), SnmpValue::Integer(500)),
        (
            format!("{base}.3.3.1.3.1"),
            SnmpValue::Integer(if on_battery { 0 } else { 231 }),
        ),
        (
            format!("{base}.4.1.0"),
            SnmpValue::Integer(if on_battery { 5 } else { 3 }),
        ),
        (format!("{base}.4.2.0"), SnmpValue::Integer(500)),
        (format!("{base}.4.3.0"), SnmpValue::Integer(1)),
        (format!("{base}.4.4.1.2.1"), SnmpValue::Integer(230)),
        (format!("{base}.4.4.1.5.1"), SnmpValue::Integer(38)),
    ];
    let snmp = Arc::new(FakeSnmp::new(
        rows.into_iter()
            .filter_map(|(o, v)| Some((Oid::parse(&o)?, v))),
    ));
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    (f, snmp)
}

#[tokio::test]
async fn ups_on_mains_reports_everything_and_is_up() {
    let (f, _) = ups(false, 2);
    let out = run("snmp_ups", json!({}), &f).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    for (key, want) in [
        ("battery_status", 2.0),
        ("on_battery", 0.0),
        ("charge_pct", 100.0),
        ("runtime_min", 52.0),
        ("battery_voltage", 54.4),
        ("battery_temp_c", 27.0),
        ("input_voltage", 231.0),
        ("input_hz", 50.0),
        ("output_voltage", 230.0),
        ("output_hz", 50.0),
        ("load_pct", 38.0),
    ] {
        assert!((value(&out, key) - want).abs() < 1e-9, "{key}");
    }
    assert_channels_declared("snmp_ups", &out);
    assert!(message(&out).contains("charge 100%") && message(&out).contains("52 min left"));
}

#[tokio::test]
async fn ups_on_battery_low_and_depleted_are_health() {
    let (f, _) = ups(true, 2);
    let out = run("snmp_ups", json!({}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert_eq!(value(&out, "on_battery"), 1.0);
    assert!(message(&out).starts_with("running on battery"));
    let (f, _) = ups(true, 3);
    assert_eq!(
        verdict(&run("snmp_ups", json!({}), &f).await),
        Some(Health::Warning)
    );
    assert!(message(&run("snmp_ups", json!({}), &f).await).starts_with("battery low"));
    let (f, _) = ups(true, 4);
    assert_eq!(
        verdict(&run("snmp_ups", json!({}), &f).await),
        Some(Health::Down)
    );
}

#[tokio::test]
async fn ups_with_missing_objects_and_not_a_ups() {
    let (f, snmp) = ups(false, 2);
    snmp.remove("1.3.6.1.2.1.33.1.2.7.0");
    snmp.remove("1.3.6.1.2.1.33.1.4.4.1.5.1");
    let out = run("snmp_ups", json!({}), &f).await;
    assert!(is_unknown(&out, "battery_temp_c") && is_unknown(&out, "load_pct"));
    assert_eq!(verdict(&out), None);
    // Not a UPS at all: a loud failure that says what is missing.
    let (f, _) = agent();
    let (k, m) = failure(&run("snmp_ups", json!({}), &f).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("UPS-MIB"), "{m}");
}

// ------------------------------------------------------------ UPS, APC PowerNet MIB

/// Objects of the APC PowerNet MIB (1.3.6.1.4.1.318.1.1.1), one fact each, written by hand from the
/// object definitions and the shape of what an APC management card answers: the output status
/// and the "high precision" objects in tenths, and no UPS-MIB and no battery status object.
fn powernet(rows: &[(&str, SnmpValue)]) -> Fakes {
    let snmp = Arc::new(FakeSnmp::new(rows.iter().filter_map(|(o, v)| {
        Some((
            Oid::parse(&format!("1.3.6.1.4.1.318.1.1.1.{o}"))?,
            v.clone(),
        ))
    })));
    let mut f = Fakes::new();
    f.snmp = snmp;
    f
}

fn healthy_apc() -> Vec<(&'static str, SnmpValue)> {
    vec![
        ("2.2.3.0", SnmpValue::TimeTicks(456_000)), // 76 minutes
        ("2.2.4.0", SnmpValue::Integer(1)),
        ("2.3.1.0", SnmpValue::Gauge32(1000)),
        ("2.3.2.0", SnmpValue::Gauge32(234)),
        ("2.3.4.0", SnmpValue::Integer(547)),
        ("3.3.1.0", SnmpValue::Gauge32(1191)),
        ("3.3.4.0", SnmpValue::Gauge32(600)),
        ("4.1.1.0", SnmpValue::Integer(2)),
        ("4.3.1.0", SnmpValue::Gauge32(1191)),
        ("4.3.2.0", SnmpValue::Gauge32(600)),
        ("4.3.3.0", SnmpValue::Gauge32(176)),
    ]
}

#[tokio::test]
async fn an_apc_card_without_the_ups_mib_is_read_through_powernet() {
    let f = powernet(&healthy_apc());
    let out = run("snmp_ups", json!({}), &f).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    for (key, want) in [
        ("battery_status", 2.0),
        ("on_battery", 0.0),
        ("charge_pct", 100.0),
        ("runtime_min", 76.0),
        ("battery_voltage", 54.7),
        ("battery_temp_c", 23.4),
        ("input_voltage", 119.1),
        ("input_hz", 60.0),
        ("output_voltage", 119.1),
        ("output_hz", 60.0),
        ("load_pct", 17.6),
    ] {
        assert!((value(&out, key) - want).abs() < 1e-9, "{key}");
    }
    assert_channels_declared("snmp_ups", &out);
    assert_eq!(
        message(&out),
        "battery normal, charge 100%, 76 min left, load 18%"
    );
}

#[tokio::test]
async fn powernet_on_battery_and_bypass_and_replacement_are_warnings() {
    let with = |status: i64, replace: i64| {
        let mut rows = healthy_apc();
        rows.retain(|(o, _)| *o != "4.1.1.0" && *o != "2.2.4.0");
        rows.push(("4.1.1.0", SnmpValue::Integer(status)));
        rows.push(("2.2.4.0", SnmpValue::Integer(replace)));
        powernet(&rows)
    };
    let out = run("snmp_ups", json!({}), &with(3, 1)).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert_eq!(value(&out, "on_battery"), 1.0);
    assert!(message(&out).starts_with("running on battery"));
    // Smart boost and trim run from the mains.
    for s in [4, 12] {
        let out = run("snmp_ups", json!({}), &with(s, 1)).await;
        assert_eq!((verdict(&out), value(&out, "on_battery")), (None, 0.0));
    }
    let out = run("snmp_ups", json!({}), &with(6, 1)).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(
        message(&out).starts_with("output in bypass"),
        "{}",
        message(&out)
    );
    let out = run("snmp_ups", json!({}), &with(7, 1)).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    let out = run("snmp_ups", json!({}), &with(2, 2)).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(message(&out).starts_with("battery needs replacing"));
}

#[tokio::test]
async fn powernet_falls_back_to_the_whole_unit_objects() {
    // An older card: percent, degrees, volts and hertz in whole units, no high precision group.
    let f = powernet(&[
        ("2.2.1.0", SnmpValue::Gauge32(100)),
        ("2.2.2.0", SnmpValue::Gauge32(21)),
        ("2.2.3.0", SnmpValue::TimeTicks(756_000)),
        ("2.2.8.0", SnmpValue::Integer(27)),
        ("3.2.1.0", SnmpValue::Gauge32(244)),
        ("3.2.4.0", SnmpValue::Gauge32(50)),
        ("4.1.1.0", SnmpValue::Integer(2)),
        ("4.2.1.0", SnmpValue::Gauge32(244)),
        ("4.2.2.0", SnmpValue::Gauge32(50)),
        ("4.2.3.0", SnmpValue::Gauge32(31)),
    ]);
    let out = run("snmp_ups", json!({}), &f).await;
    for (key, want) in [
        ("charge_pct", 100.0),
        ("battery_temp_c", 21.0),
        ("runtime_min", 126.0),
        ("battery_voltage", 27.0),
        ("input_voltage", 244.0),
        ("input_hz", 50.0),
        ("output_hz", 50.0),
        ("load_pct", 31.0),
    ] {
        assert!((value(&out, key) - want).abs() < 1e-9, "{key}");
    }
}

#[tokio::test]
async fn a_zero_battery_temperature_is_not_a_reading() {
    // Several UPS agents answer 0 for a battery without a probe (seen on recordings of Eaton and
    // Dell units, see docs/sensors/snmp-ups.md).
    let (f, snmp) = ups(false, 2);
    snmp.set("1.3.6.1.2.1.33.1.2.7.0", SnmpValue::Integer(0));
    let out = run("snmp_ups", json!({}), &f).await;
    assert!(is_unknown(&out, "battery_temp_c"));
}

#[tokio::test]
async fn an_agent_with_neither_mib_is_not_a_ups() {
    let (f, _) = agent();
    let (k, m) = failure(&run("snmp_ups", json!({}), &f).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("PowerNet"), "{m}");
}

#[tokio::test]
async fn load_is_the_busiest_phase_even_when_the_agent_omits_the_line_count() {
    // A three-phase UPS whose agent has no upsOutputNumLines, as one recorded Eaton unit has
    // none: percent load 7, 19 and 29 on lines 1 to 3.
    let (f, snmp) = ups(false, 2);
    snmp.remove("1.3.6.1.2.1.33.1.4.3.0");
    snmp.set("1.3.6.1.2.1.33.1.4.4.1.5.1", SnmpValue::Integer(7));
    snmp.set("1.3.6.1.2.1.33.1.4.4.1.5.2", SnmpValue::Integer(19));
    snmp.set("1.3.6.1.2.1.33.1.4.4.1.5.3", SnmpValue::Integer(29));
    let out = run("snmp_ups", json!({}), &f).await;
    assert_eq!(value(&out, "load_pct"), 29.0);
}
