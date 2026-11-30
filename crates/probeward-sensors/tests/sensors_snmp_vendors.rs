//! The vendor SNMP sensors against agents built from the vendors' MIB definitions: hardware
//! health (Cisco, Dell, HPE, NetApp, Synology, QNAP and the standard entity sensors), Cisco
//! class-based QoS, printers, and temperature and humidity probes. The values are invented;
//! the object identifiers and the meaning of the numbers are the MIBs'. Recordings of real
//! devices are replayed in `snmpsim_live.rs`.

mod common;

use common::*;
use probeward_model::{FailureKind, Health};
use probeward_sensors::proto::snmp::SnmpValue;
use probeward_sensors::testing::{FakeSnmp, Fakes, snmp_v2c, ssh_password};
use probeward_sensors::{PollOutput, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

fn int(v: i64) -> SnmpValue {
    SnmpValue::Integer(v)
}

fn txt(s: &str) -> SnmpValue {
    SnmpValue::OctetString(s.as_bytes().to_vec())
}

fn agent() -> (Fakes, Arc<FakeSnmp>) {
    let snmp = Arc::new(FakeSnmp::new([]));
    let mut f = Fakes::new();
    f.snmp = snmp.clone();
    (f, snmp)
}

async fn run(kind: &str, params: Value, f: &Fakes) -> PollOutput {
    run_at(kind, params, f, 0, None).await
}

async fn run_at(
    kind: &str,
    params: Value,
    f: &Fakes,
    secs: i64,
    prev: Option<Value>,
) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(snmp_v2c()), at(secs)), prev)
        .await
}

fn put(a: &FakeSnmp, rows: &[(&str, SnmpValue)]) {
    for (o, v) in rows {
        a.set(o, v.clone());
    }
}

fn ch(out: &PollOutput, key: &str) -> Option<f64> {
    channels(out).get(key).copied().flatten()
}

#[tokio::test]
async fn the_vendor_sensors_need_an_snmp_credential() {
    let (f, _) = agent();
    let cases = [
        ("snmp_hardware", json!({"vendor": "cisco"})),
        (
            "snmp_cisco_qos",
            json!({"interface": "Gi0/1", "class": "VOICE"}),
        ),
        ("snmp_printer", json!({})),
        ("snmp_environment", json!({})),
    ];
    for (kind, p) in cases {
        let wrong = build(kind, p.clone())
            .poll(&f.ctx(Some(ssh_password()), t0()), None)
            .await;
        assert_eq!(failure(&wrong).0, FailureKind::Config, "{kind}");
        let none = build(kind, p).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(failure(&none).0, FailureKind::Config, "{kind}");
    }
}

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    assert!(
        r.validate("snmp_hardware", &json!({})).is_err(),
        "vendor is required"
    );
    assert!(
        r.validate("snmp_hardware", &json!({"vendor": "acme"}))
            .is_err()
    );
    assert!(
        r.validate("snmp_hardware", &json!({"vendor": "dell", "port": 0}))
            .is_err()
    );
    assert!(
        r.validate("snmp_hardware", &json!({"vendor": "dell", "extra": 1}))
            .is_err()
    );
    assert!(
        r.validate("snmp_cisco_qos", &json!({"interface": "", "class": "A"}))
            .is_err()
    );
    assert!(
        r.validate("snmp_cisco_qos", &json!({"interface": "Gi0/1"}))
            .is_err()
    );
    assert!(
        r.validate(
            "snmp_cisco_qos",
            &json!({"interface": "Gi0/1", "class": "A", "direction": "sideways"})
        )
        .is_err()
    );
    assert!(
        r.validate("snmp_environment", &json!({"source": "magic"}))
            .is_err()
    );
    assert!(
        r.validate("snmp_environment", &json!({"probe_contains": ""}))
            .is_err()
    );
    assert!(
        r.validate("snmp_printer", &json!({"supply_channels": "yes"}))
            .is_err()
    );
    // Identity: the same thing monitored is the same identity.
    let id = |k: &str, p: Value| r.identity_key(k, &p).expect("identity");
    assert_eq!(
        id("snmp_hardware", json!({"vendor": "dell"})),
        id("snmp_hardware", json!({"vendor": "dell", "port": 1161}))
    );
    assert_ne!(
        id("snmp_hardware", json!({"vendor": "dell"})),
        id("snmp_hardware", json!({"vendor": "hpe"}))
    );
    assert_ne!(
        id(
            "snmp_cisco_qos",
            json!({"interface": "Gi0/1", "class": "A"})
        ),
        id(
            "snmp_cisco_qos",
            json!({"interface": "Gi0/1", "class": "B"})
        )
    );
}

// ----------------------------------------------------------------------------- hardware

fn cisco_envmon(a: &FakeSnmp) {
    put(
        a,
        &[
            ("1.3.6.1.4.1.9.9.13.1.1.0", int(7)),
            // Temperatures: description, value, state.
            ("1.3.6.1.4.1.9.9.13.1.3.1.2.1", txt("Chassis inlet")),
            ("1.3.6.1.4.1.9.9.13.1.3.1.3.1", SnmpValue::Gauge32(31)),
            ("1.3.6.1.4.1.9.9.13.1.3.1.6.1", int(1)),
            ("1.3.6.1.4.1.9.9.13.1.3.1.2.2", txt("CPU")),
            ("1.3.6.1.4.1.9.9.13.1.3.1.3.2", SnmpValue::Gauge32(58)),
            ("1.3.6.1.4.1.9.9.13.1.3.1.6.2", int(1)),
            // Fans: description, state.
            ("1.3.6.1.4.1.9.9.13.1.4.1.2.1", txt("Fan tray 1")),
            ("1.3.6.1.4.1.9.9.13.1.4.1.3.1", int(1)),
            ("1.3.6.1.4.1.9.9.13.1.4.1.2.2", txt("Fan tray 2")),
            ("1.3.6.1.4.1.9.9.13.1.4.1.3.2", int(1)),
            // Supplies.
            ("1.3.6.1.4.1.9.9.13.1.5.1.2.1", txt("Power supply 1")),
            ("1.3.6.1.4.1.9.9.13.1.5.1.3.1", int(1)),
            ("1.3.6.1.4.1.9.9.13.1.5.1.2.2", txt("Power supply 2")),
            ("1.3.6.1.4.1.9.9.13.1.5.1.3.2", int(5)),
            // Voltage in millivolts.
            ("1.3.6.1.4.1.9.9.13.1.2.1.2.1", txt("+3.3V")),
            ("1.3.6.1.4.1.9.9.13.1.2.1.3.1", int(3310)),
            ("1.3.6.1.4.1.9.9.13.1.2.1.7.1", int(1)),
        ],
    );
}

#[tokio::test]
async fn cisco_environment_monitor_states_become_one_status() {
    let (f, snmp) = agent();
    cisco_envmon(&snmp);
    let out = run("snmp_hardware", json!({"vendor": "cisco"}), &f).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(ch(&out, "status"), Some(1.0));
    assert_eq!(ch(&out, "temperature_max_c"), Some(58.0));
    assert_eq!(ch(&out, "fan_problems"), Some(0.0));
    assert_eq!(
        ch(&out, "power_problems"),
        Some(0.0),
        "a supply that is not present is not a fault"
    );
    assert_eq!(ch(&out, "voltage_problems"), Some(0.0));
    assert_eq!(ch(&out, "disk_problems"), None);
    assert!(
        message(&out).starts_with("all well: 2 fans"),
        "{}",
        message(&out)
    );
    assert_channels_declared("snmp_hardware", &out);

    // A fan fails and a temperature goes to warning.
    snmp.set("1.3.6.1.4.1.9.9.13.1.4.1.3.2", int(6));
    snmp.set("1.3.6.1.4.1.9.9.13.1.3.1.6.2", int(2));
    let bad = run("snmp_hardware", json!({"vendor": "cisco"}), &f).await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    assert_eq!(ch(&bad, "status"), Some(3.0));
    assert_eq!(ch(&bad, "fan_problems"), Some(1.0));
    assert!(
        message(&bad).contains("Fan tray 2 (critical)"),
        "{}",
        message(&bad)
    );
    assert!(message(&bad).contains("CPU (warning)"), "{}", message(&bad));
}

#[tokio::test]
async fn entity_sensors_are_scaled_and_cisco_thresholds_raise_the_status() {
    let (f, snmp) = agent();
    let cisco = "1.3.6.1.4.1.9.9.91.1.1.1.1";
    put(
        &snmp,
        &[
            // entity 1001: a temperature of 41.5 C (value 415, precision 1, scale units)
            (&format!("{cisco}.1.1001"), int(8)),
            (&format!("{cisco}.2.1001"), int(9)),
            (&format!("{cisco}.3.1001"), int(1)),
            (&format!("{cisco}.4.1001"), int(415)),
            (&format!("{cisco}.5.1001"), int(1)),
            // entity 1002: a fan at 5200 rpm
            (&format!("{cisco}.1.1002"), int(10)),
            (&format!("{cisco}.2.1002"), int(9)),
            (&format!("{cisco}.3.1002"), int(0)),
            (&format!("{cisco}.4.1002"), int(5200)),
            (&format!("{cisco}.5.1002"), int(1)),
            // entity 1003: a voltage in millivolts, not operational
            (&format!("{cisco}.1.1003"), int(4)),
            (&format!("{cisco}.2.1003"), int(8)),
            (&format!("{cisco}.3.1003"), int(0)),
            (&format!("{cisco}.4.1003"), int(12000)),
            (&format!("{cisco}.5.1003"), int(3)),
            // entity 1004 reports "unavailable": no part
            (&format!("{cisco}.1.1004"), int(8)),
            (&format!("{cisco}.5.1004"), int(2)),
            (
                "1.3.6.1.2.1.47.1.1.1.1.7.1001",
                txt("Chassis Temperature Sensor"),
            ),
            ("1.3.6.1.2.1.47.1.1.1.1.2.1002", txt("Fan sensor")),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "cisco"}), &f).await;
    assert_eq!(ch(&out, "temperature_max_c"), Some(41.5));
    assert_eq!(ch(&out, "voltage_problems"), Some(1.0));
    assert_eq!(ch(&out, "fan_problems"), Some(0.0));
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("Sensor 1003 (critical)"),
        "{}",
        message(&out)
    );

    // Repair the voltage; a crossed critical threshold on the temperature takes its place.
    snmp.set(&format!("{cisco}.5.1003"), int(1));
    let th = "1.3.6.1.4.1.9.9.91.1.2.1.1";
    put(
        &snmp,
        &[
            (&format!("{th}.2.1001.1"), int(30)),
            (&format!("{th}.5.1001.1"), int(1)),
            (&format!("{th}.2.1002.1"), int(10)),
            (&format!("{th}.5.1002.1"), int(2)),
        ],
    );
    let hot = run("snmp_hardware", json!({"vendor": "cisco"}), &f).await;
    assert_eq!(verdict(&hot), Some(Health::Down));
    assert!(
        message(&hot).contains("Chassis Temperature Sensor (critical)"),
        "{}",
        message(&hot)
    );
    assert_eq!(
        ch(&hot, "fan_problems"),
        Some(0.0),
        "a threshold not crossed is nothing"
    );
}

#[tokio::test]
async fn the_standard_entity_sensor_table_serves_any_vendor() {
    let (f, snmp) = agent();
    let std = "1.3.6.1.2.1.99.1.1.1";
    put(
        &snmp,
        &[
            (&format!("{std}.1.7"), int(8)),
            (&format!("{std}.2.7"), int(9)),
            (&format!("{std}.3.7"), int(0)),
            (&format!("{std}.4.7"), int(36)),
            (&format!("{std}.5.7"), int(1)),
            ("1.3.6.1.2.1.47.1.1.1.1.7.7", txt("Switch Temp")),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "entity"}), &f).await;
    assert_eq!(ch(&out, "temperature_max_c"), Some(36.0));
    assert_eq!(ch(&out, "status"), Some(1.0));
    // The Cisco vendor falls back to the same table.
    let cisco = run("snmp_hardware", json!({"vendor": "cisco"}), &f).await;
    assert_eq!(ch(&cisco, "temperature_max_c"), Some(36.0));
}

#[tokio::test]
async fn a_device_without_the_vendors_objects_says_so_and_a_dead_one_times_out() {
    let (f, snmp) = agent();
    put(&snmp, &[("1.3.6.1.2.1.1.1.0", txt("something else"))]);
    for v in [
        "cisco", "dell", "hpe", "netapp", "synology", "qnap", "entity",
    ] {
        let out = run("snmp_hardware", json!({"vendor": v}), &f).await;
        let (kind, text) = failure(&out);
        assert_eq!(kind, FailureKind::Protocol, "{v}");
        assert!(text.contains("hardware objects"), "{v}: {text}");
    }
    snmp.fail_with(Some(probeward_sensors::ProtoError::timeout(
        "no SNMP answer",
    )));
    let out = run("snmp_hardware", json!({"vendor": "dell"}), &f).await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
}

#[tokio::test]
async fn dell_idrac_chassis_and_disks() {
    let (f, snmp) = agent();
    let c = "1.3.6.1.4.1.674.10892.5.4";
    put(
        &snmp,
        &[
            ("1.3.6.1.4.1.674.10892.5.2.1.0", int(4)),
            // Temperature probes: status, reading in tenths of a degree, location name.
            (&format!("{c}.700.20.1.5.1.1"), int(3)),
            (&format!("{c}.700.20.1.6.1.1"), int(235)),
            (
                &format!("{c}.700.20.1.8.1.1"),
                txt("System Board Inlet Temp"),
            ),
            (&format!("{c}.700.20.1.5.1.2"), int(4)),
            (&format!("{c}.700.20.1.6.1.2"), int(790)),
            (&format!("{c}.700.20.1.8.1.2"), txt("CPU1 Temp")),
            // Fans.
            (&format!("{c}.700.12.1.5.1.1"), int(3)),
            (&format!("{c}.700.12.1.6.1.1"), int(8160)),
            (&format!("{c}.700.12.1.8.1.1"), txt("System Board Fan1")),
            (&format!("{c}.700.12.1.5.1.2"), int(10)),
            (&format!("{c}.700.12.1.6.1.2"), int(0)),
            (&format!("{c}.700.12.1.8.1.2"), txt("System Board Fan2")),
            // Power supplies use the object status scale.
            (&format!("{c}.600.12.1.5.1.1"), int(3)),
            (&format!("{c}.600.12.1.8.1.1"), txt("PS1 Status")),
            (&format!("{c}.600.12.1.5.1.2"), int(5)),
            (&format!("{c}.600.12.1.8.1.2"), txt("PS2 Status")),
            // Voltage in millivolts.
            (&format!("{c}.600.20.1.5.1.1"), int(3)),
            (&format!("{c}.600.20.1.6.1.1"), int(3300)),
            // Physical disks and a virtual disk.
            (
                "1.3.6.1.4.1.674.10892.5.5.1.20.130.4.1.2.1",
                txt("Physical Disk 0:1:0"),
            ),
            ("1.3.6.1.4.1.674.10892.5.5.1.20.130.4.1.24.1", int(3)),
            (
                "1.3.6.1.4.1.674.10892.5.5.1.20.140.1.1.2.1",
                txt("Virtual Disk 0"),
            ),
            ("1.3.6.1.4.1.674.10892.5.5.1.20.140.1.1.20.1", int(4)),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "dell"}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(ch(&out, "temperature_max_c"), Some(79.0));
    assert_eq!(ch(&out, "fan_problems"), Some(1.0));
    assert_eq!(ch(&out, "power_problems"), Some(1.0));
    assert_eq!(ch(&out, "voltage_problems"), Some(0.0));
    assert_eq!(ch(&out, "disk_problems"), Some(1.0));
    let m = message(&out);
    for want in [
        "System Board Fan2 (critical)",
        "PS2 Status (critical)",
        "CPU1 Temp (warning)",
    ] {
        assert!(m.contains(want) || m.contains("more"), "{want} not in {m}");
    }

    // The older OpenManage layout, one level up, when there is no iDRAC.
    let (f2, old) = agent();
    put(
        &old,
        &[
            ("1.3.6.1.4.1.674.10892.1.200.10.1.2.1", int(3)),
            ("1.3.6.1.4.1.674.10892.1.700.20.1.5.1.1", int(3)),
            ("1.3.6.1.4.1.674.10892.1.700.20.1.6.1.1", int(300)),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "dell"}), &f2).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(ch(&out, "temperature_max_c"), Some(30.0));
}

#[tokio::test]
async fn hpe_conditions_for_temperatures_fans_power_and_drives() {
    let (f, snmp) = agent();
    let h = "1.3.6.1.4.1.232.6";
    let da = "1.3.6.1.4.1.232.3";
    put(
        &snmp,
        &[
            (&format!("{h}.1.3.0"), int(3)),
            // Temperature: locale cpu(6), 61 C, condition ok.
            (&format!("{h}.2.6.8.1.3.0.1"), int(6)),
            (&format!("{h}.2.6.8.1.4.0.1"), int(61)),
            (&format!("{h}.2.6.8.1.6.0.1"), int(2)),
            // A sensor with no reading: 0 C is no temperature.
            (&format!("{h}.2.6.8.1.3.0.2"), int(11)),
            (&format!("{h}.2.6.8.1.4.0.2"), int(0)),
            (&format!("{h}.2.6.8.1.6.0.2"), int(2)),
            // Fans: one present and degraded, one absent.
            (&format!("{h}.2.6.7.1.3.0.1"), int(3)),
            (&format!("{h}.2.6.7.1.4.0.1"), int(3)),
            (&format!("{h}.2.6.7.1.9.0.1"), int(3)),
            (&format!("{h}.2.6.7.1.3.0.2"), int(3)),
            (&format!("{h}.2.6.7.1.4.0.2"), int(2)),
            (&format!("{h}.2.6.7.1.9.0.2"), int(4)),
            // Power supplies.
            (&format!("{h}.2.9.3.1.3.0.1"), int(3)),
            (&format!("{h}.2.9.3.1.4.0.1"), int(2)),
            (&format!("{h}.2.9.3.1.3.0.2"), int(3)),
            (&format!("{h}.2.9.3.1.4.0.2"), int(4)),
            // Array: a logical drive ok, a physical drive failed.
            (&format!("{da}.2.3.1.1.11.0.1"), int(2)),
            (&format!("{da}.2.5.1.1.37.0.0"), int(2)),
            (&format!("{da}.2.5.1.1.37.0.1"), int(4)),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "hpe"}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(ch(&out, "temperature_max_c"), Some(61.0));
    assert_eq!(
        ch(&out, "fan_problems"),
        Some(1.0),
        "the absent fan is not counted"
    );
    assert_eq!(ch(&out, "power_problems"), Some(1.0));
    assert_eq!(ch(&out, "disk_problems"), Some(1.0));
    let m = message(&out);
    assert!(m.contains("Fan system 0.1 (warning)"), "{m}");
    assert!(
        m.contains("Physical drive 0.1 (critical)") || m.contains("more"),
        "{m}"
    );
}

#[tokio::test]
async fn netapp_scalars() {
    let (f, snmp) = agent();
    let m = "1.3.6.1.4.1.789.1.2";
    put(
        &snmp,
        &[
            (&format!("{m}.2.4.0"), int(3)),
            (&format!("{m}.4.1.0"), int(1)),
            (&format!("{m}.4.2.0"), int(0)),
            (&format!("{m}.4.4.0"), int(0)),
            (&format!("{m}.5.1.0"), int(1)),
            ("1.3.6.1.4.1.789.1.6.4.1.0", int(24)),
            ("1.3.6.1.4.1.789.1.6.4.7.0", int(0)),
        ],
    );
    let ok = run("snmp_hardware", json!({"vendor": "netapp"}), &f).await;
    assert_eq!(verdict(&ok), None, "{}", message(&ok));
    assert_eq!(ch(&ok, "fan_problems"), Some(0.0));
    assert_eq!(ch(&ok, "disk_problems"), Some(0.0));
    snmp.set(&format!("{m}.2.4.0"), int(4));
    snmp.set(&format!("{m}.4.2.0"), int(2));
    snmp.set("1.3.6.1.4.1.789.1.6.4.7.0", int(1));
    let bad = run("snmp_hardware", json!({"vendor": "netapp"}), &f).await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    assert_eq!(ch(&bad, "fan_problems"), Some(1.0));
    assert!(
        message(&bad).contains("1 of 24 disks failed"),
        "{}",
        message(&bad)
    );
}

#[tokio::test]
async fn synology_system_disks_and_volumes() {
    let (f, snmp) = agent();
    let s = "1.3.6.1.4.1.6574";
    put(
        &snmp,
        &[
            (&format!("{s}.1.1.0"), int(1)),
            (&format!("{s}.1.2.0"), int(38)),
            (&format!("{s}.1.3.0"), int(1)),
            (&format!("{s}.1.4.1.0"), int(1)),
            (&format!("{s}.1.4.2.0"), int(1)),
            (&format!("{s}.2.1.1.2.0"), txt("Disk 1")),
            (&format!("{s}.2.1.1.5.0"), int(1)),
            (&format!("{s}.2.1.1.6.0"), int(34)),
            (&format!("{s}.2.1.1.13.0"), int(1)),
            (&format!("{s}.2.1.1.2.1"), txt("Disk 2")),
            (&format!("{s}.2.1.1.5.1"), int(1)),
            (&format!("{s}.2.1.1.6.1"), int(51)),
            (&format!("{s}.2.1.1.13.1"), int(2)),
            (&format!("{s}.3.1.1.2.0"), txt("Volume 1")),
            (&format!("{s}.3.1.1.3.0"), int(1)),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "synology"}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Warning), "{}", message(&out));
    assert_eq!(ch(&out, "temperature_max_c"), Some(38.0));
    assert_eq!(ch(&out, "disk_temperature_max_c"), Some(51.0));
    assert_eq!(ch(&out, "disk_problems"), Some(1.0));
    assert!(
        message(&out).contains("Disk 2 (warning)"),
        "{}",
        message(&out)
    );
    // The volume loses a disk.
    snmp.set(&format!("{s}.3.1.1.3.0"), int(11));
    let degraded = run("snmp_hardware", json!({"vendor": "synology"}), &f).await;
    assert_eq!(ch(&degraded, "disk_problems"), Some(2.0));
    snmp.set(&format!("{s}.3.1.1.3.0"), int(12));
    let crashed = run("snmp_hardware", json!({"vendor": "synology"}), &f).await;
    assert_eq!(verdict(&crashed), Some(Health::Down));
}

#[tokio::test]
async fn qnap_current_and_older_objects() {
    let (f, snmp) = agent();
    let c = "1.3.6.1.4.1.24681.1.4.1.1.1.1";
    put(
        &snmp,
        &[
            (&format!("{c}.1.2.1.6.1"), txt("NAS")),
            (&format!("{c}.1.2.1.7.1"), int(33)),
            (&format!("{c}.4.2.0"), int(47)),
            (&format!("{c}.2.2.1.4.1"), int(0)),
            (&format!("{c}.2.2.1.5.1"), int(4500)),
            (&format!("{c}.2.2.1.4.2"), int(-1)),
            (&format!("{c}.3.2.1.4.1"), int(0)),
            (&format!("{c}.5.2.1.5.1"), int(0)),
            (&format!("{c}.5.2.1.6.1"), int(31)),
            (&format!("{c}.5.2.1.8.1"), txt("ST4000")),
            (&format!("{c}.5.2.1.5.2"), int(1)),
            (&format!("{c}.5.2.1.6.2"), int(44)),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "qnap"}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(ch(&out, "temperature_max_c"), Some(47.0));
    assert_eq!(ch(&out, "disk_temperature_max_c"), Some(44.0));
    assert_eq!(ch(&out, "fan_problems"), Some(1.0));
    assert_eq!(ch(&out, "disk_problems"), Some(1.0));

    // An older firmware: text values in the first generation of the MIB.
    let (f2, old) = agent();
    let o = "1.3.6.1.4.1.24681.1.2";
    put(
        &old,
        &[
            (&format!("{o}.6.0"), txt("36 C/96 F")),
            (&format!("{o}.11.1.2.1"), txt("HDD1")),
            (&format!("{o}.11.1.3.1"), txt("28 C/82 F")),
            (&format!("{o}.11.1.4.1"), int(0)),
            (&format!("{o}.11.1.7.1"), txt("GOOD")),
            (&format!("{o}.11.1.2.2"), txt("HDD2")),
            (&format!("{o}.11.1.4.2"), int(-5)),
            (&format!("{o}.11.1.2.3"), txt("HDD3")),
            (&format!("{o}.11.1.3.3"), txt("30 C/86 F")),
            (&format!("{o}.11.1.4.3"), int(0)),
            (&format!("{o}.11.1.7.3"), txt("Warning")),
            (&format!("{o}.15.1.2.1"), txt("System Fan 1")),
            (&format!("{o}.15.1.3.1"), txt("1850 RPM")),
        ],
    );
    let out = run("snmp_hardware", json!({"vendor": "qnap"}), &f2).await;
    assert_eq!(verdict(&out), Some(Health::Warning), "{}", message(&out));
    assert_eq!(ch(&out, "temperature_max_c"), Some(36.0));
    assert_eq!(ch(&out, "disk_temperature_max_c"), Some(30.0));
    assert_eq!(
        ch(&out, "disk_problems"),
        Some(1.0),
        "the empty bay is not a disk"
    );
    assert_eq!(ch(&out, "fan_problems"), Some(0.0));
}

// ------------------------------------------------------------------------------- Cisco QoS

fn cisco_qos(a: &FakeSnmp) {
    let q = "1.3.6.1.4.1.9.9.166.1";
    put(
        a,
        &[
            ("1.3.6.1.2.1.31.1.1.1.1.7", txt("GigabitEthernet0/1")),
            ("1.3.6.1.2.1.31.1.1.1.1.8", txt("GigabitEthernet0/2")),
            // The output policy of ifIndex 7 is policy 4242; ifIndex 8 has an input policy.
            (&format!("{q}.2.1.1.1.7.2"), SnmpValue::Gauge32(4242)),
            (&format!("{q}.2.1.1.1.8.1"), SnmpValue::Gauge32(77)),
            // Objects of policy 4242: 1 policy map, 2 class VOICE, 3 class class-default; and a
            // match statement (type 3) that is not a class.
            (&format!("{q}.5.1.1.2.4242.1"), SnmpValue::Gauge32(10)),
            (&format!("{q}.5.1.1.3.4242.1"), int(1)),
            (&format!("{q}.5.1.1.2.4242.2"), SnmpValue::Gauge32(20)),
            (&format!("{q}.5.1.1.3.4242.2"), int(2)),
            (&format!("{q}.5.1.1.2.4242.3"), SnmpValue::Gauge32(30)),
            (&format!("{q}.5.1.1.3.4242.3"), int(2)),
            (&format!("{q}.5.1.1.2.4242.4"), SnmpValue::Gauge32(40)),
            (&format!("{q}.5.1.1.3.4242.4"), int(3)),
            (&format!("{q}.7.1.1.1.20"), txt("VOICE")),
            (&format!("{q}.7.1.1.1.30"), txt("class-default")),
            // Statistics of object 2 (VOICE): rates in bit/s and 64-bit drop counters.
            (
                &format!("{q}.15.1.1.7.4242.2"),
                SnmpValue::Gauge32(2_000_000),
            ),
            (
                &format!("{q}.15.1.1.11.4242.2"),
                SnmpValue::Gauge32(1_900_000),
            ),
            (
                &format!("{q}.15.1.1.18.4242.2"),
                SnmpValue::Gauge32(100_000),
            ),
            (
                &format!("{q}.15.1.1.14.4242.2"),
                SnmpValue::Counter64(1_000),
            ),
            (&format!("{q}.15.1.1.21.4242.2"), SnmpValue::Counter64(10)),
            // And of class-default.
            (&format!("{q}.15.1.1.7.4242.3"), SnmpValue::Gauge32(500_000)),
            (
                &format!("{q}.15.1.1.11.4242.3"),
                SnmpValue::Gauge32(500_000),
            ),
            (&format!("{q}.15.1.1.18.4242.3"), SnmpValue::Gauge32(0)),
        ],
    );
}

#[tokio::test]
async fn a_class_of_a_service_policy_gives_rates_drops_and_a_drop_rate() {
    let (f, snmp) = agent();
    cisco_qos(&snmp);
    let p = json!({"interface": "GigabitEthernet0/1", "class": "VOICE"});
    let first = run_at("snmp_cisco_qos", p.clone(), &f, 0, None).await;
    assert_eq!(ch(&first, "pre_policy_bps"), Some(2_000_000.0));
    assert_eq!(ch(&first, "post_policy_bps"), Some(1_900_000.0));
    assert_eq!(ch(&first, "drop_bps"), Some(100_000.0));
    assert_eq!(ch(&first, "drop_pct"), Some(5.0));
    assert_eq!(
        ch(&first, "dropped_packets_ps"),
        None,
        "no rate on the first poll"
    );
    assert_channels_declared("snmp_cisco_qos", &first);
    assert!(
        message(&first).contains("VOICE on GigabitEthernet0/1 output"),
        "{}",
        message(&first)
    );

    snmp.set(
        "1.3.6.1.4.1.9.9.166.1.15.1.1.14.4242.2",
        SnmpValue::Counter64(1_600),
    );
    let second = run_at("snmp_cisco_qos", p.clone(), &f, 60, first.state.clone()).await;
    assert_eq!(ch(&second, "dropped_packets_ps"), Some(10.0));

    // The default class, and a class name in another case.
    let d = run(
        "snmp_cisco_qos",
        json!({"interface": "GigabitEthernet0/1", "class": "CLASS-DEFAULT"}),
        &f,
    )
    .await;
    assert_eq!(ch(&d, "drop_pct"), Some(0.0));
    // The input policy of the other interface.
    snmp.set("1.3.6.1.4.1.9.9.166.1.5.1.2.77.1", SnmpValue::Gauge32(10));
    snmp.set("1.3.6.1.4.1.9.9.166.1.5.1.1.3.77.1", int(2));
    snmp.set("1.3.6.1.4.1.9.9.166.1.5.1.1.2.77.1", SnmpValue::Gauge32(30));
    snmp.set("1.3.6.1.4.1.9.9.166.1.15.1.1.7.77.1", SnmpValue::Gauge32(9));
    let input = run(
        "snmp_cisco_qos",
        json!({"interface": "GigabitEthernet0/2", "direction": "input", "class": "class-default"}),
        &f,
    )
    .await;
    assert_eq!(ch(&input, "pre_policy_bps"), Some(9.0));
}

#[tokio::test]
async fn qos_failures_say_what_is_missing_and_what_is_there() {
    let (f, snmp) = agent();
    cisco_qos(&snmp);
    let miss = |p: Value| async {
        let out = run("snmp_cisco_qos", p, &f).await;
        failure(&out)
    };
    let (k, m) = miss(json!({"interface": "Loopback9", "class": "VOICE"})).await;
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no interface named"), "{m}");
    let (_, m) = miss(json!({"interface": "GigabitEthernet0/2", "class": "VOICE"})).await;
    assert!(
        m.contains("no service policy") && m.contains("output"),
        "{m}"
    );
    let (_, m) = miss(json!({"interface": "GigabitEthernet0/1", "class": "VIDEO"})).await;
    assert!(
        m.contains("VOICE") && m.contains("class-default") && m.contains("VIDEO"),
        "{m}"
    );
    // A class the device lists but has not counted yet.
    snmp.remove_subtree("1.3.6.1.4.1.9.9.166.1.15.1.1");
    let (_, m) = miss(json!({"interface": "GigabitEthernet0/1", "class": "VOICE"})).await;
    assert!(m.contains("no statistics"), "{m}");
    // Two interfaces of one name cannot be told apart.
    snmp.set("1.3.6.1.2.1.31.1.1.1.1.9", txt("GigabitEthernet0/1"));
    let (_, m) = miss(json!({"interface": "GigabitEthernet0/1", "class": "VOICE"})).await;
    assert!(m.contains("2 interfaces are named"), "{m}");
}

// --------------------------------------------------------------------------------- printer

#[tokio::test]
async fn a_printer_reports_supplies_waste_paper_alerts_and_pages() {
    let (f, snmp) = agent();
    let s = "1.3.6.1.2.1.43.11.1.1";
    put(
        &snmp,
        &[
            ("1.3.6.1.2.1.25.3.5.1.1.1", int(3)),
            (
                "1.3.6.1.2.1.25.3.5.1.2.1",
                SnmpValue::OctetString(vec![0x20]),
            ),
            ("1.3.6.1.2.1.25.3.2.1.5.1", int(3)),
            // Black toner 12 %, cyan 80 %, a waste container 90 % full, one with no number.
            (&format!("{s}.4.1.1"), int(3)),
            (&format!("{s}.6.1.1"), txt("Black Toner")),
            (&format!("{s}.8.1.1"), int(100)),
            (&format!("{s}.9.1.1"), int(12)),
            (&format!("{s}.4.1.2"), int(3)),
            (&format!("{s}.6.1.2"), txt("Cyan Toner")),
            (&format!("{s}.8.1.2"), int(100)),
            (&format!("{s}.9.1.2"), int(80)),
            (&format!("{s}.4.1.3"), int(4)),
            (&format!("{s}.6.1.3"), txt("Waste Toner Box")),
            (&format!("{s}.8.1.3"), int(200)),
            (&format!("{s}.9.1.3"), int(180)),
            (&format!("{s}.4.1.4"), int(3)),
            (&format!("{s}.6.1.4"), txt("Fuser")),
            (&format!("{s}.8.1.4"), int(-2)),
            (&format!("{s}.9.1.4"), int(-3)),
            // Alerts: one warning, one critical.
            ("1.3.6.1.2.1.43.18.1.1.2.1.1", int(4)),
            ("1.3.6.1.2.1.43.18.1.1.8.1.1", txt("Low toner: black")),
            ("1.3.6.1.2.1.43.18.1.1.2.1.2", int(3)),
            ("1.3.6.1.2.1.43.18.1.1.8.1.2", txt("Tray 2 empty")),
            // Trays: 40 of 500 sheets, and one that does not know.
            ("1.3.6.1.2.1.43.8.2.1.9.1.1", int(500)),
            ("1.3.6.1.2.1.43.8.2.1.10.1.1", int(40)),
            ("1.3.6.1.2.1.43.8.2.1.9.1.2", int(250)),
            ("1.3.6.1.2.1.43.8.2.1.10.1.2", int(-2)),
            ("1.3.6.1.2.1.43.10.2.1.4.1.1", SnmpValue::Counter32(48_211)),
        ],
    );
    let out = run("snmp_printer", json!({}), &f).await;
    assert_eq!(verdict(&out), Some(Health::Warning), "{}", message(&out));
    assert_eq!(ch(&out, "supply_min_pct"), Some(12.0));
    assert_eq!(ch(&out, "waste_max_pct"), Some(90.0));
    assert_eq!(ch(&out, "paper_min_pct"), Some(8.0));
    assert_eq!(ch(&out, "alerts_critical"), Some(1.0));
    assert_eq!(ch(&out, "alerts_warning"), Some(1.0));
    assert_eq!(ch(&out, "pages_total"), Some(48_211.0));
    assert_eq!(ch(&out, "printer_status"), Some(3.0));
    assert_eq!(
        ch(&out, "supply_4"),
        None,
        "a level that is not a number is unknown"
    );
    assert_eq!(ch(&out, "supply_1"), Some(12.0));
    let d = descriptors(&out);
    assert_eq!(
        d["supply_1"],
        ("Black Toner level".to_owned(), "%".to_owned())
    );
    assert_eq!(d["supply_3"].0, "Waste Toner Box full");
    assert!(
        message(&out).contains("lowest supply 12%"),
        "{}",
        message(&out)
    );
    assert!(message(&out).contains("low toner"), "{}", message(&out));

    // The channels a template declares are all there; the per-supply ones are described.
    for key in channels(&out)
        .keys()
        .filter(|k| !k.starts_with("supply_") || k.as_str() == "supply_min_pct")
    {
        assert!(
            probeward_sensors::templates::Templates::load_embedded()
                .expect("templates")
                .channel("snmp_printer", key)
                .is_some(),
            "{key}"
        );
    }

    // Without per-supply channels.
    let lean = run("snmp_printer", json!({"supply_channels": false}), &f).await;
    assert!(!channels(&lean).contains_key("supply_1"));

    // Down is Down.
    snmp.set("1.3.6.1.2.1.25.3.2.1.5.1", int(5));
    let down = run("snmp_printer", json!({}), &f).await;
    assert_eq!(verdict(&down), Some(Health::Down));
}

#[tokio::test]
async fn a_device_that_is_not_a_printer_says_so() {
    let (f, snmp) = agent();
    put(&snmp, &[("1.3.6.1.2.1.1.1.0", txt("a switch"))]);
    let out = run("snmp_printer", json!({}), &f).await;
    let (k, m) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no Printer-MIB"), "{m}");
}

// ------------------------------------------------------------------------------ environment

#[tokio::test]
async fn apc_probes_in_celsius_and_fahrenheit() {
    let (f, snmp) = agent();
    let b = "1.3.6.1.4.1.318.1.1.10";
    put(
        &snmp,
        &[
            // An integrated probe on a UPS card, in Fahrenheit, connected, with humidity.
            (&format!("{b}.2.3.2.1.2.1"), txt("Rack 3 top")),
            (&format!("{b}.2.3.2.1.3.1"), int(2)),
            (&format!("{b}.2.3.2.1.4.1"), int(77)),
            (&format!("{b}.2.3.2.1.5.1"), int(2)),
            (&format!("{b}.2.3.2.1.6.1"), int(45)),
            // A probe that is not connected is left out.
            (&format!("{b}.2.3.2.1.2.2"), txt("Probe 2")),
            (&format!("{b}.2.3.2.1.3.2"), int(1)),
            (&format!("{b}.2.3.2.1.4.2"), int(0)),
            // An environment management system: unit Celsius, comms established.
            (&format!("{b}.3.12.11.0"), int(1)),
            (&format!("{b}.3.13.1.1.2.1"), txt("Rack 7 bottom")),
            (&format!("{b}.3.13.1.1.3.1"), int(21)),
            (&format!("{b}.3.13.1.1.6.1"), int(52)),
            (&format!("{b}.3.13.1.1.10.1"), int(2)),
            // A rack PDU sensor, in tenths of a degree, temperature only.
            ("1.3.6.1.4.1.318.1.1.26.10.2.2.1.3.1", txt("PDU temp")),
            ("1.3.6.1.4.1.318.1.1.26.10.2.2.1.5.1", int(1)),
            ("1.3.6.1.4.1.318.1.1.26.10.2.2.1.6.1", int(2)),
            ("1.3.6.1.4.1.318.1.1.26.10.2.2.1.8.1", int(263)),
            ("1.3.6.1.4.1.318.1.1.26.10.2.2.1.10.1", int(99)),
        ],
    );
    let out = run("snmp_environment", json!({}), &f).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(ch(&out, "probes"), Some(3.0));
    assert_eq!(ch(&out, "temperature_max_c"), Some(26.3));
    assert_eq!(ch(&out, "temperature_min_c"), Some(21.0));
    assert_eq!(
        ch(&out, "humidity_max_pct"),
        Some(52.0),
        "the PDU sensor has no humidity element"
    );
    assert_eq!(ch(&out, "humidity_min_pct"), Some(45.0));
    assert_eq!(ch(&out, "probe_iem1_temp_c"), Some(25.0));
    let d = descriptors(&out);
    assert_eq!(
        d["probe_iem1_temp_c"],
        ("Rack 3 top temperature".to_owned(), "°C".to_owned())
    );
    assert_eq!(d["probe_ems1_humidity_pct"].0, "Rack 7 bottom humidity");
    assert!(
        message(&out).starts_with("3 probes, 21.0 to 26.3 °C"),
        "{}",
        message(&out)
    );
    assert_channels_declared_except_probes(&out);

    // One rack of several.
    let one = run("snmp_environment", json!({"probe_contains": "rack 7"}), &f).await;
    assert_eq!(ch(&one, "probes"), Some(1.0));
    assert_eq!(ch(&one, "temperature_max_c"), Some(21.0));
    let none = run("snmp_environment", json!({"probe_contains": "attic"}), &f).await;
    let (k, m) = failure(&none);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("attic"), "{m}");
}

fn assert_channels_declared_except_probes(out: &PollOutput) {
    let templates = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    for key in channels(out).keys().filter(|k| !k.starts_with("probe_")) {
        assert!(
            templates.channel("snmp_environment", key).is_some(),
            "{key}"
        );
    }
}

#[tokio::test]
async fn entity_and_net_snmp_sensors_are_the_fallbacks() {
    let (f, snmp) = agent();
    let std = "1.3.6.1.2.1.99.1.1.1";
    put(
        &snmp,
        &[
            // A temperature in tenths (precision 1) and a humidity; a fan sensor is not a probe.
            (&format!("{std}.1.5"), int(8)),
            (&format!("{std}.2.5"), int(9)),
            (&format!("{std}.3.5"), int(1)),
            (&format!("{std}.4.5"), int(231)),
            (&format!("{std}.5.5"), int(1)),
            (&format!("{std}.1.6"), int(9)),
            (&format!("{std}.2.6"), int(9)),
            (&format!("{std}.3.6"), int(0)),
            (&format!("{std}.4.6"), int(48)),
            (&format!("{std}.5.6"), int(1)),
            (&format!("{std}.1.7"), int(10)),
            (&format!("{std}.4.7"), int(5000)),
            (&format!("{std}.5.7"), int(1)),
            ("1.3.6.1.2.1.47.1.1.1.1.7.5", txt("Inlet")),
            ("1.3.6.1.2.1.47.1.1.1.1.7.6", txt("Inlet humidity")),
        ],
    );
    let out = run("snmp_environment", json!({}), &f).await;
    assert_eq!(ch(&out, "temperature_max_c"), Some(23.1));
    assert_eq!(ch(&out, "humidity_max_pct"), Some(48.0));
    assert_eq!(ch(&out, "probes"), Some(2.0));

    let (f2, lm) = agent();
    put(
        &lm,
        &[
            (
                "1.3.6.1.4.1.2021.13.16.2.1.2.1",
                txt("coretemp-isa-0000 Core 0"),
            ),
            ("1.3.6.1.4.1.2021.13.16.2.1.3.1", SnmpValue::Gauge32(54_000)),
        ],
    );
    let out = run("snmp_environment", json!({"source": "lm_sensors"}), &f2).await;
    assert_eq!(ch(&out, "temperature_max_c"), Some(54.0));
    assert_eq!(ch(&out, "humidity_max_pct"), None);
    // Asking for another source finds nothing there.
    let apc = run("snmp_environment", json!({"source": "apc"}), &f2).await;
    assert_eq!(failure(&apc).0, FailureKind::Protocol);
}

#[tokio::test]
async fn a_printer_that_gives_the_supply_type_and_no_class_is_still_read() {
    let (f, snmp) = agent();
    let s = "1.3.6.1.2.1.43.11.1.1";
    put(
        &snmp,
        &[
            // As some printers answer: type, description, capacity and level, and no class.
            (&format!("{s}.5.1.1"), int(3)),
            (&format!("{s}.6.1.1"), txt("Black Toner Cartridge")),
            (&format!("{s}.8.1.1"), int(-2)),
            (&format!("{s}.9.1.1"), int(0)),
            (&format!("{s}.5.1.2"), int(9)),
            (&format!("{s}.6.1.2"), txt("Drum Unit")),
            (&format!("{s}.8.1.2"), int(25_000)),
            (&format!("{s}.9.1.2"), int(17_208)),
            (&format!("{s}.5.1.3"), int(4)),
            (&format!("{s}.6.1.3"), txt("Waste Toner Box")),
            (&format!("{s}.8.1.3"), int(100)),
            (&format!("{s}.9.1.3"), int(40)),
            ("1.3.6.1.2.1.25.3.5.1.2.1", SnmpValue::OctetString(vec![0])),
            ("1.3.6.1.2.1.25.3.2.1.5.1", int(2)),
        ],
    );
    let out = run("snmp_printer", json!({}), &f).await;
    // A toner that reports 0 of an unknown capacity is no reading, not an empty toner.
    assert!((ch(&out, "supply_min_pct").unwrap_or_default() - 68.832).abs() < 1e-9);
    assert_eq!(ch(&out, "supply_1"), None);
    assert_eq!(
        ch(&out, "waste_max_pct"),
        Some(40.0),
        "a waste type is a container that fills"
    );
    assert!((ch(&out, "supply_2").unwrap_or_default() - 68.832).abs() < 1e-9);
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn a_probe_that_two_tables_list_counts_once() {
    let (f, snmp) = agent();
    let b = "1.3.6.1.4.1.318.1.1.10";
    put(
        &snmp,
        &[
            (&format!("{b}.3.13.1.1.2.1"), txt("Aircon outlet")),
            (&format!("{b}.3.13.1.1.3.1"), int(18)),
            (&format!("{b}.3.13.1.1.6.1"), int(30)),
            (&format!("{b}.3.13.1.1.10.1"), int(2)),
            (&format!("{b}.4.2.3.1.3.0.1"), txt("aircon outlet")),
            (&format!("{b}.4.2.3.1.5.0.1"), int(18)),
            (&format!("{b}.4.2.3.1.6.0.1"), int(30)),
            (&format!("{b}.4.2.3.1.7.0.1"), int(2)),
            (&format!("{b}.4.2.3.1.3.0.2"), txt("Room")),
            (&format!("{b}.4.2.3.1.5.0.2"), int(24)),
            (&format!("{b}.4.2.3.1.7.0.2"), int(2)),
        ],
    );
    let out = run("snmp_environment", json!({}), &f).await;
    assert_eq!(ch(&out, "probes"), Some(2.0));
    assert_eq!(ch(&out, "temperature_max_c"), Some(24.0));
}
