//! `snmp_ups`, the SNMP sensors and device discovery against recordings of real devices, replayed by
//! an snmpsim server. Each recording answers under its own SNMPv2c community, named after the file.
//!
//! Set these to run them; without them each test prints one line saying so and returns. The recordings
//! are GPL-licensed and are never copied into this repository; the test names the ones it needs and
//! the lab serves them.
//!
//! - `PROBEWARD_TEST_SNMPSIM_HOST`: the simulator's address.
//! - `PROBEWARD_TEST_SNMPSIM_PORT`: its UDP port, 161 when unset.
//! - `PROBEWARD_TEST_SNMPSIM_COMMUNITIES`: the community names it serves, separated by commas
//!   or white space. A test whose recording is not in the list is skipped.
//!
//! Nothing here changes the simulator: every request is a read. The recordings are sparse (only what
//! the recorder polled), which is why the tests assert a few facts per device, not whole walks.

mod common;

use common::*;
use probeward_model::{Credential, CredentialId, PollTarget};
use probeward_sensors::discovery::{
    DiscoveryCredential, DiscoveryProposal, DiscoveryRequest, enrich, fingerprint, propose,
};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[derive(Clone)]
struct Sim {
    addr: IpAddr,
    port: u16,
    served: BTreeSet<String>,
}

fn sim() -> Option<Sim> {
    let host = var("PROBEWARD_TEST_SNMPSIM_HOST")?;
    let list = var("PROBEWARD_TEST_SNMPSIM_COMMUNITIES")?;
    Some(Sim {
        addr: host
            .parse()
            .expect("PROBEWARD_TEST_SNMPSIM_HOST is an address"),
        port: var("PROBEWARD_TEST_SNMPSIM_PORT")
            .map(|p| p.parse().expect("PROBEWARD_TEST_SNMPSIM_PORT is a port"))
            .unwrap_or(161),
        served: list
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    })
}

impl Sim {
    /// Whether the simulator serves this recording; says so and returns false when not.
    fn has(&self, test: &str, recording: &str) -> bool {
        if self.served.contains(recording) {
            return true;
        }
        println!(
            "{test}: recording {recording} is not in PROBEWARD_TEST_SNMPSIM_COMMUNITIES, skipped"
        );
        false
    }

    fn ctx(&self, recording: &str) -> PollContext {
        PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::SnmpV2c {
                community: recording.into(),
            }),
            timeout: Duration::from_secs(20),
            now: chrono::Utc::now(),
            clients: Clients::system(),
        }
    }

    async fn poll(&self, recording: &str, kind: &str, mut params: Value) -> PollOutput {
        params["port"] = json!(self.port);
        build(kind, params).poll(&self.ctx(recording), None).await
    }
}

macro_rules! need_sim {
    ($test:expr) => {
        match sim() {
            Some(s) => s,
            None => {
                println!(
                    "{}: PROBEWARD_TEST_SNMPSIM_HOST/COMMUNITIES not set, live test not run",
                    $test
                );
                return;
            }
        }
    };
}

fn credential_id() -> CredentialId {
    "00000000-0000-4000-8000-000000000001"
        .parse()
        .expect("valid uuid")
}

/// What discovery proposes for one recording.
async fn discover(sim: &Sim, recording: &str) -> DiscoveryProposal {
    let mut req = DiscoveryRequest::new(sim.addr);
    req.snmp_port = sim.port;
    req.check_timeout = Duration::from_secs(5);
    req.banner_wait = Duration::from_millis(50);
    // Only SNMP is under test: the simulator answers nothing else.
    req.tcp_ports = Vec::new();
    req.snmp_credentials = vec![DiscoveryCredential {
        id: credential_id(),
        credential: Credential::SnmpV2c {
            community: recording.into(),
        },
    }];
    let clients = Clients::system();
    let templates = Templates::load_embedded().expect("embedded templates");
    let mut fp = fingerprint(&clients, &req).await;
    enrich(&clients, &req, &templates, &mut fp).await;
    propose(&templates, &Registry::new(), &fp)
}

/// What `snmp_ups` should read from one recording. `None` is a channel the recording does not
/// answer, which the sensor must report as unknown and not as zero.
struct Ups {
    recording: &'static str,
    channels: &'static [(&'static str, Option<f64>)],
}

fn assert_ups(out: &PollOutput, case: &Ups) {
    let r = case.recording;
    assert_eq!(verdict(out), None, "{r}: {}", message(out));
    assert_channels_declared("snmp_ups", out);
    let got = channels(out);
    for (key, want) in case.channels {
        let have = got.get(*key).copied().flatten();
        match (have, want) {
            (Some(h), Some(w)) => assert!((h - w).abs() < 0.01, "{r}: {key} is {h}, want {w}"),
            (None, None) => {}
            _ => panic!("{r}: {key} is {have:?}, want {want:?} ({})", message(out)),
        }
    }
}

async fn check_ups(test: &str, cases: &[Ups]) {
    let sim = need_sim!(test);
    for case in cases {
        if !sim.has(test, case.recording) {
            continue;
        }
        let out = sim.poll(case.recording, "snmp_ups", json!({})).await;
        assert_ups(&out, case);
    }
}

/// Channel values a recording should give; `None` is a channel it has nothing for.
type Facts<'a> = &'a [(&'a str, Option<f64>)];

const NO: Option<f64> = None;

/// Devices that serve the RFC 1628 UPS-MIB: Eaton (several generations, one of them three-phase),
/// Dell, a NetVision card, Liebert and CyberPower. The 0 that Eaton and Dell answer for a battery
/// without a probe is unknown; the load of a three-phase UPS is that of its busiest phase; objects
/// the recording leaves out are unknown.
#[tokio::test]
async fn ups_mib_devices() {
    check_ups(
        "ups_mib_devices",
        &[
            Ups {
                recording: "eaton-mgeups_5px",
                channels: &[
                    ("battery_status", Some(2.0)),
                    ("on_battery", Some(0.0)),
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(43.0)),
                    ("battery_voltage", Some(81.0)),
                    ("battery_temp_c", NO),
                    ("input_voltage", Some(229.0)),
                    ("input_hz", Some(50.0)),
                    ("output_voltage", Some(229.0)),
                    ("output_hz", Some(50.0)),
                    ("load_pct", Some(59.0)),
                ],
            },
            Ups {
                recording: "eaton-mgeups_93ps",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(137.0)),
                    ("battery_voltage", Some(417.0)),
                    ("battery_temp_c", Some(25.0)),
                    ("input_voltage", Some(238.0)),
                    ("input_hz", Some(50.2)),
                    ("output_voltage", Some(230.0)),
                    ("load_pct", Some(29.0)),
                ],
            },
            Ups {
                recording: "eaton-mgeups_9px",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(24.0)),
                    ("battery_temp_c", NO),
                    ("output_hz", Some(50.2)),
                    ("load_pct", Some(35.0)),
                ],
            },
            Ups {
                recording: "eatonupsm2_9px+empg2",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(438.0)),
                    ("battery_voltage", Some(53.1)),
                    ("input_voltage", Some(238.0)),
                    ("input_hz", NO),
                    ("load_pct", NO),
                ],
            },
            Ups {
                recording: "dell-ups_tower1000w",
                channels: &[
                    ("charge_pct", Some(98.0)),
                    ("runtime_min", Some(31.0)),
                    ("battery_voltage", Some(38.0)),
                    ("battery_temp_c", NO),
                    ("input_hz", Some(49.9)),
                    ("load_pct", Some(26.0)),
                ],
            },
            // The agent answers 65535 for a runtime it cannot estimate.
            Ups {
                recording: "netvision-rfc",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", NO),
                    ("battery_voltage", Some(217.0)),
                    ("battery_temp_c", Some(27.0)),
                    ("load_pct", Some(7.0)),
                ],
            },
            Ups {
                recording: "liebert_apm",
                channels: &[
                    ("runtime_min", Some(72.0)),
                    ("charge_pct", NO),
                    ("input_voltage", Some(229.0)),
                    ("output_hz", Some(49.9)),
                    ("load_pct", NO),
                ],
            },
            Ups {
                recording: "cyberpower_pr2200rt2uc",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(175.0)),
                    ("battery_voltage", Some(54.8)),
                    ("battery_temp_c", Some(27.0)),
                    ("input_voltage", Some(121.0)),
                    ("input_hz", Some(60.0)),
                    ("load_pct", Some(3.0)),
                ],
            },
        ],
    )
    .await;
}

/// APC management cards that serve the PowerNet MIB and no UPS-MIB: the high precision objects
/// in tenths on the newer cards, the whole-unit ones on an older one.
#[tokio::test]
async fn apc_powernet_devices() {
    check_ups(
        "apc_powernet_devices",
        &[
            Ups {
                recording: "apc_smt750x-nmc2",
                channels: &[
                    ("battery_status", Some(2.0)),
                    ("on_battery", Some(0.0)),
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(1829.37)),
                    ("battery_voltage", Some(54.7)),
                    ("battery_temp_c", Some(23.4)),
                    ("input_voltage", Some(119.1)),
                    ("input_hz", Some(60.0)),
                    ("output_voltage", Some(119.1)),
                    ("output_hz", Some(60.0)),
                    ("load_pct", Some(0.0)),
                ],
            },
            Ups {
                recording: "apc_smart1500",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(76.0)),
                    ("battery_voltage", Some(27.0)),
                    ("battery_temp_c", Some(30.0)),
                    ("input_voltage", Some(247.6)),
                    ("input_hz", Some(50.0)),
                    ("load_pct", Some(17.6)),
                ],
            },
            Ups {
                recording: "apc_surt3000xl",
                channels: &[
                    ("battery_voltage", Some(218.0)),
                    ("input_voltage", Some(223.0)),
                    ("output_voltage", Some(230.0)),
                    ("load_pct", NO),
                ],
            },
            Ups {
                recording: "apc_symmetralx",
                channels: &[
                    ("runtime_min", Some(14.0)),
                    ("battery_voltage", Some(138.7)),
                    ("battery_temp_c", Some(39.0)),
                    ("load_pct", Some(64.0)),
                ],
            },
            Ups {
                recording: "apc_sua1500rmi2u",
                channels: &[
                    ("runtime_min", Some(66.0)),
                    ("battery_voltage", Some(27.5)),
                    ("input_voltage", Some(239.0)),
                    ("load_pct", Some(16.9)),
                ],
            },
            // The older objects: percent, degrees and volts in whole units.
            Ups {
                recording: "apc_powerchute",
                channels: &[
                    ("charge_pct", Some(100.0)),
                    ("runtime_min", Some(126.0)),
                    ("battery_voltage", Some(27.0)),
                    ("battery_temp_c", Some(21.0)),
                    ("input_voltage", Some(244.0)),
                    ("input_hz", Some(50.0)),
                    ("output_voltage", Some(244.0)),
                    ("load_pct", Some(31.0)),
                ],
            },
        ],
    )
    .await;
}

/// A device that is not a UPS, or an APC product that is not one, says so.
#[tokio::test]
async fn a_device_without_ups_objects_fails_with_a_clear_message() {
    let test = "a_device_without_ups_objects_fails_with_a_clear_message";
    let sim = need_sim!(test);
    for recording in ["linux", "apc", "routeros"] {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim.poll(recording, "snmp_ups", json!({})).await;
        let (kind, text) = failure(&out);
        assert_eq!(kind, probeward_model::FailureKind::Protocol, "{recording}");
        assert!(text.contains("UPS-MIB"), "{recording}: {text}");
    }
}

#[tokio::test]
async fn a_wrong_community_is_an_authentication_style_failure_not_a_value() {
    let test = "a_wrong_community_is_an_authentication_style_failure_not_a_value";
    let sim = need_sim!(test);
    let out = sim
        .poll("no-such-recording-community", "snmp_ups", json!({}))
        .await;
    let (kind, _) = failure(&out);
    assert_ne!(kind, probeward_model::FailureKind::Protocol);
}

// ---------------------------------------------------------------------------- discovery

/// What discovery should attach to one recording.
struct Disco {
    recording: &'static str,
    template: &'static str,
    addons: &'static [&'static str],
    has: &'static [&'static str],
    lacks: &'static [&'static str],
}

async fn check_discovery(test: &str, cases: &[Disco]) {
    let sim = need_sim!(test);
    for c in cases {
        if !sim.has(test, c.recording) {
            continue;
        }
        let p = discover(&sim, c.recording).await;
        let r = c.recording;
        assert_eq!(
            p.template.as_ref().map(|t| t.id.as_str()),
            Some(c.template),
            "{r}"
        );
        let addons: Vec<&str> = p.addons.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(addons, c.addons, "{r}");
        let kinds: BTreeSet<&str> = p.sensors.iter().map(|s| s.kind.as_str()).collect();
        for k in c.has {
            assert!(kinds.contains(k), "{r}: no {k} sensor in {kinds:?}");
        }
        for k in c.lacks {
            assert!(!kinds.contains(k), "{r}: unexpected {k} sensor");
        }
    }
}

const GENERIC: &str = "device.generic-snmp";
const LINUX: &str = "device.linux-net-snmp";
const UPS: &str = "device.snmp-ups";
const STORAGE: &str = "device.snmp-storage";
const PRINTER: &str = "device.snmp-printer";
const ENVIRONMENT: &str = "device.snmp-environment";
const SYNOLOGY: &str = "device.snmp-synology-health";
const QNAP: &str = "device.snmp-qnap-health";
const HPE: &str = "device.snmp-hpe-health";
const NETAPP: &str = "device.snmp-netapp-health";

#[tokio::test]
async fn discovery_adds_the_ups_sensor_to_ups_recordings() {
    check_discovery(
        "discovery_adds_the_ups_sensor_to_ups_recordings",
        &[
            // PowerNet only.
            Disco {
                recording: "apc_smt750x-nmc2",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups", "snmp_uptime"],
                lacks: &[],
            },
            Disco {
                recording: "apc_symmetralx",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups"],
                lacks: &[],
            },
            // UPS-MIB.
            Disco {
                recording: "eaton-mgeups_5px",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups"],
                lacks: &[],
            },
            Disco {
                recording: "dell-ups_tower1000w",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups"],
                lacks: &[],
            },
            // A UPS card on a Linux board: the more specific main template, the add-on still.
            Disco {
                recording: "netvision-rfc",
                template: LINUX,
                addons: &[UPS],
                has: &["snmp_ups", "snmp_cpu", "snmp_memory"],
                lacks: &[],
            },
            // An APC NetBotz environment monitor has no UPS objects, and an APC PDU none either.
            Disco {
                recording: "apc",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_ups"],
            },
            Disco {
                recording: "apc_ap7900b",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_ups"],
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn discovery_adds_the_vendor_sensors_where_the_device_has_what_they_read() {
    check_discovery(
        "discovery_adds_the_vendor_sensors_where_the_device_has_what_they_read",
        &[
            // Environment monitors, and a UPS card with a probe that is plugged in.
            Disco {
                recording: "apc_emu",
                template: GENERIC,
                addons: &[ENVIRONMENT],
                has: &["snmp_environment"],
                lacks: &["snmp_ups"],
            },
            Disco {
                recording: "apc_netbotz",
                template: GENERIC,
                addons: &[ENVIRONMENT],
                has: &["snmp_environment"],
                lacks: &["snmp_ups"],
            },
            Disco {
                recording: "apc_smx750i",
                template: GENERIC,
                addons: &[ENVIRONMENT, UPS],
                has: &["snmp_environment", "snmp_ups"],
                lacks: &[],
            },
            // A probe that is listed but not connected, and a PDU sensor that is not installed,
            // are not a reason for a sensor that could only fail.
            Disco {
                recording: "apc_sua750i",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups"],
                lacks: &["snmp_environment"],
            },
            Disco {
                recording: "apc_ap8853",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_environment"],
            },
            // net-snmp temperature sensors, on a NAS and on a single-board computer, are the
            // temperatures of chips and not of a room, so they are not proposed.
            Disco {
                recording: "truenas",
                template: GENERIC,
                addons: &[STORAGE],
                has: &["snmp_disk"],
                lacks: &["snmp_environment"],
            },
            Disco {
                recording: "linux_raspberrypi-gpiomonitor",
                template: LINUX,
                addons: &[STORAGE],
                has: &[],
                lacks: &["snmp_environment"],
            },
            // Printers that serve the Printer-MIB.
            Disco {
                recording: "brother",
                template: GENERIC,
                addons: &[PRINTER],
                has: &["snmp_printer"],
                lacks: &["snmp_environment"],
            },
            Disco {
                recording: "dell-laser_s5830dn",
                template: GENERIC,
                addons: &[PRINTER],
                has: &["snmp_printer", "snmp_cpu"],
                lacks: &[],
            },
            // Storage appliances and servers, by their own objects.
            Disco {
                recording: "dsm_ds214se-dsm7",
                template: LINUX,
                addons: &[SYNOLOGY, STORAGE],
                has: &["snmp_hardware", "snmp_disk"],
                lacks: &[],
            },
            Disco {
                recording: "qnap",
                template: LINUX,
                addons: &[QNAP, STORAGE],
                has: &["snmp_hardware"],
                lacks: &[],
            },
            Disco {
                recording: "hpe-ilo_4",
                template: GENERIC,
                addons: &[HPE],
                has: &["snmp_hardware"],
                lacks: &[],
            },
            Disco {
                recording: "hpe-ilo_5_with_bat_checks",
                template: GENERIC,
                addons: &[HPE, STORAGE],
                has: &["snmp_hardware", "snmp_disk"],
                lacks: &[],
            },
            // A NetApp filer is recognised by its system object identifier. This recording
            // answers only its description, so the sensor it gets can do no more than fail.
            Disco {
                recording: "netapp",
                template: GENERIC,
                addons: &[NETAPP],
                has: &["snmp_hardware"],
                lacks: &[],
            },
            // Not a server: a Dell modular chassis controller, a NetApp E-series array, Cisco
            // small-business switches and a wireless controller, a UPS.
            Disco {
                recording: "dell-ome-m_dell-ome-m",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_hardware"],
            },
            Disco {
                recording: "netapp_e2700",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_hardware"],
            },
            Disco {
                recording: "ciscosb_c1300x",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_hardware"],
            },
            Disco {
                recording: "ciscowlc_cbw240ac",
                template: GENERIC,
                addons: &[],
                has: &[],
                lacks: &["snmp_hardware"],
            },
            Disco {
                recording: "eaton-mgeups_5px",
                template: GENERIC,
                addons: &[UPS],
                has: &["snmp_ups"],
                lacks: &["snmp_hardware", "snmp_environment", "snmp_printer"],
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn discovery_picks_the_template_for_network_devices_and_hosts() {
    check_discovery(
        "discovery_picks_the_template_for_network_devices_and_hosts",
        &[
            Disco {
                recording: "linux",
                template: LINUX,
                addons: &[],
                has: &["snmp_cpu"],
                lacks: &["snmp_ups"],
            },
            Disco {
                recording: "qnap_ts431",
                template: LINUX,
                addons: &[],
                has: &[],
                lacks: &["snmp_ups"],
            },
            Disco {
                recording: "dsm_ds916",
                template: LINUX,
                addons: &[SYNOLOGY],
                has: &["snmp_cpu", "snmp_hardware"],
                lacks: &[],
            },
            Disco {
                recording: "arista_eos",
                template: GENERIC,
                addons: &[],
                has: &["snmp_uptime", "snmp_cpu", "snmp_memory", "snmp_interface"],
                lacks: &["snmp_ups", "snmp_disk"],
            },
            Disco {
                recording: "pfsense",
                template: GENERIC,
                addons: &[],
                has: &["snmp_cpu", "snmp_memory", "snmp_interface"],
                lacks: &[],
            },
            Disco {
                recording: "routeros",
                template: GENERIC,
                addons: &[STORAGE],
                has: &["snmp_cpu", "snmp_memory", "snmp_interface", "snmp_disk"],
                lacks: &[],
            },
            Disco {
                recording: "arubaos-cx_8360",
                template: GENERIC,
                addons: &[STORAGE],
                has: &["snmp_cpu", "snmp_memory"],
                lacks: &[],
            },
            Disco {
                recording: "vmware-esxi",
                template: GENERIC,
                addons: &[STORAGE],
                has: &["snmp_memory", "snmp_interface", "snmp_disk"],
                lacks: &[],
            },
            Disco {
                recording: "truenas",
                template: GENERIC,
                addons: &[STORAGE],
                has: &["snmp_cpu", "snmp_memory", "snmp_interface", "snmp_disk"],
                lacks: &[],
            },
            // A printer: memory but no processor table, no disks, and the printer sensor.
            Disco {
                recording: "brother_hl5370dw",
                template: GENERIC,
                addons: &[PRINTER],
                has: &["snmp_uptime", "snmp_memory", "snmp_printer"],
                lacks: &["snmp_cpu", "snmp_disk", "snmp_ups"],
            },
            Disco {
                recording: "fortigate_100e",
                template: GENERIC,
                addons: &[],
                has: &["snmp_uptime", "snmp_interface"],
                lacks: &["snmp_ups"],
            },
            // Recordings that answer little more than the system group still get the generic
            // template and exactly the sensors they can serve.
            Disco {
                recording: "junos_ex",
                template: GENERIC,
                addons: &[],
                has: &["snmp_uptime"],
                lacks: &["snmp_cpu", "snmp_memory", "snmp_interface"],
            },
        ],
    )
    .await;
}

// ------------------------------------------------------------------------ hardware health

/// What `snmp_hardware` should read from one recording: the vendor, the channels (`None` is
/// a count or reading the recording has no part for, which must be unknown and not zero), and
/// words the message must contain.
struct Hw {
    recording: &'static str,
    vendor: &'static str,
    channels: &'static [(&'static str, Option<f64>)],
    message: &'static [&'static str],
}

async fn check_hardware(test: &str, cases: &[Hw]) {
    let sim = need_sim!(test);
    for case in cases {
        if !sim.has(test, case.recording) {
            continue;
        }
        let r = case.recording;
        let out = sim
            .poll(r, "snmp_hardware", json!({"vendor": case.vendor}))
            .await;
        assert_eq!(verdict(&out), None, "{r}: {}", message(&out));
        assert_channels_declared("snmp_hardware", &out);
        let got = channels(&out);
        for (key, want) in case.channels {
            let have = got.get(*key).copied().flatten();
            match (have, want) {
                (Some(h), Some(w)) => assert!((h - w).abs() < 0.01, "{r}: {key} is {h}, want {w}"),
                (None, None) => {}
                _ => panic!("{r}: {key} is {have:?}, want {want:?} ({})", message(&out)),
            }
        }
        for word in case.message {
            assert!(
                message(&out).contains(word),
                "{r}: {:?} lacks {word}",
                message(&out)
            );
        }
    }
}

/// Synology DiskStations: system status, temperature, fans, power, each disk and each volume.
#[tokio::test]
async fn synology_hardware() {
    check_hardware(
        "synology_hardware",
        &[
            Hw {
                recording: "dsm_ds214se-dsm7",
                vendor: "synology",
                channels: &[
                    ("status", Some(1.0)),
                    ("temperature_max_c", Some(34.0)),
                    ("disk_temperature_max_c", Some(33.0)),
                    ("fan_problems", Some(0.0)),
                    ("power_problems", Some(0.0)),
                    ("disk_problems", Some(0.0)),
                    ("voltage_problems", NO),
                ],
                message: &["2 fans", "1 power supply", "4 disks and volumes"],
            },
            // Recorded with every number as text and nothing but the system status: that is read,
            // and nothing else is invented.
            Hw {
                recording: "dsm_ds916",
                vendor: "synology",
                channels: &[
                    ("status", Some(1.0)),
                    ("temperature_max_c", NO),
                    ("fan_problems", NO),
                    ("disk_problems", NO),
                ],
                message: &["no problem reported"],
            },
            Hw {
                recording: "dsm",
                vendor: "synology",
                channels: &[
                    ("status", Some(1.0)),
                    ("temperature_max_c", Some(48.0)),
                    ("disk_temperature_max_c", Some(43.0)),
                ],
                message: &["23 disks and volumes"],
            },
        ],
    )
    .await;
}

/// HPE ProLiant iLO agents of three generations: temperatures, fans, power supplies, and the
/// array controllers and drives where the recording has them.
#[tokio::test]
async fn hpe_hardware() {
    check_hardware(
        "hpe_hardware",
        &[
            Hw {
                recording: "hpe-ilo_4",
                vendor: "hpe",
                channels: &[
                    ("status", Some(1.0)),
                    ("temperature_max_c", Some(47.0)),
                    ("fan_problems", Some(0.0)),
                    ("power_problems", Some(0.0)),
                    ("disk_problems", Some(0.0)),
                    ("disk_temperature_max_c", NO),
                ],
                message: &[
                    "3 fans",
                    "2 power supplies",
                    "28 temperature probes",
                    "6 disks",
                ],
            },
            Hw {
                recording: "hpe-ilo_4_with_bat_checks",
                vendor: "hpe",
                channels: &[
                    ("temperature_max_c", Some(69.0)),
                    ("fan_problems", Some(0.0)),
                ],
                message: &["6 fans", "40 temperature probes"],
            },
            Hw {
                recording: "hpe-ilo_5_with_bat_checks",
                vendor: "hpe",
                channels: &[
                    ("temperature_max_c", Some(66.0)),
                    ("other_problems", Some(0.0)),
                ],
                message: &["7 fans", "35 temperature probes"],
            },
            // An iLO 6 that has no array objects: those counts are unknown.
            Hw {
                recording: "hpe-ilo_hpe-ilo6-with-vmware",
                vendor: "hpe",
                channels: &[
                    ("temperature_max_c", Some(86.0)),
                    ("disk_problems", NO),
                    ("other_problems", NO),
                ],
                message: &["6 fans", "25 temperature probes"],
            },
        ],
    )
    .await;
}

/// A QNAP with the current objects of the NAS MIB: enclosure and CPU temperatures, fans, power
/// supplies and the SMART state of each disk.
#[tokio::test]
async fn qnap_hardware() {
    check_hardware(
        "qnap_hardware",
        &[Hw {
            recording: "qnap",
            vendor: "qnap",
            channels: &[
                ("status", Some(1.0)),
                ("temperature_max_c", Some(33.0)),
                ("disk_temperature_max_c", Some(50.0)),
                ("fan_problems", Some(0.0)),
                ("power_problems", Some(0.0)),
                ("disk_problems", Some(0.0)),
            ],
            message: &["5 fans", "4 power supplies", "20 disks"],
        }],
    )
    .await;
}

/// The standard entity sensor table on switches and firewalls, which is also what the Cisco
/// vendor falls back to.
#[tokio::test]
async fn entity_sensor_hardware() {
    check_hardware(
        "entity_sensor_hardware",
        &[
            Hw {
                recording: "arista_eos",
                vendor: "entity",
                channels: &[
                    ("status", Some(1.0)),
                    ("temperature_max_c", Some(64.8)),
                    ("fan_problems", Some(0.0)),
                    ("voltage_problems", Some(0.0)),
                    ("power_problems", NO),
                ],
                message: &["6 fans", "47 temperature probes", "64 voltage probes"],
            },
            // Fans only.
            Hw {
                recording: "arubaos-cx",
                vendor: "entity",
                channels: &[("temperature_max_c", NO), ("fan_problems", Some(0.0))],
                message: &["12 fans"],
            },
            Hw {
                recording: "procurve",
                vendor: "entity",
                channels: &[("temperature_max_c", Some(20.0)), ("fan_problems", NO)],
                message: &["1 temperature probe"],
            },
            Hw {
                recording: "panos_sensors_1",
                vendor: "entity",
                channels: &[
                    ("temperature_max_c", Some(38.0)),
                    ("fan_problems", Some(0.0)),
                ],
                message: &["8 fans", "41 temperature probes"],
            },
            Hw {
                recording: "dell-sonic",
                vendor: "entity",
                channels: &[
                    ("temperature_max_c", Some(42.06)),
                    ("voltage_problems", Some(0.0)),
                ],
                message: &["9 temperature probes"],
            },
            // The Cisco vendor on a device that has the standard table and no Cisco objects.
            Hw {
                recording: "procurve",
                vendor: "cisco",
                channels: &[("temperature_max_c", Some(20.0))],
                message: &[],
            },
        ],
    )
    .await;
}

/// Recordings that cannot serve a vendor's sensor say so with the sensor's own message, and none
/// of them answers with a value. Among them are the ones that stand in for the vendors that
/// have no recording here: Cisco small business, a Dell modular chassis, NetApp (a `sysDescr`
/// and nothing else), and a Synology and an HPE agent that were recorded sparsely.
#[tokio::test]
async fn recordings_without_the_vendors_objects_fail_with_the_sensors_own_message() {
    let test = "recordings_without_the_vendors_objects_fail_with_the_sensors_own_message";
    let sim = need_sim!(test);
    for (recording, vendor) in [
        ("netapp", "netapp"),
        ("netapp_e2700", "netapp"),
        ("dell-ome-m_dell-ome-m", "dell"),
        ("windows", "dell"),
        ("ciscosb_c1300x", "cisco"),
        ("ciscowlc_cbw240ac", "cisco"),
        ("hpe-msa", "hpe"),
        ("linux", "qnap"),
    ] {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim
            .poll(recording, "snmp_hardware", json!({"vendor": vendor}))
            .await;
        let (kind, text) = failure(&out);
        assert_eq!(kind, probeward_model::FailureKind::Protocol, "{recording}");
        assert!(text.contains("hardware objects"), "{recording}: {text}");
    }
}

// ------------------------------------------------------------------------------ environment

/// APC environment units and cards of three kinds, a wireless sensor system, and net-snmp sensors
/// on a NAS and a Raspberry Pi. The recordings of APC environment units list the same probe in two
/// tables; it is counted once.
#[tokio::test]
async fn environment_probes() {
    let test = "environment_probes";
    let sim = need_sim!(test);
    let cases: &[(&str, Facts)] = &[
        (
            "apc_emu",
            &[
                ("temperature_min_c", Some(18.0)),
                ("temperature_max_c", Some(27.0)),
                ("humidity_min_pct", Some(30.0)),
                ("humidity_max_pct", Some(38.0)),
            ],
        ),
        (
            "apc_environmental-manager",
            &[
                ("probes", Some(3.0)),
                ("temperature_max_c", Some(21.0)),
                ("humidity_max_pct", Some(48.0)),
            ],
        ),
        // A probe on a UPS card.
        (
            "apc_smx750i",
            &[
                ("probes", Some(1.0)),
                ("temperature_max_c", Some(23.0)),
                ("humidity_max_pct", NO),
            ],
        ),
        // Wireless sensors, in tenths of a degree.
        (
            "apc_netbotz",
            &[
                ("probes", Some(17.0)),
                ("temperature_min_c", Some(21.3)),
                ("temperature_max_c", Some(31.0)),
                ("humidity_max_pct", Some(50.0)),
            ],
        ),
        // net-snmp sensors, in thousandths of a degree.
        (
            "truenas",
            &[("probes", Some(6.0)), ("temperature_max_c", Some(32.0))],
        ),
        (
            "linux_raspberrypi-gpiomonitor",
            &[("probes", Some(1.0)), ("humidity_max_pct", NO)],
        ),
    ];
    for (recording, wanted) in cases {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim.poll(recording, "snmp_environment", json!({})).await;
        assert_eq!(verdict(&out), None, "{recording}: {}", message(&out));
        let got = channels(&out);
        for (key, want) in *wanted {
            let have = got.get(*key).copied().flatten();
            match (have, want) {
                (Some(h), Some(w)) => {
                    assert!((h - w).abs() < 0.01, "{recording}: {key} is {h}, want {w}")
                }
                (None, None) => {}
                _ => panic!("{recording}: {key} is {have:?}, want {want:?}"),
            }
        }
        // Every probe also has a channel of its own, with the device's name for it.
        let described = descriptors(&out);
        assert!(
            described
                .values()
                .any(|(name, unit)| name.ends_with("temperature") && unit == "°C"),
            "{recording}: {described:?}"
        );
    }
    // One probe of several, by name, and the sensor that asks for another source finds nothing.
    if sim.has(test, "apc_emu") {
        let one = sim
            .poll(
                "apc_emu",
                "snmp_environment",
                json!({"probe_contains": "kamer"}),
            )
            .await;
        assert!(value(&one, "probes") >= 1.0 && value(&one, "probes") <= 2.0);
        let none = sim
            .poll(
                "apc_emu",
                "snmp_environment",
                json!({"source": "lm_sensors"}),
            )
            .await;
        assert_eq!(failure(&none).0, probeward_model::FailureKind::Protocol);
    }
    // APC probes that are unplugged or not installed are left out, not read as 0 degrees.
    for recording in ["apc_sua750i", "apc_ap8853", "apc_smart1500"] {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim.poll(recording, "snmp_environment", json!({})).await;
        assert_eq!(
            failure(&out).0,
            probeward_model::FailureKind::Protocol,
            "{recording}"
        );
    }
}

// -------------------------------------------------------------------------------- printers

/// Laser printers and a multifunction device, as recorded. The recordings carry the supply type
/// and not the class, and two of them give the toner no capacity (so no percentage): those
/// supplies are unknown, and the drum and the kits are read.
#[tokio::test]
async fn printers() {
    let test = "printers";
    let sim = need_sim!(test);
    let cases: &[(&str, Facts, &[&str])] = &[
        (
            "dell-laser_s5830dn",
            &[
                ("device_status", Some(2.0)),
                ("supply_min_pct", Some(49.0)),
                ("supply_1", Some(49.0)),
                ("supply_4", Some(89.0)),
                ("waste_max_pct", NO),
                ("alerts_critical", NO),
            ],
            &["Black Toner level", "Roller Kit level"],
        ),
        (
            "brother",
            &[
                ("device_status", Some(2.0)),
                ("supply_1", NO),
                ("supply_2", Some(95.84)),
                ("supply_min_pct", Some(95.84)),
            ],
            &["Black Toner Cartridge level", "Drum Unit level"],
        ),
        (
            "brother_hl5370dw",
            &[
                ("supply_3", Some(68.83)),
                ("pages_total", Some(7792.0)),
                ("paper_min_pct", Some(0.0)),
            ],
            &["Drum Unit level"],
        ),
    ];
    for (recording, wanted, names) in cases {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim.poll(recording, "snmp_printer", json!({})).await;
        assert_eq!(verdict(&out), None, "{recording}: {}", message(&out));
        let got = channels(&out);
        for (key, want) in *wanted {
            let have = got.get(*key).copied().flatten();
            match (have, want) {
                (Some(h), Some(w)) => {
                    assert!((h - w).abs() < 0.01, "{recording}: {key} is {h}, want {w}")
                }
                (None, None) => {}
                _ => panic!("{recording}: {key} is {have:?}, want {want:?}"),
            }
        }
        let described: Vec<String> = descriptors(&out).into_values().map(|(n, _)| n).collect();
        for name in *names {
            assert!(
                described.iter().any(|d| d == name),
                "{recording}: {name} is not among {described:?}"
            );
        }
    }
    // Devices that are not printers say so.
    for recording in ["linux", "fortigate_100e"] {
        if !sim.has(test, recording) {
            continue;
        }
        let out = sim.poll(recording, "snmp_printer", json!({})).await;
        let (kind, text) = failure(&out);
        assert_eq!(kind, probeward_model::FailureKind::Protocol, "{recording}");
        assert!(text.contains("no Printer-MIB"), "{recording}: {text}");
    }
}
