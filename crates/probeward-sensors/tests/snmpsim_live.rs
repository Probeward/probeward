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
            timeout: Duration::from_secs(10),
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
                addons: &[],
                has: &["snmp_cpu"],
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
            // A printer: memory but no processor table, no disks.
            Disco {
                recording: "brother_hl5370dw",
                template: GENERIC,
                addons: &[],
                has: &["snmp_uptime", "snmp_memory"],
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
