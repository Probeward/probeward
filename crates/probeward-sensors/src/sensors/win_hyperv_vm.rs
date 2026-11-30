//! The `win_hyperv_vm` sensor: one virtual machine on a Hyper-V host, read over WinRM or WMI
//! from the host, not from inside the machine.
//!
//! The state, health, uptime and replication fields are on the machine's
//! `Msvm_ComputerSystem` row. The heartbeat is its `Msvm_HeartbeatComponent`, which exists
//! only while the machine runs. The load is the run time of the machine's virtual processors
//! in the hypervisor's counters, as raw values, so it is an average between two polls (see
//! [`super::win_rates`]). The memory comes from the dynamic memory counters, which exist for
//! every machine whether or not dynamic memory is on, with the size `Msvm_Memory` reports
//! standing in when they are missing.

use super::win_common::{self as common, Conn};
use super::win_hyperv as hv;
use super::win_rates::{CLOCK_PROPERTIES, Clock, Sampler};
use super::win_service::state_code;
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const TICKS_PER_SECOND: f64 = 10_000_000.0;

fn default_true() -> bool {
    true
}

/// Parameters of the `win_hyperv_vm` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinHypervVmParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The machine, by the name Hyper-V Manager shows or by its identifier (a GUID).
    pub vm: String,
    /// The sensor is Down when the machine is not running. Turn this off for a machine that
    /// is meant to be off most of the time.
    #[serde(default = "default_true")]
    pub expect_running: bool,
    /// Rate a running machine whose integration services do not answer (no heartbeat) as a
    /// warning, and one that stopped answering as Down. Turn this off for a guest that has no
    /// integration services, which never has a heartbeat.
    #[serde(default = "default_true")]
    pub expect_heartbeat: bool,
}

pub struct WinHypervVm;

impl KindSpec for WinHypervVm {
    const KIND: &'static str = "win_hyperv_vm";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinHypervVmParams;

    fn validate(p: &WinHypervVmParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_name("vm", &p.vm, "the virtual machine name")
    }

    fn identity(p: &WinHypervVmParams) -> String {
        format!("win_hyperv_vm:{}", p.vm.trim().to_lowercase())
    }

    fn build(p: WinHypervVmParams) -> Box<dyn Sensor> {
        Box::new(VmSensor(p))
    }
}

struct VmSensor(WinHypervVmParams);

const HEARTBEAT_WQL: &str = "SELECT SystemName,OperationalStatus FROM Msvm_HeartbeatComponent";
const MEMORY_WQL: &str = "SELECT SystemName,NumberOfBlocks,BlockSize FROM Msvm_Memory";
const MEMORY_COUNTERS_WQL: &str = "SELECT Name,PhysicalMemory,GuestVisiblePhysicalMemory,\
     GuestAvailableMemory,CurrentPressure FROM Win32_PerfRawData_BalancerStats_HyperVDynamicMemoryVM";
const CLOCK_WQL: &str = "SELECT LocalDateTime FROM Win32_OperatingSystem";

fn processors_wql() -> String {
    format!(
        "SELECT Name,PercentTotalRunTime,{CLOCK_PROPERTIES} \
         FROM Win32_PerfRawData_HvStats_HyperVHypervisorVirtualProcessor"
    )
}

/// The `heartbeat` channel's value for the first `OperationalStatus` of the component:
/// 1 answering, 2 no contact, 3 lost communication, 4 anything else.
fn heartbeat_code(status: u64) -> f64 {
    match status {
        2 => 1.0,
        12 => 2.0,
        13 => 3.0,
        _ => 4.0,
    }
}

/// Whether the object belongs to the machine, by the identifier in `SystemName`.
fn owned_by(o: &WmiObject, vm: &WmiObject) -> bool {
    matches!((o.text("SystemName"), vm.text("Name")), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b))
}

/// The average load of the machine's virtual processors between two polls, and how many it
/// has. The counters are named `<machine>:Hv VP <n>`.
fn cpu_pct(objects: &[WmiObject], name: &str, previous: &Option<Value>) -> (Option<f64>, Value) {
    let prefix = format!("{name}:Hv VP ").to_lowercase();
    let rows: Vec<&WmiObject> = objects
        .iter()
        .filter(|o| {
            o.text("Name")
                .is_some_and(|n| n.to_lowercase().starts_with(&prefix))
        })
        .collect();
    let Some(clock) = rows.first().and_then(|o| Clock::of(o)) else {
        return (None, serde_json::json!({}));
    };
    let mut s = Sampler::new(previous, clock);
    let rates: Vec<Option<f64>> = rows
        .iter()
        .enumerate()
        .map(|(i, o)| s.rate(&format!("vp{i}"), o.u64("PercentTotalRunTime"), 64))
        .collect();
    let pct = rates
        .iter()
        .copied()
        .collect::<Option<Vec<f64>>>()
        .map(|r| {
            (r.iter().sum::<f64>() / TICKS_PER_SECOND / rows.len() as f64 * 100.0).clamp(0.0, 100.0)
        });
    (pct, s.into_state())
}

fn health_verdict(code: u64) -> Option<Health> {
    match code {
        hv::HEALTH_OK => None,
        20.. => Some(Health::Down),
        _ => Some(Health::Warning),
    }
}

fn worse(a: Option<Health>, b: Health) -> Option<Health> {
    Some(match a {
        Some(a) if a >= b => a,
        _ => b,
    })
}

#[async_trait]
impl Sensor for VmSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let virt = |wql: &str| WqlQuery {
            namespace: hv::NAMESPACE.to_owned(),
            wql: wql.to_owned(),
            limit: None,
        };
        let queries = [
            WqlQuery::cimv2(hv::VMMS_WQL),
            virt(hv::SYSTEMS_WQL),
            virt(HEARTBEAT_WQL),
            virt(MEMORY_WQL),
            WqlQuery::cimv2(MEMORY_COUNTERS_WQL),
            WqlQuery::cimv2(processors_wql()),
            WqlQuery::cimv2(CLOCK_WQL),
        ];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (
            Some(service),
            Some(systems),
            Some(heartbeat),
            Some(memory),
            Some(counters),
            Some(processors),
            Some(clock),
        ) = (
            results.next(),
            results.next(),
            results.next(),
            results.next(),
            results.next(),
            results.next(),
            results.next(),
        )
        else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the WinRM client returned fewer answers than queries",
                previous,
            );
        };
        let service = match service {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(vmms) = service.first().and_then(|o| o.text("State")) else {
            return PollOutput::failed(
                FailureKind::Config,
                "there is no Hyper-V Virtual Machine Management service (vmms) on the target, \
                 so the Hyper-V role is not installed",
                previous,
            );
        };
        if vmms != "Running" {
            let mut channels = vec![ChannelValue::new("vmms_state", state_code(vmms))];
            channels.extend(CHANNELS.iter().map(|k| ChannelValue::unknown(*k)));
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "the Hyper-V management service is {}, so no machine can be read",
                    vmms.to_lowercase()
                )),
                previous,
            );
        }
        let systems = match systems {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(vm) = hv::find_vm(&systems, &p.vm) else {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "the host has no virtual machine named {} ({})",
                    p.vm.trim(),
                    hv::name_list(&hv::vm_names(&systems))
                ),
                previous,
            );
        };
        let name = hv::vm_name(vm);
        let state = vm.u64("EnabledState").unwrap_or(0);
        let running = state == hv::RUNNING;
        let health = vm.u64("HealthState");

        let mut verdict = health.and_then(health_verdict);
        let mut notes = Vec::new();
        if let Some(h) = health
            && h != hv::HEALTH_OK
        {
            notes.push(format!("Hyper-V rates its health {}", hv::health_name(h)));
        }
        if !running && p.expect_running {
            verdict = worse(
                verdict,
                if matches!(state, 3 | 6 | 32769) {
                    Health::Down
                } else {
                    Health::Warning
                },
            );
        }

        let opt = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };

        // Uptime is zero while the machine is off, which is not a reading.
        let uptime = running
            .then(|| vm.f64("OnTimeInMilliseconds"))
            .flatten()
            .map(|ms| ms / 1000.0);

        let (cpu, sampler_state) = match (&processors, running) {
            (Ok(objects), true) => cpu_pct(objects, name, &previous),
            _ => (None, serde_json::json!({})),
        };
        let first_reading = running && cpu.is_none() && processors.is_ok();

        let counters_row = counters.ok().and_then(|c| {
            c.into_iter()
                .find(|o| o.text("Name").is_some_and(|n| n.eq_ignore_ascii_case(name)))
        });
        let configured_mb = memory.ok().and_then(|m| {
            m.iter()
                .filter(|o| owned_by(o, vm))
                .filter_map(|o| Some(o.u64("NumberOfBlocks")? as f64 * o.u64("BlockSize")? as f64))
                .reduce(|a, b| a + b)
                .map(|b| b / (1024.0 * 1024.0))
        });
        let assigned_mb = running
            .then(|| {
                counters_row
                    .as_ref()
                    .and_then(|o| o.f64("PhysicalMemory"))
                    .filter(|v| *v > 0.0)
                    .or(configured_mb)
            })
            .flatten();
        // The guest reports what is free through its integration services. A guest without
        // them leaves both at zero, which is no reading.
        let (mem_used, pressure) = match counters_row.as_ref().filter(|_| running) {
            Some(o) => {
                let visible = o.f64("GuestVisiblePhysicalMemory").unwrap_or(0.0);
                let free = o.f64("GuestAvailableMemory").unwrap_or(0.0);
                (
                    (visible > 0.0 && free > 0.0 && free <= visible)
                        .then(|| ((visible - free) / visible * 100.0).clamp(0.0, 100.0)),
                    o.f64("CurrentPressure"),
                )
            }
            None => (None, None),
        };

        let beat = heartbeat
            .ok()
            .and_then(|h| h.into_iter().find(|o| owned_by(o, vm)))
            .and_then(|o| o.u64("OperationalStatus"))
            .map(heartbeat_code);
        let heartbeat_value = running.then_some(beat.unwrap_or(0.0));
        if running && p.expect_heartbeat {
            match beat {
                Some(2.0) => {
                    verdict = worse(verdict, Health::Warning);
                    notes.push("the guest's integration services do not answer".into());
                }
                Some(3.0) => {
                    verdict = worse(verdict, Health::Down);
                    notes.push("the guest lost communication with the host".into());
                }
                _ => {}
            }
        }

        let replication = vm.u64("ReplicationState").filter(|s| *s != 0);
        let replication_health = Some(match replication {
            Some(_) => vm.u64("ReplicationHealth").unwrap_or(0) as f64,
            None => 0.0,
        });
        let replication_age = replication
            .and_then(|_| hv::real_time(vm.text("LastReplicationTime")))
            .map(|t| {
                let now = clock
                    .ok()
                    .and_then(|c| c.into_iter().next())
                    .and_then(|o| o.text("LocalDateTime").and_then(common::parse_datetime))
                    .unwrap_or(ctx.now);
                (now - t).num_seconds().max(0) as f64
            });
        match replication.and_then(|_| vm.u64("ReplicationHealth")) {
            Some(2) => {
                verdict = worse(verdict, Health::Warning);
                notes.push("replication health is warning".into());
            }
            Some(3) => {
                verdict = worse(verdict, Health::Down);
                notes.push("replication health is critical".into());
            }
            _ => {}
        }

        let channels = vec![
            ChannelValue::new("vmms_state", state_code(vmms)),
            ChannelValue::new("state", state as f64),
            opt("health", health.map(|h| h as f64)),
            opt("uptime_s", uptime),
            opt("cpu_pct", cpu),
            opt("mem_assigned_mb", assigned_mb),
            opt("mem_used_pct", mem_used),
            opt("mem_pressure_pct", pressure),
            opt("heartbeat", heartbeat_value),
            opt("replication_health", replication_health),
            opt("replication_age_s", replication_age),
        ];

        let mut message = format!("{name} is {}", hv::state_name(state));
        if let Some(u) = uptime {
            message.push_str(&format!(", up {}", common::duration_text(u)));
        }
        if let Some(c) = cpu {
            message.push_str(&format!(", CPU {c:.1}%"));
        } else if first_reading {
            message.push_str(", CPU known from the next poll");
        }
        if let Some(m) = assigned_mb {
            message.push_str(&format!(", {m:.0} MB assigned"));
        }
        for n in notes {
            message.push_str(&format!("; {n}"));
        }
        let state_out = if running { Some(sampler_state) } else { None };
        PollOutput::ok(channels, verdict, Some(message), state_out)
    }
}

/// Every channel but the service state, for the poll that can read none of them.
const CHANNELS: &[&str] = &[
    "state",
    "health",
    "uptime_s",
    "cpu_pct",
    "mem_assigned_mb",
    "mem_used_pct",
    "mem_pressure_pct",
    "heartbeat",
    "replication_health",
    "replication_age_s",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    fn vp(name: &str, run: &str, at: &str) -> WmiObject {
        wmi(
            "X",
            &[
                ("Name", name),
                ("PercentTotalRunTime", run),
                ("Timestamp_Sys100NS", at),
            ],
        )
    }

    #[test]
    fn the_load_is_the_mean_of_the_machines_processors_only() {
        let first = [
            vp("web:Hv VP 0", "0", "0"),
            vp("web:Hv VP 1", "0", "0"),
            vp("db:Hv VP 0", "0", "0"),
            vp("_Total", "0", "0"),
        ];
        let (pct, state) = cpu_pct(&first, "Web", &None);
        assert_eq!(pct, None);
        // Ten seconds; one processor ran for ten, the other for none: 50 %.
        let second = [
            vp("web:Hv VP 0", "100000000", "100000000"),
            vp("web:Hv VP 1", "0", "100000000"),
            vp("db:Hv VP 0", "100000000", "100000000"),
            vp("_Total", "200000000", "100000000"),
        ];
        let (pct, _) = cpu_pct(&second, "web", &Some(state));
        assert!((pct.unwrap() - 50.0).abs() < 1e-9);
    }

    #[test]
    fn a_machine_without_counters_has_no_load() {
        let rows = [vp("other:Hv VP 0", "5", "5")];
        assert_eq!(cpu_pct(&rows, "web", &None).0, None);
    }

    #[test]
    fn heartbeat_statuses_have_codes() {
        assert_eq!(heartbeat_code(2), 1.0);
        assert_eq!(heartbeat_code(12), 2.0);
        assert_eq!(heartbeat_code(13), 3.0);
        assert_eq!(heartbeat_code(99), 4.0);
    }
}
