//! The `win_hyperv_host` sensor: the health of a Hyper-V host, the load the hypervisor carries,
//! the memory, how many virtual machines are running, and the state of the management service.
//!
//! Five queries run in one session. The host and its machines come from `Msvm_ComputerSystem`
//! in `root\virtualization\v2`. The processor load comes from the hypervisor's logical
//! processor counters, as raw values, so the percentage is taken between two polls the way
//! every other rate here is (see [`super::win_rates`]). The memory the machines hold comes
//! from `Msvm_Memory`, and the host's own memory from `Win32_OperatingSystem`.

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

/// 100 ns ticks in a second, the unit of the hypervisor's run-time counters.
const TICKS_PER_SECOND: f64 = 10_000_000.0;

/// Parameters of the `win_hyperv_host` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinHypervHostParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
}

pub struct WinHypervHost;

impl KindSpec for WinHypervHost {
    const KIND: &'static str = "win_hyperv_host";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinHypervHostParams;

    fn validate(p: &WinHypervHostParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)
    }

    fn identity(_: &WinHypervHostParams) -> String {
        "win_hyperv_host".into()
    }

    fn build(p: WinHypervHostParams) -> Box<dyn Sensor> {
        Box::new(HostSensor(p))
    }
}

struct HostSensor(WinHypervHostParams);

/// The memory of the machines is the part of `Msvm_Memory` whose owner is a machine; the
/// rows of the host itself describe its NUMA nodes.
const MEMORY_WQL: &str = "SELECT SystemName,NumberOfBlocks,BlockSize FROM Msvm_Memory";

fn processors_wql() -> String {
    format!(
        "SELECT Name,PercentTotalRunTime,{CLOCK_PROPERTIES} \
         FROM Win32_PerfRawData_HvStats_HyperVHypervisorLogicalProcessor"
    )
}

const OS_WQL: &str = "SELECT FreePhysicalMemory,TotalVisibleMemorySize FROM Win32_OperatingSystem";

/// The average load over every logical processor between two polls, from the `_Total`
/// instance, which adds the run time of all of them.
fn cpu_pct(objects: &[WmiObject], previous: &Option<Value>) -> (Option<f64>, Option<usize>, Value) {
    let total = objects
        .iter()
        .find(|o| o.text("Name").is_some_and(|n| n == "_Total"));
    let count = objects
        .iter()
        .filter(|o| o.text("Name").is_some_and(|n| n != "_Total"))
        .count();
    let Some(clock) = total.and_then(Clock::of) else {
        return (None, None, Value::Null);
    };
    let mut s = Sampler::new(previous, clock);
    let rate = s.rate("run", total.and_then(|o| o.u64("PercentTotalRunTime")), 64);
    let pct = rate
        .filter(|_| count > 0)
        .map(|r| (r / TICKS_PER_SECOND / count as f64 * 100.0).clamp(0.0, 100.0));
    (pct, Some(count), s.into_state())
}

/// Megabytes held by the machines, from the `Msvm_Memory` rows whose owner is one of them.
fn vm_memory_mb(memory: &[WmiObject], machines: &[&WmiObject]) -> f64 {
    memory
        .iter()
        .filter(|m| {
            m.text("SystemName").is_some_and(|s| {
                machines
                    .iter()
                    .any(|v| v.text("Name").is_some_and(|n| n.eq_ignore_ascii_case(s)))
            })
        })
        .filter_map(|m| Some(m.u64("NumberOfBlocks")? as f64 * m.u64("BlockSize")? as f64))
        // `fold`, not `sum`: the sum of nothing is negative zero.
        .fold(0.0, |a, b| a + b)
        / (1024.0 * 1024.0)
}

fn health_verdict(code: u64) -> Option<Health> {
    match code {
        hv::HEALTH_OK => None,
        10 | 15 => Some(Health::Warning),
        20.. => Some(Health::Down),
        _ => Some(Health::Warning),
    }
}

#[async_trait]
impl Sensor for HostSensor {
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
            virt(MEMORY_WQL),
            WqlQuery::cimv2(processors_wql()),
            WqlQuery::cimv2(OS_WQL),
        ];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (Some(service), Some(systems), Some(memory), Some(processors), Some(os)) = (
            results.next(),
            results.next(),
            results.next(),
            results.next(),
            results.next(),
        ) else {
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
        let mut channels = vec![ChannelValue::new("vmms_state", state_code(vmms))];

        // Without the management service the provider answers with nothing or a fault:
        // report the service and stop.
        if vmms != "Running" {
            for key in [
                "health",
                "vms",
                "vms_running",
                "vms_unhealthy",
                "cpu_pct",
                "mem_used_pct",
                "mem_free_mb",
                "vm_memory_mb",
            ] {
                channels.push(ChannelValue::unknown(key));
            }
            let verdict = if vmms == "Stopped" {
                Health::Down
            } else {
                Health::Warning
            };
            return PollOutput::ok(
                channels,
                Some(verdict),
                Some(format!(
                    "the Hyper-V management service is {}",
                    vmms.to_lowercase()
                )),
                previous,
            );
        }

        let systems = match systems {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let machines: Vec<&WmiObject> = systems.iter().filter(|o| hv::is_vm(o)).collect();
        let running = machines
            .iter()
            .filter(|o| o.u64("EnabledState") == Some(hv::RUNNING))
            .count();
        let unhealthy: Vec<&str> = machines
            .iter()
            .filter(|o| o.u64("HealthState").is_some_and(|h| h != hv::HEALTH_OK))
            .map(|o| hv::vm_name(o))
            .collect();

        let host = systems.iter().find(|o| hv::is_host(o));
        let health = host.and_then(|h| h.u64("HealthState"));
        let mut verdict = health.and_then(health_verdict);
        let mut notes = Vec::new();
        if let Some(h) = health
            && h != hv::HEALTH_OK
        {
            notes.push(format!("the host's health is {}", hv::health_name(h)));
        }
        if !unhealthy.is_empty() {
            verdict = Some(verdict.map_or(Health::Warning, |v| v.max(Health::Warning)));
            notes.push(format!(
                "{} not healthy: {}",
                if unhealthy.len() == 1 {
                    "a machine is"
                } else {
                    "machines are"
                },
                unhealthy
                    .iter()
                    .take(5)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let opt = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let (cpu, lps, state) = match processors {
            Ok(objects) => cpu_pct(&objects, &previous),
            Err(_) => (None, None, Value::Null),
        };
        let (mem_pct, mem_free_mb) = match os.ok().and_then(|o| o.into_iter().next()) {
            Some(o) => match (o.f64("FreePhysicalMemory"), o.f64("TotalVisibleMemorySize")) {
                (Some(free), Some(total)) if total > 0.0 => (
                    Some(((total - free) / total * 100.0).clamp(0.0, 100.0)),
                    Some(free / 1024.0),
                ),
                _ => (None, None),
            },
            None => (None, None),
        };
        let held = memory.ok().map(|m| vm_memory_mb(&m, &machines));

        channels.extend([
            opt("health", health.map(|h| h as f64)),
            ChannelValue::new("vms", machines.len() as f64),
            ChannelValue::new("vms_running", running as f64),
            ChannelValue::new("vms_unhealthy", unhealthy.len() as f64),
            opt("cpu_pct", cpu),
            opt("mem_used_pct", mem_pct),
            opt("mem_free_mb", mem_free_mb),
            opt("vm_memory_mb", held),
        ]);

        let mut message = format!("{running} of {} virtual machines running", machines.len());
        match (cpu, lps) {
            (Some(c), Some(n)) => {
                message.push_str(&format!("; hypervisor {c:.1}% busy over {n} processors"))
            }
            _ if !state.is_null() => message.push_str("; load is known from the next poll"),
            _ => message.push_str("; the hypervisor's processor counters were not available"),
        }
        if let Some(m) = mem_pct {
            message.push_str(&format!("; memory {m:.0}% used"));
        }
        for n in notes {
            message.push_str(&format!("; {n}"));
        }
        let state = if state.is_null() {
            previous
        } else {
            Some(state)
        };
        PollOutput::ok(channels, verdict, Some(message), state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    fn lp(name: &str, run: &str, at: &str) -> WmiObject {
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
    fn the_load_is_the_run_time_of_all_processors_over_the_time_that_passed() {
        let first = [
            lp("Hv LP 0", "0", "0"),
            lp("Hv LP 1", "0", "0"),
            lp("_Total", "0", "0"),
        ];
        let (pct, _, state) = cpu_pct(&first, &None);
        assert_eq!(pct, None);
        // Two processors, ten seconds, five seconds of run time between them: 25 %.
        let second = [
            lp("Hv LP 0", "0", "100000000"),
            lp("Hv LP 1", "0", "100000000"),
            lp("_Total", "50000000", "100000000"),
        ];
        let (pct, n, _) = cpu_pct(&second, &Some(state));
        assert_eq!(n, Some(2));
        assert!((pct.unwrap() - 25.0).abs() < 1e-9);
    }

    #[test]
    fn health_codes_become_verdicts() {
        assert_eq!(health_verdict(5), None);
        assert_eq!(health_verdict(10), Some(Health::Warning));
        assert_eq!(health_verdict(25), Some(Health::Down));
        assert_eq!(health_verdict(0), Some(Health::Warning));
    }
}
