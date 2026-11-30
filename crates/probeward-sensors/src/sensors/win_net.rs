use super::win_common::{self as common, Conn};
use super::win_rates::{CLOCK_PROPERTIES, Clock, Sampler};
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Parameters of the `win_net` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinNetParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The adapter, as Windows names it in the network adapter list (`Intel(R) PRO/1000 MT
    /// Network Connection`) or as the performance counters do (`Intel[R] PRO_1000 MT Network
    /// Connection`). A second adapter of the same model is `... _2`.
    pub adapter: String,
}

pub struct WinNet;

/// The name Windows gives an adapter in the performance counters: brackets for parentheses
/// and an underscore for the characters that are not allowed in an instance name. The two
/// spellings of one adapter are the same sensor.
fn instance_name(adapter: &str) -> String {
    adapter
        .trim()
        .chars()
        .map(|c| match c {
            '(' => '[',
            ')' => ']',
            '/' | '#' | '\\' => '_',
            other => other,
        })
        .collect()
}

impl KindSpec for WinNet {
    const KIND: &'static str = "win_net";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinNetParams;

    fn validate(p: &WinNetParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_name("adapter", &p.adapter, "the adapter name")
    }

    fn identity(p: &WinNetParams) -> String {
        format!("win_net:{}", instance_name(&p.adapter).to_lowercase())
    }

    fn build(p: WinNetParams) -> Box<dyn Sensor> {
        Box::new(NetSensor(p))
    }
}

struct NetSensor(WinNetParams);

/// The raw class, not the formatted one: see [`super::win_perf`]. Every instance is read and
/// the adapter picked out here, so the parameter never becomes part of the query, and a
/// missing adapter can say which ones exist.
fn wql() -> String {
    format!(
        "SELECT Name,CurrentBandwidth,BytesReceivedPersec,BytesSentPersec,PacketsReceivedPersec,\
         PacketsSentPersec,PacketsReceivedErrors,PacketsOutboundErrors,PacketsReceivedDiscarded,\
         PacketsOutboundDiscarded,{CLOCK_PROPERTIES} FROM Win32_PerfRawData_Tcpip_NetworkInterface"
    )
}

/// Adapters that exist, for discovery.
pub(crate) const ADAPTERS_WQL: &str = "SELECT Name,PhysicalAdapter,NetConnectionStatus FROM Win32_NetworkAdapter \
     WHERE PhysicalAdapter=TRUE";

/// Every instance of the counter class, for discovery.
pub(crate) const INSTANCES_WQL: &str = "SELECT Name FROM Win32_PerfRawData_Tcpip_NetworkInterface";

/// Tunnels, loopbacks, miniports and the debugging adapter: they are listed by the
/// performance counters, sometimes as physical, and carry nothing worth watching.
fn is_pseudo(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "isatap",
        "teredo",
        "6to4",
        "loopback",
        "pseudo",
        "wan miniport",
        "kernel debug",
        "tunnel",
    ]
    .iter()
    .any(|p| n.contains(p))
}

/// `Name _2`, how the counters tell apart a second adapter of the same model.
fn without_suffix(instance: &str) -> &str {
    match instance.rsplit_once(" _") {
        Some((base, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => base,
        _ => instance,
    }
}

/// The counter instances of the adapters that are physical and connected, as discovery
/// proposes them. An instance must exist in the counters, so the sensor it becomes can
/// work, and a model that appears twice is counted: a second adapter of the model that is
/// down does not hand its place to the first one's twin.
pub fn connected_adapters(adapters: &[WmiObject], instances: &[WmiObject]) -> Vec<String> {
    let mut wanted: BTreeMap<String, usize> = BTreeMap::new();
    for a in adapters {
        let Some(name) = a.text("Name") else { continue };
        // 2 is "connected" in Win32_NetworkAdapter.NetConnectionStatus.
        if a.bool("PhysicalAdapter") == Some(true)
            && a.u64("NetConnectionStatus") == Some(2)
            && !is_pseudo(name)
        {
            *wanted
                .entry(instance_name(name).to_lowercase())
                .or_default() += 1;
        }
    }
    let mut names: Vec<&str> = instances
        .iter()
        .filter_map(|i| i.text("Name"))
        .filter(|n| !is_pseudo(n))
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut taken: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for name in names {
        let base = without_suffix(name).to_lowercase();
        let used = taken.entry(base.clone()).or_default();
        if *used < wanted.get(&base).copied().unwrap_or(0) {
            *used += 1;
            out.push(name.to_owned());
        }
    }
    out
}

/// A speed in bits per second the way people write it.
fn speed_text(bps: f64) -> String {
    for (unit, size) in [("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)] {
        if bps >= size {
            return format!("{} {unit}", trim_zeros(bps / size));
        }
    }
    format!("{} bit/s", trim_zeros(bps))
}

fn trim_zeros(v: f64) -> String {
    let s = format!("{v:.1}");
    s.strip_suffix(".0").map_or(s.clone(), str::to_owned)
}

/// A driver that does not know the speed says 0, or a value at the very top of the range.
fn known_speed(v: Option<u64>) -> Option<f64> {
    v.filter(|v| (1..1_000_000_000_000_000).contains(v))
        .map(|v| v as f64)
}

#[async_trait]
impl Sensor for NetSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let wanted = instance_name(&self.0.adapter);
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(wql())], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(o) = results[0].iter().find(|o| {
            o.text("Name")
                .is_some_and(|n| n.to_lowercase() == wanted.to_lowercase())
        }) else {
            let mut names: Vec<&str> = results[0].iter().filter_map(|o| o.text("Name")).collect();
            names.sort_unstable();
            let known = if names.is_empty() {
                "it lists none".to_owned()
            } else {
                format!(
                    "it lists {}",
                    names
                        .iter()
                        .take(10)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "the network adapter {wanted} does not exist on the target ({known}); \
                     the name may have changed after a driver or hardware change"
                ),
                previous,
            );
        };
        let Some(clock) = Clock::of(o) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the counters of {wanted} carry no timestamp"),
                previous,
            );
        };

        let mut s = Sampler::new(&previous, clock);
        let had_prior = s.has_prior();
        let mut rate = |key: &str, prop: &str, bits: u8| s.rate(key, o.u64(prop), bits);
        let in_bps = rate("in_bytes", "BytesReceivedPersec", 64).map(|r| r * 8.0);
        let out_bps = rate("out_bytes", "BytesSentPersec", 64).map(|r| r * 8.0);
        let in_pps = rate("in_packets", "PacketsReceivedPersec", 64);
        let out_pps = rate("out_packets", "PacketsSentPersec", 64);
        let in_err = rate("in_errors", "PacketsReceivedErrors", 32);
        let out_err = rate("out_errors", "PacketsOutboundErrors", 32);
        let in_disc = rate("in_discards", "PacketsReceivedDiscarded", 32);
        let out_disc = rate("out_discards", "PacketsOutboundDiscarded", 32);

        let speed = known_speed(o.u64("CurrentBandwidth"));
        let busiest = match (in_bps, out_bps) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        // The busier direction, because a full-duplex link is full when either way is.
        let utilisation = busiest
            .zip(speed)
            .map(|(bps, speed)| (bps / speed * 100.0).clamp(0.0, 100.0));

        let chan = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let channels = vec![
            chan("in_bps", in_bps),
            chan("out_bps", out_bps),
            chan("in_errors_ps", in_err),
            chan("out_errors_ps", out_err),
            chan("in_discards_ps", in_disc),
            chan("out_discards_ps", out_disc),
            chan("in_packets_ps", in_pps),
            chan("out_packets_ps", out_pps),
            chan("speed_bps", speed),
            chan("utilisation_pct", utilisation),
        ];
        let link = speed.map_or_else(|| "link speed not reported".to_owned(), speed_text);
        let message = match (in_bps, out_bps) {
            (Some(i), Some(out)) => {
                let use_text = utilisation.map_or(String::new(), |u| format!(", {u:.1}% used"));
                format!(
                    "{wanted}: in {}, out {} ({link}{use_text})",
                    speed_text(i),
                    speed_text(out)
                )
            }
            _ if had_prior => format!(
                "the counters of {wanted} were reset since the previous poll; rates are known \
                 from the next one ({link})"
            ),
            _ => format!(
                "first reading of {wanted} taken; rates are known from the next poll ({link})"
            ),
        };
        PollOutput::ok(channels, None, Some(message), Some(s.into_state()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    #[test]
    fn the_two_spellings_of_an_adapter_are_one_instance() {
        assert_eq!(
            instance_name("Intel(R) PRO/1000 MT Network Connection"),
            "Intel[R] PRO_1000 MT Network Connection"
        );
        assert_eq!(
            instance_name(" Intel[R] PRO_1000 MT Network Connection #2 "),
            "Intel[R] PRO_1000 MT Network Connection _2"
        );
    }

    #[test]
    fn speeds_read_the_way_people_write_them() {
        assert_eq!(speed_text(1e9), "1 Gbit/s");
        assert_eq!(speed_text(2.5e9), "2.5 Gbit/s");
        assert_eq!(speed_text(100e6), "100 Mbit/s");
        assert_eq!(speed_text(1500.0), "1.5 kbit/s");
        assert_eq!(speed_text(12.0), "12 bit/s");
        assert_eq!(known_speed(Some(0)), None);
        assert_eq!(known_speed(Some(u64::MAX)), None);
        assert_eq!(known_speed(Some(1_000_000_000)), Some(1e9));
    }

    fn adapter(name: &str, physical: &str, status: &str) -> WmiObject {
        wmi(
            "Win32_NetworkAdapter",
            &[
                ("Name", name),
                ("PhysicalAdapter", physical),
                ("NetConnectionStatus", status),
            ],
        )
    }

    fn instance(name: &str) -> WmiObject {
        wmi(
            "Win32_PerfRawData_Tcpip_NetworkInterface",
            &[("Name", name)],
        )
    }

    #[test]
    fn only_physical_connected_adapters_are_proposed() {
        let adapters = [
            adapter("Intel(R) PRO/1000 MT Network Connection", "true", "2"),
            adapter("Realtek PCIe GbE Family Controller", "true", "7"),
            adapter("Microsoft ISATAP Adapter", "true", "2"),
            adapter("Hyper-V Virtual Switch Extension Adapter", "false", "2"),
            adapter("Microsoft Kernel Debug Network Adapter", "true", "2"),
        ];
        let instances = [
            instance("Intel[R] PRO_1000 MT Network Connection"),
            instance("Realtek PCIe GbE Family Controller"),
            instance("isatap.{00000000-0000-0000-0000-000000000000}"),
            instance("Teredo Tunneling Pseudo-Interface"),
            instance("Loopback Pseudo-Interface 1"),
            instance("Hyper-V Virtual Switch Extension Adapter"),
        ];
        assert_eq!(
            connected_adapters(&adapters, &instances),
            ["Intel[R] PRO_1000 MT Network Connection"]
        );
    }

    #[test]
    fn two_adapters_of_one_model_are_two_instances_and_a_down_one_is_not_counted() {
        let up = adapter("Intel(R) 82574L Gigabit Network Connection", "true", "2");
        let down = adapter("Intel(R) 82574L Gigabit Network Connection", "true", "7");
        let instances = [
            instance("Intel[R] 82574L Gigabit Network Connection"),
            instance("Intel[R] 82574L Gigabit Network Connection _2"),
        ];
        assert_eq!(
            connected_adapters(&[up.clone(), up.clone()], &instances),
            [
                "Intel[R] 82574L Gigabit Network Connection",
                "Intel[R] 82574L Gigabit Network Connection _2"
            ]
        );
        assert_eq!(connected_adapters(&[up, down], &instances).len(), 1);
        assert!(connected_adapters(&[], &instances).is_empty());
        // An adapter the counters do not list cannot become a working sensor.
        assert!(connected_adapters(&[adapter("Other", "true", "2")], &instances).is_empty());
    }
}
