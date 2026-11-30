use super::win_common::{self as common, Conn};
use super::win_rates::{CLOCK_PROPERTIES, Clock, Sampler};
use crate::proto::winrm::WqlQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Which performance object the disk is read from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiskClass {
    /// A volume (`C:`), from `Win32_PerfRawData_PerfDisk_LogicalDisk`.
    #[default]
    Logical,
    /// A disk as the hardware presents it (`0 C:`), from
    /// `Win32_PerfRawData_PerfDisk_PhysicalDisk`.
    Physical,
}

impl DiskClass {
    fn wmi_class(self) -> &'static str {
        match self {
            DiskClass::Logical => "Win32_PerfRawData_PerfDisk_LogicalDisk",
            DiskClass::Physical => "Win32_PerfRawData_PerfDisk_PhysicalDisk",
        }
    }
    fn word(self) -> &'static str {
        match self {
            DiskClass::Logical => "logical",
            DiskClass::Physical => "physical",
        }
    }
}

/// Parameters of the `win_disk_io` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinDiskIoParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The disk's instance name in the performance counters: a drive letter such as `C:`
    /// (or `HarddiskVolume3` for a volume without one) for a logical disk, a number and the
    /// letters on it such as `0 C:` for a physical disk. `_Total` is every disk together.
    pub disk: String,
    /// `logical` (the default) or `physical`.
    #[serde(default)]
    pub class: DiskClass,
}

pub struct WinDiskIo;

/// `C:`, `c:` and `C:\` are one volume. Every other name is taken as written, and compared
/// without regard to case.
fn normalise(disk: &str, class: DiskClass) -> String {
    let d = disk.trim();
    if class == DiskClass::Logical {
        let v = d.trim_end_matches('\\');
        let mut chars = v.chars();
        if let (Some(l), Some(':'), None) = (chars.next(), chars.next(), chars.next())
            && l.is_ascii_alphabetic()
        {
            return format!("{}:", l.to_ascii_uppercase());
        }
    }
    d.to_owned()
}

impl KindSpec for WinDiskIo {
    const KIND: &'static str = "win_disk_io";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinDiskIoParams;

    fn validate(p: &WinDiskIoParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_name("disk", &p.disk, "the disk name")
    }

    fn identity(p: &WinDiskIoParams) -> String {
        format!(
            "win_disk_io:{}:{}",
            p.class.word(),
            normalise(&p.disk, p.class).to_lowercase()
        )
    }

    fn build(p: WinDiskIoParams) -> Box<dyn Sensor> {
        Box::new(DiskIoSensor(p))
    }
}

struct DiskIoSensor(WinDiskIoParams);

/// The raw class, not the formatted one: see [`super::win_perf`]. Every instance is read and
/// the disk picked out here, so the parameter never becomes part of the query, and a missing
/// disk can say which ones exist.
fn wql(class: DiskClass) -> String {
    format!(
        "SELECT Name,DiskReadBytesPersec,DiskWriteBytesPersec,DiskReadsPersec,DiskWritesPersec,\
         AvgDiskQueueLength,PercentIdleTime,{CLOCK_PROPERTIES} FROM {}",
        class.wmi_class()
    )
}

/// The queue length and the idle time are counted in 100 ns, so their rate per second is
/// this many times the queue length or the idle share.
const TICKS_PER_SECOND: f64 = 10_000_000.0;

#[async_trait]
impl Sensor for DiskIoSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let wanted = normalise(&p.disk, p.class);
        let results =
            match common::run(ctx, &conn, &[WqlQuery::cimv2(wql(p.class))], &previous).await {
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
                    "the {} disk {wanted} does not exist on the target ({known})",
                    p.class.word()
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
        let read_bps = rate("read_bytes", "DiskReadBytesPersec", 64);
        let write_bps = rate("write_bytes", "DiskWriteBytesPersec", 64);
        let reads_ps = rate("reads", "DiskReadsPersec", 32);
        let writes_ps = rate("writes", "DiskWritesPersec", 32);
        let queue = rate("queue", "AvgDiskQueueLength", 64).map(|r| r / TICKS_PER_SECOND);
        // Busy is what is left when the idle time is taken away from the elapsed time; this
        // is the figure Task Manager calls active time. `PercentDiskTime` is a queue length
        // times 100 and can pass 100 on a disk with a deep queue.
        let busy = rate("idle", "PercentIdleTime", 64)
            .map(|r| (100.0 - r / TICKS_PER_SECOND * 100.0).clamp(0.0, 100.0));

        let chan = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let channels = vec![
            chan("read_bytes_ps", read_bps),
            chan("write_bytes_ps", write_bps),
            chan("reads_ps", reads_ps),
            chan("writes_ps", writes_ps),
            chan("queue_length", queue),
            chan("busy_pct", busy),
        ];
        let what = format!("{} disk {wanted}", p.class.word());
        let message = match (read_bps, write_bps, busy) {
            (Some(r), Some(w), Some(b)) => format!(
                "{what} read {}, write {}, {b:.1}% busy",
                bytes_text(r),
                bytes_text(w)
            ),
            _ if had_prior => format!(
                "the counters of {what} were reset since the previous poll; rates are known \
                 from the next one"
            ),
            _ => format!("first reading of {what} taken; rates are known from the next poll"),
        };
        PollOutput::ok(channels, None, Some(message), Some(s.into_state()))
    }
}

/// A rate in bytes per second with a binary prefix, as Windows tools show disk throughput.
fn bytes_text(bps: f64) -> String {
    let mut v = bps;
    for unit in ["B/s", "KiB/s", "MiB/s", "GiB/s"] {
        if v < 1024.0 {
            return format!("{v:.1} {unit}");
        }
        v /= 1024.0;
    }
    format!("{v:.1} TiB/s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters_are_normalised_only_for_logical_disks() {
        assert_eq!(normalise("c:", DiskClass::Logical), "C:");
        assert_eq!(normalise(r"D:\", DiskClass::Logical), "D:");
        assert_eq!(
            normalise(" HarddiskVolume3 ", DiskClass::Logical),
            "HarddiskVolume3"
        );
        assert_eq!(normalise("0 c:", DiskClass::Physical), "0 c:");
        assert_eq!(normalise("c:", DiskClass::Physical), "c:");
    }

    #[test]
    fn throughput_reads_with_binary_prefixes() {
        assert_eq!(bytes_text(0.0), "0.0 B/s");
        assert_eq!(bytes_text(1536.0), "1.5 KiB/s");
        assert_eq!(bytes_text(5.0 * 1024.0 * 1024.0), "5.0 MiB/s");
    }
}
