use super::win_common::{self as common, Conn};
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `win_disk` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinDiskParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Drive letter of the volume, such as `C:`.
    pub volume: String,
}

pub struct WinDisk;

/// `C:` style: one letter and a colon, upper-cased so `c:` and `C:` are the same sensor.
fn normalise(volume: &str) -> Option<String> {
    let v = volume.trim().trim_end_matches('\\');
    let mut chars = v.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(l), Some(':'), None) if l.is_ascii_alphabetic() => {
            Some(format!("{}:", l.to_ascii_uppercase()))
        }
        _ => None,
    }
}

impl KindSpec for WinDisk {
    const KIND: &'static str = "win_disk";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinDiskParams;

    fn validate(p: &WinDiskParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if normalise(&p.volume).is_none() {
            return Err(ParamError::field(
                "volume",
                "must be a drive letter with a colon, such as `C:`",
            ));
        }
        Ok(())
    }

    fn identity(p: &WinDiskParams) -> String {
        format!(
            "win_disk:{}",
            normalise(&p.volume).unwrap_or_else(|| p.volume.clone())
        )
    }

    fn build(p: WinDiskParams) -> Box<dyn Sensor> {
        Box::new(DiskSensor(p))
    }
}

struct DiskSensor(WinDiskParams);

/// The fixed (DriveType 3) volumes, for discovery.
pub(crate) const FIXED_VOLUMES_WQL: &str =
    "SELECT DeviceID,DriveType,FileSystem,FreeSpace,Size FROM Win32_LogicalDisk WHERE DriveType=3";

/// The drive letters of fixed volumes with a size, as discovery proposes them.
pub fn fixed_volumes(objects: &[WmiObject]) -> Vec<String> {
    let mut v: Vec<String> = objects
        .iter()
        .filter(|o| o.u64("DriveType") == Some(3) && o.u64("Size").is_some_and(|s| s > 0))
        .filter_map(|o| normalise(o.text("DeviceID")?))
        .collect();
    v.sort();
    v.dedup();
    v
}

#[async_trait]
impl Sensor for DiskSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let volume = normalise(&self.0.volume).unwrap_or_else(|| self.0.volume.clone());
        let wql = format!(
            "SELECT DeviceID,DriveType,FileSystem,FreeSpace,Size FROM Win32_LogicalDisk \
             WHERE DeviceID='{}'",
            common::wql_string(&volume)
        );
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(wql)], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(disk) = results[0].first() else {
            return PollOutput::failed(
                FailureKind::Config,
                format!("the volume {volume} does not exist on the target"),
                previous,
            );
        };
        let (Some(size), Some(free)) = (disk.u64("Size"), disk.u64("FreeSpace")) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the volume {volume} reports no size; it may be an empty drive"),
                previous,
            );
        };
        let used = size.saturating_sub(free);
        let used_pct = if size > 0 {
            ChannelValue::new("used_pct", used as f64 / size as f64 * 100.0)
        } else {
            ChannelValue::unknown("used_pct")
        };
        let gib = 1024.0 * 1024.0 * 1024.0;
        let fs = disk.text("FileSystem").unwrap_or("unknown file system");
        let message = format!(
            "{volume} ({fs}): {:.1} GiB free of {:.1} GiB",
            free as f64 / gib,
            size as f64 / gib
        );
        PollOutput::ok(
            vec![
                used_pct,
                ChannelValue::new("free_bytes", free as f64),
                ChannelValue::new("total_bytes", size as f64),
            ],
            None,
            Some(message),
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_are_normalised() {
        assert_eq!(normalise("c:").as_deref(), Some("C:"));
        assert_eq!(normalise(r"D:\").as_deref(), Some("D:"));
        assert_eq!(normalise("C"), None);
        assert_eq!(normalise("C:x"), None);
        assert_eq!(normalise("1:"), None);
    }
}
