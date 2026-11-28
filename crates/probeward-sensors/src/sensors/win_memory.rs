use super::win_common::{self as common, Conn};
use crate::proto::winrm::WqlQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `win_memory` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinMemoryParams {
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

pub struct WinMemory;

impl KindSpec for WinMemory {
    const KIND: &'static str = "win_memory";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinMemoryParams;

    fn validate(p: &WinMemoryParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)
    }

    fn identity(_: &WinMemoryParams) -> String {
        "win_memory".into()
    }

    fn build(p: WinMemoryParams) -> Box<dyn Sensor> {
        Box::new(MemorySensor(p))
    }
}

struct MemorySensor(WinMemoryParams);

/// Win32_OperatingSystem reports kilobytes. Its "virtual memory" figures are the commit
/// limit and the commit still available, which is what runs out when Windows says it is low
/// on memory.
const WQL: &str = "SELECT TotalVisibleMemorySize,FreePhysicalMemory,TotalVirtualMemorySize,\
                   FreeVirtualMemory FROM Win32_OperatingSystem";

fn pct(used: f64, total: f64, key: &str) -> ChannelValue {
    if total > 0.0 {
        ChannelValue::new(key, used / total * 100.0)
    } else {
        ChannelValue::unknown(key)
    }
}

#[async_trait]
impl Sensor for MemorySensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(WQL)], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let os = match common::one(&results[0], "operating system object", &previous) {
            Ok(o) => o,
            Err(out) => return out,
        };
        let kib = |name: &str| os.u64(name).map(|v| v as f64 * 1024.0);
        let (Some(total), Some(free)) = (kib("TotalVisibleMemorySize"), kib("FreePhysicalMemory"))
        else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "Win32_OperatingSystem has no physical memory figures",
                previous,
            );
        };
        let used = (total - free).max(0.0);
        let mut channels = vec![
            pct(used, total, "used_pct"),
            ChannelValue::new("free_bytes", free),
            ChannelValue::new("total_bytes", total),
        ];
        let commit = match (kib("TotalVirtualMemorySize"), kib("FreeVirtualMemory")) {
            (Some(limit), Some(avail)) => {
                let committed = (limit - avail).max(0.0);
                channels.push(pct(committed, limit, "commit_pct"));
                channels.push(ChannelValue::new("commit_bytes", committed));
                channels.push(ChannelValue::new("commit_limit_bytes", limit));
                format!(", commit {:.1} of {:.1} GiB", committed / GIB, limit / GIB)
            }
            _ => {
                channels.push(ChannelValue::unknown("commit_pct"));
                channels.push(ChannelValue::unknown("commit_bytes"));
                channels.push(ChannelValue::unknown("commit_limit_bytes"));
                String::new()
            }
        };
        let message = format!(
            "{:.1} GiB of {:.1} GiB physical memory in use{commit}",
            used / GIB,
            total / GIB
        );
        PollOutput::ok(channels, None, Some(message), previous)
    }
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
