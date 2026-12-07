//! The discovery seam, address range parsing and the proposal format.
//!
//! The API persists a job as `queued` and tells the [`DiscoveryRunner`]. The runtime scans,
//! records one result per address with a fingerprint and a [`DiscoveryProposal`] (as JSON in
//! the result's `proposal` column), and finishes the job. Applying results is done by the API
//! from the stored proposals, so the runtime never writes to the tree for discovery.

use crate::control::ControlError;
use crate::dto::LimitsDto;
use async_trait::async_trait;
use probeward_store::DiscoveryJobId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use utoipa::ToSchema;

/// Most addresses one job may cover, over all its ranges.
pub const MAX_ADDRESSES: u32 = 4096;

/// What the API needs from the runtime for discovery.
#[async_trait]
pub trait DiscoveryRunner: Send + Sync + 'static {
    /// A job was stored as `queued`; start it when there is capacity. Must not block on the
    /// scan itself.
    async fn job_queued(&self, job: DiscoveryJobId) -> Result<(), ControlError>;

    /// Stop a queued or running job. The API marks it `cancelled` in the store afterwards
    /// (unless it already ended), so the runner only has to stop work.
    async fn cancel(&self, job: DiscoveryJobId) -> Result<(), ControlError>;
}

/// The runner when no runtime is attached: jobs stay queued until a runtime starts and picks
/// up queued jobs from the store.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDiscoveryRunner;

#[async_trait]
impl DiscoveryRunner for NoDiscoveryRunner {
    async fn job_queued(&self, _: DiscoveryJobId) -> Result<(), ControlError> {
        Ok(())
    }

    async fn cancel(&self, _: DiscoveryJobId) -> Result<(), ControlError> {
        Ok(())
    }
}

/// The device a discovery result proposes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ProposedDevice {
    pub name: String,
    #[serde(default)]
    pub hostname: Option<String>,
    /// Protocol badge, e.g. `snmp`, `ssh`, `http`, `icmp`.
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub template_version: Option<String>,
    /// The matched template's name, e.g. `Linux server (SNMP)`.
    #[serde(default)]
    pub template_name: Option<String>,
    /// Add-on templates that matched on top of the primary one.
    #[serde(default)]
    pub addons: Vec<String>,
    /// For display: `SNMP v2c`, `SSH`, `HTTP`, `Reachability only`.
    #[serde(default)]
    pub protocol_label: Option<String>,
    /// True when all that is known is that the address answers ping.
    #[serde(default)]
    pub reachability_only: bool,
    /// The discovery credential that worked over SNMP; stored on the device when applied.
    #[serde(default)]
    pub snmp_credential_id: Option<uuid::Uuid>,
    /// The discovery credential that worked over SSH; stored on the device when applied.
    #[serde(default)]
    pub ssh_credential_id: Option<uuid::Uuid>,
    /// The discovery credential that logged in over WinRM; stored on the device when applied.
    #[serde(default)]
    pub windows_credential_id: Option<uuid::Uuid>,
    /// The `vsphere` credential that logged in to ESXi or vCenter; stored on the device when
    /// applied.
    #[serde(default)]
    pub vsphere_credential_id: Option<uuid::Uuid>,
    /// The `tls_client` credential that a Docker daemon accepted; stored on the device when
    /// applied.
    #[serde(default)]
    pub tls_client_credential_id: Option<uuid::Uuid>,
    /// The `secret` credential (an API token) that Proxmox accepted; stored on the device when
    /// applied.
    #[serde(default)]
    pub secret_credential_id: Option<uuid::Uuid>,
    /// The `kubernetes` credential (a service account token) that could read the cluster; stored
    /// on the device when applied.
    #[serde(default)]
    pub kubernetes_credential_id: Option<uuid::Uuid>,
}

/// One check discovery attempted, and how it went.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryCheck {
    /// `icmp`, `tcp:<port>`, `snmp:v2c`, `snmp:v3`, `ssh`, `winrm:<port>`, `winrm`.
    pub check: String,
    pub ok: bool,
    pub detail: String,
}

/// One sensor a discovery result proposes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ProposedSensor {
    /// Stable per device; re-applying never duplicates a sensor with the same key.
    pub discovery_key: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub params: Value,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub template_version: Option<String>,
    #[serde(default)]
    pub channel_limits: BTreeMap<String, LimitsDto>,
    /// False for a sensor that is listed but not created unless the apply asks for it by its
    /// discovery key (a stopped guest, a template).
    #[serde(default = "selected_by_default")]
    pub selected: bool,
}

fn selected_by_default() -> bool {
    true
}

/// What a responding address would become. Stored by the runtime as the result's `proposal`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryProposal {
    pub device: ProposedDevice,
    #[serde(default)]
    pub sensors: Vec<ProposedSensor>,
    /// Discovery key of the sensor to make the device's master check, if the device has none.
    #[serde(default)]
    pub master_check: Option<String>,
    /// Every check that was attempted, with the reason for each failure.
    #[serde(default)]
    pub checks: Vec<DiscoveryCheck>,
}

/// How a job probes each address. Every field is optional; absent ones take the defaults
/// (the well-known ports, a 3 s budget per check).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryOptions {
    /// TCP ports to probe; at most 64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ports: Option<Vec<u16>>,
    /// UDP port of the SNMP agent; default 161.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_port: Option<u16>,
    /// TCP port of the SSH server; default 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Budget for each check, 100 to 30000 ms; default 3000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_timeout_ms: Option<u32>,
    /// TCP port of a Kubernetes API server; default 6443. It must be among the TCP ports probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_port: Option<u16>,
    /// The namespaces whose Deployments, StatefulSets and DaemonSets a Kubernetes cluster is read
    /// for; at most 32. Absent or empty: every namespace but `kube-system`, `kube-public` and
    /// `kube-node-lease`, which are read only when named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_namespaces: Option<Vec<String>>,
}

/// One entered range, as a closed interval of IPv4 addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Range {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

impl Ipv4Range {
    pub fn len(&self) -> u64 {
        u64::from(u32::from(self.last)) - u64::from(u32::from(self.first)) + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        (u32::from(self.first)..=u32::from(self.last)).map(Ipv4Addr::from)
    }
}

/// Parse `192.0.2.0/24`, `192.0.2.10-192.0.2.20`, `192.0.2.10-20` or a single address.
/// For a CIDR of /30 or larger the network and broadcast addresses are left out.
pub fn parse_range(s: &str) -> Result<Ipv4Range, String> {
    let s = s.trim();
    let addr = |a: &str| -> Result<Ipv4Addr, String> {
        a.trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("{a:?} is not an IPv4 address"))
    };
    if let Some((net, prefix)) = s.split_once('/') {
        let net = addr(net)?;
        let prefix: u32 = prefix
            .trim()
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let base = u32::from(net) & mask;
        let top = base | !mask;
        let (first, last) = if prefix <= 30 {
            (base + 1, top - 1)
        } else {
            (base, top)
        };
        return Ok(Ipv4Range {
            first: first.into(),
            last: last.into(),
        });
    }
    if let Some((a, b)) = s.split_once('-') {
        let first = addr(a)?;
        let last = if b.contains('.') {
            addr(b)?
        } else {
            let octet: u8 = b
                .trim()
                .parse()
                .map_err(|_| format!("{b:?} is not an address or a last octet"))?;
            let o = first.octets();
            Ipv4Addr::new(o[0], o[1], o[2], octet)
        };
        if u32::from(last) < u32::from(first) {
            return Err(format!("{s:?} ends before it starts"));
        }
        return Ok(Ipv4Range { first, last });
    }
    let a = addr(s)?;
    Ok(Ipv4Range { first: a, last: a })
}

/// Problems with a list of ranges: the index of the range and what is wrong with it.
pub type RangeErrors = Vec<(usize, String)>;

/// Parse every range and check the total size. Errors name the range by index.
pub fn parse_ranges(ranges: &[String]) -> Result<(Vec<Ipv4Range>, u32), RangeErrors> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut total: u64 = 0;
    for (i, r) in ranges.iter().enumerate() {
        match parse_range(r) {
            Ok(range) => {
                total += range.len();
                out.push(range);
            }
            Err(e) => errors.push((i, e)),
        }
    }
    if errors.is_empty() && total > u64::from(MAX_ADDRESSES) {
        errors.push((
            0,
            format!(
                "the ranges cover {total} addresses; at most {MAX_ADDRESSES} are allowed per job"
            ),
        ));
    }
    if errors.is_empty() {
        Ok((out, total as u32))
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let r = parse_range("192.0.2.0/24").unwrap();
        assert_eq!(r.first, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(r.last, Ipv4Addr::new(192, 0, 2, 254));
        assert_eq!(r.len(), 254);
        assert_eq!(parse_range("192.0.2.7/32").unwrap().len(), 1);
        assert_eq!(parse_range("192.0.2.4/31").unwrap().len(), 2);
        assert_eq!(parse_range("192.0.2.10-20").unwrap().len(), 11);
        assert_eq!(parse_range("192.0.2.10-192.0.3.9").unwrap().len(), 256);
        assert_eq!(parse_range("198.51.100.1").unwrap().len(), 1);
        assert!(parse_range("192.0.2.20-10").is_err());
        assert!(parse_range("192.0.2.0/33").is_err());
        assert!(parse_range("2001:db8::/64").is_err());
        assert!(parse_range("host.example").is_err());
        assert_eq!(parse_range("192.0.2.0/30").unwrap().addresses().count(), 2);
    }

    #[test]
    fn size_limit() {
        assert!(parse_ranges(&["10.0.0.0/20".into()]).is_ok());
        assert!(parse_ranges(&["10.0.0.0/19".into()]).is_err());
        let (_, total) = parse_ranges(&["10.0.0.0/24".into(), "10.0.1.1".into()]).unwrap();
        assert_eq!(total, 255);
        let e = parse_ranges(&["10.0.0.0/24".into(), "nope".into()]).unwrap_err();
        assert_eq!(e[0].0, 1);
    }
}
