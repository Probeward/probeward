//! The `win_hyperv_storage` sensor: the virtual disks of a Hyper-V host, how big their files
//! are, how big they may grow, and how much room is left on the volume each one lives on.
//!
//! The disks come from `Msvm_StorageAllocationSettingData`, whose `HostResource` is the file
//! of each disk attached to a machine. The size a disk may grow to comes from the machine's
//! `Msvm_LogicalDisk`, which exists only while the machine runs, so a stopped machine's disks
//! have a file size and a volume but no known maximum. The file size is read from
//! `CIM_DataFile` by name, one query for each disk, and the volume's free space from
//! `Win32_Volume`. How fragmented a disk file is, which Hyper-V Manager shows, comes only from
//! a method of the management service and cannot be read by enumeration, so it is not
//! reported.

use super::win_common::{self as common, Conn};
use super::win_hyperv as hv;
use super::win_service::state_code;
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The most disks one poll reads files for, so a host with thousands cannot make one poll
/// send thousands of queries.
const MAX_DISKS: usize = 200;

/// Parameters of the `win_hyperv_storage` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinHypervStorageParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Only the disks of this machine, by name or identifier. Leave it out for every machine
    /// on the host.
    #[serde(default)]
    pub vm: Option<String>,
}

pub struct WinHypervStorage;

impl KindSpec for WinHypervStorage {
    const KIND: &'static str = "win_hyperv_storage";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinHypervStorageParams;

    fn validate(p: &WinHypervStorageParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if let Some(v) = &p.vm {
            common::validate_name("vm", v, "the virtual machine name")?;
        }
        Ok(())
    }

    fn identity(p: &WinHypervStorageParams) -> String {
        format!(
            "win_hyperv_storage:{}",
            p.vm.as_deref()
                .map(|v| v.trim().to_lowercase())
                .unwrap_or_default()
        )
    }

    fn build(p: WinHypervStorageParams) -> Box<dyn Sensor> {
        Box::new(StorageSensor(p))
    }
}

struct StorageSensor(WinHypervStorageParams);

const DISKS_WQL: &str = "SELECT InstanceID,ResourceSubType,HostResource \
     FROM Msvm_StorageAllocationSettingData WHERE ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'";
const LOGICAL_DISKS_WQL: &str =
    "SELECT DeviceID,SystemName,NumberOfBlocks,BlockSize FROM Msvm_LogicalDisk";
const VOLUMES_WQL: &str = "SELECT Name,Capacity,FreeSpace FROM Win32_Volume WHERE DriveType=3";

/// One virtual disk as the host describes it.
#[derive(Debug, PartialEq)]
struct Disk {
    machine: String,
    path: String,
    /// The part of the setting's identifier after the machine's: the same as the logical
    /// disk's own identifier, which is how the two are matched.
    slot: String,
    owner: String,
    max_bytes: Option<f64>,
    file_bytes: Option<f64>,
    /// The file was looked for on a local drive and not found.
    missing: bool,
}

/// The disks in the answer to [`DISKS_WQL`], leaving out the templates Hyper-V keeps for
/// defaults (`Microsoft:Definition\...`) and drives with no file in them.
fn disks(settings: &[WmiObject], machines: &[&WmiObject]) -> Vec<Disk> {
    settings
        .iter()
        .filter_map(|o| {
            let id = o.text("InstanceID")?.strip_prefix("Microsoft:")?;
            let (owner, slot) = id.split_once('\\')?;
            if owner.eq_ignore_ascii_case("Definition") {
                return None;
            }
            let path = o.text("HostResource")?.trim();
            if path.is_empty() {
                return None;
            }
            let machine = machines
                .iter()
                .find(|m| {
                    m.text("Name")
                        .is_some_and(|n| n.eq_ignore_ascii_case(owner))
                })
                .map(|m| hv::vm_name(m).to_owned())?;
            Some(Disk {
                machine,
                path: path.to_owned(),
                slot: slot.to_owned(),
                owner: owner.to_lowercase(),
                max_bytes: None,
                file_bytes: None,
                missing: false,
            })
        })
        .collect()
}

/// Fill in each disk's maximum size from the logical disks of running machines.
fn add_maximums(disks: &mut [Disk], logical: &[WmiObject]) {
    for d in disks {
        d.max_bytes = logical
            .iter()
            .find(|l| {
                l.text("SystemName")
                    .is_some_and(|s| s.eq_ignore_ascii_case(&d.owner))
                    && l.text("DeviceID")
                        .and_then(|i| i.strip_prefix("Microsoft:"))
                        .is_some_and(|i| i.eq_ignore_ascii_case(&d.slot))
            })
            .and_then(|l| Some(l.f64("NumberOfBlocks")? * l.f64("BlockSize")?))
            .filter(|b| *b > 0.0);
    }
}

/// A path on a drive of this machine, which `CIM_DataFile` can see: `C:\...`. A share or a
/// cluster path it cannot.
fn is_local(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// `(mount point, free bytes, size in bytes)` of the volume a path is on: the volume with
/// the longest name the path starts with, which finds the volume mounted in a folder before
/// the drive that holds the folder.
fn volume_of<'a>(path: &str, volumes: &'a [WmiObject]) -> Option<(&'a str, f64, f64)> {
    let lower = path.to_lowercase();
    volumes
        .iter()
        .filter_map(|v| {
            let name = v.text("Name")?;
            if !lower.starts_with(&name.to_lowercase()) {
                return None;
            }
            Some((name, v.f64("FreeSpace")?, v.f64("Capacity")?))
        })
        .max_by_key(|(name, ..)| name.len())
}

fn gb(bytes: f64) -> String {
    if bytes < 1_073_741_824.0 {
        format!("{:.0} MB", bytes / 1_048_576.0)
    } else {
        format!("{:.1} GB", bytes / 1_073_741_824.0)
    }
}

#[async_trait]
impl Sensor for StorageSensor {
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
            virt(DISKS_WQL),
            virt(LOGICAL_DISKS_WQL),
            WqlQuery::cimv2(VOLUMES_WQL),
        ];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (Some(service), Some(systems), Some(settings), Some(logical), Some(volumes)) = (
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
        if vmms != "Running" {
            let mut channels = vec![ChannelValue::new("vmms_state", state_code(vmms))];
            channels.extend(CHANNELS.iter().map(|k| ChannelValue::unknown(*k)));
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "the Hyper-V management service is {}, so no disk can be read",
                    vmms.to_lowercase()
                )),
                previous,
            );
        }
        let systems = match systems {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let settings = match settings {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let volumes = volumes.unwrap_or_default();
        let mut machines: Vec<&WmiObject> = systems.iter().filter(|o| hv::is_vm(o)).collect();
        if let Some(wanted) = p.vm.as_deref() {
            match hv::find_vm(&systems, wanted) {
                Some(one) => machines = vec![one],
                None => {
                    return PollOutput::failed(
                        FailureKind::Config,
                        format!(
                            "the host has no virtual machine named {} ({})",
                            wanted.trim(),
                            hv::name_list(&hv::vm_names(&systems))
                        ),
                        previous,
                    );
                }
            }
        }
        let mut found = disks(&settings, &machines);
        found.sort_by(|a, b| (&a.machine, &a.path).cmp(&(&b.machine, &b.path)));
        let skipped = found.len().saturating_sub(MAX_DISKS);
        found.truncate(MAX_DISKS);
        add_maximums(&mut found, &logical.unwrap_or_default());

        // One query for each local file, by name. The names come from the host's own answer
        // and are escaped, so nothing the sensor was configured with reaches a query.
        let local: Vec<usize> = (0..found.len())
            .filter(|i| is_local(&found[*i].path))
            .collect();
        let file_queries: Vec<WqlQuery> = local
            .iter()
            .map(|i| {
                WqlQuery::cimv2(format!(
                    "SELECT Name,FileSize FROM CIM_DataFile WHERE Name='{}'",
                    common::wql_string(&found[*i].path)
                ))
            })
            .collect();
        if !file_queries.is_empty() {
            let answers = match common::run_each(ctx, &conn, &file_queries, &previous).await {
                Ok(a) => a,
                Err(out) => return out,
            };
            for (i, answer) in local.iter().zip(answers) {
                match answer {
                    Ok(rows) => match rows.first().and_then(|r| r.f64("FileSize")) {
                        Some(size) => found[*i].file_bytes = Some(size),
                        None => found[*i].missing = true,
                    },
                    Err(e) => return PollOutput::from_error(e, previous),
                }
            }
        }

        let sum = |f: &dyn Fn(&Disk) -> Option<f64>| {
            let v: Vec<f64> = found.iter().filter_map(f).collect();
            (!v.is_empty()).then(|| v.iter().sum::<f64>())
        };
        let file_total = sum(&|d| d.file_bytes);
        let max_total = sum(&|d| d.max_bytes);
        let fullest = found
            .iter()
            .filter_map(|d| Some((d, d.file_bytes? / d.max_bytes? * 100.0)))
            .max_by(|a, b| a.1.total_cmp(&b.1));
        let missing: Vec<&Disk> = found.iter().filter(|d| d.missing).collect();
        let least_free = found
            .iter()
            .filter_map(|d| {
                let (mount, free, capacity) = volume_of(&d.path, &volumes)?;
                (capacity > 0.0).then(|| (d, mount, free, free / capacity * 100.0))
            })
            .min_by(|a, b| a.3.total_cmp(&b.3));

        let opt = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let channels = vec![
            ChannelValue::new("vmms_state", state_code(vmms)),
            ChannelValue::new("disks", found.len() as f64),
            ChannelValue::new("disks_missing", missing.len() as f64),
            opt("file_size_bytes", file_total),
            opt("max_size_bytes", max_total),
            opt("fill_pct", fullest.map(|(_, pct)| pct.clamp(0.0, 100.0))),
            opt("volume_free_pct", least_free.map(|l| l.3)),
            opt("volume_free_bytes", least_free.map(|l| l.2)),
        ];

        let mut message = format!(
            "{} virtual disk{}",
            found.len(),
            if found.len() == 1 { "" } else { "s" }
        );
        if let Some(f) = file_total {
            message.push_str(&format!(", {} in files", gb(f)));
        }
        if let Some(m) = max_total {
            message.push_str(&format!(" of {} that the running machines allow", gb(m)));
        }
        if let Some((d, mount, free, pct)) = least_free {
            message.push_str(&format!(
                "; least room is {} ({pct:.0}% free) on {mount}, under {}",
                gb(free),
                d.machine
            ));
        }
        if !missing.is_empty() {
            message.push_str(&format!(
                "; no file for {}",
                missing
                    .iter()
                    .take(5)
                    .map(|d| format!("{} ({})", d.path, d.machine))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if skipped > 0 {
            message.push_str(&format!("; {skipped} more disks were not read"));
        }
        PollOutput::ok(channels, None, Some(message), previous)
    }
}

/// Every channel but the service state, for the poll that can read none of them.
const CHANNELS: &[&str] = &[
    "disks",
    "disks_missing",
    "file_size_bytes",
    "max_size_bytes",
    "fill_pct",
    "volume_free_pct",
    "volume_free_bytes",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    #[test]
    fn the_longest_mount_point_decides_the_volume() {
        let vols = [
            wmi(
                "V",
                &[("Name", "C:\\"), ("Capacity", "100"), ("FreeSpace", "50")],
            ),
            wmi(
                "V",
                &[
                    ("Name", "C:\\ClusterStorage\\Volume1\\"),
                    ("Capacity", "10"),
                    ("FreeSpace", "1"),
                ],
            ),
        ];
        let c = volume_of("c:\\vms\\a.vhdx", &vols).unwrap();
        assert_eq!((c.0, c.1), ("C:\\", 50.0));
        let m = volume_of("C:\\ClusterStorage\\Volume1\\a\\b.vhdx", &vols).unwrap();
        assert_eq!(m.0, "C:\\ClusterStorage\\Volume1\\");
        assert!(volume_of("\\\\server\\share\\a.vhdx", &vols).is_none());
    }

    #[test]
    fn only_drive_letter_paths_are_local() {
        assert!(is_local("C:\\a.vhdx"));
        assert!(!is_local("\\\\server\\share\\a.vhdx"));
        assert!(!is_local("C"));
    }
}
