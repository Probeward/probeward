//! What the Hyper-V sensors share: the namespace, the queries that list the host and the
//! virtual machines, and the numbers Hyper-V uses for states.
//!
//! Everything comes from `root\virtualization\v2` by plain WQL enumeration, with two
//! additions from `root\cimv2`: the hypervisor's own processor counters (the root operating
//! system's `Win32_PerfRawData_PerfOS_Processor` sees only the root partition, so it says
//! nothing about the load the guests put on the processors) and the files and volumes behind
//! the virtual disks. The management service's methods, such as the one that returns a
//! machine's summary or a disk's state, cannot be called from an enumeration, so a figure
//! that only a method gives is not reported.

use crate::proto::winrm::WmiObject;
use chrono::{DateTime, Utc};

/// The namespace of the Hyper-V WMI provider on Windows Server 2016 and later.
pub const NAMESPACE: &str = "root/virtualization/v2";

/// The management service. Its state is the first thing to look at: without it every other
/// answer is empty or a fault.
pub const VMMS_WQL: &str = "SELECT Name,State FROM Win32_Service WHERE Name='vmms'";

/// The host and every virtual machine. The host is the row whose caption is
/// [`HOST_CAPTION`]; the rest are machines.
pub const SYSTEMS_WQL: &str = "SELECT Name,ElementName,Caption,EnabledState,HealthState,\
     OperationalStatus,OnTimeInMilliseconds,ReplicationState,ReplicationHealth,\
     LastReplicationTime FROM Msvm_ComputerSystem";

/// The machines alone and only what discovery needs of them.
pub(crate) const VMS_WQL: &str = "SELECT Name,ElementName,Caption,EnabledState FROM Msvm_ComputerSystem WHERE Caption='Virtual Machine'";

pub const HOST_CAPTION: &str = "Hosting Computer System";
pub const VM_CAPTION: &str = "Virtual Machine";

/// `EnabledState` of a machine that is running.
pub const RUNNING: u64 = 2;
/// `EnabledState` of a machine that is turned off.
pub const OFF: u64 = 3;

/// `HealthState` of a machine or host that is fine.
pub const HEALTH_OK: u64 = 5;

pub fn is_host(o: &WmiObject) -> bool {
    o.text("Caption")
        .is_some_and(|c| c.eq_ignore_ascii_case(HOST_CAPTION))
}

pub fn is_vm(o: &WmiObject) -> bool {
    o.text("Caption")
        .is_some_and(|c| c.eq_ignore_ascii_case(VM_CAPTION))
}

/// The machine's name as Hyper-V Manager shows it.
pub fn vm_name(o: &WmiObject) -> &str {
    o.text("ElementName").unwrap_or("?")
}

/// The names of the machines in an answer to [`SYSTEMS_WQL`] or [`VMS_WQL`], in order.
pub fn vm_names(objects: &[WmiObject]) -> Vec<String> {
    let mut names: Vec<String> = objects
        .iter()
        .filter(|o| is_vm(o))
        .map(|o| vm_name(o).to_owned())
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    names
}

/// The machine called `wanted`, by name or by its identifier, without regard to case.
pub fn find_vm<'a>(objects: &'a [WmiObject], wanted: &str) -> Option<&'a WmiObject> {
    let wanted = wanted.trim();
    objects.iter().filter(|o| is_vm(o)).find(|o| {
        vm_name(o).eq_ignore_ascii_case(wanted)
            || o.text("Name")
                .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
    })
}

/// A list of names for a message: the first ten, or a word for none.
pub fn name_list(names: &[String]) -> String {
    if names.is_empty() {
        "it lists none".to_owned()
    } else {
        format!(
            "it lists {}",
            names
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// The words for an `EnabledState` of a machine, as Hyper-V Manager says them.
pub fn state_name(code: u64) -> &'static str {
    match code {
        2 => "running",
        3 => "off",
        4 => "shutting down",
        6 => "saved",
        9 => "paused",
        10 => "starting",
        11 => "reset",
        32768 => "paused",
        32769 => "saved",
        32770 => "starting",
        32771 => "taking a snapshot",
        32773 => "saving",
        32774 => "stopping",
        32776 => "pausing",
        32777 => "resuming",
        _ => "in an unknown state",
    }
}

/// The words for a `HealthState`.
pub fn health_name(code: u64) -> &'static str {
    match code {
        5 => "OK",
        10 => "degraded",
        15 => "minor failure",
        20 => "major failure",
        25 => "critical failure",
        30 => "non-recoverable error",
        _ => "unknown",
    }
}

/// The wall-clock time a WMI date property holds, when it holds one: Hyper-V writes
/// `1601-01-01` where a time has never been set.
pub fn real_time(text: Option<&str>) -> Option<DateTime<Utc>> {
    let t = super::win_common::parse_datetime(text?)?;
    (t.timestamp() > 86_400 * 365).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    fn system(name: &str, caption: &str) -> WmiObject {
        wmi(
            "Msvm_ComputerSystem",
            &[
                ("Name", "3F2A9C10-5B7D-4E21-9A4C-8D6E1F0B2C34"),
                ("ElementName", name),
                ("Caption", caption),
            ],
        )
    }

    #[test]
    fn the_host_and_the_machines_are_told_apart() {
        let all = [system("HOST", HOST_CAPTION), system("web", VM_CAPTION)];
        assert!(is_host(&all[0]) && !is_vm(&all[0]));
        assert!(is_vm(&all[1]) && !is_host(&all[1]));
        assert_eq!(vm_names(&all), ["web"]);
    }

    #[test]
    fn a_machine_is_found_by_name_or_identifier_in_any_case() {
        let all = [system("HOST", HOST_CAPTION), system("Web", VM_CAPTION)];
        assert!(find_vm(&all, " web ").is_some());
        assert!(find_vm(&all, "3f2a9c10-5b7d-4e21-9a4c-8d6e1f0b2c34").is_some());
        // The host has the same kind of row and must never be taken for a machine.
        assert!(find_vm(&all, "HOST").is_none());
    }

    #[test]
    fn a_time_that_was_never_set_is_not_a_time() {
        assert!(real_time(Some("1601-01-01T00:00:00Z")).is_none());
        assert!(real_time(Some("2026-11-30T15:37:28Z")).is_some());
        assert!(real_time(None).is_none());
    }
}
