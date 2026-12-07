//! Discovery: fingerprint an address, match device templates, propose sensors.
//!
//! Protocol fallback (SNMP v3/v2c, SSH or WinRM, then HTTP, then ICMP) happens here and only here.
//! A sensor whose protocol stops working later reports a failed poll.

pub mod compare;
mod docker;
mod enrich;
mod fingerprint;
mod kubernetes;
mod proposal;
mod proxmox;
mod scan;
mod vmware;

pub use docker::{DockerContainerEntry, DockerFinding};
pub use enrich::{MAX_COLUMNS, MAX_GETS, enrich};
pub use fingerprint::{
    CheckResult, DEFAULT_TCP_PORTS, DiscoveryCredential, DiscoveryRequest, Fingerprint, HypervVm,
    IcmpFinding, InterfaceInfo, MountInfo, SnmpFinding, SshFinding, StorageInfo, TableCell,
    TcpFinding, WindowsService, WinrmFinding, WinrmListener, fingerprint, real_mounts,
};
pub use kubernetes::{
    KubeNodeEntry, KubeWorkloadEntry, KubernetesFinding, MAX_NAMESPACES,
    MAX_NODES as MAX_KUBE_NODES, MAX_WORKLOADS as MAX_KUBE_WORKLOADS, SYSTEM_NAMESPACES,
};
pub use proposal::{
    DiscoveryProposal, ExistingSensor, ProposalDiff, ProposedSensor, ProtocolBadge, TemplateRef,
    condition_holds, diff_against_existing, propose, select_templates, template_matches,
};
pub use proxmox::{ProxmoxFinding, PveGuest, PveNode, PveStorage};
pub use scan::{HARD_MAX_HOSTS, RangeError, ScanResult, expand_range, scan, scan_each};
pub use vmware::{VmwareDatastoreEntry, VmwareFinding, VmwareHostEntry, VmwareVmEntry};
