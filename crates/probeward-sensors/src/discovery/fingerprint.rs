//! Probing one address: ICMP, TCP ports with banners, SNMP, SSH and WinRM.

use crate::error::ProtoError;
use crate::proto::Clients;
use crate::proto::icmp::PingRequest;
use crate::proto::snmp::{SnmpSession, SnmpValue};
use crate::proto::ssh::SshExecRequest;
use crate::proto::tcp::BannerRead;
use crate::proto::winrm::{WinrmTarget, WqlQuery};
use crate::sensors::snmp_common::{self, oids};
use crate::sensors::ssh_common;
use crate::sensors::{win_ad_replication, win_disk, win_hyperv, win_net, win_service};
use probeward_model::{Credential, CredentialId, FailureKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Ports probed when the caller gives none: the services the shipped templates know.
pub const DEFAULT_TCP_PORTS: &[u16] = &[
    21, 22, 25, 53, 80, 110, 143, 389, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5985,
    5986, 6379, 8006, 2376, 6443,
];

/// A credential offered to discovery, with the id the server will store on the device.
#[derive(Clone)]
pub struct DiscoveryCredential {
    pub id: CredentialId,
    pub credential: Credential,
}

#[derive(Clone)]
pub struct DiscoveryRequest {
    pub address: IpAddr,
    pub hostname: Option<String>,
    /// SNMP credentials. Version 3 ones are tried before version 2c, whatever the order here.
    pub snmp_credentials: Vec<DiscoveryCredential>,
    pub ssh_credentials: Vec<DiscoveryCredential>,
    /// Windows credentials for WinRM, tried in the order given.
    pub windows_credentials: Vec<DiscoveryCredential>,
    /// `secret` credentials: API tokens tried against a Proxmox VE host on port 8006.
    pub secret_credentials: Vec<DiscoveryCredential>,
    /// `vsphere` credentials tried against an ESXi host or vCenter on port 443.
    pub vsphere_credentials: Vec<DiscoveryCredential>,
    /// `tls_client` credentials tried against a Docker daemon on its TLS port.
    pub tls_client_credentials: Vec<DiscoveryCredential>,
    /// `kubernetes` credentials (service account tokens) tried against a Kubernetes API server.
    pub kubernetes_credentials: Vec<DiscoveryCredential>,
    pub tcp_ports: Vec<u16>,
    pub snmp_port: u16,
    pub ssh_port: u16,
    /// Where the vSphere API is looked for.
    pub vsphere_port: u16,
    /// Where the Docker Engine API is looked for.
    pub docker_port: u16,
    /// Where a Kubernetes API server is looked for.
    pub kubernetes_port: u16,
    /// The namespaces whose workloads a Kubernetes cluster is read for. Empty: every namespace
    /// but the system ones (`kube-system`, `kube-public`, `kube-node-lease`).
    pub kubernetes_namespaces: Vec<String>,
    /// WinRM over HTTP with message encryption.
    pub winrm_http_port: u16,
    /// WinRM over HTTPS.
    pub winrm_https_port: u16,
    /// Budget for each individual check.
    pub check_timeout: Duration,
    /// How long to wait for a greeting after a TCP connect.
    pub banner_wait: Duration,
}

impl DiscoveryRequest {
    pub fn new(address: IpAddr) -> Self {
        Self {
            address,
            hostname: None,
            snmp_credentials: Vec::new(),
            ssh_credentials: Vec::new(),
            windows_credentials: Vec::new(),
            secret_credentials: Vec::new(),
            vsphere_credentials: Vec::new(),
            tls_client_credentials: Vec::new(),
            kubernetes_credentials: Vec::new(),
            tcp_ports: DEFAULT_TCP_PORTS.to_vec(),
            snmp_port: 161,
            ssh_port: 22,
            vsphere_port: super::vmware::VSPHERE_PORT,
            docker_port: super::docker::DOCKER_PORT,
            kubernetes_port: super::kubernetes::KUBERNETES_PORT,
            kubernetes_namespaces: Vec::new(),
            winrm_http_port: crate::proto::winrm::DEFAULT_HTTP_PORT,
            winrm_https_port: crate::proto::winrm::DEFAULT_HTTPS_PORT,
            check_timeout: Duration::from_secs(3),
            banner_wait: Duration::from_millis(500),
        }
    }
}

/// One attempted check and how it went. Failures say why, so the operator can see what to
/// fix (a wrong community, a closed port, a rejected key).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    /// `icmp`, `tcp:<port>`, `snmp:v2c`, `snmp:v3`, `ssh`, `winrm:<port>`, `winrm`.
    pub check: String,
    pub ok: bool,
    pub detail: String,
    /// The failure class when the check failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureKind>,
}

impl CheckResult {
    pub(crate) fn ok(check: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            check: check.into(),
            ok: true,
            detail: detail.into(),
            failure: None,
        }
    }
    pub(crate) fn failed(check: impl Into<String>, e: &ProtoError) -> Self {
        Self {
            check: check.into(),
            ok: false,
            detail: e.message.clone(),
            failure: Some(e.kind),
        }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct IcmpFinding {
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TcpFinding {
    pub port: u16,
    pub open: bool,
    /// The greeting the server sent, lossily decoded and trimmed.
    pub banner: Option<String>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub index: u32,
    /// ifName, or ifDescr where the device has no ifName.
    pub name: String,
    pub descr: Option<String>,
    pub if_type: Option<i64>,
    pub admin_status: Option<i64>,
    pub oper_status: Option<i64>,
}

impl InterfaceInfo {
    /// ifType softwareLoopback.
    pub fn is_loopback(&self) -> bool {
        self.if_type == Some(24)
    }
    pub fn is_operational(&self) -> bool {
        self.oper_status == Some(1)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct SnmpFinding {
    pub credential_id: CredentialId,
    /// The UDP port that answered.
    pub port: u16,
    /// `v2c` or `v3`.
    pub version: String,
    pub sys_object_id: Option<String>,
    pub sys_descr: Option<String>,
    pub sys_name: Option<String>,
    /// Which sensor families the agent can serve: `uptime`, `cpu`, `memory`, `interfaces`,
    /// `storage`, `ups`, `printer`, `environment` and `synology`.
    pub supports: BTreeSet<String>,
    pub interfaces: Vec<InterfaceInfo>,
    /// Fixed disks from the host resources storage table, worth a disk sensor each.
    #[serde(default)]
    pub storage: Vec<StorageInfo>,
    /// Objects read for the `snmp_get` conditions of templates that could match, by dotted
    /// OID, as text. Objects the agent does not have are absent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub objects: BTreeMap<String, String>,
    /// Table columns walked for the `snmp_table` expansions of the matching templates, by
    /// dotted column OID, in walk order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub columns: BTreeMap<String, Vec<TableCell>>,
}

/// One row of a walked column: the index after the column OID, and the value as text.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TableCell {
    pub index: String,
    pub value: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct StorageInfo {
    /// hrStorageIndex.
    pub index: u32,
    /// hrStorageDescr: the mount point or drive.
    pub descr: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct MountInfo {
    pub mount: String,
    pub filesystem: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct SshFinding {
    pub credential_id: CredentialId,
    /// The TCP port that answered.
    pub port: u16,
    /// Output of `uname -sr`.
    pub uname: String,
    pub host_key: String,
    pub mounts: Vec<MountInfo>,
    /// Running, enabled, well-known systemd services (see `ssh_linux::proposed_services`).
    #[serde(default)]
    pub services: Vec<String>,
}

/// A WinRM listener that answered an unauthenticated request.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct WinrmListener {
    pub port: u16,
    pub https: bool,
    /// What it offers: `Negotiate`, `Kerberos`, `Basic`, `CredSSP`.
    pub auth_schemes: Vec<String>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct WindowsService {
    pub name: String,
    pub display_name: String,
}

/// A virtual machine found on a Hyper-V host.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct HypervVm {
    pub name: String,
    pub running: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct WinrmFinding {
    pub credential_id: CredentialId,
    /// The listener that worked.
    pub port: u16,
    pub https: bool,
    /// `Win32_OperatingSystem.Caption`, such as `Microsoft Windows 11 Pro`.
    pub caption: String,
    /// Such as `10.0.26100`.
    pub version: String,
    /// 1 workstation, 2 domain controller, 3 server.
    pub product_type: Option<u64>,
    /// The NetBIOS computer name.
    pub computer_name: Option<String>,
    /// Drive letters of fixed volumes.
    pub volumes: Vec<String>,
    /// Counter names of the physical network adapters that are connected, such as
    /// `Intel[R] PRO_1000 MT Network Connection`.
    #[serde(default)]
    pub adapters: Vec<String>,
    /// Host names of the domain controllers this machine receives replication from. Empty
    /// on a machine that is not a domain controller, which answers the query with a fault.
    #[serde(default)]
    pub replication_partners: Vec<String>,
    /// The virtual machines of a Hyper-V host. Empty on a machine that is not one, which
    /// answers the query with a fault.
    #[serde(default)]
    pub hyperv_vms: Vec<HypervVm>,
    /// Server-role services (`win_service::ROLE_SERVICES`) set to start automatically.
    pub services: Vec<WindowsService>,
}

impl WinrmFinding {
    /// What the `windows_regex` condition matches: caption and version.
    pub fn description(&self) -> String {
        format!("{} {}", self.caption, self.version)
    }
}

/// Everything learned about one address.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Fingerprint {
    pub address: IpAddr,
    pub hostname: Option<String>,
    pub icmp: IcmpFinding,
    pub tcp: Vec<TcpFinding>,
    pub snmp: Option<SnmpFinding>,
    pub ssh: Option<SshFinding>,
    /// Listeners found without logging in.
    #[serde(default)]
    pub winrm_listeners: Vec<WinrmListener>,
    #[serde(default)]
    pub winrm: Option<WinrmFinding>,
    /// A Proxmox VE host on port 8006.
    #[serde(default)]
    pub proxmox: Option<super::proxmox::ProxmoxFinding>,
    /// An ESXi host or vCenter on port 443.
    #[serde(default)]
    pub vmware: Option<super::vmware::VmwareFinding>,
    /// A Docker daemon on its TLS port.
    #[serde(default)]
    pub docker: Option<super::docker::DockerFinding>,
    /// A Kubernetes API server, on port 6443 unless the request says otherwise.
    #[serde(default)]
    pub kubernetes: Option<super::kubernetes::KubernetesFinding>,
    pub checks: Vec<CheckResult>,
}

impl Fingerprint {
    /// Did anything at all answer?
    pub fn responded(&self) -> bool {
        self.icmp.reachable
            || self.snmp.is_some()
            || self.ssh.is_some()
            || !self.winrm_listeners.is_empty()
            || self.tcp.iter().any(|t| t.open)
    }
    pub fn port_open(&self, port: u16) -> bool {
        self.tcp.iter().any(|t| t.port == port && t.open)
    }
}

/// Probe one address. Never fails: a check that goes wrong is recorded in `checks`.
pub async fn fingerprint(clients: &Clients, req: &DiscoveryRequest) -> Fingerprint {
    let (icmp, tcp, snmp, ssh, winrm) = tokio::join!(
        probe_icmp(clients, req),
        probe_tcp(clients, req),
        probe_snmp(clients, req),
        probe_ssh(clients, req),
        probe_winrm(clients, req),
    );
    let mut checks = vec![icmp.1];
    checks.extend(tcp.1);
    checks.extend(snmp.1);
    checks.extend(ssh.1);
    checks.extend(winrm.2);
    let (proxmox, proxmox_checks) = super::proxmox::probe_proxmox(
        clients,
        req,
        tcp.0
            .iter()
            .any(|t| t.port == super::proxmox::PROXMOX_PORT && t.open),
    )
    .await;
    checks.extend(proxmox_checks);
    let (vmware, vmware_checks) = super::vmware::probe_vmware(
        clients,
        req,
        tcp.0.iter().any(|t| t.port == req.vsphere_port && t.open),
    )
    .await;
    checks.extend(vmware_checks);
    let (docker, docker_checks) = super::docker::probe_docker(
        clients,
        req,
        tcp.0.iter().any(|t| t.port == req.docker_port && t.open),
    )
    .await;
    checks.extend(docker_checks);
    let (kubernetes, kubernetes_checks) = super::kubernetes::probe_kubernetes(
        clients,
        req,
        tcp.0
            .iter()
            .any(|t| t.port == req.kubernetes_port && t.open),
    )
    .await;
    checks.extend(kubernetes_checks);
    Fingerprint {
        address: req.address,
        hostname: req.hostname.clone(),
        icmp: icmp.0,
        tcp: tcp.0,
        snmp: snmp.0,
        ssh: ssh.0,
        winrm_listeners: winrm.0,
        winrm: winrm.1,
        proxmox,
        vmware,
        docker,
        kubernetes,
        checks,
    }
}

async fn probe_icmp(clients: &Clients, req: &DiscoveryRequest) -> (IcmpFinding, CheckResult) {
    let ping = PingRequest {
        addr: req.address,
        count: 2,
        spacing: Duration::from_millis(100),
        reply_timeout: req.check_timeout.min(Duration::from_secs(2)),
        payload_size: 32,
    };
    match clients.icmp.ping(&ping).await {
        Ok(replies) => {
            let rtts: Vec<f64> = replies
                .iter()
                .flatten()
                .map(|d| d.as_secs_f64() * 1000.0)
                .collect();
            if rtts.is_empty() {
                (
                    IcmpFinding {
                        reachable: false,
                        rtt_ms: None,
                    },
                    CheckResult::failed("icmp", &ProtoError::timeout("no echo reply")),
                )
            } else {
                let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
                (
                    IcmpFinding {
                        reachable: true,
                        rtt_ms: Some(avg),
                    },
                    CheckResult::ok("icmp", format!("echo reply in {avg:.1} ms")),
                )
            }
        }
        Err(e) => (
            IcmpFinding {
                reachable: false,
                rtt_ms: None,
            },
            CheckResult::failed("icmp", &e),
        ),
    }
}

async fn probe_tcp(
    clients: &Clients,
    req: &DiscoveryRequest,
) -> (Vec<TcpFinding>, Vec<CheckResult>) {
    let ports: BTreeSet<u16> = req.tcp_ports.iter().copied().filter(|p| *p != 0).collect();
    let probes = ports.into_iter().map(|port| async move {
        let addr = SocketAddr::new(req.address, port);
        let banner = BannerRead {
            wait: req.banner_wait,
            max_bytes: 256,
        };
        match clients
            .tcp
            .connect(addr, req.check_timeout, Some(banner))
            .await
        {
            Ok(c) => {
                let text = c
                    .banner
                    .as_deref()
                    .map(|b| String::from_utf8_lossy(b).trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .map(|t| {
                        t.chars()
                            .filter(|c| !c.is_control() || *c == ' ')
                            .take(120)
                            .collect()
                    });
                let detail = match &text {
                    Some(t) => format!("open, greeting {t:?}"),
                    None => "open".to_owned(),
                };
                (
                    TcpFinding {
                        port,
                        open: true,
                        banner: text,
                    },
                    CheckResult::ok(format!("tcp:{port}"), detail),
                )
            }
            Err(e) => (
                TcpFinding {
                    port,
                    open: false,
                    banner: None,
                },
                CheckResult::failed(format!("tcp:{port}"), &e),
            ),
        }
    });
    let results = futures::future::join_all(probes).await;
    results.into_iter().unzip()
}

fn version_tag(c: &Credential) -> &'static str {
    match c {
        Credential::SnmpV3 { .. } => "v3",
        _ => "v2c",
    }
}

async fn probe_snmp(
    clients: &Clients,
    req: &DiscoveryRequest,
) -> (Option<SnmpFinding>, Vec<CheckResult>) {
    let mut creds: Vec<&DiscoveryCredential> = req
        .snmp_credentials
        .iter()
        .filter(|c| {
            matches!(
                c.credential,
                Credential::SnmpV2c { .. } | Credential::SnmpV3 { .. }
            )
        })
        .collect();
    // v3 before v2c, otherwise the order given.
    creds.sort_by_key(|c| matches!(c.credential, Credential::SnmpV2c { .. }));
    let mut checks = Vec::new();
    let addr = SocketAddr::new(req.address, req.snmp_port);
    for c in creds {
        let check = format!("snmp:{}", version_tag(&c.credential));
        match clients
            .snmp
            .open(addr, &c.credential, req.check_timeout)
            .await
        {
            Err(e) => checks.push(CheckResult::failed(check, &e)),
            Ok(session) => match read_snmp(session.as_ref(), c, req.snmp_port).await {
                Ok(finding) => {
                    checks.push(CheckResult::ok(
                        check,
                        format!(
                            "{} answered{}",
                            finding.version,
                            finding
                                .sys_object_id
                                .as_deref()
                                .map(|o| format!(", sysObjectID {o}"))
                                .unwrap_or_default()
                        ),
                    ));
                    return (Some(finding), checks);
                }
                Err(e) => checks.push(CheckResult::failed(check, &e)),
            },
        }
    }
    if checks.is_empty() {
        checks.push(CheckResult {
            check: "snmp".into(),
            ok: false,
            detail: "no SNMP credential was offered".into(),
            failure: Some(FailureKind::Config),
        });
    }
    (None, checks)
}

async fn read_snmp(
    session: &dyn SnmpSession,
    cred: &DiscoveryCredential,
    port: u16,
) -> Result<SnmpFinding, ProtoError> {
    let wanted = [oids::sys_object_id(), oids::sys_descr(), oids::sys_name()];
    let got = snmp_common::get_present(session, &wanted).await?;
    let sys_object_id = got
        .get(&wanted[0])
        .and_then(|v| v.as_oid())
        .map(|o| o.to_string());
    let sys_descr = got.get(&wanted[1]).and_then(|v| v.as_text());
    let sys_name = got.get(&wanted[2]).and_then(|v| v.as_text());
    if sys_object_id.is_none() && sys_descr.is_none() && sys_name.is_none() {
        return Err(ProtoError::protocol(
            "the agent answered but returned none of sysObjectID, sysDescr and sysName",
        ));
    }

    let mut supports = BTreeSet::new();
    // Capability probes. Errors here only mean "not supported"; the agent has already shown
    // it is there.
    let uptime = [
        oids::hr_system_uptime(),
        oids::snmp_engine_time(),
        oids::sys_uptime(),
    ];
    if snmp_common::get_present(session, &uptime)
        .await
        .is_ok_and(|m| !m.is_empty())
    {
        supports.insert("uptime".to_owned());
    }
    let has_rows = |rows: &Result<Vec<_>, ProtoError>| rows.as_ref().is_ok_and(|r| !r.is_empty());
    let hr_load = session.walk(&oids::hr_processor_load()).await;
    let ucd_idle = snmp_common::get_present(session, &[oids::ss_cpu_idle()]).await;
    if has_rows(&hr_load) || ucd_idle.is_ok_and(|m| !m.is_empty()) {
        supports.insert("cpu".to_owned());
    }
    // The cheap UCD object first: asking an agent for hrStorage makes it statistics every
    // mounted filesystem, which hangs while any one of them is stalled.
    let ucd_mem = snmp_common::get_present(session, &[oids::mem_total_real()]).await;
    let memory = if ucd_mem.is_ok_and(|m| !m.is_empty()) {
        true
    } else {
        session
            .walk(&oids::hr_storage_type())
            .await
            .is_ok_and(|rows| {
                snmp_common::column(&rows, &oids::hr_storage_type())
                    .values()
                    .any(|v| v.as_oid() == Some(&oids::hr_storage_ram()))
            })
    };
    if memory {
        supports.insert("memory".to_owned());
    }

    let interfaces = read_interfaces(session).await.unwrap_or_default();
    if !interfaces.is_empty() {
        supports.insert("interfaces".to_owned());
    }

    let storage = read_storage(session).await.unwrap_or_default();
    if !storage.is_empty() {
        supports.insert("storage".to_owned());
    }
    // The UPS-MIB battery status object answers on a UPS and nowhere else. APC management cards
    // often serve only their own PowerNet MIB; its output status object is the one they all have.
    let ups_status = crate::proto::snmp::oid("1.3.6.1.2.1.33.1.2.1.0");
    if snmp_common::get_present(
        session,
        &[
            ups_status,
            crate::sensors::snmp_ups::powernet_output_status(),
        ],
    )
    .await
    .is_ok_and(|m| !m.is_empty())
    {
        supports.insert("ups".to_owned());
    }
    // A printer lists itself in HOST-RESOURCES as well as in the Printer-MIB.
    let printers = session
        .walk(&crate::sensors::snmp_printer::printer_table())
        .await;
    if has_rows(&printers) {
        supports.insert("printer".to_owned());
    }
    // A Synology answers as a net-snmp agent, and is told from one by its own system status
    // object. Only a net-snmp agent is asked.
    let net_snmp = sys_object_id.as_deref().is_some_and(|o| {
        o.trim_start_matches('.')
            .starts_with("1.3.6.1.4.1.8072.3.2")
    });
    if net_snmp
        && snmp_common::get_present(
            session,
            &[crate::proto::snmp::oid("1.3.6.1.4.1.6574.1.1.0")],
        )
        .await
        .is_ok_and(|m| !m.is_empty())
    {
        supports.insert("synology".to_owned());
    }
    // Temperature or humidity probes that answer: those of APC devices.
    if crate::sensors::snmp_environment::has_probes(session).await {
        supports.insert("environment".to_owned());
    }

    Ok(SnmpFinding {
        credential_id: cred.id,
        port,
        version: version_tag(&cred.credential).to_owned(),
        sys_object_id,
        sys_descr,
        sys_name,
        supports,
        interfaces,
        storage,
        objects: BTreeMap::new(),
        columns: BTreeMap::new(),
    })
}

/// Mount points under these are not worth a sensor: pseudo and container filesystems that
/// the agent lists as disks.
const NOISY_PREFIXES: &[&str] = &[
    "/run",
    "/sys",
    "/proc",
    "/dev",
    "/tmp",
    "/snap",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/kubelet",
    "/var/snap",
];
/// At most this many disks are proposed for one device.
const MAX_STORAGE: usize = 12;

async fn read_storage(session: &dyn SnmpSession) -> Result<Vec<StorageInfo>, ProtoError> {
    let types = session.walk(&oids::hr_storage_type()).await?;
    let descrs = session.walk(&oids::hr_storage_descr()).await?;
    let units = session.walk(&oids::hr_storage_units()).await?;
    let sizes = session.walk(&oids::hr_storage_size()).await?;
    let used = session.walk(&oids::hr_storage_used()).await?;
    let fixed_disk = crate::proto::snmp::oid("1.3.6.1.2.1.25.2.1.4");
    let types = snmp_common::column(&types, &oids::hr_storage_type());
    let descrs = snmp_common::column(&descrs, &oids::hr_storage_descr());
    let units = snmp_common::column(&units, &oids::hr_storage_units());
    let sizes = snmp_common::column(&sizes, &oids::hr_storage_size());
    let used = snmp_common::column(&used, &oids::hr_storage_used());
    // One entry per filesystem: bind mounts and subvolumes list the same one under many
    // names with the same size and use, so the shortest name of such a group stands for it.
    let mut groups: std::collections::BTreeMap<(u64, u64, u64), StorageInfo> =
        std::collections::BTreeMap::new();
    for (idx, ty) in &types {
        let [index] = idx.as_slice() else { continue };
        if ty.as_oid() != Some(&fixed_disk) {
            continue;
        }
        let Some(descr) = descrs
            .get(idx)
            .and_then(|v| v.as_text())
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
        else {
            continue;
        };
        let num = |m: &std::collections::BTreeMap<Vec<u32>, &SnmpValue>| {
            m.get(idx).and_then(|v| v.as_u64()).unwrap_or(0)
        };
        let size = num(&sizes);
        let noisy = NOISY_PREFIXES
            .iter()
            .any(|p| descr == *p || descr.starts_with(&format!("{p}/")));
        if size == 0 || noisy {
            continue;
        }
        let key = (size, num(&used), num(&units));
        let candidate = StorageInfo {
            index: *index,
            descr,
        };
        match groups.get(&key) {
            Some(have)
                if (have.descr.len(), &have.descr) <= (candidate.descr.len(), &candidate.descr) => {
            }
            _ => {
                groups.insert(key, candidate);
            }
        }
    }
    let mut out: Vec<StorageInfo> = groups.into_values().collect();
    out.sort_by_key(|d| d.index);
    out.truncate(MAX_STORAGE);
    Ok(out)
}

async fn read_interfaces(session: &dyn SnmpSession) -> Result<Vec<InterfaceInfo>, ProtoError> {
    let descr_rows = session.walk(&oids::if_descr()).await?;
    let name_rows = session.walk(&oids::if_name()).await?;
    let type_rows = session.walk(&oids::if_type()).await?;
    let admin_rows = session.walk(&oids::if_admin_status()).await?;
    let oper_rows = session.walk(&oids::if_oper_status()).await?;
    let descrs = snmp_common::column(&descr_rows, &oids::if_descr());
    let names = snmp_common::column(&name_rows, &oids::if_name());
    let types = snmp_common::column(&type_rows, &oids::if_type());
    let admins = snmp_common::column(&admin_rows, &oids::if_admin_status());
    let opers = snmp_common::column(&oper_rows, &oids::if_oper_status());

    let text = |m: &std::collections::BTreeMap<Vec<u32>, &SnmpValue>, idx: &Vec<u32>| {
        m.get(idx)
            .and_then(|v| v.as_text())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let num = |m: &std::collections::BTreeMap<Vec<u32>, &SnmpValue>, idx: &Vec<u32>| {
        m.get(idx).and_then(|v| v.as_i64())
    };
    let mut out = Vec::new();
    for idx in descrs.keys() {
        let [index] = idx.as_slice() else { continue };
        let descr = text(&descrs, idx);
        let Some(name) = text(&names, idx).or_else(|| descr.clone()) else {
            continue;
        };
        out.push(InterfaceInfo {
            index: *index,
            name,
            descr,
            if_type: num(&types, idx),
            admin_status: num(&admins, idx),
            oper_status: num(&opers, idx),
        });
    }
    Ok(out)
}

async fn probe_ssh(
    clients: &Clients,
    req: &DiscoveryRequest,
) -> (Option<SshFinding>, Vec<CheckResult>) {
    let mut checks = Vec::new();
    let addr = SocketAddr::new(req.address, req.ssh_port);
    for c in req.ssh_credentials.iter().filter(|c| {
        matches!(
            c.credential,
            Credential::SshPassword { .. } | Credential::SshKey { .. }
        )
    }) {
        let run = |command: &str| SshExecRequest {
            addr,
            credential: c.credential.clone(),
            expected_host_key: None,
            command: ssh_common::wrap(command),
            timeout: req.check_timeout,
        };
        match clients.ssh.exec(&run("uname -sr")).await {
            Err(e) => checks.push(CheckResult::failed("ssh", &e)),
            Ok(r) => {
                let uname = ssh_common::clean(&r.stdout).trim().to_owned();
                if uname.is_empty() {
                    checks.push(CheckResult::failed(
                        "ssh",
                        &ProtoError::protocol("logged in, but `uname -sr` printed nothing"),
                    ));
                    continue;
                }
                let mounts = match clients.ssh.exec(&run("cat /proc/mounts")).await {
                    Ok(m) => real_mounts(&ssh_common::clean(&m.stdout)),
                    Err(_) => Vec::new(),
                };
                // Only on Linux: other systems have no systemd to ask.
                let services = if uname.starts_with("Linux") {
                    match clients
                        .ssh
                        .exec(&run(crate::sensors::ssh_linux::SERVICES_COMMAND))
                        .await
                    {
                        Ok(o) => crate::sensors::ssh_linux::proposed_services(
                            &crate::sensors::ssh_linux::parse_services(&ssh_common::clean(
                                &o.stdout,
                            )),
                        ),
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                checks.push(CheckResult::ok("ssh", format!("logged in, {uname}")));
                return (
                    Some(SshFinding {
                        credential_id: c.id,
                        port: req.ssh_port,
                        uname,
                        host_key: r.host_key,
                        mounts,
                        services,
                    }),
                    checks,
                );
            }
        }
    }
    if checks.is_empty() {
        checks.push(CheckResult {
            check: "ssh".into(),
            ok: false,
            detail: "no SSH credential was offered".into(),
            failure: Some(FailureKind::Config),
        });
    }
    (None, checks)
}

/// Look for WinRM listeners without credentials, then log in with each Windows credential
/// until one works and read what the device templates need.
async fn probe_winrm(
    clients: &Clients,
    req: &DiscoveryRequest,
) -> (Vec<WinrmListener>, Option<WinrmFinding>, Vec<CheckResult>) {
    let mut ports = vec![(req.winrm_http_port, false)];
    if req.winrm_https_port != req.winrm_http_port {
        ports.push((req.winrm_https_port, true));
    }
    let probes = ports.iter().map(|&(port, https)| async move {
        let addr = SocketAddr::new(req.address, port);
        (
            port,
            https,
            clients.winrm.probe(addr, https, req.check_timeout).await,
        )
    });
    let mut listeners = Vec::new();
    let mut checks = Vec::new();
    for (port, https, r) in futures::future::join_all(probes).await {
        let check = format!("winrm:{port}");
        match r {
            Ok(p) => {
                checks.push(CheckResult::ok(
                    check,
                    format!(
                        "WinRM over {} offers {}",
                        if https { "HTTPS" } else { "HTTP" },
                        p.auth_schemes.join(", ")
                    ),
                ));
                listeners.push(WinrmListener {
                    port,
                    https,
                    auth_schemes: p.auth_schemes,
                });
            }
            Err(e) => checks.push(CheckResult::failed(check, &e)),
        }
    }
    if listeners.is_empty() {
        return (listeners, None, checks);
    }
    let creds: Vec<&DiscoveryCredential> = req
        .windows_credentials
        .iter()
        .filter(|c| matches!(c.credential, Credential::Windows { .. }))
        .collect();
    if creds.is_empty() {
        checks.push(CheckResult {
            check: "winrm".into(),
            ok: false,
            detail: "no Windows credential was offered".into(),
            failure: Some(FailureKind::Config),
        });
        return (listeners, None, checks);
    }
    let queries = [
        WqlQuery::cimv2("SELECT Caption,Version,ProductType,CSName FROM Win32_OperatingSystem"),
        WqlQuery::cimv2(win_disk::FIXED_VOLUMES_WQL),
        WqlQuery::cimv2(win_service::role_services_wql()),
        WqlQuery::cimv2(win_service::SHARED_PRINTERS_WQL),
        WqlQuery::cimv2(win_net::ADAPTERS_WQL),
        WqlQuery::cimv2(win_net::INSTANCES_WQL),
        WqlQuery {
            namespace: win_ad_replication::NAMESPACE.to_owned(),
            wql: win_ad_replication::PARTNERS_WQL.to_owned(),
            limit: None,
        },
        WqlQuery {
            namespace: win_hyperv::NAMESPACE.to_owned(),
            wql: win_hyperv::VMS_WQL.to_owned(),
            limit: None,
        },
    ];
    // HTTP with message encryption first: it needs no certificate set-up, so it is what
    // most machines have. A credential that is rejected is not retried on the other port.
    for c in creds {
        for l in &listeners {
            let target = WinrmTarget {
                addr: SocketAddr::new(req.address, l.port),
                host: req.hostname.clone(),
                https: l.https,
                accept_self_signed: false,
                credential: c.credential.clone(),
                timeout: req.check_timeout.max(Duration::from_secs(5)),
            };
            let results = match clients.winrm.query(&target, &queries).await {
                Ok(r) => r,
                Err(e) => {
                    let auth = e.kind == FailureKind::AuthFailed;
                    checks.push(CheckResult::failed("winrm", &e));
                    if auth {
                        break;
                    }
                    continue;
                }
            };
            let mut results = results.into_iter();
            let os = match results.next() {
                Some(Ok(objects)) => objects.into_iter().next(),
                Some(Err(e)) => {
                    checks.push(CheckResult::failed("winrm", &e));
                    continue;
                }
                None => None,
            };
            let Some(os) = os else {
                checks.push(CheckResult::failed(
                    "winrm",
                    &ProtoError::protocol("logged in, but WMI returned no operating system"),
                ));
                continue;
            };
            let volumes = match results.next() {
                Some(Ok(v)) => win_disk::fixed_volumes(&v),
                _ => Vec::new(),
            };
            let product_type = os.u64("ProductType");
            let role = results.next();
            // A machine whose spooler is stopped answers the printer query with a fault.
            let shares_printers = matches!(results.next(), Some(Ok(p)) if !p.is_empty());
            let adapters = match (results.next(), results.next()) {
                (Some(Ok(a)), Some(Ok(i))) => win_net::connected_adapters(&a, &i),
                _ => Vec::new(),
            };
            let replication_partners = match results.next() {
                Some(Ok(v)) => win_ad_replication::partners(&v),
                _ => Vec::new(),
            };
            let hyperv_vms = match results.next() {
                Some(Ok(v)) => {
                    let mut vms: Vec<HypervVm> = v
                        .iter()
                        .filter(|o| win_hyperv::is_vm(o))
                        .map(|o| HypervVm {
                            name: win_hyperv::vm_name(o).to_owned(),
                            running: o.u64("EnabledState") == Some(win_hyperv::RUNNING),
                        })
                        .collect();
                    vms.sort_by_key(|m| m.name.to_lowercase());
                    vms
                }
                _ => Vec::new(),
            };
            let services = match role {
                Some(Ok(v)) => win_service::role_services(&v, product_type, shares_printers)
                    .into_iter()
                    .map(|(name, display_name)| WindowsService { name, display_name })
                    .collect(),
                _ => Vec::new(),
            };
            let finding = WinrmFinding {
                credential_id: c.id,
                port: l.port,
                https: l.https,
                caption: os.text("Caption").unwrap_or("Windows").trim().to_owned(),
                version: os.text("Version").unwrap_or("").trim().to_owned(),
                product_type,
                computer_name: os.text("CSName").map(str::to_owned),
                volumes,
                adapters,
                replication_partners,
                hyperv_vms,
                services,
            };
            checks.push(CheckResult::ok(
                "winrm",
                format!("logged in, {}", finding.description()),
            ));
            return (listeners, Some(finding), checks);
        }
    }
    (listeners, None, checks)
}

/// Mount points of real block devices, from the text of `/proc/mounts`. Reading it does not
/// touch the filesystems, so a stalled network or FUSE mount cannot hang discovery the way
/// `df` would. Containers and btrfs subvolumes list one device many times over; the first
/// mount of each device is kept.
pub fn real_mounts(proc_mounts: &str) -> Vec<MountInfo> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in proc_mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(device), Some(mount)) = (f.next(), f.next()) else {
            continue;
        };
        let mount = unescape_mount(mount);
        let internal = ["/etc", "/proc", "/sys", "/run", "/dev"]
            .iter()
            .any(|p| mount == *p || mount.starts_with(&format!("{p}/")));
        if !device.starts_with("/dev/") || device.starts_with("/dev/loop") || internal {
            continue;
        }
        if seen.insert(device.to_owned()) {
            out.push(MountInfo {
                mount,
                filesystem: device.to_owned(),
            });
        }
    }
    out
}

/// `/proc/mounts` writes a space as `\040`, a tab as `\011`, a newline as `\012` and a
/// backslash as `\134`.
fn unescape_mount(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && let Some(digits) = s.get(i + 1..i + 4)
            && let Ok(code) = u8::from_str_radix(digits, 8)
        {
            out.push(char::from(code));
            i += 4;
        } else {
            let ch = s[i..].chars().next().unwrap_or('?');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
