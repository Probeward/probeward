//! Discovery of a VMware vSphere server: does port 443 answer the vSphere API, and with an
//! account offered, which hosts, datastores and virtual machines does it hold.
//!
//! The certificate the server presents is read first and trusted for the rest of the probe by
//! its fingerprint, which is also what the proposed sensors pin: discovery is an explicit action
//! by an administrator, who sees the fingerprint in the proposal.

use super::fingerprint::{CheckResult, DiscoveryRequest};
use crate::error::ProtoError;
use crate::proto::pin::{display_fingerprint, fingerprint_of};
use crate::proto::vsphere::{self, Endpoint, Session};
use probeward_model::{Credential, CredentialId, PollTarget};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const VSPHERE_PORT: u16 = 443;
/// At most this many virtual machines are listed.
const MAX_VMS: usize = 512;
/// At most this many hosts and datastores are listed.
const MAX_OTHERS: usize = 128;

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct VmwareHostEntry {
    pub name: String,
    pub connected: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct VmwareDatastoreEntry {
    pub name: String,
    pub accessible: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct VmwareVmEntry {
    pub name: String,
    pub powered_on: bool,
    pub template: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct VmwareFinding {
    pub port: u16,
    /// SHA-256 of the certificate the server presented, in the usual colon-separated form.
    pub fingerprint: String,
    /// `about.fullName`, for example `VMware ESXi 8.0.3 build-24677879`.
    pub product: String,
    /// True when this is vCenter, which holds many hosts. An ESXi host has only itself.
    pub vcenter: bool,
    /// The `vsphere` credential that logged in.
    #[serde(default)]
    pub credential_id: Option<CredentialId>,
    /// An account worked and could read what the sensors need.
    pub api: bool,
    #[serde(default)]
    pub hosts: Vec<VmwareHostEntry>,
    #[serde(default)]
    pub datastores: Vec<VmwareDatastoreEntry>,
    #[serde(default)]
    pub vms: Vec<VmwareVmEntry>,
    /// Why an offered account did not give the lists, in the words the sensors use.
    #[serde(default)]
    pub login_error: Option<String>,
}

async fn read_lists(
    clients: &crate::proto::Clients,
    endpoint: &Endpoint,
    user: &str,
    password: &str,
    finding: &mut VmwareFinding,
) -> Result<(), ProtoError> {
    let mut session =
        Session::login(clients.web.as_ref(), endpoint.clone(), user, password).await?;
    let result = lists(&mut session, finding).await;
    session.logout().await;
    result
}

async fn lists(session: &mut Session<'_>, finding: &mut VmwareFinding) -> Result<(), ProtoError> {
    for h in session
        .list("HostSystem", &["name", "runtime.connectionState"])
        .await?
        .into_iter()
        .take(MAX_OTHERS)
    {
        if let Some(name) = h.text("name") {
            finding.hosts.push(VmwareHostEntry {
                name: name.to_owned(),
                connected: h.text("runtime.connectionState") == Some("connected"),
            });
        }
    }
    for d in session
        .list("Datastore", &["name", "summary.accessible"])
        .await?
        .into_iter()
        .take(MAX_OTHERS)
    {
        if let Some(name) = d.text("name") {
            finding.datastores.push(VmwareDatastoreEntry {
                name: name.to_owned(),
                accessible: d.flag("summary.accessible") == Some(true),
            });
        }
    }
    for v in session
        .list(
            "VirtualMachine",
            &["name", "runtime.powerState", "config.template"],
        )
        .await?
        .into_iter()
        .take(MAX_VMS)
    {
        if let Some(name) = v.text("name") {
            finding.vms.push(VmwareVmEntry {
                name: name.to_owned(),
                powered_on: v.text("runtime.powerState") == Some("poweredOn"),
                template: v.flag("config.template") == Some(true),
            });
        }
    }
    // The server lists in no fixed order. The proposal must not depend on it, or two runs over
    // the same server would propose in different orders.
    finding.hosts.sort_by(|a, b| a.name.cmp(&b.name));
    finding.hosts.dedup_by(|a, b| a.name == b.name);
    finding.datastores.sort_by(|a, b| a.name.cmp(&b.name));
    finding.datastores.dedup_by(|a, b| a.name == b.name);
    finding.vms.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(())
}

/// Probe port 443 of one address. `None` when nothing answers there as vSphere.
pub(super) async fn probe_vmware(
    clients: &crate::proto::Clients,
    req: &DiscoveryRequest,
    port_open: bool,
) -> (Option<VmwareFinding>, Vec<CheckResult>) {
    if !port_open {
        return (None, Vec::new());
    }
    let addr = SocketAddr::new(req.address, req.vsphere_port);
    let peer = match clients.tls.peer_chain(addr, None, req.check_timeout).await {
        Ok(p) => p,
        Err(e) => return (None, vec![CheckResult::failed("vmware", &e)]),
    };
    let Some(leaf) = peer.chain_der.first() else {
        return (None, Vec::new());
    };
    let fingerprint = display_fingerprint(&fingerprint_of(leaf));
    let endpoint = Endpoint {
        target: PollTarget {
            address: req.address,
            hostname: req.hostname.clone(),
        },
        port: req.vsphere_port,
        verify_tls: false,
        tls_fingerprint: Some(fingerprint_of(leaf)),
        timeout: req.check_timeout,
    };

    // Is it vSphere? The service content says so without any credential. Any other HTTPS
    // server answers something else, which is not an error worth showing.
    let about = match vsphere::about(clients.web.as_ref(), &endpoint).await {
        Ok(a) => a,
        Err(_) => return (None, Vec::new()),
    };
    let mut finding = VmwareFinding {
        port: req.vsphere_port,
        fingerprint,
        product: about.full_name.clone(),
        vcenter: about.api_type == "VirtualCenter",
        credential_id: None,
        api: false,
        hosts: Vec::new(),
        datastores: Vec::new(),
        vms: Vec::new(),
        login_error: None,
    };
    let accounts: Vec<_> = req
        .vsphere_credentials
        .iter()
        .filter_map(|c| match &c.credential {
            Credential::Vsphere { username, password } => {
                Some((c.id, username.as_str(), password.as_str()))
            }
            _ => None,
        })
        .collect();
    if accounts.is_empty() {
        return (
            Some(finding.clone()),
            vec![CheckResult::ok(
                "vmware",
                format!(
                    "{} answered; offer a vsphere credential to find its hosts, datastores and \
                     virtual machines. Its certificate has the SHA-256 fingerprint {}",
                    finding.product, finding.fingerprint
                ),
            )],
        );
    }

    let mut checks = Vec::new();
    for (id, user, password) in accounts {
        let mut attempt = finding.clone();
        match read_lists(clients, &endpoint, user, password, &mut attempt).await {
            Ok(()) => {
                attempt.api = true;
                attempt.credential_id = Some(id);
                checks.push(CheckResult::ok(
                    "vmware",
                    format!(
                        "{}: {} host(s), {} datastore(s), {} virtual machine(s) read; the proposed \
                         sensors pin its certificate, SHA-256 fingerprint {}",
                        attempt.product,
                        attempt.hosts.len(),
                        attempt.datastores.len(),
                        attempt.vms.len(),
                        attempt.fingerprint
                    ),
                ));
                return (Some(attempt), checks);
            }
            Err(e) => {
                finding.login_error.get_or_insert_with(|| e.message.clone());
                checks.push(CheckResult::failed("vmware", &e));
            }
        }
    }
    (Some(finding), checks)
}
