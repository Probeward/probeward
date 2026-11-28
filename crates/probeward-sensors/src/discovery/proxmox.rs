//! Discovery of a Proxmox VE host: does port 8006 answer as Proxmox, and with an API token
//! offered, which nodes, guests and storages does it have.
//!
//! The certificate the host presents is read first and trusted for the rest of the probe by
//! its fingerprint, which is also what the proposed sensors pin: discovery is an explicit
//! action by an administrator, who sees the fingerprint in the proposal.

use super::fingerprint::{CheckResult, DiscoveryRequest};
use crate::error::ProtoError;
use crate::proto::pin::{display_fingerprint, fingerprint_of};
use crate::proto::web::WebRequest;
use crate::sensors::proxmox::{Tls, check_token, get, no_audit_message};
use crate::sensors::web_common::host_for_url;
use probeward_model::{CredentialId, PollTarget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;

pub const PROXMOX_PORT: u16 = 8006;
/// Guests and storages are read for at most this many nodes.
const MAX_NODES: usize = 32;
/// At most this many guests are listed.
const MAX_GUESTS: usize = 512;

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PveNode {
    pub name: String,
    pub online: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PveGuest {
    pub vmid: u32,
    pub name: String,
    pub node: String,
    /// `lxc` or `qemu`.
    pub kind: String,
    pub status: String,
    pub template: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct PveStorage {
    pub node: String,
    pub storage: String,
    pub enabled: bool,
    pub active: bool,
    pub shared: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ProxmoxFinding {
    pub port: u16,
    /// SHA-256 of the certificate the host presented, in the usual colon-separated form.
    pub fingerprint: String,
    /// `version` from the API, when a token worked.
    #[serde(default)]
    pub version: Option<String>,
    /// The `secret` credential whose token worked.
    #[serde(default)]
    pub credential_id: Option<CredentialId>,
    /// A token worked and could read what the sensors need.
    pub api: bool,
    #[serde(default)]
    pub nodes: Vec<PveNode>,
    #[serde(default)]
    pub guests: Vec<PveGuest>,
    #[serde(default)]
    pub storages: Vec<PveStorage>,
    /// Why an offered token did not give the lists, in the words the sensors use.
    #[serde(default)]
    pub token_error: Option<String>,
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").to_owned()
}

fn flag(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(|x| {
        x.as_f64()
            .map(|f| f != 0.0)
            .or_else(|| x.as_str().map(|s| s != "0"))
    })
}

/// Read the lists with one token. The first failure ends the reading and is the message.
async fn read_lists(
    clients: &crate::proto::Clients,
    target: &PollTarget,
    token: &str,
    tls: &Tls,
    req: &DiscoveryRequest,
    finding: &mut ProxmoxFinding,
) -> Result<(), ProtoError> {
    let web = clients.web.as_ref();
    let t = req.check_timeout;
    let (version, _) = get(web, target, token, tls, t, "/version").await?;
    finding.version = version["version"].as_str().map(str::to_owned);

    let (nodes, _) = get(web, target, token, tls, t, "/nodes").await?;
    let nodes = nodes.as_array().map(Vec::as_slice).unwrap_or_default();
    for n in nodes.iter().take(MAX_NODES) {
        let name = text(n, "node");
        let online = n["status"] == "online";
        // A token with no role sees names and status and nothing else.
        if online && n.get("maxmem").is_none() {
            return Err(ProtoError::auth(no_audit_message(&name)));
        }
        finding.nodes.push(PveNode { name, online });
    }

    let (guests, _) = get(web, target, token, tls, t, "/cluster/resources?type=vm").await?;
    for g in guests
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .take(MAX_GUESTS)
    {
        let Some(vmid) = g["vmid"].as_u64().and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        finding.guests.push(PveGuest {
            vmid,
            name: text(g, "name"),
            node: text(g, "node"),
            kind: text(g, "type"),
            status: text(g, "status"),
            template: flag(g, "template") == Some(true),
        });
    }
    finding
        .guests
        .sort_by(|a, b| (a.vmid, &a.node).cmp(&(b.vmid, &b.node)));

    for n in finding.nodes.clone().iter().filter(|n| n.online) {
        let (list, _) = get(
            web,
            target,
            token,
            tls,
            t,
            &format!("/nodes/{}/storage", n.name),
        )
        .await?;
        for s in list.as_array().map(Vec::as_slice).unwrap_or_default() {
            finding.storages.push(PveStorage {
                node: n.name.clone(),
                storage: text(s, "storage"),
                enabled: flag(s, "enabled") != Some(false),
                active: flag(s, "active") == Some(true),
                shared: flag(s, "shared") == Some(true),
            });
        }
    }
    // Proxmox lists nodes and storages in no fixed order. The proposal must not depend on it,
    // or two runs over the same host would propose in different orders.
    finding.nodes.sort_by(|a, b| a.name.cmp(&b.name));
    finding
        .storages
        .sort_by(|a, b| (&a.node, &a.storage).cmp(&(&b.node, &b.storage)));
    Ok(())
}

/// Probe port 8006 of one address. `None` when nothing answers there as Proxmox.
pub(super) async fn probe_proxmox(
    clients: &crate::proto::Clients,
    req: &DiscoveryRequest,
    port_open: bool,
) -> (Option<ProxmoxFinding>, Vec<CheckResult>) {
    if !port_open {
        return (None, Vec::new());
    }
    let addr = SocketAddr::new(req.address, PROXMOX_PORT);
    let peer = match clients.tls.peer_chain(addr, None, req.check_timeout).await {
        Ok(p) => p,
        Err(e) => return (None, vec![CheckResult::failed("proxmox", &e)]),
    };
    let Some(leaf) = peer.chain_der.first() else {
        return (None, Vec::new());
    };
    let fingerprint = display_fingerprint(&fingerprint_of(leaf));
    let pin = Some(fingerprint_of(leaf));
    let tls = Tls {
        port: PROXMOX_PORT,
        verify: false,
        pin: pin.clone(),
    };
    let target = PollTarget {
        address: req.address,
        hostname: req.hostname.clone(),
    };

    // Is it Proxmox? The login page says so without any credential.
    let mut page = WebRequest::get(
        format!(
            "https://{}:{PROXMOX_PORT}/",
            host_for_url(req.address, req.hostname.as_deref())
        ),
        req.check_timeout,
        64 * 1024,
    );
    page.connect_addr = Some(addr);
    page.tls_fingerprint = pin;
    let is_proxmox = match clients.web.request(&page).await {
        Ok(r) => String::from_utf8_lossy(&r.body).contains("Proxmox Virtual Environment"),
        Err(e) => return (None, vec![CheckResult::failed("proxmox", &e)]),
    };
    if !is_proxmox {
        return (None, Vec::new());
    }

    let mut finding = ProxmoxFinding {
        port: PROXMOX_PORT,
        fingerprint,
        version: None,
        credential_id: None,
        api: false,
        nodes: Vec::new(),
        guests: Vec::new(),
        storages: Vec::new(),
        token_error: None,
    };
    let tokens: Vec<_> = req
        .secret_credentials
        .iter()
        .filter_map(|c| match &c.credential {
            probeward_model::Credential::Secret { value } if check_token(value).is_ok() => {
                Some((c.id, value.as_str()))
            }
            _ => None,
        })
        .collect();
    if tokens.is_empty() {
        let note = if req.secret_credentials.is_empty() {
            "the Proxmox VE web interface answered; offer a secret credential holding an API token \
             (user@realm!tokenid=secret) to find its nodes, guests and storages"
        } else {
            "the Proxmox VE web interface answered, but none of the secret credentials offered is an \
             API token in the form user@realm!tokenid=secret"
        };
        return (
            Some(finding.clone()),
            vec![CheckResult::ok(
                "proxmox",
                format!(
                    "{note}. Its certificate has the SHA-256 fingerprint {}",
                    finding.fingerprint
                ),
            )],
        );
    }

    let mut checks = Vec::new();
    for (id, token) in tokens {
        let mut attempt = finding.clone();
        match read_lists(clients, &target, token, &tls, req, &mut attempt).await {
            Ok(()) => {
                attempt.api = true;
                attempt.credential_id = Some(id);
                checks.push(CheckResult::ok(
                    "proxmox",
                    format!(
                        "Proxmox VE {}: {} node(s), {} guest(s), {} storage(s) read with the API \
                         token; the proposed sensors pin its certificate, SHA-256 fingerprint {}",
                        attempt.version.as_deref().unwrap_or("?"),
                        attempt.nodes.len(),
                        attempt.guests.len(),
                        attempt.storages.len(),
                        attempt.fingerprint
                    ),
                ));
                return (Some(attempt), checks);
            }
            Err(e) => {
                finding.token_error.get_or_insert_with(|| e.message.clone());
                checks.push(CheckResult::failed("proxmox", &e));
            }
        }
    }
    (Some(finding), checks)
}
