//! Discovery of a Docker host: does the Docker TLS port answer, and with a `tls_client`
//! credential offered, which containers does the daemon hold.
//!
//! The certificate the daemon presents is read first and trusted for the rest of the probe by its
//! fingerprint, which is also what the proposed sensors pin: discovery is an explicit action by
//! an administrator, who sees the fingerprint in the proposal.

use super::fingerprint::{CheckResult, DiscoveryRequest};
use crate::error::ProtoError;
use crate::proto::pin::{display_fingerprint, fingerprint_of};
use crate::sensors::docker::{Endpoint, TLS_PORT};
use probeward_model::{Credential, CredentialId, PollTarget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;

pub const DOCKER_PORT: u16 = TLS_PORT;
/// At most this many containers are listed.
const MAX_CONTAINERS: usize = 256;

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct DockerContainerEntry {
    pub name: String,
    pub image: String,
    /// The daemon's own word: `running`, `exited`, `paused`, ...
    pub state: String,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct DockerFinding {
    pub port: u16,
    /// SHA-256 of the certificate the daemon presented, in the usual colon-separated form.
    pub fingerprint: String,
    /// The `tls_client` credential the daemon accepted.
    #[serde(default)]
    pub credential_id: Option<CredentialId>,
    /// A credential was accepted and the container list was read.
    pub api: bool,
    #[serde(default)]
    pub containers: Vec<DockerContainerEntry>,
    /// Why an offered credential did not give the list, in the words the sensors use.
    #[serde(default)]
    pub login_error: Option<String>,
}

fn read_containers(list: &Value) -> Vec<DockerContainerEntry> {
    let mut out: Vec<DockerContainerEntry> = list
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            let name = c["Names"][0].as_str()?.trim_start_matches('/').to_owned();
            // A name the sensor would refuse cannot be proposed.
            crate::sensors::docker::validate_container(&name).ok()?;
            Some(DockerContainerEntry {
                name,
                image: c["Image"].as_str().unwrap_or_default().to_owned(),
                state: c["State"].as_str().unwrap_or_default().to_owned(),
            })
        })
        .take(MAX_CONTAINERS)
        .collect();
    // The daemon lists newest first. The proposal must not depend on it.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

async fn list(
    clients: &crate::proto::Clients,
    target: &PollTarget,
    credential: &Credential,
    fingerprint: &str,
    req: &DiscoveryRequest,
) -> Result<Vec<DockerContainerEntry>, ProtoError> {
    let endpoint = Endpoint::build(
        target,
        Some(credential),
        Some(req.docker_port),
        false,
        false,
        &Some(fingerprint.to_owned()),
    )?;
    let answer = endpoint
        .get(
            clients.web.as_ref(),
            "/containers/json?all=true",
            req.check_timeout,
        )
        .await?;
    let Some((json, _)) = answer else {
        return Err(ProtoError::protocol(
            "the daemon does not know the container list: is this port the Docker Engine API?",
        ));
    };
    if !json.is_array() {
        return Err(ProtoError::protocol(
            "the answer is not a container list: is this port the Docker Engine API?",
        ));
    }
    Ok(read_containers(&json))
}

/// Probe the Docker TLS port of one address. `None` when nothing answers there.
pub(super) async fn probe_docker(
    clients: &crate::proto::Clients,
    req: &DiscoveryRequest,
    port_open: bool,
) -> (Option<DockerFinding>, Vec<CheckResult>) {
    if !port_open {
        return (None, Vec::new());
    }
    let addr = SocketAddr::new(req.address, req.docker_port);
    let peer = match clients.tls.peer_chain(addr, None, req.check_timeout).await {
        Ok(p) => p,
        Err(e) => return (None, vec![CheckResult::failed("docker", &e)]),
    };
    let Some(leaf) = peer.chain_der.first() else {
        return (None, Vec::new());
    };
    let pin = fingerprint_of(leaf);
    let fingerprint = display_fingerprint(&pin);
    let target = PollTarget {
        address: req.address,
        hostname: req.hostname.clone(),
    };
    let mut finding = DockerFinding {
        port: req.docker_port,
        fingerprint: fingerprint.clone(),
        credential_id: None,
        api: false,
        containers: Vec::new(),
        login_error: None,
    };
    let accounts: Vec<_> = req
        .tls_client_credentials
        .iter()
        .filter(|c| matches!(c.credential, Credential::TlsClient { .. }))
        .collect();
    if accounts.is_empty() {
        return (
            Some(finding),
            vec![CheckResult::ok(
                "docker",
                format!(
                    "something answers on the Docker TLS port; offer a tls_client credential to \
                     find its containers. Its certificate has the SHA-256 fingerprint {fingerprint}"
                ),
            )],
        );
    }
    let mut checks = Vec::new();
    for account in accounts {
        match list(clients, &target, &account.credential, &pin, req).await {
            Ok(containers) => {
                checks.push(CheckResult::ok(
                    "docker",
                    format!(
                        "{} container(s) read; the proposed sensors pin its certificate, \
                         SHA-256 fingerprint {fingerprint}",
                        containers.len()
                    ),
                ));
                finding.api = true;
                finding.credential_id = Some(account.id);
                finding.containers = containers;
                finding.login_error = None;
                return (Some(finding), checks);
            }
            Err(e) => {
                finding.login_error.get_or_insert_with(|| e.message.clone());
                checks.push(CheckResult::failed("docker", &e));
            }
        }
    }
    (Some(finding), checks)
}
