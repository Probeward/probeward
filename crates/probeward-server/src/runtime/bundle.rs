//! One loaded configuration: the engine's [`EngineConfig`] plus what the poller and the
//! notification builder need and the engine does not keep (addresses, parameters, inherited
//! credential ids). Built from a tree snapshot in one pass and shared read-only.

use crate::catalog::SensorCatalog;
use crate::engine_config::{TreeIndex, build_engine_config, next_pause_expiry};
use crate::runtime::poller::CredentialSlots;
use probeward_engine::{EngineConfig, NodeRef};
use probeward_model::{CredentialId, DeviceId, ProbeId, SensorId, Timestamp, WindowsTransport};
use probeward_store::Tree;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;

/// What the poller needs for one sensor.
#[derive(Clone, Debug, PartialEq)]
pub struct PollSpec {
    pub kind: String,
    pub params: Value,
    pub device: DeviceId,
    pub address: IpAddr,
    pub hostname: Option<String>,
    /// The device's choice for its Windows sensors.
    pub windows_transport: WindowsTransport,
    /// Effective (inherited) credentials.
    pub snmp_credential: Option<CredentialId>,
    pub ssh_credential: Option<CredentialId>,
    pub windows_credential: Option<CredentialId>,
    pub radius_credential: Option<CredentialId>,
    pub vsphere_credential: Option<CredentialId>,
    pub tls_client_credential: Option<CredentialId>,
    pub aws_credential: Option<CredentialId>,
    pub kubernetes_credential: Option<CredentialId>,
    pub secret_credential: Option<CredentialId>,
    pub login_credential: Option<CredentialId>,
    /// Inherited credentials left out above, slot by slot, because the device's address is
    /// outside their allowed ranges. A sensor that needs one of them fails instead of polling.
    pub refused: CredentialSlots,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceFacts {
    pub name: String,
    pub address: IpAddr,
    pub probe: ProbeId,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub revision: i64,
    pub built_at: Timestamp,
    pub config: EngineConfig,
    pub sensors: HashMap<SensorId, PollSpec>,
    pub devices: HashMap<DeviceId, DeviceFacts>,
    pub local_probes: Vec<ProbeId>,
    /// Names of the credentials that have allowed ranges, for the refusal message.
    pub credential_names: HashMap<CredentialId, String>,
    /// When a timed pause somewhere ends, so the configuration must be rebuilt.
    pub next_pause_expiry: Option<Timestamp>,
}

impl Bundle {
    pub fn empty(now: Timestamp) -> Self {
        Bundle {
            revision: -1,
            built_at: now,
            config: EngineConfig {
                probes: vec![],
                groups: vec![],
                devices: vec![],
                sensors: vec![],
                schedules: vec![],
                windows: vec![],
            },
            sensors: HashMap::new(),
            devices: HashMap::new(),
            local_probes: vec![],
            credential_names: HashMap::new(),
            next_pause_expiry: None,
        }
    }

    pub fn build(tree: &Tree, catalog: &dyn SensorCatalog, now: Timestamp) -> Self {
        let config = build_engine_config(tree, catalog, now);
        let index = TreeIndex::new(tree);
        let devices: HashMap<DeviceId, DeviceFacts> = tree
            .devices
            .iter()
            .map(|d| {
                (
                    d.id,
                    DeviceFacts {
                        name: d.name.clone(),
                        address: d.address,
                        probe: d.probe_id,
                    },
                )
            })
            .collect();
        let sensors = tree
            .sensors
            .iter()
            .filter(|s| s.enabled)
            .filter_map(|s| {
                let dev = index.device(s.device_id)?;
                let eff = index.effective(NodeRef::Sensor(s.id), now)?;
                let mut refused = CredentialSlots::default();
                let allowed = |c: Option<CredentialId>, out: &mut Option<CredentialId>| {
                    let c = c?;
                    if crate::authz::reach::allows(&tree.credential_ranges, c, dev.address) {
                        Some(c)
                    } else {
                        *out = Some(c);
                        None
                    }
                };
                let snmp = allowed(eff.snmp_credential.value, &mut refused.snmp);
                let ssh = allowed(eff.ssh_credential.value, &mut refused.ssh);
                let windows = allowed(eff.windows_credential.value, &mut refused.windows);
                let radius = allowed(eff.radius_credential.value, &mut refused.radius);
                let vsphere = allowed(eff.vsphere_credential.value, &mut refused.vsphere);
                let tls_client = allowed(eff.tls_client_credential.value, &mut refused.tls_client);
                let aws = allowed(eff.aws_credential.value, &mut refused.aws);
                let kubernetes = allowed(eff.kubernetes_credential.value, &mut refused.kubernetes);
                let secret = allowed(eff.secret_credential.value, &mut refused.secret);
                let login = allowed(eff.login_credential.value, &mut refused.login);
                Some((
                    s.id,
                    PollSpec {
                        kind: s.kind.clone(),
                        params: s.params.clone(),
                        device: dev.id,
                        address: dev.address,
                        hostname: dev.hostname.clone(),
                        windows_transport: dev.windows_transport,
                        snmp_credential: snmp,
                        ssh_credential: ssh,
                        windows_credential: windows,
                        radius_credential: radius,
                        vsphere_credential: vsphere,
                        tls_client_credential: tls_client,
                        aws_credential: aws,
                        kubernetes_credential: kubernetes,
                        secret_credential: secret,
                        login_credential: login,
                        refused,
                    },
                ))
            })
            .collect();
        Bundle {
            revision: tree.revision,
            built_at: now,
            config,
            sensors,
            devices,
            local_probes: tree
                .probes
                .iter()
                .filter(|p| p.is_local)
                .map(|p| p.id)
                .collect(),
            credential_names: tree.credential_names.clone(),
            next_pause_expiry: next_pause_expiry(tree, now),
        }
    }
}
