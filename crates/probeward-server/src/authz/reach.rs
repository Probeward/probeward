//! Credentials stay on their targets: a credential reaches only the addresses of the devices
//! below the node it is set on, so whoever controls a device's address controls where the
//! credential goes. See "Credentials stay on their targets" in `docs/access-control.md`.

use super::{Action, Authz};
use crate::engine_config::TreeIndex;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use probeward_engine::{NodeRef, Source, Sourced};
use probeward_model::{CredentialId, DeviceId, FailureKind, PollOutcome};
use probeward_store::Tree;
use probeward_store::ipnetwork::IpNetwork;
use std::collections::HashMap;
use std::net::IpAddr;

/// Whether the runtime may use credential `c` on `addr`: a credential without ranges may be
/// used anywhere, one with ranges only inside them.
pub fn allows(
    ranges: &HashMap<CredentialId, Vec<IpNetwork>>,
    c: CredentialId,
    addr: IpAddr,
) -> bool {
    ranges
        .get(&c)
        .is_none_or(|r| r.iter().any(|n| n.contains(addr)))
}

/// Whether a user without `administer` may put credential `c` on `addr`: only inside ranges an
/// administrator gave it.
pub fn allows_for_operator(
    ranges: &HashMap<CredentialId, Vec<IpNetwork>>,
    c: CredentialId,
    addr: IpAddr,
) -> bool {
    ranges
        .get(&c)
        .is_some_and(|r| r.iter().any(|n| n.contains(addr)))
}

/// The poll failure of a sensor whose credential does not allow its device's address. Names the
/// credential and why, never its value.
pub fn refused_outcome(label: &str, name: &str, addr: IpAddr) -> PollOutcome {
    PollOutcome::failed(
        FailureKind::Config,
        format!(
            "the {label} credential {name:?} this sensor inherits was refused: {addr} is outside its allowed address ranges, so it was not used and the sensor was not polled; an administrator can add the address to the credential's allowed ranges (Settings, Credentials)"
        ),
    )
}

fn node_name(tree: &Tree, n: NodeRef) -> String {
    let name = match n {
        NodeRef::Probe(id) => tree.probes.iter().find(|x| x.id == id).map(|x| &x.name),
        NodeRef::Group(id) => tree.groups.iter().find(|x| x.id == id).map(|x| &x.name),
        NodeRef::Device(id) => tree.devices.iter().find(|x| x.id == id).map(|x| &x.name),
        NodeRef::Sensor(id) => tree.sensors.iter().find(|x| x.id == id).map(|x| &x.name),
    };
    name.cloned().unwrap_or_default()
}

/// Refuse the change that produced `tree` unless every credential that each of `devices` (and
/// its sensors) would use allows the device's address. Root administrators are not limited.
pub async fn check_devices(
    state: &AppState,
    az: &Authz,
    tree: &Tree,
    devices: &[DeviceId],
) -> ApiResult<()> {
    if az.global(Action::Administer) || devices.is_empty() {
        return Ok(());
    }
    let index = TreeIndex::new(tree);
    let now = state.now();
    for &d in devices {
        let Some(dev) = index.device(d) else {
            continue;
        };
        let nodes = std::iter::once(NodeRef::Device(d)).chain(
            tree.sensors
                .iter()
                .filter(|s| s.device_id == d)
                .map(|s| NodeRef::Sensor(s.id)),
        );
        for node in nodes {
            let Some(eff) = index.effective(node, now) else {
                continue;
            };
            let slots: [(&str, Sourced<Option<CredentialId>>); 10] = [
                ("SNMP", eff.snmp_credential),
                ("SSH", eff.ssh_credential),
                ("Windows", eff.windows_credential),
                ("RADIUS", eff.radius_credential),
                ("vSphere", eff.vsphere_credential),
                ("TLS client", eff.tls_client_credential),
                ("AWS", eff.aws_credential),
                ("Kubernetes", eff.kubernetes_credential),
                ("secret", eff.secret_credential),
                ("login", eff.login_credential),
            ];
            for (label, slot) in slots {
                let Some(c) = slot.value else {
                    continue;
                };
                if allows_for_operator(&tree.credential_ranges, c, dev.address) {
                    continue;
                }
                let name = state
                    .vault
                    .meta(c)
                    .await
                    .map(|m| m.name)
                    .unwrap_or_else(|_| c.to_string());
                let from = match slot.source {
                    Source::Node(n) => format!(" (set on {})", node_name(tree, n)),
                    Source::Default => String::new(),
                };
                let e = ApiError::new(
                    StatusCode::FORBIDDEN,
                    "credential_out_of_range",
                    format!(
                        "{} would use the {label} credential {name:?}{from}, which is not allowed on {}; an administrator can add the address to the credential's allowed ranges",
                        dev.name, dev.address
                    ),
                );
                return Err(e.with_usage(vec![crate::error::UsageRef {
                    object_type: "credential".into(),
                    object_id: Some(c.to_string()),
                    name,
                    field: format!("{}_credential", label.to_lowercase()),
                }]));
            }
        }
    }
    Ok(())
}

/// [`check_devices`] for devices that do not exist yet: new devices with no settings of their
/// own at `addresses` under `parent`, which inherit whatever credentials are set above them.
pub async fn check_new_devices(
    state: &AppState,
    az: &Authz,
    parent: probeward_store::ParentRef,
    addresses: &[IpAddr],
) -> ApiResult<()> {
    use probeward_store::ParentRef;
    if az.global(Action::Administer) || addresses.is_empty() {
        return Ok(());
    }
    let mut tree = state.store.tree().load().await?;
    let probe = match parent {
        ParentRef::Probe(p) => Some(p),
        ParentRef::Group(g) => tree.groups.iter().find(|x| x.id == g).map(|x| x.probe_id),
    };
    let Some(probe) = probe else {
        return Ok(());
    };
    let now = state.now();
    let mut ids = Vec::new();
    for &address in addresses {
        let id = DeviceId::new();
        tree.devices.push(probeward_store::Device {
            id,
            probe_id: probe,
            group_id: match parent {
                ParentRef::Group(g) => Some(g),
                ParentRef::Probe(_) => None,
            },
            name: address.to_string(),
            address,
            hostname: None,
            windows_transport: Default::default(),
            protocol: None,
            template_id: None,
            template_version: None,
            master_sensor_id: None,
            settings: Default::default(),
            position: 0,
            created_at: now,
            updated_at: now,
            version: 1,
        });
        ids.push(id);
    }
    check_devices(state, az, &tree, &ids).await
}

/// Refuse a discovery job by a user without `administer` unless each chosen credential has
/// allowed ranges that cover every address it scans.
pub async fn check_discovery_credentials(
    state: &AppState,
    az: &Authz,
    credentials: &[CredentialId],
    addresses: &[IpAddr],
) -> ApiResult<()> {
    if az.global(Action::Administer) || credentials.is_empty() {
        return Ok(());
    }
    let ranges: HashMap<CredentialId, Vec<IpNetwork>> =
        state.vault.targets().await?.into_iter().collect();
    for (i, &c) in credentials.iter().enumerate() {
        if let Some(addr) = addresses
            .iter()
            .find(|&&a| !allows_for_operator(&ranges, c, a))
        {
            let name = state
                .vault
                .meta(c)
                .await
                .map(|m| m.name)
                .unwrap_or_else(|_| c.to_string());
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "credential_out_of_range",
                format!(
                    "the credential {name:?} is not allowed on {addr}, which this job would scan; an administrator can add the range to the credential's allowed ranges"
                ),
            )
            .with_usage(vec![crate::error::UsageRef {
                object_type: "credential".into(),
                object_id: Some(c.to_string()),
                name,
                field: format!("credential_ids[{i}]"),
            }]));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_limit_use_and_operators_need_them() {
        let c = CredentialId(uuid::Uuid::from_u128(1));
        let other = CredentialId(uuid::Uuid::from_u128(2));
        let mut r = HashMap::new();
        r.insert(c, vec!["192.0.2.0/24".parse().unwrap()]);
        let inside: IpAddr = "192.0.2.7".parse().unwrap();
        let outside: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(allows(&r, c, inside));
        assert!(!allows(&r, c, outside));
        assert!(
            allows(&r, other, outside),
            "no ranges: the runtime uses it as before"
        );
        assert!(allows_for_operator(&r, c, inside));
        assert!(!allows_for_operator(&r, c, outside));
        assert!(
            !allows_for_operator(&r, other, inside),
            "no ranges: not for operators"
        );
    }
}
