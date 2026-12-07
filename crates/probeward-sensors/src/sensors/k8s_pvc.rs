//! `k8s_pvc`: one PersistentVolumeClaim. Whether it is bound, and why not when it is pending,
//! and how full the volume is where the kubelet of the node that mounts it reports that.
//!
//! The space comes from the kubelet's summary (`/api/v1/nodes/{node}/proxy/stats/summary`, read
//! through the API server) on the node of a running pod that mounts the claim. The kubelet
//! measures the file system the volume is on: for storage that gives each claim a file system of
//! its own (most CSI drivers) that is the claim, but for a volume that is a plain directory
//! (local-path, hostPath) it is the node's disk, which the sensor then says.
//!
//! The tests replay scrubbed answers of a k3s cluster (`fixtures/kubernetes`).

use super::k8s_common::{default_port, default_true, endpoint, validate_connection};
use super::k8s_read::{get_object, opt, time};
use super::win_file::bytes_text;
use crate::error::ProtoError;
use crate::proto::kube::types::{Event, PersistentVolumeClaim, Pod, StatsSummary, VolumeStats};
use crate::proto::kube::{self, KubeClient, KubeEndpoint, get_json, list, quantity};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Instant;

/// When the kubelet's file system is this many times the claim's capacity, it is not the claim's
/// own file system.
const NOT_THE_CLAIM: f64 = 1.5;

/// Parameters of the `k8s_pvc` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sPvcParams {
    /// The namespace of the claim.
    pub namespace: String,
    /// The claim's name, as `kubectl get pvc` lists it (`data-db-0`).
    pub claim: String,
    /// Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Check the API server's certificate against the authority in the credential, or the
    /// system store when the credential has none. Ignored when `tls_fingerprint` is set.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), instead of checking its chain, dates and name.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct K8sPvc;

impl KindSpec for K8sPvc {
    const KIND: &'static str = "k8s_pvc";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sPvcParams;

    fn validate(p: &K8sPvcParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, Some(&p.namespace))?;
        kube::validate_object_name(&p.claim).map_err(|m| ParamError::field("claim", m))
    }
    fn identity(p: &K8sPvcParams) -> String {
        format!("k8s_pvc:{}/{}", p.namespace, p.claim)
    }
    fn build(p: K8sPvcParams) -> Box<dyn Sensor> {
        Box::new(PvcSensor(p))
    }
}

struct PvcSensor(K8sPvcParams);

/// The `phase` channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Missing = 0,
    Bound = 1,
    /// Pending on purpose: the storage class binds only once a pod uses the claim.
    WaitingForPod = 2,
    Pending = 3,
    ProvisioningFailed = 4,
    /// Bound once, and the volume has gone.
    Lost = 5,
}

impl Phase {
    fn verdict(self) -> Option<Health> {
        match self {
            Phase::Bound | Phase::WaitingForPod => None,
            Phase::Pending => Some(Health::Warning),
            Phase::Missing | Phase::ProvisioningFailed | Phase::Lost => Some(Health::Down),
        }
    }
}

/// What the events say about a pending claim: the newest one, which is what the controller
/// is doing about it now.
pub(crate) fn pending_reason(events: &[Event]) -> (Phase, Option<String>) {
    let newest = events
        .iter()
        .max_by_key(|e| (time(e.when()), e.metadata.name.clone()));
    match newest {
        Some(e) => {
            let phase = match (e.kind.as_str(), e.reason.as_str()) {
                (_, "WaitForFirstConsumer") => Phase::WaitingForPod,
                ("Warning", "ProvisioningFailed") => Phase::ProvisioningFailed,
                _ => Phase::Pending,
            };
            let text: String = format!("{}: {}", e.reason, e.message)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(300)
                .collect();
            (phase, Some(text.trim().to_owned()))
        }
        None => (Phase::Pending, None),
    }
}

/// The running pods that mount the claim, sorted by name, with their node.
pub(crate) fn mounted_by(pods: &[Pod], claim: &str) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = pods
        .iter()
        .filter(|p| {
            p.spec.volumes.iter().any(|v| {
                v.persistent_volume_claim
                    .as_ref()
                    .is_some_and(|c| c.claim_name == claim)
            })
        })
        .map(|p| (p.metadata.name.clone(), p.spec.node_name.clone()))
        .collect();
    out.sort();
    out
}

/// The claim's volume in a kubelet's summary: in the entry of `pod`, the volume whose claim it
/// is.
pub(crate) fn volume_stats<'a>(
    summary: &'a StatsSummary,
    namespace: &str,
    pod: &str,
    claim: &str,
) -> Option<&'a VolumeStats> {
    summary
        .pods
        .iter()
        .filter(|p| p.pod_ref.name == pod && p.pod_ref.namespace.as_deref() == Some(namespace))
        .flat_map(|p| &p.volume)
        .find(|v| v.pvc_ref.as_ref().is_some_and(|r| r.name == claim))
}

/// The space figures, as `df` counts them: used of used plus available, since a file system
/// keeps some blocks back that neither counts.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Space {
    pub size: Option<f64>,
    pub used: Option<f64>,
    pub free: Option<f64>,
    pub used_pct: Option<f64>,
    pub inodes_used_pct: Option<f64>,
}

pub(crate) fn space(v: &VolumeStats) -> Space {
    let f = |x: Option<u64>| x.map(|n| n as f64);
    let (used, free, size) = (f(v.used_bytes), f(v.available_bytes), f(v.capacity_bytes));
    let used_pct = match (used, free, size) {
        (Some(u), Some(a), _) if u + a > 0.0 => Some(u / (u + a) * 100.0),
        (Some(u), None, Some(s)) if s > 0.0 => Some(u / s * 100.0),
        _ => None,
    };
    let inodes_used_pct = match (f(v.inodes_used), f(v.inodes)) {
        (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
        _ => None,
    };
    Space {
        size,
        used,
        free,
        used_pct,
        inodes_used_pct,
    }
}

/// Read the space of the claim from the kubelet of the first pod that mounts it. `Err` is the
/// reason it is unknown, worded for the message; it never fails the poll.
async fn read_space(
    kube: &dyn KubeClient,
    ep: &KubeEndpoint,
    namespace: &str,
    claim: &str,
    mounts: &[(String, Option<String>)],
) -> Result<(Space, String), String> {
    let Some((pod, node)) = mounts.iter().find_map(|(p, n)| n.as_ref().map(|n| (p, n))) else {
        return Err("space unknown: no running pod mounts the claim".into());
    };
    let path = format!("/api/v1/nodes/{}/proxy/stats/summary", kube::encode(node));
    let summary: StatsSummary = get_json(kube, ep, &path)
        .await
        .map_err(|e: ProtoError| format!("space unknown: {}", e.message))?;
    match volume_stats(&summary, namespace, pod, claim) {
        Some(v) if v.used_bytes.is_some() || v.capacity_bytes.is_some() => {
            Ok((space(v), node.clone()))
        }
        _ => Err(format!(
            "space unknown: the kubelet on {node} does not report the volume of {pod} (it reports \
             only file systems it can measure; raw block volumes and some drivers are left out)"
        )),
    }
}

#[async_trait]
impl Sensor for PvcSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ep = match endpoint(ctx, p.port, p.verify_tls, &p.tls_fingerprint) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let kube = ctx.clients.kube.as_ref();
        let ns = kube::encode(&p.namespace);
        let started = Instant::now();
        let path = format!(
            "/api/v1/namespaces/{ns}/persistentvolumeclaims/{}",
            kube::encode(&p.claim)
        );
        let claim: Option<PersistentVolumeClaim> = match get_object(kube, &ep, &path).await {
            Ok(c) => c,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let api_ms = ms(started.elapsed());
        let Some(claim) = claim else {
            let channels = vec![
                ChannelValue::new("phase", Phase::Missing as u8 as f64),
                ChannelValue::unknown("capacity_bytes"),
                ChannelValue::unknown("pods_mounting"),
                ChannelValue::unknown("size_bytes"),
                ChannelValue::unknown("used_bytes"),
                ChannelValue::unknown("free_bytes"),
                ChannelValue::unknown("used_pct"),
                ChannelValue::unknown("inodes_used_pct"),
                ChannelValue::new("api_ms", api_ms),
            ];
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "there is no claim {} in namespace {}",
                    p.claim, p.namespace
                )),
                previous,
            );
        };

        let mut parts = Vec::new();
        let (phase, why) = match claim.status.phase.as_str() {
            "Bound" => (Phase::Bound, None),
            "Lost" => (Phase::Lost, None),
            _ => {
                // The events say why a claim waits. Not being allowed to read them leaves the
                // reason out, nothing more.
                let query = format!(
                    "fieldSelector=involvedObject.kind%3DPersistentVolumeClaim%2CinvolvedObject.name%3D{}",
                    kube::encode(&p.claim)
                );
                match list::<Event>(
                    kube,
                    &ep,
                    &format!("/api/v1/namespaces/{ns}/events"),
                    &query,
                )
                .await
                {
                    Ok(events) => pending_reason(&events),
                    Err(e) => (
                        Phase::Pending,
                        Some(format!("its events could not be read: {}", e.message)),
                    ),
                }
            }
        };
        let capacity = claim
            .status
            .capacity
            .get("storage")
            .and_then(|q| quantity(q));
        let requested = claim
            .spec
            .resources
            .requests
            .get("storage")
            .and_then(|q| quantity(q));
        let class = claim
            .spec
            .storage_class_name
            .as_deref()
            .map_or(String::new(), |c| format!(", class {c}"));
        parts.push(match phase {
            Phase::Bound => format!(
                "{} is bound{}{class}",
                p.claim,
                capacity.map_or(String::new(), |c| format!(", {}", bytes_text(c)))
            ),
            Phase::Lost => format!("{} is lost: its volume no longer exists{class}", p.claim),
            Phase::WaitingForPod => format!(
                "{} is pending until a pod uses it, as its storage class binds on first use{class}",
                p.claim
            ),
            _ => format!(
                "{} is pending{}{class}",
                p.claim,
                requested.map_or(String::new(), |r| format!(", {} asked for", bytes_text(r)))
            ),
        });
        if let Some(w) = why {
            parts.push(w);
        }

        let pods: Result<Vec<Pod>, ProtoError> = list(
            kube,
            &ep,
            &format!("/api/v1/namespaces/{ns}/pods"),
            "fieldSelector=status.phase%3DRunning",
        )
        .await;
        let pods = match pods {
            Ok(p) => p,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mounts = mounted_by(&pods, &p.claim);
        let s = match read_space(kube, &ep, &p.namespace, &p.claim, &mounts).await {
            Ok((s, node)) => {
                let (pod, _) = &mounts[0];
                let mut t = match &mounts[..] {
                    [_] => format!("mounted by {pod} on {node}"),
                    more => format!(
                        "mounted by {} running pods, read through {pod} on {node}",
                        more.len()
                    ),
                };
                if let (Some(u), Some(size)) = (s.used, s.size) {
                    t.push_str(&format!(
                        ": {} used of {}{}",
                        bytes_text(u),
                        bytes_text(size),
                        s.used_pct.map_or(String::new(), |p| format!(" ({p:.1}%)"))
                    ));
                }
                parts.push(t);
                if let (Some(size), Some(c)) = (s.size, capacity.or(requested))
                    && size > c * NOT_THE_CLAIM
                {
                    parts.push(format!(
                        "the kubelet measures the file system the volume is on, {}, not the {} \
                         of the claim: this storage does not hold a volume to its size (as \
                         local-path and hostPath do not), so the figures are those of the node's disk",
                        bytes_text(size),
                        bytes_text(c)
                    ));
                }
                s
            }
            Err(why) => {
                if phase == Phase::Bound {
                    parts.push(why);
                }
                Space::default()
            }
        };

        let channels = vec![
            ChannelValue::new("phase", phase as u8 as f64),
            opt("capacity_bytes", capacity),
            ChannelValue::new("pods_mounting", mounts.len() as f64),
            opt("size_bytes", s.size),
            opt("used_bytes", s.used),
            opt("free_bytes", s.free),
            opt("used_pct", s.used_pct),
            opt("inodes_used_pct", s.inodes_used_pct),
            ChannelValue::new("api_ms", api_ms),
        ];
        PollOutput::ok(channels, phase.verdict(), Some(parts.join("; ")), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_is_counted_as_df_counts_it() {
        let v = VolumeStats {
            capacity_bytes: Some(1000),
            used_bytes: Some(450),
            available_bytes: Some(450),
            inodes: Some(200),
            inodes_used: Some(50),
            ..VolumeStats::default()
        };
        let s = space(&v);
        assert_eq!(s.used_pct, Some(50.0));
        assert_eq!(s.inodes_used_pct, Some(25.0));
        let only_size = VolumeStats {
            capacity_bytes: Some(1000),
            used_bytes: Some(250),
            ..VolumeStats::default()
        };
        assert_eq!(space(&only_size).used_pct, Some(25.0));
        assert_eq!(space(&VolumeStats::default()), Space::default());
    }

    #[test]
    fn the_newest_event_says_why_a_claim_waits() {
        let ev = |reason: &str, kind: &str, at: &str| Event {
            reason: reason.into(),
            kind: kind.into(),
            message: "m".into(),
            last_timestamp: Some(at.into()),
            ..Event::default()
        };
        let (phase, text) = pending_reason(&[
            ev("ProvisioningFailed", "Warning", "2026-12-07T09:00:00Z"),
            ev("WaitForFirstConsumer", "Normal", "2026-12-07T09:10:00Z"),
        ]);
        assert_eq!(phase, Phase::WaitingForPod);
        assert_eq!(text.as_deref(), Some("WaitForFirstConsumer: m"));
        let (phase, _) =
            pending_reason(&[ev("ProvisioningFailed", "Warning", "2026-12-07T09:00:00Z")]);
        assert_eq!(phase, Phase::ProvisioningFailed);
        assert_eq!(pending_reason(&[]), (Phase::Pending, None));
    }
}
