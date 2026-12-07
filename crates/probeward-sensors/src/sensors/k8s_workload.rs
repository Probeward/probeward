//! `k8s_workload`: one Deployment, StatefulSet or DaemonSet. How many replicas it wants, how many
//! are ready, available and of the current version, and whether a rollout is complete, under
//! way, paused or stalled. When some replicas are not ready, the message names the pods and why.
//!
//! A Deployment says itself when its rollout stalled (`Progressing` is `False` with reason
//! `ProgressDeadlineExceeded`). StatefulSets and DaemonSets have no such deadline, so the sensor
//! keeps one: a rollout whose counts have not moved for `progress_deadline_secs` is stalled. The
//! last counts and when they changed are the sensor's state between polls.

use super::k8s_common::{
    count, default_port, default_true, endpoint, get_object, names, validate_connection,
};
use crate::proto::kube::types::{Condition, ObjectMeta, Pod, condition};
use crate::proto::kube::{self, list, validate_object_name};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Pods named in a message.
const SHOWN: usize = 3;

/// The kinds of workload the sensor reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadKind {
    #[serde(alias = "Deployment")]
    Deployment,
    #[serde(alias = "StatefulSet")]
    StatefulSet,
    #[serde(alias = "DaemonSet")]
    DaemonSet,
}

impl WorkloadKind {
    fn resource(self) -> &'static str {
        match self {
            Self::Deployment => "deployments",
            Self::StatefulSet => "statefulsets",
            Self::DaemonSet => "daemonsets",
        }
    }
    /// The word for the message, as `kubectl` names the kind.
    fn word(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::StatefulSet => "statefulset",
            Self::DaemonSet => "daemonset",
        }
    }
}

fn default_deadline() -> u32 {
    600
}

/// Parameters of the `k8s_workload` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sWorkloadParams {
    /// The namespace the workload is in.
    pub namespace: String,
    /// `deployment`, `statefulset` or `daemonset`.
    pub kind: WorkloadKind,
    /// The workload's name.
    pub name: String,
    /// For a StatefulSet or DaemonSet: a rollout whose counts have not moved for this many
    /// seconds is stalled. A Deployment has its own deadline (`progressDeadlineSeconds`) and
    /// ignores this.
    #[serde(default = "default_deadline")]
    pub progress_deadline_secs: u32,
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

pub struct K8sWorkload;

impl KindSpec for K8sWorkload {
    const KIND: &'static str = "k8s_workload";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sWorkloadParams;

    fn validate(p: &K8sWorkloadParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, Some(&p.namespace))?;
        validate_object_name(&p.name).map_err(|m| ParamError::field("name", m))?;
        if !(60..=86_400).contains(&p.progress_deadline_secs) {
            return Err(ParamError::field(
                "progress_deadline_secs",
                "must be between 60 and 86400 seconds",
            ));
        }
        Ok(())
    }
    fn identity(p: &K8sWorkloadParams) -> String {
        format!("k8s_workload:{}/{}/{}", p.namespace, p.kind.word(), p.name)
    }
    fn build(p: K8sWorkloadParams) -> Box<dyn Sensor> {
        Box::new(WorkloadSensor(p))
    }
}

struct WorkloadSensor(K8sWorkloadParams);

// ------------------------------------------------------------------------- the objects

/// The parts of a Deployment, StatefulSet or DaemonSet the sensor reads. The three share most
/// of their shape; a field one kind lacks stays at its default.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Workload {
    pub metadata: ObjectMeta,
    pub spec: WorkloadSpec,
    pub status: WorkloadStatus,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct WorkloadSpec {
    /// Deployments and StatefulSets; absent means 1.
    pub replicas: Option<i64>,
    /// Deployments: `kubectl rollout pause`.
    pub paused: bool,
    pub selector: LabelSelector,
    /// StatefulSets and DaemonSets.
    pub update_strategy: UpdateStrategy,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct UpdateStrategy {
    /// `RollingUpdate` (the default) or `OnDelete`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub rolling_update: RollingUpdate,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct RollingUpdate {
    /// StatefulSets: ordinals below this keep the old version.
    pub partition: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct LabelSelector {
    pub match_labels: BTreeMap<String, String>,
    pub match_expressions: Vec<SelectorRequirement>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct SelectorRequirement {
    pub key: String,
    pub operator: String,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct WorkloadStatus {
    pub observed_generation: Option<i64>,
    pub conditions: Vec<Condition>,
    // Deployments and StatefulSets.
    pub replicas: i64,
    pub ready_replicas: i64,
    pub available_replicas: i64,
    pub updated_replicas: i64,
    pub current_revision: Option<String>,
    pub update_revision: Option<String>,
    // DaemonSets.
    pub desired_number_scheduled: i64,
    pub number_ready: i64,
    pub number_available: i64,
    pub updated_number_scheduled: i64,
}

impl LabelSelector {
    /// The selector as the `labelSelector` query value: `app=web,tier in (a,b),!legacy`.
    /// `None` for an empty selector, which would match every pod of the namespace.
    pub fn query(&self) -> Option<String> {
        let mut parts: Vec<String> = self
            .match_labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        for r in &self.match_expressions {
            let values = r.values.join(",");
            parts.push(match r.operator.as_str() {
                "In" => format!("{} in ({values})", r.key),
                "NotIn" => format!("{} notin ({values})", r.key),
                "Exists" => r.key.clone(),
                "DoesNotExist" => format!("!{}", r.key),
                _ => return None,
            });
        }
        (!parts.is_empty()).then(|| parts.join(","))
    }
}

// ------------------------------------------------------------------------- the reading

/// How far the workload's current version has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rollout {
    Complete,
    Paused,
    InProgress,
    Stalled,
}

impl Rollout {
    /// The `rollout` channel. Stalled is the highest, so that one `warn_max` limit catches it.
    fn value(self) -> f64 {
        match self {
            Self::Complete => 0.0,
            Self::Paused => 1.0,
            Self::InProgress => 2.0,
            Self::Stalled => 3.0,
        }
    }
}

/// The counts every kind has, under one set of names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub desired: i64,
    pub ready: i64,
    pub available: i64,
    pub updated: i64,
}

pub(crate) fn counts(kind: WorkloadKind, w: &Workload) -> Counts {
    let s = &w.status;
    match kind {
        WorkloadKind::Deployment | WorkloadKind::StatefulSet => Counts {
            desired: w.spec.replicas.unwrap_or(1).max(0),
            ready: s.ready_replicas,
            available: s.available_replicas,
            updated: s.updated_replicas,
        },
        WorkloadKind::DaemonSet => Counts {
            desired: s.desired_number_scheduled,
            ready: s.number_ready,
            available: s.number_available,
            updated: s.updated_number_scheduled,
        },
    }
}

/// The controller has not yet acted on the newest change of the spec.
fn behind(w: &Workload) -> bool {
    match (w.metadata.generation, w.status.observed_generation) {
        (Some(g), Some(o)) => o < g,
        (Some(_), None) => true,
        _ => false,
    }
}

fn on_delete(w: &Workload) -> bool {
    w.spec.update_strategy.kind.as_deref() == Some("OnDelete")
}

/// The rollout of a Deployment, from its spec and the controller's own conditions, and the
/// controller's words when it gave up.
pub(crate) fn deployment_rollout(w: &Workload, c: &Counts) -> (Rollout, Option<String>) {
    if w.spec.paused {
        return (Rollout::Paused, None);
    }
    if behind(w) {
        return (Rollout::InProgress, None);
    }
    let progressing = condition(&w.status.conditions, "Progressing");
    if let Some(p) = progressing
        && p.status == "False"
        && p.reason.as_deref() == Some("ProgressDeadlineExceeded")
    {
        return (Rollout::Stalled, p.message.clone());
    }
    // The controller marks a rollout done with `NewReplicaSetAvailable`, and keeps that even
    // when the new pods later crash: the version is out, readiness is a separate question.
    let done_by_controller =
        progressing.is_some_and(|p| p.reason.as_deref() == Some("NewReplicaSetAvailable"));
    let complete = c.updated >= c.desired
        && w.status.replicas <= c.updated
        && (done_by_controller || c.available >= c.updated);
    (
        if complete {
            Rollout::Complete
        } else {
            Rollout::InProgress
        },
        None,
    )
}

/// Whether a StatefulSet or DaemonSet still has pods of an older version to replace. Readiness is
/// not part of it, as with `kubectl rollout status`: a DaemonSet pod that crashes after the
/// update is a pod not ready, not a rollout.
pub(crate) fn update_pending(kind: WorkloadKind, w: &Workload, c: &Counts) -> bool {
    if behind(w) {
        return true;
    }
    // Pods are replaced only when someone deletes them; that is the operator's pace.
    if on_delete(w) {
        return false;
    }
    match kind {
        WorkloadKind::StatefulSet => {
            let partition = w.spec.update_strategy.rolling_update.partition.unwrap_or(0);
            let want = (c.desired - partition).max(0);
            let revisions_differ = partition == 0
                && matches!(
                    (&w.status.current_revision, &w.status.update_revision),
                    (Some(a), Some(b)) if a != b
                );
            c.updated < want || revisions_differ
        }
        WorkloadKind::DaemonSet => c.updated < c.desired,
        WorkloadKind::Deployment => false,
    }
}

/// What the sensor remembers of a StatefulSet's or DaemonSet's rollout: the counts it last saw
/// and since when they have been the same.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Progress {
    pub mark: String,
    pub since: i64,
}

fn mark(w: &Workload, c: &Counts) -> String {
    format!(
        "{}/{}/{}/{}/{}/{}",
        w.metadata.generation.unwrap_or(0),
        w.status.observed_generation.unwrap_or(0),
        c.updated,
        c.ready,
        c.available,
        w.status.update_revision.as_deref().unwrap_or("")
    )
}

/// The rollout of a StatefulSet or DaemonSet against the state of the last poll: stalled when
/// an update is pending and nothing has moved for `deadline` seconds. Returns the state to keep.
pub(crate) fn tracked_rollout(
    kind: WorkloadKind,
    w: &Workload,
    c: &Counts,
    previous: Option<&Value>,
    now: Timestamp,
    deadline: u32,
) -> (Rollout, Option<i64>, Option<Value>) {
    if !update_pending(kind, w, c) {
        return (Rollout::Complete, None, None);
    }
    let now = now.timestamp();
    let current = mark(w, c);
    let since = previous
        .and_then(|v| serde_json::from_value::<Progress>(v.clone()).ok())
        .filter(|p| p.mark == current && p.since <= now)
        .map_or(now, |p| p.since);
    let still = now - since;
    let rollout = if still >= i64::from(deadline) {
        Rollout::Stalled
    } else {
        Rollout::InProgress
    };
    let state = json!(Progress {
        mark: current,
        since
    });
    (rollout, Some(still), Some(state))
}

/// A pod that is not ready, as `name (reason, 14 restarts, last OOMKilled)`.
fn not_ready_label(p: &Pod) -> String {
    let statuses: Vec<_> = p
        .status
        .init_container_statuses
        .iter()
        .chain(&p.status.container_statuses)
        .collect();
    let mut bits = Vec::new();
    let reason = p.reason().map(str::to_owned).or_else(|| {
        statuses
            .iter()
            .find_map(|c| c.state.terminated.as_ref().and_then(|t| t.reason.clone()))
    });
    if let Some(r) = reason {
        bits.push(r);
    } else if p.status.phase != "Running" && !p.status.phase.is_empty() {
        bits.push(p.status.phase.clone());
    }
    let restarts: u64 = statuses.iter().map(|c| c.restart_count).sum();
    if restarts > 0 {
        bits.push(count(restarts as usize, "restart", "restarts"));
        if let Some(last) = statuses.iter().find_map(|c| {
            c.last_state
                .terminated
                .as_ref()
                .and_then(|t| t.reason.clone())
        }) && !bits.contains(&last)
        {
            bits.push(format!("last {last}"));
        }
    }
    if bits.is_empty() {
        p.metadata.name.clone()
    } else {
        format!("{} ({})", p.metadata.name, bits.join(", "))
    }
}

fn pod_ready(p: &Pod) -> bool {
    condition(&p.status.conditions, "Ready").is_some_and(Condition::is_true)
}

const CHANNELS: [&str; 6] = [
    "replicas_desired",
    "replicas_ready",
    "replicas_available",
    "replicas_updated",
    "replicas_unready",
    "rollout",
];

fn minutes(secs: i64) -> String {
    match secs {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s => format!("{} h", s / 3600),
    }
}

#[async_trait]
impl Sensor for WorkloadSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ep = match endpoint(ctx, p.port, p.verify_tls, &p.tls_fingerprint) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let kube = ctx.clients.kube.as_ref();
        let ns = kube::encode(&p.namespace);
        let path = format!(
            "/apis/apps/v1/namespaces/{ns}/{}/{}",
            p.kind.resource(),
            kube::encode(&p.name)
        );
        let what = format!("{} {}", p.kind.word(), p.name);
        let w: Workload = match get_object(kube, &ep, &path).await {
            Ok(Some(w)) => w,
            Ok(None) => {
                return PollOutput::ok(
                    CHANNELS.iter().map(|k| ChannelValue::unknown(*k)).collect(),
                    Some(Health::Down),
                    Some(format!(
                        "there is no {what} in namespace {}: it was deleted, or the name or the \
                         namespace is wrong",
                        p.namespace
                    )),
                    None,
                );
            }
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let c = counts(p.kind, &w);
        let (rollout, stalled_note, still, state) = match p.kind {
            WorkloadKind::Deployment => {
                let (r, note) = deployment_rollout(&w, &c);
                (r, note, None, None)
            }
            kind => {
                let (r, still, state) = tracked_rollout(
                    kind,
                    &w,
                    &c,
                    previous.as_ref(),
                    ctx.now,
                    p.progress_deadline_secs,
                );
                (r, None, still, state)
            }
        };
        let unready = (c.desired - c.ready).max(0);

        // The pods that are not ready say why; the poll does not fail when they cannot be read.
        let mut pods_note = None;
        if unready > 0
            && let Some(sel) = w.spec.selector.query()
        {
            let query = format!("labelSelector={}", kube::encode(&sel));
            let pods_path = format!("/api/v1/namespaces/{ns}/pods");
            match list::<Pod>(kube, &ep, &pods_path, &query).await {
                Ok(pods) => {
                    let labels: Vec<String> = pods
                        .iter()
                        .filter(|p| p.status.phase != "Succeeded" && !pod_ready(p))
                        .map(not_ready_label)
                        .collect();
                    if !labels.is_empty() {
                        pods_note = Some(format!("not ready: {}", names(labels, SHOWN)));
                    }
                }
                Err(e) => pods_note = Some(format!("its pods could not be read: {}", e.message)),
            }
        }

        let channels = vec![
            ChannelValue::new("replicas_desired", c.desired as f64),
            ChannelValue::new("replicas_ready", c.ready as f64),
            ChannelValue::new("replicas_available", c.available as f64),
            ChannelValue::new("replicas_updated", c.updated as f64),
            ChannelValue::new("replicas_unready", unready as f64),
            ChannelValue::new("rollout", rollout.value()),
        ];

        let mut parts = Vec::new();
        if c.desired == 0 {
            parts.push(match p.kind {
                WorkloadKind::DaemonSet => {
                    format!("{what} has no node to run on: no node matches its selector")
                }
                _ => format!("{what} is scaled to 0: nothing is meant to run"),
            });
        } else if c.ready == 0 {
            parts.push(format!(
                "{what}: none of {} ready, {} available, {} updated",
                count(c.desired as usize, "replica", "replicas"),
                c.available,
                c.updated
            ));
        } else {
            parts.push(format!(
                "{what}: {} of {} ready, {} available, {} updated",
                c.ready, c.desired, c.available, c.updated
            ));
        }
        parts.push(match rollout {
            Rollout::Complete => "rollout complete".to_owned(),
            Rollout::Paused => "rollout paused".to_owned(),
            Rollout::InProgress => match still {
                Some(s) if s > 0 => format!(
                    "rolling out, {} of {} updated, no change for {}",
                    c.updated,
                    c.desired,
                    minutes(s)
                ),
                _ => format!("rolling out, {} of {} updated", c.updated, c.desired),
            },
            Rollout::Stalled => match (&stalled_note, still) {
                (Some(m), _) => format!("rollout stalled: {}", m.trim()),
                (None, Some(s)) => format!(
                    "rollout stalled: {} of {} updated and no change for {}",
                    c.updated,
                    c.desired,
                    minutes(s)
                ),
                (None, None) => "rollout stalled".to_owned(),
            },
        });
        if let Some(n) = pods_note {
            parts.push(n);
        }
        // Nothing serving what is wanted is down. Fewer ready than wanted, and a stalled
        // rollout, are judged by the limits on `replicas_unready` and `rollout`.
        let verdict = (c.desired > 0 && c.ready == 0).then_some(Health::Down);
        PollOutput::ok(channels, verdict, Some(parts.join("; ")), state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_become_queries() {
        let s: LabelSelector = serde_json::from_value(json!({
            "matchLabels": {"app": "web", "tier": "front"},
            "matchExpressions": [
                {"key": "env", "operator": "In", "values": ["a", "b"]},
                {"key": "legacy", "operator": "DoesNotExist"},
                {"key": "zone", "operator": "NotIn", "values": ["x"]},
                {"key": "canary", "operator": "Exists"}
            ]
        }))
        .expect("selector");
        assert_eq!(
            s.query().as_deref(),
            Some("app=web,tier=front,env in (a,b),!legacy,zone notin (x),canary")
        );
        assert_eq!(LabelSelector::default().query(), None);
        let odd: LabelSelector = serde_json::from_value(json!({
            "matchExpressions": [{"key": "a", "operator": "Gt", "values": ["1"]}]
        }))
        .expect("selector");
        assert_eq!(odd.query(), None);
    }

    #[test]
    fn durations_are_short() {
        assert_eq!(minutes(30), "30 s");
        assert_eq!(minutes(720), "12 min");
        assert_eq!(minutes(10_800), "3 h");
    }
}
