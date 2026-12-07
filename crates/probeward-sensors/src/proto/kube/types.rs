//! The parts of Kubernetes objects the sensors read, and nothing else. Every field has a default,
//! so an answer from an older or newer cluster that leaves something out still reads, and the
//! sensor says what it could not see instead of failing the poll.
//!
//! Field names follow the API (`camelCase` on the wire). Quantities stay text here; read them
//! with [`super::quantity`].

use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ObjectMeta {
    pub name: String,
    pub namespace: Option<String>,
    pub uid: String,
    /// RFC 3339.
    pub creation_timestamp: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub generation: Option<i64>,
    pub owner_references: Vec<OwnerReference>,
}

/// A condition of a node, pod, deployment, job and so on: `type`, and `status` `True`, `False`
/// or `Unknown`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub reason: Option<String>,
    pub message: Option<String>,
    /// RFC 3339.
    pub last_transition_time: Option<String>,
}

impl Condition {
    pub fn is_true(&self) -> bool {
        self.status == "True"
    }
}

/// The condition of this type, if the object has one.
pub fn condition<'a>(conditions: &'a [Condition], kind: &str) -> Option<&'a Condition> {
    conditions.iter().find(|c| c.kind == kind)
}

// ------------------------------------------------------------------------------- nodes

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Node {
    pub metadata: ObjectMeta,
    pub spec: NodeSpec,
    pub status: NodeStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeSpec {
    /// Cordoned: no new pods are scheduled on it.
    pub unschedulable: bool,
    pub taints: Vec<Taint>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Taint {
    pub key: String,
    pub value: Option<String>,
    pub effect: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeStatus {
    pub conditions: Vec<Condition>,
    /// Quantities by resource name (`cpu`, `memory`, `pods`, `ephemeral-storage`).
    pub capacity: BTreeMap<String, String>,
    pub allocatable: BTreeMap<String, String>,
    pub node_info: NodeInfo,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeInfo {
    pub kubelet_version: String,
    pub os_image: String,
    pub kernel_version: String,
    pub container_runtime_version: String,
    pub architecture: String,
}

impl Node {
    /// `Some(true)` when the `Ready` condition is `True`, `Some(false)` when it is `False` or
    /// `Unknown` (the node stopped reporting), `None` when the node has no such condition yet.
    pub fn ready(&self) -> Option<bool> {
        condition(&self.status.conditions, "Ready").map(Condition::is_true)
    }
}

// -------------------------------------------------------------------------------- pods

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Pod {
    pub metadata: ObjectMeta,
    pub spec: PodSpec,
    pub status: PodStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PodSpec {
    pub node_name: Option<String>,
    pub containers: Vec<ContainerSpec>,
    pub volumes: Vec<Volume>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PodStatus {
    /// `Pending`, `Running`, `Succeeded`, `Failed` or `Unknown`.
    pub phase: String,
    pub reason: Option<String>,
    pub message: Option<String>,
    pub conditions: Vec<Condition>,
    pub container_statuses: Vec<ContainerStatus>,
    pub init_container_statuses: Vec<ContainerStatus>,
    /// RFC 3339.
    pub start_time: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerStatus {
    pub name: String,
    pub ready: bool,
    pub restart_count: u64,
    pub state: ContainerState,
    pub last_state: ContainerState,
}

/// One of the three is set: a container is waiting, running or terminated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerState {
    pub waiting: Option<StateDetail>,
    pub running: Option<StateDetail>,
    pub terminated: Option<StateDetail>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StateDetail {
    /// `ImagePullBackOff`, `CrashLoopBackOff`, `OOMKilled`, `Completed`, `Error` and so on.
    pub reason: Option<String>,
    pub message: Option<String>,
    pub exit_code: Option<i32>,
    /// RFC 3339.
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

impl Pod {
    /// Why a pod is not running, in one word where Kubernetes gives one: the waiting reason of
    /// its first container that has one (`ImagePullBackOff`), else the pod's own reason
    /// (`Evicted`), else the reason its scheduling condition gives (`Unschedulable`).
    pub fn reason(&self) -> Option<&str> {
        let s = &self.status;
        s.init_container_statuses
            .iter()
            .chain(&s.container_statuses)
            .find_map(|c| c.state.waiting.as_ref().and_then(|w| w.reason.as_deref()))
            .or(s.reason.as_deref())
            .or_else(|| {
                condition(&s.conditions, "PodScheduled")
                    .filter(|c| !c.is_true())
                    .and_then(|c| c.reason.as_deref())
            })
    }
}

// ----------------------------------------------------------------------------- metrics

/// An item of `metrics.k8s.io/v1beta1` `nodes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeMetrics {
    pub metadata: ObjectMeta,
    /// `cpu` and `memory` quantities.
    pub usage: BTreeMap<String, String>,
    /// RFC 3339: when the sample was taken.
    pub timestamp: Option<String>,
    /// `30s` and the like.
    pub window: Option<String>,
}

/// An item of `metrics.k8s.io/v1beta1` `pods`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PodMetrics {
    pub metadata: ObjectMeta,
    pub containers: Vec<ContainerMetrics>,
    pub timestamp: Option<String>,
    pub window: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerMetrics {
    pub name: String,
    pub usage: BTreeMap<String, String>,
}

// ------------------------------------------------------------------------ the API server

/// What `/version` says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VersionInfo {
    pub major: String,
    pub minor: String,
    /// `v1.33.5+k3s1`.
    pub git_version: String,
    pub platform: String,
}

impl VersionInfo {
    /// The major and minor version as numbers. The minor part often carries a `+` on managed
    /// clusters (`33+`), which is dropped. `None` when either part is not a number.
    pub fn major_minor(&self) -> Option<(u32, u32)> {
        let digits = |s: &str| {
            s.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u32>()
                .ok()
        };
        Some((digits(&self.major)?, digits(&self.minor)?))
    }
}

/// What `/readyz?verbose` (or `/livez?verbose`) says: one line per check, `[+]name ok` or
/// `[-]name failed: reason withheld`, then `readyz check passed` or `readyz check failed`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthChecks {
    /// The checks in the order the server gave them, each with whether it passed.
    pub checks: Vec<(String, bool)>,
    /// The server's verdict: HTTP 200 and no failing check.
    pub passed: bool,
}

impl HealthChecks {
    pub fn parse(status: u16, body: &str) -> HealthChecks {
        let mut checks = Vec::new();
        for line in body.lines().map(str::trim) {
            let (ok, rest) = if let Some(r) = line.strip_prefix("[+]") {
                (true, r)
            } else if let Some(r) = line.strip_prefix("[-]") {
                (false, r)
            } else {
                continue;
            };
            // `etcd failed: reason withheld`, `ping ok`: the name is the first word.
            let name: String = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(120)
                .collect();
            if !name.is_empty() {
                checks.push((name, ok));
            }
        }
        let passed = status == 200 && checks.iter().all(|(_, ok)| *ok);
        HealthChecks { checks, passed }
    }

    pub fn failing(&self) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|(_, ok)| !*ok)
            .map(|(n, _)| n.as_str())
            .collect()
    }
}

// ------------------------------------------------------------------ owners and references

/// Who owns an object: a job's cron job, a pod's replica set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OwnerReference {
    pub kind: String,
    pub name: String,
    pub uid: String,
    pub controller: Option<bool>,
}

/// The object an event is about, or a job a cron job is running.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ObjectReference {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub uid: String,
}

// ------------------------------------------------------------------ pod spec parts

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerSpec {
    pub name: String,
}

/// A volume of a pod. Only claims matter to the sensors; the other sources are left out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Volume {
    pub name: String,
    pub persistent_volume_claim: Option<ClaimSource>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ClaimSource {
    pub claim_name: String,
    pub read_only: bool,
}

// ------------------------------------------------------------------------ volumes

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PersistentVolumeClaim {
    pub metadata: ObjectMeta,
    pub spec: ClaimSpec,
    pub status: ClaimStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ClaimSpec {
    pub storage_class_name: Option<String>,
    pub volume_name: Option<String>,
    pub access_modes: Vec<String>,
    pub resources: ResourceRequirements,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourceRequirements {
    /// Quantities by resource name; a claim asks for `storage`.
    pub requests: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ClaimStatus {
    /// `Pending`, `Bound` or `Lost`.
    pub phase: String,
    /// What the bound volume holds, by resource name (`storage`).
    pub capacity: BTreeMap<String, String>,
    pub conditions: Vec<Condition>,
}

// ------------------------------------------------------------------------- events

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Event {
    pub metadata: ObjectMeta,
    pub involved_object: ObjectReference,
    pub reason: String,
    pub message: String,
    /// `Normal` or `Warning`.
    #[serde(rename = "type")]
    pub kind: String,
    pub count: Option<u64>,
    /// RFC 3339. Events written through the newer events API leave these empty and set
    /// `eventTime` instead.
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub event_time: Option<String>,
}

impl Event {
    /// When it last happened, as the event says it.
    pub fn when(&self) -> Option<&str> {
        self.last_timestamp
            .as_deref()
            .or(self.event_time.as_deref())
            .or(self.first_timestamp.as_deref())
    }
}

// --------------------------------------------------------------------------- jobs

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CronJob {
    pub metadata: ObjectMeta,
    pub spec: CronJobSpec,
    pub status: CronJobStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CronJobSpec {
    pub schedule: String,
    pub time_zone: Option<String>,
    pub suspend: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CronJobStatus {
    /// The jobs it is running now.
    pub active: Vec<ObjectReference>,
    /// RFC 3339.
    pub last_schedule_time: Option<String>,
    pub last_successful_time: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Job {
    pub metadata: ObjectMeta,
    pub status: JobStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct JobStatus {
    /// `Complete` or `Failed` once it has finished (with `SuccessCriteriaMet` or
    /// `FailureTarget` just before, from Kubernetes 1.31).
    pub conditions: Vec<Condition>,
    /// RFC 3339.
    pub start_time: Option<String>,
    pub completion_time: Option<String>,
    pub active: Option<u64>,
    pub succeeded: Option<u64>,
    pub failed: Option<u64>,
}

// ------------------------------------------------------------- the kubelet's summary

/// What a node's kubelet answers at `/api/v1/nodes/{node}/proxy/stats/summary`, as far as the
/// volumes of its pods go.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StatsSummary {
    pub pods: Vec<PodStats>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PodStats {
    pub pod_ref: ObjectReference,
    pub volume: Vec<VolumeStats>,
}

/// The space of one volume of a pod. The kubelet measures the file system the volume is on, so
/// for a volume that is a plain directory (local-path, hostPath) these are the node's disk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VolumeStats {
    pub name: String,
    pub pvc_ref: Option<ObjectReference>,
    pub time: Option<String>,
    pub capacity_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub inodes: Option<u64>,
    pub inodes_used: Option<u64>,
    pub inodes_free: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readyz_is_read_line_by_line() {
        let ok = HealthChecks::parse(
            200,
            "[+]ping ok\n[+]log ok\n[+]etcd ok\n[+]poststarthook/start-apiextensions-informers ok\nreadyz check passed\n",
        );
        assert!(ok.passed);
        assert_eq!(ok.checks.len(), 4);
        assert!(ok.failing().is_empty());
        let bad = HealthChecks::parse(
            500,
            "[+]ping ok\n[-]etcd failed: reason withheld\n[-]poststarthook/rbac/bootstrap-roles failed: not finished\nreadyz check failed\n",
        );
        assert!(!bad.passed);
        assert_eq!(
            bad.failing(),
            ["etcd", "poststarthook/rbac/bootstrap-roles"]
        );
        // A refusal without the list of checks is not a pass.
        assert!(!HealthChecks::parse(500, "").passed);
    }

    #[test]
    fn the_version_number_tolerates_managed_cluster_suffixes() {
        let v = VersionInfo {
            major: "1".into(),
            minor: "33+".into(),
            ..VersionInfo::default()
        };
        assert_eq!(v.major_minor(), Some((1, 33)));
        assert_eq!(VersionInfo::default().major_minor(), None);
    }

    #[test]
    fn a_pod_says_why_it_waits() {
        let pod: Pod = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "web-stalled-1", "namespace": "pwlab"},
            "status": {"phase": "Pending", "containerStatuses": [
                {"name": "web", "ready": false, "restartCount": 0,
                 "state": {"waiting": {"reason": "ImagePullBackOff"}}}
            ]}
        }))
        .expect("pod");
        assert_eq!(pod.reason(), Some("ImagePullBackOff"));
        let unscheduled: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Pending", "conditions": [
                {"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}
            ]}
        }))
        .expect("pod");
        assert_eq!(unscheduled.reason(), Some("Unschedulable"));
        assert_eq!(Pod::default().reason(), None);
    }

    #[test]
    fn a_node_without_a_ready_condition_is_neither() {
        assert_eq!(Node::default().ready(), None);
        let n: Node = serde_json::from_value(serde_json::json!({
            "status": {"conditions": [{"type": "Ready", "status": "Unknown"}]}
        }))
        .expect("node");
        assert_eq!(n.ready(), Some(false));
    }
}
