//! `k8s_pod`: the pods a label selector matches in one namespace, because the names of the pods
//! of a deployment change with every rollout. Their phase, how many are ready, the restarts since
//! the previous poll, why containers are not running (a crash loop, an image that cannot be
//! pulled), the reason for the last termination (out of memory among them), and CPU and memory
//! where the cluster has the metrics API.
//!
//! The tests replay scrubbed answers of a k3s cluster (`fixtures/kubernetes`).

use super::k8s_common::{count, default_port, default_true, endpoint, names, validate_connection};
use super::k8s_read::{opt, secs_since, time, validate_selector};
use super::receiver_common::human_secs;
use super::win_file::bytes_text;
use crate::error::ProtoError;
use crate::proto::kube::types::{ContainerStatus, Pod, PodMetrics, StateDetail, condition};
use crate::proto::kube::{self, get_json_if_served, list, quantity};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Instant;

/// Pods described one by one in a message.
const SHOWN: usize = 3;
/// A waiting message (which names the image that could not be pulled) is cut to this.
const DETAIL: usize = 160;

fn one() -> u32 {
    1
}

/// Parameters of the `k8s_pod` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sPodParams {
    /// The namespace of the pods.
    pub namespace: String,
    /// Which pods: a label selector as `kubectl get pods -l` takes it, such as `app=web` or
    /// `app.kubernetes.io/name=shop,tier in (front,back)`.
    pub selector: String,
    /// Fewer matching pods than this is Down. 0 allows the selector to match nothing, for a
    /// workload that is scaled to zero at times.
    #[serde(default = "one")]
    pub min_pods: u32,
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

pub struct K8sPod;

impl KindSpec for K8sPod {
    const KIND: &'static str = "k8s_pod";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sPodParams;

    fn validate(p: &K8sPodParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, Some(&p.namespace))?;
        validate_selector(&p.selector).map_err(|m| ParamError::field("selector", m))
    }
    fn identity(p: &K8sPodParams) -> String {
        format!("k8s_pod:{}:{}", p.namespace, p.selector.trim())
    }
    fn build(p: K8sPodParams) -> Box<dyn Sensor> {
        Box::new(PodSensor(p))
    }
}

struct PodSensor(K8sPodParams);

/// Why containers are not running, worst last: the channel's value is the code, and of several
/// pods the worst one is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Problem {
    None = 0,
    /// `ContainerCreating`, `PodInitializing`: on the way up.
    Starting = 1,
    /// A waiting reason not listed here.
    Other = 2,
    /// The node threw the pod out (memory or disk pressure).
    Evicted = 3,
    CrashLoop = 4,
    ImagePull = 5,
    /// The container could not be created or started: a missing config map or secret, a bad
    /// command.
    Config = 6,
    /// No node will take the pod.
    Unschedulable = 7,
}

impl Problem {
    fn of_waiting(reason: &str) -> Problem {
        match reason {
            "ContainerCreating" | "PodInitializing" => Problem::Starting,
            "CrashLoopBackOff" => Problem::CrashLoop,
            "ImagePullBackOff"
            | "ErrImagePull"
            | "InvalidImageName"
            | "ErrImageNeverPull"
            | "RegistryUnavailable"
            | "SignatureValidationFailed" => Problem::ImagePull,
            "CreateContainerConfigError"
            | "CreateContainerError"
            | "RunContainerError"
            | "PreStartHookError"
            | "PostStartHookError" => Problem::Config,
            _ => Problem::Other,
        }
    }
}

/// How a container last ended. Informational: a pod that was killed for memory a week ago and
/// has run since still says so, until its container ends again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Termination {
    None = 0,
    Completed = 1,
    Error = 2,
    OutOfMemory = 3,
    Other = 4,
}

impl Termination {
    fn of(t: &StateDetail) -> Termination {
        match t.reason.as_deref() {
            Some("Completed") => Termination::Completed,
            Some("Error") => Termination::Error,
            Some("OOMKilled") => Termination::OutOfMemory,
            Some(_) => Termination::Other,
            None if t.exit_code == Some(0) => Termination::Completed,
            None => Termination::Error,
        }
    }
}

/// The most recent termination of any container of the pods.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LastTermination {
    pub pod: String,
    pub container: String,
    pub kind: Termination,
    pub reason: String,
    pub exit_code: Option<i32>,
    pub finished: Option<Timestamp>,
}

/// One pod, boiled down.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PodView {
    pub name: String,
    /// The uid, or the name when the server gave none: the key of the restart counts.
    pub key: String,
    pub phase: String,
    pub ready: bool,
    pub containers_ready: usize,
    pub containers_total: usize,
    pub restarts: u64,
    pub problem: Problem,
    /// The reason word behind `problem` (`CrashLoopBackOff`), and the waiting message where it
    /// says something a person needs (which image could not be pulled).
    pub reason: Option<String>,
    pub detail: Option<String>,
}

impl PodView {
    /// Finished for good: a job's pod that succeeded is not expected to be ready.
    fn done(&self) -> bool {
        self.phase == "Succeeded"
    }
}

fn containers(p: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    p.status
        .init_container_statuses
        .iter()
        .chain(&p.status.container_statuses)
}

fn clean(text: &str, max: usize) -> String {
    let t: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect();
    t.trim().to_owned()
}

pub(crate) fn read_pod(p: &Pod) -> PodView {
    let s = &p.status;
    let mut problem = Problem::None;
    let mut reason: Option<String> = None;
    let mut detail: Option<String> = None;
    for c in containers(p) {
        if let Some(w) = &c.state.waiting
            && let Some(r) = w.reason.as_deref()
        {
            let this = Problem::of_waiting(r);
            if this > problem {
                problem = this;
                reason = Some(clean(r, 60));
                detail = matches!(this, Problem::ImagePull | Problem::Config | Problem::Other)
                    .then(|| w.message.as_deref().map(|m| clean(m, DETAIL)))
                    .flatten()
                    .filter(|m| !m.is_empty());
            }
        }
    }
    let unscheduled = condition(&s.conditions, "PodScheduled")
        .filter(|c| !c.is_true() && c.reason.as_deref() == Some("Unschedulable"));
    if s.phase == "Pending"
        && let Some(c) = unscheduled
    {
        problem = Problem::Unschedulable;
        reason = Some("Unschedulable".into());
        detail = c.message.as_deref().map(|m| clean(m, DETAIL));
    } else if s.phase == "Failed"
        && s.reason.as_deref() == Some("Evicted")
        && problem < Problem::Evicted
    {
        problem = Problem::Evicted;
        reason = Some("Evicted".into());
        detail = s.message.as_deref().map(|m| clean(m, DETAIL));
    }
    let statuses = &s.container_statuses;
    PodView {
        name: p.metadata.name.clone(),
        key: if p.metadata.uid.is_empty() {
            p.metadata.name.clone()
        } else {
            p.metadata.uid.clone()
        },
        phase: if s.phase.is_empty() {
            "Unknown".into()
        } else {
            s.phase.clone()
        },
        ready: condition(&s.conditions, "Ready").is_some_and(|c| c.is_true()),
        containers_ready: statuses.iter().filter(|c| c.ready).count(),
        containers_total: statuses.len().max(p.spec.containers.len()),
        restarts: containers(p).map(|c| c.restart_count).sum(),
        problem,
        reason,
        detail,
    }
}

pub(crate) fn last_termination(pods: &[Pod]) -> Option<LastTermination> {
    let mut best: Option<LastTermination> = None;
    for p in pods {
        for c in containers(p) {
            for t in [&c.state.terminated, &c.last_state.terminated]
                .into_iter()
                .flatten()
            {
                let this = LastTermination {
                    pod: p.metadata.name.clone(),
                    container: c.name.clone(),
                    kind: Termination::of(t),
                    reason: clean(t.reason.as_deref().unwrap_or("exited"), 60),
                    exit_code: t.exit_code,
                    finished: time(t.finished_at.as_deref()),
                };
                // The latest wins; without times, the worse.
                let better = match &best {
                    None => true,
                    Some(b) => (this.finished, this.kind) > (b.finished, b.kind),
                };
                if better {
                    best = Some(this);
                }
            }
        }
    }
    best
}

/// The restarts since the previous poll, from the restart counts it kept per pod. `None` on the
/// first poll (or after a state this version cannot read). A pod that was not there at the
/// previous poll (a new or replaced pod) adds nothing: what it did before the sensor first saw
/// it is not known, and its own count says it. A count that went down adds nothing either.
pub(crate) fn restarts_since(pods: &[PodView], previous: Option<&Value>) -> Option<u64> {
    let before = previous?.get("restarts")?.as_object()?;
    Some(
        pods.iter()
            .map(|p| match before.get(&p.key).and_then(Value::as_u64) {
                Some(b) if p.restarts >= b => p.restarts - b,
                _ => 0,
            })
            .sum(),
    )
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct MetricsList {
    items: Vec<PodMetrics>,
}

/// CPU in cores and memory in bytes, summed over the pods the metrics API reports, and how many
/// of the pods that is.
fn usage(metrics: &[PodMetrics], pods: &[PodView]) -> (Option<f64>, Option<f64>, usize) {
    let (mut cpu, mut mem, mut seen) = (None::<f64>, None::<f64>, 0);
    for m in metrics {
        if !pods.iter().any(|p| p.name == m.metadata.name) {
            continue;
        }
        seen += 1;
        for c in &m.containers {
            if let Some(v) = c.usage.get("cpu").and_then(|q| quantity(q)) {
                *cpu.get_or_insert(0.0) += v;
            }
            if let Some(v) = c.usage.get("memory").and_then(|q| quantity(q)) {
                *mem.get_or_insert(0.0) += v;
            }
        }
    }
    (cpu, mem, seen)
}

/// One pod for the message. A detail already given for another pod (the same image that cannot
/// be pulled) is not repeated.
fn describe(p: &PodView, said: &mut Vec<String>) -> String {
    let mut bits = vec![p.phase.clone()];
    if p.containers_total > 0 {
        bits.push(format!(
            "{} of {} ready",
            p.containers_ready,
            count(p.containers_total, "container", "containers")
        ));
    }
    if let Some(r) = &p.reason {
        bits.push(r.clone());
    }
    if p.restarts > 0 {
        bits.push(count(p.restarts as usize, "restart", "restarts"));
    }
    if let Some(d) = &p.detail
        && !said.contains(d)
    {
        said.push(d.clone());
        bits.push(d.clone());
    }
    format!("{} ({})", p.name, bits.join(", "))
}

#[async_trait]
impl Sensor for PodSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let ep = match endpoint(ctx, p.port, p.verify_tls, &p.tls_fingerprint) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let kube = ctx.clients.kube.as_ref();
        let ns = kube::encode(&p.namespace);
        let selector = p.selector.trim();
        let query = format!("labelSelector={}", kube::encode(selector));
        let started = Instant::now();
        let pods: Vec<Pod> =
            match list(kube, &ep, &format!("/api/v1/namespaces/{ns}/pods"), &query).await {
                Ok(p) => p,
                Err(e) => return PollOutput::from_error(e, previous),
            };
        let api_ms = ms(started.elapsed());
        let views: Vec<PodView> = pods.iter().map(read_pod).collect();
        let restarts_new = restarts_since(&views, previous.as_ref());
        let state = Some(json!({
            "restarts": views.iter().map(|v| (v.key.clone(), json!(v.restarts))).collect::<serde_json::Map<_, _>>()
        }));

        // The metrics API is optional: absent, refused or broken, it leaves CPU and memory unknown
        // and says why, and never fails the poll.
        let (cpu, mem, metrics_note) = if views.is_empty() {
            (None, None, None)
        } else {
            let path = format!("/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods?{query}");
            let got: Result<Option<MetricsList>, ProtoError> =
                get_json_if_served(kube, &ep, &path).await;
            match got {
                Ok(Some(m)) => {
                    let (cpu, mem, seen) = usage(&m.items, &views);
                    let note = match seen {
                        0 => Some(
                            "CPU and memory unknown: the metrics API has no figures for these pods \
                             (a container must have run for a while to be measured)"
                                .to_owned(),
                        ),
                        n if n < views.len() => Some(format!(
                            "CPU and memory are of the {n} of {} pods the metrics API reports",
                            views.len()
                        )),
                        _ => None,
                    };
                    (cpu, mem, note)
                }
                Ok(None) => (
                    None,
                    None,
                    Some("CPU and memory unknown: the cluster has no metrics API".to_owned()),
                ),
                Err(e) => (
                    None,
                    None,
                    Some(format!("CPU and memory unknown: {}", e.message)),
                ),
            }
        };

        let live: Vec<&PodView> = views.iter().filter(|v| !v.done()).collect();
        let ready = live.iter().filter(|v| v.ready).count();
        let not_ready: Vec<&PodView> = live.iter().copied().filter(|v| !v.ready).collect();
        let phase_count = |phase: &str| views.iter().filter(|v| v.phase == phase).count() as f64;
        let problem = views
            .iter()
            .map(|v| v.problem)
            .max()
            .unwrap_or(Problem::None);
        let last = last_termination(&pods);
        let restarts: u64 = views.iter().map(|v| v.restarts).sum();
        let channels = vec![
            ChannelValue::new("pods", views.len() as f64),
            ChannelValue::new("pods_ready", ready as f64),
            ChannelValue::new("pods_not_ready", not_ready.len() as f64),
            ChannelValue::new("pods_running", phase_count("Running")),
            ChannelValue::new("pods_pending", phase_count("Pending")),
            ChannelValue::new("pods_failed", phase_count("Failed")),
            ChannelValue::new(
                "containers_ready",
                live.iter().map(|v| v.containers_ready).sum::<usize>() as f64,
            ),
            ChannelValue::new(
                "containers_total",
                live.iter().map(|v| v.containers_total).sum::<usize>() as f64,
            ),
            ChannelValue::new("restarts", restarts as f64),
            opt("restarts_new", restarts_new.map(|n| n as f64)),
            ChannelValue::new("problem", f64::from(problem as u8)),
            ChannelValue::new(
                "last_termination",
                f64::from(last.as_ref().map_or(Termination::None, |l| l.kind) as u8),
            ),
            opt("cpu_pct", cpu.map(|c| c * 100.0)),
            opt("memory_bytes", mem),
            ChannelValue::new("api_ms", api_ms),
        ];

        let mut parts = Vec::new();
        let mut verdict = None;
        let min = p.min_pods as usize;
        if views.is_empty() {
            parts.push(if min == 0 {
                format!(
                    "no pod in {} matches {selector}, which is allowed (min_pods is 0)",
                    p.namespace
                )
            } else {
                verdict = Some(Health::Down);
                format!("no pod in {} matches {selector}", p.namespace)
            });
        } else {
            let mut head = format!(
                "{} {} {selector} in {}",
                count(views.len(), "pod", "pods"),
                if views.len() == 1 { "matches" } else { "match" },
                p.namespace
            );
            if views.len() < min {
                verdict = Some(Health::Down);
                head.push_str(&format!(", fewer than the {min} expected"));
            }
            if !live.is_empty() {
                head.push_str(&format!(": {ready} of {} ready", live.len()));
                // Nothing serves: Down. Some pods serve while others crash or cannot start:
                // a warning, as the replicas still carry the load.
                if ready == 0 {
                    verdict = Some(Health::Down);
                } else if problem >= Problem::Evicted && verdict.is_none() {
                    verdict = Some(Health::Warning);
                }
            } else {
                head.push_str(": every one has finished");
            }
            parts.push(head);
            if !not_ready.is_empty() {
                let mut shown: Vec<&PodView> = not_ready.clone();
                // The worst first, then by name, so the message is the same from poll to poll.
                shown.sort_by(|a, b| b.problem.cmp(&a.problem).then(a.name.cmp(&b.name)));
                let mut said = Vec::new();
                let mut text = shown
                    .iter()
                    .take(SHOWN)
                    .map(|v| describe(v, &mut said))
                    .collect::<Vec<_>>()
                    .join("; ");
                if shown.len() > SHOWN {
                    text.push_str(&format!(" and {} more", shown.len() - SHOWN));
                }
                parts.push(format!("not ready: {text}"));
            }
            let failed: Vec<String> = views
                .iter()
                .filter(|v| v.phase == "Failed")
                .map(|v| v.name.clone())
                .collect();
            if !failed.is_empty() && not_ready.len() < failed.len() {
                parts.push(format!("failed: {}", names(failed, SHOWN)));
            }
            parts.push(match restarts_new {
                Some(0) => format!("no restarts since the last poll ({restarts} in all)"),
                Some(n) => format!(
                    "{} since the last poll ({restarts} in all)",
                    count(n as usize, "restart", "restarts")
                ),
                None => format!(
                    "{} in all, counted from the next poll on",
                    count(restarts as usize, "restart", "restarts")
                ),
            });
            if let Some(l) = &last {
                let mut t = format!("last termination: {}/{} {}", l.pod, l.container, l.reason);
                if l.kind == Termination::OutOfMemory {
                    t.push_str(" (out of memory)");
                }
                if let Some(code) = l.exit_code {
                    t.push_str(&format!(", exit code {code}"));
                }
                if let Some(at) = l.finished {
                    t.push_str(&format!(
                        ", {} ago",
                        human_secs(secs_since(ctx.now, at) as i64)
                    ));
                }
                parts.push(t);
            }
            match (cpu, mem) {
                (Some(c), Some(m)) => parts.push(format!(
                    "CPU {:.0}m, memory {}",
                    (c * 1000.0).ceil(),
                    bytes_text(m)
                )),
                (Some(c), None) => parts.push(format!("CPU {:.0}m", (c * 1000.0).ceil())),
                (None, Some(m)) => parts.push(format!("memory {}", bytes_text(m))),
                (None, None) => {}
            }
        }
        if let Some(n) = metrics_note {
            parts.push(n);
        }
        PollOutput::ok(channels, verdict, Some(parts.join("; ")), state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The restart counts a poll kept, by pod.
    fn keys(state: &Value) -> std::collections::BTreeMap<String, u64> {
        state["restarts"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn pod(v: Value) -> Pod {
        serde_json::from_value(v).expect("pod")
    }

    #[test]
    fn the_worst_waiting_reason_wins() {
        let p = pod(json!({
            "metadata": {"name": "a", "uid": "u1"},
            "spec": {"containers": [{"name": "x"}, {"name": "y"}]},
            "status": {"phase": "Running", "containerStatuses": [
                {"name": "x", "ready": true, "restartCount": 1, "state": {"running": {}}},
                {"name": "y", "ready": false, "restartCount": 4,
                 "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off"}}}
            ]}
        }));
        let v = read_pod(&p);
        assert_eq!(v.problem, Problem::CrashLoop);
        assert_eq!(v.reason.as_deref(), Some("CrashLoopBackOff"));
        // A crash loop's message says nothing the reason does not.
        assert_eq!(v.detail, None);
        assert_eq!((v.containers_ready, v.containers_total), (1, 2));
        assert_eq!(v.restarts, 5);
        assert!(!v.ready);
    }

    #[test]
    fn an_unschedulable_pod_has_no_containers_yet() {
        let p = pod(json!({
            "metadata": {"name": "p"},
            "spec": {"containers": [{"name": "x"}]},
            "status": {"phase": "Pending", "conditions": [
                {"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                 "message": "0/3 nodes are available: 3 Insufficient memory."}
            ]}
        }));
        let v = read_pod(&p);
        assert_eq!(v.problem, Problem::Unschedulable);
        assert_eq!(v.key, "p");
        assert_eq!((v.containers_ready, v.containers_total), (0, 1));
        assert_eq!(
            describe(&v, &mut Vec::new()),
            "p (Pending, 0 of 1 container ready, Unschedulable, 0/3 nodes are available: 3 Insufficient memory.)"
        );
    }

    #[test]
    fn the_latest_termination_is_the_last() {
        let pods = vec![
            pod(
                json!({"metadata": {"name": "a"}, "status": {"containerStatuses": [
                {"name": "c", "lastState": {"terminated": {"reason": "OOMKilled", "exitCode": 137,
                 "finishedAt": "2026-12-07T09:00:00Z"}}}]}}),
            ),
            pod(
                json!({"metadata": {"name": "b"}, "status": {"containerStatuses": [
                {"name": "c", "lastState": {"terminated": {"exitCode": 2,
                 "finishedAt": "2026-12-07T09:05:00Z"}}}]}}),
            ),
        ];
        let l = last_termination(&pods).expect("one");
        assert_eq!((l.pod.as_str(), l.kind), ("b", Termination::Error));
        assert_eq!(l.reason, "exited");
        assert_eq!(
            last_termination(&pods[..1]).map(|l| l.kind),
            Some(Termination::OutOfMemory)
        );
        assert_eq!(last_termination(&[]), None);
    }

    #[test]
    fn restarts_are_counted_per_pod_between_polls() {
        let view = |key: &str, restarts: u64| PodView {
            name: key.into(),
            key: key.into(),
            phase: "Running".into(),
            ready: true,
            containers_ready: 1,
            containers_total: 1,
            restarts,
            problem: Problem::None,
            reason: None,
            detail: None,
        };
        let before = json!({"restarts": {"a": 3, "b": 7}});
        assert_eq!(keys(&before).len(), 2);
        assert_eq!(restarts_since(&[view("a", 5)], None), None);
        assert_eq!(restarts_since(&[view("a", 5)], Some(&json!({}))), None);
        // a restarted twice; b was replaced by c, whose own count is not added.
        assert_eq!(
            restarts_since(&[view("a", 5), view("c", 9)], Some(&before)),
            Some(2)
        );
        // A count that went down adds nothing.
        assert_eq!(restarts_since(&[view("b", 1)], Some(&before)), Some(0));
    }
}
