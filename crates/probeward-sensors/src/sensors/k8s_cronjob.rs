//! `k8s_cronjob`: one CronJob. How long ago it last succeeded, whether its last run failed, when
//! it was last scheduled, whether it is suspended, and what it is running now.
//!
//! The cron job's status keeps only the times of the last schedule and the last success; whether
//! a run failed is in the Jobs it owns, which the cluster keeps as long as the cron job's history
//! limits say (`successfulJobsHistoryLimit`, `failedJobsHistoryLimit`, three and one by default).
//!
//! The tests replay scrubbed answers of a k3s cluster (`fixtures/kubernetes`).

use super::k8s_common::{count, default_port, default_true, endpoint, names, validate_connection};
use super::k8s_read::{get_object, opt, secs_since, time};
use super::receiver_common::human_secs;
use crate::proto::kube::types::{CronJob, Job, condition};
use crate::proto::kube::{self, list};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Instant;

/// Parameters of the `k8s_cronjob` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct K8sCronJobParams {
    /// The namespace of the cron job.
    pub namespace: String,
    /// The cron job's name, as `kubectl get cronjobs` lists it.
    pub cronjob: String,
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

pub struct K8sCronJob;

impl KindSpec for K8sCronJob {
    const KIND: &'static str = "k8s_cronjob";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Kubernetes;
    type Params = K8sCronJobParams;

    fn validate(p: &K8sCronJobParams) -> Result<(), ParamError> {
        validate_connection(p.port, &p.tls_fingerprint, Some(&p.namespace))?;
        // A cron job's name becomes part of its jobs' names, so it is a DNS label like a
        // namespace's.
        kube::validate_namespace(&p.cronjob).map_err(|_| {
            ParamError::field(
                "cronjob",
                "must be a cron job's name: lower-case letters, digits and `-`, starting and \
                 ending with a letter or digit, at most 63 characters",
            )
        })
    }
    fn identity(p: &K8sCronJobParams) -> String {
        format!("k8s_cronjob:{}/{}", p.namespace, p.cronjob)
    }
    fn build(p: K8sCronJobParams) -> Box<dyn Sensor> {
        Box::new(CronJobSensor(p))
    }
}

struct CronJobSensor(K8sCronJobParams);

/// The `last_run` channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LastRun {
    Missing = 0,
    Succeeded = 1,
    Failed = 2,
    /// Its first run is under way.
    Running = 3,
    /// Never run, as far as the cluster still knows.
    NotYet = 4,
}

/// A finished job of the cron job.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Run {
    pub job: String,
    pub succeeded: bool,
    pub started: Option<Timestamp>,
    pub finished: Option<Timestamp>,
    /// Why it failed: the reason and message of its `Failed` condition.
    pub why: Option<String>,
}

/// What the cron job and its jobs say, boiled down.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct History {
    pub last_run: LastRun,
    pub last_success: Option<Timestamp>,
    /// The newest finished run, failed or not.
    pub latest: Option<Run>,
    /// The newest failed run.
    pub failure: Option<Run>,
    pub active: Vec<String>,
}

fn owned_by(job: &Job, cron: &CronJob) -> bool {
    job.metadata.owner_references.iter().any(|o| {
        o.kind == "CronJob"
            && o.name == cron.metadata.name
            // A cron job deleted and made again under the same name owns none of the old jobs.
            && (cron.metadata.uid.is_empty() || o.uid == cron.metadata.uid)
    })
}

fn run_of(job: &Job) -> Option<Run> {
    let c = &job.status.conditions;
    let complete = condition(c, "Complete").filter(|c| c.is_true());
    let failed = condition(c, "Failed").filter(|c| c.is_true());
    let started = time(job.status.start_time.as_deref());
    if let Some(done) = complete {
        return Some(Run {
            job: job.metadata.name.clone(),
            succeeded: true,
            started,
            finished: time(job.status.completion_time.as_deref())
                .or(time(done.last_transition_time.as_deref())),
            why: None,
        });
    }
    let f = failed?;
    let why = match (f.reason.as_deref(), f.message.as_deref()) {
        (Some(r), Some(m)) => Some(format!("{r}: {m}")),
        (Some(r), None) => Some(r.to_owned()),
        (None, Some(m)) => Some(m.to_owned()),
        (None, None) => None,
    }
    .map(|t| {
        t.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect::<String>()
    });
    Some(Run {
        job: job.metadata.name.clone(),
        succeeded: false,
        started,
        finished: time(f.last_transition_time.as_deref()),
        why,
    })
}

pub(crate) fn history(cron: &CronJob, jobs: &[Job]) -> History {
    let mut runs: Vec<Run> = Vec::new();
    let mut active: Vec<String> = cron.status.active.iter().map(|a| a.name.clone()).collect();
    for j in jobs.iter().filter(|j| owned_by(j, cron)) {
        match run_of(j) {
            Some(r) => runs.push(r),
            None => {
                if !active.contains(&j.metadata.name) {
                    active.push(j.metadata.name.clone());
                }
            }
        }
    }
    active.sort();
    // Newest last; runs without a time sort first, as the oldest.
    runs.sort_by(|a, b| (a.finished, a.started, &a.job).cmp(&(b.finished, b.started, &b.job)));
    let failure = runs.iter().rev().find(|r| !r.succeeded).cloned();
    // The cron job keeps the time of its last success even when its history keeps no job.
    let last_success = runs
        .iter()
        .filter(|r| r.succeeded)
        .filter_map(|r| r.finished)
        .chain(time(cron.status.last_successful_time.as_deref()))
        .max();
    let last_run = match (&failure, last_success) {
        (Some(f), Some(s)) if f.finished.is_some_and(|t| t > s) => LastRun::Failed,
        (Some(_), None) => LastRun::Failed,
        (_, Some(_)) => LastRun::Succeeded,
        (None, None) if !active.is_empty() => LastRun::Running,
        (None, None) => LastRun::NotYet,
    };
    History {
        last_run,
        last_success,
        latest: runs.last().cloned(),
        failure,
        active,
    }
}

fn ago(now: Timestamp, t: Timestamp) -> String {
    format!("{} ago", human_secs(secs_since(now, t) as i64))
}

#[async_trait]
impl Sensor for CronJobSensor {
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
            "/apis/batch/v1/namespaces/{ns}/cronjobs/{}",
            kube::encode(&p.cronjob)
        );
        let cron: Option<CronJob> = match get_object(kube, &ep, &path).await {
            Ok(c) => c,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let api_ms = ms(started.elapsed());
        let Some(cron) = cron else {
            let channels = vec![
                ChannelValue::new("last_run", LastRun::Missing as u8 as f64),
                ChannelValue::unknown("since_success_s"),
                ChannelValue::unknown("since_schedule_s"),
                ChannelValue::unknown("suspended"),
                ChannelValue::unknown("active"),
                ChannelValue::unknown("last_duration_s"),
                ChannelValue::new("api_ms", api_ms),
            ];
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "there is no cron job {} in namespace {}",
                    p.cronjob, p.namespace
                )),
                previous,
            );
        };
        let jobs: Vec<Job> = match list(
            kube,
            &ep,
            &format!("/apis/batch/v1/namespaces/{ns}/jobs"),
            "",
        )
        .await
        {
            Ok(j) => j,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let h = history(&cron, &jobs);
        let now = ctx.now;
        let suspended = cron.spec.suspend.unwrap_or(false);
        let created = time(cron.metadata.creation_timestamp.as_deref());
        let scheduled = time(cron.status.last_schedule_time.as_deref());
        // A cron job that has never succeeded counts from when it was made, so that one which
        // never works crosses the same limit as one that stopped working.
        let since_success = h.last_success.or(created).map(|t| secs_since(now, t));
        let duration = h
            .latest
            .as_ref()
            .and_then(|r| match (r.started, r.finished) {
                (Some(s), Some(f)) => Some(secs_since(f, s)),
                _ => None,
            });
        let channels = vec![
            ChannelValue::new("last_run", h.last_run as u8 as f64),
            opt("since_success_s", since_success),
            opt("since_schedule_s", scheduled.map(|t| secs_since(now, t))),
            ChannelValue::new("suspended", f64::from(u8::from(suspended))),
            ChannelValue::new("active", h.active.len() as f64),
            opt("last_duration_s", duration),
            ChannelValue::new("api_ms", api_ms),
        ];

        let schedule = if cron.spec.schedule.is_empty() {
            String::new()
        } else {
            match &cron.spec.time_zone {
                Some(z) => format!(" ({} {z})", cron.spec.schedule),
                None => format!(" ({})", cron.spec.schedule),
            }
        };
        let mut parts = Vec::new();
        let mut head = format!("{}{schedule}", p.cronjob);
        if suspended {
            head.push_str(" is suspended");
        }
        parts.push(head);
        match h.last_run {
            LastRun::Failed => {
                let mut t = "last run failed".to_owned();
                if let Some(f) = &h.failure {
                    t.push_str(&format!(": {}", f.job));
                    if let Some(w) = &f.why {
                        t.push_str(&format!(", {w}"));
                    }
                    if let Some(at) = f.finished {
                        t.push_str(&format!(", {}", ago(now, at)));
                    }
                }
                parts.push(t);
            }
            LastRun::Succeeded => {
                let mut t = "last run succeeded".to_owned();
                if let Some(at) = h.last_success {
                    t.push_str(&format!(" {}", ago(now, at)));
                }
                if let Some(r) = h.latest.as_ref().filter(|r| r.succeeded) {
                    t.push_str(&format!(" ({}", r.job));
                    if let Some(d) = duration {
                        t.push_str(&format!(", took {}", human_secs(d as i64)));
                    }
                    t.push(')');
                }
                parts.push(t);
            }
            LastRun::Running => parts.push("its first run is under way".to_owned()),
            LastRun::NotYet | LastRun::Missing => parts.push("it has not run yet".to_owned()),
        }
        match (h.last_success, h.last_run) {
            (Some(at), LastRun::Failed) => parts.push(format!("last success {}", ago(now, at))),
            (None, LastRun::Failed | LastRun::Running | LastRun::NotYet) => {
                parts.push(match created {
                    Some(c) => format!("never succeeded since it was created {}", ago(now, c)),
                    None => "never succeeded".to_owned(),
                })
            }
            _ => {}
        }
        if !h.active.is_empty() {
            parts.push(format!(
                "{} running: {}",
                count(h.active.len(), "job", "jobs"),
                names(h.active.clone(), 3)
            ));
        }
        parts.push(match scheduled {
            Some(t) => format!("last scheduled {}", ago(now, t)),
            None => "not scheduled yet".to_owned(),
        });

        let verdict = match h.last_run {
            LastRun::Failed => Some(Health::Down),
            _ if suspended => Some(Health::Warning),
            _ => None,
        };
        PollOutput::ok(channels, verdict, Some(parts.join("; ")), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cron(status: Value) -> CronJob {
        serde_json::from_value(json!({
            "metadata": {"name": "nightly", "uid": "c1", "creationTimestamp": "2026-12-01T00:00:00Z"},
            "spec": {"schedule": "0 2 * * *"},
            "status": status
        }))
        .expect("cron job")
    }

    fn job(name: &str, owner_uid: &str, cond: &str, at: &str) -> Job {
        serde_json::from_value(json!({
            "metadata": {"name": name, "ownerReferences": [
                {"kind": "CronJob", "name": "nightly", "uid": owner_uid, "controller": true}]},
            "status": {"startTime": at, "conditions": [
                {"type": cond, "status": "True", "reason": "BackoffLimitExceeded",
                 "lastTransitionTime": at}]}
        }))
        .expect("job")
    }

    #[test]
    fn a_success_after_a_failure_is_a_success() {
        let c = cron(json!({"lastSuccessfulTime": "2026-12-03T02:00:05Z"}));
        let jobs = [
            job("nightly-1", "c1", "Failed", "2026-12-02T02:00:05Z"),
            job("nightly-2", "c1", "Complete", "2026-12-03T02:00:05Z"),
        ];
        let h = history(&c, &jobs);
        assert_eq!(h.last_run, LastRun::Succeeded);
        assert_eq!(h.failure.map(|f| f.job), Some("nightly-1".into()));
        assert_eq!(h.latest.map(|f| f.job), Some("nightly-2".into()));
    }

    #[test]
    fn a_failure_after_the_last_success_is_a_failure() {
        // The history keeps no successful job, but the cron job remembers the time.
        let c = cron(json!({"lastSuccessfulTime": "2026-12-02T02:00:05Z"}));
        let h = history(
            &c,
            &[job("nightly-3", "c1", "Failed", "2026-12-03T02:00:09Z")],
        );
        assert_eq!(h.last_run, LastRun::Failed);
        assert_eq!(
            h.failure.and_then(|f| f.why),
            Some("BackoffLimitExceeded".into())
        );
    }

    #[test]
    fn jobs_of_another_owner_do_not_count() {
        let c = cron(json!({}));
        let h = history(
            &c,
            &[job("nightly-old", "c0", "Failed", "2026-12-03T02:00:09Z")],
        );
        assert_eq!(h.last_run, LastRun::NotYet);
        let running: Job = serde_json::from_value(json!({
            "metadata": {"name": "nightly-4", "ownerReferences": [
                {"kind": "CronJob", "name": "nightly", "uid": "c1"}]},
            "status": {"active": 1, "startTime": "2026-12-04T02:00:00Z"}
        }))
        .expect("job");
        let h = history(&c, &[running]);
        assert_eq!(h.last_run, LastRun::Running);
        assert_eq!(h.active, ["nightly-4"]);
    }
}
