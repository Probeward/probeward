//! `proxmox_backup`: how old the newest successful backup of a guest, or of every guest of a
//! node, is, how big it was, and whether backup jobs failed lately.
//!
//! Everything comes from the node's backup task history: `/nodes/{node}/tasks?typefilter=
//! vzdump` and the log of each task. That is what a `PVEAuditor` token can read. It cannot read
//! the backup volumes themselves: a storage's content listing hides every backup from a user
//! who lacks `VM.Backup` on the guest or `Datastore.Allocate` on the storage, which would
//! make a read-only monitoring token a backup operator. So the sensor reports the newest
//! backup *task* that finished successfully for the guest, which is not proof that the archive
//! is still there (a retention job or a person may have removed it).

use super::proxmox::{
    Tls, api, default_port, default_true, num, opt, validate_name, validate_port,
};
use super::web_common::validate_fingerprint;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn default_lookback() -> u32 {
    48
}
fn default_history() -> u32 {
    14
}

const MAX_EXCLUDED: usize = 200;
/// At most this many task logs are read in one poll.
const MAX_LOGS: usize = 40;

/// Parameters of the `proxmox_backup` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxBackupParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The node whose guests and backup tasks are read.
    pub node: String,
    /// One guest, by its id. Without it every guest on the node is checked, except templates
    /// and the ones in `exclude_vmids`.
    #[serde(default)]
    pub vmid: Option<u32>,
    /// Guests that are deliberately not backed up. Only for the all-guests form.
    #[serde(default)]
    pub exclude_vmids: Vec<u32>,
    /// How far back failed backup jobs are counted, in hours (1 to 720).
    #[serde(default = "default_lookback")]
    pub lookback_hours: u32,
    /// How far back the task history is searched for a guest's newest successful backup, in
    /// days (1 to 90). A guest with none in that time counts as having no backup at all.
    #[serde(default = "default_history")]
    pub history_days: u32,
    /// Check the API certificate. Proxmox installs a self-signed one: pin it with
    /// `tls_fingerprint`, or turn this off.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct ProxmoxBackup;

impl KindSpec for ProxmoxBackup {
    const KIND: &'static str = "proxmox_backup";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = ProxmoxBackupParams;

    fn validate(p: &ProxmoxBackupParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_name("node", &p.node)?;
        if let Some(v) = p.vmid
            && !(100..=999_999_999).contains(&v)
        {
            return Err(ParamError::field(
                "vmid",
                "must be between 100 and 999999999",
            ));
        }
        if p.vmid.is_some() && !p.exclude_vmids.is_empty() {
            return Err(ParamError::field(
                "exclude_vmids",
                "only applies to the all-guests form: leave `vmid` out, or leave this empty",
            ));
        }
        if p.exclude_vmids.len() > MAX_EXCLUDED {
            return Err(ParamError::field(
                "exclude_vmids",
                format!("lists at most {MAX_EXCLUDED} guests"),
            ));
        }
        if p.exclude_vmids
            .iter()
            .any(|v| !(100..=999_999_999).contains(v))
        {
            return Err(ParamError::field(
                "exclude_vmids",
                "every id must be between 100 and 999999999",
            ));
        }
        if !(1..=720).contains(&p.lookback_hours) {
            return Err(ParamError::field(
                "lookback_hours",
                "must be between 1 and 720",
            ));
        }
        if !(1..=90).contains(&p.history_days) {
            return Err(ParamError::field(
                "history_days",
                "must be between 1 and 90",
            ));
        }
        Ok(())
    }
    fn identity(p: &ProxmoxBackupParams) -> String {
        format!(
            "proxmox_backup:{}:{}",
            p.node,
            p.vmid.map_or("all".to_owned(), |v| v.to_string()),
        )
    }
    fn build(p: ProxmoxBackupParams) -> Box<dyn Sensor> {
        Box::new(BackupSensor(p))
    }
}

struct BackupSensor(ProxmoxBackupParams);

/// A finished backup task of the node's history.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Task {
    pub upid: String,
    /// The guest of a single-guest task; `None` for a job that covered several.
    pub vmid: Option<u64>,
    pub start: f64,
    pub end: Option<f64>,
    pub ok: bool,
}

/// The finished `vzdump` tasks of a task listing, newest first.
pub(crate) fn read_tasks(tasks: &Value) -> Vec<Task> {
    let mut out: Vec<Task> = tasks
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|t| t["type"] == "vzdump")
        .filter_map(|t| {
            // A task that is still running has no status yet.
            let status = t["status"].as_str()?;
            Some(Task {
                upid: t["upid"].as_str()?.to_owned(),
                vmid: t["id"].as_str().and_then(|s| s.parse().ok()),
                start: num(t, "starttime")?,
                end: num(t, "endtime"),
                ok: status == "OK" || status.starts_with("WARNINGS"),
            })
        })
        .collect();
    out.sort_by(|a, b| b.start.total_cmp(&a.start));
    out
}

/// Backup jobs in the task history: how many failed since `since`, and whether the latest
/// finished one did. `vmid` narrows to the tasks of one guest and to jobs that covered several
/// (their task has no guest id, so a failure there may be about this guest).
#[derive(Debug, PartialEq)]
pub(crate) struct Jobs {
    pub failed: u32,
    pub last_ok: Option<bool>,
}

pub(crate) fn read_jobs(tasks: &[Task], since: f64, vmid: Option<u32>) -> Jobs {
    let mut failed = 0;
    let mut last: Option<(f64, bool)> = None;
    for t in tasks.iter().filter(|t| t.start >= since) {
        if let (Some(want), Some(id)) = (vmid, t.vmid)
            && id != u64::from(want)
        {
            continue;
        }
        if !t.ok {
            failed += 1;
        }
        if last.is_none_or(|(s, _)| t.start > s) {
            last = Some((t.start, t.ok));
        }
    }
    Jobs {
        failed,
        last_ok: last.map(|(_, ok)| ok),
    }
}

/// What a task log says about each guest it backed up.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Logged {
    /// Guests that finished: the size of their archive when the log gives it.
    pub done: BTreeMap<u64, Option<f64>>,
}

/// `214MB`, `1.15GiB`, `812B`: Proxmox prints binary multiples and rounds.
pub(crate) fn parse_size(text: &str) -> Option<f64> {
    let t = text.trim();
    let at = t.find(|c: char| c.is_ascii_alphabetic())?;
    let value: f64 = t[..at].trim().parse().ok()?;
    let unit = match t[at..].to_ascii_uppercase().as_str() {
        "B" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    (value.is_finite() && value >= 0.0).then_some((value * unit).round())
}

pub(crate) fn read_log(log: &Value) -> Logged {
    let mut done = BTreeMap::new();
    let mut current: Option<u64> = None;
    let mut size: Option<f64> = None;
    for line in log.as_array().map(Vec::as_slice).unwrap_or_default() {
        let Some(t) = line["t"].as_str() else {
            continue;
        };
        let t = t.trim();
        if let Some(rest) = t.strip_prefix("INFO: Starting Backup of VM ") {
            current = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            size = None;
        } else if let Some(rest) = t.strip_prefix("INFO: archive file size:") {
            size = parse_size(rest);
        } else if let Some(rest) = t.strip_prefix("INFO: Finished Backup of VM ") {
            let vmid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            if let Some(v) = vmid.or(current) {
                done.insert(v, size);
            }
            current = None;
            size = None;
        }
    }
    Logged { done }
}

/// Percent-encode one path segment; a task id has `:` and `@` in it.
fn segment(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub(crate) fn hours(secs: f64) -> String {
    let h = secs / 3600.0;
    if h < 48.0 {
        format!("{h:.1} h")
    } else {
        format!("{:.1} days", h / 24.0)
    }
}

fn size_text(bytes: f64) -> String {
    let gib = 1024.0 * 1024.0 * 1024.0;
    if bytes >= gib {
        format!("{:.1} GiB", bytes / gib)
    } else {
        format!("{:.0} MiB", bytes / (1024.0 * 1024.0))
    }
}

/// The newest successful backup of a guest.
#[derive(Clone, Debug, PartialEq)]
struct Newest {
    at: f64,
    size: Option<f64>,
}

#[async_trait]
impl Sensor for BackupSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let tls = Tls::of(p.port, p.verify_tls, &p.tls_fingerprint);
        let mut took = Duration::ZERO;
        macro_rules! fetch {
            ($path:expr) => {
                match api(ctx, &tls, &$path).await {
                    Ok((d, t)) => {
                        took += t;
                        d
                    }
                    Err(e) => return PollOutput::from_error(e, previous),
                }
            };
        }

        // The guests to look at.
        let guests = fetch!("/cluster/resources?type=vm");
        let on_node: Vec<&Value> = guests
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter(|g| g["node"].as_str() == Some(p.node.as_str()))
            .collect();
        let wanted: Vec<(u64, String)> = match p.vmid {
            Some(v) => {
                let Some(g) = on_node
                    .iter()
                    .find(|g| num(g, "vmid") == Some(f64::from(v)))
                else {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!(
                            "no guest with id {v} on node {:?} is visible to this token (deleted, \
                             moved to another node, or the token lacks VM.Audit on it)",
                            p.node
                        ),
                        previous,
                    );
                };
                vec![(u64::from(v), g["name"].as_str().unwrap_or("").to_owned())]
            }
            None => on_node
                .iter()
                .filter(|g| num(g, "template") != Some(1.0))
                .filter_map(|g| {
                    let v = num(g, "vmid")? as u64;
                    (!p.exclude_vmids.iter().any(|e| u64::from(*e) == v))
                        .then(|| (v, g["name"].as_str().unwrap_or("").to_owned()))
                })
                .collect(),
        };

        // The backup tasks of the history window.
        let now = ctx.now.timestamp() as f64;
        let history_since = now - f64::from(p.history_days) * 86_400.0;
        let listing = fetch!(format!(
            "/nodes/{}/tasks?typefilter=vzdump&limit=500&since={}",
            p.node, history_since as u64
        ));
        // The server filters by `since`; a task outside the window is ignored here as well.
        let tasks: Vec<Task> = read_tasks(&listing)
            .into_iter()
            .filter(|t| t.start >= history_since)
            .collect();
        let jobs = read_jobs(&tasks, now - f64::from(p.lookback_hours) * 3600.0, p.vmid);

        // The newest successful backup of each wanted guest, newest task first. A job that
        // covered several guests has no guest id, so its log says which finished.
        let mut remaining: BTreeSet<u64> = wanted.iter().map(|g| g.0).collect();
        let mut newest: BTreeMap<u64, Newest> = BTreeMap::new();
        let mut from_task: BTreeMap<u64, String> = BTreeMap::new();
        let mut logs = 0usize;
        for t in &tasks {
            if remaining.is_empty() {
                break;
            }
            match t.vmid {
                Some(v) if remaining.contains(&v) && t.ok => {
                    newest.insert(
                        v,
                        Newest {
                            at: t.end.unwrap_or(t.start),
                            size: None,
                        },
                    );
                    from_task.insert(v, t.upid.clone());
                    remaining.remove(&v);
                }
                Some(_) => {}
                None if logs < MAX_LOGS => {
                    logs += 1;
                    let log = fetch!(format!(
                        "/nodes/{}/tasks/{}/log?start=0&limit=5000",
                        p.node,
                        segment(&t.upid)
                    ));
                    for (v, size) in read_log(&log).done {
                        if remaining.remove(&v) {
                            // Some guests of the job finished before the job did: the start of
                            // the job is the safe, older answer.
                            newest.insert(v, Newest { at: t.start, size });
                        }
                    }
                }
                None => {}
            }
        }
        // The size of a single-guest backup is only in its log.
        for (v, upid) in &from_task {
            if logs >= MAX_LOGS {
                break;
            }
            logs += 1;
            let log = fetch!(format!(
                "/nodes/{}/tasks/{}/log?start=0&limit=5000",
                p.node,
                segment(upid)
            ));
            if let Some(size) = read_log(&log).done.get(v).copied().flatten()
                && let Some(n) = newest.get_mut(v)
            {
                n.size = Some(size);
            }
        }

        // Judge the guests.
        let without: Vec<&(u64, String)> = wanted
            .iter()
            .filter(|g| !newest.contains_key(&g.0))
            .collect();
        let mut stalest: Option<(&(u64, String), &Newest)> = None;
        let mut latest: Option<&Newest> = None;
        for g in &wanted {
            if let Some(n) = newest.get(&g.0) {
                if stalest.is_none_or(|(_, s)| n.at < s.at) {
                    stalest = Some((g, n));
                }
                if latest.is_none_or(|l| n.at > l.at) {
                    latest = Some(n);
                }
            }
        }
        let age_h = stalest.map(|(_, n)| ((now - n.at) / 3600.0).max(0.0));
        let channels = vec![
            opt("newest_age_h", age_h),
            ChannelValue::new("failed_jobs", f64::from(jobs.failed)),
            opt(
                "last_job_ok",
                jobs.last_ok.map(|ok| f64::from(u8::from(ok))),
            ),
            opt("last_size_bytes", latest.and_then(|n| n.size)),
            ChannelValue::new("guests_checked", wanted.len() as f64),
            ChannelValue::new("guests_without_backup", without.len() as f64),
            ChannelValue::new("api_ms", ms(took)),
        ];

        let name_of = |g: &(u64, String)| {
            if g.1.is_empty() {
                g.0.to_string()
            } else {
                format!("{} ({})", g.1, g.0)
            }
        };
        let job_text = match (jobs.failed, jobs.last_ok) {
            (0, Some(_)) => format!("no failed job in {} h", p.lookback_hours),
            (0, None) => format!("no backup job ran in {} h", p.lookback_hours),
            (n, _) => format!("{n} failed job(s) in {} h", p.lookback_hours),
        };
        let (verdict, message) = if wanted.is_empty() {
            (
                None,
                format!(
                    "no guest to check on node {} (every guest is a template or excluded); {job_text}",
                    p.node
                ),
            )
        } else if !without.is_empty() {
            let list: Vec<String> = without.iter().take(5).map(|g| name_of(g)).collect();
            let more = if without.len() > 5 {
                format!(" and {} more", without.len() - 5)
            } else {
                String::new()
            };
            (
                Some(Health::Down),
                format!(
                    "no successful backup in the last {} days of {}{more}; {job_text}",
                    p.history_days,
                    list.join(", ")
                ),
            )
        } else if let Some((g, n)) = stalest {
            let size = latest.and_then(|l| l.size).map_or(String::new(), |s| {
                format!(", last backup about {}", size_text(s))
            });
            (
                None,
                if wanted.len() == 1 {
                    format!(
                        "newest backup of {} finished {} ago{size}; {job_text}",
                        name_of(g),
                        hours(now - n.at)
                    )
                } else {
                    format!(
                        "{} guests backed up, the stalest is {} at {} ago{size}; {job_text}",
                        wanted.len(),
                        name_of(g),
                        hours(now - n.at)
                    )
                },
            )
        } else {
            (None, job_text)
        };
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sizes_in_proxmox_spelling() {
        assert_eq!(parse_size(" 214MB"), Some(214.0 * 1024.0 * 1024.0));
        assert_eq!(parse_size("1.5GiB"), Some(1.5 * 1024.0 * 1024.0 * 1024.0));
        assert_eq!(parse_size("812B"), Some(812.0));
        assert_eq!(parse_size("many"), None);
        assert_eq!(parse_size("12 parsecs"), None);
    }

    #[test]
    fn a_multi_guest_log_names_the_guests_that_finished() {
        let log = json!([
            {"n": 1, "t": "INFO: starting new backup job: vzdump 100 101"},
            {"n": 2, "t": "INFO: Starting Backup of VM 100 (lxc)"},
            {"n": 3, "t": "INFO: archive file size: 1.2GB"},
            {"n": 4, "t": "INFO: Finished Backup of VM 100 (00:00:09)"},
            {"n": 5, "t": "INFO: Starting Backup of VM 101 (qemu)"},
            {"n": 6, "t": "ERROR: Backup of VM 101 failed - boom"},
            {"n": 7, "t": "INFO: Starting Backup of VM 102 (qemu)"},
            {"n": 8, "t": "INFO: Finished Backup of VM 102 (00:01:00)"}
        ]);
        let l = read_log(&log);
        assert_eq!(l.done.len(), 2);
        assert_eq!(
            l.done[&100],
            Some((1.2f64 * 1024.0 * 1024.0 * 1024.0).round())
        );
        assert_eq!(l.done[&102], None);
    }

    #[test]
    fn jobs_are_counted_in_the_window_and_by_guest() {
        let t = |id: Option<u64>, start: f64, ok: bool| Task {
            upid: String::new(),
            vmid: id,
            start,
            end: Some(start + 1.0),
            ok,
        };
        let tasks = vec![
            t(None, 400.0, true),
            t(Some(105), 300.0, false),
            t(None, 200.0, false),
            t(None, 100.0, true),
            t(None, 5.0, false),
        ];
        assert_eq!(
            read_jobs(&tasks, 50.0, None),
            Jobs {
                failed: 2,
                last_ok: Some(true)
            }
        );
        assert_eq!(
            read_jobs(&tasks, 50.0, Some(100)),
            Jobs {
                failed: 1,
                last_ok: Some(true)
            }
        );
        assert_eq!(
            read_jobs(&[], 0.0, None),
            Jobs {
                failed: 0,
                last_ok: None
            }
        );
    }

    #[test]
    fn running_tasks_are_left_out_of_the_listing() {
        let l = json!([
            {"type": "vzdump", "upid": "a", "id": "100", "starttime": 10, "status": "OK", "endtime": 20},
            {"type": "vzdump", "upid": "b", "id": "", "starttime": 30},
            {"type": "qmstart", "upid": "c", "id": "100", "starttime": 40, "status": "OK"},
            {"type": "vzdump", "upid": "d", "id": "", "starttime": 50, "status": "job errors"}
        ]);
        let t = read_tasks(&l);
        assert_eq!(
            t.iter().map(|t| t.upid.as_str()).collect::<Vec<_>>(),
            ["d", "a"]
        );
        assert!(!t[0].ok && t[1].ok);
        assert_eq!(
            segment("UPID:pve:1:2:3:vzdump::u@pam:"),
            "UPID%3Apve%3A1%3A2%3A3%3Avzdump%3A%3Au%40pam%3A"
        );
    }
}
