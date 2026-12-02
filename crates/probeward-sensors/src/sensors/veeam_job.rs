//! `veeam_job`: the result and age of the last run of one job on a Veeam Backup & Replication
//! server, read through its REST API.
//!
//! One poll signs in (`POST /api/oauth2/token`), reads the job's state (`/api/v1/jobs/states`)
//! and the sessions of the job inside the look-back window (`/api/v1/sessions`), and signs out
//! again. The job state says how the last run ended; the sessions say when it ended, how long it
//! took and how many runs failed lately. A read-only role such as Veeam Backup Viewer is enough.

use super::mail_common::login_of;
use super::proxmox::{default_true, opt, validate_port};
use super::proxmox_backup::hours;
use super::web_common::{Scheme, apply_tls, percent_encode, request_for, validate_fingerprint};
use crate::error::ProtoError;
use crate::proto::web::{WebBody, WebMethod, WebRequest, WebResponse};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use chrono::{DateTime, Duration as Span, SecondsFormat, Utc};
use probeward_model::{ChannelValue, Health, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

fn default_port() -> u16 {
    9419
}
fn default_lookback() -> u32 {
    48
}
fn default_api_version() -> String {
    "1.3-rev1".to_owned()
}

/// How many sessions of the window are read. A job that ran more often than this in the window
/// has its oldest runs left out of the failure count.
const MAX_SESSIONS: u32 = 200;
const MAX_BODY: usize = 4 * 1024 * 1024;

/// Parameters of the `veeam_job` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VeeamJobParams {
    /// The name of the job, as the Veeam console shows it. Matched whole and without regard to
    /// case; a name shared by two jobs is refused.
    pub job: String,
    /// How far back failed runs are counted, in hours (1 to 720).
    #[serde(default = "default_lookback")]
    pub lookback_hours: u32,
    /// REST API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Check the API certificate. Veeam installs a self-signed one: pin it with
    /// `tls_fingerprint`, or turn this off.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The REST API version sent in the `x-api-version` header. A server refuses a version it
    /// does not know; set the newest one it supports.
    #[serde(default = "default_api_version")]
    pub api_version: String,
}

pub struct VeeamJob;

impl KindSpec for VeeamJob {
    const KIND: &'static str = "veeam_job";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Login;
    type Params = VeeamJobParams;

    fn validate(p: &VeeamJobParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if p.job.trim().is_empty()
            || p.job.chars().count() > 256
            || p.job.chars().any(char::is_control)
        {
            return Err(ParamError::field(
                "job",
                "must be the name of the job: 1 to 256 characters, no control characters",
            ));
        }
        if !(1..=720).contains(&p.lookback_hours) {
            return Err(ParamError::field(
                "lookback_hours",
                "must be between 1 and 720",
            ));
        }
        let v = &p.api_version;
        if v.is_empty()
            || v.len() > 32
            || !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(ParamError::field(
                "api_version",
                "must be a version such as 1.3-rev1 (letters, digits, `.`, `-` and `_`)",
            ));
        }
        Ok(())
    }
    fn identity(p: &VeeamJobParams) -> String {
        format!("veeam_job:{}", p.job.trim().to_lowercase())
    }
    fn build(p: VeeamJobParams) -> Box<dyn Sensor> {
        Box::new(VeeamSensor(p))
    }
}

struct VeeamSensor(VeeamJobParams);

// ------------------------------------------------------------------------------- reading

/// How a run ended, as Veeam words it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunResult {
    Success,
    Warning,
    Failed,
}

impl RunResult {
    /// `None` is Veeam's word for "no result yet", and an unknown word is treated the same:
    /// better no verdict than a wrong one.
    fn read(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "success" => Some(Self::Success),
            "warning" => Some(Self::Warning),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
    fn code(self) -> f64 {
        match self {
            Self::Success => 1.0,
            Self::Warning => 2.0,
            Self::Failed => 0.0,
        }
    }
}

/// An instant as Veeam writes it. A date in the first century is how a job that never ran is
/// sometimes reported, and is no instant at all.
fn instant(v: &Value, key: &str) -> Option<Timestamp> {
    let t = DateTime::parse_from_rfc3339(v.get(key)?.as_str()?.trim())
        .ok()?
        .with_timezone(&Utc);
    (t.timestamp() > 946_684_800).then_some(t)
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// What `/jobs/states` says about the job.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct JobState {
    pub id: String,
    pub name: String,
    /// The job's own status is `Running`. A run that is only starting shows in its session.
    pub running: bool,
    /// Whether the job is disabled. Veeam gives a disabled job the status `Stopped` like any
    /// other, so the states answer cannot say: this starts as what its `nextRunPolicy` says and
    /// is replaced by the job's own `isDisabled` when that is read.
    pub disabled: bool,
    /// The start of the last or current run, which is not its end.
    pub last_run: Option<Timestamp>,
    /// `None` while the first run is going and for a job that never ran.
    pub last_result: Option<RunResult>,
    /// How long the run that `last_result` belongs to took, as the state reports it.
    pub duration_s: Option<f64>,
}

/// `00:00:58` or `1.02:03:04` (days, hours, minutes, seconds), in seconds.
fn clock_seconds(text: &str) -> Option<f64> {
    let (days, rest) = match text.split_once('.') {
        Some((d, rest)) if rest.contains(':') => (d.parse::<f64>().ok()?, rest),
        _ => (0.0, text),
    };
    let mut parts = rest.split(':');
    let h: f64 = parts.next()?.parse().ok()?;
    let m: f64 = parts.next()?.parse().ok()?;
    let s: f64 = parts.next()?.parse().ok()?;
    parts
        .next()
        .is_none()
        .then_some(days * 86_400.0 + h * 3600.0 + m * 60.0 + s)
}

/// The names of the jobs in a states answer, for telling a person what does exist.
pub(crate) fn job_names(data: &Value) -> Vec<String> {
    data.get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|j| text(j, "name").map(str::to_owned))
        .collect()
}

/// The one job named `name` in the answer to a name filter. Veeam's filter matches the whole
/// name without regard to case, so this only guards against an answer with more in it.
/// `Ok(None)` means there is no such job.
pub(crate) fn pick_job(data: &Value, name: &str) -> Result<Option<JobState>, String> {
    let wanted = name.trim().to_lowercase();
    let exact: Vec<&Value> = data
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|j| text(j, "name").is_some_and(|n| n.to_lowercase() == wanted))
        .collect();
    match exact.as_slice() {
        [] => Ok(None),
        [j] => {
            let status = text(j, "status").unwrap_or("");
            Ok(Some(JobState {
                id: text(j, "id")
                    .ok_or_else(|| format!("the answer for job {name:?} has no id"))?
                    .to_owned(),
                name: text(j, "name").unwrap_or(name).to_owned(),
                running: status.eq_ignore_ascii_case("running"),
                disabled: text(j, "nextRunPolicy")
                    .is_some_and(|p| p.eq_ignore_ascii_case("<Disabled>")),
                last_run: instant(j, "lastRun"),
                last_result: text(j, "lastResult").and_then(RunResult::read),
                duration_s: j
                    .get("sessionProgress")
                    .and_then(|p| text(p, "duration"))
                    .and_then(clock_seconds),
            }))
        }
        many => Err(format!(
            "{} jobs are named {name:?} (case aside); the sensor cannot tell which one is meant, \
             so rename one of them",
            many.len()
        )),
    }
}

/// One run of the job.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Session {
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
    pub finished: bool,
    pub result: Option<RunResult>,
    pub canceled: bool,
    pub message: Option<String>,
}

/// Veeam's text for a run on one line, at most 200 characters.
fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

pub(crate) fn read_sessions(doc: &Value, job_id: &str) -> Vec<Session> {
    doc.get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        // The filter is the server's; a session of another job is not this job's run.
        .filter(|s| text(s, "jobId").is_none_or(|j| j.eq_ignore_ascii_case(job_id)))
        .map(|s| {
            let r = s.get("result");
            Session {
                start: instant(s, "creationTime"),
                end: instant(s, "endTime"),
                finished: text(s, "state").is_some_and(|st| st.eq_ignore_ascii_case("stopped")),
                result: r.and_then(|r| text(r, "result")).and_then(RunResult::read),
                canceled: r
                    .and_then(|r| r.get("isCanceled"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                message: r
                    .and_then(|r| text(r, "message"))
                    .map(one_line)
                    .filter(|m| !m.is_empty()),
            }
        })
        .collect()
}

/// What the sessions of the window add to the job state.
#[derive(Debug, PartialEq)]
pub(crate) struct Runs {
    /// Runs that failed, not counting the ones somebody cancelled.
    pub failed: u32,
    /// Whether a run has started and not stopped (`Starting`, `Working` and the like).
    pub in_progress: bool,
    /// The run that stopped last.
    pub last: Option<Session>,
}

pub(crate) fn read_runs(sessions: &[Session]) -> Runs {
    let finished = sessions.iter().filter(|s| s.finished);
    Runs {
        failed: finished
            .clone()
            .filter(|s| s.result == Some(RunResult::Failed) && !s.canceled)
            .count() as u32,
        in_progress: sessions.iter().any(|s| !s.finished),
        last: finished
            .filter(|s| s.end.is_some())
            .max_by_key(|s| s.end)
            .cloned(),
    }
}

// ------------------------------------------------------------------------------ talking

/// What Veeam says about a refusal or an error, on one line. It is dropped if it repeats the
/// user name or the password, which an error text must never do.
fn server_message(body: &[u8], secrets: &[&str]) -> Option<String> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    let raw = ["message", "error_description", "errorMessage", "error"]
        .iter()
        .find_map(|k| text(&doc, k))?;
    if secrets.iter().any(|s| !s.is_empty() && raw.contains(s)) {
        return None;
    }
    let one: String = raw.chars().filter(|c| !c.is_control()).take(240).collect();
    // Veeam ends its sentences with a full stop, and the text is quoted inside one of ours.
    let one = one.trim().trim_end_matches('.').to_owned();
    (!one.is_empty()).then_some(one)
}

/// The `errorCode` of an error answer. It is a word in most answers and a number in some.
fn error_code(body: &[u8]) -> Option<String> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    match doc.get("errorCode")? {
        Value::String(c) => Some(c.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// What a server answers a read with when its licence does not include the REST API reads.
fn is_license_refusal(body: &[u8]) -> bool {
    server_message(body, &[]).is_some_and(|m| m.to_lowercase().contains("license restrictions"))
}

struct Api<'a> {
    ctx: &'a PollContext,
    p: &'a VeeamJobParams,
    user: &'a str,
    password: &'a str,
    deadline: tokio::time::Instant,
    token: Option<String>,
    took: Duration,
}

impl Api<'_> {
    fn request(&self, method: WebMethod, path: &str) -> Result<WebRequest, ProtoError> {
        let left = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(100));
        let mut r = request_for(
            self.ctx,
            Scheme::Https,
            Some(self.p.port),
            path,
            left,
            MAX_BODY,
        )?;
        r.method = method;
        apply_tls(&mut r, self.p.verify_tls, &self.p.tls_fingerprint);
        r.headers = vec![
            ("x-api-version".into(), self.p.api_version.clone()),
            ("Accept".into(), "application/json".into()),
        ];
        if let Some(t) = &self.token {
            r.headers
                .push(("Authorization".into(), format!("Bearer {t}")));
        }
        Ok(r)
    }

    async fn send(&mut self, req: WebRequest) -> Result<WebResponse, ProtoError> {
        let resp = self.ctx.clients.web.request(&req).await?;
        self.took += resp.elapsed;
        if resp.truncated {
            return Err(ProtoError::protocol(
                "the Veeam answer is unexpectedly large",
            ));
        }
        Ok(resp)
    }

    fn detail(&self, resp: &WebResponse) -> String {
        server_message(&resp.body, &[self.user, self.password])
            .map_or(String::new(), |m| format!(": {m}"))
    }

    fn json(resp: &WebResponse) -> Result<Value, ProtoError> {
        serde_json::from_slice(&resp.body)
            .map_err(|e| ProtoError::protocol(format!("the Veeam answer is not JSON: {e}")))
    }

    async fn sign_in(&mut self) -> Result<(), ProtoError> {
        let mut req = self.request(WebMethod::Post, "/api/oauth2/token")?;
        req.body = Some(WebBody {
            content_type: "application/x-www-form-urlencoded".into(),
            data: format!(
                "grant_type=password&username={}&password={}",
                percent_encode(self.user),
                percent_encode(self.password)
            )
            .into_bytes(),
        });
        let resp = self.send(req).await?;
        match resp.status {
            200..=299 => {}
            401 => {
                return Err(ProtoError::auth(format!(
                    "Veeam refused the sign-in{}. Every poll with a wrong password counts towards \
                     Veeam's lockout of the account (three refused sign-ins lock it for 15 \
                     minutes), so fix the credential or pause the sensor",
                    self.detail(&resp)
                )));
            }
            400 => return Err(self.bad_request(&resp)),
            403 => {
                return Err(ProtoError::auth(format!(
                    "Veeam denied the sign-in (HTTP 403){}",
                    self.detail(&resp)
                )));
            }
            s => {
                return Err(ProtoError::protocol(format!(
                    "the Veeam server answered HTTP {s} to the sign-in{}",
                    self.detail(&resp)
                )));
            }
        }
        let doc = Self::json(&resp)?;
        let token = text(&doc, "access_token")
            .ok_or_else(|| ProtoError::protocol("the Veeam sign-in answer has no access_token"))?;
        self.token = Some(token.to_owned());
        Ok(())
    }

    async fn get(&mut self, path: &str) -> Result<Value, ProtoError> {
        let req = self.request(WebMethod::Get, path)?;
        let resp = self.send(req).await?;
        match resp.status {
            200..=299 => Self::json(&resp),
            401 => Err(ProtoError::auth(
                "Veeam refused the session it had just issued (HTTP 401)",
            )),
            403 => Err(ProtoError::auth(format!(
                "Veeam denied the request (HTTP 403){}: the account needs a role that can read \
                 jobs and sessions, such as Veeam Backup Viewer",
                self.detail(&resp)
            ))),
            400 if is_license_refusal(&resp.body) => Err(self.license_failure().await),
            400 => Err(self.bad_request(&resp)),
            s => Err(ProtoError::protocol(format!(
                "the Veeam server answered HTTP {s}{}",
                self.detail(&resp)
            ))),
        }
    }

    /// A 400: Veeam answers `NotImplemented` for an API version it does not know, and the
    /// text of anything else is passed on.
    fn bad_request(&self, resp: &WebResponse) -> ProtoError {
        if error_code(&resp.body).is_some_and(|c| c.eq_ignore_ascii_case("NotImplemented")) {
            return ProtoError::protocol(format!(
                "the Veeam server does not support the api_version {:?} this sensor sends{}; set \
                 api_version to one it supports",
                self.p.api_version,
                self.detail(resp)
            ));
        }
        ProtoError::protocol(format!(
            "the Veeam server refused the request (HTTP 400){}",
            self.detail(resp)
        ))
    }

    /// The licence does not allow the read. The edition is looked up to say which one it is;
    /// if that fails the message simply leaves it out.
    async fn license_failure(&mut self) -> ProtoError {
        let edition = match self.request(WebMethod::Get, "/api/v1/license") {
            Ok(req) => match self.send(req).await {
                Ok(r) if (200..300).contains(&r.status) => Self::json(&r).ok().and_then(|d| {
                    text(&d, "edition").map(|e| e.chars().take(40).collect::<String>())
                }),
                _ => None,
            },
            Err(_) => None,
        };
        ProtoError::protocol(format!(
            "the licence of the Veeam server does not allow reading jobs and sessions through the \
             REST API{}; the Community edition does not, a licensed or evaluation edition is needed",
            edition.map_or(String::new(), |e| format!(
                " (this server runs the {e} edition)"
            ))
        ))
    }

    /// Give the session back so the server does not keep one per poll. A failure is of no
    /// interest: the poll has its answer.
    async fn sign_out(&mut self) {
        if self.token.is_none() {
            return;
        }
        if let Ok(req) = self.request(WebMethod::Post, "/api/oauth2/logout") {
            let _ = self.send(req).await;
        }
    }
}

// ------------------------------------------------------------------------------ judging

/// `47 s`, `4 min` or `2.5 h`.
fn span(secs: f64) -> String {
    if secs < 90.0 {
        format!("{secs:.0} s")
    } else if secs < 5400.0 {
        format!("{:.0} min", secs / 60.0)
    } else {
        format!("{:.1} h", secs / 3600.0)
    }
}

/// Everything a message and the channels are made from.
pub(crate) struct Reading<'a> {
    pub job: &'a JobState,
    pub runs: &'a Runs,
    pub lookback_hours: u32,
}

/// The result of the last run: the job's own account of it, or the last session's.
fn last_result(r: &Reading) -> Option<RunResult> {
    r.job
        .last_result
        .or_else(|| r.runs.last.as_ref().and_then(|s| s.result))
}

/// When the last run ended: the end of the last stopped session. The job's `lastRun` is the
/// start of a run, and while the first run is going it is the start of that run, so it is a
/// fallback only for a job whose last run has a result and no session in the window.
fn last_end(r: &Reading) -> Option<Timestamp> {
    r.runs
        .last
        .as_ref()
        .and_then(|s| s.end)
        .or_else(|| r.job.last_result.and(r.job.last_run))
}

/// How long the last run took: its session's end minus its start, else what the job state
/// says about it (which is about the current run while one is going, so not then).
fn last_duration(r: &Reading) -> Option<f64> {
    if let Some(s) = r.runs.last.as_ref() {
        let secs = (s.end? - s.start?).num_milliseconds() as f64 / 1000.0;
        return (secs >= 0.0).then_some(secs);
    }
    let running = r.job.running || r.runs.in_progress;
    r.job.last_result.filter(|_| !running).and(r.job.duration_s)
}

pub(crate) fn judge(r: &Reading, now: Timestamp) -> (Vec<ChannelValue>, Option<Health>, String) {
    let running = r.job.running || r.runs.in_progress;
    let result = last_result(r);
    let end = last_end(r);
    let age = end.map(|e| ((now - e).num_milliseconds() as f64 / 1000.0).max(0.0));
    let duration = last_duration(r);

    let channels = vec![
        opt("last_result", result.map(RunResult::code)),
        opt("last_run_age_h", age.map(|a| a / 3600.0)),
        ChannelValue::new("failed_runs", f64::from(r.runs.failed)),
        opt("last_duration_s", duration),
        ChannelValue::new("running", f64::from(u8::from(running))),
    ];

    let name = &r.job.name;
    let lead = if r.job.disabled {
        Some(format!("{name:?} is disabled; "))
    } else if running {
        Some(format!("{name:?} is running; "))
    } else {
        None
    };
    let mut why: Option<String> = None;
    let head = match (result, age) {
        (Some(res), Some(a)) => {
            let verb = match res {
                RunResult::Success => "succeeded",
                RunResult::Warning => "finished with a warning",
                RunResult::Failed => "failed",
            };
            why = r
                .runs
                .last
                .as_ref()
                .filter(|_| res != RunResult::Success)
                .and_then(|s| s.message.clone());
            let took = duration.map_or(String::new(), |d| format!(", took {}", span(d)));
            format!("{} {verb} {} ago{took}", subject(&lead, name), hours(a))
        }
        (None, Some(a)) => format!(
            "{} was {} ago, with no result recorded",
            subject(&lead, name),
            hours(a)
        ),
        _ if lead.is_some() => "no run has finished yet".to_owned(),
        _ => format!("{name:?} has never run"),
    };
    let tail = match r.runs.failed {
        0 => format!("no failed run in {} h", r.lookback_hours),
        n => format!("{n} failed run(s) in {} h", r.lookback_hours),
    };
    let lead = lead.unwrap_or_default();
    let message = match why {
        Some(why) => format!("{lead}{head}: {why} ({tail})"),
        None => format!("{lead}{head}; {tail}"),
    };

    // A disabled job runs nothing: that is worth a warning, and the age limits take over if it
    // stays that way. A job with no run at all may simply be new.
    let verdict = (r.job.disabled || (result.is_none() && end.is_none() && !running))
        .then_some(Health::Warning);
    (channels, verdict, message)
}

fn subject(lead: &Option<String>, name: &str) -> String {
    if lead.is_some() {
        "last run".to_owned()
    } else {
        format!("last run of {name:?}")
    }
}

#[async_trait]
impl Sensor for VeeamSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let login = match login_of(ctx, &previous) {
            Ok(l) if l.is_sendable() => l,
            Ok(_) => {
                return PollOutput::failed(
                    probeward_model::FailureKind::Config,
                    "the login credential is empty or contains control characters",
                    previous,
                );
            }
            Err(out) => return out,
        };
        let mut s = Api {
            ctx,
            p,
            user: &login.username,
            password: &login.password,
            deadline: tokio::time::Instant::now() + step_timeout(ctx),
            token: None,
            took: Duration::ZERO,
        };
        let read = read_job(&mut s, ctx.now).await;
        s.sign_out().await;
        let (job, runs) = match read {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let (mut channels, verdict, message) = judge(
            &Reading {
                job: &job,
                runs: &runs,
                lookback_hours: p.lookback_hours,
            },
            ctx.now,
        );
        channels.push(ChannelValue::new("api_ms", ms(s.took)));
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

async fn read_job(s: &mut Api<'_>, now: Timestamp) -> Result<(JobState, Runs), ProtoError> {
    s.sign_in().await?;
    let states = s
        .get(&format!(
            "/api/v1/jobs/states?nameFilter={}&limit=200",
            percent_encode(s.p.job.trim())
        ))
        .await?;
    let Some(mut job) = pick_job(&states, &s.p.job).map_err(ProtoError::protocol)? else {
        // The filter matches the whole name, so a near miss finds nothing. One more read says
        // what the server does have.
        let names = match s.get("/api/v1/jobs/states?limit=200").await {
            Ok(all) => job_names(&all),
            Err(_) => Vec::new(),
        };
        let name = &s.p.job;
        return Err(ProtoError::protocol(if names.is_empty() {
            format!("the Veeam server has no job named {name:?} (or the account cannot see it)")
        } else {
            let shown: Vec<String> = names.iter().take(10).map(|n| format!("{n:?}")).collect();
            format!(
                "the Veeam server has no job named {name:?}; the jobs it lists are: {}",
                shown.join(", ")
            )
        }));
    };
    // The states say nothing certain about a disabled job, so the job itself is asked. If that
    // read fails the hint in the states stays.
    if let Ok(detail) = s
        .get(&format!("/api/v1/jobs/{}", percent_encode(&job.id)))
        .await
        && let Some(disabled) = detail.get("isDisabled").and_then(Value::as_bool)
    {
        job.disabled = disabled;
    }
    let since = now - Span::hours(i64::from(s.p.lookback_hours));
    let sessions = s
        .get(&format!(
            "/api/v1/sessions?jobIdFilter={}&createdAfterFilter={}&orderColumn=CreationTime&orderAsc=false&limit={MAX_SESSIONS}",
            percent_encode(&job.id),
            percent_encode(&since.to_rfc3339_opts(SecondsFormat::Secs, true)),
        ))
        .await?;
    let runs = read_runs(&read_sessions(&sessions, &job.id));
    Ok((job, runs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn results_are_read_whatever_their_case() {
        assert_eq!(RunResult::read("Success"), Some(RunResult::Success));
        assert_eq!(RunResult::read(" warning "), Some(RunResult::Warning));
        assert_eq!(RunResult::read("FAILED"), Some(RunResult::Failed));
        assert_eq!(RunResult::read("None"), None);
        assert_eq!(RunResult::read("Something new"), None);
    }

    #[test]
    fn a_job_that_never_ran_has_no_instant() {
        let j = json!({"lastRun": "0001-01-01T00:00:00Z", "other": "2026-12-02T10:00:00+01:00"});
        assert_eq!(instant(&j, "lastRun"), None);
        assert_eq!(
            instant(&j, "other").map(|t| t.timestamp()),
            Some(1_796_202_000)
        );
        assert_eq!(instant(&j, "absent"), None);
    }

    #[test]
    fn times_with_six_fraction_digits_and_an_offset_are_read() {
        // As a real server writes them.
        let j = json!({"lastRun": "2026-12-02T13:04:38.510495+01:00"});
        let t = instant(&j, "lastRun").expect("parsed");
        assert_eq!(t.timestamp(), 1_796_213_078);
        assert_eq!(t.timestamp_subsec_micros(), 510_495);
    }

    #[test]
    fn the_job_states_clock_is_read_with_and_without_days() {
        assert_eq!(clock_seconds("00:00:58"), Some(58.0));
        assert_eq!(clock_seconds("01:02:03"), Some(3723.0));
        assert_eq!(clock_seconds("1.02:03:04"), Some(93_784.0));
        assert_eq!(clock_seconds("58"), None);
        assert_eq!(clock_seconds("a:b:c"), None);
    }

    #[test]
    fn error_texts_that_repeat_the_login_are_dropped() {
        let body = br#"{"message":"user alice has no access"}"#;
        assert_eq!(server_message(body, &["alice", "pw"]), None);
        assert_eq!(
            server_message(body, &["bob"]).as_deref(),
            Some("user alice has no access")
        );
        assert_eq!(server_message(b"not json", &[]), None);
    }

    #[test]
    fn an_error_code_may_be_a_word_or_a_number() {
        assert_eq!(
            error_code(br#"{"errorCode":"AccessDenied"}"#).as_deref(),
            Some("AccessDenied")
        );
        assert_eq!(error_code(br#"{"errorCode":1}"#).as_deref(), Some("1"));
        assert_eq!(error_code(br#"{"message":"x"}"#), None);
        assert_eq!(error_code(b"nope"), None);
    }

    #[test]
    fn durations_are_written_in_the_unit_that_fits() {
        assert_eq!(span(47.0), "47 s");
        assert_eq!(span(240.0), "4 min");
        assert_eq!(span(9000.0), "2.5 h");
    }
}
