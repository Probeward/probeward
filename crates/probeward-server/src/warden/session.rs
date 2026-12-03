//! One maintenance session, from the claimed brief to the finish.
//!
//! The credentials of a step are asked for once, with a key made for that request, and live only
//! in the broker. Whatever ends the session (the harness exits, the deadline comes, the core
//! says stop, the Warden shuts down, or the task panics), the broker's credentials are dropped,
//! the harness's process group is killed and the broker's endpoint is closed. After a stop
//! nothing more is sent to the core.

use super::broker::{Broker, BrokerLimits, BrokerParts};
use super::config::WardenConfig;
use super::core::{CoreApi, CoreError};
use super::harness::{self, Spec};
use super::hostkeys::HostKeyPins;
use super::mcp;
use super::prompt;
use super::seal::SealKey;
use crate::clock::Clock;
use chrono::TimeDelta;
use probeward_model::{
    CredentialRequest, HarnessKind, ReleasedCredential, SessionBrief, SessionEventIn,
    SessionEventKind, SessionEventsIn, SessionFinish, SessionId, SessionOutcome, SessionResult,
    SessionStep,
};
use probeward_sensors::proto::ssh::SshClient;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Longest failure reason sent.
const MAX_REASON: usize = 500;
/// Most events in one post.
const EVENT_BATCH: usize = 50;

/// What a session needs from the Warden.
#[derive(Clone)]
pub struct SessionContext {
    pub config: Arc<WardenConfig>,
    pub core: Arc<dyn CoreApi>,
    pub ssh: Arc<dyn SshClient>,
    pub clock: Arc<dyn Clock>,
    pub pins: Arc<HostKeyPins>,
    /// The account the Warden runs as.
    pub euid: u32,
}

/// How a session ended for the Warden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The finish was sent and taken.
    Finished,
    /// The core stopped the session; nothing more was sent.
    Stopped,
    /// The finish could not be delivered.
    Undelivered(String),
}

enum Ending {
    Finish(SessionFinish),
    Stopped,
}

fn failed(reason: &str) -> Ending {
    let mut r = reason.to_owned();
    if r.len() > MAX_REASON {
        r = super::scrub::cut_head(&r, MAX_REASON).0.to_owned();
    }
    Ending::Finish(SessionFinish {
        result: SessionResult::Failed { reason: r },
        report: String::new(),
    })
}

/// Sends the broker's events in batches and watches the core's answer for a stop.
struct EventPump {
    task: JoinHandle<()>,
    close: Option<oneshot::Sender<oneshot::Sender<()>>>,
}

impl EventPump {
    fn spawn(
        core: Arc<dyn CoreApi>,
        session: SessionId,
        mut rx: mpsc::UnboundedReceiver<SessionEventIn>,
        stop: Arc<watch::Sender<bool>>,
        every: Duration,
    ) -> EventPump {
        let (close_tx, mut close_rx) = oneshot::channel::<oneshot::Sender<()>>();
        let task = tokio::spawn(async move {
            let mut pending: Vec<SessionEventIn> = Vec::new();
            let mut stop_rx = stop.subscribe();
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let send = |pending: &mut Vec<SessionEventIn>| {
                let core = core.clone();
                let stop = stop.clone();
                let batch: Vec<SessionEventIn> =
                    pending.drain(..pending.len().min(EVENT_BATCH)).collect();
                async move {
                    if batch.is_empty() || *stop.borrow() {
                        return true;
                    }
                    match core
                        .events(session, &SessionEventsIn { events: batch })
                        .await
                    {
                        Ok(p) if p.stop => {
                            stop.send_replace(true);
                            false
                        }
                        Ok(_) => true,
                        Err(CoreError::Gone) => {
                            stop.send_replace(true);
                            false
                        }
                        Err(e) => {
                            tracing::warn!(%session, error = %e, "cannot send the session's events; they are dropped");
                            true
                        }
                    }
                }
            };
            loop {
                tokio::select! {
                    ev = rx.recv() => match ev {
                        Some(e) => pending.push(e),
                        None => return,
                    },
                    _ = tick.tick() => {
                        while !pending.is_empty() {
                            if !send(&mut pending).await {
                                return;
                            }
                        }
                    }
                    () = until_true(&mut stop_rx) => return,
                    done = &mut close_rx => {
                        while let Ok(e) = rx.try_recv() {
                            pending.push(e);
                        }
                        while !pending.is_empty() {
                            if !send(&mut pending).await {
                                break;
                            }
                        }
                        if let Ok(done) = done {
                            let _ = done.send(());
                        }
                        return;
                    }
                }
            }
        });
        EventPump {
            task,
            close: Some(close_tx),
        }
    }

    /// Send what is left and stop.
    async fn flush(&mut self) {
        if let Some(close) = self.close.take() {
            let (tx, rx) = oneshot::channel();
            if close.send(tx).is_ok() {
                let _ = rx.await;
            }
        }
    }
}

impl Drop for EventPump {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Removes the session's directory however the session ends.
struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run one claimed session to its end.
pub async fn run_session(
    ctx: &SessionContext,
    brief: SessionBrief,
    shutdown: watch::Receiver<bool>,
) -> SessionEnd {
    let id = brief.id;
    let step = match &brief.step {
        SessionStep::Investigate => "investigate",
        SessionStep::Execute { .. } => "execute",
    };
    tracing::info!(session = %id, step, mode = brief.mode.as_str(), "session claimed");

    let released = match obtain_credentials(ctx, id).await {
        Ok(r) => r,
        Err(None) => {
            tracing::info!(session = %id, "the core stopped the session");
            return SessionEnd::Stopped;
        }
        Err(Some(reason)) => {
            tracing::warn!(session = %id, %reason, "the session failed before it began");
            return send_finish(ctx, id, failed(&reason)).await;
        }
    };

    let brief = Arc::new(brief);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let stop = Arc::new(stop_tx);
    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let broker = Arc::new(Broker::new(
        BrokerParts {
            brief: brief.clone(),
            ssh: ctx.ssh.clone(),
            core: ctx.core.clone(),
            pins: ctx.pins.clone(),
            clock: ctx.clock.clone(),
            limits: BrokerLimits {
                diagnose_timeout: ctx.config.diagnose_timeout,
                action_timeout: ctx.config.action_timeout,
                settle_after_action: ctx.config.settle_after_action,
                tool_output_max: ctx.config.tool_output_max,
            },
            events: ev_tx,
            stop: stop.clone(),
        },
        released,
    ));
    let mut pump = EventPump::spawn(
        ctx.core.clone(),
        id,
        ev_rx,
        stop.clone(),
        ctx.config.event_flush,
    );

    let ending = match &brief.step {
        SessionStep::Investigate => {
            investigate(ctx, &brief, &broker, stop_rx.clone(), shutdown).await
        }
        SessionStep::Execute { action } => {
            let margin =
                TimeDelta::from_std(ctx.config.deadline_margin).unwrap_or(TimeDelta::zero());
            let mut stop_wait = stop_rx.clone();
            let mut shutdown = shutdown;
            tokio::select! {
                e = execute(&broker, action) => e,
                () = ctx.clock.sleep_until(brief.deadline - margin) => {
                    failed("the session reached its deadline before the approved action finished")
                }
                () = until_true(&mut stop_wait) => Ending::Stopped,
                () = until_true(&mut shutdown) => {
                    failed("the Warden was shut down during the approved action")
                }
            }
        }
    };
    // The finish is composed and scrubbed; nothing needs the credentials any more.
    broker.drop_credentials();
    let stopped = *stop_rx.borrow_and_update();
    let ending = if stopped { Ending::Stopped } else { ending };
    match ending {
        Ending::Stopped => {
            drop(pump);
            tracing::info!(session = %id, "the core stopped the session");
            SessionEnd::Stopped
        }
        Ending::Finish(f) => {
            pump.flush().await;
            if *stop_rx.borrow() {
                tracing::info!(session = %id, "the core stopped the session");
                return SessionEnd::Stopped;
            }
            send_finish(ctx, id, Ending::Finish(f)).await
        }
    }
}

async fn send_finish(ctx: &SessionContext, id: SessionId, ending: Ending) -> SessionEnd {
    let Ending::Finish(f) = ending else {
        return SessionEnd::Stopped;
    };
    let result = match &f.result {
        SessionResult::Done { outcome, .. } => outcome.as_str(),
        SessionResult::Failed { .. } => "failed",
    };
    match ctx.core.finish(id, &f).await {
        Ok(_) => {
            tracing::info!(session = %id, result, "session finished");
            SessionEnd::Finished
        }
        Err(CoreError::Gone) => SessionEnd::Stopped,
        Err(e) => {
            tracing::warn!(session = %id, error = %e, "cannot send the session's finish");
            SessionEnd::Undelivered(e.to_string())
        }
    }
}

/// `Err(None)`: the core stopped the session. `Err(Some(reason))`: it failed.
async fn obtain_credentials(
    ctx: &SessionContext,
    id: SessionId,
) -> Result<Vec<ReleasedCredential>, Option<String>> {
    let key = SealKey::generate().map_err(|e| Some(e.to_string()))?;
    let request = CredentialRequest {
        public_key: key.public_key(),
    };
    let bundle = match ctx.core.credentials(id, &request).await {
        Ok(b) => b,
        Err(CoreError::Gone) => return Err(None),
        Err(e) => return Err(Some(format!("the credentials could not be obtained: {e}"))),
    };
    let plain = key
        .open(id, &bundle)
        .map_err(|e| Some(format!("the credentials could not be used: {e}")))?;
    let released: Vec<ReleasedCredential> = serde_json::from_slice(&plain)
        .map_err(|_| Some("the released credentials could not be read".to_owned()))?;
    drop(plain);
    Ok(released)
}

async fn execute(broker: &Broker, action: &str) -> Ending {
    let run = match broker.run_approved(action).await {
        Ok(r) => r,
        Err(why) => {
            if broker.is_stopped() {
                return Ending::Stopped;
            }
            return failed(&format!("the approved action did not run: {why}"));
        }
    };
    let rc = match broker.recovery_after_action().await {
        Ok(rc) => rc,
        Err(_) => return Ending::Stopped,
    };
    let fixed = rc.as_ref().is_some_and(|r| !r.incident_open);
    let after = match &rc {
        Some(r) if !r.incident_open => {
            format!("the incident is closed. The sensor says: {}", r.status)
        }
        Some(r) => format!("the incident is still open. The sensor says: {}", r.status),
        None => "the core could not say whether the incident closed.".to_owned(),
    };
    let status = run
        .exit_status
        .map_or_else(|| "unknown".to_owned(), |s| s.to_string());
    let report = format!(
        "## Approved action\n\nThe Warden ran the approved action `{}` ({}) on `{}` ({}). \
         Its exit status was {status}.\n\nAfter the action {after}\n",
        run.id, run.title, run.role, run.host_name
    );
    Ending::Finish(SessionFinish {
        result: SessionResult::Done {
            outcome: if fixed {
                SessionOutcome::Fixed
            } else {
                SessionOutcome::NotFixed
            },
            proposal: None,
        },
        report: broker.scrub(&report),
    })
}

/// Complete once the flag is true; never, if its sender is gone.
pub async fn until_true(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|v| *v).await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[derive(Debug)]
enum Why {
    Exited,
    Deadline,
    Idle,
    Stop,
    Shutdown,
}

fn create_dir(path: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    crate::probe::state::create_private_dir(path)?;
    if let Some((u, g)) = owner {
        std::os::unix::fs::chown(path, Some(u), Some(g))
            .map_err(|e| format!("cannot hand {} to the harness account: {e}", path.display()))?;
    }
    Ok(())
}

fn hand_over(path: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    if let Some((u, g)) = owner {
        std::os::unix::fs::chown(path, Some(u), Some(g))
            .map_err(|e| format!("cannot hand {} to the harness account: {e}", path.display()))?;
    }
    Ok(())
}

async fn investigate(
    ctx: &SessionContext,
    brief: &SessionBrief,
    broker: &Arc<Broker>,
    mut stop_rx: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) -> Ending {
    let cfg = &ctx.config;
    let kind = match brief.harness {
        Some(k) => k,
        None => match cfg.harnesses.first() {
            Some(h) => h.kind,
            None => return failed("this Warden has no harness"),
        },
    };
    let Some(bin) = cfg.harness(kind) else {
        return failed(&format!("this Warden has no {} harness", kind.as_str()));
    };
    if ctx.euid == 0 && cfg.harness_uid.is_none() {
        return failed("the Warden runs as root and no harness account is configured");
    }
    let now = ctx.clock.now();
    let margin = TimeDelta::from_std(cfg.deadline_margin).unwrap_or(TimeDelta::zero());
    let stop_at = brief.deadline - margin;
    if stop_at <= now {
        return failed("the deadline leaves no time to work");
    }

    let owner = cfg.harness_uid.zip(cfg.harness_gid);
    let dir = cfg.sessions_dir().join(brief.id.to_string());
    if let Err(e) = create_dir(&dir, owner) {
        return failed(&format!("the session's directory could not be made: {e}"));
    }
    let _dir_guard = DirGuard(dir.clone());
    let work = dir.join("work");
    let conn = dir.join("broker.json");
    let mcp_file = dir.join("mcp.json");
    if let Err(e) = create_dir(&work, owner) {
        return failed(&format!("the session's directory could not be made: {e}"));
    }

    let token = match mcp::new_token() {
        Ok(t) => t,
        Err(e) => return failed(&e),
    };
    let server = match mcp::serve(broker.clone(), token.clone()).await {
        Ok(s) => s,
        Err(e) => return failed(&e),
    };
    if let Err(e) = super::bridge::write_connection(&conn, &server.url(), &token)
        .and_then(|()| hand_over(&conn, owner))
    {
        return failed(&format!(
            "the broker's connection file could not be written: {e}"
        ));
    }
    drop(token);
    let (Some(bridge), Some(conn_s), Some(work_s), Some(mcp_s)) = (
        cfg.bridge_exe.to_str(),
        conn.to_str(),
        work.to_str(),
        mcp_file.to_str(),
    ) else {
        return failed("the Warden's paths are not valid UTF-8");
    };
    let argv = match kind {
        HarnessKind::Claude => {
            let text = harness::claude_mcp_config(bridge, conn_s);
            if let Err(e) = crate::probe::state::write_private(&mcp_file, text.as_bytes())
                .and_then(|()| hand_over(&mcp_file, owner))
            {
                return failed(&format!("the MCP configuration could not be written: {e}"));
            }
            harness::claude_argv(mcp_s)
        }
        HarnessKind::Codex => harness::codex_argv(bridge, conn_s, work_s),
    };
    let fence = match prompt::new_fence() {
        Ok(f) => f,
        Err(e) => return failed(&e),
    };
    let prompt = Zeroizing::new(prompt::build(brief, &fence, &|t| broker.scrub(t)));
    let pass: Vec<(String, std::ffi::OsString)> = cfg
        .harness_env
        .iter()
        .filter_map(|n| std::env::var_os(n).map(|v| (n.clone(), v)))
        .collect();
    let env = harness::harness_env(
        &cfg.harness_path,
        &cfg.harness_home(),
        &cfg.harness_lang,
        &pass,
    );
    let spec = Spec {
        kind,
        exe: bin.path.clone(),
        argv,
        env,
        workdir: work.clone(),
        uid: cfg.harness_uid,
        gid: cfg.harness_gid,
        prompt,
        output_max: cfg.harness_output_max,
    };
    let mut running = match harness::spawn(spec) {
        Ok(r) => r,
        Err(e) => {
            return failed(&format!(
                "the {} harness could not be started: {}",
                kind.as_str(),
                e.kind()
            ));
        }
    };
    tracing::info!(session = %brief.id, harness = kind.as_str(), pid = running.pid(), "harness started");
    broker.event(
        SessionEventKind::Harness,
        &format!("the {} harness started", kind.as_str()),
        None,
        "",
    );
    broker.touch();

    let idle = TimeDelta::from_std(cfg.harness_idle).unwrap_or(TimeDelta::MAX);
    let why = loop {
        tokio::select! {
            _ = running.wait() => break Why::Exited,
            () = ctx.clock.sleep_until(stop_at) => break Why::Deadline,
            () = until_true(&mut stop_rx) => break Why::Stop,
            () = until_true(&mut shutdown) => break Why::Shutdown,
            () = ctx.clock.sleep(Duration::from_millis(500)) => {
                if ctx.clock.now() - broker.last_activity() > idle {
                    break Why::Idle;
                }
            }
        }
    };
    let (status, out, _err) = running.end().await;
    drop(server);
    tracing::info!(session = %brief.id, harness = kind.as_str(), reason = ?why, "harness ended");
    let status_text = status.map_or_else(
        || "killed".to_owned(),
        |s| match s.code() {
            Some(c) => format!("exit status {c}"),
            None => "killed by a signal".to_owned(),
        },
    );
    let summary = harness::summarise(kind, &out.bytes);
    let without_report = match why {
        Why::Stop => return Ending::Stopped,
        Why::Shutdown => "the Warden was shut down during the session".to_owned(),
        Why::Deadline => "the session reached its deadline before the harness finished".to_owned(),
        Why::Idle => format!(
            "the harness made no call for {} s and was stopped",
            cfg.harness_idle.as_secs()
        ),
        Why::Exited => format!("the harness ended without a report ({status_text}, {summary})"),
    };
    broker.event(
        SessionEventKind::Harness,
        &format!(
            "the {} harness ended: {status_text}, {summary}",
            kind.as_str()
        ),
        None,
        "",
    );
    if matches!(why, Why::Shutdown) {
        return failed(&without_report);
    }
    let Some(report) = broker.report() else {
        return failed(&without_report);
    };
    match broker.conclude().await {
        Ok(c) => Ending::Finish(SessionFinish {
            result: SessionResult::Done {
                outcome: c.outcome,
                proposal: c.proposal,
            },
            report,
        }),
        Err(_) => Ending::Stopped,
    }
}
