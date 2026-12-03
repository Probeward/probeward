//! The Warden's main loop: say hello, then claim a session every `poll_secs` (with jitter so
//! many Wardens do not ask at the same moment), and work on one session at a time.

use super::core::CoreError;
use super::session::{SessionContext, SessionEnd, run_session, until_true};
use probeward_model::{HarnessKind, WardenHello};
use ring::rand::{SecureRandom, SystemRandom};
use std::time::Duration;
use tokio::sync::watch;

/// The longest wait after a failure.
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// Say hello again this often, to pick up a changed polling interval or switch.
const HELLO_EVERY: Duration = Duration::from_secs(600);

/// `secs` stretched or shrunk by up to a fifth, at random.
pub fn jittered(secs: u32) -> Duration {
    let mut b = [0u8; 2];
    let r = if SystemRandom::new().fill(&mut b).is_ok() {
        f64::from(u16::from_le_bytes(b)) / f64::from(u16::MAX)
    } else {
        0.5
    };
    Duration::from_secs_f64(f64::from(secs.max(1)) * (0.8 + 0.4 * r))
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Wait `d` or until shutdown; true when shutting down.
async fn pause(ctx: &SessionContext, d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        () = ctx.clock.sleep(d) => *shutdown.borrow(),
        () = until_true(shutdown) => true,
    }
}

/// Run until `shutdown` turns true.
pub async fn run(ctx: SessionContext, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
    let hello = WardenHello {
        version: crate::VERSION.to_owned(),
        harnesses: ctx
            .config
            .harnesses
            .iter()
            .map(|h| h.kind)
            .collect::<Vec<HarnessKind>>(),
        hostname: hostname(),
    };
    let mut backoff = Duration::from_secs(5);
    'hello: loop {
        let welcome = match ctx.core.hello(&hello).await {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(error = %e, wait_secs = backoff.as_secs(), "cannot greet the core");
                if pause(&ctx, backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };
        backoff = Duration::from_secs(5);
        tracing::info!(warden = %welcome.warden, name = %welcome.name, enabled = welcome.enabled, poll_secs = welcome.poll_secs, "the core knows this Warden");
        let greeted = ctx.clock.now();
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let since = (ctx.clock.now() - greeted).to_std().unwrap_or_default();
            if since >= HELLO_EVERY {
                continue 'hello;
            }
            if !welcome.enabled {
                if pause(&ctx, jittered(welcome.poll_secs), &mut shutdown).await {
                    return Ok(());
                }
                continue 'hello;
            }
            match ctx.core.claim().await {
                Ok(Some(brief)) => {
                    let id = brief.id;
                    let task_ctx = ctx.clone();
                    let rx = shutdown.clone();
                    // A task of its own, so a panic ends the session (dropping its credentials
                    // as it unwinds) and not the Warden.
                    let joined =
                        tokio::spawn(async move { run_session(&task_ctx, brief, rx).await }).await;
                    match joined {
                        Ok(SessionEnd::Finished) | Ok(SessionEnd::Stopped) => {}
                        Ok(SessionEnd::Undelivered(e)) => {
                            tracing::warn!(session = %id, error = %e, "the session's finish was not delivered");
                        }
                        Err(_) => {
                            tracing::error!(session = %id, "the session task failed; its credentials are dropped");
                        }
                    }
                }
                Ok(None) => {
                    if pause(&ctx, jittered(welcome.poll_secs), &mut shutdown).await {
                        return Ok(());
                    }
                }
                Err(CoreError::Unauthorized) => {
                    tracing::error!("the core refused the Warden's token");
                    if pause(&ctx, BACKOFF_MAX, &mut shutdown).await {
                        return Ok(());
                    }
                    continue 'hello;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "cannot claim a session");
                    if pause(&ctx, backoff, &mut shutdown).await {
                        return Ok(());
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    continue;
                }
            }
            backoff = Duration::from_secs(5);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_a_fifth() {
        for _ in 0..200 {
            let d = jittered(10).as_secs_f64();
            assert!((8.0..=12.0).contains(&d), "{d}");
        }
        assert!(jittered(0) >= Duration::from_millis(800));
    }
}
