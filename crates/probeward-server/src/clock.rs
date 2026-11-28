//! Injectable time. Handlers, the auth layer, the audit helper and the whole runtime (engine
//! loop, writers, delivery, heartbeat, housekeeping) take the current time from the [`Clock`]
//! on `AppState` and never from `Utc::now()` directly, and they wait with
//! [`Clock::sleep_until`] instead of `tokio::time::sleep`. Tests can therefore move time
//! forward (session expiry, poll intervals, retry back-off, pause windows) without sleeping.

use chrono::{TimeDelta, Utc};
use probeward_model::Timestamp;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::watch;

/// A future that completes when the clock reaches a moment.
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Timestamp;

    /// Complete once [`Clock::now`] is at or after `deadline`. A deadline in the past completes
    /// at once. Dropping the future cancels the wait.
    fn sleep_until(&self, deadline: Timestamp) -> Sleep;

    /// Complete after `d` of this clock's time.
    fn sleep(&self, d: Duration) -> Sleep {
        let d = TimeDelta::from_std(d).unwrap_or(TimeDelta::MAX);
        let deadline = self
            .now()
            .checked_add_signed(d)
            .unwrap_or(Timestamp::MAX_UTC);
        self.sleep_until(deadline)
    }
}

/// The real clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Utc::now()
    }

    fn sleep_until(&self, deadline: Timestamp) -> Sleep {
        Box::pin(async move {
            // Wall time can jump (NTP, suspend); re-check after each wake so a step backwards
            // does not end the wait early and a step forwards is noticed within a second.
            loop {
                let left = deadline - Utc::now();
                if left <= TimeDelta::zero() {
                    return;
                }
                let left = left.to_std().unwrap_or(Duration::ZERO);
                tokio::time::sleep(left.min(Duration::from_secs(1))).await;
            }
        })
    }
}

/// A clock that only moves when told to. For tests.
///
/// Sleepers wake as soon as [`ManualClock::set`] or [`ManualClock::advance`] moves the time to
/// or past their deadline.
#[derive(Debug)]
pub struct ManualClock {
    now: watch::Sender<Timestamp>,
}

impl ManualClock {
    pub fn new(start: Timestamp) -> Self {
        ManualClock {
            now: watch::Sender::new(start),
        }
    }

    pub fn set(&self, t: Timestamp) {
        self.now.send_replace(t);
    }

    pub fn advance(&self, by: TimeDelta) {
        self.now.send_modify(|t| *t += by);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.now.borrow()
    }

    fn sleep_until(&self, deadline: Timestamp) -> Sleep {
        let mut rx = self.now.subscribe();
        Box::pin(async move {
            // The sender lives as long as the clock; if it is gone nothing can wake us, so
            // waiting forever is the honest answer for a clock that has stopped.
            if rx.wait_for(|t| *t >= deadline).await.is_err() {
                std::future::pending::<()>().await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::sync::Arc;

    #[tokio::test]
    async fn manual_sleepers_wake_when_time_reaches_them() {
        let t0 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let c = Arc::new(ManualClock::new(t0));
        let sleeper = tokio::spawn(c.sleep(Duration::from_secs(10)));
        tokio::task::yield_now().await;
        c.advance(TimeDelta::seconds(5));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!sleeper.is_finished());
        c.advance(TimeDelta::seconds(5));
        tokio::time::timeout(Duration::from_secs(2), sleeper)
            .await
            .unwrap()
            .unwrap();
        // A deadline in the past completes at once.
        c.sleep_until(t0).await;
    }

    #[tokio::test]
    async fn system_sleep_waits_roughly_the_duration() {
        let started = std::time::Instant::now();
        SystemClock.sleep(Duration::from_millis(30)).await;
        assert!(started.elapsed() >= Duration::from_millis(25));
    }
}
