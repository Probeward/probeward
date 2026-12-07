//! The delivery worker.
//!
//! It claims due deliveries with a lease, sends each through the [`Transport`] and records the
//! outcome only while the claim still holds. Failures are retried with exponential back-off
//! and deterministic jitter (seeded by event, destination and attempt, so a test can predict
//! it), honouring the receiver's `Retry-After`. A permanent failure (a 4xx other than 408 and
//! 429, an invalid address, a missing secret, a disabled or deleted destination) is not
//! retried. After the last allowed attempt a delivery is `exhausted` and stays visible.
//!
//! An email, Telegram, Discord or Teams destination that has more than its `group_above`
//! deliveries due at once gets them as one message (see
//! [`probeward_store::Notifications::claim_batch`] for the decision and [`super::render::group`]
//! for the message). A group is claimed, sent,
//! retried and recorded as a unit; each event keeps its delivery row, which says it was sent
//! in a group. Webhooks are never grouped.
//!
//! Work survives restarts: everything lives in the database, a delivery claimed by a worker
//! that died becomes due again when its lease runs out, and pending deliveries are picked up
//! when the next worker starts.

use super::payload::Payload;
use super::transport::{Outgoing, SendError, Transport};
use crate::dto::DeliveryDto;
use crate::events::ServerEvent;
use crate::state::AppState;
use chrono::TimeDelta;
use probeward_model::{SensorId, Timestamp};
use probeward_store::{
    ClaimedDelivery, Delivery, DeliveryStatus, DestinationKind, NewTimelineEntry, TimelineKind,
};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

/// Tuning of the worker.
#[derive(Clone, Debug)]
pub struct DeliveryConfig {
    /// Attempts per delivery, the first one included.
    pub max_attempts: u32,
    /// How long a claim is held before another worker may take the delivery over.
    pub lease: Duration,
    /// Deliveries sent at the same time.
    pub concurrency: usize,
    /// Back-off before the second attempt; doubles each time.
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    /// Longest sleep between looks at the queue when nothing wakes the worker.
    pub idle_poll: Duration,
    /// How long a delivery that has never been attempted waits, for a destination that groups,
    /// so that a burst is found complete. Zero sends a burst the moment it is found.
    pub group_wait: Duration,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        DeliveryConfig {
            max_attempts: 8,
            lease: Duration::from_secs(120),
            concurrency: 8,
            base_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(3600),
            idle_poll: Duration::from_secs(15),
            group_wait: Duration::from_secs(5),
        }
    }
}

/// `PROBEWARD_NOTIFY_GROUP_WAIT_SECS`: whole seconds, 0 to 60.
fn parse_group_wait(v: &str) -> Result<Duration, String> {
    v.trim()
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= 60)
        .map(Duration::from_secs)
        .ok_or_else(|| {
            "PROBEWARD_NOTIFY_GROUP_WAIT_SECS must be a whole number from 0 to 60".to_owned()
        })
}

impl DeliveryConfig {
    /// Defaults, with `PROBEWARD_DELIVERY_MAX_ATTEMPTS` (1 to 50) and
    /// `PROBEWARD_NOTIFY_GROUP_WAIT_SECS` (0 to 60) applied.
    pub fn from_env() -> Result<Self, String> {
        let mut c = DeliveryConfig::default();
        if let Ok(v) = std::env::var("PROBEWARD_DELIVERY_MAX_ATTEMPTS") {
            c.max_attempts = v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=50).contains(n))
                .ok_or("PROBEWARD_DELIVERY_MAX_ATTEMPTS must be a whole number from 1 to 50")?;
        }
        if let Ok(v) = std::env::var("PROBEWARD_NOTIFY_GROUP_WAIT_SECS") {
            c.group_wait = parse_group_wait(&v)?;
        }
        Ok(c)
    }

    /// The wait before attempt `attempt + 1`, jittered by ±20 % from a hash of the delivery.
    pub fn backoff(&self, c: &ClaimedDelivery) -> Duration {
        let exp = c.attempt.saturating_sub(1).min(20);
        let base = self
            .base_backoff
            .saturating_mul(1u32 << exp)
            .min(self.max_backoff);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in c
            .event_id
            .0
            .as_bytes()
            .iter()
            .chain(c.destination_id.0.as_bytes())
            .chain(&c.attempt.to_le_bytes())
        {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let factor = 0.8 + 0.4 * ((h % 10_000) as f64 / 10_000.0);
        base.mul_f64(factor)
    }
}

/// What `GET /system/status` and the heartbeat need to know about delivery.
#[derive(Debug, Default)]
pub struct DeliveryHealth {
    /// Unix milliseconds of the worker's last pass, 0 before the first.
    last_pass_ms: AtomicI64,
    pub in_flight: AtomicUsize,
    pub delivered: AtomicU64,
    pub retried: AtomicU64,
    pub exhausted: AtomicU64,
    pub db_errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl DeliveryHealth {
    fn beat(&self, now: Timestamp) {
        self.last_pass_ms
            .store(now.timestamp_millis(), Ordering::Relaxed);
    }

    pub fn last_pass(&self) -> Option<Timestamp> {
        match self.last_pass_ms.load(Ordering::Relaxed) {
            0 => None,
            ms => chrono::DateTime::from_timestamp_millis(ms),
        }
    }

    fn set_error(&self, e: Option<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = e;
        }
    }

    /// The last database problem the worker hit, cleared when it next succeeds.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}

pub struct DeliveryWorker {
    state: AppState,
    transport: Arc<dyn Transport>,
    config: DeliveryConfig,
    wake: Arc<Notify>,
    health: Arc<DeliveryHealth>,
}

impl DeliveryWorker {
    pub fn new(
        state: AppState,
        transport: Arc<dyn Transport>,
        config: DeliveryConfig,
        wake: Arc<Notify>,
        health: Arc<DeliveryHealth>,
    ) -> Arc<Self> {
        Arc::new(DeliveryWorker {
            state,
            transport,
            config,
            wake,
            health,
        })
    }

    pub fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    /// Run until `shutdown` turns true. Deliveries in flight then get a few seconds to finish;
    /// any still running are abandoned and become due again when their lease runs out.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let clock = self.state.clock.clone();
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let now = clock.now();
            self.health.beat(now);
            while tasks.try_join_next().is_some() {}
            let free = self.config.concurrency.saturating_sub(tasks.len());
            let mut claimed_full = false;
            if free > 0 {
                match self
                    .state
                    .store
                    .notifications()
                    .claim_batch(now, free, self.config.lease, Some(self.config.group_wait))
                    .await
                {
                    Ok(batch) => {
                        self.health.set_error(None);
                        let sends = into_sends(batch);
                        claimed_full = sends.len() == free;
                        for send in sends {
                            let me = self.clone();
                            self.health.in_flight.fetch_add(1, Ordering::Relaxed);
                            tasks.spawn(async move {
                                me.deliver_group(send).await;
                                me.health.in_flight.fetch_sub(1, Ordering::Relaxed);
                            });
                        }
                    }
                    Err(e) => {
                        self.health.db_errors.fetch_add(1, Ordering::Relaxed);
                        self.health
                            .set_error(Some(format!("cannot claim deliveries: {e}")));
                        tracing::warn!(error = %e, "delivery worker cannot claim deliveries");
                    }
                }
            }
            if claimed_full {
                tokio::task::yield_now().await;
                continue;
            }
            let next_due = self
                .state
                .store
                .notifications()
                .next_due_with(Some(self.config.group_wait))
                .await
                .ok()
                .flatten();
            let idle = now + TimeDelta::from_std(self.config.idle_poll).unwrap_or(TimeDelta::MAX);
            let until = next_due.map_or(idle, |d| d.min(idle)).max(now);
            let sleep = clock.sleep_until(until);
            tokio::select! {
                () = sleep => {}
                () = self.wake.notified() => {}
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                _ = shutdown.changed() => {}
            }
        }
        let drain = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .is_err()
        {
            tracing::info!(
                "delivery worker stopped with deliveries in flight; they resume after restart"
            );
        }
        tasks.abort_all();
    }

    /// One claimed delivery: send, then record the outcome under the claim.
    pub async fn deliver(&self, c: ClaimedDelivery) {
        self.deliver_group(vec![c]).await;
    }

    /// One send: a single claimed delivery, or every member of a group, which is sent as one
    /// message and whose outcome is recorded on all of them.
    pub async fn deliver_group(&self, cs: Vec<ClaimedDelivery>) {
        use tracing::Instrument;
        let Some(c) = cs.first() else {
            return;
        };
        // Ids and words only: the payload, the destination's name and what the channel answered
        // can all carry what the administrator keeps private.
        let span = crate::otel_span!(
            "notification.deliver",
            probeward.event.id = %c.event_id,
            probeward.event.type = %c.event_type,
            probeward.incident.id = c.incident_id.map(|i| i.to_string()).unwrap_or_default(),
            probeward.destination.id = %c.destination_id,
            probeward.delivery.attempt = c.attempt,
            probeward.delivery.group_size = cs.len(),
            probeward.channel.kind = tracing::field::Empty,
            probeward.delivery.outcome = tracing::field::Empty,
            otel.error = tracing::field::Empty,
        );
        self.deliver_claims(cs).instrument(span).await;
    }

    async fn deliver_claims(&self, cs: Vec<ClaimedDelivery>) {
        let Some(c) = cs.first() else {
            return;
        };
        let clock = &self.state.clock;
        let began = std::time::Instant::now();
        let mut kind = None;
        let result = self.attempt(&cs, &mut kind).await;
        let last_attempt = |e: &SendError| e.permanent || c.attempt >= self.config.max_attempts;
        if crate::telemetry::active() {
            let outcome = match &result {
                Ok(()) => "delivered",
                Err(e) if last_attempt(e) => "failed",
                Err(_) => "retry",
            };
            let kind = kind.unwrap_or("unknown");
            let span = tracing::Span::current();
            span.record("probeward.channel.kind", kind);
            span.record("probeward.delivery.outcome", outcome);
            if outcome != "delivered" {
                span.record("otel.error", outcome);
            }
            crate::telemetry::notification_attempt(kind, outcome, began.elapsed().as_secs_f64());
        }
        let at = clock.now();
        let store = self.state.store.notifications();
        let recorded = match &result {
            Ok(()) => store.record_group_delivered(&cs, at).await,
            Err(e) => {
                let retry_at = (!last_attempt(e)).then(|| {
                    // A group waits as its first member would: one wait for the whole message.
                    let wait = self
                        .config
                        .backoff(c)
                        .max(e.retry_after.unwrap_or_default());
                    at + TimeDelta::from_std(wait).unwrap_or(TimeDelta::hours(1))
                });
                store
                    .record_group_failure(&cs, at, &e.message, retry_at)
                    .await
            }
        };
        match recorded {
            Ok(n) if n > 0 => {}
            Ok(_) => {
                tracing::info!(
                    event = %c.event_id, destination = %c.destination_id,
                    "delivery result discarded: the claim had expired and was taken over"
                );
                return;
            }
            Err(e) => {
                // The lease runs out and the delivery is attempted again: at least once.
                self.health.db_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, event = %c.event_id, "cannot record a delivery result");
                return;
            }
        }
        let n = cs.len() as u64;
        match &result {
            Ok(()) => self.health.delivered.fetch_add(n, Ordering::Relaxed),
            Err(e) if last_attempt(e) => self.health.exhausted.fetch_add(n, Ordering::Relaxed),
            Err(_) => self.health.retried.fetch_add(n, Ordering::Relaxed),
        };
        for c in &cs {
            let sensor = serde_json::from_value::<Payload>(c.payload.clone())
                .ok()
                .and_then(|p| p.sensor.map(|s| SensorId(s.id)));
            match store.delivery(c.event_id, c.destination_id).await {
                Ok(d) => publish_delivery(&self.state, &d, sensor, at).await,
                Err(e) => tracing::warn!(error = %e, "cannot read back a delivery"),
            }
        }
    }

    async fn attempt(
        &self,
        cs: &[ClaimedDelivery],
        kind: &mut Option<&'static str>,
    ) -> Result<(), SendError> {
        let Some(c) = cs.first() else {
            return Ok(());
        };
        let dest = match self.state.store.destinations().get(c.destination_id).await {
            Ok(d) => d,
            Err(probeward_store::Error::NotFound { .. }) => {
                return Err(SendError::permanent("the destination was deleted"));
            }
            Err(e) => {
                return Err(SendError::transient(format!(
                    "cannot read the destination: {e}"
                )));
            }
        };
        *kind = Some(dest.kind.as_str());
        if !dest.enabled {
            return Err(SendError::permanent("the destination is disabled"));
        }
        let payloads = cs
            .iter()
            .map(|c| {
                serde_json::from_value::<Payload>(c.payload.clone()).map_err(|e| {
                    SendError::permanent(format!("the stored payload is unreadable: {e}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let target = super::resolve_target(&self.state, dest).await?;
        let now = self.state.clock.now();
        let msg = if c.group.is_some() && target.destination.kind != DestinationKind::Webhook {
            Outgoing::grouped(payloads, c.attempt, now)?
        } else {
            let first = payloads
                .into_iter()
                .next()
                .ok_or_else(|| SendError::permanent("nothing to send"))?;
            Outgoing::new(first, c.attempt, now)?
        };
        // The channel has its own network timeouts; this bounds anything else (a stuck TLS
        // handshake inside a library) by the lease, after which another worker would retry.
        let lease = self.config.lease.saturating_sub(Duration::from_secs(5));
        match tokio::time::timeout(lease, self.transport.send(&target, &msg)).await {
            Ok(r) => r,
            Err(_) => Err(SendError::transient("the channel did not answer in time")),
        }
    }
}

/// Split what a claim returned into sends: each group whole, every other delivery alone. A
/// group keeps the order the store gave its members, which is the order its message lists them
/// in.
fn into_sends(batch: Vec<ClaimedDelivery>) -> Vec<Vec<ClaimedDelivery>> {
    let mut sends: Vec<Vec<ClaimedDelivery>> = Vec::new();
    for c in batch {
        match c.group {
            Some(g) => match sends.iter_mut().find(|s| {
                s.first()
                    .and_then(|f| f.group)
                    .is_some_and(|x| x.id == g.id)
            }) {
                Some(send) => send.push(c),
                None => sends.push(vec![c]),
            },
            None => sends.push(vec![c]),
        }
    }
    sends
}

/// Publish a delivery's new state live and on the timeline.
pub async fn publish_delivery(
    state: &AppState,
    d: &Delivery,
    sensor: Option<SensorId>,
    at: Timestamp,
) {
    state.events.publish(ServerEvent::DeliveryStatusChanged {
        delivery: DeliveryDto::from(d),
    });
    let in_group = d
        .group
        .map(|g| format!(" (sent in a group of {})", g.size))
        .unwrap_or_default();
    let summary = match d.status {
        DeliveryStatus::Delivered => format!(
            "Notification ({}) delivered to {}{in_group}",
            d.event_type, d.destination_name
        ),
        DeliveryStatus::Retrying => format!(
            "Notification ({}) to {}{in_group} failed on attempt {}; retrying: {}",
            d.event_type,
            d.destination_name,
            d.attempts,
            d.last_error.as_deref().unwrap_or("unknown error")
        ),
        DeliveryStatus::Exhausted => format!(
            "Notification ({}) to {}{in_group} not delivered after {} attempt(s): {}",
            d.event_type,
            d.destination_name,
            d.attempts,
            d.last_error.as_deref().unwrap_or("unknown error")
        ),
        DeliveryStatus::Pending => format!(
            "Notification ({}) to {} queued",
            d.event_type, d.destination_name
        ),
    };
    let mut entry = NewTimelineEntry::new(at, TimelineKind::Delivery, summary);
    entry.incident_id = d.incident_id;
    entry.sensor_id = sensor;
    entry.detail = serde_json::json!({
        "event_id": d.event_id,
        "destination_id": d.destination_id,
        "destination": d.destination_name,
        "event_type": d.event_type,
        "status": d.status.as_str(),
        "attempts": d.attempts,
        "next_attempt_at": d.next_attempt_at,
        "error": d.last_error,
        "group_id": d.group.map(|g| g.id),
        "group_size": d.group.map(|g| g.size),
    });
    if let Err(e) = state.store.timeline().append(&[entry]).await {
        tracing::warn!(error = %e, "cannot write a delivery timeline entry");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::{DestinationId, EventId};
    use uuid::Uuid;

    fn claim(attempt: u32) -> ClaimedDelivery {
        ClaimedDelivery {
            group: None,
            event_id: EventId(Uuid::from_u128(1)),
            destination_id: DestinationId(Uuid::from_u128(2)),
            attempt,
            lease_until: chrono::Utc::now(),
            event_type: "opened".into(),
            incident_id: None,
            payload: serde_json::json!({}),
        }
    }

    #[test]
    fn the_group_wait_is_zero_to_sixty_whole_seconds() {
        assert_eq!(parse_group_wait("0"), Ok(Duration::ZERO));
        assert_eq!(parse_group_wait(" 60 "), Ok(Duration::from_secs(60)));
        for bad in ["61", "-1", "5.5", "", "five"] {
            assert!(parse_group_wait(bad).is_err(), "{bad:?}");
        }
        assert_eq!(DeliveryConfig::default().group_wait, Duration::from_secs(5));
    }

    #[test]
    fn backoff_doubles_with_bounded_jitter_and_a_cap() {
        let c = DeliveryConfig::default();
        let mut last = Duration::ZERO;
        for a in 1..=6 {
            let d = c.backoff(&claim(a));
            let nominal = Duration::from_secs(30 * (1 << (a - 1)));
            assert!(
                d >= nominal.mul_f64(0.8) && d <= nominal.mul_f64(1.2),
                "{a}: {d:?}"
            );
            assert!(d > last);
            last = d;
            assert_eq!(d, c.backoff(&claim(a)), "jitter is deterministic");
        }
        assert!(c.backoff(&claim(30)) <= Duration::from_secs(3600).mul_f64(1.2));
    }
}
