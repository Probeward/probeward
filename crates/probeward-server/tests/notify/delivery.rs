//! The delivery worker with a programmable fake transport and a manual clock.

use crate::harness::Rt;
use async_trait::async_trait;
use chrono::TimeDelta;
use probeward_model::{DestinationId, EventId, Timestamp};
use probeward_server::clock::Clock as _;
use probeward_server::notify::payload::build_test;
use probeward_server::notify::transport::{Outgoing, SendError, Target, Transport};
use probeward_server::notify::worker::{DeliveryConfig, DeliveryHealth, DeliveryWorker};
use probeward_store::{DeliveryStatus, NewEvent};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

type Script = Box<dyn Fn(&str, u32) -> Result<(), SendError> + Send + Sync>;

/// Answers by destination name and attempt; records when each attempt happened.
struct Fake {
    clock: Arc<dyn probeward_server::clock::Clock>,
    script: Script,
    sent: Mutex<Vec<(String, String, u32, Timestamp)>>,
}

#[async_trait]
impl Transport for Fake {
    async fn send(&self, t: &Target, m: &Outgoing) -> Result<(), SendError> {
        let name = t.destination.name.clone();
        self.sent.lock().expect("lock").push((
            name.clone(),
            m.event_id.to_string(),
            m.attempt,
            self.clock.now(),
        ));
        (self.script)(&name, m.attempt)
    }
}

impl Fake {
    fn new(clock: Arc<dyn probeward_server::clock::Clock>, script: Script) -> Arc<Fake> {
        Arc::new(Fake {
            clock,
            script,
            sent: Mutex::new(Vec::new()),
        })
    }

    fn sent(&self) -> Vec<(String, String, u32, Timestamp)> {
        self.sent.lock().expect("lock").clone()
    }
}

struct Setup {
    t: Rt,
    stop: watch::Sender<bool>,
    health: Arc<DeliveryHealth>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn config() -> DeliveryConfig {
    DeliveryConfig {
        max_attempts: 4,
        lease: Duration::from_secs(60),
        concurrency: 4,
        base_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(25),
        idle_poll: Duration::from_secs(5),
        group_wait: Duration::ZERO,
    }
}

async fn setup() -> Rt {
    Rt::new().await
}

fn start(t: Rt, workers: &[(Arc<dyn Transport>, DeliveryConfig)]) -> Setup {
    let (stop, rx) = watch::channel(false);
    let health = Arc::new(DeliveryHealth::default());
    let mut tasks = Vec::new();
    for (transport, cfg) in workers {
        let w = DeliveryWorker::new(
            t.app.state.clone(),
            transport.clone(),
            cfg.clone(),
            Arc::new(Notify::new()),
            health.clone(),
        );
        tasks.push(tokio::spawn(w.run(rx.clone())));
    }
    Setup {
        t,
        stop,
        health,
        tasks,
    }
}

impl Setup {
    async fn finish(self) {
        let _ = self.stop.send(true);
        for h in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(10), h).await;
        }
        self.t.finish().await;
    }
}

async fn enqueue(t: &Rt, destinations: &[&str]) -> EventId {
    let id = EventId::new();
    let now = t.app.clock.now();
    let payload = build_test(id, now, "ops", None, "https://monitor.example.org");
    t.app
        .state
        .store
        .notifications()
        .enqueue(&NewEvent {
            id,
            event_type: "test".into(),
            incident_id: None,
            payload: serde_json::to_value(&payload).expect("payload"),
            created_at: now,
            destinations: destinations
                .iter()
                .map(|d| DestinationId(Uuid::parse_str(d).expect("id")))
                .collect(),
        })
        .await
        .expect("enqueue");
    id
}

impl Setup {
    /// Step the manual clock one second at a time. Before each step the workers must have
    /// finished everything that is due: a fixed real-time pause is too short on a loaded
    /// machine, and the clock would then run ahead of the work it is meant to time.
    async fn run_for(&self, secs: i64) {
        for _ in 0..secs {
            self.idle().await;
            self.t.app.clock.advance(TimeDelta::seconds(1));
        }
        self.idle().await;
    }

    /// Wait (real time) until no delivery is being sent and none is due at the current clock
    /// time. A claimed delivery is not due until its lease runs out.
    async fn idle(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            tokio::time::sleep(Duration::from_millis(2)).await;
            let now = self.t.app.clock.now();
            let next = self
                .t
                .app
                .state
                .store
                .notifications()
                .next_due()
                .await
                .expect("next due");
            if self
                .health
                .in_flight
                .load(std::sync::atomic::Ordering::Relaxed)
                == 0
                && next.is_none_or(|d| d > now)
            {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the delivery workers never went idle"
            );
        }
    }
}

async fn status(t: &Rt, event: EventId, dest: &str) -> probeward_store::Delivery {
    t.app
        .state
        .store
        .notifications()
        .delivery(event, DestinationId(Uuid::parse_str(dest).expect("id")))
        .await
        .expect("delivery")
}

fn transient() -> SendError {
    SendError::transient("HTTP 503")
}

/// A worker driven by hand: claim at the current clock time, deliver, read back the row.
struct Stepper {
    worker: Arc<DeliveryWorker>,
    health: Arc<DeliveryHealth>,
}

impl Stepper {
    fn new(t: &Rt, transport: Arc<dyn Transport>) -> Stepper {
        let health = Arc::new(DeliveryHealth::default());
        let worker = DeliveryWorker::new(
            t.app.state.clone(),
            transport,
            config(),
            Arc::new(Notify::new()),
            health.clone(),
        );
        Stepper { worker, health }
    }

    /// Claim whatever is due now and deliver it; returns how many were due.
    async fn step(&self, t: &Rt) -> usize {
        let due = t
            .app
            .state
            .store
            .notifications()
            .claim_due(t.app.clock.now(), 10, config().lease)
            .await
            .expect("claim");
        let n = due.len();
        for c in due {
            self.worker.deliver(c).await;
        }
        n
    }
}

#[tokio::test]
async fn back_off_grows_exponentially_and_attempts_are_bounded() {
    let mut t = setup().await;
    let d = t.webhook("ops", "https://hooks.example/SECRET-b").await;
    let fake = Fake::new(t.app.clock.clone(), Box::new(|_, _| Err(transient())));
    let ev = enqueue(&t, &[&d]).await;
    let w = Stepper::new(&t, fake.clone());
    let mut gaps = Vec::new();
    for attempt in 1..=4u32 {
        assert_eq!(w.step(&t).await, 1, "attempt {attempt} is due");
        let row = status(&t, ev, &d).await;
        assert_eq!(row.attempts, attempt);
        let Some(next) = row.next_attempt_at else {
            assert_eq!(attempt, 4, "only the last attempt has no successor");
            break;
        };
        let last = row.last_attempt_at.expect("attempted");
        gaps.push((next - last).num_milliseconds() as f64 / 1000.0);
        // Not due a moment before its time, due at it.
        t.app.clock.set(next - TimeDelta::seconds(1));
        assert_eq!(
            w.step(&t).await,
            0,
            "attempt {} is not due early",
            attempt + 1
        );
        t.app.clock.set(next);
    }
    // 10 s, 20 s, then capped at 25 s, each within the ±20 % jitter.
    assert_eq!(gaps.len(), 3, "{gaps:?}");
    for (gap, want) in gaps.iter().zip([10.0, 20.0, 25.0]) {
        assert!(*gap >= want * 0.8 && *gap <= want * 1.2, "{gaps:?}");
    }
    // The jitter is seeded by the delivery, not random: the same delivery waits the same.
    let sent = fake.sent();
    assert_eq!(sent.len(), 4, "max_attempts is 4: {sent:?}");
    assert!(sent.iter().all(|x| x.1 == ev.to_string()));
    assert_eq!(
        sent.iter().map(|x| x.2).collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    let row = status(&t, ev, &d).await;
    assert_eq!(row.status, DeliveryStatus::Exhausted);
    assert_eq!(row.last_error.as_deref(), Some("HTTP 503"));
    assert!(row.next_attempt_at.is_none());
    t.app.clock.advance(TimeDelta::hours(2));
    assert_eq!(
        w.step(&t).await,
        0,
        "an exhausted delivery is never claimed again"
    );
    assert_eq!(
        w.health
            .exhausted
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    t.finish().await;
}

#[tokio::test]
async fn jitter_is_seeded_per_delivery() {
    let c = config();
    let claimed = |event: EventId, attempt: u32| probeward_store::ClaimedDelivery {
        group: None,
        event_id: event,
        destination_id: DestinationId(Uuid::now_v7()),
        attempt,
        lease_until: chrono::Utc::now(),
        event_type: "test".into(),
        incident_id: None,
        payload: serde_json::Value::Null,
    };
    let a = claimed(EventId::new(), 2);
    assert_eq!(c.backoff(&a), c.backoff(&a), "deterministic");
    let waits: std::collections::HashSet<Duration> = (0..20)
        .map(|_| c.backoff(&claimed(EventId::new(), 2)))
        .collect();
    assert!(waits.len() > 10, "spread across deliveries: {waits:?}");
    for w in waits {
        assert!(
            w >= Duration::from_secs(16) && w <= Duration::from_secs(24),
            "{w:?}"
        );
    }
}

#[tokio::test]
async fn retry_after_is_honoured_when_longer_than_the_back_off() {
    let mut t = setup().await;
    let d = t.webhook("ops", "https://hooks.example/SECRET-r").await;
    let fake = Fake::new(
        t.app.clock.clone(),
        Box::new(|_, attempt| {
            if attempt == 1 {
                Err(SendError {
                    message: "HTTP 429: slow down".into(),
                    permanent: false,
                    retry_after: Some(Duration::from_secs(120)),
                })
            } else {
                Ok(())
            }
        }),
    );
    let ev = enqueue(&t, &[&d]).await;
    let w = Stepper::new(&t, fake.clone());
    assert_eq!(w.step(&t).await, 1);
    let row = status(&t, ev, &d).await;
    assert_eq!(row.status, DeliveryStatus::Retrying);
    let wait = row.next_attempt_at.expect("next") - row.last_attempt_at.expect("last");
    assert_eq!(
        wait.num_seconds(),
        120,
        "Retry-After beats the 10 s back-off"
    );
    t.app.clock.advance(TimeDelta::seconds(119));
    assert_eq!(w.step(&t).await, 0);
    t.app.clock.advance(TimeDelta::seconds(1));
    assert_eq!(w.step(&t).await, 1);
    assert_eq!(fake.sent().len(), 2);
    assert_eq!(status(&t, ev, &d).await.status, DeliveryStatus::Delivered);
    t.finish().await;
}

#[tokio::test]
async fn a_permanent_failure_is_not_retried_and_does_not_hold_up_others() {
    let mut t = setup().await;
    let bad = t.webhook("bad", "https://hooks.example/SECRET-p").await;
    let good = t.webhook("good", "https://hooks.example/SECRET-g").await;
    let off = t.webhook("off", "https://hooks.example/SECRET-o").await;
    let gone = t.webhook("gone", "https://hooks.example/SECRET-x").await;
    let v = t.version("destination", &off).await;
    let r = t
        .admin
        .patch(
            &format!("/api/v1/destinations/{off}"),
            serde_json::json!({"version": v, "enabled": false}),
        )
        .await;
    assert_eq!(r.status, axum::http::StatusCode::OK, "{}", r.text);
    let fake = Fake::new(
        t.app.clock.clone(),
        Box::new(|name, _| {
            if name == "bad" {
                Err(SendError::permanent("HTTP 404: no such hook"))
            } else {
                Ok(())
            }
        }),
    );
    let ev = enqueue(&t, &[&bad, &good, &off, &gone]).await;
    // Deleted after the event was stored: its deliveries go with it (they would have nowhere
    // to go), and the others are untouched.
    let v = t.version("destination", &gone).await;
    let r = t
        .admin
        .delete(&format!("/api/v1/destinations/{gone}?version={v}"))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let s = start(t, &[(fake.clone(), config())]);
    s.run_for(120).await;
    let names: Vec<String> = fake.sent().into_iter().map(|x| x.0).collect();
    assert_eq!(names.iter().filter(|n| *n == "bad").count(), 1, "{names:?}");
    assert_eq!(
        names.iter().filter(|n| *n == "good").count(),
        1,
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n == "off"), "disabled: not sent");
    let row = status(&s.t, ev, &bad).await;
    assert_eq!(row.status, DeliveryStatus::Exhausted);
    assert_eq!(row.attempts, 1);
    assert_eq!(
        status(&s.t, ev, &good).await.status,
        DeliveryStatus::Delivered
    );
    let row = status(&s.t, ev, &off).await;
    assert_eq!(row.status, DeliveryStatus::Exhausted);
    assert_eq!(
        row.last_error.as_deref(),
        Some("the destination is disabled")
    );
    assert!(matches!(
        s.t.app
            .state
            .store
            .notifications()
            .delivery(ev, DestinationId(Uuid::parse_str(&gone).expect("id")))
            .await,
        Err(probeward_store::Error::NotFound { .. })
    ));
    assert!(!names.iter().any(|n| n == "gone"));
    s.finish().await;
}

#[tokio::test]
async fn an_expired_lease_is_taken_over_and_the_late_result_discarded() {
    let mut t = setup().await;
    let d = t.webhook("ops", "https://hooks.example/SECRET-l").await;
    let ev = enqueue(&t, &[&d]).await;
    let store = t.app.state.store.clone();
    // A worker that claimed the delivery and then went silent (crashed, or stuck).
    let now = t.app.clock.now();
    let stale = store
        .notifications()
        .claim_due(now, 10, Duration::from_secs(60))
        .await
        .expect("claim");
    assert_eq!(stale.len(), 1);
    assert!(
        store
            .notifications()
            .claim_due(now, 10, Duration::from_secs(60))
            .await
            .expect("claim")
            .is_empty(),
        "a held claim is not handed out twice"
    );
    let fake = Fake::new(t.app.clock.clone(), Box::new(|_, _| Ok(())));
    let s = start(t, &[(fake.clone(), config())]);
    s.run_for(30).await;
    assert!(fake.sent().is_empty(), "the lease still holds");
    s.run_for(40).await;
    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, ev.to_string());
    assert_eq!(sent[0].2, 2, "the takeover is the second attempt");
    assert_eq!(status(&s.t, ev, &d).await.status, DeliveryStatus::Delivered);
    // The first worker wakes up and reports: its claim is gone, so nothing changes.
    let late = store
        .notifications()
        .record_claim_failure(&stale[0], s.t.app.clock.now(), "late", None)
        .await
        .expect("record");
    assert!(!late);
    assert_eq!(status(&s.t, ev, &d).await.status, DeliveryStatus::Delivered);
    s.finish().await;
}

#[tokio::test]
async fn two_racing_workers_send_each_delivery_once() {
    let mut t = setup().await;
    let a = t.webhook("a", "https://hooks.example/SECRET-ra").await;
    let b = t.webhook("b", "https://hooks.example/SECRET-rb").await;
    let mut events = Vec::new();
    for _ in 0..40 {
        events.push(enqueue(&t, &[&a, &b]).await);
    }
    let f1 = Fake::new(t.app.clock.clone(), Box::new(|_, _| Ok(())));
    let f2 = Fake::new(t.app.clock.clone(), Box::new(|_, _| Ok(())));
    let s = start(t, &[(f1.clone(), config()), (f2.clone(), config())]);
    let (a1, a2) = (f1.clone(), f2.clone());
    s.t.until("every delivery", || async {
        a1.sent().len() + a2.sent().len() >= 80
    })
    .await;
    s.run_for(5).await;
    let mut seen: HashMap<(String, String), u32> = HashMap::new();
    for (name, ev, _, _) in f1.sent().into_iter().chain(f2.sent()) {
        *seen.entry((name, ev)).or_default() += 1;
    }
    assert_eq!(seen.len(), 80);
    assert_eq!(
        s.health
            .delivered
            .load(std::sync::atomic::Ordering::Relaxed),
        80,
        "and each recorded once"
    );
    assert!(seen.values().all(|n| *n == 1), "{seen:?}");
    assert!(
        !f1.sent().is_empty() && !f2.sent().is_empty(),
        "both workers took a share ({} / {})",
        f1.sent().len(),
        f2.sent().len()
    );
    for ev in events {
        assert_eq!(status(&s.t, ev, &a).await.status, DeliveryStatus::Delivered);
        assert_eq!(status(&s.t, ev, &b).await.status, DeliveryStatus::Delivered);
    }
    s.finish().await;
}

#[tokio::test]
async fn pending_deliveries_resume_after_a_restart() {
    let mut t = setup().await;
    let d = t.webhook("ops", "https://hooks.example/SECRET-s").await;
    let ev = enqueue(&t, &[&d]).await;
    // First run: the receiver is down.
    let down = Fake::new(t.app.clock.clone(), Box::new(|_, _| Err(transient())));
    let s = start(t, &[(down.clone(), config())]);
    s.run_for(3).await;
    assert_eq!(down.sent().len(), 1);
    let _ = s.stop.send(true);
    for h in s.tasks {
        let _ = h.await;
    }
    let t = s.t;
    assert_eq!(status(&t, ev, &d).await.status, DeliveryStatus::Retrying);
    // A new worker after the restart picks it up when it falls due.
    let up = Fake::new(t.app.clock.clone(), Box::new(|_, _| Ok(())));
    let s = start(t, &[(up.clone(), config())]);
    s.run_for(20).await;
    let sent = up.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, ev.to_string());
    assert_eq!(sent[0].2, 2);
    assert_eq!(status(&s.t, ev, &d).await.status, DeliveryStatus::Delivered);
    s.finish().await;
}
