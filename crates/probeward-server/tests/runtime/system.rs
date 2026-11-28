//! The heartbeat, `GET /system/status` and housekeeping.

use crate::harness::Rt;
use axum::http::StatusCode;
use chrono::TimeDelta;
use probeward_server::clock::Clock as _;
use probeward_server::runtime::Shared;
use probeward_server::runtime::health::{DeliveryOverdue, HeartbeatState, LoopHealth};
use probeward_server::runtime::heartbeat::Heartbeat;
use probeward_server::runtime::housekeeping;
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
use probeward_store::{Actor, NewAuditEntry, NewTimelineEntry, TimelineKind};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A heartbeat receiver: counts GETs on a secret path.
async fn receiver() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let app = axum::Router::new().route(
        "/ping/HB-SECRET-TOKEN",
        axum::routing::get(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("{base}/ping/HB-SECRET-TOKEN"), hits)
}

async fn configure(t: &mut Rt, url: &str) {
    let r = t
        .admin
        .patch(
            "/api/v1/settings",
            json!({"heartbeat": {"url": url, "interval_secs": 60}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains("HB-SECRET-TOKEN"), "{}", r.text);
}

/// The runtime's shared state with the loop or the delivery worker swapped for one that has
/// stopped, to show what the heartbeat does when either dies.
fn with(shared: &Shared, loop_health: Arc<LoopHealth>, fresh_delivery: bool) -> Arc<Shared> {
    Arc::new(Shared {
        state: shared.state.clone(),
        loop_health,
        delivery: if fresh_delivery {
            Arc::default()
        } else {
            shared.delivery.clone()
        },
        delivery_config: shared.delivery_config.clone(),
        overdue: Arc::new(DeliveryOverdue::default()),
        heartbeat: HeartbeatState::default(),
        last_heartbeat: Mutex::new(None),
        settings_changed: tokio::sync::Notify::new(),
        sample_capacity: shared.sample_capacity,
    })
}

#[tokio::test]
async fn the_heartbeat_is_sent_only_while_the_core_can_alert() {
    let (url, hits) = receiver().await;
    let mut t = Rt::new().await;
    t.start().await;
    t.advance(2).await;

    // Not configured: nothing sent, the status says why, and still answers.
    let shared = t.runtime().shared();
    let hb = Heartbeat::new(shared.clone()).expect("client");
    hb.once().await;
    let s = t.admin.get("/api/v1/system/status").await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.text);
    let h = &s.json["runtime"]["heartbeat"];
    assert_eq!(h["configured"], false, "{}", s.text);
    assert_eq!(h["withheld_reason"], "no heartbeat URL is configured");

    // Healthy: sent.
    configure(&mut t, &url).await;
    hb.once().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let s = t.admin.get("/api/v1/system/status").await;
    let h = &s.json["runtime"]["heartbeat"];
    assert_eq!(h["configured"], true, "{}", s.text);
    assert!(h["last_success_at"].is_string(), "{}", s.text);
    assert!(h["withheld_reason"].is_null(), "{}", s.text);
    assert_eq!(
        h["url_masked"],
        url.split("/ping")
            .next()
            .map(|b| format!("{b}/…"))
            .expect("base")
    );
    assert!(!s.text.contains("HB-SECRET-TOKEN"), "{}", s.text);

    // The loop stalled: withheld, with the reason.
    let stalled = Arc::new(LoopHealth::default());
    stalled.alive.store(true, Ordering::Relaxed);
    stalled.iteration(t.app.clock.now() - TimeDelta::minutes(5), 0);
    let hb_stalled = Heartbeat::new(with(&shared, stalled, false)).expect("client");
    hb_stalled.once().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "withheld");
    let reason = hb_stalled.shared.heartbeat.get().withheld_reason;
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.starts_with("the engine loop has not run for")),
        "{reason:?}"
    );

    // The delivery worker stopped: withheld.
    let hb_nodelivery =
        Heartbeat::new(with(&shared, shared.loop_health.clone(), true)).expect("client");
    hb_nodelivery.once().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "withheld");
    let reason = hb_nodelivery.shared.heartbeat.get().withheld_reason;
    assert_eq!(
        reason.as_deref(),
        Some("the delivery worker has not started")
    );

    // Deliveries stuck past their lease: withheld.
    shared.overdue.overdue.store(2, Ordering::Relaxed);
    hb.once().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "withheld");
    let reason = shared.heartbeat.get().withheld_reason;
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("2 notification deliveries are overdue")),
        "{reason:?}"
    );
    let s = t.admin.get("/api/v1/system/status").await;
    assert!(
        s.json["runtime"]["heartbeat"]["withheld_reason"]
            .as_str()
            .is_some_and(|r| r.contains("overdue")),
        "{}",
        s.text
    );
    assert!(
        s.json["runtime"]["heartbeat"]["last_success_at"].is_string(),
        "the last success stays"
    );
    shared.overdue.overdue.store(0, Ordering::Relaxed);

    // The database is down: withheld.
    crate::outages::database_down(&t, true).await;
    hb.once().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "withheld");
    assert_eq!(
        shared.heartbeat.get().withheld_reason.as_deref(),
        Some("the database does not answer")
    );
    crate::outages::database_down(&t, false).await;
    // Back to healthy once the pool reconnects and the worker passes again.
    t.advance(10).await;
    for _ in 0..100 {
        hb.once().await;
        if hits.load(Ordering::SeqCst) == 2 {
            break;
        }
        t.advance(3).await;
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "{:?}",
        shared.heartbeat.get()
    );
    t.finish().await;
}

#[tokio::test]
async fn the_heartbeat_url_is_never_logged_or_shown_in_full() {
    let (_, _) = receiver().await;
    let mut t = Rt::new().await;
    // Nothing listens here: the error must not quote the URL.
    let url = "http://127.0.0.1:9/ping/HB-SECRET-TOKEN?key=HB-SECRET-QUERY";
    configure(&mut t, url).await;
    t.start().await;
    t.advance(2).await;
    let hb = Heartbeat::new(t.runtime().shared()).expect("client");
    hb.once().await;
    let h = t.runtime().shared().heartbeat.get();
    let err = h.last_error.clone().expect("an error");
    assert!(!err.contains("HB-SECRET"), "{err}");
    assert_eq!(h.url_masked.as_deref(), Some("http://127.0.0.1:9/…"));
    let s = t.admin.get("/api/v1/system/status").await;
    assert!(!s.text.contains("HB-SECRET"), "{}", s.text);
    let g = t.admin.get("/api/v1/settings").await;
    assert!(!g.text.contains("HB-SECRET"), "{}", g.text);
    let a = t.admin.get("/api/v1/audit?limit=100").await;
    assert!(
        !a.text.contains("HB-SECRET"),
        "the audit record: {}",
        a.text
    );
    t.finish().await;
}

#[tokio::test]
async fn system_status_reports_the_runtime_without_a_heartbeat() {
    let mut t = Rt::new().await;
    t.start().await;
    t.advance(2).await;
    let s = t.admin.get("/api/v1/system/status").await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.text);
    let rt = &s.json["runtime"];
    assert_eq!(rt["attached"], true, "{}", s.text);
    assert_eq!(rt["engine"]["loop_alive"], true, "{}", s.text);
    assert!(rt["engine"]["last_iteration_at"].is_string(), "{}", s.text);
    assert!(rt["delivery"]["last_pass_at"].is_string(), "{}", s.text);
    assert_eq!(rt["delivery"]["healthy"], true, "{}", s.text);
    t.finish().await;
}

#[tokio::test]
async fn housekeeping_keeps_partitions_ahead_and_expires_old_data() {
    let mut t = Rt::new().await;
    let g = t.group("Servers").await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.10")
        .await;
    let s = t.sensor(&d, "ping", "Ping", json!({})).await;
    let sensor = probeward_model::SensorId(s.parse().expect("id"));
    let state = t.app.state.clone();
    let now = state.clock.now();
    let old = now - TimeDelta::days(40);
    let store = &state.store;
    store
        .settings()
        .set_timeline_retention_days(30, now)
        .await
        .expect("setting");
    store
        .settings()
        .set_audit_retention_days(30, now)
        .await
        .expect("setting");

    // A scan 40 days ago (past the 30-day default) and one today.
    state
        .metrics
        .ensure_partitions(old, 0)
        .await
        .expect("old partition");
    let scan = |ts| Scan {
        sensor_id: sensor,
        ts,
        outcome: ScanOutcome::Ok,
        health: Some(probeward_model::Health::Up),
        duration_ms: 3,
        channels: vec![probeward_model::ChannelValue::new("response_time", 1.0)],
    };
    state
        .metrics
        .ensure_partitions(now, 0)
        .await
        .expect("partition");
    // Each written when it was taken: the store refuses a scan already past retention.
    for ts in [old, now] {
        let rep = state.metrics.insert(ts, &[scan(ts)]).await.expect("insert");
        assert_eq!(rep.inserted, 1, "{rep:?}");
    }
    assert_eq!(
        state
            .metrics
            .latest(sensor, 10)
            .await
            .expect("latest")
            .len(),
        2
    );

    store
        .timeline()
        .append(&[
            NewTimelineEntry::new(old, TimelineKind::Discovery, "old entry"),
            NewTimelineEntry::new(now, TimelineKind::Discovery, "new entry"),
        ])
        .await
        .expect("timeline");
    let audit = |at| NewAuditEntry {
        at,
        actor: Actor::System,
        action: "test.old".into(),
        object_type: "test".into(),
        object_id: None,
        before: None,
        after: None,
        source_ip: None,
    };
    store.audit().append(&audit(old)).await.expect("audit");
    let r = t
        .admin
        .post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.0/30"], "credential_ids": []}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let job =
        probeward_store::DiscoveryJobId(r.json["id"].as_str().expect("id").parse().expect("uuid"));
    store.discovery().start(job, old, 4).await.expect("start");
    store
        .discovery()
        .finish(job, old, probeward_store::DiscoveryStatus::Finished, None)
        .await
        .expect("finish");

    let rep = housekeeping::run_once(&state, now).await;
    assert!(rep.errors.is_empty(), "{rep:?}");
    let ahead = (now + TimeDelta::days(3)).format("%Y%m%d").to_string();
    assert!(
        rep.partitions_created.iter().any(|p| p.contains(&ahead)),
        "three days ahead: {rep:?}"
    );
    let gone = old.format("%Y%m%d").to_string();
    assert!(
        rep.partitions_dropped.iter().any(|p| p.contains(&gone)),
        "the day past retention: {rep:?}"
    );
    let left = state.metrics.latest(sensor, 10).await.expect("latest");
    assert_eq!(left.len(), 1);
    // PostgreSQL keeps microseconds.
    assert_eq!(left[0].ts.timestamp_micros(), now.timestamp_micros());
    assert_eq!(rep.timeline_pruned, 1, "{rep:?}");
    assert!(rep.audit_pruned >= 1, "{rep:?}");
    assert_eq!(rep.discovery_jobs_pruned, 1, "{rep:?}");
    let tl = t.timeline().await;
    assert!(tl.iter().any(|e| e["summary"] == "new entry"));
    assert!(!tl.iter().any(|e| e["summary"] == "old entry"));

    // A second pass has nothing to do.
    let again = housekeeping::run_once(&state, now).await;
    assert!(again.partitions_created.is_empty(), "{again:?}");
    assert!(again.partitions_dropped.is_empty(), "{again:?}");
    assert_eq!(again.timeline_pruned + again.audit_pruned, 0, "{again:?}");

    // Sessions expire: two months on, the admin's login has run out.
    let later = housekeeping::run_once(&state, now + TimeDelta::days(60)).await;
    assert!(later.sessions_expired >= 1, "{later:?}");
    assert!(later.errors.is_empty(), "{later:?}");
    t.finish().await;
}
