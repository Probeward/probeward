//! Periodic upkeep: scan partitions ahead of time, retention, and expiry of sessions, login
//! throttling, finished notifications, Warden sessions and old discovery jobs.
//!
//! [`run_once`] takes `now` from the caller so it can be tested against any date; the
//! periodic task takes it from the injected clock.

use crate::state::AppState;
use chrono::TimeDelta;
use probeward_model::Timestamp;
use probeward_store::metrics::MetricsStore;
use probeward_store::metrics::rollup::{RollupConfig, RollupStore};
use std::time::Duration;
use tokio::sync::watch;

/// Days of scan partitions kept ready ahead of today.
pub const PARTITIONS_AHEAD: u32 = 3;
/// Finished discovery jobs are kept this long.
pub const DISCOVERY_RETENTION: TimeDelta = TimeDelta::days(30);
/// Login throttling forgets a key after this long without failures.
pub const THROTTLE_RETENTION: TimeDelta = TimeDelta::days(1);
pub const EVERY: Duration = Duration::from_secs(15 * 60);
/// Windows folded per level in one pass. A first run over a month of raw history needs about
/// 720 hourly windows; the loop in [`run`] repeats at once while a pass reports it is behind.
pub const ROLLUP_CHUNKS_PER_PASS: u32 = 96;
/// Pause before the next pass while the rollup job is catching up.
pub const CATCH_UP_PAUSE: Duration = Duration::from_secs(5);

/// What one pass did. Each step runs even when an earlier one fails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub partitions_created: Vec<String>,
    pub partitions_dropped: Vec<String>,
    pub rollup_partitions_dropped: Vec<String>,
    /// Late 5-minute buckets recomputed this pass.
    pub rollup_late_buckets: u64,
    /// The rollup job has not reached the present yet.
    pub rollup_behind: bool,
    pub timeline_pruned: u64,
    pub audit_pruned: u64,
    pub notifications_pruned: u64,
    pub sensor_events_pruned: u64,
    pub warden_sessions_pruned: u64,
    /// Warden sessions ended because their deadline passed.
    pub warden_sessions_overdue: usize,
    pub sessions_expired: u64,
    pub throttles_expired: u64,
    pub discovery_jobs_pruned: u64,
    pub tokens_expired: u64,
    pub errors: Vec<String>,
}

pub async fn run_once(state: &AppState, now: Timestamp) -> Report {
    let mut r = Report::default();
    let store = &state.store;
    let settings = store.settings();
    let err = |what: &str, e: probeward_store::Error| {
        tracing::warn!(error = %e, what, "housekeeping step failed");
        format!("{what}: {e}")
    };

    match state.metrics.ensure_partitions(now, PARTITIONS_AHEAD).await {
        Ok(p) => r.partitions_created = p,
        Err(e) => r.errors.push(err("scan partitions", e)),
    }
    // Rollups run before raw expiry, so a day of scans is folded before its partition goes.
    let rollup_cfg = match (
        settings.rollup_5m_retention_days().await,
        settings.rollup_1h_retention_days().await,
    ) {
        (Ok(a), Ok(b)) => Some(RollupConfig {
            retention_5m_days: a,
            retention_1h_days: b,
        }),
        (Err(e), _) | (_, Err(e)) => {
            r.errors.push(err("rollup retention setting", e));
            None
        }
    };
    if let Some(cfg) = rollup_cfg {
        match state
            .metrics
            .run_rollups(now, cfg, ROLLUP_CHUNKS_PER_PASS)
            .await
        {
            Ok(rep) => {
                r.rollup_late_buckets = rep.late_buckets;
                r.rollup_behind = rep.behind;
            }
            Err(e) => r.errors.push(err("rollups", e)),
        }
        match state.metrics.expire_rollups(now, cfg).await {
            Ok(rep) => r.rollup_partitions_dropped = rep.dropped,
            Err(e) => r.errors.push(err("rollup retention", e)),
        }
    }
    match settings.raw_retention_days().await {
        Ok(days) => match state.metrics.expire(now, days).await {
            Ok(rep) => r.partitions_dropped = rep.dropped,
            Err(e) => r.errors.push(err("raw retention", e)),
        },
        Err(e) => r.errors.push(err("raw retention setting", e)),
    }
    match settings.timeline_retention_days().await {
        Ok(days) => {
            let cutoff = now - TimeDelta::days(i64::from(days));
            match store.timeline().prune_before(cutoff).await {
                Ok(n) => r.timeline_pruned = n,
                Err(e) => r.errors.push(err("timeline retention", e)),
            }
            // The messages receiver sensors kept follow the timeline too.
            match store.sensor_events().prune_before(cutoff).await {
                Ok(n) => r.sensor_events_pruned = n,
                Err(e) => r.errors.push(err("sensor event retention", e)),
            }
            // Finished notifications follow the timeline that describes them.
            match store.notifications().prune_before(cutoff).await {
                Ok(n) => r.notifications_pruned = n,
                Err(e) => r.errors.push(err("notification retention", e)),
            }
            // So do finished Warden sessions, whose start and end the timeline records.
            match store
                .maintenance_sessions()
                .prune_finished_before(cutoff)
                .await
            {
                Ok(n) => r.warden_sessions_pruned = n,
                Err(e) => r.errors.push(err("Warden session retention", e)),
            }
        }
        Err(e) => r.errors.push(err("timeline retention setting", e)),
    }
    match settings.audit_retention_days().await {
        Ok(days) => {
            let cutoff = now - TimeDelta::days(i64::from(days));
            match store.audit().prune_before(cutoff).await {
                Ok(n) => r.audit_pruned = n,
                Err(e) => r.errors.push(err("audit retention", e)),
            }
        }
        Err(e) => r.errors.push(err("audit retention setting", e)),
    }
    match crate::wardens::sweep(store, &state.events, now).await {
        Ok(n) => r.warden_sessions_overdue = n,
        Err(e) => r.errors.push(err("Warden session deadlines", e)),
    }
    match store.sessions().purge_expired(now).await {
        Ok(n) => r.sessions_expired = n,
        Err(e) => r.errors.push(err("sessions", e)),
    }
    match store
        .login_throttle()
        .purge_older_than(now - THROTTLE_RETENTION)
        .await
    {
        Ok(n) => r.throttles_expired = n,
        Err(e) => r.errors.push(err("login throttling", e)),
    }
    match store
        .discovery()
        .prune_ended_before(now - DISCOVERY_RETENTION)
        .await
    {
        Ok(n) => r.discovery_jobs_pruned = n,
        Err(e) => r.errors.push(err("discovery jobs", e)),
    }
    match store.api_tokens().expired_unaudited(now, 500).await {
        Ok(tokens) => {
            for t in tokens {
                match crate::auth::api_token::audit_expiry(state, &t).await {
                    Ok(()) => r.tokens_expired += 1,
                    Err(e) => r
                        .errors
                        .push(format!("api token expiry: {}", e.detail.message)),
                }
            }
        }
        Err(e) => r.errors.push(err("api token expiry", e)),
    }
    if !r.rollup_partitions_dropped.is_empty() {
        tracing::info!(dropped = ?r.rollup_partitions_dropped, "rollup retention dropped partitions");
    }
    if !r.partitions_dropped.is_empty() || r.timeline_pruned + r.audit_pruned > 0 {
        tracing::info!(
            dropped = ?r.partitions_dropped,
            timeline = r.timeline_pruned,
            audit = r.audit_pruned,
            "housekeeping removed data past retention"
        );
    }
    r
}

/// Once at start, then every [`EVERY`] (real time: it is upkeep, not monitoring logic).
pub async fn run(state: AppState, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        // While the rollup job is far behind (the first run over existing history), keep going
        // without waiting a whole interval.
        loop {
            let report = run_once(&state, state.clock.now()).await;
            if !report.rollup_behind {
                break;
            }
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(CATCH_UP_PAUSE) => {}
            }
        }
    }
}
