//! What survives a crash: a snapshot is never stored ahead of the incidents and notifications
//! the engine produced before it, so a restart cannot believe a page went out that never did.

use crate::harness::{Behave, Rt};
use chrono::TimeDelta;
use probeward_model::FailureKind;
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn a_crash_while_the_journal_is_held_back_does_not_lose_the_page() {
    held_back_then_restarted(false).await;
}

/// At shutdown the last snapshot waits behind the journal too; one that cannot drain in time
/// leaves the older snapshot in place.
#[tokio::test]
async fn a_shutdown_the_journal_cannot_drain_saves_no_newer_snapshot() {
    held_back_then_restarted(true).await;
}

async fn held_back_then_restarted(graceful: bool) {
    let mut t = Rt::new().await;
    let dest = t.webhook("ops", "https://hooks.example/CRASH").await;
    let g = t.group("Web").await;
    t.settings("group", &g, json!({"notify": [{"destination": dest}]}))
        .await;
    let d = t
        .device(json!({"type": "group", "id": g}), "web1", "192.0.2.80")
        .await;
    t.sensor(&d, "http_status", "HTTP", json!({"path": "/"}))
        .await;
    t.script.set("192.0.2.80", "http_status", Behave::Up(1.0));
    t.start().await;
    t.advance(31).await;

    // Hold every incident write back: another session locks the table, so the journal waits
    // on it, while everything else, snapshots included, can still be written.
    let pool = t.app.state.store.pool().clone();
    let mut lock = pool.begin().await.expect("tx");
    sqlx::query("LOCK TABLE incidents IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .expect("lock");

    t.script.set(
        "192.0.2.80",
        "http_status",
        Behave::Fail(FailureKind::Unreachable, "connection refused"),
    );
    // No settle here: it waits for the journal, which is what is held back.
    for _ in 0..150 {
        t.app.clock.advance(TimeDelta::seconds(1));
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    // Long enough for several snapshots to have been taken and, before the fix, stored.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Stop. Then end the waiting journal statement, so it cannot finish after the fact, and
    // release the lock.
    let rt = t.rt.take().expect("running");
    if graceful {
        rt.shutdown().await;
    } else {
        rt.kill();
    }
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND wait_event_type = 'Lock'
           AND pid <> pg_backend_pid()",
    )
    .execute(&mut *lock)
    .await
    .expect("terminate");
    lock.rollback().await.expect("unlock");
    let opened: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_events WHERE event_type = 'opened'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(opened, 0, "nothing was written before the crash");

    // Restart from what is stored: the page must still go out.
    t.start().await;
    let tr = t.transport.clone();
    for _ in 0..200 {
        if !tr.of_type("opened").is_empty() {
            break;
        }
        t.advance(2).await;
    }
    assert!(
        !tr.of_type("opened").is_empty(),
        "the opening page was lost: {:?}",
        tr.sent()
    );
    t.advance(60).await;
    let opened: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_events WHERE event_type = 'opened'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(opened, 1, "exactly one opening event in the outbox");
    assert_eq!(t.open_incidents().await.len(), 1);
    t.finish().await;
}
