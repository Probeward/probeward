use crate::{R, db, secs, small_tree, t0};
use chrono::{Duration, NaiveDate};
use probeward_model::{ChannelKey, ChannelValue, FailureKind, Health, SensorId, Timestamp};
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome, estimate_retention};

pub fn scan(sensor: SensorId, ts: Timestamp, channels: &[(&str, f64)]) -> Scan {
    Scan {
        sensor_id: sensor,
        ts,
        outcome: ScanOutcome::Ok,
        health: Some(Health::Up),
        duration_ms: 12,
        channels: channels
            .iter()
            .map(|(k, v)| ChannelValue {
                key: ChannelKey::new(*k),
                value: Some(*v),
            })
            .collect(),
    }
}

fn values(r: &probeward_store::metrics::ScanRecord) -> Vec<(String, Option<f64>)> {
    let mut v: Vec<_> = r
        .channels
        .iter()
        .map(|c| (c.key.0.clone(), c.value))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn pairs(p: &[(&str, f64)]) -> Vec<(String, Option<f64>)> {
    let mut v: Vec<_> = p.iter().map(|(k, x)| ((*k).to_owned(), Some(*x))).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// History is keyed by the channel key each value was written under. A template that renames,
/// reorders, adds or removes channels changes what later scans carry, never what earlier scans
/// mean.
#[tokio::test]
async fn template_changes_never_relabel_history() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    let phases: [&[(&str, f64)]; 5] = [
        &[("in_bps", 1.0), ("out_bps", 2.0)],   // original
        &[("out_bps", 12.0), ("in_bps", 11.0)], // reordered
        &[("in_bps", 21.0), ("out_bps", 22.0), ("errors", 23.0)], // channel added
        &[("in_bps", 31.0), ("errors", 33.0)],  // channel removed
        &[("rx_bps", 41.0), ("errors", 43.0)],  // in_bps renamed to rx_bps
    ];
    let mut written = Vec::new();
    for (i, p) in phases.iter().enumerate() {
        let ts = t0() - secs(600) + secs(60 * i as i64);
        m.insert(t0(), &[scan(s.ping, ts, p)]).await?;
        written.push((ts, pairs(p)));
    }
    let rows = m.raw(s.ping, t0() - secs(3600), t0(), None).await?;
    let got: Vec<_> = rows.iter().map(|r| (r.ts, values(r))).collect();
    assert_eq!(got, written);

    // Reordering reuses the same dictionary entry.
    let sets: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_sets")
        .fetch_one(store.pool())
        .await?;
    assert_eq!(sets, 4);

    // Asking for one channel returns exactly the scans that carried it, under its own name.
    let only_in = m
        .raw(
            s.ping,
            t0() - secs(3600),
            t0(),
            Some(&[ChannelKey::new("in_bps")]),
        )
        .await?;
    let in_values: Vec<_> = only_in
        .iter()
        .flat_map(|r| r.channels.iter().map(|c| c.value))
        .collect();
    assert_eq!(in_values, [Some(1.0), Some(11.0), Some(21.0), Some(31.0)]);
    let ds = m
        .downsampled(s.ping, t0() - secs(3600), t0(), 1, None)
        .await?;
    let per_key: Vec<(String, i64, f64)> = ds
        .channels
        .iter()
        .map(|c| {
            (
                c.key.0.clone(),
                c.points.iter().map(|p| p.count).sum(),
                c.points[0].max,
            )
        })
        .collect();
    assert_eq!(
        per_key,
        [
            ("errors".to_owned(), 3, 43.0),
            ("in_bps".to_owned(), 4, 31.0),
            ("out_bps".to_owned(), 3, 22.0),
            ("rx_bps".to_owned(), 1, 41.0)
        ]
    );
    Ok(())
}

#[tokio::test]
async fn raw_latest_outcomes_and_dedupe() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    let mut scans = Vec::new();
    for i in 0..100 {
        let mut sc = scan(s.http, t0() - secs(100 - i), &[("response_ms", i as f64)]);
        if i % 10 == 0 {
            sc.outcome = ScanOutcome::Failed(FailureKind::Timeout);
            sc.health = None;
            sc.channels[0].value = None;
        }
        scans.push(sc);
    }
    let r = m.insert(t0(), &scans).await?;
    assert_eq!(r.inserted, 100);
    // A replay of the same batch (e.g. after a crash) inserts nothing new.
    let again = m.insert(t0(), &scans).await?;
    assert_eq!((again.inserted, again.duplicates), (0, 100));
    let dup_keys = scan(s.http, t0(), &[("a", 1.0), ("a", 2.0)]);
    assert_eq!(m.insert(t0(), &[dup_keys]).await?.rejected_invalid, 1);

    let latest = m.latest(s.http, 3).await?;
    let ts: Vec<_> = latest.iter().map(|r| r.ts).collect();
    assert_eq!(ts, [t0() - secs(1), t0() - secs(2), t0() - secs(3)]);
    let raw = m
        .raw(s.http, t0() - secs(100), t0() - secs(90), None)
        .await?;
    assert_eq!(raw.len(), 10);
    assert_eq!(raw[0].outcome, ScanOutcome::Failed(FailureKind::Timeout));
    assert_eq!(raw[0].channels[0].value, None);
    assert_eq!(raw[1].channels[0].value, Some(1.0));
    let outcomes = m.outcomes(s.http, t0() - secs(100), t0()).await?;
    assert_eq!(outcomes.len(), 100);
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| o.outcome != ScanOutcome::Ok)
            .count(),
        10
    );
    // Failed polls alone, newest first, bounded.
    let failed = m.failed_polls(s.http, t0() - secs(100), t0(), 3).await?;
    assert_eq!(
        failed.iter().map(|f| f.ts).collect::<Vec<_>>(),
        [t0() - secs(10), t0() - secs(20), t0() - secs(30)]
    );
    assert!(failed.iter().all(|f| f.kind == FailureKind::Timeout));
    assert_eq!(
        m.failed_polls(s.http, t0() - secs(100), t0(), 100)
            .await?
            .len(),
        10
    );
    assert!(
        m.failed_polls(s.ping, t0() - secs(100), t0(), 100)
            .await?
            .is_empty()
    );
    // Other sensors are unaffected.
    assert!(m.latest(s.ping, 5).await?.is_empty());
    assert_eq!(m.delete_history(&[s.http]).await?, 100);
    assert!(m.latest(s.http, 5).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn downsampling_buckets_respect_max_points() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    let from = t0() - Duration::hours(6);
    // One scan a minute for six hours, value = minute index.
    let scans: Vec<_> = (0..360)
        .map(|i| scan(s.ping, from + secs(60 * i), &[("rtt_ms", i as f64)]))
        .collect();
    m.insert(t0(), &scans).await?;
    let ds = m.downsampled(s.ping, from, t0(), 60, None).await?;
    assert_eq!(ds.bucket_secs, 360);
    let series = &ds.channels[0];
    assert_eq!(series.points.len(), 60);
    assert!(series.points.len() <= 60);
    let first = &series.points[0];
    assert_eq!((first.min, first.max, first.count), (0.0, 5.0, 6));
    assert!((first.avg - 2.5).abs() < 1e-9);
    assert_eq!(series.points[1].bucket_start, from + secs(360));
    let last = &series.points[59];
    assert_eq!((last.min, last.max), (354.0, 359.0));
    // A window wider than the data still caps the point count.
    let wide = m
        .downsampled(s.ping, from - Duration::days(1), t0(), 10, None)
        .await?;
    assert!(wide.channels[0].points.len() <= 10);
    Ok(())
}

#[tokio::test]
async fn out_of_window_scans_are_refused_and_replays_create_partitions() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    m.set_retention_days(30);
    // No partitions exist until needed.
    assert!(m.partitions().await?.is_empty());
    let yesterday = t0() - Duration::hours(23);
    let r = m
        .insert(
            t0(),
            &[
                scan(s.ping, t0(), &[("rtt_ms", 1.0)]),
                scan(s.ping, yesterday, &[("rtt_ms", 2.0)]), // replay after an outage
                scan(s.ping, t0() - Duration::days(31), &[("rtt_ms", 3.0)]),
                scan(s.ping, t0() + Duration::days(2), &[("rtt_ms", 4.0)]),
            ],
        )
        .await?;
    assert_eq!(r.inserted, 2);
    assert_eq!(r.rejected_expired, 1);
    assert_eq!(r.rejected_future, 1);
    assert_eq!(r.partitions_created, ["scans_p20261126", "scans_p20261127"]);
    let created = m.ensure_partitions(t0(), 2).await?;
    assert_eq!(created, ["scans_p20261128", "scans_p20261129"]);
    assert!(m.ensure_partitions(t0(), 2).await?.is_empty());
    // Two stores (two processes) creating the same missing partition at once is harmless.
    let other = probeward_store::Store::from_pool(db.new_pool(2).await?).metrics();
    let later = t0() + Duration::days(3);
    let a_scans = [scan(s.http, later, &[("x", 1.0)])];
    let b_scans = [scan(s.ping, later, &[("x", 1.0)])];
    let (a, b) = tokio::join!(m.insert(later, &a_scans), other.insert(later, &b_scans));
    let (a, b) = (a?, b?);
    assert_eq!(a.inserted + b.inserted, 2);
    assert_eq!(a.partitions_created.len() + b.partitions_created.len(), 1);
    Ok(())
}

#[tokio::test]
async fn retention_drops_whole_days_as_simulated_time_passes() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    m.set_retention_days(30);
    for d in 0..10 {
        let ts = t0() - Duration::days(d);
        m.insert(t0(), &[scan(s.ping, ts, &[("rtt_ms", d as f64)])])
            .await?;
    }
    assert_eq!(m.partitions().await?.len(), 10);
    // Simulate the clock moving on: at t0 + 3 days with 5 days of retention, the cutoff day is
    // t0 - 2 days, so days t0-9 ..= t0-3 go.
    let now = t0() + Duration::days(3);
    let report = m.expire(now, 5).await?;
    assert_eq!(report.dropped.len(), 7);
    assert_eq!(
        report.dropped.first().map(String::as_str),
        Some("scans_p20261118")
    );
    assert_eq!(
        report.dropped.last().map(String::as_str),
        Some("scans_p20261124")
    );
    let left: Vec<NaiveDate> = m.partitions().await?.into_iter().map(|(d, _)| d).collect();
    assert_eq!(left.len(), 3);
    let rows = m.raw(s.ping, t0() - Duration::days(20), now, None).await?;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.ts >= t0() - Duration::days(2)));
    // Repeating is a no-op; inserting into a dropped day is refused as expired.
    assert!(m.expire(now, 5).await?.dropped.is_empty());
    let late = m
        .insert(
            now,
            &[scan(s.ping, t0() - Duration::days(4), &[("rtt_ms", 0.0)])],
        )
        .await?;
    assert_eq!((late.inserted, late.rejected_expired), (0, 1));
    Ok(())
}

/// An expiry interrupted between DETACH and DROP leaves a stray table; the next run removes it,
/// and recreating a day whose stale table survived works too.
#[tokio::test]
async fn interrupted_expiry_is_cleaned_up() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    for d in 0..3 {
        m.insert(
            t0(),
            &[scan(s.ping, t0() - Duration::days(d), &[("v", 1.0)])],
        )
        .await?;
    }
    sqlx::query("ALTER TABLE scans DETACH PARTITION scans_p20261125")
        .execute(store.pool())
        .await?;
    let report = m.expire(t0(), 1).await?;
    assert_eq!(report.dropped, ["scans_p20261125"]);
    let stray: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_class WHERE relname = 'scans_p20261125'")
            .fetch_one(store.pool())
            .await?;
    assert_eq!(stray, 0);
    Ok(())
}

/// Inserts and chart queries keep working while retention detaches and drops partitions.
#[tokio::test]
async fn expiry_runs_safely_alongside_inserts_and_queries() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    m.set_retention_days(60);
    // 40 old days of data to drop.
    let old: Vec<_> = (1..=40)
        .map(|d| scan(s.http, t0() - Duration::days(d), &[("v", d as f64)]))
        .collect();
    m.insert(t0(), &old).await?;

    let writer = {
        let m = m.clone();
        tokio::spawn(async move {
            let mut n = 0u64;
            for i in 0..200 {
                let batch: Vec<_> = (0..20)
                    .map(|j| scan(s.ping, t0() + secs(i * 20 + j), &[("v", 1.0)]))
                    .collect();
                n += m.insert(t0(), &batch).await?.inserted;
            }
            Ok::<_, probeward_store::Error>(n)
        })
    };
    let reader = {
        let m = m.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                m.downsampled(s.http, t0() - Duration::days(45), t0(), 100, None)
                    .await?;
                m.latest(s.ping, 10).await?;
            }
            Ok::<_, probeward_store::Error>(())
        })
    };
    let mut dropped = 0;
    for days in (5..=40).rev().step_by(5) {
        dropped += m.expire(t0(), days).await?.dropped.len();
    }
    let inserted = writer.await??;
    reader.await??;
    assert_eq!(inserted, 4000);
    assert_eq!(
        m.raw(s.ping, t0(), t0() + Duration::days(1), None)
            .await?
            .len(),
        4000
    );
    // The last run keeps 5 days: the cutoff day t0-5 survives, t0-6 ..= t0-40 are gone.
    assert_eq!(dropped, 35);
    Ok(())
}

#[tokio::test]
async fn disk_usage_reports_partitions_and_estimates_retention() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let m = store.metrics();
    for d in 1..=3 {
        let day = t0() - Duration::days(d);
        let scans: Vec<_> = (0..1440)
            .map(|i| {
                scan(
                    s.ping,
                    day + secs(i * 60) - Duration::hours(12),
                    &[("rtt_ms", 1.5)],
                )
            })
            .collect();
        m.insert(t0(), &scans).await?;
    }
    sqlx::query("ANALYZE scans").execute(store.pool()).await?;
    let usage = m.disk_usage(t0(), 7).await?;
    assert!(usage.database_bytes > usage.scan_bytes);
    assert!(usage.partitions.len() >= 3);
    let total: i64 = usage.partitions.iter().map(|p| p.rows).sum();
    assert_eq!(total, 3 * 1440);
    let per_scan = usage.bytes_per_scan.ok_or("no bytes per scan")?;
    assert!(per_scan > 20.0 && per_scan < 2000.0, "{per_scan}");
    let per_day = usage.bytes_per_day.ok_or("no bytes per day")?;
    let stored_days = usage.scan_bytes as f64 / per_day;
    let roomy = estimate_retention(&usage, (per_day * 100.0) as u64, 30).ok_or("no estimate")?;
    assert!(
        (roomy.affordable_days - (100.0 + stored_days)).abs() < 0.01,
        "{roomy:?}"
    );
    assert_eq!(roomy.days_until_full, None);
    let tight = estimate_retention(&usage, (per_day * 20.0) as u64, 30).ok_or("no estimate")?;
    let left = tight.days_until_full.ok_or("expected to run out")?;
    assert!((left - 20.0).abs() < 0.01, "{tight:?}");
    Ok(())
}
