//! Scenario tests for push sensors: a job that reports on time, late, stops reporting, reports a
//! failure and recovers, pushes during a pause, and pushes while a dependency suppresses it.
//!
//! A push is the poll result of a sensor that is never polled. The sensor's interval is the
//! interval its sender is expected to report at; `grace` is how long after that it may still be
//! late. Everything else (limits, the failure count, incidents, suppression) is the ordinary
//! machinery.

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    ConfigError, Effect, EventKind, Input, NodeRef, Rejection, UnknownReason, validate_config,
};
use probeward_model::{
    ChannelValue, FailureKind, Freshness, Health, Limits, Pause, PollOutcome, SensorId, Timestamp,
    UserId,
};
use uuid::Uuid;

const INTERVAL: u32 = 60;
const GRACE: u64 = 20;

/// One device with a push sensor and nothing else, reporting every minute, failure count 2.
fn one_job(stale_is_failure: bool) -> (TreeBuilder, SensorId, probeward_model::ProbeId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "batch host");
    let job = t.push_sensor(dev, GRACE, stale_is_failure);
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 600);
    (t, job, probe)
}

fn push(sim: &mut Sim, sensor: SensorId, outcome: PollOutcome) -> Vec<Effect> {
    let at = sim.now;
    sim.input(Input::Pushed {
        sensor,
        at,
        outcome,
    })
}

fn push_ok(sim: &mut Sim, sensor: SensorId) {
    push(sim, sensor, ok());
}

fn push_value(sim: &mut Sim, sensor: SensorId, key: &str, v: f64) {
    push(sim, sensor, ok_value(key, v));
}

fn freshness(sim: &Sim, s: SensorId) -> Freshness {
    sim.engine.sensor_status(s).map(|x| x.freshness).unwrap()
}

fn reason(sim: &Sim, s: SensorId) -> Option<UnknownReason> {
    sim.engine.sensor_status(s).and_then(|x| x.unknown_reason)
}

fn samples(sim: &Sim, s: SensorId) -> Vec<(bool, bool)> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) if r.sensor == s => Some((r.outcome.is_ok(), r.replayed)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_job_that_reports_on_time_stays_fresh_and_is_never_polled() {
    let (t, job, _) = one_job(true);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    for _ in 0..120 {
        // A little early, a little late, always inside interval plus grace.
        sim.run_for(secs(INTERVAL as i64 + 15));
        assert_eq!(freshness(&sim, job), Freshness::Fresh);
        push_ok(&mut sim, job);
    }
    assert!(
        sim.polls_of(job).is_empty(),
        "a push sensor is never polled"
    );
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    assert_eq!(samples(&sim, job).len(), 121);
    assert!(samples(&sim, job).iter().all(|s| *s == (true, false)));
    check_invariants(&sim);
}

#[test]
fn a_late_report_goes_stale_with_a_reason_and_is_fresh_again_after_the_next_one() {
    let (t, job, _) = one_job(false);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    let last = sim.now;
    // Inside interval plus grace: nothing.
    sim.run_for(secs(INTERVAL as i64 + GRACE as i64 - 1));
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    sim.run_for(secs(2));
    assert_eq!(freshness(&sim, job), Freshness::Unknown);
    assert_eq!(
        reason(&sim, job),
        Some(UnknownReason::Stale {
            last_result: Some(last)
        })
    );
    // Without the failure option a silent sensor never opens an incident, however long.
    sim.run_for(secs(6 * 3600));
    assert_eq!(freshness(&sim, job), Freshness::Unknown);
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    assert!(
        samples(&sim, job).len() == 1,
        "silence is not recorded as a result"
    );
    // The job comes back.
    push_ok(&mut sim, job);
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    assert_eq!(reason(&sim, job), None);
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    check_invariants(&sim);
}

#[test]
fn a_job_that_stops_reporting_opens_an_incident_after_the_failure_count_and_recovers_when_it_reports()
 {
    let (t, job, _) = one_job(true);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    let last = sim.now;
    let window = INTERVAL as i64 + GRACE as i64;
    // One silent window: a failed poll, visible, not yet an incident (failure count is 2).
    sim.run_until(last + secs(window + 1));
    assert_eq!(freshness(&sim, job), Freshness::CollectionFailure);
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    // The second silent window follows one interval later, not a full window.
    sim.run_until(last + secs(window + INTERVAL as i64 - 1));
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    sim.run_until(last + secs(window + INTERVAL as i64 + 1));
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    // Silence goes on: the incident stays one incident, with its ordinary repeats.
    sim.run_for(secs(3600));
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    assert!(sim.pages(EventKind::Repeated, job) >= 5);
    // The missed windows are in the history as failed polls.
    let failed = samples(&sim, job).iter().filter(|s| !s.0).count();
    assert!(failed >= 60, "{failed} failed samples");
    // The job reports at last.
    push_ok(&mut sim, job);
    assert_eq!(sim.pages(EventKind::Recovered, job), 1);
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    // And is held to its schedule again from now on.
    sim.run_for(secs(window - 5));
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    check_invariants(&sim);
}

#[test]
fn a_reported_failure_counts_like_a_failed_poll_and_a_good_report_recovers() {
    let (t, job, _) = one_job(false);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    sim.run_for(secs(60));
    // One bad report is below the failure count: Down is visible, nobody is paged.
    push(&mut sim, job, down_verdict());
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Down)
    );
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    // A good one resets the count.
    sim.run_for(secs(60));
    push_ok(&mut sim, job);
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Up)
    );
    sim.run_for(secs(60));
    push(&mut sim, job, down_verdict());
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    // A job that crashed and says so is a failed poll, the same way.
    sim.run_for(secs(60));
    push(
        &mut sim,
        job,
        PollOutcome::failed(FailureKind::Protocol, "exit code 2"),
    );
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    assert_eq!(freshness(&sim, job), Freshness::CollectionFailure);
    // Recovery: exactly one page, and only one open incident ever.
    sim.run_for(secs(60));
    push_ok(&mut sim, job);
    assert_eq!(sim.pages(EventKind::Recovered, job), 1);
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    check_invariants(&sim);
}

#[test]
fn limits_apply_to_pushed_channels_like_to_polled_ones() {
    let (mut t, job, _) = one_job(false);
    t.limits(
        job,
        "rows",
        Limits {
            warn_max: Some(100.0),
            error_max: Some(1000.0),
            ..Limits::default()
        },
    );
    let mut sim = Sim::new(t.build(start()), start());
    push_value(&mut sim, job, "rows", 50.0);
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Up)
    );
    sim.run_for(secs(60));
    push_value(&mut sim, job, "rows", 500.0);
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Warning)
    );
    sim.run_for(secs(60));
    push_value(&mut sim, job, "rows", 5000.0);
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Down)
    );
    sim.run_for(secs(60));
    push_value(&mut sim, job, "rows", 5000.0);
    // Two reports over the error limit in a row: the failure count is reached.
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    // A channel without limits never affects health.
    sim.run_for(secs(60));
    push_value(&mut sim, job, "other", 9e9);
    assert_eq!(sim.pages(EventKind::Recovered, job), 1);
}

fn pause_sensor(t: &mut TreeBuilder, s: SensorId, until: Timestamp) {
    t.settings(NodeRef::Sensor(s)).pause = Some(Pause {
        until: Some(until),
        by: Some(UserId(Uuid::from_u128(1))),
        reason: Some("maintenance".into()),
    });
}

#[test]
fn reports_during_a_pause_are_kept_as_history_and_change_nothing() {
    let (mut t, job, _) = one_job(true);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    sim.run_for(secs(30));
    let until = sim.now + secs(3600);
    pause_sensor(&mut t, job, until);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    // Failing reports during the pause: recorded, not counted, nobody paged.
    for _ in 0..5 {
        sim.run_for(secs(60));
        push(&mut sim, job, down_verdict());
    }
    assert_eq!(
        samples(&sim, job),
        vec![(true, true); 5],
        "kept as replayed history"
    );
    let st = sim.engine.sensor_status(job).unwrap();
    assert!(st.handling.paused);
    assert_eq!(st.health, Some(Health::Up));
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    // Silence during a pause is not a failure either, however long it lasts.
    sim.run_until(until - secs(1));
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    // The pause ends: the sensor waits for a report instead of being polled, and its sender
    // gets a full window.
    sim.run_until(until + secs(1));
    assert_eq!(freshness(&sim, job), Freshness::Unknown);
    assert_eq!(
        reason(&sim, job),
        Some(UnknownReason::AwaitingPollAfterPause)
    );
    sim.run_for(secs(INTERVAL as i64 + GRACE as i64 - 5));
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    push_ok(&mut sim, job);
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    assert!(sim.polls_of(job).is_empty());
    check_invariants(&sim);
}

#[test]
fn a_failing_report_is_suppressed_while_the_devices_master_check_is_down() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "batch host");
    let ping = t.sensor(dev, "ping");
    let job = t.push_sensor(dev, GRACE, false);
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    let back = start() + secs(1800);
    sim.script(
        ping,
        Script::fail_between(start() + secs(100), back, FailureKind::Timeout),
    );
    push_ok(&mut sim, job);
    sim.run_until(start() + secs(300));
    // The host is dead and so is its job: both report failure. The page is for the host.
    for _ in 0..5 {
        push(&mut sim, job, down_verdict());
        sim.run_for(secs(60));
    }
    assert_eq!(sim.pages(EventKind::Opened, ping), 1);
    assert_eq!(
        sim.pages(EventKind::Opened, job),
        0,
        "suppressed by the master check"
    );
    let by = suppressions(&sim, job);
    assert_eq!(by.len(), 1, "one timeline entry with the reason");
    assert_eq!(by[0].0, ping);
    // The host comes back; the job's next good report lifts the suppression, with no page.
    sim.run_until(back + secs(120));
    assert_eq!(sim.pages(EventKind::Recovered, ping), 1);
    push_ok(&mut sim, job);
    assert_eq!(sim.pages(EventKind::Opened, job), 0);
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().health,
        Some(Health::Up)
    );
    // Once the host is healthy, a failing job pages on its own count, which is 2.
    sim.run_for(secs(60));
    push(&mut sim, job, down_verdict());
    sim.run_for(secs(60));
    push(&mut sim, job, down_verdict());
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
    check_invariants(&sim);
}

#[test]
fn nothing_can_depend_on_a_push_sensor() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "h");
    let job = t.push_sensor(dev, GRACE, false);
    let http = t.sensor(dev, "http_status");
    t.master(dev, job);
    t.sensor_depends_on(http, job);
    let errors = validate_config(&t.build(start())).unwrap_err();
    let pushed = errors
        .iter()
        .filter(|e| matches!(e, ConfigError::PushNotPollable { sensor, .. } if *sensor == job))
        .count();
    assert_eq!(pushed, 2, "{errors:?}");
}

#[test]
fn a_report_for_a_sensor_that_is_not_a_push_sensor_is_refused() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "h");
    let ping = t.sensor(dev, "ping");
    let mut sim = Sim::new(t.build(start()), start());
    let effects = push(&mut sim, ping, ok());
    assert!(effects.contains(&Effect::ControlRejected(Rejection::UnknownSensor)));
    let ghost = SensorId(Uuid::from_u128(99));
    let effects = push(&mut sim, ghost, ok());
    assert!(effects.contains(&Effect::ControlRejected(Rejection::UnknownSensor)));
}

#[test]
fn a_restart_gives_the_sender_a_full_window_instead_of_failing_it_at_once() {
    let (t, job, _) = one_job(true);
    let mut sim = Sim::new(t.build(start()), start());
    push_ok(&mut sim, job);
    sim.run_for(secs(30));
    // The core is down for three hours; the job kept trying and failed to reach it.
    let back = sim.now + secs(3 * 3600);
    sim.restart(t.build(back), back);
    sim.clear_log();
    sim.run_for(secs(INTERVAL as i64 + GRACE as i64 - 5));
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    assert_ne!(freshness(&sim, job), Freshness::CollectionFailure);
    push_ok(&mut sim, job);
    assert_eq!(freshness(&sim, job), Freshness::Fresh);
    // Silence after the restart is counted from the restart on.
    sim.run_for(secs(400));
    assert_eq!(sim.pages(EventKind::Opened, job), 1);
}

#[test]
fn many_values_in_one_report_all_become_samples_with_their_keys() {
    let (t, job, _) = one_job(false);
    let mut sim = Sim::new(t.build(start()), start());
    let outcome = PollOutcome::Ok {
        channels: vec![
            ChannelValue::new("rows", 10.0),
            ChannelValue::new("duration_s", 2.5),
        ],
        verdict: None,
        message: Some("nightly export done".into()),
        descriptors: Box::default(),
        events: Box::default(),
    };
    push(&mut sim, job, outcome);
    let recorded: Vec<_> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(recorded.len(), 1);
    assert!(
        recorded[0].poll.is_none(),
        "no poll id: nothing was started"
    );
    let view = sim.engine.sensor(job).unwrap();
    let keys: Vec<_> = view
        .last_good
        .unwrap()
        .channels
        .iter()
        .map(|c| c.key.0.clone())
        .collect();
    assert_eq!(keys, ["rows", "duration_s"]);
}
