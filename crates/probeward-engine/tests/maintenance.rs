//! Scenario tests for monitoring schedules, notification schedules and maintenance windows.
//! The rules are in `docs/schedules-and-maintenance.md`.

mod common;

use chrono::{TimeZone, Utc};
use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    AckTarget, ConfigError, Effect, EngineState, EventKind, Input, NodeRef, PollReason, Rejection,
    TimelineKind, UnknownReason,
};
use probeward_model::{
    DestinationId, FailureKind, Freshness, IncidentId, LocalTime, MonthDay, NotifyRule, Pause,
    ScheduleChoice, ScheduleId, ScheduleSpec, SensorId, Timestamp, UserId, Weekday, WeeklyRange,
    WindowTiming,
};
use std::time::Duration;
use uuid::Uuid;

const ALICE: UserId = UserId(Uuid::from_u128(0xA11CE));
const ONCALL: DestinationId = DestinationId(Uuid::from_u128(0x0C0C));

/// A minute on the test day, 2026-01-05 (a Monday), in UTC.
fn at(h: u32, m: u32) -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 5, h, m, 0)
        .single()
        .unwrap_or_default()
}

fn utc(y: i32, mo: u32, d: u32, h: u32, m: u32) -> Timestamp {
    Utc.with_ymd_and_hms(y, mo, d, h, m, 0)
        .single()
        .unwrap_or_default()
}

/// One device with a master ping and an HTTP check, polled every minute, paging after three
/// failures and repeating every five minutes.
struct Rig {
    t: TreeBuilder,
    probe: probeward_model::ProbeId,
    dev: probeward_model::DeviceId,
    http: SensorId,
}

fn rig() -> Rig {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 3, 300);
    Rig {
        t,
        probe,
        dev,
        http,
    }
}

fn incidents_opened(sim: &Sim, sensor: SensorId) -> usize {
    sim.effects()
        .filter(|e| match e {
            Effect::IncidentOpened(i) => matches!(
                i.subject,
                probeward_engine::IncidentSubject::Sensor { sensor: s, .. } if s == sensor
            ),
            _ => false,
        })
        .count()
}

fn recovered(sim: &Sim, incident: IncidentId) -> bool {
    sim.effects()
        .any(|e| matches!(e, Effect::IncidentRecovered { incident: i, .. } if *i == incident))
}

fn notify_times(sim: &Sim, kind: EventKind, sensor: SensorId) -> Vec<Timestamp> {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == kind && n.sensor.as_ref().is_some_and(|s| s.id == sensor))
        .map(|n| n.at)
        .collect()
}

/// The sensor paged once, on the result of the `n`th poll that started at or after `from`:
/// after its own failure count, never at once.
fn pages_on_nth_poll(sim: &Sim, sensor: SensorId, from: Timestamp, n: usize) {
    let polls: Vec<Timestamp> = sim
        .polls_of(sensor)
        .into_iter()
        .map(|r| r.started)
        .filter(|t| *t >= from)
        .collect();
    assert!(polls.len() > n, "not enough polls after {from}: {polls:?}");
    let opened = notify_times(sim, EventKind::Opened, sensor);
    assert_eq!(opened.len(), 1, "one opening: {opened:?}");
    assert!(
        opened[0] > polls[n - 1] && opened[0] < polls[n],
        "expected the page on poll {n} after {from}; polls {polls:?}, opened {opened:?}"
    );
}

fn maintenance_entries(sim: &Sim, sensor: SensorId) -> (usize, usize) {
    let tl = sim.timeline_for(sensor);
    let started = tl
        .iter()
        .filter(|k| matches!(k, TimelineKind::MaintenanceStarted { .. }))
        .count();
    let ended = tl
        .iter()
        .filter(|k| matches!(k, TimelineKind::MaintenanceEnded { .. }))
        .count();
    (started, ended)
}

// ----- maintenance windows -------------------------------------------------------------------

#[test]
fn failing_sensor_enters_maintenance_before_its_count_is_reached() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 5), FailureKind::Timeout));
    while sim.engine.sensor(http).map(|v| v.consecutive_failures) != Some(1) {
        sim.run_for(secs(1));
    }
    // One failure counted; the window opens before the second.
    let begin = sim.now;
    let end = begin + secs(1800);
    let w = t.once(NodeRef::Device(dev), "Firmware upgrade", begin, end);
    sim.apply_config(t.build(sim.now));
    let v = sim.engine.sensor(http).unwrap();
    let m = v
        .status
        .handling
        .maintenance
        .clone()
        .expect("in maintenance");
    assert_eq!(m.window, w);
    assert_eq!(m.name, "Firmware upgrade");
    assert_eq!(m.until, end);
    assert!(!m.stop_polling);

    sim.run_until(end - secs(1));
    assert!(sim.polls_of(http).len() >= 25, "polling continues");
    assert!(
        sim.effects()
            .filter(|e| matches!(e, Effect::RecordSample(r) if r.sensor == http))
            .count()
            >= 25,
        "history continues"
    );
    assert_eq!(incidents_opened(&sim, http), 0);
    assert!(sim.notifications().is_empty());
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_none());

    // At the end it is polled at once and pages after its own count, not at once.
    sim.run_until(end);
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::MaintenanceEnded),
        vec![end]
    );
    sim.run_until(end + secs(1));
    assert_eq!(sim.engine.sensor(http).unwrap().consecutive_failures, 1);
    sim.run_until(end + secs(300));
    pages_on_nth_poll(&sim, http, end, 3);
    let (started, ended) = maintenance_entries(&sim, http);
    assert_eq!((started, ended), (1, 1));
    check_invariants(&sim);
}

#[test]
fn an_open_incident_entering_maintenance_holds_its_repeats_and_resumes_after() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 5));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let incident = sim.engine.sensor(http).unwrap().open_incident.unwrap().id;
    sim.clear_log();

    let end = at(9, 45);
    t.once(NodeRef::Device(dev), "Patching", at(9, 5), end);
    sim.apply_config(t.build(sim.now));
    sim.run_until(end - secs(1));
    assert_eq!(sim.notifications().len(), 0, "repeats are held");
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.open_incident.map(|i| i.id), Some(incident), "stays open");
    assert!(v.status.handling.maintenance.is_some());

    // Still failing at the end: repeats resume on their cadence, counted from the end.
    sim.run_until(end + secs(301));
    assert_eq!(
        notify_times(&sim, EventKind::Repeated, http),
        vec![end + secs(300)]
    );
    assert_eq!(sim.pages(EventKind::Opened, http), 0);
    assert_eq!(
        sim.engine.sensor(http).unwrap().open_incident.map(|i| i.id),
        Some(incident)
    );
    check_invariants(&sim);
}

#[test]
fn recovery_inside_a_window_closes_quietly() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(start(), at(9, 20), FailureKind::Unreachable),
    );
    sim.run_until(at(9, 5));
    let incident = sim.engine.sensor(http).unwrap().open_incident.unwrap().id;
    t.once(NodeRef::Device(dev), "Patching", at(9, 10), at(9, 40));
    sim.apply_config(t.build(sim.now));
    sim.run_until(at(9, 10));
    let before = sim.notifications().len();

    sim.run_until(at(9, 30));
    assert!(recovered(&sim, incident));
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_none());
    assert_eq!(
        sim.notifications().len(),
        before,
        "no recovery notification"
    );
    assert!(sim.timeline_for(http).iter().any(|k| matches!(
        k,
        TimelineKind::RecoveredInMaintenance { name, .. } if name == "Patching"
    )));

    sim.run_until(at(10, 30));
    assert_eq!(
        sim.notifications().len(),
        before,
        "nothing after the window either"
    );
    check_invariants(&sim);
}

#[test]
fn a_window_ending_while_still_failing_pages_after_the_failure_count() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let end = at(9, 30);
    t.once(NodeRef::Device(dev), "Rack move", at(9, 0), end);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(end - secs(1));
    assert_eq!(incidents_opened(&sim, http), 0);
    assert!(sim.notifications().is_empty());
    // Failures during the window are history but count towards nothing.
    assert!(sim.engine.sensor(http).unwrap().consecutive_failures > 3);

    sim.run_until(end + secs(240));
    pages_on_nth_poll(&sim, http, end, 3);
    assert_eq!(sim.pages(EventKind::Repeated, http), 0);
    check_invariants(&sim);
}

#[test]
fn overlapping_windows_hand_over_without_a_gap() {
    let Rig {
        mut t,
        probe,
        dev,
        http,
        ..
    } = rig();
    let a = t.once(NodeRef::Device(dev), "Disk swap", at(9, 10), at(9, 30));
    let b = t.once(NodeRef::Probe(probe), "Site works", at(9, 20), at(9, 50));
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 15), FailureKind::Timeout));

    sim.run_until(at(9, 12));
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| (m.window, m.until)), Some((a, at(9, 30))));
    sim.run_until(at(9, 25));
    // Both apply; the handling shows the one that lasts longest.
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| (m.window, m.until)), Some((b, at(9, 50))));
    sim.run_until(at(9, 40));
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| m.window), Some(b));
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::MaintenanceEnded),
        Vec::<Timestamp>::new(),
        "the end of the first window is not the end of maintenance"
    );

    sim.run_until(at(9, 50));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .maintenance
            .is_none()
    );
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::MaintenanceEnded),
        vec![at(9, 50)]
    );
    assert_eq!(incidents_opened(&sim, http), 0);
    let (_, ended) = maintenance_entries(&sim, http);
    assert_eq!(ended, 1);
    sim.run_until(at(9, 54));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    check_invariants(&sim);
}

#[test]
fn a_group_window_covers_a_device_whose_master_check_fails() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let group = t.group(NodeRef::Probe(probe), "Branch office");
    let dev = t.device(NodeRef::Group(group), "router");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 3, 300);
    t.once(NodeRef::Group(group), "ISP works", at(9, 0), at(9, 30));
    let mut sim = Sim::new(t.build(start()), start());
    // Both answer for the first minutes: a master check that never answered would not
    // explain the failures behind it.
    sim.script(ping, Script::fail_from(at(9, 3), FailureKind::Unreachable));
    sim.script(http, Script::fail_from(at(9, 3), FailureKind::Unreachable));

    sim.run_until(at(9, 29));
    for s in [ping, http] {
        let v = sim.engine.sensor(s).unwrap();
        assert!(v.status.handling.maintenance.is_some());
        assert!(v.open_incident.is_none());
    }
    assert!(sim.notifications().is_empty());

    // After the window the master check pages and the check behind it is suppressed.
    sim.run_until(at(9, 40));
    assert_eq!(sim.pages(EventKind::Opened, ping), 1);
    assert_eq!(sim.pages(EventKind::Opened, http), 0);
    assert_eq!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .suppressed_by,
        Some(ping)
    );
    check_invariants(&sim);
}

fn two_devices(stop_polling: bool) -> (TreeBuilder, SensorId, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let router = t.device(NodeRef::Probe(probe), "router");
    let gw = t.sensor(router, "ping");
    t.master(router, gw);
    let web = t.device(NodeRef::Probe(probe), "web1");
    let http = t.sensor(web, "http_status");
    t.device_depends_on(web, gw);
    t.timing(NodeRef::Probe(probe), 60, 3, 300);
    let w = t.once(NodeRef::Device(router), "Router swap", at(9, 0), at(9, 30));
    if let Some(w) = t.window_mut(w) {
        w.stop_polling = stop_polling;
    }
    (t, gw, http)
}

#[test]
fn a_failing_parent_in_maintenance_still_suppresses_its_dependants() {
    let (t, gw, http) = two_devices(false);
    let mut sim = Sim::new(t.build(start()), start());
    // The router answers for the first minutes, so that its failure explains the server's.
    sim.script(gw, Script::fail_from(at(9, 3), FailureKind::Unreachable));
    sim.script(http, Script::fail_from(at(9, 3), FailureKind::Unreachable));
    sim.run_until(at(9, 20));
    assert!(sim.notifications().is_empty());
    let v = sim.engine.sensor(http).unwrap();
    assert!(
        v.status.handling.maintenance.is_none(),
        "not covered itself"
    );
    assert_eq!(v.status.handling.suppressed_by, Some(gw));
    assert!(v.open_incident.is_none());
    check_invariants(&sim);
}

#[test]
fn a_parent_in_a_stop_polling_window_does_not_suppress_its_dependants() {
    let (t, gw, http) = two_devices(true);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(gw, Script::failing(FailureKind::Unreachable));
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 20));
    assert!(sim.polls_of(gw).is_empty(), "the window stops polling");
    assert_eq!(sim.pages(EventKind::Opened, gw), 0);
    // Nothing is known about the parent, so the dependant pages on its own.
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .suppressed_by
            .is_none()
    );
    check_invariants(&sim);
}

#[test]
fn a_stop_polling_window_halts_polls_and_polls_at_the_end() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let w = t.once(NodeRef::Device(dev), "Power down", at(9, 10), at(9, 40));
    if let Some(w) = t.window_mut(w) {
        w.stop_polling = true;
    }
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 10));
    sim.clear_log();
    sim.run_until(at(9, 40) - secs(1));
    assert!(sim.polls_of(http).is_empty());
    let v = sim.engine.sensor(http).unwrap();
    assert!(
        v.status
            .handling
            .maintenance
            .as_ref()
            .is_some_and(|m| m.stop_polling)
    );
    assert_eq!(
        sim.input(Input::ScanNow {
            sensor: http,
            by: Some(ALICE)
        }),
        vec![Effect::ControlRejected(Rejection::InMaintenance)]
    );
    sim.run_until(at(9, 40));
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::MaintenanceEnded),
        vec![at(9, 40)]
    );
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert_eq!(
        v.status.unknown_reason,
        Some(UnknownReason::AwaitingPollAfterMaintenance)
    );
    sim.run_until(at(9, 41));
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.freshness,
        Freshness::Fresh
    );
    check_invariants(&sim);
}

#[test]
fn a_manual_pause_overlapping_a_window() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    t.once(NodeRef::Device(dev), "Patching", at(9, 10), at(9, 40));
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 12), FailureKind::Unreachable));
    sim.run_until(at(9, 20));
    t.settings(NodeRef::Sensor(http)).pause = Some(Pause {
        until: Some(at(9, 50)),
        by: Some(ALICE),
        reason: Some("vendor ticket".into()),
    });
    sim.apply_config(t.build(sim.now));
    let h = sim.engine.sensor(http).unwrap().status.handling;
    assert!(h.paused && h.maintenance.is_some(), "both are shown");
    sim.clear_log();

    // The window ends during the pause: still paused, nothing polled.
    sim.run_until(at(9, 50) - secs(1));
    assert!(sim.polls_of(http).is_empty());
    let h = sim.engine.sensor(http).unwrap().status.handling;
    assert!(h.paused && h.maintenance.is_none());

    sim.run_until(at(9, 50));
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::PauseEnded),
        vec![at(9, 50)]
    );
    assert!(polls_with_reason(&sim, http, PollReason::MaintenanceEnded).is_empty());
    sim.run_until(at(9, 55));
    pages_on_nth_poll(&sim, http, at(9, 50), 3);
    check_invariants(&sim);
}

#[test]
fn acknowledge_during_a_window() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 5));
    t.once(NodeRef::Device(dev), "Patching", at(9, 5), at(9, 30));
    sim.apply_config(t.build(sim.now));
    sim.run_until(at(9, 10));
    sim.clear_log();
    let fx = sim.input(Input::Acknowledge {
        target: AckTarget::Sensor(http),
        by: ALICE,
        note: Some("expected, patching".into()),
    });
    assert!(!fx.iter().any(|e| matches!(e, Effect::ControlRejected(_))));
    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.acknowledged);
    assert!(v.status.handling.maintenance.is_some());

    sim.run_until(at(10, 30));
    assert_eq!(
        sim.notifications().len(),
        0,
        "acknowledged: no repeats after the window"
    );
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_some());
    check_invariants(&sim);
}

#[test]
fn a_simulated_error_during_a_window_is_still_simulated_and_still_held() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    t.once(NodeRef::Device(dev), "Patching", at(9, 10), at(9, 30));
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 15));
    let fx = sim.input(Input::SimulateError {
        sensor: http,
        by: ALICE,
    });
    assert!(!fx.iter().any(|e| matches!(e, Effect::ControlRejected(_))));
    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.simulated);
    assert!(v.status.handling.maintenance.is_some());
    assert!(v.open_incident.is_none(), "nothing opens in a window");
    sim.run_until(at(9, 30) - secs(1));
    assert!(sim.notifications().is_empty());

    // After the window the simulation pages like a real failure would, marked simulated.
    sim.run_until(at(9, 30));
    let n = sim.notifications();
    assert_eq!(n.len(), 1);
    assert!(n[0].simulated);
    assert_eq!(n[0].kind, EventKind::Opened);
    check_invariants(&sim);
}

#[test]
fn a_restart_mid_window_neither_pages_nor_loses_the_window() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let end = at(9, 40);
    t.once(NodeRef::Device(dev), "Patching", at(9, 10), end);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 20));
    assert_eq!(
        sim.pages(EventKind::Opened, http),
        1,
        "opened before the window"
    );
    sim.clear_log();

    sim.restart(t.build(at(9, 30)), at(9, 30));
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(
        v.status.handling.maintenance.map(|m| m.until),
        Some(end),
        "the window survives the restart"
    );
    assert!(v.open_incident.is_some());
    sim.run_until(end - secs(1));
    assert!(sim.notifications().is_empty(), "no page on restart");
    sim.run_until(end + secs(301));
    assert_eq!(
        notify_times(&sim, EventKind::Repeated, http),
        vec![end + secs(300)]
    );
    check_invariants(&sim);
}

#[test]
fn a_restart_after_a_window_ended_during_downtime_polls_before_deciding() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    t.once(NodeRef::Device(dev), "Patching", at(9, 0), at(9, 30));
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 20));
    sim.clear_log();
    sim.restart(t.build(at(9, 45)), at(9, 45));
    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.maintenance.is_none());
    assert_eq!(v.consecutive_failures, 0);
    sim.run_until(at(9, 50));
    pages_on_nth_poll(&sim, http, at(9, 45), 3);
    check_invariants(&sim);
}

#[test]
fn ending_a_window_early_and_extending_it_take_effect_at_once() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    let w = t.window(
        NodeRef::Device(dev),
        "Nightly backup",
        WindowTiming::Weekly {
            time_zone: "UTC".into(),
            days: vec![Weekday::Mon],
            start: LocalTime::new(9, 10).unwrap(),
            duration_minutes: 60,
        },
    );
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 20));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .maintenance
            .is_some()
    );

    // Extend this occurrence to 10:40.
    if let Some(cfg) = t.window_mut(w) {
        cfg.adjustment = Some(probeward_model::MaintenanceAdjustment {
            occurrence_start: at(9, 10),
            end: at(10, 40),
        });
    }
    sim.apply_config(t.build(sim.now));
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| m.until), Some(at(10, 40)));

    // End it early, now.
    sim.run_until(at(9, 30));
    if let Some(cfg) = t.window_mut(w) {
        cfg.adjustment = Some(probeward_model::MaintenanceAdjustment {
            occurrence_start: at(9, 10),
            end: sim.now,
        });
    }
    sim.apply_config(t.build(sim.now));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .maintenance
            .is_none()
    );
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::MaintenanceEnded),
        vec![at(9, 30)]
    );
    check_invariants(&sim);
}

#[test]
fn a_monthly_window_opens_on_its_day() {
    let Rig {
        mut t, dev, http, ..
    } = rig();
    t.window(
        NodeRef::Device(dev),
        "Patch Tuesday",
        WindowTiming::Monthly {
            time_zone: "Europe/Sarajevo".into(),
            day: MonthDay::Weekday {
                week: probeward_model::WeekOfMonth::Second,
                weekday: Weekday::Tue,
            },
            start: LocalTime::new(22, 0).unwrap(),
            duration_minutes: 120,
        },
    );
    let mut sim = Sim::new(t.build(start()), start());
    sim.set_logging(false);
    // The second Tuesday of January 2026 is the 13th; 22:00 in Sarajevo is 21:00 UTC.
    sim.run_until(utc(2026, 1, 13, 21, 0) - secs(1));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .maintenance
            .is_none()
    );
    sim.run_until(utc(2026, 1, 13, 21, 0));
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| m.until), Some(utc(2026, 1, 13, 23, 0)));
    sim.run_until(utc(2026, 1, 13, 23, 0));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .maintenance
            .is_none()
    );
}

// ----- monitoring schedules ------------------------------------------------------------------

fn monitored_between(
    start_hm: &str,
    end_hm: &str,
    zone: &str,
) -> (TreeBuilder, SensorId, ScheduleId) {
    let Rig {
        mut t, probe, http, ..
    } = rig();
    let sched = t.daily_schedule("Office hours", zone, start_hm, end_hm);
    t.settings(NodeRef::Probe(probe)).monitoring_schedule = Some(ScheduleChoice::Schedule(sched));
    (t, http, sched)
}

#[test]
fn outside_the_monitoring_schedule_nothing_is_polled_and_nothing_pages() {
    let (t, http, sched) = monitored_between("09:00", "09:30", "UTC");
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 28), FailureKind::Timeout));
    sim.run_until(at(9, 30));
    let v = sim.engine.sensor(http).unwrap();
    let o = v
        .status
        .handling
        .outside_schedule
        .expect("outside the schedule");
    assert_eq!(o.schedule, sched);
    assert_eq!(o.name, "Office hours");
    assert_eq!(o.until, Some(utc(2026, 1, 6, 9, 0)));
    assert_eq!(
        v.consecutive_failures, 0,
        "failures before the stop do not carry over"
    );
    sim.clear_log();

    sim.run_until(utc(2026, 1, 6, 9, 0) - secs(1));
    assert!(sim.polls_of(http).is_empty());
    assert!(sim.notifications().is_empty());
    sim.run_until(utc(2026, 1, 6, 9, 0));
    assert_eq!(
        polls_with_reason(&sim, http, PollReason::ScheduleOpened),
        vec![utc(2026, 1, 6, 9, 0)]
    );
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(
        v.status.unknown_reason,
        Some(UnknownReason::AwaitingPollAfterSchedule)
    );
    sim.run_until(utc(2026, 1, 6, 9, 3));
    assert_eq!(
        sim.pages(EventKind::Opened, http),
        1,
        "pages after its own count"
    );
    check_invariants(&sim);
}

#[test]
fn the_monitoring_schedule_closes_while_a_poll_is_in_flight() {
    let (mut t, http, _) = monitored_between("09:00", "09:10", "UTC");
    t.settings(NodeRef::Sensor(http)).timeout_secs = Some(58);
    let mut sim = Sim::new(t.build(start()), start());
    // Every poll takes 55 seconds, so one is almost always running.
    sim.script(
        http,
        Script::Always(Step::Result {
            outcome: fail(FailureKind::Timeout),
            after: Duration::from_secs(55),
        }),
    );
    sim.run_until(at(9, 10) - secs(1));
    assert!(
        sim.engine.sensor(http).unwrap().polling,
        "a poll is running"
    );
    let mark = sim.log.len();
    sim.run_until(at(9, 12));
    let after = || sim.log[mark..].iter().map(|(_, e)| e);
    assert!(after().any(|e| matches!(e, Effect::CancelPoll { sensor, .. } if *sensor == http)));
    assert!(
        !after().any(|e| matches!(e, Effect::RecordSample(r) if r.sensor == http)),
        "the late result is dropped"
    );
    let v = sim.engine.sensor(http).unwrap();
    assert!(!v.polling);
    assert!(v.status.handling.outside_schedule.is_some());
    assert_eq!(v.consecutive_failures, 0);
    assert!(
        !after().any(|e| matches!(e, Effect::Notify(_))),
        "nothing repeats outside the schedule"
    );
    check_invariants(&sim);
}

#[test]
fn an_open_incident_outside_the_monitoring_schedule_does_not_repeat() {
    let (t, http, _) = monitored_between("09:00", "09:30", "UTC");
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 29));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    sim.clear_log();
    sim.run_until(utc(2026, 1, 6, 9, 0) - secs(1));
    assert!(sim.notifications().is_empty());
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_some());
    sim.run_until(utc(2026, 1, 6, 9, 5) + secs(1));
    assert_eq!(
        notify_times(&sim, EventKind::Repeated, http),
        vec![utc(2026, 1, 6, 9, 5)]
    );
    check_invariants(&sim);
}

#[test]
fn removing_a_schedule_still_in_use_is_refused() {
    let (mut t, http, sched) = monitored_between("09:00", "17:00", "UTC");
    let mut sim = Sim::new(t.build(start()), start());
    let mut config = t.build(start());
    config.schedules.retain(|s| s.id != sched);
    let err = sim
        .engine
        .apply_config(sim.now, config)
        .expect_err("a dangling schedule is refused");
    assert!(err.iter().any(|e| matches!(
        e,
        ConfigError::UnknownSchedule { schedule, referenced_by } if *schedule == sched
            && referenced_by.contains(&http.to_string())
    )));
    // The engine keeps the configuration it had.
    t.settings(NodeRef::Sensor(http)).monitoring_schedule = Some(ScheduleChoice::Always);
    sim.apply_config(t.build(sim.now));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .outside_schedule
            .is_none()
    );
}

#[test]
fn a_sensor_can_opt_out_of_an_inherited_schedule() {
    let (mut t, http, _) = monitored_between("09:00", "09:30", "UTC");
    t.settings(NodeRef::Sensor(http)).monitoring_schedule = Some(ScheduleChoice::Always);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(10, 0));
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .outside_schedule
            .is_none()
    );
    assert!(polls_with_reason(&sim, http, PollReason::Regular).len() >= 59);
}

// ----- notification schedules ----------------------------------------------------------------

/// The pager is told at any hour; on-call only from 10:00 to 18:00 UTC.
fn with_oncall() -> (TreeBuilder, SensorId, ScheduleId) {
    let Rig {
        mut t, probe, http, ..
    } = rig();
    let sched = t.daily_schedule("Business hours", "UTC", "10:00", "18:00");
    t.settings(NodeRef::Probe(probe)).notify = Some(vec![
        NotifyRule {
            destination: PAGER,
            on_warning: false,
            schedule: None,
        },
        NotifyRule {
            destination: ONCALL,
            on_warning: false,
            schedule: Some(sched),
        },
    ]);
    (t, http, sched)
}

fn to(sim: &Sim, dest: DestinationId, kind: EventKind) -> Vec<(Timestamp, bool, u32)> {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == kind && n.destinations.contains(&dest))
        .map(|n| (n.at, n.delayed, n.repeat_number))
        .collect()
}

#[test]
fn a_notification_schedule_opening_on_an_open_incident_notifies_once_marked_delayed() {
    let (t, http, sched) = with_oncall();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(at(9, 30), at(10, 22), FailureKind::Unreachable),
    );
    sim.run_until(at(9, 59));
    let opened = to(&sim, PAGER, EventKind::Opened);
    assert_eq!(opened.len(), 1);
    assert!(!opened[0].1);
    assert!(to(&sim, ONCALL, EventKind::Opened).is_empty());
    assert!(sim.timeline_for(http).iter().any(|k| matches!(
        k,
        TimelineKind::NotificationHeld { destinations, schedule, .. }
            if destinations == &vec![ONCALL] && *schedule == sched
    )));

    sim.run_until(at(10, 0));
    assert_eq!(
        to(&sim, ONCALL, EventKind::Opened),
        vec![(at(10, 0), true, 0)]
    );
    assert!(sim.timeline_for(http).iter().any(|k| matches!(
        k,
        TimelineKind::DelayedNotificationSent { destinations, .. } if destinations == &vec![ONCALL]
    )));

    // On-call repeats count from 10:00; the pager keeps its own cadence.
    sim.run_until(at(10, 21));
    let oncall: Vec<_> = to(&sim, ONCALL, EventKind::Repeated)
        .into_iter()
        .map(|(t, _, n)| (t, n))
        .collect();
    assert_eq!(
        oncall,
        vec![
            (at(10, 5), 1),
            (at(10, 10), 2),
            (at(10, 15), 3),
            (at(10, 20), 4)
        ]
    );
    let pager = to(&sim, PAGER, EventKind::Repeated);
    assert!(pager.iter().all(|(t, _, _)| *t != at(10, 5)));
    assert!(!pager.is_empty());

    sim.run_until(at(10, 30));
    assert_eq!(to(&sim, ONCALL, EventKind::Recovered).len(), 1);
    assert_eq!(to(&sim, PAGER, EventKind::Recovered).len(), 1);
    check_invariants(&sim);
}

#[test]
fn an_incident_that_opens_and_recovers_outside_the_schedule_is_not_sent_there() {
    let (t, http, _) = with_oncall();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(at(9, 10), at(9, 30), FailureKind::Unreachable),
    );
    sim.run_until(at(11, 0));
    assert_eq!(to(&sim, PAGER, EventKind::Opened).len(), 1);
    assert_eq!(to(&sim, PAGER, EventKind::Recovered).len(), 1);
    assert!(
        sim.notifications()
            .iter()
            .all(|n| !n.destinations.contains(&ONCALL)),
        "on-call never hears about it"
    );
    assert!(
        sim.timeline_for(http)
            .iter()
            .any(|k| matches!(k, TimelineKind::NotificationHeld { .. })),
        "the timeline shows it was held"
    );
    check_invariants(&sim);
}

#[test]
fn a_notification_schedule_does_not_bypass_a_window() {
    let (mut t, http, _) = with_oncall();
    let dev = match t.build(start()).sensors.iter().find(|s| s.id == http) {
        Some(s) => s.device,
        None => panic!("sensor missing"),
    };
    t.once(NodeRef::Device(dev), "Patching", at(9, 50), at(10, 30));
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 30), FailureKind::Unreachable));
    sim.run_until(at(10, 29));
    assert_eq!(to(&sim, PAGER, EventKind::Opened).len(), 1);
    assert!(
        to(&sim, ONCALL, EventKind::Opened).is_empty(),
        "held by the window"
    );
    sim.run_until(at(10, 30));
    assert_eq!(
        to(&sim, ONCALL, EventKind::Opened),
        vec![(at(10, 30), true, 0)]
    );
    check_invariants(&sim);
}

#[test]
fn a_restart_keeps_waiting_and_delayed_destinations() {
    let (t, http, _) = with_oncall();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::fail_from(at(9, 30), FailureKind::Unreachable));
    sim.run_until(at(9, 50));
    // Down over the opening of the schedule: on-call is told when the engine is back.
    sim.restart(t.build(at(10, 2)), at(10, 2));
    assert_eq!(
        to(&sim, ONCALL, EventKind::Opened),
        vec![(at(10, 2), true, 0)]
    );
    sim.run_until(at(10, 7) + secs(1));
    let repeats: Vec<_> = to(&sim, ONCALL, EventKind::Repeated)
        .into_iter()
        .map(|x| x.0)
        .collect();
    assert_eq!(repeats, vec![at(10, 7)]);

    // And again with a delayed destination already told.
    sim.restart(t.build(at(10, 8)), at(10, 8));
    sim.run_until(at(10, 12) + secs(1));
    let repeats: Vec<_> = to(&sim, ONCALL, EventKind::Repeated)
        .into_iter()
        .map(|x| x.0)
        .collect();
    assert_eq!(repeats, vec![at(10, 7), at(10, 12)]);
    assert_eq!(to(&sim, ONCALL, EventKind::Opened).len(), 1);
    check_invariants(&sim);
}

// ----- daylight saving time ------------------------------------------------------------------

/// When the monitoring schedule opened on the given day, judged by the first poll it caused.
fn opened_at(
    zone: &str,
    start_hm: &str,
    end_hm: &str,
    from: Timestamp,
    until: Timestamp,
) -> Vec<Timestamp> {
    let (mut t, http, _) = monitored_between(start_hm, end_hm, zone);
    t.timing(NodeRef::Sensor(http), 600, 3, 0);
    let mut sim = Sim::new(t.build(from), from);
    sim.run_until(until);
    polls_with_reason(&sim, http, PollReason::ScheduleOpened)
}

fn closed_at(
    zone: &str,
    start_hm: &str,
    end_hm: &str,
    from: Timestamp,
    until: Timestamp,
) -> Vec<Timestamp> {
    let (mut t, http, _) = monitored_between(start_hm, end_hm, zone);
    t.timing(NodeRef::Sensor(http), 600, 3, 0);
    let mut sim = Sim::new(t.build(from), from);
    sim.run_until(until);
    sim.log
        .iter()
        .filter_map(|(at, e)| match e {
            Effect::Timeline(tl)
                if tl.sensor == Some(http)
                    && matches!(tl.kind, TimelineKind::ScheduleClosed { .. }) =>
            {
                Some(*at)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn dst_spring_forward_opens_at_the_end_of_the_gap() {
    // Sarajevo, 29 March 2026: 02:00 local jumps to 03:00. 02:30 does not exist, so the
    // schedule opens at the jump, 03:00 CEST = 01:00 UTC.
    assert_eq!(
        opened_at(
            "Europe/Sarajevo",
            "02:30",
            "05:00",
            utc(2026, 3, 29, 0, 0),
            utc(2026, 3, 29, 6, 0)
        ),
        vec![utc(2026, 3, 29, 1, 0)]
    );
    // New York, 8 March 2026: 02:00 EST jumps to 03:00 EDT = 07:00 UTC.
    assert_eq!(
        opened_at(
            "America/New_York",
            "02:15",
            "06:00",
            utc(2026, 3, 8, 5, 0),
            utc(2026, 3, 8, 12, 0)
        ),
        vec![utc(2026, 3, 8, 7, 0)]
    );
}

#[test]
fn dst_fall_back_uses_the_first_occurrence() {
    // Sarajevo, 25 October 2026: 03:00 CEST falls back to 02:00 CET. 02:30 happens twice; the
    // schedule opens at the first, 00:30 UTC, and 04:00 CET is 03:00 UTC.
    assert_eq!(
        opened_at(
            "Europe/Sarajevo",
            "02:30",
            "04:00",
            utc(2026, 10, 24, 23, 0),
            utc(2026, 10, 25, 5, 0)
        ),
        vec![utc(2026, 10, 25, 0, 30)]
    );
    assert_eq!(
        closed_at(
            "Europe/Sarajevo",
            "02:30",
            "04:00",
            utc(2026, 10, 24, 23, 0),
            utc(2026, 10, 25, 5, 0)
        ),
        vec![utc(2026, 10, 24, 23, 0), utc(2026, 10, 25, 3, 0)]
    );
    // New York, 1 November 2026: 02:00 EDT falls back to 01:00 EST. 01:30 first happens at
    // 05:30 UTC.
    assert_eq!(
        opened_at(
            "America/New_York",
            "01:30",
            "03:00",
            utc(2026, 11, 1, 3, 0),
            utc(2026, 11, 1, 10, 0)
        ),
        vec![utc(2026, 11, 1, 5, 30)]
    );
}

#[test]
fn dst_a_window_lasts_its_elapsed_duration() {
    // A two-hour window from 01:30 Sarajevo time on the night the clocks go forward ends two
    // real hours later, at 04:30 CEST, not at 03:30 on the wall clock.
    let Rig {
        mut t, dev, http, ..
    } = rig();
    t.window(
        NodeRef::Device(dev),
        "Night works",
        WindowTiming::Weekly {
            time_zone: "Europe/Sarajevo".into(),
            days: vec![Weekday::Sun],
            start: LocalTime::new(1, 30).unwrap(),
            duration_minutes: 120,
        },
    );
    let from = utc(2026, 3, 28, 23, 0);
    let mut sim = Sim::new(t.build(from), from);
    sim.run_until(utc(2026, 3, 29, 0, 30));
    let m = sim.engine.sensor(http).unwrap().status.handling.maintenance;
    assert_eq!(m.map(|m| m.until), Some(utc(2026, 3, 29, 2, 30)));
}

// ----- snapshots -----------------------------------------------------------------------------

#[test]
fn a_snapshot_from_before_schedules_still_loads() {
    let Rig { t, http, .. } = rig();
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_until(at(9, 10));
    let mut json = serde_json::to_value(sim.engine.snapshot()).unwrap();
    // Remove every field this change added, as a snapshot written by the previous version
    // would have it.
    fn strip(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                for k in ["maintenance", "outside_schedule", "scheduled", "delayed"] {
                    m.remove(k);
                }
                m.values_mut().for_each(strip);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut json);
    let old: EngineState = serde_json::from_value(json).expect("old snapshot loads");
    let mut restored = Sim::with_state(t.build(at(9, 10)), Some(old), at(9, 10));
    restored.script(http, Script::failing(FailureKind::Unreachable));
    let v = restored.engine.sensor(http).unwrap();
    assert!(v.open_incident.is_some());
    restored.run_until(at(9, 20));
    assert_eq!(restored.pages(EventKind::Opened, http), 0);
    assert!(restored.pages(EventKind::Repeated, http) >= 1);
}

#[test]
fn local_time_rejects_nonsense() {
    assert!(LocalTime::new(24, 1).is_none());
    assert!("25:00".parse::<LocalTime>().is_err());
    let _ = ScheduleSpec {
        time_zone: "UTC".into(),
        ranges: vec![WeeklyRange {
            days: vec![Weekday::Mon],
            start: LocalTime::MIDNIGHT,
            end: LocalTime::END_OF_DAY,
        }],
        exceptions: vec![],
    };
}
