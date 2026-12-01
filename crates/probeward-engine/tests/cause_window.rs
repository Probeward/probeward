//! Scenario tests for the cause window: a failing dependency explains only failures that began
//! while it was recently up. See `docs/acceptance.md`.

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{CAUSE_WINDOW, Engine, EventKind, NodeRef, TimelineKind};
use probeward_model::{DeviceId, FailureKind, SensorId};

/// A switch with a master ping, and a server behind it with one disk sensor. Everything is
/// polled every minute and pages after two failures.
struct Rig {
    t: TreeBuilder,
    switch: SensorId,
    disk: SensorId,
    server: DeviceId,
}

fn rig() -> Rig {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let sw_dev = t.device(NodeRef::Probe(probe), "core-sw");
    let switch = t.sensor(sw_dev, "ping");
    t.master(sw_dev, switch);
    let server = t.device(NodeRef::Probe(probe), "srv1");
    let disk = t.sensor(server, "disk");
    t.device_depends_on(server, switch);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    Rig {
        t,
        switch,
        disk,
        server,
    }
}

fn not_suppressed(sim: &Sim, s: SensorId) -> Vec<String> {
    sim.timeline_for(s)
        .into_iter()
        .filter_map(|k| match k {
            TimelineKind::NotSuppressed { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_master_check_that_never_answers_does_not_suppress_its_siblings() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "router");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    // The management address drops pings, while the service behind it is down as well.
    sim.script(ping, Script::failing(FailureKind::Timeout));
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(900));

    assert_eq!(sim.pages(EventKind::Opened, ping), 1);
    assert_eq!(
        sim.pages(EventKind::Opened, http),
        1,
        "pages after its own failure count"
    );
    assert!(
        sim.engine
            .sensor(http)
            .unwrap()
            .status
            .handling
            .suppressed_by
            .is_none()
    );
    assert!(suppressions(&sim, http).is_empty());
    let why = not_suppressed(&sim, http);
    assert_eq!(why.len(), 1, "the timeline says why it was not suppressed");
    assert!(why[0].contains("never answered"), "{}", why[0]);
    check_invariants(&sim);
}

#[test]
fn a_failure_long_after_the_switch_went_down_pages() {
    let r = rig();
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.switch,
        Script::fail_from(start() + secs(120), FailureKind::Unreachable),
    );
    sim.script(
        r.disk,
        Script::fail_from(start() + secs(3600), FailureKind::Unreachable),
    );
    sim.run_for(secs(3500));
    assert_eq!(sim.pages(EventKind::Opened, r.switch), 1);
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);

    sim.run_for(secs(400));
    assert_eq!(
        sim.pages(EventKind::Opened, r.disk),
        1,
        "the switch has been down for nearly an hour: it does not explain this"
    );
    assert!(suppressions(&sim, r.disk).is_empty());
    let why = not_suppressed(&sim, r.disk);
    assert_eq!(why.len(), 1);
    assert!(why[0].contains("cause window"), "{}", why[0]);
    // It did not wait on verification polls of the switch either.
    assert!(
        sim.engine
            .sensor(r.disk)
            .unwrap()
            .status
            .handling
            .awaiting_dependency
            .is_none()
    );
    check_invariants(&sim);
}

#[test]
fn a_failure_within_the_window_is_suppressed_and_stays_suppressed() {
    let r = rig();
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.switch,
        Script::fail_from(start() + secs(600), FailureKind::Unreachable),
    );
    sim.script(
        r.disk,
        Script::fail_from(start() + secs(660), FailureKind::Unreachable),
    );
    sim.run_for(secs(900));
    assert_eq!(sim.pages(EventKind::Opened, r.switch), 1);
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);
    assert_eq!(
        sim.engine
            .sensor(r.disk)
            .unwrap()
            .status
            .handling
            .suppressed_by,
        Some(r.switch)
    );

    // Well past the window: the same outage, the same suppression, no late page.
    sim.run_for(secs(2 * 3600));
    assert!(secs(2 * 3600) > chrono::TimeDelta::from_std(CAUSE_WINDOW).unwrap());
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);
    assert_eq!(
        sim.engine
            .sensor(r.disk)
            .unwrap()
            .status
            .handling
            .suppressed_by,
        Some(r.switch)
    );
    assert_eq!(suppressions(&sim, r.disk).len(), 1);
    assert!(not_suppressed(&sim, r.disk).is_empty());
    check_invariants(&sim);
}

#[test]
fn a_restart_keeps_suppressions_and_the_time_the_switch_last_answered() {
    let mut r = rig();
    let late = r.t.sensor(r.server, "memory");
    let config = r.t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    sim.script(
        r.switch,
        Script::fail_from(start() + secs(600), FailureKind::Unreachable),
    );
    sim.script(
        r.disk,
        Script::fail_from(start() + secs(660), FailureKind::Unreachable),
    );
    sim.script(
        late,
        Script::fail_from(start() + secs(4000), FailureKind::Unreachable),
    );
    sim.run_for(secs(3600));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);

    sim.restart(config, sim.now + secs(60));
    sim.run_for(secs(3 * 3600));
    assert_eq!(
        sim.pages(EventKind::Opened, r.disk),
        0,
        "still the same outage after the restart"
    );
    assert_eq!(
        sim.engine
            .sensor(r.disk)
            .unwrap()
            .status
            .handling
            .suppressed_by,
        Some(r.switch)
    );
    assert_eq!(
        sim.pages(EventKind::Opened, late),
        1,
        "a failure that began long after the switch went down pages, also after a restart"
    );
    check_invariants(&sim);
}

#[test]
fn a_snapshot_from_before_the_cause_window_still_loads() {
    let r = rig();
    let config = r.t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    sim.script(
        r.switch,
        Script::fail_from(start() + secs(600), FailureKind::Unreachable),
    );
    sim.script(
        r.disk,
        Script::fail_from(start() + secs(660), FailureKind::Unreachable),
    );
    sim.run_for(secs(1200));
    let mut json = serde_json::to_value(sim.engine.snapshot()).unwrap();
    for s in json["sensors"].as_array_mut().unwrap() {
        let o = s.as_object_mut().unwrap();
        o.remove("last_up");
        o.remove("outage_started");
        o.remove("held");
    }
    json.as_object_mut().unwrap().remove("settling");
    let old: probeward_engine::EngineState = serde_json::from_value(json).unwrap();
    let (engine, _) = Engine::new(config, Some(old), sim.now).unwrap();
    // The last good sample stands in for the missing time: the suppression survives.
    assert_eq!(
        engine.sensor(r.disk).unwrap().status.handling.suppressed_by,
        Some(r.switch)
    );
}
