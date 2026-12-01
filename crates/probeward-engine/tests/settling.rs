//! Scenario tests for settling: after a recovery upstream or a restart, a device holds back new
//! incidents for `settle_secs`. See `docs/acceptance.md`.

mod common;

use chrono::TimeDelta;
use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{EventKind, Input, NodeRef, TimelineKind};
use probeward_model::{DeviceId, FailureKind, SensorId, Timestamp, UserId};
use uuid::Uuid;

const SETTLE: u32 = 600;

/// A switch with a master ping; a server behind it with its own master ping and a disk sensor.
/// Everything is polled every minute and pages after two failures.
struct Rig {
    t: TreeBuilder,
    switch: SensorId,
    server: DeviceId,
    server_ping: SensorId,
    disk: SensorId,
}

fn rig(settle: u32) -> Rig {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let sw_dev = t.device(NodeRef::Probe(probe), "core-sw");
    let switch = t.sensor(sw_dev, "ping");
    t.master(sw_dev, switch);
    let server = t.device(NodeRef::Probe(probe), "srv1");
    let server_ping = t.sensor(server, "ping");
    t.master(server, server_ping);
    let disk = t.sensor(server, "disk");
    t.device_depends_on(server, switch);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    t.settings(NodeRef::Device(server)).settle_secs = Some(settle);
    Rig {
        t,
        switch,
        server,
        server_ping,
        disk,
    }
}

/// The switch is down from +300 s to +900 s; the disk fails from +400 s to +3000 s, so it is
/// suppressed while the switch is down and fails again as soon as the switch is back.
fn script_outage(sim: &mut Sim, r: &Rig) {
    sim.script(
        r.switch,
        Script::fail_between(
            start() + secs(300),
            start() + secs(900),
            FailureKind::Unreachable,
        ),
    );
    sim.script(
        r.disk,
        Script::fail_between(
            start() + secs(400),
            start() + secs(3000),
            FailureKind::Unreachable,
        ),
    );
}

fn opened_at(sim: &Sim, s: SensorId) -> Vec<Timestamp> {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == EventKind::Opened && n.sensor.as_ref().is_some_and(|x| x.id == s))
        .map(|n| n.at)
        .collect()
}

fn held(sim: &Sim, s: SensorId) -> Vec<String> {
    sim.timeline_for(s)
        .into_iter()
        .filter_map(|k| match k {
            TimelineKind::HeldWhileSettling { reason } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_failure_that_outlasts_the_switch_pages_once_when_settling_ends() {
    let r = rig(SETTLE);
    let mut sim = Sim::new(r.t.build(start()), start());
    script_outage(&mut sim, &r);

    // The switch recovers at about +900 s and settling runs until about +1500 s.
    sim.run_until(start() + secs(1400));
    assert_eq!(sim.pages(EventKind::Opened, r.switch), 1);
    assert_eq!(
        sim.pages(EventKind::Opened, r.disk),
        0,
        "held while settling"
    );
    let v = sim.engine.sensor(r.disk).unwrap();
    assert!(v.consecutive_failures >= 2, "failures are still counted");
    assert!(v.open_incident.is_none());
    let why = held(&sim, r.disk);
    assert_eq!(why.len(), 1, "one timeline entry says why");
    assert!(
        why[0].contains("settling") && why[0].contains("recovered") && why[0].contains("core-sw"),
        "{}",
        why[0]
    );

    sim.run_until(start() + secs(2000));
    let opened = opened_at(&sim, r.disk);
    assert_eq!(opened.len(), 1, "once, not a burst");
    assert!(
        opened[0] >= start() + secs(900 + SETTLE as i64),
        "{opened:?}"
    );
    assert!(
        opened[0] <= start() + secs(960 + SETTLE as i64 + 1),
        "{opened:?}"
    );

    sim.run_until(start() + secs(4000));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 1);
    assert_eq!(sim.pages(EventKind::Recovered, r.disk), 1);
    check_invariants(&sim);
}

#[test]
fn without_settling_the_failure_pages_straight_away() {
    let r = rig(0);
    let mut sim = Sim::new(r.t.build(start()), start());
    script_outage(&mut sim, &r);
    sim.run_until(start() + secs(1100));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 1);
    assert!(held(&sim, r.disk).is_empty());
}

#[test]
fn the_master_check_is_never_held() {
    let r = rig(SETTLE);
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.switch,
        Script::fail_between(
            start() + secs(300),
            start() + secs(900),
            FailureKind::Unreachable,
        ),
    );
    sim.script(
        r.server_ping,
        Script::fail_from(start() + secs(1000), FailureKind::Unreachable),
    );
    sim.run_until(start() + secs(1300));
    let opened = opened_at(&sim, r.server_ping);
    assert_eq!(opened.len(), 1, "paged inside the settling time");
    assert!(opened[0] < start() + secs(900 + SETTLE as i64));
    assert!(held(&sim, r.server_ping).is_empty());
}

#[test]
fn a_restart_reported_by_the_uptime_sensor_holds_a_new_incident_on_the_device() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "srv1");
    let ping = t.sensor(dev, "ping");
    t.master(dev, ping);
    let uptime = t.sensor(dev, "snmp_uptime");
    t.restart_channel(uptime, "restarted");
    let cpu = t.sensor(dev, "snmp_cpu");
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    t.settings(NodeRef::Device(dev)).settle_secs = Some(SETTLE);
    let mut sim = Sim::new(t.build(start()), start());
    let restart_at = start() + secs(600);
    let mut reported = false;
    sim.script(
        uptime,
        Script::func(move |r| {
            // Reports the restart once, in the first poll at or after +600 s.
            if r.started >= restart_at && !reported {
                reported = true;
                Step::quick(ok_value("restarted", 1.0))
            } else {
                Step::quick(ok_value("restarted", 0.0))
            }
        }),
    );
    sim.script(
        cpu,
        Script::fail_from(start() + secs(700), FailureKind::Unreachable),
    );

    sim.run_until(start() + secs(1190));
    assert_eq!(sim.pages(EventKind::Opened, cpu), 0);
    assert_eq!(held(&sim, cpu).len(), 1);
    assert!(
        held(&sim, cpu)[0].contains("restarted"),
        "{:?}",
        held(&sim, cpu)
    );
    sim.run_until(start() + secs(1500));
    assert_eq!(sim.pages(EventKind::Opened, cpu), 1);
    assert_eq!(
        sim.pages(EventKind::Opened, uptime),
        0,
        "the sensor that reports the restart is not itself a failure"
    );
    check_invariants(&sim);
}

#[test]
fn a_restart_of_the_engine_mid_settling_keeps_the_hold_and_pages_once() {
    let r = rig(SETTLE);
    let config = r.t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    script_outage(&mut sim, &r);
    sim.run_until(start() + secs(1200));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);

    sim.restart(config, sim.now + secs(60));
    sim.run_until(start() + secs(1400));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0, "still settling");
    sim.run_until(start() + secs(2500));
    let opened = opened_at(&sim, r.disk);
    assert_eq!(opened.len(), 1);
    assert!(
        opened[0] >= start() + secs(900 + SETTLE as i64),
        "{opened:?}"
    );
    assert_eq!(
        held(&sim, r.disk).len(),
        1,
        "said once, also across the restart"
    );
    check_invariants(&sim);
}

#[test]
fn settling_that_ends_during_maintenance_pages_after_the_window() {
    let mut r = rig(SETTLE);
    r.t.once(
        NodeRef::Device(r.server),
        "Disk swap",
        start() + secs(1200),
        start() + secs(2400),
    );
    let mut sim = Sim::new(r.t.build(start()), start());
    script_outage(&mut sim, &r);
    sim.run_until(start() + secs(2390));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 0);
    sim.run_until(start() + secs(2990));
    let opened = opened_at(&sim, r.disk);
    assert_eq!(opened.len(), 1, "paged after the window, once");
    assert!(opened[0] >= start() + secs(2400), "{opened:?}");
    check_invariants(&sim);
}

#[test]
fn a_simulated_error_is_never_held() {
    let r = rig(SETTLE);
    let mut sim = Sim::new(r.t.build(start()), start());
    script_outage(&mut sim, &r);
    sim.script(r.disk, Script::up());
    sim.run_until(start() + secs(1000));
    sim.input(Input::SimulateError {
        sensor: r.disk,
        by: UserId(Uuid::from_u128(0xA11CE)),
    });
    let v = sim.engine.sensor(r.disk).unwrap();
    assert!(v.open_incident.as_ref().is_some_and(|i| i.simulated));
    assert!(held(&sim, r.disk).is_empty());
}

#[test]
fn settling_ends_at_a_wakeup_the_engine_asks_for() {
    let r = rig(SETTLE);
    let mut sim = Sim::new(r.t.build(start()), start());
    script_outage(&mut sim, &r);
    sim.run_until(start() + secs(1300));
    let next = sim.engine.next_wakeup().unwrap();
    // Polls are never more than a minute apart, so the wake that matters is one of them; the
    // point is that the incident opens at the end of settling even with nothing else to do.
    assert!(next - sim.now <= TimeDelta::seconds(60));
    sim.run_until(start() + secs(1700));
    assert_eq!(sim.pages(EventKind::Opened, r.disk), 1);
}
