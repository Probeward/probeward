//! Scenario tests for how a remote probe meets schedules and maintenance windows: the probe's
//! own incident under a window on the probe node and under notification schedules, sensors
//! that are halted while their probe is away, and buffered samples replayed after a window.
//! The rules are in `docs/schedules-and-maintenance.md`.

mod common;

use chrono::{TimeZone, Utc};
use common::*;
use probeward_engine::calendar::halted_spans;
use probeward_engine::testkit::*;
use probeward_engine::{
    Effect, EventKind, IncidentSubject, Input, NodeRef, TimelineKind, UnknownReason,
};
use probeward_model::{
    DestinationId, FailureKind, Freshness, LocalTime, NotifyRule, ProbeId, ScheduleChoice,
    ScheduleSpec, SensorId, Timestamp, Weekday, WeeklyRange,
};
use uuid::Uuid;

const ONCALL: DestinationId = DestinationId(Uuid::from_u128(0x0C0C));

/// A minute on the test day, 2026-01-05 (a Monday), in UTC.
fn at(h: u32, m: u32) -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 5, h, m, 0)
        .single()
        .unwrap_or_default()
}

/// A branch probe with one device, polled every minute, paging after two failures and
/// repeating every five minutes.
fn branch() -> (TreeBuilder, ProbeId, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 300);
    (t, probe, http)
}

fn probe_notes(sim: &Sim, kind: EventKind) -> Vec<(Timestamp, Vec<DestinationId>, bool, u32)> {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == kind && n.sensor.is_none())
        .map(|n| (n.at, n.destinations.clone(), n.delayed, n.repeat_number))
        .collect()
}

fn probe_incidents_opened(sim: &Sim, probe: ProbeId) -> Vec<Timestamp> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::IncidentOpened(i) if i.subject == IncidentSubject::Probe { probe } => {
                Some(i.opened_at)
            }
            _ => None,
        })
        .collect()
}

fn probe_timeline(sim: &Sim, probe: ProbeId) -> Vec<&TimelineKind> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::Timeline(t) if t.sensor.is_none() && t.probe == Some(probe) => Some(&t.kind),
            _ => None,
        })
        .collect()
}

// ----- the probe's own incident under a window on the probe node ----------------------------

#[test]
fn a_probe_lost_inside_its_window_and_back_before_the_end_never_opens_or_notifies() {
    let (mut t, probe, _http) = branch();
    t.once(
        NodeRef::Probe(probe),
        "Site power work",
        at(9, 10),
        at(10, 0),
    );
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 15));
    sim.clear_log();

    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 50));
    sim.input(Input::ProbeConnected { probe });
    sim.run_until(at(11, 0));

    assert!(probe_incidents_opened(&sim, probe).is_empty());
    assert!(sim.notifications().is_empty(), "{:?}", sim.notifications());
    assert!(
        probe_timeline(&sim, probe)
            .iter()
            .any(|k| matches!(k, TimelineKind::ProbeLossHeld { until, .. } if *until == at(10, 0))),
        "the held loss is on the probe's timeline"
    );
    check_invariants(&sim);
}

#[test]
fn a_probe_still_away_when_its_window_ends_opens_once_then_and_repeats_from_there() {
    let (mut t, probe, _http) = branch();
    let end = at(10, 0);
    t.once(NodeRef::Probe(probe), "Site power work", at(9, 10), end);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 15));
    sim.clear_log();

    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(end - secs(1));
    assert!(probe_incidents_opened(&sim, probe).is_empty());
    assert!(sim.notifications().is_empty());

    sim.run_until(end + secs(601));
    assert_eq!(probe_incidents_opened(&sim, probe), vec![end]);
    let opened = probe_notes(&sim, EventKind::Opened);
    assert_eq!(opened, vec![(end, vec![PAGER], false, 0)]);
    let repeats: Vec<Timestamp> = probe_notes(&sim, EventKind::Repeated)
        .into_iter()
        .map(|r| r.0)
        .collect();
    assert_eq!(repeats, vec![end + secs(300), end + secs(600)]);

    // Back after the window: an ordinary recovery.
    sim.input(Input::ProbeConnected { probe });
    assert_eq!(probe_notes(&sim, EventKind::Recovered).len(), 1);
    check_invariants(&sim);
}

#[test]
fn a_window_starting_on_an_open_probe_incident_holds_its_repeats_and_closes_it_quietly() {
    let (mut t, probe, _http) = branch();
    t.once(
        NodeRef::Probe(probe),
        "Site power work",
        at(9, 20),
        at(10, 0),
    );
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 0));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 19));
    assert_eq!(probe_notes(&sim, EventKind::Opened).len(), 1);
    sim.clear_log();

    sim.run_until(at(9, 50));
    assert!(
        sim.notifications().is_empty(),
        "no repeats inside the window: {:?}",
        sim.notifications()
    );
    sim.input(Input::ProbeConnected { probe });
    sim.run_until(at(11, 0));
    assert!(sim.notifications().is_empty(), "closed without a recovery");
    assert!(
        sim.effects()
            .any(|e| matches!(e, Effect::IncidentRecovered { .. }))
    );
    assert!(
        probe_timeline(&sim, probe)
            .iter()
            .any(|k| matches!(k, TimelineKind::RecoveredInMaintenance { .. }))
    );
    check_invariants(&sim);
}

#[test]
fn an_open_probe_incident_resumes_repeats_from_the_end_of_the_window() {
    let (mut t, probe, _http) = branch();
    let end = at(10, 0);
    t.once(NodeRef::Probe(probe), "Site power work", at(9, 20), end);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 0));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 19));
    sim.clear_log();
    sim.run_until(end + secs(301));
    let repeats: Vec<Timestamp> = probe_notes(&sim, EventKind::Repeated)
        .into_iter()
        .map(|r| r.0)
        .collect();
    assert_eq!(repeats, vec![end + secs(300)]);
    assert!(
        probe_notes(&sim, EventKind::Opened).is_empty(),
        "the incident is not opened a second time"
    );
    check_invariants(&sim);
}

#[test]
fn a_restart_keeps_a_held_probe_loss_and_a_window_that_ended_during_downtime_opens_once() {
    let (mut t, probe, _http) = branch();
    t.once(
        NodeRef::Probe(probe),
        "Site power work",
        at(9, 10),
        at(10, 0),
    );
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 15));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 30));
    sim.clear_log();

    // Mid-window: still held.
    sim.restart(t.build(at(9, 40)), at(9, 40));
    sim.run_until(at(9, 59));
    assert!(sim.notifications().is_empty());

    // The window ended while the core was down: the probe pages once on start.
    sim.restart(t.build(at(10, 30)), at(10, 30));
    sim.run_until(at(10, 31));
    assert_eq!(probe_incidents_opened(&sim, probe), vec![at(10, 30)]);
    assert_eq!(probe_notes(&sim, EventKind::Opened).len(), 1);
    sim.restart(t.build(at(10, 32)), at(10, 32));
    sim.run_until(at(10, 33));
    assert_eq!(
        probe_notes(&sim, EventKind::Opened).len(),
        1,
        "not again after a further restart"
    );
}

// ----- notification schedules on the probe's notify rules -----------------------------------

#[test]
fn a_probe_incident_waits_for_a_closed_notification_schedule_and_is_told_late_once() {
    let (mut t, probe, _http) = branch();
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
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 30));
    sim.clear_log();

    sim.input(Input::ProbeDisconnected { probe });
    let opened = probe_notes(&sim, EventKind::Opened);
    assert_eq!(opened, vec![(at(9, 30), vec![PAGER], false, 0)]);
    assert!(probe_timeline(&sim, probe).iter().any(|k| matches!(
        k,
        TimelineKind::NotificationHeld { destinations, .. } if destinations == &vec![ONCALL]
    )));

    sim.run_until(at(10, 11));
    let opened = probe_notes(&sim, EventKind::Opened);
    assert_eq!(
        opened,
        vec![
            (at(9, 30), vec![PAGER], false, 0),
            (at(10, 0), vec![ONCALL], true, 0)
        ]
    );
    // Repeats before the schedule opened went to the pager only; on-call has its own cadence.
    let repeats = probe_notes(&sim, EventKind::Repeated);
    assert!(
        repeats
            .iter()
            .filter(|r| r.0 < at(10, 0))
            .all(|r| r.1 == vec![PAGER]),
        "{repeats:?}"
    );
    assert!(
        repeats
            .iter()
            .any(|r| r.0 == at(10, 5) && r.1 == vec![ONCALL] && r.3 == 1),
        "{repeats:?}"
    );

    sim.input(Input::ProbeConnected { probe });
    let recovered = probe_notes(&sim, EventKind::Recovered);
    assert_eq!(recovered.len(), 1);
    assert!(recovered[0].1.contains(&PAGER) && recovered[0].1.contains(&ONCALL));
    check_invariants(&sim);
}

#[test]
fn a_probe_back_before_the_notification_schedule_opens_is_never_told_to_the_waiting_destination() {
    let (mut t, probe, _http) = branch();
    let sched = t.daily_schedule("Business hours", "UTC", "10:00", "18:00");
    t.settings(NodeRef::Probe(probe)).notify = Some(vec![NotifyRule {
        destination: ONCALL,
        on_warning: false,
        schedule: Some(sched),
    }]);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 30));
    sim.clear_log();
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 45));
    sim.input(Input::ProbeConnected { probe });
    sim.run_until(at(11, 0));
    assert!(sim.notifications().is_empty(), "{:?}", sim.notifications());
    check_invariants(&sim);
}

// ----- sensors on a probe that is away -----------------------------------------------------

#[test]
fn a_sensor_outside_its_schedule_is_not_polled_on_reconnect_and_never_pages_for_the_loss() {
    let (mut t, probe, http) = branch();
    let sched = t.daily_schedule("Office hours", "UTC", "09:00", "10:00");
    t.settings(NodeRef::Sensor(http)).monitoring_schedule = Some(ScheduleChoice::Schedule(sched));
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(10, 10));
    sim.clear_log();

    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(10, 40));
    sim.input(Input::ProbeConnected { probe });
    sim.run_until(at(11, 0));
    assert!(
        sim.polls_of(http).is_empty(),
        "a sensor outside its schedule is not polled when its probe returns"
    );
    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.outside_schedule.is_some());
    assert!(v.open_incident.is_none());
    assert_eq!(sim.pages(EventKind::Opened, http), 0);
    check_invariants(&sim);
}

/// Open 09:00-09:30 and from 10:00, every day, in UTC.
fn split_day(t: &mut TreeBuilder) -> probeward_model::ScheduleId {
    let range = |a: &str, b: &str| WeeklyRange {
        days: Weekday::ALL.to_vec(),
        start: a.parse().unwrap_or(LocalTime::MIDNIGHT),
        end: b.parse().unwrap_or(LocalTime::END_OF_DAY),
    };
    t.schedule(
        "Split day",
        ScheduleSpec {
            time_zone: "UTC".into(),
            ranges: vec![range("09:00", "09:30"), range("10:00", "24:00")],
            exceptions: vec![],
        },
    )
}

#[test]
fn a_schedule_opening_while_the_probe_is_away_leaves_the_sensor_waiting_on_the_probe() {
    let (mut t, probe, http) = branch();
    let sched = split_day(&mut t);
    t.settings(NodeRef::Sensor(http)).monitoring_schedule = Some(ScheduleChoice::Schedule(sched));
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 40));
    assert!(sim.engine.sensor(http).unwrap().last_result.is_some());
    sim.input(Input::ProbeDisconnected { probe });
    sim.clear_log();
    sim.run_until(at(11, 0));

    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.outside_schedule.is_none());
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert_eq!(
        v.status.unknown_reason,
        Some(UnknownReason::ProbeNotReporting { probe }),
        "the probe, not the schedule, is why it is unknown"
    );
    assert!(sim.polls_of(http).is_empty());
    assert_eq!(sim.pages(EventKind::Opened, http), 0);
    // When the probe comes back the sensor is polled and decided from fresh results.
    sim.input(Input::ProbeConnected { probe });
    sim.run_until(at(11, 5));
    assert!(!sim.polls_of(http).is_empty());
    check_invariants(&sim);
}

#[test]
fn halted_spans_cover_the_closed_schedule_and_stop_polling_windows_up_the_tree() {
    let (mut t, probe, http) = branch();
    let sched = split_day(&mut t);
    t.settings(NodeRef::Sensor(http)).monitoring_schedule = Some(ScheduleChoice::Schedule(sched));
    let w = t.once(
        NodeRef::Probe(probe),
        "Site power work",
        at(12, 0),
        at(13, 0),
    );
    let quiet_only = t.once(NodeRef::Probe(probe), "Quiet only", at(14, 0), at(15, 0));
    if let Some(w) = t.window_mut(w) {
        w.stop_polling = true;
    }
    assert!(t.window_mut(quiet_only).is_some_and(|w| !w.stop_polling));
    let config = t.build(start());
    let spans = halted_spans(&config, at(0, 0), at(23, 0));
    assert_eq!(
        spans.get(&http).cloned().unwrap_or_default(),
        vec![
            (at(0, 0), at(9, 0)),
            (at(9, 30), at(10, 0)),
            (at(12, 0), at(13, 0)),
        ]
    );
    // The ping has no schedule: only the window that stops polling.
    let ping = config
        .sensors
        .iter()
        .find(|s| s.id != http)
        .map(|s| s.id)
        .unwrap();
    assert_eq!(
        spans.get(&ping).cloned().unwrap_or_default(),
        vec![(at(12, 0), at(13, 0))]
    );
}

// ----- buffered samples replayed after a window --------------------------------------------

#[test]
fn failures_replayed_from_inside_a_maintenance_window_are_history_only() {
    let (mut t, probe, http) = branch();
    let end = at(10, 0);
    t.once(NodeRef::Probe(probe), "Site power work", at(9, 10), end);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_until(at(9, 15));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_until(at(9, 50));
    sim.clear_log();

    sim.input(Input::ProbeConnected { probe });
    for k in 0..30 {
        let started = at(9, 16) + secs(60 * k);
        let effects = sim.input(Input::ReplayedSample {
            sensor: http,
            started,
            finished: started + secs(1),
            outcome: fail(FailureKind::Unreachable),
        });
        assert_eq!(effects.len(), 1, "{effects:?}");
        assert!(matches!(&effects[0], Effect::RecordSample(r) if r.replayed));
    }
    // Well past the end of the window, with the service healthy again.
    sim.run_until(end + secs(900));
    assert!(
        !sim.effects()
            .any(|e| matches!(e, Effect::IncidentOpened(_))),
        "nothing opens after the fact"
    );
    assert!(sim.notifications().is_empty(), "{:?}", sim.notifications());
    check_invariants(&sim);
}
