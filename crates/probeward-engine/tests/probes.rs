//! Scenario tests for remote probes (PRD section 7, probe continuity): a lost connection, replay
//! of buffered samples, reconciling from fresh scans, and polls a probe could not carry out.

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    Effect, EventKind, IncidentSubject, Input, NodeRef, PollReason, TimelineKind, UnknownReason,
};
use probeward_model::{FailureKind, Freshness, Health, ProbeId, SensorId};

/// A branch probe with one device: a master ping and an HTTP check.
fn branch(interval: u32, count: u32, repeat: u32) -> (TreeBuilder, ProbeId, SensorId, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), interval, count, repeat);
    (t, probe, ping, http)
}

fn probe_pages(sim: &Sim, kind: EventKind) -> usize {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == kind && n.sensor.is_none())
        .count()
}

fn sensor_pages(sim: &Sim) -> usize {
    sim.notifications()
        .iter()
        .filter(|n| n.sensor.is_some())
        .count()
}

#[test]
fn a_lost_probe_opens_one_probe_incident_and_leaves_its_sensors_unknown_not_down() {
    let (t, probe, ping, http) = branch(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.health,
        Some(Health::Up)
    );
    sim.clear_log();

    sim.input(Input::ProbeDisconnected { probe });
    // A second report of the same loss changes nothing.
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(3600));

    assert_eq!(
        probe_pages(&sim, EventKind::Opened),
        1,
        "one probe incident"
    );
    assert_eq!(
        sensor_pages(&sim),
        0,
        "no sensor pages while the probe is lost"
    );
    let opened: Vec<_> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::IncidentOpened(i) => Some(i.subject),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![IncidentSubject::Probe { probe }]);
    for s in [ping, http] {
        let v = sim.engine.sensor(s).unwrap();
        assert_eq!(v.status.freshness, Freshness::Unknown);
        assert_eq!(
            v.status.unknown_reason,
            Some(UnknownReason::ProbeNotReporting { probe })
        );
        // Health is what was last measured; a lost probe is not evidence of a dead target.
        assert_eq!(v.status.health, Some(Health::Up));
        assert!(!v.status.failing);
        assert!(
            sim.polls_of(s).is_empty(),
            "nothing is polled on a lost probe"
        );
    }
    assert!(
        sim.effects().any(|e| matches!(
            e,
            Effect::Timeline(t) if t.probe == Some(probe) && t.kind == TimelineKind::ProbeDisconnected
        )),
        "the loss is in the timeline"
    );

    sim.input(Input::ProbeConnected { probe });
    assert_eq!(probe_pages(&sim, EventKind::Recovered), 1);
    assert!(sim.engine.open_incidents().is_empty());
    check_invariants(&sim);
}

#[test]
fn replayed_failures_that_recovered_while_the_probe_was_away_never_page() {
    let (t, probe, ping, http) = branch(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    let lost_at = sim.now;
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(1200));
    sim.clear_log();

    // The probe kept polling: five failed polls, then the service came back.
    let mut replay = Vec::new();
    for k in 0..20 {
        let started = lost_at + secs(30 + 60 * k);
        let outcome = if (3..8).contains(&k) {
            fail(FailureKind::Unreachable)
        } else {
            ok()
        };
        replay.push((http, started, outcome));
        replay.push((ping, started, ok()));
    }
    sim.input(Input::ProbeConnected { probe });
    for (sensor, started, outcome) in replay {
        let effects = sim.input(Input::ReplayedSample {
            sensor,
            started,
            finished: started + secs(1),
            outcome,
        });
        // History only: exactly one sample, nothing else.
        assert_eq!(effects.len(), 1, "{effects:?}");
        assert!(
            matches!(&effects[0], Effect::RecordSample(r) if r.replayed && r.started == started)
        );
    }
    sim.run_for(secs(600));

    assert_eq!(
        sensor_pages(&sim),
        0,
        "an outage that recovered is not paged"
    );
    assert!(
        !sim.effects()
            .any(|e| matches!(e, Effect::IncidentOpened(_)))
    );
    let replayed = sim
        .effects()
        .filter(|e| matches!(e, Effect::RecordSample(r) if r.replayed))
        .count();
    assert_eq!(replayed, 40, "every buffered sample is recorded as history");
    // Current state comes from fresh scans after the reconnect.
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.status.freshness, Freshness::Fresh);
    assert_eq!(v.status.health, Some(Health::Up));
    assert!(v.last_result.unwrap().started > lost_at + secs(1200));
    check_invariants(&sim);
}

#[test]
fn a_failure_that_persists_after_the_reconnect_pages_after_its_own_failure_count() {
    let (t, probe, _ping, http) = branch(60, 3, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    let lost_at = sim.now;
    // The service fails while the probe is away and stays down.
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(1800));
    let back = sim.now;
    sim.clear_log();
    sim.input(Input::ProbeConnected { probe });
    for k in 0..25 {
        let started = lost_at + secs(10 + 60 * k);
        sim.input(Input::ReplayedSample {
            sensor: http,
            started,
            finished: started + secs(1),
            outcome: fail(FailureKind::Unreachable),
        });
    }
    // Twenty-five replayed failures do not count towards the failure count.
    assert_eq!(sim.engine.sensor(http).unwrap().consecutive_failures, 0);
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.unknown_reason,
        Some(UnknownReason::AwaitingPollAfterReconnect)
    );
    sim.run_for(secs(600));

    assert_eq!(sim.pages(EventKind::Opened, http), 1, "pages once");
    let live: Vec<_> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) if r.sensor == http && !r.replayed => Some(r.started),
            _ => None,
        })
        .collect();
    let opened = sim
        .notifications()
        .iter()
        .find(|n| n.kind == EventKind::Opened && n.sensor.is_some())
        .map(|n| n.at)
        .unwrap();
    assert!(live.len() >= 3);
    assert!(
        opened >= live[2] && opened > back,
        "the page comes with the third fresh failure: polls {live:?}, opened {opened}"
    );
    assert!(opened < live.get(3).copied().unwrap_or(opened + secs(1)));
    check_invariants(&sim);
}

#[test]
fn an_incident_open_before_the_loss_stays_open_silently_and_recovers_from_a_fresh_scan() {
    let (t, probe, _ping, http) = branch(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(600));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    sim.clear_log();
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(3600));
    assert_eq!(
        sim.pages(EventKind::Repeated, http),
        0,
        "no repeats while the probe is lost"
    );
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_some());
    sim.script(http, Script::up());
    sim.input(Input::ProbeConnected { probe });
    sim.run_for(secs(120));
    assert_eq!(sim.pages(EventKind::Recovered, http), 1);
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_none());
    check_invariants(&sim);
}

#[test]
fn an_abandoned_poll_is_neither_a_sample_nor_a_failure() {
    let (t, _probe, _ping, http) = branch(60, 1, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    // The next poll goes out but no probe session carries it.
    sim.script(http, Script::Always(Step::Hang));
    sim.clear_log();
    // Hand the poll back the moment it starts, well before its deadline.
    while sim.polls_of(http).is_empty() {
        sim.run_for(secs(1));
    }
    let req = sim.polls_of(http).first().copied().cloned().unwrap();
    assert!(sim.engine.sensor(http).unwrap().polling);
    let effects = sim.input(Input::PollAbandoned {
        sensor: http,
        poll: req.poll,
    });
    assert!(
        effects
            .iter()
            .all(|e| !matches!(e, Effect::RecordSample(_) | Effect::Notify(_))),
        "{effects:?}"
    );
    assert!(!sim.engine.sensor(http).unwrap().polling);
    // The deadline that follows does not turn it into a timeout.
    sim.run_for(secs(30));
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.consecutive_failures, 0);
    assert_eq!(v.status.freshness, Freshness::Fresh);
    assert!(
        !sim.effects()
            .any(|e| matches!(e, Effect::RecordSample(r) if r.sensor == http)),
        "no sample for a poll nobody carried out"
    );
    // A late result for it is ignored, and a stale abandon is too.
    sim.input(Input::PollFinished {
        sensor: http,
        poll: req.poll,
        started: req.started,
        finished: sim.now,
        outcome: fail(FailureKind::Unreachable),
    });
    sim.input(Input::PollAbandoned {
        sensor: http,
        poll: req.poll,
    });
    assert_eq!(sim.engine.sensor(http).unwrap().consecutive_failures, 0);
    // The sensor is polled again at its next slot, and pages once it really fails.
    sim.script(http, Script::failing(FailureKind::Unreachable));
    // The log is cleared first: the invariant checker replays effects only, and an abandon is
    // an input with no effect of its own.
    sim.clear_log();
    sim.run_for(secs(120));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    check_invariants(&sim);
}

#[test]
fn a_short_gap_of_abandoned_polls_goes_stale_and_never_pages() {
    let (t, _probe, _ping, http) = branch(60, 1, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    sim.script(http, Script::Always(Step::Hang));
    sim.clear_log();
    // Ten minutes of polls that no probe session carries.
    let until = sim.now + secs(600);
    while sim.now < until {
        sim.run_for(secs(1));
        let pending: Vec<_> = sim
            .effects()
            .filter_map(|e| match e {
                Effect::StartPoll(r) => Some((r.sensor, r.poll)),
                _ => None,
            })
            .collect();
        sim.clear_log();
        for (sensor, poll) in pending {
            sim.input(Input::PollAbandoned { sensor, poll });
        }
    }
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert!(matches!(
        v.status.unknown_reason,
        Some(UnknownReason::Stale { .. })
    ));
    assert_eq!(v.consecutive_failures, 0);
    assert!(v.open_incident.is_none());
}

#[test]
fn the_probe_incident_survives_a_core_restart_without_paging_again() {
    let (t, probe, _ping, http) = branch(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(600));
    assert_eq!(probe_pages(&sim, EventKind::Opened), 1);
    sim.clear_log();

    let later = sim.now + secs(900);
    sim.restart(t.build(later), later);
    sim.run_for(secs(600));
    assert_eq!(probe_pages(&sim, EventKind::Opened), 0, "not paged again");
    assert_eq!(sim.engine.probe_connected(probe), Some(false));
    assert!(sim.polls_of(http).is_empty());

    sim.input(Input::ProbeConnected { probe });
    sim.run_for(secs(120));
    assert_eq!(probe_pages(&sim, EventKind::Recovered), 1);
    assert!(
        !polls_with_reason(&sim, http, PollReason::CatchUp).is_empty()
            || !polls_with_reason(&sim, http, PollReason::Regular).is_empty()
    );
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.freshness,
        Freshness::Fresh
    );
    check_invariants(&sim);
}

#[test]
fn scan_now_reaches_a_connected_probe_at_once() {
    let (t, _probe, _ping, http) = branch(300, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(400));
    sim.clear_log();
    let effects = sim.input(Input::ScanNow {
        sensor: http,
        by: None,
    });
    assert!(effects.iter().any(
        |e| matches!(e, Effect::StartPoll(r) if r.sensor == http && r.reason == PollReason::ScanNow && r.started == sim.now)
    ));
}

/// A push sensor under a remote probe: reports go to the core, not through the probe, so the
/// probe's connection has nothing to do with it. It behaves exactly as under the local probe.
#[test]
fn a_push_sensor_under_a_remote_probe_ignores_the_probe_connection() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let web = t.device(NodeRef::Probe(probe), "web1");
    let http = t.sensor(web, "http_status");
    let batch = t.device(NodeRef::Probe(probe), "batch host");
    let job = t.push_sensor(batch, 20, true);
    t.timing(NodeRef::Probe(probe), 60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    let report = |sim: &mut Sim, outcome| {
        let at = sim.now;
        sim.input(Input::Pushed {
            sensor: job,
            at,
            outcome,
        })
    };
    report(&mut sim, ok());
    sim.run_for(secs(30));
    sim.input(Input::ProbeDisconnected { probe });
    sim.clear_log();

    // Reports during the probe outage count as usual.
    for _ in 0..10 {
        sim.run_for(secs(60));
        report(&mut sim, ok());
    }
    let st = sim.engine.sensor_status(job).unwrap();
    assert_eq!(st.freshness, Freshness::Fresh);
    assert_eq!(st.unknown_reason, None);
    assert_eq!(st.health, Some(Health::Up));
    let recorded: Vec<bool> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) if r.sensor == job => Some(r.replayed),
            _ => None,
        })
        .collect();
    assert!(recorded.len() >= 10, "{recorded:?}");
    assert!(
        recorded.iter().all(|replayed| !replayed),
        "state, not replayed history"
    );
    // The polled sensor next to it is cut off as usual.
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.unknown_reason,
        Some(UnknownReason::ProbeNotReporting { probe })
    );

    // A failing job pages after its own failure count while the probe is away.
    sim.run_for(secs(60));
    report(&mut sim, down_verdict());
    sim.run_for(secs(60));
    report(&mut sim, down_verdict());
    assert_eq!(sim.pages(EventKind::Opened, job), 1);

    // A replayed sample for it (a probe never polls it) is not taken.
    sim.clear_log();
    sim.input(Input::ReplayedSample {
        sensor: job,
        started: sim.now - secs(30),
        finished: sim.now - secs(30),
        outcome: ok(),
    });
    assert!(
        !sim.effects()
            .any(|e| matches!(e, Effect::RecordSample(r) if r.sensor == job)),
        "no replay for a push sensor"
    );

    // The probe coming back does not reset it: its incident stays until a good report.
    sim.input(Input::ProbeConnected { probe });
    let st = sim.engine.sensor_status(job).unwrap();
    assert_eq!(st.health, Some(Health::Down));
    assert_eq!(st.unknown_reason, None);
    report(&mut sim, ok());
    assert_eq!(sim.pages(EventKind::Recovered, job), 1);

    // Silence is judged by its own interval and grace, whatever the probe does.
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(60 + 21));
    assert_ne!(
        sim.engine.sensor_status(job).unwrap().unknown_reason,
        Some(UnknownReason::ProbeNotReporting { probe })
    );
    assert_eq!(
        sim.engine.sensor_status(job).unwrap().freshness,
        Freshness::CollectionFailure,
        "silent past interval plus grace counts as a failure, as under the local probe"
    );
}
