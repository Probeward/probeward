//! Scenario tests for incidents, notifications, dependencies and control actions.

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    AckTarget, CloseReason, ConfigError, Effect, Engine, EngineError, EventKind, Input, NodeRef,
    PollReason, Rejection, Severity, TimelineKind, Trigger, UnknownReason, validate_config,
};
use probeward_model::{
    DestinationId, FailureKind, Freshness, Health, Limits, NotifyRule, Pause, SensorId, UserId,
};
use uuid::Uuid;

const ALICE: UserId = UserId(Uuid::from_u128(0xA11CE));
const WARN_DEST: DestinationId = DestinationId(Uuid::from_u128(0x3A3A));

/// One device with a master ping and one service sensor.
fn one_device(interval: u32, count: u32, repeat: u32) -> (TreeBuilder, SensorId, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), interval, count, repeat);
    (t, ping, http)
}

fn notify_times(sim: &Sim, kind: EventKind) -> Vec<probeward_model::Timestamp> {
    sim.notifications()
        .iter()
        .filter(|n| n.kind == kind)
        .map(|n| n.at)
        .collect()
}

// ----- repeats and acknowledge ------------------------------------------------------------

#[test]
fn repeats_fire_at_the_interval_and_stop_on_recovery() {
    let (t, _, http) = one_device(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    let from = start() + secs(300);
    let until = start() + secs(300 + 37 * 60);
    sim.script(
        http,
        Script::fail_between(from, until, FailureKind::Unreachable),
    );
    sim.run_for(secs(3 * 3600));
    let opened = notify_times(&sim, EventKind::Opened);
    let repeats = notify_times(&sim, EventKind::Repeated);
    assert_eq!(opened.len(), 1);
    // Open about a minute after the first failure; the outage lasts 37 minutes, so repeats at
    // +10, +20 and +30 minutes, then the recovery stops them.
    assert_eq!(repeats.len(), 3);
    assert_eq!(repeats[0] - opened[0], secs(600));
    assert_eq!(repeats[1] - repeats[0], secs(600));
    assert_eq!(repeats[2] - repeats[1], secs(600));
    assert_eq!(sim.pages(EventKind::Recovered, http), 1);
    let numbers: Vec<u32> = sim
        .notifications()
        .iter()
        .filter(|n| n.kind == EventKind::Repeated)
        .map(|n| n.repeat_number)
        .collect();
    assert_eq!(numbers, vec![1, 2, 3]);
    check_invariants(&sim);
}

#[test]
fn repeat_interval_zero_disables_repeats() {
    let (t, _, http) = one_device(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(6 * 3600));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    assert_eq!(sim.pages_of(EventKind::Repeated), 0);
}

#[test]
fn acknowledge_records_the_owner_and_stops_repeats() {
    let (t, _, http) = one_device(60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(start(), start() + secs(3 * 3600), FailureKind::Unreachable),
    );
    sim.run_for(secs(17 * 60));
    let repeats_before = sim.pages_of(EventKind::Repeated);
    assert!(repeats_before >= 2, "{repeats_before}");
    let inc = sim.engine.sensor(http).unwrap().open_incident.unwrap();

    let fx = sim.input(Input::Acknowledge {
        target: AckTarget::Incident(inc.id),
        by: ALICE,
        note: Some("looking into it".into()),
    });
    assert!(fx.iter().any(
        |e| matches!(e, Effect::IncidentAcknowledged { incident, acknowledgement, .. }
        if *incident == inc.id && acknowledgement.by == ALICE)
    ));
    assert!(fx.iter().any(|e| matches!(e, Effect::Timeline(t)
        if matches!(&t.kind, TimelineKind::Acknowledged { by, note: Some(n) } if *by == ALICE && n == "looking into it"))));
    let v = sim.engine.sensor(http).unwrap();
    assert!(v.status.handling.acknowledged);
    assert_eq!(v.open_incident.unwrap().acknowledged.unwrap().by, ALICE);

    sim.run_for(secs(2 * 3600));
    assert_eq!(
        sim.pages_of(EventKind::Repeated),
        repeats_before,
        "no repeats after acknowledge"
    );
    sim.run_for(secs(2 * 3600));
    // Recovery is still notified, once.
    assert_eq!(sim.pages(EventKind::Recovered, http), 1);
    let rec = sim
        .notifications()
        .into_iter()
        .find(|n| n.kind == EventKind::Recovered)
        .unwrap()
        .clone();
    assert_eq!(rec.acknowledged.unwrap().by, ALICE);
    check_invariants(&sim);
}

#[test]
fn acknowledge_by_sensor_and_rejections() {
    let (t, ping, http) = one_device(60, 1, 300);
    let mut sim = Sim::new(t.build(start()), start());
    let fx = sim.input(Input::Acknowledge {
        target: AckTarget::Sensor(http),
        by: ALICE,
        note: None,
    });
    assert_eq!(fx, vec![Effect::ControlRejected(Rejection::NoOpenIncident)]);
    let fx = sim.input(Input::Acknowledge {
        target: AckTarget::Incident(probeward_model::IncidentId(Uuid::from_u128(5))),
        by: ALICE,
        note: None,
    });
    assert_eq!(
        fx,
        vec![Effect::ControlRejected(Rejection::UnknownIncident)]
    );
    sim.script(http, Script::failing(FailureKind::Protocol));
    sim.run_for(secs(180));
    let fx = sim.input(Input::Acknowledge {
        target: AckTarget::Sensor(http),
        by: ALICE,
        note: None,
    });
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::IncidentAcknowledged { .. }))
    );
    assert!(sim.engine.sensor(ping).unwrap().open_incident.is_none());
}

// ----- flapping and warning ----------------------------------------------------------------

#[test]
fn flapping_below_the_failure_count_never_pages() {
    let (t, _, http) = one_device(60, 3, 600);
    let mut sim = Sim::new(t.build(start()), start());
    let f = fail(FailureKind::Timeout);
    let pattern = vec![
        ok(),
        f.clone(),
        f.clone(),
        ok(),
        f.clone(),
        ok(),
        f.clone(),
        f.clone(),
        ok(),
        f.clone(),
        f.clone(),
        ok(),
        ok(),
        f.clone(),
        ok(),
        f.clone(),
        f.clone(),
    ];
    sim.script(http, Script::sequence(pattern, ok()));
    sim.run_for(secs(3600));
    assert_eq!(sim.notifications().len(), 0);
    assert!(
        sim.effects()
            .all(|e| !matches!(e, Effect::IncidentOpened(_)))
    );
    // Every flap is still visible.
    let to_failing = sim
        .effects()
        .filter(|e| {
            matches!(e, Effect::SensorStateChanged { sensor, before, after, .. }
            if *sensor == http && !before.failing && after.failing)
        })
        .count();
    assert_eq!(to_failing, 6);
}

fn cpu_device(rules: Vec<NotifyRule>) -> (TreeBuilder, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "sw1");
    let cpu = t.sensor(dev, "snmp_cpu");
    t.limits(
        cpu,
        "load_pct",
        Limits {
            warn_max: Some(80.0),
            error_max: Some(90.0),
            ..Default::default()
        },
    );
    t.timing(NodeRef::Probe(probe), 60, 2, 0);
    t.settings(NodeRef::Device(dev)).notify = Some(rules);
    (t, cpu)
}

fn cpu_script(sim: &mut Sim, cpu: SensorId, values: Vec<f64>, then: f64) {
    sim.script(
        cpu,
        Script::sequence(
            values
                .into_iter()
                .map(|v| ok_value("load_pct", v))
                .collect(),
            ok_value("load_pct", then),
        ),
    );
}

#[test]
fn warning_does_not_page_by_default() {
    let (t, cpu) = cpu_device(vec![NotifyRule {
        destination: PAGER,
        on_warning: false,
        schedule: None,
    }]);
    let mut sim = Sim::new(t.build(start()), start());
    cpu_script(&mut sim, cpu, vec![50.0], 85.0);
    sim.run_for(secs(3 * 3600));
    let v = sim.engine.sensor(cpu).unwrap();
    assert_eq!(v.status.health, Some(Health::Warning), "visible");
    assert!(!v.status.failing);
    assert!(v.open_incident.is_none());
    assert_eq!(sim.notifications().len(), 0);
    assert!(
        matches!(v.trigger, Some(Trigger::Limit { bound: probeward_engine::LimitBound::WarnMax, limit, value, .. })
        if limit == 80.0 && value == 85.0)
    );
}

/// A ping sensor with the default limit of the jitter channel: a warning at 30 ms and no
/// error limit, so that sensors which gain the channel on upgrade can never page because of it.
fn ping_with_jitter_limit(rules: Vec<NotifyRule>) -> (TreeBuilder, SensorId) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "router1");
    let ping = t.sensor(dev, "ping");
    t.limits(
        ping,
        "jitter_ms",
        Limits {
            warn_max: Some(30.0),
            ..Default::default()
        },
    );
    t.timing(NodeRef::Probe(probe), 60, 2, 0);
    t.settings(NodeRef::Device(dev)).notify = Some(rules);
    (t, ping)
}

fn ping_poll(rtt: f64, jitter: Option<f64>) -> probeward_model::PollOutcome {
    let mut channels = vec![probeward_model::ChannelValue::new("rtt_avg_ms", rtt)];
    channels.extend(jitter.map(|j| probeward_model::ChannelValue::new("jitter_ms", j)));
    probeward_model::PollOutcome::Ok {
        channels,
        verdict: None,
        message: None,
        descriptors: Box::default(),
        events: Box::default(),
    }
}

#[test]
fn high_ping_jitter_is_a_warning_that_pages_nobody_by_default() {
    let (t, ping) = ping_with_jitter_limit(vec![NotifyRule {
        destination: PAGER,
        on_warning: false,
        schedule: None,
    }]);
    let mut sim = Sim::new(t.build(start()), start());
    // Steady, then jittery for a long time, with the round-trip time fine throughout.
    let mut polls = vec![ping_poll(12.0, Some(2.0)), ping_poll(12.0, Some(3.0))];
    polls.extend((0..20).map(|_| ping_poll(14.0, Some(45.0))));
    sim.script(ping, Script::sequence(polls, ping_poll(12.0, Some(2.0))));
    sim.run_for(secs(10 * 60));
    let v = sim.engine.sensor(ping).unwrap();
    assert_eq!(v.status.health, Some(Health::Warning), "visible");
    assert!(!v.status.failing, "a warning is not a failure");
    assert!(v.open_incident.is_none());
    assert_eq!(sim.notifications().len(), 0, "nobody is paged");
    assert!(
        matches!(v.trigger, Some(Trigger::Limit { bound: probeward_engine::LimitBound::WarnMax, limit, value, .. })
        if limit == 30.0 && value == 45.0)
    );
    check_invariants(&sim);
}

#[test]
fn a_poll_without_the_jitter_channel_is_not_held_against_the_sensor() {
    let (t, ping) = ping_with_jitter_limit(vec![NotifyRule {
        destination: WARN_DEST,
        on_warning: true,
        schedule: None,
    }]);
    let mut sim = Sim::new(t.build(start()), start());
    // One reply of four: the sensor has a round-trip time and no jitter. After a warning the
    // sensor is healthy again on such a poll, and the warning page closes.
    let mut polls = vec![ping_poll(12.0, Some(45.0)); 4];
    polls.extend((0..20).map(|_| ping_poll(12.0, None)));
    sim.script(ping, Script::sequence(polls, ping_poll(12.0, None)));
    sim.run_for(secs(15 * 60));
    assert_eq!(sim.pages(EventKind::Opened, ping), 1, "only for opted in");
    assert_eq!(sim.pages(EventKind::Recovered, ping), 1);
    let v = sim.engine.sensor(ping).unwrap();
    assert_eq!(v.status.health, Some(Health::Up));
    assert!(v.open_incident.is_none());
    check_invariants(&sim);
}

#[test]
fn warning_pages_only_opted_in_destinations() {
    let (t, cpu) = cpu_device(vec![
        NotifyRule {
            destination: PAGER,
            on_warning: false,
            schedule: None,
        },
        NotifyRule {
            destination: WARN_DEST,
            on_warning: true,
            schedule: None,
        },
    ]);
    let mut sim = Sim::new(t.build(start()), start());
    // Up, then warning for a while, then back up.
    let mut values = vec![50.0, 50.0];
    values.extend([85.0; 10]);
    cpu_script(&mut sim, cpu, values, 40.0);
    sim.run_for(secs(3600));
    assert_eq!(sim.pages(EventKind::Opened, cpu), 1);
    assert_eq!(sim.pages(EventKind::Recovered, cpu), 1);
    for n in sim.notifications() {
        assert_eq!(n.severity, Severity::Warning);
        assert_eq!(
            n.destinations,
            vec![WARN_DEST],
            "only the opted-in destination"
        );
    }
    // Opened after the failure count of warning polls, not on the first.
    let t = trace(&sim, cpu);
    assert_eq!(squash(t), vec!["ok", "OPENED", "ok", "RECOVERED", "ok"]);
    check_invariants(&sim);
}

#[test]
fn warning_incident_escalates_to_down_for_everyone() {
    let (t, cpu) = cpu_device(vec![
        NotifyRule {
            destination: PAGER,
            on_warning: false,
            schedule: None,
        },
        NotifyRule {
            destination: WARN_DEST,
            on_warning: true,
            schedule: None,
        },
    ]);
    let mut sim = Sim::new(t.build(start()), start());
    let mut values = vec![50.0];
    values.extend([85.0; 3]);
    values.extend([95.0; 4]);
    cpu_script(&mut sim, cpu, values, 30.0);
    sim.run_for(secs(3600));
    let opened: Vec<_> = sim
        .notifications()
        .into_iter()
        .filter(|n| n.kind == EventKind::Opened)
        .map(|n| (n.severity, n.destinations.clone()))
        .collect();
    assert_eq!(
        opened,
        vec![
            (Severity::Warning, vec![WARN_DEST]),
            (Severity::Down, vec![PAGER, WARN_DEST])
        ]
    );
    assert!(sim.effects().any(|e| matches!(
        e,
        Effect::IncidentClosed {
            reason: CloseReason::Escalated,
            ..
        }
    )));
    let recovered: Vec<_> = sim
        .notifications()
        .into_iter()
        .filter(|n| n.kind == EventKind::Recovered)
        .map(|n| (n.severity, n.destinations.clone()))
        .collect();
    assert_eq!(recovered, vec![(Severity::Down, vec![PAGER, WARN_DEST])]);
    check_invariants(&sim);
}

#[test]
fn error_limit_breach_counts_like_a_failed_poll() {
    let (t, cpu) = cpu_device(vec![NotifyRule {
        destination: PAGER,
        on_warning: false,
        schedule: None,
    }]);
    let mut sim = Sim::new(t.build(start()), start());
    cpu_script(&mut sim, cpu, vec![50.0, 95.0, 96.0], 20.0);
    sim.run_for(secs(1800));
    assert_eq!(
        squash(trace(&sim, cpu)),
        vec!["ok", "fail", "fail", "OPENED", "ok", "RECOVERED", "ok"]
    );
    let n = sim.notifications()[0].clone();
    assert!(
        matches!(&n.trigger, Trigger::Limit { channel, value, limit, bound: probeward_engine::LimitBound::ErrorMax, health: Health::Down }
        if channel.as_str() == "load_pct" && *value == 96.0 && *limit == 90.0),
        "the incident carries the latest breach"
    );
    // A breach is a successful poll: freshness stays Fresh, health is Down.
    assert_eq!(n.status.unwrap().freshness, Freshness::Fresh);
}

#[test]
fn a_sensor_verdict_counts_towards_health() {
    let (t, _, http) = one_device(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::sequence(vec![ok(), down_verdict(), down_verdict()], ok()),
    );
    sim.run_for(secs(1200));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let n = sim.notifications()[0].clone();
    assert!(
        matches!(&n.trigger, Trigger::Verdict { health: Health::Down, message: Some(m) } if m == "unexpected status")
    );
}

// ----- pause -------------------------------------------------------------------------------

fn pause_until(t: &mut TreeBuilder, node: NodeRef, until: probeward_model::Timestamp) {
    t.settings(node).pause = Some(Pause {
        until: Some(until),
        by: Some(ALICE),
        reason: Some("patching".into()),
    });
}

#[test]
fn timed_pause_expiry_polls_before_deciding_health() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "db1");
    let svc = t.sensor(dev, "tcp_port");
    t.timing(NodeRef::Probe(probe), 300, 2, 600);
    let config = t.build(start());
    let mut sim = Sim::new(config, start());
    // One failure just before the pause: below the count.
    sim.script(
        svc,
        Script::sequence(
            vec![ok(), fail(FailureKind::Unreachable)],
            fail(FailureKind::Unreachable),
        ),
    );
    while sim.engine.sensor(svc).unwrap().consecutive_failures == 0 {
        sim.run_for(secs(5));
    }
    assert_eq!(sim.engine.sensor(svc).unwrap().consecutive_failures, 1);

    let until = sim.now + secs(3600);
    pause_until(&mut t, NodeRef::Device(dev), until);
    sim.apply_config(t.build(sim.now));
    let v = sim.engine.sensor(svc).unwrap();
    assert!(v.status.handling.paused);
    assert_eq!(v.consecutive_failures, 0);
    assert!(
        sim.timeline_for(svc)
            .iter()
            .any(|k| matches!(k, TimelineKind::PauseStarted { by: Some(b), .. } if *b == ALICE))
    );
    sim.clear_log();

    sim.run_until(until - secs(1));
    assert!(sim.polls_of(svc).is_empty(), "no polls while paused");
    assert_eq!(sim.notifications().len(), 0);

    // At expiry the sensor is polled at once, and health waits for that poll.
    sim.run_until(until);
    let polls = sim.polls_of(svc);
    assert_eq!(polls.len(), 1, "{polls:#?}");
    assert_eq!(polls[0].reason, PollReason::PauseEnded);
    assert_eq!(polls[0].started, until);
    let v = sim.engine.sensor(svc).unwrap();
    assert!(!v.status.handling.paused);
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert_eq!(
        v.status.unknown_reason,
        Some(UnknownReason::AwaitingPollAfterPause)
    );
    assert!(
        sim.timeline_for(svc)
            .iter()
            .any(|k| matches!(k, TimelineKind::PauseEnded { expired: true }))
    );

    // The post-pause poll fails: that is failure one of two, so no page from pre-pause state.
    sim.run_for(secs(1));
    assert_eq!(sim.engine.sensor(svc).unwrap().consecutive_failures, 1);
    assert_eq!(sim.notifications().len(), 0);
    sim.run_for(secs(400));
    assert_eq!(
        sim.pages(EventKind::Opened, svc),
        1,
        "the second post-pause failure pages"
    );
    check_invariants(&sim);
}

#[test]
fn pause_while_an_incident_is_open_holds_it_silently_and_recovers_after_a_good_poll() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "db1");
    let svc = t.sensor(dev, "tcp_port");
    t.timing(NodeRef::Probe(probe), 60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    let fixed = start() + secs(1800);
    sim.script(
        svc,
        Script::fail_between(start(), fixed, FailureKind::Unreachable),
    );
    sim.run_for(secs(400));
    assert_eq!(sim.pages(EventKind::Opened, svc), 1);
    let until = sim.now + secs(3600);
    pause_until(&mut t, NodeRef::Probe(probe), until);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_until(until - secs(1));
    // Open, silent: no repeats, no recovery, no polls; the problem was fixed meanwhile but
    // nothing has seen it yet.
    assert_eq!(sim.notifications().len(), 0);
    assert!(sim.polls_of(svc).is_empty());
    assert!(sim.engine.sensor(svc).unwrap().open_incident.is_some());
    sim.run_for(secs(5));
    assert_eq!(
        sim.pages(EventKind::Recovered, svc),
        1,
        "recovered by the post-pause poll"
    );
    assert_eq!(sim.notifications().len(), 1);
    check_invariants(&sim);
}

#[test]
fn pause_with_open_incident_that_still_fails_resumes_repeats_without_reopening() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "db1");
    let svc = t.sensor(dev, "tcp_port");
    t.timing(NodeRef::Probe(probe), 60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(svc, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(400));
    let inc = sim.engine.sensor(svc).unwrap().open_incident.unwrap().id;
    let until = sim.now + secs(1800);
    pause_until(&mut t, NodeRef::Sensor(svc), until);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_until(until + secs(299));
    assert_eq!(sim.notifications().len(), 0);
    sim.run_until(until + secs(300));
    assert_eq!(
        sim.pages(EventKind::Repeated, svc),
        1,
        "repeats resume a repeat interval after the pause"
    );
    assert_eq!(
        sim.engine.sensor(svc).unwrap().open_incident.unwrap().id,
        inc,
        "same incident"
    );
    assert_eq!(sim.pages(EventKind::Opened, svc), 0);
}

#[test]
fn lifting_a_pause_by_configuration_also_polls_first() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "db1");
    let svc = t.sensor(dev, "tcp_port");
    t.timing(NodeRef::Probe(probe), 600, 2, 300);
    t.settings(NodeRef::Device(dev)).pause = Some(Pause {
        until: None,
        by: None,
        reason: None,
    });
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(7200));
    assert!(sim.polls_of(svc).is_empty(), "paused until resumed");
    t.settings(NodeRef::Device(dev)).pause = None;
    sim.apply_config(t.build(sim.now));
    let polls = sim.polls_of(svc);
    assert_eq!(polls.len(), 1);
    assert_eq!(polls[0].reason, PollReason::PauseEnded);
    assert!(
        sim.timeline_for(svc)
            .iter()
            .any(|k| matches!(k, TimelineKind::PauseEnded { expired: false }))
    );
}

// ----- simulate error ------------------------------------------------------------------------

#[test]
fn simulate_error_goes_through_the_real_notification_path_and_clears() {
    let (t, _, http) = one_device(60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(200));
    let fx = sim.input(Input::SimulateError {
        sensor: http,
        by: ALICE,
    });
    let opened: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Notify(n) => Some(n.as_ref().clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened.len(), 1, "pages at once");
    assert!(opened[0].simulated);
    assert_eq!(opened[0].kind, EventKind::Opened);
    assert_eq!(opened[0].payload_event_type(), "simulated");
    assert_eq!(opened[0].destinations, vec![PAGER]);
    assert_eq!(opened[0].trigger, Trigger::Simulated { by: ALICE });
    assert!(fx.iter().any(|e| matches!(e, Effect::SensorStateChanged { simulated: true, after, .. } if after.handling.simulated)));
    assert!(fx.iter().any(|e| matches!(e, Effect::Timeline(t) if t.simulated && matches!(t.kind, TimelineKind::SimulationStarted { .. }))));
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::IncidentOpened(i) if i.simulated))
    );
    // Measured health is untouched; real polls continue.
    assert_eq!(
        sim.engine.sensor(http).unwrap().status.health,
        Some(Health::Up)
    );
    assert_eq!(
        sim.input(Input::SimulateError {
            sensor: http,
            by: ALICE
        }),
        vec![Effect::ControlRejected(Rejection::AlreadySimulated)]
    );

    sim.run_for(secs(301));
    assert_eq!(
        sim.pages(EventKind::Repeated, http),
        1,
        "repeats like a real incident"
    );
    assert!(sim.notifications().iter().all(|n| n.simulated));
    assert!(!polls_with_reason(&sim, http, PollReason::Regular).is_empty());

    let fx = sim.input(Input::ClearSimulation {
        sensor: http,
        by: ALICE,
    });
    let rec: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Notify(n) => Some(n.as_ref().clone()),
            _ => None,
        })
        .collect();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].kind, EventKind::Recovered);
    assert!(rec[0].simulated);
    assert!(fx.iter().any(|e| matches!(
        e,
        Effect::IncidentRecovered {
            simulated: true,
            ..
        }
    )));
    assert!(
        fx.iter().any(
            |e| matches!(e, Effect::StartPoll(r) if r.reason == PollReason::SimulationCleared)
        )
    );
    let v = sim.engine.sensor(http).unwrap();
    assert!(!v.status.handling.simulated);
    assert!(v.open_incident.is_none());
    sim.run_for(secs(3600));
    assert_eq!(sim.pages_of(EventKind::Opened), 1);
    assert_eq!(sim.pages_of(EventKind::Recovered), 1);
    assert_eq!(
        sim.input(Input::ClearSimulation {
            sensor: http,
            by: ALICE
        }),
        vec![Effect::ControlRejected(Rejection::NotSimulated)]
    );
    check_invariants(&sim);
}

#[test]
fn a_real_failure_during_a_simulation_ends_it_and_pages_for_real() {
    let (t, _, http) = one_device(60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(100));
    sim.input(Input::SimulateError {
        sensor: http,
        by: ALICE,
    });
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(600));
    let kinds: Vec<_> = sim
        .notifications()
        .iter()
        .map(|n| (n.kind, n.simulated))
        .collect();
    assert_eq!(
        kinds,
        vec![(EventKind::Opened, true), (EventKind::Opened, false)]
    );
    assert!(sim.effects().any(|e| matches!(
        e,
        Effect::IncidentClosed {
            reason: CloseReason::SupersededByRealFailure,
            ..
        }
    )));
    assert!(
        sim.timeline_for(http)
            .iter()
            .any(|k| matches!(k, TimelineKind::SimulationEndedByRealFailure))
    );
    assert!(!sim.engine.sensor(http).unwrap().status.handling.simulated);
    check_invariants(&sim);
}

#[test]
fn simulate_error_is_refused_while_paused_or_with_a_real_incident() {
    let (mut t, _, http) = one_device(60, 1, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(200));
    assert_eq!(
        sim.input(Input::SimulateError {
            sensor: http,
            by: ALICE
        }),
        vec![Effect::ControlRejected(Rejection::IncidentAlreadyOpen)]
    );
    t.settings(NodeRef::Sensor(http)).pause = Some(Pause {
        until: None,
        by: None,
        reason: None,
    });
    sim.apply_config(t.build(sim.now));
    assert_eq!(
        sim.input(Input::SimulateError {
            sensor: http,
            by: ALICE
        }),
        vec![Effect::ControlRejected(Rejection::Paused)]
    );
}

// ----- probe loss and replay ------------------------------------------------------------------

#[test]
fn probe_loss_raises_one_probe_incident_and_reconnect_reconciles_from_fresh_scans() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let mut sensors = Vec::new();
    for i in 0..3 {
        let d = t.device(NodeRef::Probe(probe), &format!("dev{i}"));
        let p = t.sensor(d, "ping");
        t.master(d, p);
        sensors.push(p);
        sensors.push(t.sensor(d, "snmp_cpu"));
    }
    t.timing(NodeRef::Probe(probe), 60, 2, 1800);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(600));
    sim.clear_log();

    let fx = sim.input(Input::ProbeDisconnected { probe });
    let notes: Vec<_> = fx
        .iter()
        .filter(|e| matches!(e, Effect::Notify(_)))
        .collect();
    assert_eq!(notes.len(), 1);
    let Effect::Notify(n) = notes[0] else {
        unreachable!()
    };
    assert_eq!(n.kind, EventKind::Opened);
    assert!(n.sensor.is_none());
    assert_eq!(n.probe.name, "branch");
    assert_eq!(n.trigger, Trigger::ProbeNotReporting);
    for s in &sensors {
        let v = sim.engine.sensor(*s).unwrap();
        assert_eq!(v.status.freshness, Freshness::Unknown);
        assert_eq!(
            v.status.unknown_reason,
            Some(UnknownReason::ProbeNotReporting { probe })
        );
        assert_eq!(v.status.health, Some(Health::Up), "not marked Down");
    }
    assert_eq!(sim.engine.probe_connected(probe), Some(false));

    sim.run_for(secs(3 * 3600));
    assert!(
        sim.effects().all(|e| !matches!(e, Effect::StartPoll(_))),
        "no polls while lost"
    );
    assert_eq!(sim.pages_of(EventKind::Opened), 1, "no per-sensor pages");
    // The probe incident repeats like any other.
    assert_eq!(sim.pages_of(EventKind::Repeated), 6);

    sim.clear_log();
    let fx = sim.input(Input::ProbeConnected { probe });
    assert_eq!(
        fx.iter()
            .filter(|e| matches!(e, Effect::Notify(n) if n.kind == EventKind::Recovered))
            .count(),
        1
    );
    let reconnected = sim.now;
    sim.run_for(secs(60));
    for s in &sensors {
        let polls = sim.polls_of(*s);
        assert!(!polls.is_empty(), "polled afresh within a minute");
        assert!(
            polls[0].started - reconnected <= secs(30),
            "first fresh scan within the catch-up window"
        );
        assert_eq!(
            sim.engine.sensor(*s).unwrap().status.freshness,
            Freshness::Fresh
        );
    }
    assert_eq!(sim.notifications().len(), 1);
    check_invariants(&sim);
}

#[test]
fn replayed_historical_failures_do_not_page() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let d = t.device(NodeRef::Probe(probe), "ups");
    let ups = t.sensor(d, "snmp_uptime");
    t.timing(NodeRef::Probe(probe), 60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    sim.input(Input::ProbeDisconnected { probe });
    sim.run_for(secs(1800));
    sim.input(Input::ProbeConnected { probe });
    sim.run_for(secs(60));
    sim.clear_log();
    let before = sim.engine.sensor(ups).unwrap();

    // The probe replays what it buffered: a long run of failures that has since recovered.
    let base = start() + secs(400);
    for i in 0..25 {
        let at = base + secs(60 * i);
        let fx = sim.input(Input::ReplayedSample {
            sensor: ups,
            started: at,
            finished: at + secs(2),
            outcome: fail(FailureKind::Timeout),
        });
        assert_eq!(fx.len(), 1);
        assert!(matches!(&fx[0], Effect::RecordSample(r) if r.replayed && r.poll.is_none()));
    }
    let fx = sim.input(Input::ReplayedSample {
        sensor: ups,
        started: base,
        finished: base,
        outcome: ok_value("uptime_s", 5.0),
    });
    assert!(matches!(&fx[0], Effect::RecordSample(r) if r.health == Some(Health::Up)));
    assert_eq!(sim.notifications().len(), 0);
    assert!(sim.effects().all(|e| !matches!(
        e,
        Effect::SensorStateChanged { .. } | Effect::IncidentOpened(_)
    )));
    assert_eq!(
        sim.engine.sensor(ups).unwrap(),
        before,
        "current state untouched"
    );
}

#[test]
fn probe_loss_holds_sensor_repeats_and_fresh_scans_recover() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let d = t.device(NodeRef::Probe(probe), "ups");
    let ups = t.sensor(d, "snmp_uptime");
    t.timing(NodeRef::Probe(probe), 60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(ups, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(300));
    assert_eq!(sim.pages(EventKind::Opened, ups), 1);
    sim.input(Input::ProbeDisconnected { probe });
    sim.clear_log();
    sim.run_for(secs(3600));
    assert_eq!(
        sim.pages(EventKind::Repeated, ups),
        0,
        "no per-sensor pages while the probe is lost"
    );
    sim.script(ups, Script::up());
    sim.input(Input::ProbeConnected { probe });
    sim.run_for(secs(60));
    assert_eq!(sim.pages(EventKind::Recovered, ups), 1);
}

// ----- restart ------------------------------------------------------------------------------

#[test]
fn restart_from_snapshot_does_not_re_page_and_keeps_acknowledgements() {
    let (t, ping, http) = one_device(60, 2, 600);
    let config = t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    let fixed = start() + secs(5400);
    sim.script(
        http,
        Script::fail_between(start() + secs(120), fixed, FailureKind::Unreachable),
    );
    sim.run_for(secs(900));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let inc = sim.engine.sensor(http).unwrap().open_incident.unwrap();
    sim.input(Input::Acknowledge {
        target: AckTarget::Sensor(http),
        by: ALICE,
        note: None,
    });
    sim.clear_log();

    // Five minutes of downtime.
    sim.restart(config, sim.now + secs(300));
    assert_eq!(sim.notifications().len(), 0, "restoring pages nothing");
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.open_incident.as_ref().map(|i| i.id), Some(inc.id));
    assert!(v.status.handling.acknowledged);
    assert!(v.consecutive_failures >= 2);
    sim.run_until(fixed - secs(1));
    assert_eq!(
        sim.notifications().len(),
        0,
        "still failing: no new opening, no repeats (acked)"
    );
    sim.run_for(secs(300));
    assert_eq!(sim.pages(EventKind::Recovered, http), 1);
    assert_eq!(sim.notifications().len(), 1);
    assert!(sim.engine.sensor(ping).unwrap().open_incident.is_none());
    check_invariants(&sim);
}

#[test]
fn restart_keeps_the_repeat_cadence() {
    let (t, _, http) = one_device(60, 2, 600);
    let config = t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(400));
    let inc = sim.engine.sensor(http).unwrap().open_incident.unwrap();
    let due = inc.next_repeat.unwrap();
    sim.restart(config.clone(), sim.now + secs(60));
    sim.clear_log();
    sim.run_until(due);
    assert_eq!(
        notify_times(&sim, EventKind::Repeated),
        vec![due],
        "the repeat timer survived"
    );

    // A repeat that fell due during a long downtime is sent once, at restart.
    let next = sim
        .engine
        .sensor(http)
        .unwrap()
        .open_incident
        .unwrap()
        .next_repeat
        .unwrap();
    let back = next + secs(1500);
    sim.restart(config, back);
    let repeats: Vec<_> = sim
        .notifications()
        .iter()
        .filter(|n| n.kind == EventKind::Repeated)
        .map(|n| n.at)
        .collect();
    assert_eq!(repeats, vec![due, back]);
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
}

#[test]
fn restart_with_an_unknown_state_version_is_refused() {
    let (t, _, _) = one_device(60, 2, 600);
    let config = t.build(start());
    let (engine, _) = Engine::new(config.clone(), None, start()).unwrap();
    let mut state = engine.snapshot();
    state.version += 1;
    let err = Engine::new(config, Some(state), start()).err().unwrap();
    assert!(matches!(err, EngineError::UnsupportedStateVersion { .. }));
}

#[test]
fn snapshot_is_json_serialisable_and_versioned() {
    let (t, _, http) = one_device(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(600));
    let state = sim.engine.snapshot();
    let json = serde_json::to_value(&state).unwrap();
    assert_eq!(json["version"], 1);
    let back: probeward_engine::EngineState = serde_json::from_value(json).unwrap();
    assert_eq!(back, state);
}

// ----- the dead-host race ---------------------------------------------------------------------

/// Long enough for the slowest master in the dead-host scenarios to have a good poll.
const WARM_UP_SECS: i64 = 1200;

/// Runs a dead host in which the master check and its siblings have various intervals and
/// failure counts, so that siblings are often polled first. Exactly one page, for the master.
fn dead_host(
    master_interval: u32,
    sibling_intervals: &[u32],
    master_count: u32,
    sibling_count: u32,
    concurrency: u32,
    death_at: i64,
    hang: bool,
) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "srv");
    let ping = t.sensor(dev, "ping");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, sibling_count, 3600);
    t.settings(NodeRef::Device(dev)).max_concurrent_polls = Some(concurrency);
    let s = t.settings(NodeRef::Sensor(ping));
    s.interval_secs = Some(master_interval);
    s.failure_count = Some(master_count);
    let mut sibs = Vec::new();
    for (i, iv) in sibling_intervals.iter().enumerate() {
        let x = t.sensor(dev, &format!("svc{i}"));
        t.settings(NodeRef::Sensor(x)).interval_secs = Some(*iv);
        sibs.push(x);
    }
    let mut sim = Sim::new(t.build(start()), start());
    // The master answers for a while first: a dependency that never answered would not
    // explain its siblings' failures (the cause window).
    let death = start() + secs(WARM_UP_SECS + death_at);
    for x in std::iter::once(ping).chain(sibs.iter().copied()) {
        sim.script(
            x,
            Script::func(move |r| {
                if r.started < death {
                    Step::quick(ok())
                } else if hang {
                    Step::Hang
                } else {
                    Step::quick(fail(FailureKind::Unreachable))
                }
            }),
        );
    }
    sim.run_for(secs(4 * 3600));
    let label = format!(
        "master {master_interval}s/{master_count}, siblings {sibling_intervals:?}/{sibling_count}, slots {concurrency}, death +{death_at}s, hang {hang}"
    );
    assert_eq!(sim.pages(EventKind::Opened, ping), 1, "{label}");
    assert_eq!(sim.pages_of(EventKind::Opened), 1, "{label}");
    assert_eq!(sim.pages_of(EventKind::Recovered), 0, "{label}");
    assert_eq!(
        sim.pages_of(EventKind::Repeated),
        3,
        "hourly repeats of the one incident: {label}"
    );
    for x in &sibs {
        assert_eq!(
            sim.engine.sensor(*x).unwrap().status.handling.suppressed_by,
            Some(ping),
            "{label}"
        );
        assert_eq!(suppressions(&sim, *x).len(), 1, "{label}");
    }
    check_invariants(&sim);
}

#[test]
fn dead_host_pages_once_even_when_siblings_are_polled_first() {
    for death in [7, 293, 600, 1201, 1799] {
        for hang in [false, true] {
            dead_host(60, &[10, 15, 30], 2, 2, 4, death, hang);
            dead_host(300, &[30, 60], 2, 2, 4, death, hang);
            dead_host(60, &[60, 60, 60], 2, 2, 4, death, hang);
            // A sibling that pages on its first failure, against a master that needs three.
            dead_host(120, &[20], 3, 1, 4, death, hang);
            // One poll at a time against the device: verification polls must jump the queue.
            dead_host(600, &[10, 10, 10, 10], 2, 2, 1, death, hang);
        }
    }
}

#[test]
fn a_sibling_failing_on_a_healthy_host_pages_after_the_master_is_verified() {
    // The sibling is polled every 30 s and the master every 10 minutes, so when the sibling
    // reaches its count the master has not been polled since the sibling started failing.
    let (mut t, ping, http) = one_device(600, 2, 3600);
    t.settings(NodeRef::Sensor(http)).interval_secs = Some(30);
    let mut sim = Sim::new(t.build(start()), start());
    let from = start() + secs(1000);
    sim.script(http, Script::fail_from(from, FailureKind::Unreachable));
    sim.run_for(secs(3600));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    assert_eq!(sim.pages(EventKind::Opened, ping), 0);
    // The master was polled once more to rule out a dead host before the page.
    let verif = polls_with_reason(&sim, ping, PollReason::Verification);
    assert_eq!(verif.len(), 1);
    let opened_at = sim.notifications()[0].at;
    assert!(verif[0] <= opened_at && opened_at - verif[0] < secs(1));
    assert!(sim.timeline_for(http).iter().any(
        |k| matches!(k, TimelineKind::AwaitingDependency { dependency } if *dependency == ping)
    ));
    check_invariants(&sim);
}

#[test]
fn no_verification_poll_when_the_master_was_already_polled_during_the_streak() {
    // Equal intervals: the master is always polled between the sibling's two failures.
    let (t, ping, http) = one_device(300, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_from(start() + secs(1000), FailureKind::Unreachable),
    );
    sim.run_for(secs(3600));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    assert!(polls_with_reason(&sim, ping, PollReason::Verification).is_empty());
}

#[test]
fn explicit_cross_device_dependency_suppresses_and_counts_afresh_on_recovery() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let fw = t.device(NodeRef::Probe(probe), "fw");
    let fw_ping = t.sensor(fw, "ping");
    let srv = t.device(NodeRef::Probe(probe), "srv");
    let api = t.sensor(srv, "http_status");
    let other = t.sensor(srv, "ssh_load");
    // Only the API check depends on the firewall.
    t.sensor_depends_on(api, fw_ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    t.settings(NodeRef::Sensor(fw_ping)).interval_secs = Some(300);
    let mut sim = Sim::new(t.build(start()), start());
    let out = start() + secs(600);
    let back = start() + secs(2400);
    sim.script(
        fw_ping,
        Script::fail_between(out, back, FailureKind::Timeout),
    );
    sim.script(
        api,
        Script::fail_between(out, back + secs(200), FailureKind::Unreachable),
    );
    sim.script(
        other,
        Script::fail_between(out, back, FailureKind::Unreachable),
    );
    sim.run_for(secs(2 * 3600));
    assert_eq!(sim.pages(EventKind::Opened, fw_ping), 1);
    assert_eq!(
        sim.pages(EventKind::Opened, api),
        0,
        "recovered within its own count after the firewall"
    );
    assert_eq!(
        sim.pages(EventKind::Opened, other),
        1,
        "no dependency: pages on its own"
    );
    assert_eq!(suppressions(&sim, api).len(), 1);
    assert_eq!(lifts(&sim, api), 1);
    check_invariants(&sim);
}

// ----- configuration --------------------------------------------------------------------------

#[test]
fn dependency_cycles_are_rejected() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let a = t.device(NodeRef::Probe(probe), "a");
    let a_ping = t.sensor(a, "ping");
    t.master(a, a_ping);
    let b = t.device(NodeRef::Probe(probe), "b");
    let b_ping = t.sensor(b, "ping");
    t.master(b, b_ping);
    t.device_depends_on(a, b_ping);
    let good = t.build(start());
    assert!(validate_config(&good).is_ok());
    t.device_depends_on(b, a_ping);
    let bad = t.build(start());
    let errs = validate_config(&bad).unwrap_err();
    assert_eq!(errs.len(), 1);
    let ConfigError::DependencyCycle { path } = &errs[0] else {
        panic!("{errs:?}")
    };
    assert_eq!(path.first(), path.last());
    assert!(path.contains(&a_ping) && path.contains(&b_ping));
    assert!(errs[0].to_string().starts_with("dependency cycle: "));
    assert!(matches!(
        Engine::new(bad.clone(), None, start()),
        Err(EngineError::InvalidConfig(_))
    ));

    // At runtime the cycle is refused and the engine keeps running on the old configuration.
    let mut sim = Sim::new(good, start());
    sim.run_for(secs(300));
    let before = sim.engine.snapshot();
    assert!(sim.engine.apply_config(sim.now, bad).is_err());
    assert_eq!(sim.engine.snapshot(), before);

    // A sensor depending on itself is a cycle too.
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let d = t.device(NodeRef::Probe(probe), "d");
    let s = t.sensor(d, "ping");
    t.sensor_depends_on(s, s);
    assert!(matches!(
        validate_config(&t.build(start())).unwrap_err()[0],
        ConfigError::DependencyCycle { .. }
    ));
}

#[test]
fn validation_reports_unknown_references() {
    let (t, ping, http) = one_device(60, 2, 0);
    let mut c = t.build(start());
    let ghost = SensorId(Uuid::from_u128(0xdead));
    c.sensors[1].depends_on.push(ghost);
    c.devices[0].master_check = Some(ghost);
    let errs = validate_config(&c).unwrap_err();
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert!(
        errs.iter().all(
            |e| matches!(e, ConfigError::UnknownDependency { sensor, .. } if *sensor == ghost)
        )
    );
    let _ = (ping, http);
}

#[test]
fn removing_a_sensor_with_an_open_incident_closes_it_without_a_recovery_page() {
    let (mut t, ping, http) = one_device(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.script(
        ping,
        Script::sequence(vec![ok(), ok(), ok()], fail(FailureKind::Timeout)),
    );
    sim.run_for(secs(150));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let inc = sim.engine.sensor(http).unwrap().open_incident.unwrap().id;
    let ping_before = sim.engine.sensor(ping).unwrap();
    sim.clear_log();

    t.remove_sensor(http);
    sim.apply_config(t.build(sim.now));
    assert!(sim.effects().any(|e| matches!(e, Effect::IncidentClosed { incident, reason: CloseReason::SensorRemoved, .. } if *incident == inc)));
    assert!(sim.effects().any(|e| matches!(e, Effect::Timeline(t) if t.sensor == Some(http) && t.incident == Some(inc) && matches!(t.kind, TimelineKind::SensorRemoved))));
    assert_eq!(sim.notifications().len(), 0);
    assert!(sim.engine.sensor(http).is_none());
    assert_eq!(
        sim.engine.sensor(ping).unwrap(),
        ping_before,
        "the remaining sensor keeps its state"
    );
    sim.run_for(secs(3600));
    assert!(sim.polls_of(http).is_empty());
    assert_eq!(sim.pages(EventKind::Recovered, http), 0);
    check_invariants(&sim);
}

#[test]
fn a_config_change_keeps_failure_counters_and_open_incidents() {
    let (mut t, _, http) = one_device(60, 3, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(http, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(150));
    let failures = sim.engine.sensor(http).unwrap().consecutive_failures;
    assert!(failures >= 1);
    t.settings(NodeRef::Sensor(http)).interval_secs = Some(120);
    sim.apply_config(t.build(sim.now));
    let v = sim.engine.sensor(http).unwrap();
    assert_eq!(v.consecutive_failures, failures);
    sim.run_for(secs(600));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let regular = polls_with_reason(&sim, http, PollReason::Regular);
    let tail: Vec<_> = regular
        .windows(2)
        .rev()
        .take(3)
        .map(|w| w[1] - w[0])
        .collect();
    assert!(
        tail.iter().all(|d| *d == secs(120)),
        "moved onto the new grid: {tail:?}"
    );
}

// ----- notify rules changed while an incident is open ------------------------------------------

fn rule(destination: DestinationId) -> NotifyRule {
    NotifyRule {
        destination,
        on_warning: false,
        schedule: None,
    }
}

/// Repeats and recoveries of `sensor`, with the destinations each went to.
fn sent_to(sim: &Sim, sensor: SensorId) -> Vec<(EventKind, Vec<DestinationId>)> {
    sim.notifications()
        .iter()
        .filter(|n| n.sensor.as_ref().is_some_and(|s| s.id == sensor))
        .map(|n| (n.kind, n.destinations.clone()))
        .collect()
}

#[test]
fn notifying_nobody_while_an_incident_is_open_stops_its_repeats_and_recovery() {
    let (mut t, _, http) = one_device(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(start(), start() + secs(3 * 3600), FailureKind::Unreachable),
    );
    sim.run_for(secs(25 * 60));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    let repeats_before = sim.pages(EventKind::Repeated, http);
    assert!(repeats_before >= 1, "{repeats_before}");

    t.settings(NodeRef::Sensor(http)).notify = Some(vec![]);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_for(secs(4 * 3600));

    assert!(
        sent_to(&sim, http).is_empty(),
        "nothing after the override: {:?}",
        sent_to(&sim, http)
    );
    // The incident itself still runs its course and recovers.
    assert!(
        sim.effects()
            .any(|e| matches!(e, Effect::IncidentRecovered { .. }))
    );
    assert!(sim.engine.sensor(http).unwrap().open_incident.is_none());
    check_invariants(&sim);
}

#[test]
fn a_removed_destination_stops_hearing_and_an_added_one_waits_for_the_next_incident() {
    let (mut t, _, http) = one_device(60, 2, 600);
    t.settings(NodeRef::Sensor(http)).notify = Some(vec![rule(PAGER), rule(WARN_DEST)]);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(start(), start() + secs(3 * 3600), FailureKind::Unreachable),
    );
    sim.run_for(secs(15 * 60));
    assert_eq!(
        sent_to(&sim, http),
        vec![
            (EventKind::Opened, vec![PAGER, WARN_DEST]),
            (EventKind::Repeated, vec![PAGER, WARN_DEST]),
        ]
    );

    // PAGER is dropped; a third destination is added.
    let added = DestinationId(Uuid::from_u128(0xADD));
    t.settings(NodeRef::Sensor(http)).notify = Some(vec![rule(WARN_DEST), rule(added)]);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_for(secs(4 * 3600));

    let after = sent_to(&sim, http);
    assert!(after.iter().any(|(k, _)| *k == EventKind::Repeated));
    assert!(after.iter().any(|(k, _)| *k == EventKind::Recovered));
    for (kind, to) in &after {
        assert_eq!(to, &vec![WARN_DEST], "{kind:?} went to {to:?}");
    }
    check_invariants(&sim);
}

#[test]
fn a_warning_incident_stops_paging_a_destination_that_no_longer_opts_in() {
    let (mut t, cpu) = cpu_device(vec![
        rule(PAGER),
        NotifyRule {
            destination: WARN_DEST,
            on_warning: true,
            schedule: None,
        },
    ]);
    let dev = t.build(start()).devices[0].id;
    t.timing(NodeRef::Device(dev), 60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    let mut values = vec![50.0, 50.0];
    values.extend([85.0; 400]);
    cpu_script(&mut sim, cpu, values, 40.0);
    sim.run_for(secs(25 * 60));
    assert_eq!(
        sent_to(&sim, cpu),
        vec![
            (EventKind::Opened, vec![WARN_DEST]),
            (EventKind::Repeated, vec![WARN_DEST]),
            (EventKind::Repeated, vec![WARN_DEST]),
        ]
    );

    // Still notified when down, but no longer on warning.
    t.settings(NodeRef::Device(dev)).notify = Some(vec![rule(PAGER), rule(WARN_DEST)]);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_for(secs(4 * 3600));
    assert!(sent_to(&sim, cpu).is_empty(), "{:?}", sent_to(&sim, cpu));
    check_invariants(&sim);
}

#[test]
fn a_restart_applies_notify_rules_changed_during_the_downtime() {
    let (mut t, _, http) = one_device(60, 2, 600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(start(), start() + secs(3 * 3600), FailureKind::Unreachable),
    );
    sim.run_for(secs(25 * 60));
    assert_eq!(sim.pages(EventKind::Opened, http), 1);

    t.settings(NodeRef::Sensor(http)).notify = Some(vec![]);
    let back = sim.now + secs(300);
    sim.restart(t.build(back), back);
    sim.clear_log();
    sim.run_for(secs(4 * 3600));
    assert!(sent_to(&sim, http).is_empty(), "{:?}", sent_to(&sim, http));
    check_invariants(&sim);
}
