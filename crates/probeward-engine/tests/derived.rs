//! Scenario tests for the derived sensors: a business process that follows the state of other
//! sensors by rules, and a combined sensor that computes channels from theirs.
//!
//! A derived sensor is never polled. The engine evaluates it on its own interval and again when
//! the class of one of its sources changes, then takes the result in like a poll result: limits,
//! the failure count, incidents and notifications are the ordinary machinery. The sources here
//! are ordinary polled sensors (scripted) and push sensors (fed by hand, for exact values).

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    ConfigError, Effect, EventKind, Input, NodeRef, UnknownReason, validate_config,
};
use probeward_model::{
    Aggregate, ChannelKey, CombinedChannel, CombinedSpec, DerivedSpec, FailureKind, Freshness,
    Health, InputChannel, Limits, MissingInputs, Pause, PollOutcome, ProcessSpec, Rule, RuleState,
    SensorId, UnknownAs,
};

const INTERVAL: u32 = 60;

fn rule(states: &[RuleState], at_least: u32) -> Rule {
    Rule {
        states: states.to_vec(),
        at_least: Some(at_least),
        all: false,
    }
}

/// "Down when `down` of the sources are down, warning when any is warning or worse."
fn process(sources: &[SensorId], down: u32, unknown_as: UnknownAs) -> DerivedSpec {
    DerivedSpec::Process(ProcessSpec {
        sources: sources.to_vec(),
        down_when: rule(&[RuleState::Down], down),
        warning_when: rule(&[RuleState::Warning, RuleState::Down], 1),
        unknown_as,
    })
}

fn combined(channels: Vec<CombinedChannel>, missing: MissingInputs) -> DerivedSpec {
    DerivedSpec::Combined(CombinedSpec {
        channels,
        state_from_sources: true,
        missing,
    })
}

fn sum_of(key: &str, sources: &[SensorId], channel: &str) -> CombinedChannel {
    CombinedChannel {
        key: key.into(),
        name: key.into(),
        unit: "B/s".into(),
        function: Aggregate::Sum,
        inputs: sources
            .iter()
            .map(|s| InputChannel {
                sensor: *s,
                channel: ChannelKey::new(channel),
            })
            .collect(),
    }
}

struct Estate {
    t: TreeBuilder,
    web: SensorId,
    app: SensorId,
    db: SensorId,
    bp: SensorId,
}

/// Three polled sources on one device and a business process over them on another, every
/// sensor on a 60 s interval with a failure count of 2.
fn estate(down: u32, unknown_as: UnknownAs) -> Estate {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let hosts = t.device(NodeRef::Probe(probe), "hosts");
    let web = t.sensor(hosts, "http_status");
    let app = t.sensor(hosts, "http_status");
    let db = t.sensor(hosts, "tcp_port");
    t.name_sensor(web, "Web");
    t.name_sensor(app, "App");
    t.name_sensor(db, "Database");
    let svc = t.device(NodeRef::Probe(probe), "services");
    let bp = t.derived_sensor(svc, "Checkout", process(&[web, app, db], down, unknown_as));
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 3600);
    Estate {
        t,
        web,
        app,
        db,
        bp,
    }
}

fn status(sim: &Sim, s: SensorId) -> probeward_engine::SensorStatus {
    sim.engine.sensor_status(s).unwrap()
}

fn value(sim: &Sim, s: SensorId, key: &str) -> Option<f64> {
    sim.engine
        .sensor(s)?
        .last_good?
        .channels
        .iter()
        .find(|c| c.key.as_str() == key)?
        .value
}

fn samples(sim: &Sim, s: SensorId) -> usize {
    sim.effects()
        .filter(|e| matches!(e, Effect::RecordSample(r) if r.sensor == s && !r.replayed))
        .count()
}

fn message(sim: &Sim, s: SensorId) -> String {
    sim.engine
        .sensor(s)
        .and_then(|v| v.last_good)
        .and_then(|g| g.message)
        .unwrap_or_default()
}

fn push(sim: &mut Sim, sensor: SensorId, outcome: PollOutcome) {
    let at = sim.now;
    sim.input(Input::Pushed {
        sensor,
        at,
        outcome,
    });
}

fn bps(v: f64) -> PollOutcome {
    ok_value("bps", v)
}

#[test]
fn a_process_is_down_when_two_of_three_are_down_and_recovers_when_one_returns() {
    let e = estate(2, UnknownAs::Warning);
    let (web, app, bp) = (e.web, e.app, e.bp);
    let mut sim = Sim::new(e.t.build(start()), start());
    sim.script(
        web,
        Script::fail_from(start() + secs(5 * 60), FailureKind::Unreachable),
    );
    sim.script(
        app,
        Script::fail_between(
            start() + secs(10 * 60),
            start() + secs(30 * 60),
            FailureKind::Unreachable,
        ),
    );

    sim.run_for(secs(4 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Up));
    assert_eq!(value(&sim, bp, "sources_up"), Some(3.0));

    // One source confirmed down: the process is in warning, which pages nobody.
    sim.run_until(start() + secs(9 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Warning));
    assert_eq!(value(&sim, bp, "sources_down"), Some(1.0));
    assert_eq!(value(&sim, bp, "sources_up"), Some(2.0));
    assert_eq!(sim.pages(EventKind::Opened, bp), 0);

    // The second is confirmed down: "down when two are down" holds. The process confirms it
    // over its own failure count and pages once, naming what is wrong.
    sim.run_until(start() + secs(16 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    let page = sim
        .notifications()
        .into_iter()
        .find(|n| n.kind == EventKind::Opened && n.sensor.as_ref().is_some_and(|s| s.id == bp))
        .unwrap();
    assert_eq!(page.sensor.as_ref().unwrap().kind, "business_process");
    let m = message(&sim, bp);
    assert!(m.contains("2 down (Web, App)"), "{m}");
    assert_eq!(
        sim.pages(EventKind::Opened, web),
        1,
        "the sources page on their own"
    );

    // App comes back: one source down is only a warning, and the page recovers once.
    sim.run_until(start() + secs(34 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Warning));
    assert_eq!(sim.pages(EventKind::Recovered, bp), 1);
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    assert!(
        sim.polls_of(bp).is_empty(),
        "a derived sensor is never polled"
    );
    check_invariants(&sim);
}

#[test]
fn the_process_follows_a_change_of_source_at_once_not_a_whole_interval_later() {
    let mut e = estate(1, UnknownAs::Warning);
    // The process looks at its own grid only once an hour.
    e.t.settings(NodeRef::Sensor(e.bp)).interval_secs = Some(3600);
    let (web, bp) = (e.web, e.bp);
    let mut sim = Sim::new(e.t.build(start()), start());
    sim.script(
        web,
        Script::fail_from(start() + secs(10 * 60), FailureKind::Unreachable),
    );
    sim.run_for(secs(9 * 60 + 30));
    assert_eq!(status(&sim, bp).health, Some(Health::Up));
    let before = samples(&sim, bp);
    // The failing source reaches its failure count about two minutes after it starts failing,
    // and the process sees each change in the same instant.
    sim.run_until(start() + secs(13 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    // Two changes of class: the source's first failed poll (a warning), then confirmed down.
    assert_eq!(samples(&sim, bp), before + 2, "one evaluation per change");
    check_invariants(&sim);
}

#[test]
fn a_source_whose_values_only_move_does_not_make_the_sensor_record_a_sample_each_time() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let hosts = t.device(NodeRef::Probe(probe), "hosts");
    let a = t.sensor(hosts, "snmp_interface");
    let b = t.sensor(hosts, "snmp_interface");
    let svc = t.device(NodeRef::Probe(probe), "services");
    let total = t.derived_sensor(
        svc,
        "Uplinks",
        combined(
            vec![sum_of("total", &[a, b], "bps")],
            MissingInputs::Unknown,
        ),
    );
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(a, Script::func(|_| Step::quick(bps(100.0))));
    sim.script(b, Script::func(|_| Step::quick(bps(50.0))));
    sim.run_for(secs(30 * 60));
    // Two sources poll 30 times each; the sensor evaluates on its own grid, about 30 times.
    let n = samples(&sim, total);
    assert!((29..=33).contains(&n), "{n} samples");
    assert_eq!(value(&sim, total, "total"), Some(150.0));
    check_invariants(&sim);
}

#[test]
fn a_combined_sensor_computes_its_channels_from_the_channels_it_names() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let hosts = t.device(NodeRef::Probe(probe), "links");
    let a = t.push_sensor(hosts, 20, false);
    let b = t.push_sensor(hosts, 20, false);
    let c = t.push_sensor(hosts, 20, false);
    let svc = t.device(NodeRef::Probe(probe), "services");
    let input = |s, ch: &str| InputChannel {
        sensor: s,
        channel: ChannelKey::new(ch),
    };
    let chan = |key: &str, function, inputs| CombinedChannel {
        key: key.into(),
        name: key.into(),
        unit: String::new(),
        function,
        inputs,
    };
    let all = vec![input(a, "bps"), input(b, "bps"), input(c, "bps")];
    let total = t.derived_sensor(
        svc,
        "Links",
        combined(
            vec![
                chan("sum", Aggregate::Sum, all.clone()),
                chan("avg", Aggregate::Average, all.clone()),
                chan("min", Aggregate::Min, all.clone()),
                chan("max", Aggregate::Max, all.clone()),
                chan(
                    "gap",
                    Aggregate::Difference,
                    vec![input(a, "bps"), input(b, "bps")],
                ),
            ],
            MissingInputs::Unknown,
        ),
    );
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    push(&mut sim, a, bps(10.0));
    push(&mut sim, b, bps(4.0));
    push(&mut sim, c, bps(1.0));
    sim.run_for(secs(30));
    for (key, want) in [
        ("sum", 15.0),
        ("avg", 5.0),
        ("min", 1.0),
        ("max", 10.0),
        ("gap", 6.0),
    ] {
        assert_eq!(value(&sim, total, key), Some(want), "{key}");
    }
    assert_eq!(status(&sim, total).health, Some(Health::Up));
    assert_eq!(status(&sim, total).freshness, Freshness::Fresh);
    check_invariants(&sim);
}

#[test]
fn the_sensors_own_limits_apply_to_what_it_computes() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let hosts = t.device(NodeRef::Probe(probe), "links");
    let a = t.push_sensor(hosts, 20, false);
    let b = t.push_sensor(hosts, 20, false);
    let svc = t.device(NodeRef::Probe(probe), "services");
    let total = t.derived_sensor(
        svc,
        "Links",
        combined(
            vec![sum_of("total", &[a, b], "bps")],
            MissingInputs::Unknown,
        ),
    );
    t.limits(
        total,
        "total",
        Limits {
            error_max: Some(100.0),
            ..Default::default()
        },
    );
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    let feed = |sim: &mut Sim, x: f64, y: f64| {
        push(sim, a, bps(x));
        push(sim, b, bps(y));
    };
    for _ in 0..3 {
        feed(&mut sim, 30.0, 30.0);
        sim.run_for(secs(50));
    }
    assert_eq!(status(&sim, total).health, Some(Health::Up));
    // Each link is well inside its own limits; together they are over the limit.
    for _ in 0..4 {
        feed(&mut sim, 70.0, 60.0);
        sim.run_for(secs(50));
    }
    assert_eq!(value(&sim, total, "total"), Some(130.0));
    assert_eq!(status(&sim, total).health, Some(Health::Down));
    assert_eq!(sim.pages(EventKind::Opened, total), 1);
    assert_eq!(sim.pages(EventKind::Opened, a), 0);
    for _ in 0..3 {
        feed(&mut sim, 30.0, 30.0);
        sim.run_for(secs(50));
    }
    assert_eq!(sim.pages(EventKind::Recovered, total), 1);
    check_invariants(&sim);
}

#[test]
fn a_combined_sensor_takes_its_state_from_its_sources_unless_told_not_to() {
    let build = |state_from_sources: bool| {
        let mut t = TreeBuilder::new();
        let probe = t.probe("local");
        let hosts = t.device(NodeRef::Probe(probe), "links");
        let a = t.push_sensor(hosts, 20, false);
        let b = t.push_sensor(hosts, 20, false);
        let svc = t.device(NodeRef::Probe(probe), "services");
        let total = t.derived_sensor(
            svc,
            "Links",
            DerivedSpec::Combined(CombinedSpec {
                channels: vec![sum_of("total", &[a, b], "bps")],
                state_from_sources,
                missing: MissingInputs::Unknown,
            }),
        );
        t.timing(NodeRef::Probe(probe), INTERVAL, 1, 3600);
        (t, a, b, total)
    };
    for (from_sources, expected) in [(true, Health::Down), (false, Health::Up)] {
        let (t, a, b, total) = build(from_sources);
        let mut sim = Sim::new(t.build(start()), start());
        push(&mut sim, a, bps(10.0));
        // One link reports Down on its own verdict.
        push(
            &mut sim,
            b,
            PollOutcome::Ok {
                channels: vec![probeward_model::ChannelValue::new("bps", 5.0)],
                verdict: Some(Health::Down),
                message: None,
                descriptors: Box::default(),
                events: Box::default(),
            },
        );
        sim.run_for(secs(130));
        assert_eq!(
            status(&sim, total).health,
            Some(expected),
            "state_from_sources={from_sources}"
        );
        assert_eq!(value(&sim, total, "total"), Some(15.0));
    }
}

#[test]
fn a_source_that_goes_stale_leaves_its_value_unknown_and_the_sensor_keeps_working() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let hosts = t.device(NodeRef::Probe(probe), "links");
    let a = t.push_sensor(hosts, 20, false);
    let b = t.push_sensor(hosts, 20, false);
    t.name_sensor(a, "a");
    t.name_sensor(b, "b");
    let svc = t.device(NodeRef::Probe(probe), "services");
    let strict = t.derived_sensor(
        svc,
        "Strict",
        combined(
            vec![sum_of("total", &[a, b], "bps")],
            MissingInputs::Unknown,
        ),
    );
    let lenient = t.derived_sensor(
        svc,
        "Lenient",
        combined(vec![sum_of("total", &[a, b], "bps")], MissingInputs::Skip),
    );
    t.timing(NodeRef::Probe(probe), INTERVAL, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    push(&mut sim, a, bps(10.0));
    push(&mut sim, b, bps(5.0));
    sim.run_for(secs(65));
    assert_eq!(value(&sim, strict, "total"), Some(15.0));
    // B stops reporting; A carries on.
    for _ in 0..4 {
        push(&mut sim, a, bps(10.0));
        sim.run_for(secs(60));
    }
    assert_eq!(
        status(&sim, b).unknown_reason,
        Some(UnknownReason::Stale {
            last_result: sim
                .engine
                .sensor(b)
                .unwrap()
                .last_result
                .map(|r| r.finished)
        })
    );
    assert_eq!(
        value(&sim, strict, "total"),
        None,
        "a partial total is not the total"
    );
    assert_eq!(value(&sim, lenient, "total"), Some(10.0));
    assert_eq!(status(&sim, strict).freshness, Freshness::Fresh);
    assert!(
        message(&sim, strict).contains("1 unreadable (b"),
        "{}",
        message(&sim, strict)
    );
    // Unreadable sources never page the derived sensor.
    assert_eq!(sim.pages(EventKind::Opened, strict), 0);
    check_invariants(&sim);
}

#[test]
fn a_paused_source_counts_as_the_process_is_told_and_a_process_with_nothing_to_read_decides_nothing()
 {
    for (unknown_as, expected) in [
        (UnknownAs::Warning, Some(Health::Warning)),
        (UnknownAs::Down, Some(Health::Down)),
        (UnknownAs::Ignore, Some(Health::Up)),
    ] {
        let e = estate(1, unknown_as);
        let (web, bp) = (e.web, e.bp);
        let mut t = e.t;
        t.settings(NodeRef::Sensor(web)).pause = Some(Pause {
            until: None,
            by: None,
            reason: None,
        });
        let mut sim = Sim::new(t.build(start()), start());
        sim.run_for(secs(5 * 60));
        assert_eq!(status(&sim, bp).health, expected, "{unknown_as:?}");
        assert_eq!(value(&sim, bp, "sources_unknown"), Some(1.0));
        assert!(
            message(&sim, bp).contains("Web: paused") || expected == Some(Health::Up),
            "{}",
            message(&sim, bp)
        );
    }

    // Every source paused and ignored: nothing to decide from.
    let e = estate(1, UnknownAs::Ignore);
    let (web, app, db, bp) = (e.web, e.app, e.db, e.bp);
    let mut t = e.t;
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(web, Script::failing(FailureKind::Unreachable));
    sim.script(app, Script::failing(FailureKind::Unreachable));
    sim.script(db, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(6 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    for s in [web, app, db] {
        t.settings(NodeRef::Sensor(s)).pause = Some(Pause {
            until: None,
            by: None,
            reason: None,
        });
    }
    sim.apply_config(t.build(sim.now));
    sim.run_for(secs(5 * 60));
    let st = status(&sim, bp);
    assert_eq!(st.freshness, Freshness::Unknown);
    assert_eq!(st.unknown_reason, Some(UnknownReason::SourcesUnknown));
    assert_eq!(st.health, Some(Health::Down), "the last health is kept");
    // Undecided is not a recovery and not a failure: the incident stays as it was.
    assert_eq!(sim.pages(EventKind::Recovered, bp), 0);
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    check_invariants(&sim);
}

#[test]
fn a_deleted_source_is_read_as_unknown_by_name_and_the_rest_still_decide() {
    let e = estate(2, UnknownAs::Warning);
    let (web, app, db, bp) = (e.web, e.app, e.db, e.bp);
    let mut t = e.t;
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(3 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Up));
    // The database sensor is deleted; the process still names it.
    t.remove_sensor(db);
    sim.apply_config(t.build(sim.now));
    assert_eq!(status(&sim, bp).health, Some(Health::Warning));
    assert!(
        message(&sim, bp).contains("no longer exists"),
        "{}",
        message(&sim, bp)
    );
    assert_eq!(value(&sim, bp, "sources_up"), Some(2.0));
    assert_eq!(value(&sim, bp, "sources_unknown"), Some(1.0));
    // Two of the rest fail: still "two down".
    sim.script(web, Script::failing(FailureKind::Unreachable));
    sim.script(app, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(6 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    check_invariants(&sim);
}

#[test]
fn a_process_in_a_circle_of_derived_sensors_is_refused() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "services");
    let leaf = t.sensor(dev, "ping");
    let a = t.derived_sensor(dev, "A", process(&[leaf], 1, UnknownAs::Warning));
    let b = t.derived_sensor(dev, "B", process(&[a], 1, UnknownAs::Warning));
    assert!(
        validate_config(&t.build(start())).is_ok(),
        "a chain is fine"
    );
    t.set_derived(a, process(&[b], 1, UnknownAs::Warning));
    let errors = validate_config(&t.build(start())).unwrap_err();
    let path = errors
        .iter()
        .find_map(|e| match e {
            ConfigError::DerivedCycle { path } => Some(path.clone()),
            _ => None,
        })
        .expect("a derived cycle");
    assert_eq!((path.first(), path.last()), (path.last(), path.first()));
    assert!(path.contains(&a) && path.contains(&b));
    // A sensor that reads itself is a circle too.
    t.set_derived(a, process(&[a], 1, UnknownAs::Warning));
    assert!(
        validate_config(&t.build(start()))
            .unwrap_err()
            .iter()
            .any(|e| matches!(e, ConfigError::DerivedCycle { .. }))
    );
}

#[test]
fn a_derived_sensor_cannot_be_a_master_check_or_a_dependency() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "services");
    let leaf = t.sensor(dev, "ping");
    let bp = t.derived_sensor(dev, "Process", process(&[leaf], 1, UnknownAs::Warning));
    let other = t.sensor(dev, "tcp_port");
    t.master(dev, bp);
    t.sensor_depends_on(other, bp);
    let errors = validate_config(&t.build(start())).unwrap_err();
    let n = errors
        .iter()
        .filter(|e| matches!(e, ConfigError::DerivedNotPollable { .. }))
        .count();
    assert_eq!(n, 2, "{errors:?}");
}

#[test]
fn a_process_can_read_another_derived_sensor_and_both_follow_the_sources() {
    let e = estate(1, UnknownAs::Warning);
    let (web, bp) = (e.web, e.bp);
    let mut t = e.t;
    let outer_dev = t.device(NodeRef::Probe(probe_of(&t)), "board");
    let outer = t.derived_sensor(outer_dev, "Board", process(&[bp], 1, UnknownAs::Warning));
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        web,
        Script::fail_from(start() + secs(5 * 60), FailureKind::Unreachable),
    );
    sim.run_for(secs(4 * 60));
    assert_eq!(status(&sim, outer).health, Some(Health::Up));
    sim.run_until(start() + secs(12 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    assert_eq!(status(&sim, outer).health, Some(Health::Down));
    assert_eq!(sim.pages(EventKind::Opened, outer), 1);
    check_invariants(&sim);
}

fn probe_of(t: &TreeBuilder) -> probeward_model::ProbeId {
    match t.build(start()).probes.first() {
        Some(p) => p.id,
        None => panic!("no probe"),
    }
}

#[test]
fn a_restart_keeps_the_incident_and_does_not_page_again() {
    let e = estate(1, UnknownAs::Warning);
    let (web, bp) = (e.web, e.bp);
    let t = e.t;
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        web,
        Script::fail_from(start() + secs(60), FailureKind::Unreachable),
    );
    sim.run_for(secs(8 * 60));
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    let back = sim.now + secs(5 * 60);
    sim.restart(t.build(back), back);
    sim.run_for(secs(10 * 60));
    assert_eq!(
        sim.pages(EventKind::Opened, bp),
        1,
        "no second page after the restart"
    );
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    // The web server returns; the process recovers once.
    sim.script(web, Script::up());
    sim.run_for(secs(5 * 60));
    assert_eq!(sim.pages(EventKind::Recovered, bp), 1);
    check_invariants(&sim);
}

#[test]
fn a_paused_process_is_not_evaluated_and_evaluates_again_when_it_resumes() {
    let e = estate(1, UnknownAs::Warning);
    let (web, bp) = (e.web, e.bp);
    let mut t = e.t;
    t.settings(NodeRef::Sensor(bp)).pause = Some(Pause {
        until: None,
        by: None,
        reason: None,
    });
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(web, Script::failing(FailureKind::Unreachable));
    sim.run_for(secs(10 * 60));
    assert_eq!(samples(&sim, bp), 0, "nothing is evaluated while paused");
    assert_eq!(sim.pages(EventKind::Opened, bp), 0);
    t.settings(NodeRef::Sensor(bp)).pause = None;
    sim.apply_config(t.build(sim.now));
    sim.run_for(secs(5 * 60));
    assert_eq!(status(&sim, bp).health, Some(Health::Down));
    assert_eq!(sim.pages(EventKind::Opened, bp), 1);
    check_invariants(&sim);
}

#[test]
fn scan_now_evaluates_a_derived_sensor_at_once_without_a_poll() {
    let e = estate(1, UnknownAs::Warning);
    let bp = e.bp;
    let mut sim = Sim::new(e.t.build(start()), start());
    sim.run_for(secs(30));
    let before = samples(&sim, bp);
    sim.input(Input::ScanNow {
        sensor: bp,
        by: None,
    });
    assert_eq!(samples(&sim, bp), before + 1);
    assert!(sim.polls_of(bp).is_empty());
}
