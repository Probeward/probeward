//! Scenario tests for poll scheduling: deadlines, concurrency, missed intervals, offsets,
//! scan now and staleness.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    Effect, EventKind, Input, NodeRef, PollReason, Rejection, TimelineKind, UnknownReason,
    poll_offset_ms,
};
use probeward_model::{DeviceId, FailureKind, Freshness, PollOutcome, SensorId, Timestamp};

fn on_grid(t: Timestamp, offset_ms: u64, interval_ms: u64) -> bool {
    let ms = t.timestamp_millis();
    (ms - offset_ms as i64).rem_euclid(interval_ms as i64) == 0
}

fn samples_of(sim: &Sim, sensor: SensorId) -> Vec<&probeward_engine::SampleRecord> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) if r.sensor == sensor => Some(r),
            _ => None,
        })
        .collect()
}

// ----- deadlines ---------------------------------------------------------------------------

#[test]
fn a_hung_poll_times_out_as_a_failure_and_pages_after_the_count() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let s = t.sensor(dev, "snmp_disk");
    t.timing(NodeRef::Probe(probe), 60, 2, 0);
    t.settings(NodeRef::Sensor(s)).timeout_secs = Some(5);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(s, Script::Always(Step::Hang));
    sim.run_for(secs(600));
    let polls = sim.polls_of(s);
    let samples = samples_of(&sim, s);
    assert!(polls.len() >= 9);
    assert_eq!(
        samples.len(),
        polls.len(),
        "every poll ends, by its deadline if need be"
    );
    for (p, r) in polls.iter().zip(&samples) {
        assert_eq!(p.deadline - p.started, secs(5));
        assert_eq!(r.finished, p.deadline);
        assert!(matches!(
            &r.outcome,
            PollOutcome::Failed {
                kind: FailureKind::Timeout,
                ..
            }
        ));
    }
    assert_eq!(sim.pages(EventKind::Opened, s), 1);
    check_invariants(&sim);
}

#[test]
fn a_result_after_the_deadline_is_ignored() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let s = t.sensor(dev, "http_status");
    t.timing(NodeRef::Probe(probe), 60, 3, 0);
    t.settings(NodeRef::Sensor(s)).timeout_secs = Some(5);
    let mut sim = Sim::new(t.build(start()), start());
    // Every poll answers "up", but only after eight seconds.
    sim.script(
        s,
        Script::Always(Step::Result {
            outcome: ok(),
            after: Duration::from_secs(8),
        }),
    );
    sim.run_for(secs(600));
    let samples = samples_of(&sim, s);
    assert_eq!(
        samples.len(),
        sim.polls_of(s).len(),
        "one sample per poll; late answers dropped"
    );
    assert!(
        samples.iter().all(|r| !r.outcome.is_ok()),
        "the late 'up' never counts"
    );
    assert_eq!(sim.pages(EventKind::Opened, s), 1);
    check_invariants(&sim);
}

#[test]
fn a_late_result_that_arrives_before_the_timer_still_counts_as_a_timeout() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let s = t.sensor(dev, "http_status");
    t.settings(NodeRef::Sensor(s)).timeout_secs = Some(5);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(s, Script::Always(Step::Hang));
    while sim.polls_of(s).is_empty() {
        sim.run_for(secs(1));
    }
    let req = sim.polls_of(s)[0].clone();
    // The runtime was busy and delivers the answer and the clock together, past the deadline.
    sim.now = req.deadline + secs(3);
    let fx = sim.input(Input::PollFinished {
        sensor: s,
        poll: req.poll,
        started: req.started,
        finished: req.deadline + secs(3),
        outcome: ok(),
    });
    let recs: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::RecordSample(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(recs.len(), 1, "one sample: the deadline timer adds nothing");
    assert!(
        matches!(&recs[0].outcome, PollOutcome::Failed { kind: FailureKind::Timeout, message } if message.contains("after"))
    );
    assert_eq!(recs[0].finished, req.deadline);
    // A second delivery of the same result is ignored.
    let fx = sim.input(Input::PollFinished {
        sensor: s,
        poll: req.poll,
        started: req.started,
        finished: req.deadline + secs(3),
        outcome: ok(),
    });
    assert!(fx.iter().all(|e| !matches!(e, Effect::RecordSample(_))));
}

#[test]
fn a_timeout_at_or_above_the_interval_is_clamped_below_it() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let s = t.sensor(dev, "ping");
    let x = t.settings(NodeRef::Sensor(s));
    x.interval_secs = Some(10);
    x.timeout_secs = Some(30);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(s, Script::Always(Step::Hang));
    sim.run_for(secs(120));
    let polls = sim.polls_of(s);
    assert!(!polls.is_empty());
    assert!(polls.iter().all(|p| p.deadline - p.started == secs(9)));
    check_invariants(&sim);
}

// ----- concurrency ---------------------------------------------------------------------------

fn crowded_device(
    sensors: usize,
    slots: u32,
    interval: u32,
    timeout: u32,
) -> (TreeBuilder, DeviceId, Vec<SensorId>) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "core-switch");
    let ids = (0..sensors)
        .map(|i| t.sensor(dev, &format!("snmp_if{i}")))
        .collect();
    t.timing(NodeRef::Probe(probe), interval, 2, 0);
    let d = t.settings(NodeRef::Device(dev));
    d.max_concurrent_polls = Some(slots);
    d.timeout_secs = Some(timeout);
    (t, dev, ids)
}

#[test]
fn the_per_device_concurrency_limit_is_respected() {
    let (t, dev, ids) = crowded_device(12, 3, 60, 30);
    let mut sim = Sim::new(t.build(start()), start());
    for s in &ids {
        sim.script(
            *s,
            Script::Always(Step::Result {
                outcome: ok(),
                after: Duration::from_secs(12),
            }),
        );
    }
    sim.run_for(secs(3600));
    let max = max_concurrent_per_device(&sim);
    assert_eq!(max.get(&dev), Some(&3), "uses the slots, never more");
    check_invariants(&sim);
}

#[test]
fn an_overloaded_device_shares_its_slots_fairly_and_counts_missed_intervals() {
    // Twelve 25-second polls a minute against two slots: about 40 % of the demand fits.
    let (t, dev, ids) = crowded_device(12, 2, 60, 30);
    let mut sim = Sim::new(t.build(start()), start());
    for s in &ids {
        sim.script(
            *s,
            Script::Always(Step::Result {
                outcome: ok(),
                after: Duration::from_secs(25),
            }),
        );
    }
    sim.run_for(secs(2 * 3600));
    assert_eq!(max_concurrent_per_device(&sim).get(&dev), Some(&2));
    let counts: Vec<usize> = ids.iter().map(|s| sim.polls_of(*s).len()).collect();
    let (lo, hi) = (*counts.iter().min().unwrap(), *counts.iter().max().unwrap());
    assert!(lo > 0 && hi - lo <= 2, "no sensor starves: {counts:?}");
    for s in &ids {
        let v = sim.engine.sensor(*s).unwrap();
        assert!(v.missed_intervals > 0);
        assert_eq!(
            v.status.freshness,
            Freshness::Fresh,
            "still within the stale window"
        );
    }
    assert!(
        sim.effects()
            .any(|e| matches!(e, Effect::IntervalMissed { .. }))
    );
    check_invariants(&sim);
}

#[test]
fn a_verification_poll_jumps_the_device_queue() {
    // One slot, kept busy by slow siblings; the master check is verified ahead of them.
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "srv");
    let ping = t.sensor(dev, "ping");
    t.master(dev, ping);
    let sibs: Vec<_> = (0..6).map(|i| t.sensor(dev, &format!("svc{i}"))).collect();
    t.timing(NodeRef::Probe(probe), 60, 1, 0);
    t.settings(NodeRef::Device(dev)).max_concurrent_polls = Some(1);
    t.settings(NodeRef::Sensor(ping)).interval_secs = Some(900);
    let mut sim = Sim::new(t.build(start()), start());
    let from = start() + secs(1200);
    // Only the first sibling actually fails; every sibling poll takes eight seconds.
    sim.script(
        sibs[0],
        Script::func(move |r| {
            let outcome = if r.started >= from {
                fail(FailureKind::Unreachable)
            } else {
                ok()
            };
            Step::Result {
                outcome,
                after: Duration::from_secs(8),
            }
        }),
    );
    for s in &sibs[1..] {
        sim.script(
            *s,
            Script::Always(Step::Result {
                outcome: ok(),
                after: Duration::from_secs(8),
            }),
        );
    }
    sim.run_for(secs(1800));
    let verif = sim
        .polls_of(ping)
        .into_iter()
        .find(|p| p.reason == PollReason::Verification)
        .cloned();
    let verif = verif.expect("the master is verified");
    // It started as soon as the slot freed up: no sibling started between the request and it.
    let requested = sim
        .log
        .iter()
        .find(|(_, e)| matches!(e, Effect::Timeline(t) if matches!(t.kind, TimelineKind::AwaitingDependency { .. })))
        .map(|(at, _)| *at)
        .unwrap();
    let between = sim
        .log
        .iter()
        .filter(|(at, e)| {
            *at >= requested && *at < verif.started && matches!(e, Effect::StartPoll(_))
        })
        .count();
    assert_eq!(between, 0);
    assert!(verif.started - requested <= secs(8));
    assert_eq!(sim.pages(EventKind::Opened, sibs[0]), 1);
    check_invariants(&sim);
}

// ----- missed intervals ---------------------------------------------------------------------

#[test]
fn a_skipped_interval_is_counted_as_missed_and_never_double_started() {
    // Two 40-second polls a minute through one slot: each sensor falls behind.
    let (t, _, ids) = crowded_device(2, 1, 60, 50);
    let mut sim = Sim::new(t.build(start()), start());
    for s in &ids {
        sim.script(
            *s,
            Script::Always(Step::Result {
                outcome: ok(),
                after: Duration::from_secs(40),
            }),
        );
    }
    let hours = 2;
    sim.run_for(secs(hours * 3600));
    check_invariants(&sim);
    let summary: Vec<_> = ids
        .iter()
        .map(|s| {
            let v = sim.engine.sensor(*s).unwrap();
            (v.offset_ms, sim.polls_of(*s).len(), v.missed_intervals)
        })
        .collect();
    // With fixed grids the overload is phase-locked: here the sensor whose slot falls while its
    // own delayed poll is still running takes the misses. Which one does depends on the offsets.
    let total_missed: u64 = summary.iter().map(|x| x.2).sum();
    assert!(total_missed >= 50, "{summary:?}");
    for s in &ids {
        let v = sim.engine.sensor(*s).unwrap();
        let regular = polls_with_reason(&sim, *s, PollReason::Regular).len() as u64;
        let slots = (hours * 60) as u64;
        // Every slot either got its regular poll or was counted as missed; the first slot may
        // have been covered by the start-up catch-up poll and one may still be in flight.
        let accounted = regular + v.missed_intervals;
        assert!(
            accounted + 2 >= slots && accounted <= slots,
            "{regular} + {} vs {slots}",
            v.missed_intervals
        );
        let missed_effects = sim
            .effects()
            .filter_map(|e| match e {
                Effect::IntervalMissed { sensor, total, .. } if sensor == s => Some(*total),
                _ => None,
            })
            .last()
            .unwrap_or(0);
        assert_eq!(missed_effects, v.missed_intervals);
    }
}

#[test]
fn a_stalled_runtime_counts_the_lost_slots_starts_one_poll_and_marks_the_sensor_stale() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let s = t.sensor(dev, "ping");
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(300));
    let v = sim.engine.sensor(s).unwrap();
    assert!(!v.polling);
    let due = v.next_due;
    sim.clear_log();

    // Nothing reaches the engine for 200 seconds after the slot.
    sim.now = due + secs(200);
    let fx = sim.input(Input::Tick);
    let starts = fx
        .iter()
        .filter(|e| matches!(e, Effect::StartPoll(_)))
        .count();
    assert_eq!(starts, 1, "one poll, not one per lost slot");
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::IntervalMissed { sensor, total: 3, .. } if *sensor == s))
    );
    let v = sim.engine.sensor(s).unwrap();
    assert_eq!(v.next_due, due + secs(240), "back on the grid");
    // More than three intervals plus the timeout without a result: stale until the poll lands.
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert!(matches!(
        v.status.unknown_reason,
        Some(UnknownReason::Stale {
            last_result: Some(_)
        })
    ));
    sim.run_for(secs(1));
    assert_eq!(
        sim.engine.sensor(s).unwrap().status.freshness,
        Freshness::Fresh
    );
    assert_eq!(sim.notifications().len(), 0, "staleness is not a failure");
    check_invariants(&sim);
}

// ----- offsets ------------------------------------------------------------------------------

fn fleet(devices: usize, per_device: usize, interval: u32) -> (TreeBuilder, Vec<SensorId>) {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let mut ids = Vec::new();
    for d in 0..devices {
        let dev = t.device(NodeRef::Probe(probe), &format!("host{d}"));
        for i in 0..per_device {
            ids.push(t.sensor(dev, &format!("check{i}")));
        }
    }
    t.timing(NodeRef::Probe(probe), interval, 2, 0);
    t.settings(NodeRef::Probe(probe)).max_concurrent_polls = Some(per_device as u32);
    (t, ids)
}

#[test]
fn offsets_are_stable_and_well_spread_for_a_thousand_sensors() {
    let (t, ids) = fleet(100, 10, 60);
    let config = t.build(start());
    let mut sim = Sim::new(config.clone(), start());
    let offsets: BTreeMap<SensorId, u64> = ids
        .iter()
        .map(|s| (*s, sim.engine.sensor(*s).unwrap().offset_ms))
        .collect();

    // Stable: a function of the sensor and its interval only.
    for (s, off) in &offsets {
        assert_eq!(*off, poll_offset_ms(*s, 60_000));
        assert!(*off < 60_000);
    }
    let (other, _) =
        probeward_engine::Engine::new(config.clone(), None, start() + secs(12_345)).unwrap();
    for (s, off) in &offsets {
        assert_eq!(
            other.sensor(*s).unwrap().offset_ms,
            *off,
            "independent of start time"
        );
    }

    // Spread: 1,000 sensors over 60 one-second buckets, about 17 each.
    let mut buckets = [0usize; 60];
    for off in offsets.values() {
        buckets[(*off / 1000) as usize] += 1;
    }
    let (lo, hi) = (
        *buckets.iter().min().unwrap(),
        *buckets.iter().max().unwrap(),
    );
    assert!(
        lo >= 4 && hi <= 34,
        "per-second spread {lo}..{hi}: {buckets:?}"
    );

    // Steady state: regular polls exactly an interval apart, on each sensor's own grid, and the
    // load per second stays near the average.
    sim.run_for(secs(1200));
    let mut per_second: BTreeMap<i64, usize> = BTreeMap::new();
    for s in &ids {
        let regular = polls_with_reason(&sim, *s, PollReason::Regular);
        assert!(regular.len() >= 19);
        assert!(regular.windows(2).all(|w| w[1] - w[0] == secs(60)));
        assert!(regular.iter().all(|at| on_grid(*at, offsets[s], 60_000)));
        for at in regular.iter().filter(|at| **at >= start() + secs(120)) {
            *per_second.entry(at.timestamp()).or_default() += 1;
        }
    }
    let peak = *per_second.values().max().unwrap();
    assert!(peak <= 34, "peak {peak} polls in one second");
    check_invariants(&sim);

    // The same grid after a restart.
    sim.restart(config, sim.now + secs(77));
    sim.clear_log();
    sim.run_for(secs(300));
    for s in &ids {
        let regular = polls_with_reason(&sim, *s, PollReason::Regular);
        assert!(regular.iter().all(|at| on_grid(*at, offsets[s], 60_000)));
        assert_eq!(sim.engine.sensor(*s).unwrap().offset_ms, offsets[s]);
    }
}

#[test]
fn the_first_polls_after_start_are_spread_over_the_catch_up_window() {
    let (t, ids) = fleet(50, 10, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(31));
    let mut per_second: BTreeMap<i64, usize> = BTreeMap::new();
    for s in &ids {
        let polls = sim.polls_of(*s);
        assert!(
            !polls.is_empty(),
            "every sensor polled within half a minute of start"
        );
        *per_second.entry(polls[0].started.timestamp()).or_default() += 1;
    }
    // 500 sensors over 30 seconds: about 17 a second, never a burst.
    assert!(per_second.len() >= 29);
    assert!(*per_second.values().max().unwrap() <= 34);
    check_invariants(&sim);
}

// ----- scan now ------------------------------------------------------------------------------

#[test]
fn scan_now_polls_at_once_and_keeps_regular_spacing() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let s = t.sensor(dev, "http_status");
    t.timing(NodeRef::Probe(probe), 300, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(1000));
    let offset = sim.engine.sensor(s).unwrap().offset_ms;
    let due = sim.engine.sensor(s).unwrap().next_due;
    // Halfway between two slots.
    sim.run_until(due - secs(150));
    let fx = sim.input(Input::ScanNow {
        sensor: s,
        by: None,
    });
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::StartPoll(r) if r.reason == PollReason::ScanNow))
    );
    assert!(fx.iter().any(|e| matches!(e, Effect::Timeline(t) if matches!(t.kind, TimelineKind::ScanNow { started: true, .. }))));
    // Pressing it again while that poll is running starts nothing new.
    let fx = sim.input(Input::ScanNow {
        sensor: s,
        by: None,
    });
    assert!(fx.iter().all(|e| !matches!(e, Effect::StartPoll(_))));
    assert!(fx.iter().any(|e| matches!(e, Effect::Timeline(t) if matches!(t.kind, TimelineKind::ScanNow { started: false, .. }))));
    sim.run_for(secs(1800));
    let regular = polls_with_reason(&sim, s, PollReason::Regular);
    assert!(
        regular.windows(2).all(|w| w[1] - w[0] == secs(300)),
        "{regular:?}"
    );
    assert!(regular.iter().all(|at| on_grid(*at, offset, 300_000)));
    assert!(regular.contains(&due), "the slot after the scan is kept");
    assert_eq!(sim.engine.sensor(s).unwrap().missed_intervals, 0);
    check_invariants(&sim);
}

#[test]
fn scan_now_is_refused_for_paused_unknown_and_unreachable_sensors() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("branch");
    let dev = t.device(NodeRef::Probe(probe), "ups");
    let s = t.sensor(dev, "snmp_battery");
    let p = t.sensor(dev, "ping");
    t.settings(NodeRef::Sensor(p)).pause = Some(probeward_model::Pause {
        until: None,
        by: None,
        reason: None,
    });
    let mut sim = Sim::new(t.build(start()), start());
    assert_eq!(
        sim.input(Input::ScanNow {
            sensor: p,
            by: None
        }),
        vec![Effect::ControlRejected(Rejection::Paused)]
    );
    let ghost = SensorId(uuid::Uuid::from_u128(77));
    assert_eq!(
        sim.input(Input::ScanNow {
            sensor: ghost,
            by: None
        }),
        vec![Effect::ControlRejected(Rejection::UnknownSensor)]
    );
    sim.input(Input::ProbeDisconnected { probe });
    assert_eq!(
        sim.input(Input::ScanNow {
            sensor: s,
            by: None
        }),
        vec![Effect::ControlRejected(Rejection::ProbeNotReporting)]
    );
    sim.run_for(secs(3600));
    assert!(
        sim.polls_of(p).is_empty(),
        "a paused sensor is never polled"
    );
}

#[test]
fn an_interval_change_moves_the_sensor_to_its_new_grid() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let s = t.sensor(dev, "http_status");
    t.timing(NodeRef::Probe(probe), 60, 2, 0);
    let mut sim = Sim::new(t.build(start()), start());
    sim.run_for(secs(600));
    t.settings(NodeRef::Sensor(s)).interval_secs = Some(600);
    sim.apply_config(t.build(sim.now));
    sim.clear_log();
    sim.run_for(secs(3600));
    let v = sim.engine.sensor(s).unwrap();
    assert_eq!(v.offset_ms, poll_offset_ms(s, 600_000));
    let regular = polls_with_reason(&sim, s, PollReason::Regular);
    assert!(regular.len() >= 5);
    assert!(regular.iter().all(|at| on_grid(*at, v.offset_ms, 600_000)));
    check_invariants(&sim);
}
