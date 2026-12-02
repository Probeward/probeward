//! Scenario tests for anomaly detection: a channel outside its usual range for enough recent
//! polls is shown and put on the timeline, and never changes health, incidents or pages.
//!
//! The runtime hands the engine the band of every watched channel at each slot boundary; the
//! tests give it once and keep it for the whole run.

mod common;

use probeward_engine::testkit::*;
use probeward_engine::{Effect, EngineState, EventKind, Input, NodeRef, TimelineKind};
use probeward_model::{
    AnomalyDirection, AnomalySettings, BandState, BaselineMode, Breach, ChannelKey, Health, Limits,
    NotifyRule, Pause, PollOutcome, ProbeId, SensorId, UserId,
};
use uuid::Uuid;

const CHANNEL: &str = "in_bps";
const LOWER: f64 = 10.0;
const USUAL: f64 = 50.0;
const UPPER: f64 = 100.0;

struct Rig {
    t: TreeBuilder,
    probe: ProbeId,
    sensor: SensorId,
}

fn settings(direction: AnomalyDirection) -> AnomalySettings {
    AnomalySettings {
        direction,
        ..AnomalySettings::default()
    }
}

fn rig(direction: AnomalyDirection) -> Rig {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "switch1");
    let sensor = t.sensor(dev, "snmp_interface");
    t.timing(NodeRef::Probe(probe), 60, 2, 600);
    t.anomaly(sensor, CHANNEL, settings(direction));
    Rig { t, probe, sensor }
}

fn band() -> BandState {
    BandState::Band {
        mode: BaselineMode::Weekly,
        lower: LOWER,
        usual: USUAL,
        upper: UPPER,
    }
}

fn give_band(sim: &mut Sim, sensor: SensorId, band: Option<BandState>) -> Vec<Effect> {
    let bands = band
        .into_iter()
        .map(|b| (sensor, ChannelKey::new(CHANNEL), b))
        .collect();
    let slot_start = sim.now;
    sim.input(Input::Bands { slot_start, bands })
}

fn values(vs: &[f64]) -> Vec<PollOutcome> {
    vs.iter().map(|v| ok_value(CHANNEL, *v)).collect()
}

/// A simulation whose sensor reports `vs` in turn and then 50 for ever, with the band given.
fn run(rig: &Rig, vs: &[f64]) -> Sim {
    run_then(rig, vs, USUAL)
}

/// As [`run`], with `then` as the value after the scripted ones.
fn run_then(rig: &Rig, vs: &[f64], then: f64) -> Sim {
    let mut sim = Sim::new(rig.t.build(start()), start());
    sim.script(
        rig.sensor,
        Script::sequence(values(vs), ok_value(CHANNEL, then)),
    );
    give_band(&mut sim, rig.sensor, Some(band()));
    sim.run_for(secs(60 * (vs.len() as i64 + 2)));
    sim
}

fn started(sim: &Sim) -> Vec<&probeward_engine::AnomalyRecord> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::AnomalyStarted(r) => Some(r),
            _ => None,
        })
        .collect()
}

fn ended(sim: &Sim) -> usize {
    sim.effects()
        .filter(|e| matches!(e, Effect::AnomalyEnded { .. }))
        .count()
}

fn end_reasons(sim: &Sim, sensor: SensorId) -> Vec<String> {
    sim.timeline_for(sensor)
        .into_iter()
        .filter_map(|k| match k {
            TimelineKind::AnomalyEnded { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

fn anomaly_timeline(sim: &Sim, sensor: SensorId) -> usize {
    sim.timeline_for(sensor)
        .into_iter()
        .filter(|k| {
            matches!(
                k,
                TimelineKind::AnomalyStarted { .. } | TimelineKind::AnomalyEnded { .. }
            )
        })
        .count()
}

fn state_changes(sim: &Sim) -> usize {
    sim.effects()
        .filter(|e| matches!(e, Effect::SensorStateChanged { .. }))
        .count()
}

#[test]
fn a_short_spike_is_not_an_anomaly() {
    let r = rig(AnomalyDirection::Both);
    let sim = run(
        &r,
        &[
            50.0, 500.0, 500.0, 50.0, 50.0, 50.0, 500.0, 500.0, 50.0, 50.0, 50.0,
        ],
    );
    assert!(started(&sim).is_empty());
    assert_eq!(anomaly_timeline(&sim, r.sensor), 0);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
}

#[test]
fn a_sustained_spike_starts_with_its_value_and_ends_when_back_in_range() {
    let r = rig(AnomalyDirection::Both);
    let sim = run(&r, &[50.0, 50.0, 500.0, 500.0, 500.0, 50.0, 50.0, 50.0]);
    let s = started(&sim);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].sensor, r.sensor);
    assert_eq!(s[0].channel, ChannelKey::new(CHANNEL));
    assert_eq!(s[0].breach, Breach::Above);
    assert_eq!(
        (s[0].value, s[0].lower, s[0].usual, s[0].upper),
        (500.0, LOWER, USUAL, UPPER)
    );
    assert_eq!(ended(&sim), 1);
    assert_eq!(end_reasons(&sim, r.sensor), vec!["back in range"]);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
    let kinds = sim.timeline_for(r.sensor);
    assert!(kinds.iter().any(|k| matches!(
        k,
        TimelineKind::AnomalyStarted { breach: Breach::Above, value, .. } if *value == 500.0
    )));
}

#[test]
fn an_active_anomaly_is_visible_to_the_reader() {
    let r = rig(AnomalyDirection::Both);
    let sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    let active = sim.engine.active_anomalies(r.sensor);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, ChannelKey::new(CHANNEL));
    assert_eq!(active[0].1, Breach::Above);
    assert_eq!(sim.engine.active_anomaly_records(r.sensor).len(), 1);
}

fn quiet_port(direction: AnomalyDirection) -> Sim {
    let r = rig(direction);
    run(&r, &[0.0, 0.0, 0.0, 0.0, 0.0, 50.0])
}

#[test]
fn a_busy_port_going_quiet_is_a_below_anomaly_under_both() {
    let sim = quiet_port(AnomalyDirection::Both);
    let s = started(&sim);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].breach, Breach::Below);
    assert_eq!(s[0].value, 0.0);
}

#[test]
fn a_busy_port_going_quiet_is_a_below_anomaly_under_below() {
    let sim = quiet_port(AnomalyDirection::Below);
    let s = started(&sim);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].breach, Breach::Below);
}

#[test]
fn a_busy_port_going_quiet_is_nothing_under_above() {
    let sim = quiet_port(AnomalyDirection::Above);
    assert!(started(&sim).is_empty());
}

#[test]
fn an_anomaly_never_pages_even_to_a_destination_that_wants_warnings() {
    let mut r = rig(AnomalyDirection::Both);
    r.t.settings(NodeRef::Probe(r.probe)).notify = Some(vec![NotifyRule {
        destination: PAGER,
        on_warning: true,
        schedule: None,
    }]);
    // The fixed limit is far above anything reported, so only the anomaly is unusual.
    r.t.limits(
        r.sensor,
        CHANNEL,
        Limits {
            warn_max: Some(10_000.0),
            ..Limits::default()
        },
    );
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.sensor,
        Script::sequence(
            values(&[50.0, 500.0, 500.0, 500.0, 500.0]),
            ok_value(CHANNEL, 500.0),
        ),
    );
    give_band(&mut sim, r.sensor, Some(band()));
    sim.run_for(secs(3600));
    assert_eq!(started(&sim).len(), 1);
    let v = sim.engine.sensor(r.sensor).unwrap();
    assert_eq!(v.status.health, Some(Health::Up));
    assert!(!v.status.failing);
    assert!(v.open_incident.is_none());
    assert_eq!(v.consecutive_failures, 0);
    assert!(sim.notifications().is_empty());
    assert!(sim.engine.open_incidents().is_empty());
    assert_eq!(sim.pages_of(EventKind::Opened), 0);
    assert_eq!(
        state_changes(&sim),
        1,
        "only the first good poll changes state"
    );
}

#[test]
fn a_learning_band_is_never_evaluated() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.sensor,
        Script::sequence(values(&[500.0; 10]), ok_value(CHANNEL, 500.0)),
    );
    give_band(
        &mut sim,
        r.sensor,
        Some(BandState::Learning { learned_days: 3 }),
    );
    sim.run_for(secs(900));
    assert!(started(&sim).is_empty());
    assert_eq!(anomaly_timeline(&sim, r.sensor), 0);
}

#[test]
fn a_channel_without_a_band_is_never_evaluated() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.sensor,
        Script::sequence(values(&[500.0; 10]), ok_value(CHANNEL, 500.0)),
    );
    give_band(&mut sim, r.sensor, None);
    sim.run_for(secs(900));
    assert!(started(&sim).is_empty());
}

#[test]
fn a_withdrawn_band_ends_the_anomaly_as_learning_again() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    assert_eq!(sim.engine.active_anomalies(r.sensor).len(), 1);
    give_band(
        &mut sim,
        r.sensor,
        Some(BandState::Learning { learned_days: 2 }),
    );
    assert_eq!(ended(&sim), 1);
    assert_eq!(end_reasons(&sim, r.sensor), vec!["learning again"]);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
    // The window went with it: one breach under a fresh band is not enough.
    give_band(&mut sim, r.sensor, Some(band()));
    sim.script(
        r.sensor,
        Script::sequence(values(&[500.0]), ok_value(CHANNEL, USUAL)),
    );
    sim.run_for(secs(180));
    assert_eq!(started(&sim).len(), 1, "no second start");
}

#[test]
fn a_band_missing_from_the_next_slot_ends_the_anomaly_as_learning_again() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    give_band(&mut sim, r.sensor, None);
    assert_eq!(end_reasons(&sim, r.sensor), vec!["learning again"]);
}

#[test]
fn a_failed_poll_leaves_the_window_as_it_is() {
    let mut r = rig(AnomalyDirection::Both);
    r.t.timing(NodeRef::Probe(r.probe), 60, 10, 600);
    let mut sim = Sim::new(r.t.build(start()), start());
    let mut steps = values(&[500.0, 500.0]);
    steps.push(fail(probeward_model::FailureKind::Timeout));
    steps.push(ok_value(CHANNEL, 500.0));
    sim.script(r.sensor, Script::sequence(steps, ok_value(CHANNEL, USUAL)));
    give_band(&mut sim, r.sensor, Some(band()));
    sim.run_for(secs(60 * 4 + 30));
    // Two breaches, a failure, a third breach: started, as if the failure had not happened.
    assert_eq!(started(&sim).len(), 1);
    assert_eq!(ended(&sim), 0);
}

#[test]
fn a_sample_without_the_channel_leaves_the_window_as_it_is() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = Sim::new(r.t.build(start()), start());
    let mut steps = values(&[500.0, 500.0]);
    steps.push(ok_value("out_bps", 5.0));
    steps.push(ok_value(CHANNEL, 500.0));
    sim.script(r.sensor, Script::sequence(steps, ok_value(CHANNEL, USUAL)));
    give_band(&mut sim, r.sensor, Some(band()));
    sim.run_for(secs(60 * 4 + 30));
    assert_eq!(started(&sim).len(), 1);
}

#[test]
fn replayed_samples_are_never_evaluated() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(r.sensor, Script::up());
    give_band(&mut sim, r.sensor, Some(band()));
    for i in 0..6 {
        let at = start() + secs(i);
        sim.input(Input::ReplayedSample {
            sensor: r.sensor,
            started: at,
            finished: at,
            outcome: ok_value(CHANNEL, 500.0),
        });
    }
    assert!(started(&sim).is_empty());
}

#[test]
fn pausing_ends_an_active_anomaly_and_clears_the_window() {
    let mut r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    assert_eq!(sim.engine.active_anomalies(r.sensor).len(), 1);
    r.t.settings(NodeRef::Sensor(r.sensor)).pause = Some(Pause {
        until: None,
        by: Some(UserId(Uuid::from_u128(1))),
        reason: None,
    });
    sim.apply_config(r.t.build(sim.now));
    assert_eq!(end_reasons(&sim, r.sensor), vec!["paused"]);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
}

#[test]
fn a_maintenance_window_ends_an_active_anomaly_and_blocks_evaluation() {
    let mut r = rig(AnomalyDirection::Both);
    r.t.once(
        NodeRef::Sensor(r.sensor),
        "patching",
        start() + secs(400),
        start() + secs(1200),
    );
    let mut sim = Sim::new(r.t.build(start()), start());
    sim.script(
        r.sensor,
        Script::sequence(values(&[500.0, 500.0, 500.0]), ok_value(CHANNEL, 500.0)),
    );
    give_band(&mut sim, r.sensor, Some(band()));
    sim.run_for(secs(390));
    assert_eq!(started(&sim).len(), 1);
    sim.run_for(secs(100));
    assert_eq!(end_reasons(&sim, r.sensor), vec!["maintenance"]);
    // Polling goes on in the window, but nothing is evaluated.
    sim.run_for(secs(600));
    assert_eq!(started(&sim).len(), 1);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
}

#[test]
fn turning_the_settings_off_ends_the_anomaly_as_settings_changed() {
    let mut r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    r.t.anomaly(r.sensor, CHANNEL, settings(AnomalyDirection::Off));
    sim.apply_config(r.t.build(sim.now));
    assert_eq!(end_reasons(&sim, r.sensor), vec!["settings changed"]);
    assert!(sim.engine.active_anomalies(r.sensor).is_empty());
}

#[test]
fn removing_the_sensor_ends_its_anomaly_as_removed() {
    let mut r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    r.t.remove_sensor(r.sensor);
    sim.apply_config(r.t.build(sim.now));
    let reasons: Vec<String> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::Timeline(t) => match &t.kind {
                TimelineKind::AnomalyEnded { reason, .. } => Some(reason.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(reasons, vec!["removed"]);
    assert_eq!(ended(&sim), 1);
}

#[test]
fn a_snapshot_keeps_an_active_anomaly_and_does_not_announce_it_again() {
    let r = rig(AnomalyDirection::Both);
    let mut sim = run_then(&r, &[500.0; 5], 500.0);
    assert_eq!(started(&sim).len(), 1);
    let config = r.t.build(sim.now + secs(60));
    sim.clear_log();
    sim.restart(config, sim.now + secs(60));
    assert_eq!(sim.engine.active_anomalies(r.sensor).len(), 1);
    assert!(started(&sim).is_empty());
    // The runtime sends the bands again after a restart; the breaches go on without a new start.
    give_band(&mut sim, r.sensor, Some(band()));
    sim.script(
        r.sensor,
        Script::sequence(values(&[500.0, 500.0]), ok_value(CHANNEL, USUAL)),
    );
    sim.run_for(secs(150));
    assert!(started(&sim).is_empty());
    assert_eq!(ended(&sim), 0);
    // And it ends normally once the value is back in range.
    sim.run_for(secs(600));
    assert_eq!(ended(&sim), 1);
    assert_eq!(end_reasons(&sim, r.sensor), vec!["back in range"]);
}

#[test]
fn a_snapshot_from_before_anomaly_detection_still_loads() {
    let r = rig(AnomalyDirection::Both);
    let sim = run_then(&r, &[500.0, 500.0, 500.0], 500.0);
    let mut json = serde_json::to_value(sim.engine.snapshot()).unwrap();
    fn strip(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                m.remove("anomalies");
                m.values_mut().for_each(strip);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut json);
    let old: EngineState = serde_json::from_value(json).expect("old snapshot loads");
    let mut restored = Sim::with_state(r.t.build(sim.now), Some(old), sim.now);
    assert!(restored.engine.active_anomalies(r.sensor).is_empty());
    give_band(&mut restored, r.sensor, Some(band()));
    restored.script(
        r.sensor,
        Script::sequence(values(&[500.0, 500.0, 500.0]), ok_value(CHANNEL, USUAL)),
    );
    restored.run_for(secs(300));
    assert_eq!(started(&restored).len(), 1, "it starts afresh");
}
