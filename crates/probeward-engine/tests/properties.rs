//! Property-style tests: random trees, random poll behaviour and random control actions from a
//! seeded generator, checked against invariants that must hold whatever happens.

mod common;

use std::time::Duration;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{AckTarget, Effect, EventKind, Input, NodeRef};
use probeward_model::{DeviceId, FailureKind, Health, ProbeId, SensorId, UserId};
use uuid::Uuid;

/// A small deterministic generator (splitmix64), so every run of a seed is identical.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

struct World {
    tree: TreeBuilder,
    probes: Vec<ProbeId>,
    devices: Vec<(DeviceId, u32)>,
    sensors: Vec<SensorId>,
}

fn random_world(rng: &mut Rng) -> World {
    let mut t = TreeBuilder::new();
    let probes: Vec<ProbeId> = (0..1 + rng.below(2))
        .map(|i| t.probe(&format!("probe{i}")))
        .collect();
    for p in &probes {
        t.timing(
            NodeRef::Probe(*p),
            rng.pick(&[30, 60, 120]),
            rng.pick(&[1, 2, 3]),
            rng.pick(&[0, 300, 900]),
        );
    }
    let mut devices = Vec::new();
    let mut sensors = Vec::new();
    let mut masters_at = Vec::new();
    for d in 0..2 + rng.below(4) {
        let probe = rng.pick(&probes);
        let parent = if rng.chance(50) {
            NodeRef::Group(t.group(NodeRef::Probe(probe), &format!("g{d}")))
        } else {
            NodeRef::Probe(probe)
        };
        let dev = t.device(parent, &format!("dev{d}"));
        let slots = rng.pick(&[1, 2, 4]);
        t.settings(NodeRef::Device(dev)).max_concurrent_polls = Some(slots);
        devices.push((dev, slots));
        let n = 1 + rng.below(5);
        let mut local = Vec::new();
        for i in 0..n {
            let s = t.sensor(dev, &format!("check{i}"));
            let st = t.settings(NodeRef::Sensor(s));
            if rng.chance(50) {
                st.interval_secs = Some(rng.pick(&[10, 30, 60, 300]));
            }
            if rng.chance(30) {
                st.failure_count = Some(rng.pick(&[1, 2, 4]));
            }
            if rng.chance(30) {
                st.timeout_secs = Some(rng.pick(&[2, 5, 20]));
            }
            local.push(s);
        }
        if rng.chance(70) {
            t.master(dev, local[0]);
            masters_at.push(Some(local[0]));
        } else {
            masters_at.push(None);
        }
        sensors.extend(local);
    }
    // Some devices depend on an earlier device's master check, which keeps the graph acyclic.
    for (dev, earlier_masters) in &master_by_device(&devices, &masters_at) {
        if !earlier_masters.is_empty() && rng.chance(30) {
            t.device_depends_on(*dev, rng.pick(earlier_masters));
        }
    }
    World {
        tree: t,
        probes,
        devices,
        sensors,
    }
}

/// For each device, the master checks of the devices created before it.
fn master_by_device(
    devices: &[(DeviceId, u32)],
    masters_at: &[Option<SensorId>],
) -> Vec<(DeviceId, Vec<SensorId>)> {
    devices
        .iter()
        .enumerate()
        .map(|(i, (dev, _))| (*dev, masters_at[..i].iter().flatten().copied().collect()))
        .collect()
}

fn random_script(seed: u64) -> Script {
    let mut rng = Rng(seed);
    // Each sensor has its own temperament: how often it fails, hangs or answers slowly, and
    // whether failures come in runs.
    let fail_pct = rng.pick(&[0, 5, 20, 50]);
    let hang_pct = rng.pick(&[0, 0, 5]);
    let slow_pct = rng.pick(&[0, 10, 30]);
    let sticky = rng.chance(50);
    let mut failing = false;
    Script::func(move |_req| {
        if rng.chance(hang_pct) {
            return Step::Hang;
        }
        failing = if sticky && failing {
            !rng.chance(30)
        } else {
            rng.chance(fail_pct)
        };
        let outcome = if failing {
            fail(rng.pick(&[
                FailureKind::Timeout,
                FailureKind::Unreachable,
                FailureKind::AuthFailed,
            ]))
        } else if rng.chance(10) {
            down_verdict()
        } else {
            ok()
        };
        let after = if rng.chance(slow_pct) {
            Duration::from_millis(rng.below(25_000))
        } else {
            Duration::from_millis(50 + rng.below(500))
        };
        Step::Result { outcome, after }
    })
}

/// Runs one seed for `minutes` of simulated time with random control actions in between,
/// checking the invariants on every stretch between restarts. Returns the full effect log.
fn run_seed(seed: u64, minutes: i64) -> Vec<String> {
    let mut rng = Rng(seed);
    let world = random_world(&mut rng);
    let config = world.tree.build(start());
    let mut sim = Sim::new(config.clone(), start());
    for (i, s) in world.sensors.iter().enumerate() {
        sim.script(
            *s,
            random_script(seed.wrapping_mul(1000).wrapping_add(i as u64)),
        );
    }
    let user = UserId(Uuid::from_u128(0xAB));
    let mut full = Vec::new();
    let end = start() + secs(minutes * 60);
    while sim.now < end {
        sim.run_for(secs(1 + rng.below(600) as i64));
        match rng.below(12) {
            0 => {
                let s = rng.pick(&world.sensors);
                sim.input(Input::ScanNow {
                    sensor: s,
                    by: None,
                });
            }
            1 => {
                let open: Vec<_> = sim.engine.open_incidents().iter().map(|i| i.id).collect();
                if !open.is_empty() {
                    let inc = rng.pick(&open);
                    sim.input(Input::Acknowledge {
                        target: AckTarget::Incident(inc),
                        by: user,
                        note: None,
                    });
                }
            }
            2 => {
                let s = rng.pick(&world.sensors);
                sim.input(Input::SimulateError {
                    sensor: s,
                    by: user,
                });
            }
            3 => {
                let s = rng.pick(&world.sensors);
                sim.input(Input::ClearSimulation {
                    sensor: s,
                    by: user,
                });
            }
            4 => {
                let p = rng.pick(&world.probes);
                sim.input(Input::ProbeDisconnected { probe: p });
            }
            5 | 6 => {
                let p = rng.pick(&world.probes);
                sim.input(Input::ProbeConnected { probe: p });
            }
            7 => {
                // Restart after some downtime. Running polls are forgotten by design, so the
                // log is checked and cut at each restart.
                check_world(&sim, &world);
                full.extend(sim.log.iter().map(|(at, e)| format!("{at} {e:?}")));
                sim.clear_log();
                let downtime = secs(rng.below(1800) as i64);
                sim.restart(config.clone(), sim.now + downtime);
                assert!(
                    sim.log.iter().all(
                        |(_, e)| !matches!(e, Effect::Notify(n) if n.kind == EventKind::Opened)
                    ),
                    "seed {seed}: a restart opened an incident"
                );
            }
            _ => {}
        }
    }
    check_world(&sim, &world);
    full.extend(sim.log.iter().map(|(at, e)| format!("{at} {e:?}")));
    full
}

fn check_world(sim: &Sim, world: &World) {
    check_invariants(sim);
    let max = max_concurrent_per_device(sim);
    for (dev, slots) in &world.devices {
        assert!(
            max.get(dev).copied().unwrap_or(0) <= *slots as usize,
            "device slots exceeded"
        );
    }
    for e in sim.effects() {
        match e {
            // A simulated opening always says who simulated it; a real one never claims to be.
            Effect::Notify(n) if n.kind == EventKind::Opened => {
                let simulated_trigger =
                    matches!(n.trigger, probeward_engine::Trigger::Simulated { .. });
                assert_eq!(n.simulated, simulated_trigger);
                assert!(!n.destinations.is_empty());
            }
            Effect::SensorStateChanged { after, .. } => {
                // Unknown freshness always says why. A failing sensor is either measured as not
                // Up or could not be measured; a failed poll leaves the last measured health.
                assert_eq!(
                    after.freshness == probeward_model::Freshness::Unknown,
                    after.unknown_reason.is_some()
                );
                if after.failing {
                    assert!(
                        after.health != Some(Health::Up)
                            || after.freshness != probeward_model::Freshness::Fresh,
                        "{after:?}"
                    );
                }
            }
            _ => {}
        }
    }
    // Every open incident the engine reports belongs to a sensor or probe that shows it.
    for inc in sim.engine.open_incidents() {
        if let probeward_engine::IncidentSubject::Sensor { sensor, .. } = inc.subject {
            assert_eq!(
                sim.engine
                    .sensor(sensor)
                    .and_then(|v| v.open_incident)
                    .map(|i| i.id),
                Some(inc.id)
            );
        }
    }
}

#[test]
fn invariants_hold_for_many_random_worlds() {
    let mut all = Vec::new();
    for seed in 1..=60 {
        all.extend(run_seed(seed, 240));
    }
    // The random runs must actually reach the interesting paths.
    let count = |needle: &str| all.iter().filter(|l| l.contains(needle)).count();
    for needle in [
        "IncidentOpened",
        "IncidentRecovered",
        "Suppressed {",
        "AwaitingDependency",
        "simulated: true",
        "IntervalMissed",
        "CancelPoll",
        "IncidentAcknowledged",
    ] {
        assert!(count(needle) > 0, "no {needle} in any run");
    }
}

#[test]
fn the_same_seed_gives_the_same_effects() {
    for seed in [3, 17, 42] {
        let a = run_seed(seed, 180);
        let b = run_seed(seed, 180);
        assert!(!a.is_empty());
        assert_eq!(a, b, "seed {seed} is not deterministic");
    }
}

#[test]
fn snapshot_round_trips_at_random_moments() {
    for seed in 100..110 {
        let mut rng = Rng(seed);
        let world = random_world(&mut rng);
        let config = world.tree.build(start());
        let mut sim = Sim::new(config.clone(), start());
        for (i, s) in world.sensors.iter().enumerate() {
            sim.script(*s, random_script(seed * 7 + i as u64));
        }
        for _ in 0..10 {
            sim.run_for(secs(rng.below(900) as i64));
            let state = sim.engine.snapshot();
            let json = serde_json::to_string(&state).unwrap();
            let back: probeward_engine::EngineState = serde_json::from_str(&json).unwrap();
            assert_eq!(back, state);
            // A restored engine reports the same incidents and sensor states.
            let (restored, _) =
                probeward_engine::Engine::new(config.clone(), Some(back), sim.now).unwrap();
            assert_eq!(restored.open_incidents(), sim.engine.open_incidents());
            for s in &world.sensors {
                let (a, b) = (restored.sensor(*s).unwrap(), sim.engine.sensor(*s).unwrap());
                assert_eq!(a.consecutive_failures, b.consecutive_failures);
                assert_eq!(a.status.health, b.status.health);
                assert_eq!(a.open_incident, b.open_incident);
            }
        }
    }
}
