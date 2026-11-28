//! Performance check: 10,000 sensors at a 60-second interval for one simulated hour.

use std::time::Instant;

use probeward_engine::NodeRef;
use probeward_engine::testkit::*;

#[test]
fn ten_thousand_sensors_for_a_simulated_hour() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    for d in 0..1000 {
        let dev = t.device(NodeRef::Probe(probe), &format!("host{d}"));
        for i in 0..10 {
            t.sensor(dev, &format!("check{i}"));
        }
    }
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    t.settings(NodeRef::Probe(probe)).max_concurrent_polls = Some(10);
    let config = t.build(start());

    let began = Instant::now();
    let mut sim = Sim::new(config, start());
    sim.set_logging(false);
    let built = began.elapsed();
    sim.run_for(secs(3600));
    let total = began.elapsed();

    // One catch-up poll per sensor at start, then one per minute.
    assert!(
        sim.polls_started >= 600_000 && sim.polls_started <= 610_000,
        "{}",
        sim.polls_started
    );
    eprintln!(
        "perf: 10,000 sensors, 1 simulated hour: {} polls, {} effects, {} max in flight; \
         start-up {:.1} ms, total {:.2} s ({:.2} µs per poll)",
        sim.polls_started,
        sim.effects_seen,
        sim.max_inflight,
        built.as_secs_f64() * 1e3,
        total.as_secs_f64(),
        total.as_secs_f64() * 1e6 / sim.polls_started as f64,
    );
    // A generous ceiling that still catches a quadratic slip, even in an unoptimised build.
    assert!(total.as_secs() < 120, "took {total:?}");
}
