//! Helpers shared by the scenario tests.
#![allow(dead_code)]

use probeward_engine::testkit::Sim;
use probeward_engine::{Effect, EventKind, IncidentSubject, PollReason, TimelineKind};
use probeward_model::{DestinationId, IncidentId, SensorId, Timestamp};
use std::collections::{HashMap, HashSet};

/// A compact, ordered trace of what happened to one sensor: poll results and notifications.
/// `ok`/`fail` per completed poll, `OPENED`/`REPEATED`/`RECOVERED` per notification.
pub fn trace(sim: &Sim, sensor: SensorId) -> Vec<&'static str> {
    sim.effects()
        .filter_map(|e| match e {
            Effect::RecordSample(r) if r.sensor == sensor && !r.replayed => Some(
                if r.outcome.is_ok() && r.health != Some(probeward_model::Health::Down) {
                    "ok"
                } else {
                    "fail"
                },
            ),
            Effect::Notify(n) if n.sensor.as_ref().is_some_and(|s| s.id == sensor) => {
                Some(match n.kind {
                    EventKind::Opened => "OPENED",
                    EventKind::Repeated => "REPEATED",
                    EventKind::Recovered => "RECOVERED",
                })
            }
            _ => None,
        })
        .collect()
}

/// Collapse runs of `ok` so traces do not depend on how many good polls fit in a window.
pub fn squash(t: Vec<&'static str>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for x in t {
        if x == "ok" && out.last() == Some(&"ok") {
            continue;
        }
        out.push(x);
    }
    out
}

/// Number of `Suppressed` timeline entries for a sensor, with their reasons.
pub fn suppressions(sim: &Sim, sensor: SensorId) -> Vec<(SensorId, String)> {
    sim.timeline_for(sensor)
        .into_iter()
        .filter_map(|k| match k {
            TimelineKind::Suppressed { by, reason, .. } => Some((*by, reason.clone())),
            _ => None,
        })
        .collect()
}

pub fn lifts(sim: &Sim, sensor: SensorId) -> usize {
    sim.timeline_for(sensor)
        .into_iter()
        .filter(|k| matches!(k, TimelineKind::SuppressionLifted { repolled: true, .. }))
        .count()
}

pub fn polls_with_reason(sim: &Sim, sensor: SensorId, reason: PollReason) -> Vec<Timestamp> {
    sim.polls_of(sensor)
        .into_iter()
        .filter(|r| r.reason == reason)
        .map(|r| r.started)
        .collect()
}

/// Invariants every effect log must satisfy. Panics with a description on violation.
///
/// Openings and recoveries are counted per destination: a destination outside its
/// notification schedule hears about an opening later, in a second event marked delayed.
pub fn check_invariants(sim: &Sim) {
    let mut event_ids = HashSet::new();
    let mut open_by_sensor: HashMap<SensorId, IncidentId> = HashMap::new();
    let mut opened: HashSet<IncidentId> = HashSet::new();
    let mut closed: HashSet<IncidentId> = HashSet::new();
    let mut opened_notified: HashSet<(IncidentId, DestinationId)> = HashSet::new();
    let mut recovered_notified: HashSet<(IncidentId, DestinationId)> = HashSet::new();
    let mut known: HashSet<IncidentId> = HashSet::new();
    let mut running: HashMap<SensorId, u64> = HashMap::new();
    for (at, e) in &sim.log {
        match e {
            Effect::Notify(n) => {
                assert!(
                    event_ids.insert(n.event_id),
                    "event id reused at {at}: {n:?}"
                );
                if !opened.contains(&n.incident) {
                    // Opened before the log was last cleared.
                    assert_ne!(n.kind, EventKind::Opened, "opening without IncidentOpened");
                    opened.insert(n.incident);
                    known.insert(n.incident);
                }
                for d in &n.destinations {
                    let key = (n.incident, *d);
                    match n.kind {
                        EventKind::Opened => {
                            assert!(
                                opened_notified.insert(key),
                                "two openings for one incident and destination"
                            );
                            if n.delayed {
                                assert!(
                                    !closed.contains(&n.incident),
                                    "delayed opening after close"
                                );
                            }
                        }
                        EventKind::Repeated => {
                            assert!(!closed.contains(&n.incident), "repeat after close");
                        }
                        EventKind::Recovered => {
                            assert!(
                                recovered_notified.insert(key),
                                "two recoveries for one incident and destination"
                            );
                            assert!(
                                known.contains(&n.incident) || opened_notified.contains(&key),
                                "recovery to a destination that was never told of the opening"
                            );
                        }
                    }
                }
            }
            Effect::IncidentOpened(i) => {
                assert!(opened.insert(i.id), "incident opened twice");
                if let IncidentSubject::Sensor { sensor, .. } = i.subject {
                    assert!(
                        open_by_sensor.insert(sensor, i.id).is_none(),
                        "second incident opened for {sensor} at {at} while one was open"
                    );
                }
            }
            Effect::IncidentRecovered { incident, .. }
            | Effect::IncidentClosed { incident, .. } => {
                assert!(closed.insert(*incident), "incident closed twice at {at}");
                open_by_sensor.retain(|_, v| v != incident);
            }
            Effect::StartPoll(r) => {
                assert!(
                    running.insert(r.sensor, r.poll.0).is_none(),
                    "poll started for {} at {at} while another was running",
                    r.sensor
                );
            }
            Effect::CancelPoll { sensor, poll } => {
                assert_eq!(
                    running.remove(sensor),
                    Some(poll.0),
                    "cancelled a poll not running"
                );
            }
            Effect::RecordSample(r) if !r.replayed => {
                let p = running.remove(&r.sensor);
                assert_eq!(
                    p,
                    r.poll.map(|x| x.0),
                    "sample for a poll that was not running"
                );
            }
            _ => {}
        }
    }
}

/// The highest number of polls running at once against each device, replayed from the log.
pub fn max_concurrent_per_device(sim: &Sim) -> HashMap<probeward_model::DeviceId, usize> {
    let mut running: HashMap<SensorId, probeward_model::DeviceId> = HashMap::new();
    let mut per: HashMap<probeward_model::DeviceId, usize> = HashMap::new();
    let mut max: HashMap<probeward_model::DeviceId, usize> = HashMap::new();
    for (_, e) in &sim.log {
        match e {
            Effect::StartPoll(r) => {
                running.insert(r.sensor, r.device);
                let c = per.entry(r.device).or_default();
                *c += 1;
                let m = max.entry(r.device).or_default();
                *m = (*m).max(*c);
            }
            Effect::CancelPoll { sensor, .. } => {
                if let Some(d) = running.remove(sensor)
                    && let Some(c) = per.get_mut(&d)
                {
                    *c -= 1;
                }
            }
            Effect::RecordSample(r) if !r.replayed => {
                if let Some(d) = running.remove(&r.sensor)
                    && let Some(c) = per.get_mut(&d)
                {
                    *c -= 1;
                }
            }
            _ => {}
        }
    }
    max
}
