//! The acceptance scenarios in docs/acceptance.md, one test each, on a simulated clock.

mod common;

use common::*;
use probeward_engine::testkit::*;
use probeward_engine::{
    DependencyKind, Effect, EventKind, NodeRef, PollReason, Severity, TimelineKind, Trigger,
};
use probeward_model::{FailureKind, Freshness, Health, Limits};
use std::collections::HashSet;

/// A service fails twice with the failure count set to two, then recovers.
///
/// The first failure is visible. The second opens one incident and sends one opening
/// notification. The first good scan closes it and sends one recovery.
#[test]
fn a_service_fails_twice_with_failure_count_two_then_recovers() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let g = t.group(NodeRef::Probe(probe), "Servers");
    let dev = t.device(NodeRef::Group(g), "web1");
    let ping = t.sensor(dev, "ping");
    let http = t.sensor(dev, "http_status");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::sequence(
            vec![
                ok(),
                fail(FailureKind::Unreachable),
                fail(FailureKind::Unreachable),
            ],
            ok(),
        ),
    );
    sim.run_for(secs(15 * 60));

    assert_eq!(
        squash(trace(&sim, http)),
        vec!["ok", "fail", "fail", "OPENED", "ok", "RECOVERED", "ok"],
    );
    assert_eq!(sim.pages(EventKind::Opened, http), 1);
    assert_eq!(sim.pages(EventKind::Recovered, http), 1);
    assert_eq!(sim.notifications().len(), 2, "nothing else pages");

    // The first failure is visible as a state change, before any notification.
    let first_fail = sim
        .log
        .iter()
        .position(
            |(_, e)| matches!(e, Effect::RecordSample(r) if r.sensor == http && !r.outcome.is_ok()),
        )
        .unwrap();
    let visible = sim.log[first_fail..].iter().position(|(_, e)| {
        matches!(e, Effect::SensorStateChanged { sensor, after, before, .. }
            if *sensor == http && after.failing && !before.failing
                && after.freshness == Freshness::CollectionFailure)
    });
    let first_notify = sim
        .log
        .iter()
        .position(|(_, e)| matches!(e, Effect::Notify(_)))
        .unwrap();
    let visible = visible
        .map(|v| v + first_fail)
        .expect("first failure is a state change");
    assert!(visible < first_notify);

    // Exactly one incident, opened on the second failure and closed by the first good scan.
    let opened: Vec<_> = sim
        .effects()
        .filter_map(|e| match e {
            Effect::IncidentOpened(i) => Some(i.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].severity, Severity::Down);
    assert!(matches!(
        opened[0].trigger,
        Trigger::Failure {
            kind: FailureKind::Unreachable,
            ..
        }
    ));
    let recovered = sim
        .effects()
        .filter(|e| matches!(e, Effect::IncidentRecovered { incident, .. } if *incident == opened[0].id))
        .count();
    assert_eq!(recovered, 1);
    let view = sim.engine.sensor(http).unwrap();
    assert!(view.open_incident.is_none());
    assert_eq!(view.status.health, Some(Health::Up));
    check_invariants(&sim);
}

/// A device's master check fails: one page for the device, its other sensors suppressed with a
/// recorded reason.
#[test]
fn a_devices_master_check_fails() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "db1");
    let ping = t.sensor(dev, "ping");
    let others = [
        t.sensor(dev, "tcp_port"),
        t.sensor(dev, "ssh_disk"),
        t.sensor(dev, "ssh_load"),
        t.sensor(dev, "snmp_cpu"),
    ];
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    // The server dies ten minutes in: every check stops answering and runs into its timeout.
    let death = start() + secs(600);
    for s in std::iter::once(ping).chain(others) {
        sim.script(
            s,
            Script::func(move |r| {
                if r.started >= death {
                    Step::Hang
                } else {
                    Step::quick(ok())
                }
            }),
        );
    }
    sim.run_for(secs(40 * 60));

    assert_eq!(
        sim.pages(EventKind::Opened, ping),
        1,
        "one page for the device"
    );
    assert_eq!(sim.notifications().len(), 1, "and nothing else");
    for s in others {
        assert_eq!(sim.pages(EventKind::Opened, s), 0);
        let sup = suppressions(&sim, s);
        assert_eq!(sup.len(), 1, "one suppression entry for {s}");
        assert_eq!(sup[0].0, ping);
        assert!(
            sup[0].1.contains("master check ping on db1"),
            "{}",
            sup[0].1
        );
        let v = sim.engine.sensor(s).unwrap();
        assert_eq!(v.status.handling.suppressed_by, Some(ping));
        assert!(v.open_incident.is_none());
        // Measured health is untouched by the suppression.
        assert_eq!(v.status.health, Some(Health::Up));
        assert_eq!(v.status.freshness, Freshness::CollectionFailure);
    }
    let open = sim.notifications()[0].clone();
    assert_eq!(open.payload_event_type(), "opened");
    assert!(
        open.trigger
            == Trigger::Failure {
                kind: FailureKind::Timeout,
                message: open_message(&open)
            }
    );
    check_invariants(&sim);
}

fn open_message(n: &probeward_engine::NotificationEvent) -> String {
    match &n.trigger {
        Trigger::Failure { message, .. } => message.clone(),
        _ => String::new(),
    }
}

/// A designated switch check fails and two downstream checks also fail.
///
/// One page for the switch. The affected checks and the suppression reason are recorded. After
/// recovery they are polled again, and any persistent independent failure pages after its own
/// confirmation count.
#[test]
fn a_designated_switch_check_fails_and_two_downstream_checks_also_fail() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let net = t.group(NodeRef::Probe(probe), "Network");
    let srv = t.group(NodeRef::Probe(probe), "Servers");
    let sw = t.device(NodeRef::Group(net), "sw-core");
    let sw_ping = t.sensor(sw, "ping");
    t.master(sw, sw_ping);
    let app = t.device(NodeRef::Group(srv), "app1");
    let app_http = t.sensor(app, "http_status");
    let files = t.device(NodeRef::Group(srv), "files1");
    let files_disk = t.sensor(files, "ssh_disk");
    // The downstream devices depend on the switch's ping.
    t.device_depends_on(app, sw_ping);
    t.device_depends_on(files, sw_ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    t.settings(NodeRef::Sensor(app_http)).interval_secs = Some(30);
    let mut sim = Sim::new(t.build(start()), start());

    let outage = start() + secs(600);
    let restored = start() + secs(1800);
    sim.script(
        sw_ping,
        Script::fail_between(outage, restored, FailureKind::Timeout),
    );
    // The web application fails while the switch is down and stays broken afterwards: an
    // independent failure hidden behind the switch outage.
    sim.script(
        app_http,
        Script::fail_from(outage, FailureKind::Unreachable),
    );
    sim.script(
        files_disk,
        Script::fail_between(outage, restored, FailureKind::Unreachable),
    );
    sim.run_until(restored - secs(1));

    // During the outage: one page, for the switch.
    assert_eq!(sim.pages(EventKind::Opened, sw_ping), 1);
    assert_eq!(sim.notifications().len(), 1);
    for s in [app_http, files_disk] {
        let sup = suppressions(&sim, s);
        assert_eq!(sup.len(), 1);
        assert_eq!(sup[0].0, sw_ping);
        assert!(
            sup[0].1.contains("dependency ping on sw-core is failing"),
            "{}",
            sup[0].1
        );
    }
    let latest = sim.engine.sensor(sw_ping).unwrap().open_incident.unwrap();
    assert_eq!(latest.severity, Severity::Down);

    sim.clear_log();
    sim.run_for(secs(30 * 60));

    // The switch recovers once.
    assert_eq!(sim.pages(EventKind::Recovered, sw_ping), 1);
    // Both downstream checks are polled again promptly after the switch recovers.
    for s in [app_http, files_disk] {
        assert_eq!(lifts(&sim, s), 1);
        let repolls = polls_with_reason(&sim, s, PollReason::DependencyRecovered);
        assert_eq!(repolls.len(), 1);
        assert!(
            repolls[0] - restored < secs(61),
            "re-polled promptly after recovery"
        );
    }
    // The independent failure pages once, after its own confirmation count, counted afresh.
    assert_eq!(sim.pages(EventKind::Opened, app_http), 1);
    // Count the failing polls from the re-poll after the switch recovered up to the page.
    let repoll = polls_with_reason(&sim, app_http, PollReason::DependencyRecovered)[0];
    let opened_at = sim
        .log
        .iter()
        .find(|(_, e)| matches!(e, Effect::IncidentOpened(_)))
        .map(|(at, _)| *at)
        .unwrap();
    let fails_before_page = sim
        .effects()
        .filter(|e| {
            matches!(e, Effect::RecordSample(r)
                if r.sensor == app_http && !r.outcome.is_ok()
                    && r.started >= repoll && r.finished <= opened_at)
        })
        .count();
    assert_eq!(
        fails_before_page, 2,
        "confirmation count starts afresh after recovery"
    );
    // Before the switch recovered, app_http was still failing but suppressed.
    assert!(trace(&sim, app_http).starts_with(&["fail"]));
    assert_eq!(sim.pages(EventKind::Opened, files_disk), 0);
    assert_eq!(
        sim.notifications().len(),
        2,
        "switch recovery and the independent failure"
    );

    // The independent page names the dependency path.
    let n = sim
        .notifications()
        .into_iter()
        .find(|n| n.kind == EventKind::Opened)
        .unwrap()
        .clone();
    assert_eq!(n.dependency_path.len(), 1);
    assert_eq!(n.dependency_path[0].sensor.id, sw_ping);
    assert_eq!(n.dependency_path[0].kind, DependencyKind::Device);
    assert_eq!(
        n.group_path
            .iter()
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>(),
        ["Servers"]
    );
}

/// The switch scenario also lists the suppressed checks in the switch's own notifications.
#[test]
fn switch_incident_lists_the_checks_suppressed_under_it() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let sw = t.device(NodeRef::Probe(probe), "sw");
    let sw_ping = t.sensor(sw, "ping");
    t.master(sw, sw_ping);
    let a = t.device(NodeRef::Probe(probe), "a");
    let a_ping = t.sensor(a, "ping");
    let a_http = t.sensor(a, "http_status");
    t.master(a, a_ping);
    t.device_depends_on(a, sw_ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 600);
    // The switch is polled least often, so its downstream checks fail first.
    t.settings(NodeRef::Sensor(sw_ping)).interval_secs = Some(120);
    let mut sim = Sim::new(t.build(start()), start());
    let outage = start() + secs(300);
    for s in [sw_ping, a_ping, a_http] {
        sim.script(s, Script::fail_from(outage, FailureKind::Timeout));
    }
    sim.run_for(secs(45 * 60));
    assert_eq!(sim.pages_of(EventKind::Opened), 1);
    assert_eq!(sim.pages(EventKind::Opened, sw_ping), 1);
    // Repeats every ten minutes list both downstream checks: a_ping directly under the switch,
    // a_http under a_ping.
    let repeat = sim
        .notifications()
        .into_iter()
        .find(|n| n.kind == EventKind::Repeated)
        .unwrap()
        .clone();
    let ids: HashSet<_> = repeat.suppressed.iter().map(|c| c.sensor.id).collect();
    assert_eq!(ids, HashSet::from([a_ping, a_http]));
    let http_entry = repeat
        .suppressed
        .iter()
        .find(|c| c.sensor.id == a_http)
        .unwrap();
    assert_eq!(http_entry.by, a_ping);
    let roots: Vec<_> = sim
        .timeline_for(a_http)
        .into_iter()
        .filter_map(|k| match k {
            TimelineKind::Suppressed { root, .. } => Some(*root),
            _ => None,
        })
        .collect();
    assert!(
        roots.iter().all(|r| *r == sw_ping || *r == a_ping),
        "{roots:?}"
    );
    check_invariants(&sim);
}

/// Two unrelated devices share a group and one fails: the other keeps polling and can page
/// independently.
#[test]
fn two_unrelated_devices_share_a_group_and_one_fails() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let g = t.group(NodeRef::Probe(probe), "Rack 4");
    let a = t.device(NodeRef::Group(g), "a");
    let a_ping = t.sensor(a, "ping");
    let a_http = t.sensor(a, "http_status");
    t.master(a, a_ping);
    let b = t.device(NodeRef::Group(g), "b");
    let b_ping = t.sensor(b, "ping");
    let b_http = t.sensor(b, "http_status");
    t.master(b, b_ping);
    t.timing(NodeRef::Group(g), 60, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    let a_dies = start() + secs(600);
    sim.script(a_ping, Script::fail_from(a_dies, FailureKind::Timeout));
    sim.script(a_http, Script::fail_from(a_dies, FailureKind::Timeout));
    // b's web service fails on its own while a is down.
    sim.script(
        b_http,
        Script::fail_from(start() + secs(900), FailureKind::Unreachable),
    );
    sim.run_for(secs(30 * 60));

    assert_eq!(sim.pages(EventKind::Opened, a_ping), 1);
    assert_eq!(sim.pages(EventKind::Opened, a_http), 0);
    assert_eq!(
        sim.pages(EventKind::Opened, b_http),
        1,
        "b pages independently"
    );
    assert_eq!(sim.pages(EventKind::Opened, b_ping), 0);
    assert_eq!(sim.notifications().len(), 2);
    assert!(
        suppressions(&sim, b_http).is_empty(),
        "group membership suppresses nothing"
    );
    assert!(suppressions(&sim, b_ping).is_empty());
    // b kept its regular polling throughout a's outage.
    let b_regular: Vec<_> = polls_with_reason(&sim, b_ping, PollReason::Regular)
        .into_iter()
        .filter(|t| *t > a_dies)
        .collect();
    assert_eq!(
        b_regular.len(),
        20,
        "one poll a minute for the 20 minutes after a died"
    );
    for w in b_regular.windows(2) {
        assert_eq!(w[1] - w[0], secs(60));
    }
    check_invariants(&sim);
}

/// The webhook receiver is unavailable: delivery and retries are the server's job. What the
/// engine owes it is one event id per event, never reused, so retries can be deduplicated.
#[test]
fn each_notification_event_has_its_own_event_id_emitted_once() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "web1");
    let http = t.sensor(dev, "http_status");
    let tls = t.sensor(dev, "tls_cert");
    t.timing(NodeRef::Probe(probe), 60, 2, 300);
    let mut sim = Sim::new(t.build(start()), start());
    sim.script(
        http,
        Script::fail_between(
            start() + secs(120),
            start() + secs(1500),
            FailureKind::Protocol,
        ),
    );
    sim.script(
        tls,
        Script::fail_between(
            start() + secs(600),
            start() + secs(2400),
            FailureKind::Protocol,
        ),
    );
    sim.run_for(secs(3600));
    let ids: Vec<_> = sim.notifications().iter().map(|n| n.event_id).collect();
    let unique: HashSet<_> = ids.iter().copied().collect();
    assert!(
        ids.len() >= 10,
        "opened, several repeats and recovered for two incidents"
    );
    assert_eq!(ids.len(), unique.len());
    check_invariants(&sim);
}

/// A credential stops working during polling: a visible collection failure, an incident after
/// the count, health not silently changed, and no change of protocol.
#[test]
fn a_credential_stops_working_during_polling() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "nas");
    let ping = t.sensor(dev, "ping");
    let disk = t.sensor(dev, "ssh_disk");
    t.master(dev, ping);
    t.limits(
        disk,
        "used_pct",
        Limits {
            warn_max: Some(80.0),
            error_max: Some(95.0),
            ..Default::default()
        },
    );
    t.timing(NodeRef::Probe(probe), 60, 3, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    let rotated = start() + secs(600);
    sim.script(
        disk,
        Script::func(move |r| {
            if r.started >= rotated {
                Step::quick(probeward_model::PollOutcome::failed(
                    FailureKind::AuthFailed,
                    "permission denied (publickey)",
                ))
            } else {
                Step::quick(ok_value("used_pct", 41.0))
            }
        }),
    );
    sim.run_until(rotated + secs(61));

    // First failure: visible, freshness changes, health and last good value stay.
    let v = sim.engine.sensor(disk).unwrap();
    assert_eq!(v.consecutive_failures, 1);
    assert_eq!(v.status.freshness, Freshness::CollectionFailure);
    assert!(v.status.failing);
    assert_eq!(
        v.status.health,
        Some(Health::Up),
        "health is not silently changed"
    );
    let good = v.last_good.unwrap();
    assert_eq!(good.channels[0].value, Some(41.0));
    assert!(good.finished < rotated);
    assert!(matches!(
        v.trigger,
        Some(Trigger::Failure {
            kind: FailureKind::AuthFailed,
            ..
        })
    ));
    assert_eq!(sim.notifications().len(), 0);

    sim.run_for(secs(10 * 60));
    assert_eq!(sim.pages(EventKind::Opened, disk), 1);
    assert_eq!(sim.notifications().len(), 1);
    let n = sim.notifications()[0].clone();
    assert!(
        matches!(&n.trigger, Trigger::Failure { kind: FailureKind::AuthFailed, message } if message.contains("permission denied"))
    );
    let lg = n.last_good.unwrap();
    assert_eq!(lg.sample.channels[0].value, Some(41.0));
    assert!(lg.age_secs >= 120);
    assert_eq!(n.status.unwrap().health, Some(Health::Up));
    // Every poll used the same sensor kind: no silent change of protocol.
    assert!(sim.polls_of(disk).iter().all(|r| r.kind == "ssh_disk"));
    // The ping is untouched.
    assert_eq!(
        sim.engine.sensor(ping).unwrap().status.freshness,
        Freshness::Fresh
    );
    check_invariants(&sim);
}

/// The external credential store becomes unreachable, or the secret disappears, and the last value
/// read has expired: the poll cannot reach the target. The sensor shows as `Unknown` with the
/// reason, keeps its health and last good sample, counts no failure and pages nobody, however
/// long it lasts. An incident that was already open stays open, unrepeated by a new opening and
/// not recovered, until a poll with a credential decides.
#[test]
fn an_unreadable_credential_store_is_shown_and_pages_nobody() {
    let mut t = TreeBuilder::new();
    let probe = t.probe("local");
    let dev = t.device(NodeRef::Probe(probe), "router");
    let ping = t.sensor(dev, "ping");
    let ssh = t.sensor(dev, "ssh_load");
    let other = t.sensor(dev, "ssh_disk");
    t.master(dev, ping);
    t.timing(NodeRef::Probe(probe), 60, 2, 3600);
    let mut sim = Sim::new(t.build(start()), start());
    let store_down = start() + secs(300);
    let store_back = start() + secs(1800);
    let unavailable = || {
        probeward_model::PollOutcome::failed(
            FailureKind::CredentialUnavailable,
            "the credential store cannot be reached: connection refused",
        )
    };
    sim.script(
        ssh,
        Script::func(move |r| {
            if r.started >= store_down && r.started < store_back {
                Step::quick(unavailable())
            } else {
                Step::quick(ok_value("load", 0.4))
            }
        }),
    );
    // A second sensor whose target is down when the store goes away: its incident is open.
    let target_down = start() + secs(60);
    let target_up = start() + secs(2400);
    sim.script(
        other,
        Script::func(move |r| {
            if r.started >= store_down && r.started < store_back {
                Step::quick(unavailable())
            } else if r.started >= target_down && r.started < target_up {
                Step::quick(fail(FailureKind::Unreachable))
            } else {
                Step::quick(ok_value("used_pct", 40.0))
            }
        }),
    );

    sim.run_until(store_down + secs(120));
    let v = sim.engine.sensor(ssh).unwrap();
    assert_eq!(v.status.freshness, Freshness::Unknown);
    assert_eq!(
        v.status.unknown_reason,
        Some(probeward_engine::UnknownReason::CredentialUnavailable)
    );
    assert_eq!(v.status.health, Some(Health::Up), "health is kept");
    assert!(!v.status.failing);
    assert_eq!(v.consecutive_failures, 0, "no failure is counted");
    assert!(v.last_good.is_some(), "the last good sample is kept");
    let last = v.last_result.clone().unwrap();
    assert_eq!(last.failure, Some(FailureKind::CredentialUnavailable));
    assert!(last.message.unwrap().contains("credential store"));
    assert_eq!(
        sim.pages(EventKind::Opened, other),
        1,
        "opened before the store went"
    );

    // Twenty-five minutes without a readable credential: no page, and not stale either.
    sim.run_until(store_back - secs(1));
    assert_eq!(sim.pages(EventKind::Opened, ssh), 0);
    assert_eq!(sim.pages(EventKind::Opened, other), 1, "no second opening");
    assert_eq!(
        sim.pages(EventKind::Recovered, other),
        0,
        "not recovered by silence"
    );
    let v = sim.engine.sensor(ssh).unwrap();
    assert_eq!(
        v.status.unknown_reason,
        Some(probeward_engine::UnknownReason::CredentialUnavailable),
        "not turned into stale"
    );
    assert_eq!(
        squash(trace(&sim, ssh))
            .iter()
            .filter(|s| **s != "ok" && **s != "fail")
            .count(),
        0,
        "the outage is in history, and nothing is notified"
    );

    // The store answers again: the next poll decides.
    sim.run_until(store_back + secs(120));
    let v = sim.engine.sensor(ssh).unwrap();
    assert_eq!(v.status.freshness, Freshness::Fresh);
    assert_eq!(v.status.unknown_reason, None);
    assert_eq!(
        sim.engine.sensor(other).unwrap().status.freshness,
        Freshness::CollectionFailure,
        "the target is still down"
    );
    sim.run_until(target_up + secs(120));
    assert_eq!(sim.pages(EventKind::Recovered, other), 1);
    assert_eq!(sim.pages(EventKind::Opened, ssh), 0);
    assert_eq!(sim.pages(EventKind::Opened, ping), 0);
    check_invariants(&sim);
}
