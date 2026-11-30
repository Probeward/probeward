//! The SNMP trap and syslog sensors against a scripted receiver: what they count, how filters
//! choose, how a match becomes an event once, and how a failure to listen is reported. The
//! receiver itself (readers, store, limits, sockets) is tested in `receivers_net.rs` and in its
//! own modules.

mod common;

use common::*;
use probeward_model::{
    Credential, FailureKind, Health, PollOutcome, SensorEvent, SnmpAuthProtocol, SnmpPrivProtocol,
    SnmpV3Level,
};
use probeward_sensors::proto::receiver::syslog::SyslogMessage;
use probeward_sensors::proto::receiver::{Body, Received, TrapMessage, Varbind};
use probeward_sensors::testing::Fakes;
use probeward_sensors::{PollOutput, ProtoError, Registry};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

const DEVICE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

fn trap(seq: u64, secs: i64, source: IpAddr, oid: &str, varbinds: &[(&str, &str)]) -> Received {
    Received {
        seq,
        at: at(secs),
        source,
        body: Body::Trap(TrapMessage {
            version: "2c".into(),
            confirmed: false,
            trap_oid: oid.to_owned(),
            trap_name: (oid == "1.3.6.1.6.3.1.1.5.3").then(|| "linkDown".to_owned()),
            uptime_ticks: 100,
            user: None,
            security: None,
            varbinds: varbinds
                .iter()
                .map(|(o, v)| Varbind {
                    name: None,
                    oid: (*o).to_owned(),
                    kind: "integer".into(),
                    value: (*v).to_owned(),
                })
                .collect(),
        }),
    }
}

fn v3() -> Credential {
    Credential::SnmpV3 {
        username: "monitor".into(),
        level: SnmpV3Level::AuthPriv,
        auth_protocol: Some(SnmpAuthProtocol::Sha1),
        auth_password: Some("example-auth-secret".into()),
        priv_protocol: Some(SnmpPrivProtocol::Aes128),
        priv_password: Some("example-priv-secret".into()),
    }
}

const LINK_DOWN: &str = "1.3.6.1.6.3.1.1.5.3";
const LINK_UP: &str = "1.3.6.1.6.3.1.1.5.4";
const IF_STATUS: &str = "1.3.6.1.2.1.2.2.1.8";

fn line(
    seq: u64,
    secs: i64,
    source: IpAddr,
    facility: u8,
    severity: u8,
    app: &str,
    text: &str,
) -> Received {
    Received {
        seq,
        at: at(secs),
        source,
        body: Body::Syslog(SyslogMessage {
            facility,
            severity,
            rfc: 3164,
            timestamp: None,
            hostname: None,
            app: Some(app.to_owned()),
            procid: None,
            msgid: None,
            message: text.to_owned(),
        }),
    }
}

fn events(out: &PollOutput) -> Vec<SensorEvent> {
    match &out.outcome {
        PollOutcome::Ok { events, .. } => events.to_vec(),
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------- traps

#[tokio::test]
async fn traps_are_counted_by_oid_below_a_prefix_and_other_devices_are_not() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, DEVICE, LINK_DOWN, &[]));
    f.receivers.add(trap(2, 20, DEVICE, LINK_UP, &[]));
    f.receivers.add(trap(3, 30, OTHER, LINK_DOWN, &[]));
    f.receivers
        .add(trap(4, 40, DEVICE, "1.3.6.1.6.3.1.1.5.31", &[]));
    let out = build("snmp_trap", json!({"trap_oids": [LINK_DOWN]}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    // 5.31 is not below 5.3: OIDs are compared arc by arc.
    assert_eq!(value(&out, "matched"), 1.0);
    assert_eq!(value(&out, "received"), 3.0, "the other device is not ours");
    assert!((value(&out, "since_last_match_s") - 50.0).abs() < 1e-9);
    assert_channels_declared("snmp_trap", &out);
    assert!(
        message(&out).contains("1 of 3 traps matched"),
        "{}",
        message(&out)
    );
    assert!(message(&out).contains("linkDown"), "{}", message(&out));
}

#[tokio::test]
async fn without_a_filter_every_trap_counts() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, DEVICE, LINK_DOWN, &[]));
    f.receivers.add(trap(2, 20, DEVICE, LINK_UP, &[]));
    let out = build("snmp_trap", json!({}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    assert_eq!(value(&out, "matched"), 2.0);
    assert_eq!(verdict(&out), None, "counting only: the limits judge");
}

#[tokio::test]
async fn a_varbind_condition_needs_its_binding_and_its_value() {
    let f = Fakes::new();
    let down = format!("{IF_STATUS}.2");
    let up = format!("{IF_STATUS}.3");
    f.receivers
        .add(trap(1, 10, DEVICE, LINK_DOWN, &[(&down, "2")]));
    f.receivers
        .add(trap(2, 20, DEVICE, LINK_DOWN, &[(&up, "1")]));
    f.receivers.add(trap(3, 30, DEVICE, LINK_DOWN, &[]));
    let sensor = build(
        "snmp_trap",
        json!({"varbinds": [{"oid": IF_STATUS, "pattern": "^2$"}]}),
    );
    let out = sensor.poll(&f.ctx(None, at(60)), None).await;
    assert_eq!(value(&out, "matched"), 1.0);
    let presence = build("snmp_trap", json!({"varbinds": [{"oid": IF_STATUS}]}));
    let out = presence.poll(&f.ctx(None, at(60)), None).await;
    assert_eq!(value(&out, "matched"), 2.0, "present, whatever its value");
}

#[tokio::test]
async fn a_message_ages_out_of_the_window_and_the_sensor_recovers() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 0, DEVICE, LINK_DOWN, &[]));
    let sensor = build(
        "snmp_trap",
        json!({"window_secs": 120, "state_on_match": "down"}),
    );
    let inside = sensor.poll(&f.ctx(None, at(100)), None).await;
    assert_eq!(value(&inside, "matched"), 1.0);
    assert_eq!(verdict(&inside), Some(Health::Down));
    let after = sensor
        .poll(&f.ctx(None, at(200)), inside.state.clone())
        .await;
    assert_eq!(value(&after, "matched"), 0.0);
    assert_eq!(verdict(&after), None, "nothing matched, the limits judge");
    assert!(is_unknown(&after, "since_last_match_s"));
    assert!(
        message(&after).starts_with("No matching traps"),
        "{}",
        message(&after)
    );
}

#[tokio::test]
async fn state_on_match_sets_warning_or_down_only_while_something_matched() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, DEVICE, LINK_DOWN, &[]));
    for (on, want) in [
        ("count", None),
        ("warning", Some(Health::Warning)),
        ("down", Some(Health::Down)),
    ] {
        let out = build("snmp_trap", json!({"state_on_match": on}))
            .poll(&f.ctx(None, at(60)), None)
            .await;
        assert_eq!(verdict(&out), want, "{on}");
    }
    let out = build(
        "snmp_trap",
        json!({"state_on_match": "down", "trap_oids": [LINK_UP]}),
    )
    .poll(&f.ctx(None, at(60)), None)
    .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn each_match_becomes_one_event_however_often_it_is_in_the_window() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, DEVICE, LINK_DOWN, &[]));
    f.receivers.add(trap(2, 20, DEVICE, LINK_UP, &[]));
    let sensor = build("snmp_trap", json!({"trap_oids": [LINK_DOWN, LINK_UP]}));
    let first = sensor.poll(&f.ctx(None, at(60)), None).await;
    let e = events(&first);
    assert_eq!(e.len(), 2);
    assert!(e[0].summary.contains("linkDown"), "{}", e[0].summary);
    assert!(e[0].summary.contains("192.0.2.10"));
    assert_eq!(e[0].detail["source"], json!("192.0.2.10"));
    assert_eq!(e[0].detail["trap"]["trap_oid"], json!(LINK_DOWN));
    assert_ne!(e[0].key, e[1].key);
    // The same two are still in the window at the next poll: no new events.
    let second = sensor.poll(&f.ctx(None, at(90)), first.state.clone()).await;
    assert_eq!(value(&second, "matched"), 2.0);
    assert!(events(&second).is_empty());
    // A third arrives: one event.
    f.receivers.add(trap(3, 100, DEVICE, LINK_DOWN, &[]));
    let third = sensor
        .poll(&f.ctx(None, at(110)), second.state.clone())
        .await;
    assert_eq!(events(&third).len(), 1);
    assert_eq!(value(&third, "matched"), 3.0);
}

#[tokio::test]
async fn a_restarted_receiver_starts_its_numbering_again_without_losing_events() {
    let f = Fakes::new();
    f.receivers.add(trap(5, 10, DEVICE, LINK_DOWN, &[]));
    let sensor = build("snmp_trap", json!({}));
    let first = sensor.poll(&f.ctx(None, at(60)), None).await;
    assert_eq!(events(&first).len(), 1);
    // The probe restarted: a new run, and a message numbered 1.
    *f.receivers.boot.lock().unwrap() = 2;
    f.receivers.add(trap(1, 70, DEVICE, LINK_DOWN, &[]));
    let second = sensor.poll(&f.ctx(None, at(80)), first.state.clone()).await;
    assert_eq!(events(&second).len(), 2, "both are new to the new run");
    let keys: Vec<_> = events(&first)
        .into_iter()
        .chain(events(&second))
        .map(|e| e.key)
        .collect();
    let mut unique = keys.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        3,
        "a key names the run and the number: {keys:?}"
    );
}

#[tokio::test]
async fn a_flood_keeps_only_the_newest_events_but_counts_them_all() {
    let f = Fakes::new();
    for i in 0..120 {
        f.receivers.add(trap(
            i + 1,
            i64::try_from(i).unwrap(),
            DEVICE,
            LINK_DOWN,
            &[],
        ));
    }
    let out = build("snmp_trap", json!({}))
        .poll(&f.ctx(None, at(200)), None)
        .await;
    assert_eq!(value(&out, "matched"), 120.0);
    let e = events(&out);
    assert_eq!(e.len(), probeward_model::MAX_EVENTS_PER_POLL);
    assert_eq!(e.last().map(|e| e.at), Some(at(119)), "the newest are kept");
}

#[tokio::test]
async fn extra_sources_are_watched_too() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, OTHER, LINK_DOWN, &[]));
    let out = build("snmp_trap", json!({"extra_sources": ["192.0.2.99"]}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    assert_eq!(value(&out, "matched"), 1.0);
    let q = &f.receivers.requests()[0];
    assert_eq!(q.sources, vec![DEVICE, OTHER]);
    assert_eq!(q.window_secs, 300);
}

#[tokio::test]
async fn only_an_snmpv3_credential_is_handed_to_the_receiver() {
    let f = Fakes::new();
    let sensor = build("snmp_trap", json!({}));
    sensor
        .poll(
            &f.ctx(Some(probeward_sensors::testing::snmp_v2c()), at(60)),
            None,
        )
        .await;
    assert!(
        f.receivers.requests()[0].credential.is_none(),
        "a community is no use here"
    );
    sensor.poll(&f.ctx(Some(v3()), at(60)), None).await;
    assert!(f.receivers.requests()[1].credential.is_some());
}

#[tokio::test]
async fn drops_unreadable_datagrams_and_a_short_memory_are_said_plainly() {
    let f = Fakes::new();
    *f.receivers.rate_limited.lock().unwrap() = 40;
    *f.receivers.rejected.lock().unwrap() = 3;
    *f.receivers.incomplete.lock().unwrap() = true;
    *f.receivers.notice.lock().unwrap() = Some("syslog over TCP is not listening".into());
    let out = build("syslog", json!({}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    assert_eq!(value(&out, "dropped"), 40.0);
    assert_eq!(value(&out, "unreadable"), 3.0);
    let m = message(&out);
    assert!(m.contains("40 dropped by the rate limit"), "{m}");
    assert!(m.contains("3 could not be read"), "{m}");
    assert!(m.contains("the counts are a minimum"), "{m}");
    assert!(m.contains("syslog over TCP is not listening"), "{m}");
}

#[tokio::test]
async fn a_port_that_cannot_be_opened_fails_the_poll_with_what_to_do() {
    let f = Fakes::new();
    *f.receivers.error.lock().unwrap() = Some(ProtoError::config(
        "cannot listen for SNMP trap on UDP 0.0.0.0:162: permission denied. Port 162 is privileged",
    ));
    let out = build("snmp_trap", json!({}))
        .poll(
            &f.ctx(None, at(60)),
            Some(json!({"boot": 1, "last_seq": 4})),
        )
        .await;
    match &out.outcome {
        PollOutcome::Failed { kind, message } => {
            assert_eq!(*kind, FailureKind::Config);
            assert!(message.contains("privileged"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        out.state,
        Some(json!({"boot": 1, "last_seq": 4})),
        "the cursor is kept"
    );
}

// ---------------------------------------------------------------------------------- syslog

#[tokio::test]
async fn syslog_filters_on_facility_severity_program_and_text() {
    let f = Fakes::new();
    // facility 4 is auth, 3 is daemon; severity 3 is err, 6 is info.
    f.receivers.add(line(
        1,
        10,
        DEVICE,
        4,
        3,
        "sshd",
        "Failed password for admin",
    ));
    f.receivers.add(line(
        2,
        11,
        DEVICE,
        4,
        6,
        "sshd",
        "Accepted password for admin",
    ));
    f.receivers
        .add(line(3, 12, DEVICE, 3, 3, "dhcpd", "no free leases"));
    f.receivers.add(line(
        4,
        13,
        DEVICE,
        4,
        3,
        "SSHD",
        "Failed password for guest",
    ));
    f.receivers.add(line(
        5,
        14,
        OTHER,
        4,
        3,
        "sshd",
        "Failed password for admin",
    ));
    let count = |params: Value| {
        let f = &f;
        async move {
            let out = build("syslog", params)
                .poll(&f.ctx(None, at(60)), None)
                .await;
            value(&out, "matched")
        }
    };
    assert_eq!(count(json!({})).await, 4.0);
    assert_eq!(count(json!({"facilities": ["auth"]})).await, 3.0);
    assert_eq!(
        count(json!({"facilities": ["authpriv", "daemon"]})).await,
        1.0
    );
    assert_eq!(count(json!({"severity_at_least": "err"})).await, 3.0);
    assert_eq!(count(json!({"severity_at_least": "info"})).await, 4.0);
    assert_eq!(
        count(json!({"program": "sshd"})).await,
        3.0,
        "case does not matter"
    );
    assert_eq!(count(json!({"pattern": "Failed password"})).await, 2.0);
    assert_eq!(
        count(json!({"pattern": "password", "exclude_pattern": "guest"})).await,
        2.0
    );
    assert_eq!(
        count(json!({"facilities": ["auth"], "severity_at_least": "err", "program": "sshd", "pattern": "admin"})).await,
        1.0
    );
}

#[tokio::test]
async fn syslog_events_carry_the_sender_s_severity_as_their_level() {
    let f = Fakes::new();
    f.receivers
        .add(line(1, 10, DEVICE, 4, 2, "sshd", "disk failure"));
    f.receivers.add(line(2, 11, DEVICE, 4, 4, "sshd", "slow"));
    f.receivers.add(line(3, 12, DEVICE, 4, 6, "sshd", "hello"));
    let out = build("syslog", json!({}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    let e = events(&out);
    let levels: Vec<_> = e.iter().map(|e| e.level).collect();
    assert_eq!(
        levels,
        [Some(Health::Down), Some(Health::Warning), Some(Health::Up)]
    );
    assert_eq!(e[0].summary, "auth.crit sshd: disk failure");
    assert_eq!(e[0].detail["facility"], json!("auth"));
    assert_eq!(e[0].detail["severity"], json!("crit"));
    assert_eq!(e[0].detail["message"]["message"], json!("disk failure"));
}

#[tokio::test]
async fn a_syslog_sensor_does_not_count_traps_and_the_other_way_round() {
    let f = Fakes::new();
    f.receivers.add(trap(1, 10, DEVICE, LINK_DOWN, &[]));
    f.receivers.add(line(2, 11, DEVICE, 4, 3, "sshd", "x"));
    let s = build("syslog", json!({}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    assert_eq!(value(&s, "matched"), 1.0);
    let t = build("snmp_trap", json!({}))
        .poll(&f.ctx(None, at(60)), None)
        .await;
    assert_eq!(value(&t, "matched"), 1.0);
}

// ---------------------------------------------------------------------------------- parameters

#[test]
fn parameters_are_checked() {
    let r = Registry::new();
    let bad = |kind: &str, params: Value, field: &str| {
        let e = r.validate(kind, &params).expect_err("must be refused");
        assert!(
            e.field.as_deref().is_some_and(|f| f.starts_with(field)),
            "{kind} {params}: {e}"
        );
    };
    assert!(r.validate("snmp_trap", &json!({})).is_ok());
    assert!(r.validate("syslog", &json!({})).is_ok());
    bad("snmp_trap", json!({"window_secs": 5}), "window_secs");
    bad("snmp_trap", json!({"window_secs": 90_000}), "window_secs");
    bad("snmp_trap", json!({"trap_oids": ["linkDown"]}), "trap_oids");
    bad(
        "snmp_trap",
        json!({"varbinds": [{"oid": "x.y"}]}),
        "varbinds",
    );
    bad(
        "snmp_trap",
        json!({"varbinds": [{"oid": "1.3", "pattern": "("}]}),
        "varbinds",
    );
    bad(
        "snmp_trap",
        json!({"extra_sources": ["not an address"]}),
        "extra_sources",
    );
    bad(
        "snmp_trap",
        json!({"state_on_match": "explode"}),
        "state_on_match",
    );
    bad("syslog", json!({"facilities": ["nope"]}), "facilities");
    bad(
        "syslog",
        json!({"severity_at_least": "loud"}),
        "severity_at_least",
    );
    bad("syslog", json!({"pattern": "(unclosed"}), "pattern");
    bad("syslog", json!({"exclude_pattern": ""}), "exclude_pattern");
    bad("syslog", json!({"surprise": 1}), "surprise");
    assert!(
        r.validate(
            "syslog",
            &json!({"facilities": ["local0", "16", "AUTH"], "severity_at_least": "4"})
        )
        .is_ok()
    );
}
