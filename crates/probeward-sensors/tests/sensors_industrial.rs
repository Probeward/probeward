//! The Modbus, MQTT and OPC UA sensors against scripted protocol clients. The protocols themselves
//! are tested in `industrial_proto.rs`, and against real servers in `industrial_live.rs`.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::Registry;
use probeward_sensors::proto::modbus::{ModbusBlock, ModbusException, ModbusReply, ModbusTable};
use probeward_sensors::proto::mqtt::{MqttAction, MqttMessage, MqttReply};
use probeward_sensors::proto::opcua::{OpcReading, OpcUaReply, OpcValue};
use probeward_sensors::testing::{FakeModbus, FakeMqtt, FakeOpcUa, Fakes};
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn login() -> Credential {
    Credential::Login {
        username: "monitor".into(),
        password: "never-shown-anywhere".into(),
    }
}

// -------------------------------------------------------------------------------- Modbus

fn modbus_with(blocks: Vec<Result<ModbusBlock, ModbusException>>) -> Fakes {
    let mut f = Fakes::new();
    f.modbus = Arc::new(FakeModbus::new(Ok(ModbusReply {
        connect: ms(3),
        response: ms(9),
        blocks,
    })));
    f
}

#[tokio::test]
async fn modbus_decodes_scales_and_names_each_value() {
    let f = modbus_with(vec![
        Ok(ModbusBlock::Words(vec![215])),
        Ok(ModbusBlock::Words(vec![0xFFFF])),
        // 21.5 with the low word first.
        Ok(ModbusBlock::Words(vec![0x0000, 0x41AC])),
        Ok(ModbusBlock::Words(vec![0x0001, 0x0002])),
        Ok(ModbusBlock::Bits(vec![true])),
    ]);
    let sensor = build(
        "modbus",
        json!({"port": 5020, "unit_id": 7, "reads": [
            {"key": "temperature", "address": 10, "scale": 0.1, "unit": "degC", "name": "Temperature"},
            {"key": "delta", "table": "input", "address": 11, "data_type": "i16", "offset": 1.0},
            {"key": "flow", "table": "input", "address": 20, "data_type": "f32", "word_order": "little"},
            {"key": "energy", "address": 30, "data_type": "u32"},
            {"key": "running", "table": "coil", "address": 1},
        ]}),
    );
    let out = sensor.poll(&f.ctx(None, t0()), None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!((value(&out, "temperature") - 21.5).abs() < 1e-9);
    assert_eq!(value(&out, "delta"), 0.0);
    assert_eq!(value(&out, "flow"), 21.5);
    assert_eq!(value(&out, "energy"), 65538.0);
    assert_eq!(value(&out, "running"), 1.0);
    assert_eq!(value(&out, "connect_ms"), 3.0);
    assert_eq!(value(&out, "response_ms"), 9.0);
    assert_channels_declared_except(
        "modbus",
        &out,
        &["temperature", "delta", "flow", "energy", "running"],
    );

    // What was asked for: one request per value, the right tables and sizes, never a write.
    let req = &f.modbus.requests()[0];
    assert_eq!(req.addr.to_string(), "192.0.2.10:5020");
    assert_eq!(req.unit, 7);
    let asked: Vec<_> = req
        .reads
        .iter()
        .map(|r| (r.table, r.address, r.count))
        .collect();
    assert_eq!(
        asked,
        [
            (ModbusTable::Holding, 10, 1),
            (ModbusTable::Input, 11, 1),
            (ModbusTable::Input, 20, 2),
            (ModbusTable::Holding, 30, 2),
            (ModbusTable::Coil, 1, 1),
        ]
    );
}

/// The channels a sensor declares in its parameters are not in its template; check the rest.
fn assert_channels_declared_except(kind: &str, out: &probeward_sensors::PollOutput, own: &[&str]) {
    let templates = probeward_sensors::templates::Templates::load_embedded().expect("templates");
    for key in channels(out).keys() {
        assert!(
            own.contains(&key.as_str()) || templates.channel(kind, key).is_some(),
            "{kind} reports channel {key} that nothing declares"
        );
    }
}

#[tokio::test]
async fn modbus_exception_makes_the_poll_down_but_keeps_the_other_values() {
    let f = modbus_with(vec![
        Ok(ModbusBlock::Words(vec![5])),
        Err(ModbusException(2)),
    ]);
    let out = build(
        "modbus",
        json!({"reads": [{"key": "a", "address": 0}, {"key": "b", "address": 9000}]}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "a"), 5.0);
    assert!(is_unknown(&out, "b"));
    assert!(
        message(&out).contains("b: exception 2"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn modbus_connection_failures_are_collection_failures() {
    for (e, kind) in [
        (ProtoError::unreachable("refused"), FailureKind::Unreachable),
        (ProtoError::timeout("silent"), FailureKind::Timeout),
        (ProtoError::protocol("not Modbus"), FailureKind::Protocol),
    ] {
        let mut f = Fakes::new();
        f.modbus = Arc::new(FakeModbus::new(Err(e)));
        let out = build("modbus", json!({"reads": [{"key": "a", "address": 0}]}))
            .poll(&f.ctx(None, t0()), None)
            .await;
        assert_eq!(failure(&out).0, kind);
    }
}

#[test]
fn modbus_parameters_are_checked() {
    let r = Registry::new();
    let one = json!({"key": "a", "address": 0});
    for (params, field) in [
        (json!({}), "reads"),
        (json!({"reads": []}), "reads"),
        (json!({"port": 0, "reads": [one.clone()]}), "port"),
        (json!({"reads": [one.clone(), one.clone()]}), "reads"),
        (
            json!({"reads": [{"key": "response_ms", "address": 0}]}),
            "reads",
        ),
        (
            json!({"reads": [{"key": "Bad Key", "address": 0}]}),
            "reads",
        ),
        (
            json!({"reads": [{"key": "a", "address": 0, "scale": 0}]}),
            "reads",
        ),
        (
            json!({"reads": [{"key": "a", "address": 65535, "data_type": "f32"}]}),
            "reads",
        ),
        (
            json!({"reads": [{"key": "a", "address": 0, "table": "write"}]}),
            "reads[0].table",
        ),
        (
            json!({"reads": [{"key": "a", "address": 0, "data_type": "f64"}]}),
            "reads[0].data_type",
        ),
        (json!({"unit_id": 300, "reads": [one.clone()]}), "unit_id"),
    ] {
        let e = r.validate("modbus", &params).unwrap_err();
        assert_eq!(e.field.as_deref(), Some(field), "{params}: {e}");
    }
    assert!(r.validate("modbus", &json!({"reads": [one]})).is_ok());
    assert_eq!(
        r.declared_channels(
            "modbus",
            &json!({"reads": [{"key": "temp", "address": 0, "name": "Temperature", "unit": "degC"}]})
        )[0]
        .unit,
        "°C"
    );
}

// ------------------------------------------------------------------------------------ MQTT

fn mqtt_reply(message: Option<(&str, &[u8], bool)>) -> MqttReply {
    MqttReply {
        connect: ms(4),
        session: ms(6),
        subscribe: Some(ms(2)),
        message: message.map(|(topic, payload, retained)| {
            (
                MqttMessage {
                    topic: topic.into(),
                    payload: payload.to_vec(),
                    retained,
                },
                ms(35),
            )
        }),
        peer_chain: Vec::new(),
        protocol: None,
    }
}

fn mqtt_with(r: Result<MqttReply, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.mqtt = Arc::new(FakeMqtt::new(r));
    f
}

#[tokio::test]
async fn mqtt_topic_reads_a_plain_number() {
    let f = mqtt_with(Ok(mqtt_reply(Some(("plant/temp", b" 21.5\n", false)))));
    let out = build("mqtt_topic", json!({"topic": "plant/temp", "scale": 2.0, "value_name": "Temperature", "value_unit": "degC"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "value"), 43.0);
    assert_eq!(value(&out, "message_received"), 1.0);
    assert_eq!(value(&out, "message_wait_ms"), 35.0);
    assert_eq!(value(&out, "retained"), 0.0);
    assert_eq!(value(&out, "connect_ms"), 10.0);
    assert!(is_unknown(&out, "age_s"));
    assert_channels_declared("mqtt_topic", &out);
    let req = &f.mqtt.requests()[0];
    assert_eq!(req.addr.to_string(), "192.0.2.10:1883");
    assert!(req.tls.is_none() && req.login.is_none());
    assert_eq!(
        req.action,
        MqttAction::Subscribe {
            filter: "plant/temp".into(),
            skip_retained: false
        }
    );
}

#[tokio::test]
async fn mqtt_topic_reads_json_paths_and_the_age_of_the_message() {
    // t0() is Unix time 1_800_000_000.
    let payload = br#"{"sensor": {"temp": 19.25, "readings": [3, 4]}, "ts": 1799999940, "at": "2027-01-15T07:59:30Z", "ms": 1799999900000}"#;
    for (path, want) in [("/ts", 60.0), ("ms", 100.0)] {
        let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", payload, false)))));
        let out = build(
            "mqtt_topic",
            json!({"topic": "plant/x", "value_path": "sensor.temp", "age_path": path}),
        )
        .poll(&f.ctx(None, t0()), None)
        .await;
        assert_eq!(verdict(&out), None, "{}", message(&out));
        assert_eq!(value(&out, "value"), 19.25);
        assert_eq!(value(&out, "age_s"), want);
    }
    let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", payload, false)))));
    let out = build(
        "mqtt_topic",
        json!({"topic": "plant/x", "value_path": "/sensor/readings/1"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(value(&out, "value"), 4.0);

    // A time as text in RFC 3339, and the payload that is the time.
    let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", payload, false)))));
    let out = build("mqtt_topic", json!({"topic": "plant/x", "age_path": "at"}))
        .poll(&f.ctx(None, at(0)), None)
        .await;
    assert!(value(&out, "age_s") > 0.0, "{}", message(&out));
    let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", b"1799999990", false)))));
    let out = build(
        "mqtt_topic",
        json!({"topic": "plant/x", "age_from_payload": true}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(value(&out, "age_s"), 10.0);
}

#[tokio::test]
async fn mqtt_topic_with_no_message_or_a_missing_value_is_down() {
    let f = mqtt_with(Ok(mqtt_reply(None)));
    let out = build("mqtt_topic", json!({"topic": "plant/x", "wait_ms": 700}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "message_received"), 0.0);
    assert!(is_unknown(&out, "value") && is_unknown(&out, "age_s"));
    assert!(message(&out).contains("within 700 ms"), "{}", message(&out));
    assert_eq!(f.mqtt.requests()[0].wait, ms(700));

    for (params, payload, words) in [
        (json!({"value_path": "temp"}), &b"not json"[..], "not JSON"),
        (
            json!({"value_path": "temp"}),
            &br#"{"other": 1}"#[..],
            "temp is not in the payload",
        ),
        (
            json!({"value_path": "temp"}),
            &br#"{"temp": "hot"}"#[..],
            "temp is not a number",
        ),
        (
            json!({"age_path": "ts"}),
            &br#"{"ts": "yesterday"}"#[..],
            "ts is not a time",
        ),
    ] {
        let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", payload, false)))));
        let mut p = params;
        p["topic"] = json!("plant/x");
        let out = build("mqtt_topic", p).poll(&f.ctx(None, t0()), None).await;
        assert_eq!(verdict(&out), Some(Health::Down), "{words}");
        assert!(message(&out).contains(words), "{words}: {}", message(&out));
    }

    // Without a path a payload that is not a number just leaves the value unknown: a presence check.
    let f = mqtt_with(Ok(mqtt_reply(Some(("plant/x", b"running", false)))));
    let out = build("mqtt_topic", json!({"topic": "plant/x"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert!(is_unknown(&out, "value"));
    assert_eq!(value(&out, "message_received"), 1.0);
}

#[tokio::test]
async fn mqtt_login_comes_from_the_credential_and_never_into_messages() {
    let f = mqtt_with(Ok(mqtt_reply(Some(("a", b"1", false)))));
    let sensor = build(
        "mqtt_topic",
        json!({"topic": "a", "authenticate": true, "allow_plaintext_login": true}),
    );
    let out = sensor.poll(&f.ctx(Some(login()), t0()), None).await;
    assert_eq!(verdict(&out), None);
    let req = &f.mqtt.requests()[0];
    assert_eq!(
        req.login.as_ref().map(|l| l.username.as_str()),
        Some("monitor")
    );
    assert!(!format!("{req:?}").contains("never-shown-anywhere"));
    assert!(!message(&out).contains("never-shown-anywhere"));

    // Set to sign in with no login assigned, and with the wrong kind of credential.
    let out = sensor.poll(&f.ctx(None, t0()), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("login credential"), "{text}");
    let out = sensor
        .poll(
            &f.ctx(Some(Credential::Secret { value: "x".into() }), t0()),
            None,
        )
        .await;
    assert_eq!(failure(&out).0, FailureKind::Config);

    // A credential that is assigned but not asked for is not sent.
    let out = build("mqtt_topic", json!({"topic": "a"}))
        .poll(&f.ctx(Some(login()), t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert!(f.mqtt.requests().last().is_some_and(|r| r.login.is_none()));

    // The broker's refusal is an authentication failure, whatever the sensor.
    let f = mqtt_with(Err(ProtoError::auth("refused")));
    let out = sensor.poll(&f.ctx(Some(login()), t0()), None).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);
}

#[tokio::test]
async fn mqtt_broker_connects_and_times_the_round_trip() {
    let f = mqtt_with(Ok(mqtt_reply(None)));
    let out = build("mqtt_broker", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "connect_ms"), 10.0);
    assert!(!channels(&out).contains_key("round_trip_ms"));
    assert_eq!(f.mqtt.requests()[0].action, MqttAction::Connect);
    assert_channels_declared("mqtt_broker", &out);

    let f = mqtt_with(Ok(mqtt_reply(Some(("probeward/roundtrip", b"x", false)))));
    let out = build("mqtt_broker", json!({"round_trip": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "round_trip_ms"), 35.0);
    assert_channels_declared("mqtt_broker", &out);
    let MqttAction::RoundTrip { topic, payload } = &f.mqtt.requests()[0].action else {
        panic!("a round trip");
    };
    assert_eq!(topic, "probeward/roundtrip");
    assert!(payload.starts_with(b"probeward "));
    // Each poll sends something different, so an old message cannot pass for the answer.
    build("mqtt_broker", json!({"round_trip": true}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let seen = f.mqtt.requests();
    assert_ne!(seen[0].action, seen[1].action);

    let f = mqtt_with(Ok(mqtt_reply(None)));
    let out = build(
        "mqtt_broker",
        json!({"round_trip": true, "round_trip_topic": "t/rt", "wait_ms": 500}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "round_trip_ms"));
    assert!(message(&out).contains("\"t/rt\""), "{}", message(&out));
}

fn leaf(from: (i32, u8, u8), to: (i32, u8, u8)) -> Vec<u8> {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["mqtt.example.test".to_owned()]).expect("params");
    p.not_before = date_time_ymd(from.0, from.1, from.2);
    p.not_after = date_time_ymd(to.0, to.1, to.2);
    p.self_signed(&key).expect("cert").der().to_vec()
}

#[tokio::test]
async fn mqtt_over_tls_reports_the_certificate_and_an_expired_one_is_down() {
    // t0() is 2027-01-15.
    let mut r = mqtt_reply(Some(("a", b"1", false)));
    r.peer_chain = vec![leaf((2026, 1, 1), (2027, 3, 1))];
    r.protocol = Some("TLSv1_3".into());
    let f = mqtt_with(Ok(r));
    let out = build(
        "mqtt_topic",
        json!({"topic": "a", "security": "tls", "server_name": "mqtt.example.test"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert!((value(&out, "cert_days_remaining") - 45.0).abs() < 1.5);
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("TLS 1.3"), "{}", message(&out));
    assert_channels_declared("mqtt_topic", &out);
    let req = &f.mqtt.requests()[0];
    assert_eq!(req.addr.port(), 8883);
    let tls = req.tls.as_ref().expect("a TLS policy");
    assert!(tls.verify);
    assert_eq!(tls.server_name.as_deref(), Some("mqtt.example.test"));

    let mut r = mqtt_reply(None);
    r.peer_chain = vec![leaf((2020, 1, 1), (2021, 1, 1))];
    let out = build("mqtt_broker", json!({"security": "tls"}))
        .poll(&mqtt_with(Ok(r)).ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("expired"), "{}", message(&out));

    // The pin and the name reach the client.
    let f = mqtt_with(Ok(mqtt_reply(None)));
    let pin = "ab".repeat(32);
    build(
        "mqtt_broker",
        json!({"security": "tls", "tls_fingerprint": pin, "verify_tls": false}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    let tls = f.mqtt.requests()[0].tls.clone().expect("TLS");
    assert_eq!(tls.pin.as_deref(), Some(pin.as_str()));
    assert!(!tls.verify);
}

#[test]
fn mqtt_parameters_are_checked() {
    let r = Registry::new();
    for (kind, params, field) in [
        ("mqtt_topic", json!({}), "topic"),
        ("mqtt_topic", json!({"topic": ""}), "topic"),
        ("mqtt_topic", json!({"topic": "a/#/b"}), "topic"),
        ("mqtt_topic", json!({"topic": "a+"}), "topic"),
        ("mqtt_topic", json!({"topic": "a", "port": 0}), "port"),
        ("mqtt_topic", json!({"topic": "a", "wait_ms": 5}), "wait_ms"),
        ("mqtt_topic", json!({"topic": "a", "scale": 0}), "scale"),
        (
            "mqtt_topic",
            json!({"topic": "a", "value_path": ""}),
            "value_path",
        ),
        (
            "mqtt_topic",
            json!({"topic": "a", "age_path": "a..b"}),
            "age_path",
        ),
        (
            "mqtt_topic",
            json!({"topic": "a", "age_path": "ts", "age_from_payload": true}),
            "age_from_payload",
        ),
        (
            "mqtt_topic",
            json!({"topic": "a", "security": "starttls"}),
            "security",
        ),
        // The password would cross the network in the clear.
        (
            "mqtt_topic",
            json!({"topic": "a", "authenticate": true}),
            "authenticate",
        ),
        ("mqtt_broker", json!({"authenticate": true}), "authenticate"),
        // Nothing to pin without TLS.
        (
            "mqtt_broker",
            json!({"tls_fingerprint": "ab".repeat(32)}),
            "tls_fingerprint",
        ),
        (
            "mqtt_broker",
            json!({"round_trip_topic": "a/+"}),
            "round_trip_topic",
        ),
        ("mqtt_broker", json!({"wait_ms": 90000}), "wait_ms"),
    ] {
        let e = r.validate(kind, &params).unwrap_err();
        assert_eq!(e.field.as_deref(), Some(field), "{kind} {params}: {e}");
    }
    assert!(
        r.validate(
            "mqtt_topic",
            &json!({"topic": "plant/+/temp", "authenticate": true, "security": "tls"})
        )
        .is_ok()
    );
    assert!(r.validate("mqtt_broker", &json!({})).is_ok());
    assert_eq!(
        r.declared_channels(
            "mqtt_topic",
            &json!({"topic": "a", "value_name": "Temp", "value_unit": "degC"})
        )[0]
        .name,
        "Temp"
    );
}

// ----------------------------------------------------------------------------------- OPC UA

fn reading(value: Option<OpcValue>, status: u32) -> OpcReading {
    OpcReading { status, value }
}

fn opcua_with(r: Result<OpcUaReply, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.opcua = Arc::new(FakeOpcUa::new(r));
    f
}

fn opcua_reply(readings: Vec<OpcReading>) -> OpcUaReply {
    OpcUaReply {
        connect: ms(2),
        session: ms(20),
        read: ms(5),
        readings,
    }
}

#[tokio::test]
async fn opcua_reports_the_state_and_each_node() {
    let f = opcua_with(Ok(opcua_reply(vec![
        reading(Some(OpcValue::Int(0)), 0),
        reading(Some(OpcValue::Float(18.5)), 0),
        reading(Some(OpcValue::Bool(true)), 0),
        reading(Some(OpcValue::Text("Idle".into())), 0),
        reading(Some(OpcValue::UInt(40)), 0),
    ])));
    let out = build(
        "opcua",
        json!({"port": 50000, "server_name": "plc.example.org", "nodes": [
            {"key": "temp", "node_id": "ns=2;s=Boiler.Temp", "scale": 2.0, "offset": 1.0, "unit": "degC"},
            {"key": "on", "node_id": "ns=2;i=7"},
            {"key": "mode", "node_id": "ns=2;s=Mode", "value_map": [{"from": "Idle", "to": 0}, {"from": "Run", "to": 1}]},
            {"key": "level", "node_id": "i=2267"},
        ]}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "server_state"), 0.0);
    assert_eq!(value(&out, "temp"), 38.0);
    assert_eq!(value(&out, "on"), 1.0);
    assert_eq!(value(&out, "mode"), 0.0);
    assert_eq!(value(&out, "level"), 40.0);
    assert_eq!(value(&out, "session_ms"), 20.0);
    assert!(
        message(&out).contains("server running"),
        "{}",
        message(&out)
    );
    let req = &f.opcua.requests()[0];
    assert_eq!(req.endpoint_url, "opc.tcp://plc.example.org:50000");
    // The state of the server first, then the nodes in order.
    assert_eq!(req.nodes[0].text(), "i=2259");
    assert_eq!(req.nodes[1].text(), "ns=2;s=Boiler.Temp");
    assert_eq!(req.nodes.len(), 5);
}

#[tokio::test]
async fn opcua_bad_quality_and_odd_values_make_the_poll_down() {
    let f = opcua_with(Ok(opcua_reply(vec![
        reading(Some(OpcValue::Int(1)), 0),
        reading(None, 0x8034_0000),
        reading(Some(OpcValue::Text("Idle".into())), 0),
        reading(Some(OpcValue::Array("integer")), 0),
        reading(Some(OpcValue::Float(1.0)), 0x4000_0000),
    ])));
    let out = build(
        "opcua",
        json!({"nodes": [
            {"key": "gone", "node_id": "ns=2;s=A"},
            {"key": "text", "node_id": "ns=2;s=B"},
            {"key": "many", "node_id": "ns=2;s=C"},
            {"key": "doubtful", "node_id": "ns=2;s=D"},
        ]}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    // A server that is not running is on the channel, to be judged by its value map.
    assert_eq!(value(&out, "server_state"), 1.0);
    assert!(
        message(&out).contains("gone: BadNodeIdUnknown"),
        "{}",
        message(&out)
    );
    assert!(message(&out).contains("value_map"), "{}", message(&out));
    assert!(message(&out).contains("not a number"), "{}", message(&out));
    assert!(is_unknown(&out, "gone") && is_unknown(&out, "text") && is_unknown(&out, "many"));
    // An uncertain value is still a value.
    assert_eq!(value(&out, "doubtful"), 1.0);

    // Only an uncertain value is a warning.
    let f = opcua_with(Ok(opcua_reply(vec![
        reading(Some(OpcValue::Int(0)), 0),
        reading(Some(OpcValue::Float(1.0)), 0x4000_0000),
    ])));
    let out = build(
        "opcua",
        json!({"nodes": [{"key": "d", "node_id": "ns=2;s=D"}]}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(verdict(&out), Some(Health::Warning));
}

#[tokio::test]
async fn opcua_failures_and_default_endpoint() {
    for (e, kind) in [
        (ProtoError::unreachable("refused"), FailureKind::Unreachable),
        (
            ProtoError::auth("no anonymous access"),
            FailureKind::AuthFailed,
        ),
        (ProtoError::protocol("not OPC UA"), FailureKind::Protocol),
    ] {
        let out = build("opcua", json!({}))
            .poll(&opcua_with(Err(e)).ctx(None, t0()), None)
            .await;
        assert_eq!(failure(&out).0, kind);
    }
    let f = opcua_with(Ok(opcua_reply(vec![reading(Some(OpcValue::Int(0)), 0)])));
    let out = build("opcua", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(
        f.opcua.requests()[0].endpoint_url,
        "opc.tcp://192.0.2.10:4840"
    );
    assert_channels_declared("opcua", &out);
}

#[test]
fn opcua_parameters_are_checked() {
    let r = Registry::new();
    let node = json!({"key": "a", "node_id": "ns=2;s=A"});
    for (params, field) in [
        (json!({"port": 0}), "port"),
        (json!({"server_name": "opc.tcp://x:1"}), "server_name"),
        (json!({"nodes": [node.clone(), node.clone()]}), "nodes"),
        (
            json!({"nodes": [{"key": "server_state", "node_id": "i=1"}]}),
            "nodes",
        ),
        (json!({"nodes": [{"key": "a", "node_id": "2259"}]}), "nodes"),
        (
            json!({"nodes": [{"key": "a", "node_id": "ns=2;b=AAAA"}]}),
            "nodes",
        ),
        (
            json!({"nodes": [{"key": "a", "node_id": "i=1", "scale": 0}]}),
            "nodes",
        ),
        (
            json!({"nodes": [{"key": "a", "node_id": "i=1", "value_map": [{"from": [1], "to": 1}]}]}),
            "nodes",
        ),
    ] {
        let e = r.validate("opcua", &params).unwrap_err();
        assert!(
            e.field
                .as_deref()
                .is_some_and(|f| f == field || f.starts_with(field)),
            "{params}: {e:?}"
        );
    }
    // No nodes at all is a check of the server's state.
    assert!(r.validate("opcua", &json!({})).is_ok());
    assert!(r.validate("opcua", &json!({"nodes": [node]})).is_ok());
}
