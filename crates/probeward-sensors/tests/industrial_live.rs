//! The MQTT, Modbus and OPC UA sensors against real servers.
//!
//! Set the variables below to run them; without them each test prints one line saying so and
//! returns. The addresses, names and credentials of a test lab never go into the repository.
//! Nothing here changes a server except the MQTT round trip, which publishes one short message
//! to a topic the test is told to use.
//!
//! MQTT: `PROBEWARD_TEST_MQTT_HOST` (address), `PROBEWARD_TEST_MQTT_USER` and
//! `PROBEWARD_TEST_MQTT_PASSWORD` (an account; the broker must refuse anonymous clients for the
//! refusal test to mean something), `PROBEWARD_TEST_MQTT_TOPIC` (a retained topic that holds a
//! plain number) and `PROBEWARD_TEST_MQTT_VALUE` (that number). Optional:
//! `PROBEWARD_TEST_MQTT_ROUNDTRIP_TOPIC` (a topic the account may publish to and subscribe to;
//! turns the round trip test on) and, for TLS on port 8883, `PROBEWARD_TEST_MQTT_NAME` (the name
//! the broker's certificate is for). The check against a trust store runs only when
//! `SSL_CERT_FILE` names the file of the authority that issued the certificate.
//!
//! Modbus TCP: `PROBEWARD_TEST_MODBUS_HOST`, optionally `PROBEWARD_TEST_MODBUS_PORT` (default 502),
//! a device whose unit 1 holds the registers 0 to 9 of the holding table with the values 100 to
//! 109, the registers 0 to 4 of the input table with 1000 to 1004, and an IEEE 754 float 21.5 in
//! input registers 5 and 6, high word first.
//!
//! OPC UA: `PROBEWARD_TEST_OPCUA_HOST`, optionally `PROBEWARD_TEST_OPCUA_PORT` (default 4840), a
//! server that allows anonymous users with security None. Optional: `PROBEWARD_TEST_OPCUA_NODE`, a
//! node holding a number (`ns=3;s=Name`).

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn vars<const N: usize>(test: &str, names: [&str; N]) -> Option<[String; N]> {
    let got = names.map(var);
    if got.iter().any(Option::is_none) {
        println!("{test}: {} not set, live test not run", names.join(", "));
        return None;
    }
    Some(got.map(|v| v.unwrap_or_default()))
}

fn ctx(host: &str, credential: Option<Credential>) -> PollContext {
    PollContext {
        target: PollTarget {
            address: host
                .parse::<IpAddr>()
                .expect("the host variable is an address"),
            hostname: None,
        },
        credential,
        timeout: Duration::from_secs(8),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value, c: &PollContext) -> PollOutput {
    build(kind, params).poll(c, None).await
}

// ------------------------------------------------------------------------------------ MQTT

struct Mqtt {
    host: String,
    login: Credential,
    topic: String,
    value: f64,
}

fn mqtt(test: &str) -> Option<Mqtt> {
    let [host, user, password, topic, value] = vars(
        test,
        [
            "PROBEWARD_TEST_MQTT_HOST",
            "PROBEWARD_TEST_MQTT_USER",
            "PROBEWARD_TEST_MQTT_PASSWORD",
            "PROBEWARD_TEST_MQTT_TOPIC",
            "PROBEWARD_TEST_MQTT_VALUE",
        ],
    )?;
    Some(Mqtt {
        host,
        login: Credential::Login {
            username: user,
            password,
        },
        topic,
        value: value.parse().expect("the value variable is a number"),
    })
}

#[tokio::test]
async fn mqtt_broker_accepts_the_login_and_refuses_anonymous_and_a_wrong_password() {
    let Some(m) = mqtt("mqtt_broker") else {
        return;
    };
    let params = json!({"authenticate": true, "allow_plaintext_login": true});
    let c = ctx(&m.host, Some(m.login.clone()));
    let out = poll("mqtt_broker", params.clone(), &c).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!(value(&out, "connect_ms") > 0.0);
    assert_channels_declared("mqtt_broker", &out);

    // Without a login the broker (which must be set to refuse anonymous clients) says no.
    let out = poll("mqtt_broker", json!({}), &ctx(&m.host, None)).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");

    let Credential::Login { username, .. } = &m.login else {
        panic!("a login");
    };
    let wrong = Credential::Login {
        username: username.clone(),
        password: "not-the-password".into(),
    };
    let out = poll("mqtt_broker", params, &ctx(&m.host, Some(wrong))).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");
    assert!(!text.contains("not-the-password"), "{text}");
}

#[tokio::test]
async fn mqtt_topic_reads_a_retained_number() {
    let Some(m) = mqtt("mqtt_topic") else {
        return;
    };
    let c = ctx(&m.host, Some(m.login.clone()));
    let params = json!({"topic": m.topic, "authenticate": true, "allow_plaintext_login": true});
    let out = poll("mqtt_topic", params.clone(), &c).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!((value(&out, "value") - m.value).abs() < 1e-9);
    assert_eq!(value(&out, "message_received"), 1.0);
    assert_eq!(value(&out, "retained"), 1.0);
    assert_channels_declared("mqtt_topic", &out);

    // A scale applies to the number.
    let mut scaled = params.clone();
    scaled["scale"] = json!(2.0);
    let out = poll("mqtt_topic", scaled, &c).await;
    assert!((value(&out, "value") - 2.0 * m.value).abs() < 1e-9);

    // A filter with a wildcard for the last level finds a message of one of the topics below.
    let (parent, _) = m.topic.rsplit_once('/').expect("a topic with levels");
    let mut wild = params.clone();
    wild["topic"] = json!(format!("{parent}/#"));
    let out = poll("mqtt_topic", wild, &c).await;
    assert_eq!(value(&out, "message_received"), 1.0, "{}", message(&out));

    // Skipping retained messages on a topic nobody publishes to now leaves nothing to read.
    let mut live = params.clone();
    live["skip_retained"] = json!(true);
    live["wait_ms"] = json!(600);
    let out = poll("mqtt_topic", live, &c).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("no message"), "{}", message(&out));
    assert_eq!(value(&out, "message_received"), 0.0);

    // A topic with no publisher and nothing retained.
    let mut quiet = params;
    quiet["topic"] = json!("probeward/test/nothing-is-published-here");
    quiet["wait_ms"] = json!(500);
    let out = poll("mqtt_topic", quiet, &c).await;
    assert_eq!(verdict(&out), Some(Health::Down));
}

#[tokio::test]
async fn mqtt_round_trip_through_the_broker() {
    let Some(m) = mqtt("mqtt_round_trip") else {
        return;
    };
    let Some(topic) = var("PROBEWARD_TEST_MQTT_ROUNDTRIP_TOPIC") else {
        println!("mqtt_round_trip: PROBEWARD_TEST_MQTT_ROUNDTRIP_TOPIC not set, live test not run");
        return;
    };
    let c = ctx(&m.host, Some(m.login));
    let out = poll(
        "mqtt_broker",
        json!({"authenticate": true, "allow_plaintext_login": true, "round_trip": true, "round_trip_topic": topic}),
        &c,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let rt = value(&out, "round_trip_ms");
    assert!(rt > 0.0 && rt < 2000.0, "{rt}");
    assert_channels_declared("mqtt_broker", &out);
}

#[tokio::test]
async fn mqtt_over_tls_checks_the_certificate_and_obeys_a_pin() {
    let Some(m) = mqtt("mqtt_tls") else {
        return;
    };
    let Some(name) = var("PROBEWARD_TEST_MQTT_NAME") else {
        println!("mqtt_tls: PROBEWARD_TEST_MQTT_NAME not set, live test not run");
        return;
    };
    let c = ctx(&m.host, Some(m.login.clone()));
    let tls = |extra: Value| {
        let mut p = json!({"security": "tls", "authenticate": true, "topic": m.topic});
        for (k, v) in extra.as_object().expect("object") {
            p[k] = v.clone();
        }
        p
    };

    // A name the certificate is not for is refused, and the message carries the fingerprint to pin.
    let out = poll(
        "mqtt_topic",
        tls(json!({"server_name": "wrong.example.test"})),
        &c,
    )
    .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol, "{text}");
    let pin = text
        .split("fingerprint ")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .unwrap_or_default()
        .trim_end_matches([',', ';', '.'])
        .to_owned();
    assert_eq!(pin.replace(':', "").len(), 64, "{text}");

    // That pin is enough, whatever the name and the trust store.
    let out = poll(
        "mqtt_topic",
        tls(json!({"server_name": "wrong.example.test", "tls_fingerprint": pin})),
        &c,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!((value(&out, "value") - m.value).abs() < 1e-9);
    assert!(value(&out, "cert_days_remaining") > 0.0);
    assert_channels_declared("mqtt_topic", &out);

    // Another certificate's pin is refused.
    let out = poll(
        "mqtt_topic",
        tls(json!({"tls_fingerprint": "ab".repeat(32)})),
        &c,
    )
    .await;
    let (_, text) = failure(&out);
    assert!(text.contains("update tls_fingerprint"), "{text}");

    // With the authority in SSL_CERT_FILE, the right name verifies without a pin.
    if var("SSL_CERT_FILE").is_some() {
        let out = poll("mqtt_topic", tls(json!({"server_name": name})), &c).await;
        assert_eq!(verdict(&out), None, "{}", message(&out));
    } else {
        println!("mqtt_tls: SSL_CERT_FILE not set, the trust store check not run");
    }
}

// ---------------------------------------------------------------------------------- Modbus

fn modbus(test: &str) -> Option<(String, u16)> {
    let [host] = vars(test, ["PROBEWARD_TEST_MODBUS_HOST"])?;
    let port = var("PROBEWARD_TEST_MODBUS_PORT")
        .map(|p| p.parse().expect("the port variable is a number"))
        .unwrap_or(502);
    Some((host, port))
}

#[tokio::test]
async fn modbus_reads_registers_floats_and_reports_exceptions() {
    let Some((host, port)) = modbus("modbus") else {
        return;
    };
    let c = ctx(&host, None);
    let params = json!({"port": port, "unit_id": 1, "reads": [
        {"key": "h0", "table": "holding", "address": 0},
        {"key": "h9", "table": "holding", "address": 9, "scale": 0.5, "offset": 1.0},
        {"key": "i0", "table": "input", "address": 0, "data_type": "i16"},
        {"key": "pair", "table": "input", "address": 0, "data_type": "u32"},
        {"key": "temp", "table": "input", "address": 5, "data_type": "f32"},
        {"key": "swapped", "table": "input", "address": 5, "data_type": "f32", "word_order": "little"},
    ]});
    let out = poll("modbus", params, &c).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "h0"), 100.0);
    assert_eq!(value(&out, "h9"), 109.0 * 0.5 + 1.0);
    assert_eq!(value(&out, "i0"), 1000.0);
    assert_eq!(value(&out, "pair"), f64::from((1000u32 << 16) | 1001));
    assert_eq!(value(&out, "temp"), 21.5);
    assert_ne!(value(&out, "swapped"), 21.5);
    assert!(value(&out, "response_ms") >= 0.0);

    // Registers the device does not have: an exception, a Down poll, the others still read.
    let out = poll(
        "modbus",
        json!({"port": port, "reads": [
            {"key": "good", "address": 1},
            {"key": "missing", "table": "input", "address": 9000},
        ]}),
        &c,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "good"), 101.0);
    assert!(is_unknown(&out, "missing"));
    assert!(message(&out).contains("exception 2"), "{}", message(&out));

    // Nothing listens on a port the device does not use.
    let out = poll(
        "modbus",
        json!({"port": 1, "reads": [{"key": "a", "address": 0}]}),
        &c,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

// ---------------------------------------------------------------------------------- OPC UA

fn opcua(test: &str) -> Option<(String, u16)> {
    let [host] = vars(test, ["PROBEWARD_TEST_OPCUA_HOST"])?;
    let port = var("PROBEWARD_TEST_OPCUA_PORT")
        .map(|p| p.parse().expect("the port variable is a number"))
        .unwrap_or(4840);
    Some((host, port))
}

#[tokio::test]
async fn opcua_reads_the_server_state_and_nodes() {
    let Some((host, port)) = opcua("opcua") else {
        return;
    };
    let c = ctx(&host, None);
    // ServiceLevel, a byte that every server has.
    let mut nodes = vec![json!({"key": "service_level", "node_id": "i=2267"})];
    let extra = var("PROBEWARD_TEST_OPCUA_NODE");
    if let Some(n) = &extra {
        nodes.push(json!({"key": "plant", "node_id": n, "scale": 2.0}));
    }
    let out = poll("opcua", json!({"port": port, "nodes": nodes}), &c).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "server_state"), 0.0);
    assert!(value(&out, "service_level") >= 0.0);
    if extra.is_some() {
        let _ = value(&out, "plant");
    }
    assert!(value(&out, "session_ms") > 0.0);

    // A node the server does not have is Down with its status code, the state still reported.
    let out = poll(
        "opcua",
        json!({"port": port, "nodes": [{"key": "nope", "node_id": "i=4000000"}]}),
        &c,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "nope"));
    assert_eq!(value(&out, "server_state"), 0.0);
    assert!(
        message(&out).contains("BadNodeIdUnknown"),
        "{}",
        message(&out)
    );

    // Text read as a number needs a map: the server's product name is text.
    let out = poll(
        "opcua",
        json!({"port": port, "nodes": [{"key": "name", "node_id": "i=2261"}]}),
        &c,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("value_map"), "{}", message(&out));

    // Nothing listens on a port the server does not use.
    let out = poll("opcua", json!({"port": 1, "nodes": []}), &c).await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}
