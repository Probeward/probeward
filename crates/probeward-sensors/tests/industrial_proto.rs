//! The system clients of Modbus TCP, MQTT and OPC UA against servers started by the test on the
//! loopback: the parts that need a socket but no lab. What real servers answer is in
//! `industrial_live.rs`.

mod common;

use common::servers::self_signed_for;
use probeward_model::FailureKind;
use probeward_sensors::proto::login::Login;
use probeward_sensors::proto::modbus::{
    ModbusBlock, ModbusClient, ModbusException, ModbusRead, ModbusRequest, ModbusTable,
    SystemModbus,
};
use probeward_sensors::proto::mqtt::{MqttAction, MqttClient, MqttRequest, SystemMqtt};
use probeward_sensors::proto::opcua::{NodeId, OpcUaClient, OpcUaRequest, OpcValue, SystemOpcUa};
use probeward_sensors::proto::pin::fingerprint_of;
use probeward_sensors::proto::tls::TlsPolicy;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------------- Modbus

/// What the Modbus server does with each request.
#[derive(Clone, Copy)]
enum Mode {
    Normal,
    /// Answers every read with exception 2.
    Exception,
    /// Answers with a protocol id that is not 0.
    NotModbus,
    /// Reads the request and closes the connection.
    Hangs,
    /// Reads and never answers.
    Silent,
}

/// A device with holding registers 100 + address, input registers 1000 + address, and coils that
/// are set where the address is even.
async fn modbus_server(mode: Mode) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        loop {
            let mut req = [0u8; 12];
            if s.read_exact(&mut req).await.is_err() {
                return;
            }
            let (function, start, count) = (
                req[7],
                u16::from_be_bytes([req[8], req[9]]),
                u16::from_be_bytes([req[10], req[11]]),
            );
            let mut pdu = Vec::new();
            match mode {
                Mode::Hangs => return,
                Mode::Silent => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                Mode::Exception => pdu.extend_from_slice(&[function | 0x80, 2]),
                _ => match function {
                    3 | 4 => {
                        let base = if function == 3 { 100 } else { 1000 };
                        pdu.push(function);
                        pdu.push((count * 2) as u8);
                        for a in start..start + count {
                            pdu.extend_from_slice(&(base + a).to_be_bytes());
                        }
                    }
                    1 | 2 => {
                        pdu.push(function);
                        pdu.push(count.div_ceil(8) as u8);
                        let mut bytes = vec![0u8; usize::from(count.div_ceil(8))];
                        for i in 0..count {
                            if (start + i) % 2 == 0 {
                                bytes[usize::from(i / 8)] |= 1 << (i % 8);
                            }
                        }
                        pdu.extend_from_slice(&bytes);
                    }
                    _ => pdu.extend_from_slice(&[function | 0x80, 1]),
                },
            }
            let mut out = Vec::new();
            out.extend_from_slice(&req[0..2]);
            let protocol: u16 = if matches!(mode, Mode::NotModbus) {
                7
            } else {
                0
            };
            out.extend_from_slice(&protocol.to_be_bytes());
            out.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
            out.push(req[6]);
            out.extend_from_slice(&pdu);
            if s.write_all(&out).await.is_err() {
                return;
            }
        }
    });
    (addr, task)
}

fn modbus_request(addr: SocketAddr, reads: Vec<ModbusRead>) -> ModbusRequest {
    ModbusRequest {
        addr,
        unit: 1,
        reads,
        timeout: Duration::from_secs(2),
    }
}

fn read(table: ModbusTable, address: u16, count: u16) -> ModbusRead {
    ModbusRead {
        table,
        address,
        count,
    }
}

#[tokio::test]
async fn modbus_reads_all_four_tables_on_one_connection() {
    let (addr, _task) = modbus_server(Mode::Normal).await;
    let r = SystemModbus
        .read(&modbus_request(
            addr,
            vec![
                read(ModbusTable::Holding, 2, 3),
                read(ModbusTable::Input, 0, 1),
                read(ModbusTable::Coil, 0, 9),
                read(ModbusTable::DiscreteInput, 1, 2),
            ],
        ))
        .await
        .expect("read");
    assert_eq!(r.blocks.len(), 4);
    assert_eq!(r.blocks[0], Ok(ModbusBlock::Words(vec![102, 103, 104])));
    assert_eq!(r.blocks[1], Ok(ModbusBlock::Words(vec![1000])));
    let Ok(ModbusBlock::Bits(coils)) = &r.blocks[2] else {
        panic!("bits");
    };
    assert_eq!(coils.len(), 9);
    assert!(coils[0] && !coils[1] && coils[2] && coils[8]);
    assert_eq!(r.blocks[3], Ok(ModbusBlock::Bits(vec![false, true])));
    assert!(r.response >= Duration::ZERO && r.connect < Duration::from_secs(2));
}

#[tokio::test]
async fn modbus_exceptions_come_back_per_read_and_garbage_fails_the_poll() {
    let (addr, _task) = modbus_server(Mode::Exception).await;
    let r = SystemModbus
        .read(&modbus_request(
            addr,
            vec![
                read(ModbusTable::Holding, 0, 1),
                read(ModbusTable::Input, 5, 1),
            ],
        ))
        .await
        .expect("read");
    assert_eq!(
        r.blocks,
        vec![Err(ModbusException(2)), Err(ModbusException(2))]
    );

    let (addr, _task) = modbus_server(Mode::NotModbus).await;
    let e = SystemModbus
        .read(&modbus_request(
            addr,
            vec![read(ModbusTable::Holding, 0, 1)],
        ))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(e.message.contains("not Modbus"), "{e}");

    let (addr, _task) = modbus_server(Mode::Hangs).await;
    let e = SystemModbus
        .read(&modbus_request(
            addr,
            vec![read(ModbusTable::Holding, 0, 1)],
        ))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(e.message.contains("closed the connection"), "{e}");

    let (addr, _task) = modbus_server(Mode::Silent).await;
    let mut req = modbus_request(addr, vec![read(ModbusTable::Holding, 0, 1)]);
    req.timeout = Duration::from_millis(300);
    let e = SystemModbus.read(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Timeout);

    // A port nobody listens on.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed = listener.local_addr().expect("addr");
    drop(listener);
    let e = SystemModbus
        .read(&modbus_request(
            closed,
            vec![read(ModbusTable::Holding, 0, 1)],
        ))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Unreachable);
}

// ------------------------------------------------------------------------------------ MQTT

#[derive(Clone)]
struct Broker {
    /// The return code of CONNACK.
    connack: u8,
    /// A message the broker holds and sends on subscribing: topic and payload.
    retained: Option<(String, Vec<u8>)>,
    /// Hand every published message back to the connection.
    echo: bool,
}

type Seen = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

async fn read_packet<S: AsyncRead + Unpin>(s: &mut S) -> Option<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    s.read_exact(&mut first).await.ok()?;
    let mut len = 0usize;
    for shift in 0..4 {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.ok()?;
        len |= usize::from(b[0] & 0x7f) << (7 * shift);
        if b[0] & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.ok()?;
    Some((first[0], body))
}

fn publish(topic: &str, payload: &[u8], retained: bool) -> Vec<u8> {
    let mut body = (topic.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(payload);
    let mut p = vec![0x30 | u8::from(retained), body.len() as u8];
    p.extend_from_slice(&body);
    p
}

async fn broker_session<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, b: Broker, seen: Seen) {
    while let Some((first, body)) = read_packet(&mut s).await {
        seen.lock().expect("lock").push((first, body.clone()));
        match first >> 4 {
            1 => {
                let _ = s.write_all(&[0x20, 2, 0, b.connack]).await;
                if b.connack != 0 {
                    return;
                }
            }
            8 => {
                let id = [body[0], body[1]];
                let _ = s.write_all(&[0x90, 3, id[0], id[1], 0]).await;
                if let Some((t, p)) = &b.retained {
                    let _ = s.write_all(&publish(t, p, true)).await;
                }
            }
            3 => {
                if b.echo {
                    let tlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
                    let topic = String::from_utf8_lossy(&body[2..2 + tlen]).into_owned();
                    let _ = s
                        .write_all(&publish(&topic, &body[2 + tlen..], false))
                        .await;
                }
            }
            14 => return,
            _ => {}
        }
    }
}

async fn mqtt_broker(b: Broker) -> (SocketAddr, Seen, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Seen::default();
    let s2 = seen.clone();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(broker_session(tcp, b.clone(), s2.clone()));
        }
    });
    (addr, seen, task)
}

fn mqtt_request(addr: SocketAddr, action: MqttAction) -> MqttRequest {
    MqttRequest {
        addr,
        tls: None,
        login: None,
        action,
        wait: Duration::from_millis(500),
        timeout: Duration::from_secs(3),
    }
}

fn subscribe(filter: &str, skip_retained: bool) -> MqttAction {
    MqttAction::Subscribe {
        filter: filter.into(),
        skip_retained,
    }
}

fn plain_broker() -> Broker {
    Broker {
        connack: 0,
        retained: Some(("plant/setpoint".into(), b"21.5".to_vec())),
        echo: false,
    }
}

#[tokio::test]
async fn mqtt_connects_signs_in_and_reads_a_retained_message() {
    let (addr, seen, _task) = mqtt_broker(plain_broker()).await;
    let mut req = mqtt_request(addr, subscribe("plant/#", false));
    req.login = Some(Login {
        username: "monitor".into(),
        password: "s3cret-value".into(),
    });
    let r = SystemMqtt.run(&req).await.expect("run");
    let (m, took) = r.message.expect("a message");
    assert_eq!(m.topic, "plant/setpoint");
    assert_eq!(m.payload, b"21.5");
    assert!(m.retained);
    assert!(took < Duration::from_secs(1));
    assert!(r.subscribe.is_some());

    // The login went in the CONNECT packet, flags for a user name and a password.
    let seen = seen.lock().expect("lock");
    let (_, connect) = seen.iter().find(|(f, _)| f >> 4 == 1).expect("CONNECT");
    assert_eq!(connect[7], 0xc2);
    let text = String::from_utf8_lossy(connect);
    assert!(text.contains("monitor") && text.contains("s3cret-value"));
    // The subscription asked for the topic filter at QoS 0.
    let (_, sub) = seen.iter().find(|(f, _)| f >> 4 == 8).expect("SUBSCRIBE");
    assert!(sub.ends_with(&[b'#', 0]));
}

#[tokio::test]
async fn mqtt_can_skip_retained_messages_and_then_finds_nothing() {
    let (addr, _seen, _task) = mqtt_broker(plain_broker()).await;
    let r = SystemMqtt
        .run(&mqtt_request(addr, subscribe("plant/#", true)))
        .await
        .expect("run");
    assert!(r.message.is_none());
    assert!(r.subscribe.is_some());
}

#[tokio::test]
async fn mqtt_round_trip_waits_for_its_own_message() {
    let b = Broker {
        connack: 0,
        retained: Some(("probeward/rt".into(), b"an older message".to_vec())),
        echo: true,
    };
    let (addr, _seen, _task) = mqtt_broker(b).await;
    let r = SystemMqtt
        .run(&mqtt_request(
            addr,
            MqttAction::RoundTrip {
                topic: "probeward/rt".into(),
                payload: b"nonce 42".to_vec(),
            },
        ))
        .await
        .expect("run");
    let (m, _) = r.message.expect("the message came back");
    assert_eq!(m.payload, b"nonce 42");

    // A broker that takes the message and does not hand it back.
    let b = Broker {
        connack: 0,
        retained: None,
        echo: false,
    };
    let (addr, _seen, _task) = mqtt_broker(b).await;
    let r = SystemMqtt
        .run(&mqtt_request(
            addr,
            MqttAction::RoundTrip {
                topic: "probeward/rt".into(),
                payload: b"nonce 42".to_vec(),
            },
        ))
        .await
        .expect("run");
    assert!(r.message.is_none());
}

#[tokio::test]
async fn mqtt_refusals_are_named_and_never_show_the_password() {
    for (code, kind, words) in [
        (4, FailureKind::AuthFailed, "bad user name or password"),
        (5, FailureKind::AuthFailed, "not authorised"),
        (1, FailureKind::Protocol, "3.1.1"),
        (3, FailureKind::Unreachable, "not available"),
    ] {
        let b = Broker {
            connack: code,
            retained: None,
            echo: false,
        };
        let (addr, _seen, _task) = mqtt_broker(b).await;
        let mut req = mqtt_request(addr, MqttAction::Connect);
        req.login = Some(Login {
            username: "u".into(),
            password: "hunter2-hunter2".into(),
        });
        let e = SystemMqtt.run(&req).await.unwrap_err();
        assert_eq!(e.kind, kind, "{e}");
        assert!(e.message.contains(words), "{e}");
        assert!(!e.message.contains("hunter2"), "{e}");
        assert!(!format!("{req:?}").contains("hunter2"));
    }
}

#[tokio::test]
async fn mqtt_over_tls_reads_the_certificate_and_obeys_a_pin() {
    let (cert, key) = self_signed_for(&["localhost"], 2020, 2090);
    let pin = fingerprint_of(cert.as_ref());
    let tls_broker = |chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>| async move {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    tokio::spawn(broker_session(tls, plain_broker(), Seen::default()));
                }
            }
        });
        (addr, task)
    };
    let policy = |pin: Option<String>, verify: bool| TlsPolicy {
        verify,
        pin,
        server_name: Some("localhost".into()),
        roots: Vec::new(),
    };

    let (addr, _t) = tls_broker(vec![cert.clone()], key.clone_key()).await;
    let mut req = mqtt_request(addr, subscribe("plant/#", false));
    req.tls = Some(policy(None, false));
    let r = SystemMqtt.run(&req).await.expect("unverified");
    assert_eq!(r.peer_chain.first().map(Vec::as_slice), Some(cert.as_ref()));
    assert!(r.message.is_some());

    // The right pin is enough, whatever the name.
    let mut req = mqtt_request(addr, subscribe("plant/#", false));
    req.tls = Some(TlsPolicy {
        server_name: Some("another.example.test".into()),
        ..policy(Some(pin.clone()), true)
    });
    assert!(
        SystemMqtt
            .run(&req)
            .await
            .expect("pinned")
            .message
            .is_some()
    );

    // Another certificate's pin is refused, and so is an untrusted one that is verified; that
    // message carries the fingerprint to pin.
    let mut req = mqtt_request(addr, subscribe("plant/#", false));
    req.tls = Some(policy(Some("ab".repeat(32)), true));
    let e = SystemMqtt.run(&req).await.unwrap_err();
    assert!(e.message.contains("update tls_fingerprint"), "{e}");
    let mut req = mqtt_request(addr, subscribe("plant/#", false));
    req.tls = Some(policy(None, true));
    let e = SystemMqtt.run(&req).await.unwrap_err();
    assert!(
        e.message.contains(&pin_display(&pin)),
        "the message names the fingerprint to pin: {e}"
    );

    // A TLS port reached without TLS is recognised.
    let mut req = mqtt_request(addr, MqttAction::Connect);
    req.timeout = Duration::from_secs(2);
    let e = SystemMqtt.run(&req).await.unwrap_err();
    assert!(
        e.message.contains("TLS") || e.message.contains("closed the connection"),
        "{e}"
    );
}

fn pin_display(hex: &str) -> String {
    probeward_sensors::proto::pin::display_fingerprint(hex)
}

// ---------------------------------------------------------------------------------- OPC UA

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn ua_string(s: &str) -> Vec<u8> {
    let mut v = le32(s.len() as u32).to_vec();
    v.extend_from_slice(s.as_bytes());
    v
}

/// The response header of a service: no diagnostics, no string table, no additional header.
fn response_header(handle: u32, result: u32) -> Vec<u8> {
    let mut v = vec![0u8; 8];
    v.extend_from_slice(&le32(handle));
    v.extend_from_slice(&le32(result));
    v.push(0);
    v.extend_from_slice(&le32(0));
    v.extend_from_slice(&[0, 0, 0]);
    v
}

fn four_byte_id(id: u16) -> Vec<u8> {
    vec![1, 0, id as u8, (id >> 8) as u8]
}

/// The opaque token the server gives to the session.
const TOKEN: [u8; 11] = [5, 0, 0, 4, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef];

#[derive(Clone, Copy)]
enum Ua {
    Normal,
    /// The session offers only a user name login.
    NoAnonymous,
    /// The server answers the hello with an error.
    Refuses,
    /// A server that is not OPC UA at all.
    Http,
}

async fn chunk<S: AsyncWrite + Unpin>(
    s: &mut S,
    kind: &[u8; 3],
    flag: u8,
    channel: u32,
    request: u32,
    seq: u32,
    body: &[u8],
) {
    let mut m = kind.to_vec();
    m.push(flag);
    m.extend_from_slice(&le32((24 + body.len()) as u32));
    m.extend_from_slice(&le32(channel));
    m.extend_from_slice(&le32(9));
    m.extend_from_slice(&le32(seq));
    m.extend_from_slice(&le32(request));
    m.extend_from_slice(body);
    let _ = s.write_all(&m).await;
}

async fn ua_message<S: AsyncRead + Unpin>(s: &mut S) -> Option<([u8; 3], Vec<u8>)> {
    let mut head = [0u8; 8];
    s.read_exact(&mut head).await.ok()?;
    let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    let mut body = vec![0u8; size - 8];
    s.read_exact(&mut body).await.ok()?;
    Some(([head[0], head[1], head[2]], body))
}

fn endpoints(anonymous: bool) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&le32(1));
    e.extend_from_slice(&ua_string("opc.tcp://127.0.0.1:4840"));
    // The application description.
    e.extend_from_slice(&ua_string("urn:server"));
    e.extend_from_slice(&ua_string("urn:product"));
    e.push(2);
    e.extend_from_slice(&ua_string("Server"));
    e.extend_from_slice(&le32(0));
    e.extend_from_slice(&le32(u32::MAX)); // gateway: null
    e.extend_from_slice(&le32(u32::MAX));
    e.extend_from_slice(&le32(u32::MAX)); // no discovery urls
    e.extend_from_slice(&le32(u32::MAX)); // no certificate
    e.extend_from_slice(&le32(1));
    e.extend_from_slice(&ua_string(
        "http://opcfoundation.org/UA/SecurityPolicy#None",
    ));
    // Two token policies: the first is not anonymous.
    e.extend_from_slice(&le32(2));
    for (id, kind) in [("user", 1u32), ("anon", 0)] {
        let kind = if id == "anon" && !anonymous { 1 } else { kind };
        e.extend_from_slice(&ua_string(id));
        e.extend_from_slice(&le32(kind));
        for _ in 0..3 {
            e.extend_from_slice(&le32(u32::MAX));
        }
    }
    e.extend_from_slice(&ua_string(
        "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary",
    ));
    e.push(0);
    e
}

async fn ua_session<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, mode: Ua) {
    if matches!(mode, Ua::Http) {
        let mut buf = [0u8; 64];
        let _ = s.read(&mut buf).await;
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    }
    let Some((kind, _)) = ua_message(&mut s).await else {
        return;
    };
    assert_eq!(&kind, b"HEL");
    if matches!(mode, Ua::Refuses) {
        let mut body = le32(0x8083_0000).to_vec();
        body.extend_from_slice(&ua_string("unknown host"));
        let mut m = b"ERRF".to_vec();
        m.extend_from_slice(&le32(8 + body.len() as u32));
        m.extend_from_slice(&body);
        let _ = s.write_all(&m).await;
        return;
    }
    let mut ack = Vec::new();
    for v in [0u32, 65_536, 65_536, 0, 0] {
        ack.extend_from_slice(&le32(v));
    }
    let mut m = b"ACKF".to_vec();
    m.extend_from_slice(&le32(8 + ack.len() as u32));
    m.extend_from_slice(&ack);
    let _ = s.write_all(&m).await;
    let mut seq = 0u32;
    while let Some((kind, body)) = ua_message(&mut s).await {
        seq += 1;
        match &kind {
            b"OPN" => {
                let mut r = Vec::new();
                r.extend_from_slice(&le32(7));
                r.extend_from_slice(&ua_string(
                    "http://opcfoundation.org/UA/SecurityPolicy#None",
                ));
                r.extend_from_slice(&le32(u32::MAX));
                r.extend_from_slice(&le32(u32::MAX));
                r.extend_from_slice(&le32(seq));
                r.extend_from_slice(&le32(1));
                r.extend_from_slice(&four_byte_id(449));
                r.extend_from_slice(&response_header(1, 0));
                r.extend_from_slice(&le32(0));
                r.extend_from_slice(&le32(7));
                r.extend_from_slice(&le32(9));
                r.extend_from_slice(&[0u8; 8]);
                r.extend_from_slice(&le32(600_000));
                r.extend_from_slice(&le32(u32::MAX));
                let mut m = b"OPNF".to_vec();
                m.extend_from_slice(&le32(8 + r.len() as u32));
                m.extend_from_slice(&r);
                let _ = s.write_all(&m).await;
            }
            b"MSG" => {
                let request = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
                let payload = &body[16..];
                let id = u16::from_le_bytes([payload[2], payload[3]]);
                match id {
                    461 => {
                        let mut r = four_byte_id(464);
                        r.extend_from_slice(&response_header(2, 0));
                        r.extend_from_slice(&[2, 0, 0, 1, 0, 0, 0]); // session id: numeric
                        r.extend_from_slice(&TOKEN);
                        r.extend_from_slice(&[0u8; 8]);
                        r.extend_from_slice(&le32(u32::MAX));
                        r.extend_from_slice(&le32(u32::MAX));
                        r.extend_from_slice(&endpoints(!matches!(mode, Ua::NoAnonymous)));
                        // The rest of the response, and the answer in two chunks.
                        r.extend_from_slice(&le32(0));
                        r.extend_from_slice(&le32(u32::MAX));
                        r.extend_from_slice(&le32(u32::MAX));
                        r.extend_from_slice(&le32(0));
                        let cut = r.len() / 2;
                        chunk(&mut s, b"MSG", b'C', 7, request, seq, &r[..cut]).await;
                        chunk(&mut s, b"MSG", b'F', 7, request, seq, &r[cut..]).await;
                    }
                    467 | 631 | 473 => {
                        // The request carries the session's token, byte for byte.
                        assert_eq!(&payload[4..4 + TOKEN.len()], &TOKEN, "authentication token");
                        let mut r;
                        match id {
                            467 => {
                                r = four_byte_id(470);
                                r.extend_from_slice(&response_header(3, 0));
                                r.extend_from_slice(&le32(u32::MAX));
                                r.extend_from_slice(&le32(0));
                                r.extend_from_slice(&le32(0));
                            }
                            631 => {
                                r = four_byte_id(634);
                                r.extend_from_slice(&response_header(4, 0));
                                r.extend_from_slice(&le32(3));
                                // The state: Int32 0 (running).
                                r.extend_from_slice(&[1, 6, 0, 0, 0, 0]);
                                // A double with a good status.
                                r.push(3);
                                r.push(11);
                                r.extend_from_slice(&21.5f64.to_le_bytes());
                                r.extend_from_slice(&le32(0));
                                // A node that is not there: only a bad status.
                                r.push(2);
                                r.extend_from_slice(&le32(0x8034_0000));
                                r.extend_from_slice(&le32(0));
                            }
                            _ => {
                                r = four_byte_id(476);
                                r.extend_from_slice(&response_header(5, 0));
                            }
                        }
                        chunk(&mut s, b"MSG", b'F', 7, request, seq, &r).await;
                    }
                    _ => return,
                }
            }
            _ => return,
        }
    }
}

async fn opcua_server(mode: Ua) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(ua_session(tcp, mode));
        }
    });
    (addr, task)
}

fn ua_request(addr: SocketAddr, nodes: &[&str]) -> OpcUaRequest {
    OpcUaRequest {
        addr,
        endpoint_url: format!("opc.tcp://{addr}"),
        nodes: nodes
            .iter()
            .map(|n| NodeId::parse(n).expect("node id"))
            .collect(),
        timeout: Duration::from_secs(3),
    }
}

#[tokio::test]
async fn opcua_opens_a_session_over_chunks_and_reads_values_and_bad_statuses() {
    let (addr, _task) = opcua_server(Ua::Normal).await;
    let r = SystemOpcUa
        .read(&ua_request(
            addr,
            &["i=2259", "ns=2;s=Temp", "ns=2;s=Missing"],
        ))
        .await
        .expect("read");
    assert_eq!(r.readings.len(), 3);
    assert_eq!(r.readings[0].value, Some(OpcValue::Int(0)));
    assert_eq!(r.readings[0].status, 0);
    assert_eq!(r.readings[1].value, Some(OpcValue::Float(21.5)));
    assert_eq!(r.readings[2].value, None);
    assert_eq!(r.readings[2].status, 0x8034_0000);
}

#[tokio::test]
async fn opcua_failures_say_what_the_server_said() {
    let (addr, _task) = opcua_server(Ua::NoAnonymous).await;
    let e = SystemOpcUa
        .read(&ua_request(addr, &["i=2259"]))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::AuthFailed);
    assert!(e.message.contains("anonymous"), "{e}");

    let (addr, _task) = opcua_server(Ua::Refuses).await;
    let e = SystemOpcUa
        .read(&ua_request(addr, &["i=2259"]))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(
        e.message.contains("BadTcpEndpointUrlInvalid") && e.message.contains("unknown host"),
        "{e}"
    );

    let (addr, _task) = opcua_server(Ua::Http).await;
    let e = SystemOpcUa
        .read(&ua_request(addr, &["i=2259"]))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(e.message.contains("not OPC UA"), "{e}");

    // A server that never answers.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent = listener.local_addr().expect("addr");
    let _hold = tokio::spawn(async move {
        let _conn = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut req = ua_request(silent, &["i=2259"]);
    req.timeout = Duration::from_millis(300);
    let e = SystemOpcUa.read(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Timeout);
}
