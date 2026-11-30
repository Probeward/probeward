//! MQTT 3.1.1 client: connect (plain or over TLS), optionally sign in, subscribe to a topic
//! filter and wait for the first message, or publish to a topic and wait to be told about it.
//!
//! Only what a check needs is spoken: CONNECT, SUBSCRIBE, PUBLISH at QoS 0, DISCONNECT. The
//! subscription is made at QoS 0, so the broker never expects an acknowledgement of the messages
//! it delivers, and a keep-alive of 0 keeps the broker from expecting pings from a connection that
//! lives for a fraction of a second. MQTT 3.1.1 is understood by every broker that also speaks
//! version 5.

use crate::error::{ProtoError, io_error};
use crate::proto::login::Login;
use crate::proto::tls::{TlsPolicy, handshake};
use crate::proto::winrm::random_bytes;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The longest packet that is read whole. A retained message bigger than this fails the poll
/// with a message that says so, instead of being held in memory.
const MAX_PACKET: usize = 1024 * 1024;
/// How much of a payload is kept for the sensor to look at.
pub const MAX_PAYLOAD: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MqttAction {
    /// Connect and sign in, nothing more.
    Connect,
    /// Subscribe to a topic filter and wait for the first message.
    Subscribe {
        filter: String,
        /// Ignore the messages the broker keeps and delivers at once on subscribing, and wait
        /// for one that was published after.
        skip_retained: bool,
    },
    /// Subscribe to `topic`, publish `payload` to it and wait for it to come back.
    RoundTrip { topic: String, payload: Vec<u8> },
}

#[derive(Clone, Debug)]
pub struct MqttRequest {
    pub addr: SocketAddr,
    /// `None` is a plain connection.
    pub tls: Option<TlsPolicy>,
    pub login: Option<Login>,
    pub action: MqttAction,
    /// How long to wait for a message after subscribing, inside `timeout`.
    pub wait: Duration,
    /// The whole exchange up to the subscription, and the upper bound of the wait.
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqttMessage {
    pub topic: String,
    /// At most [`MAX_PAYLOAD`] bytes.
    pub payload: Vec<u8>,
    /// The broker delivered it from its store, not because someone just published it.
    pub retained: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MqttReply {
    /// Until the TCP connection, and the TLS handshake if any, were done.
    pub connect: Duration,
    /// From sending CONNECT until the broker accepted it.
    pub session: Duration,
    /// From sending SUBSCRIBE until the broker confirmed it.
    pub subscribe: Option<Duration>,
    /// What the wait for a message came to: the message and the time it took after the
    /// subscription was confirmed (for a round trip, after publishing). `None` when the wait ran out.
    pub message: Option<(MqttMessage, Duration)>,
    /// The certificates the server presented over TLS, leaf first, DER encoded.
    pub peer_chain: Vec<Vec<u8>>,
    pub protocol: Option<String>,
}

#[async_trait]
pub trait MqttClient: Send + Sync {
    async fn run(&self, req: &MqttRequest) -> Result<MqttReply, ProtoError>;
}

pub struct SystemMqtt;

// ---------------------------------------------------------------- packets

fn push_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s);
}

fn push_length(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let mut b = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![first];
    push_length(&mut p, body.len());
    p.extend_from_slice(body);
    p
}

pub(crate) fn connect_packet(client_id: &str, login: Option<&Login>) -> Vec<u8> {
    let mut b = Vec::new();
    push_string(&mut b, b"MQTT");
    b.push(4);
    // A clean session, so nothing of this client is kept at the broker afterwards.
    let mut flags = 0x02u8;
    if login.is_some() {
        flags |= 0x80 | 0x40;
    }
    b.push(flags);
    b.extend_from_slice(&0u16.to_be_bytes());
    push_string(&mut b, client_id.as_bytes());
    if let Some(l) = login {
        push_string(&mut b, l.username.as_bytes());
        push_string(&mut b, l.password.as_bytes());
    }
    packet(0x10, &b)
}

pub(crate) fn subscribe_packet(id: u16, filter: &str) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    push_string(&mut b, filter.as_bytes());
    b.push(0);
    packet(0x82, &b)
}

pub(crate) fn publish_packet(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    push_string(&mut b, topic.as_bytes());
    b.extend_from_slice(payload);
    packet(0x30, &b)
}

/// What the broker said to CONNECT, in words.
fn connack_refusal(code: u8) -> ProtoError {
    match code {
        1 => ProtoError::protocol(
            "the broker does not accept MQTT 3.1.1 (refused the protocol level)".to_owned(),
        ),
        2 => ProtoError::protocol("the broker refused the client identifier".to_owned()),
        3 => ProtoError::unreachable("the MQTT service is not available at the broker".to_owned()),
        4 => ProtoError::auth(
            "the broker refused the login: bad user name or password; check the login credential",
        ),
        5 => ProtoError::auth(
            "the broker refused the connection: not authorised; the account may be missing, or \
             anonymous access is off and no login is assigned",
        ),
        n => ProtoError::protocol(format!("the broker refused the connection (code {n})")),
    }
}

/// A received packet, as far as the client cares.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Packet {
    ConnAck { session_present: bool, code: u8 },
    SubAck { codes: Vec<u8> },
    Publish(MqttMessage),
    Other(u8),
}

pub(crate) fn parse_packet(first: u8, body: &[u8]) -> Result<Packet, ProtoError> {
    let bad = || ProtoError::protocol("the broker sent a malformed MQTT packet");
    match first >> 4 {
        2 => match body {
            [flags, code] => Ok(Packet::ConnAck {
                session_present: flags & 1 == 1,
                code: *code,
            }),
            _ => Err(bad()),
        },
        9 => match body {
            [_, _, codes @ ..] => Ok(Packet::SubAck {
                codes: codes.to_vec(),
            }),
            _ => Err(bad()),
        },
        3 => {
            let qos = (first >> 1) & 3;
            let [hi, lo, rest @ ..] = body else {
                return Err(bad());
            };
            let tlen = usize::from(u16::from_be_bytes([*hi, *lo]));
            if rest.len() < tlen {
                return Err(bad());
            }
            let topic = String::from_utf8_lossy(&rest[..tlen]).into_owned();
            let mut payload = &rest[tlen..];
            if qos > 0 {
                payload = payload.get(2..).ok_or_else(bad)?;
            }
            Ok(Packet::Publish(MqttMessage {
                topic,
                payload: payload[..payload.len().min(MAX_PAYLOAD)].to_vec(),
                retained: first & 1 == 1,
            }))
        }
        t => Ok(Packet::Other(t)),
    }
}

async fn read_packet<S: AsyncRead + Unpin>(s: &mut S) -> Result<Packet, ProtoError> {
    let mut first = [0u8; 1];
    s.read_exact(&mut first).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => ProtoError::protocol(
            "the broker closed the connection without answering; it may need TLS on this port, \
             or refuse this client",
        ),
        _ => io_error("read from the broker", &e),
    })?;
    // A TLS alert or handshake record where an MQTT packet should be: the port speaks TLS.
    if first[0] == 0x15 || first[0] == 0x16 {
        return Err(ProtoError::protocol(
            "the port answered with TLS, not MQTT; set security to tls",
        ));
    }
    let mut len = 0usize;
    for shift in 0..4 {
        let mut b = [0u8; 1];
        s.read_exact(&mut b)
            .await
            .map_err(|e| io_error("read from the broker", &e))?;
        len |= usize::from(b[0] & 0x7f) << (7 * shift);
        if b[0] & 0x80 == 0 {
            break;
        }
        if shift == 3 {
            return Err(ProtoError::protocol(
                "the broker sent a malformed MQTT packet length; is this port MQTT?",
            ));
        }
    }
    if len > MAX_PACKET {
        return Err(ProtoError::protocol(format!(
            "a message of {len} bytes is larger than the {MAX_PACKET} bytes this sensor reads"
        )));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)
        .await
        .map_err(|e| io_error("read from the broker", &e))?;
    parse_packet(first[0], &body)
}

async fn send<S: AsyncWrite + Unpin>(s: &mut S, bytes: &[u8]) -> Result<(), ProtoError> {
    s.write_all(bytes)
        .await
        .map_err(|e| io_error("send to the broker", &e))?;
    s.flush()
        .await
        .map_err(|e| io_error("send to the broker", &e))
}

/// The MQTT conversation over a stream that is already open.
async fn converse<S>(
    s: &mut S,
    req: &MqttRequest,
    connect: Duration,
    started: Instant,
) -> Result<MqttReply, ProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id = random_bytes::<6>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut reply = MqttReply {
        connect,
        session: Duration::ZERO,
        subscribe: None,
        message: None,
        peer_chain: Vec::new(),
        protocol: None,
    };
    let sent = Instant::now();
    send(
        s,
        &connect_packet(&format!("probeward-{id}"), req.login.as_ref()),
    )
    .await?;
    match read_packet(s).await? {
        Packet::ConnAck { code: 0, .. } => {}
        Packet::ConnAck { code, .. } => return Err(connack_refusal(code)),
        _ => {
            return Err(ProtoError::protocol(
                "the broker answered CONNECT with something other than CONNACK",
            ));
        }
    }
    reply.session = sent.elapsed();
    let (filter, publish, skip_retained) = match &req.action {
        MqttAction::Connect => {
            // Be polite; the answer does not matter.
            let _ = send(s, &[0xe0, 0]).await;
            return Ok(reply);
        }
        MqttAction::Subscribe {
            filter,
            skip_retained,
        } => (filter.as_str(), None, *skip_retained),
        MqttAction::RoundTrip { topic, payload } => {
            (topic.as_str(), Some((topic.as_str(), payload)), false)
        }
    };
    let sent = Instant::now();
    send(s, &subscribe_packet(1, filter)).await?;
    // A broker may start with a message it keeps before it confirms the subscription.
    let mut early = None;
    loop {
        match read_packet(s).await? {
            Packet::SubAck { codes } => {
                if codes.first().is_none_or(|c| *c == 0x80) {
                    return Err(ProtoError::auth(format!(
                        "the broker refused the subscription to {filter:?}; the account may not \
                         be allowed to read this topic"
                    )));
                }
                break;
            }
            Packet::Publish(m) => early = early.or(Some(m)),
            _ => {}
        }
    }
    reply.subscribe = Some(sent.elapsed());
    let wait_from = Instant::now();
    if let Some((topic, payload)) = publish {
        send(s, &publish_packet(topic, payload)).await?;
    }
    let remaining = req
        .timeout
        .saturating_sub(started.elapsed())
        .saturating_sub(Duration::from_millis(10));
    let wait = req.wait.min(remaining);
    let wanted = |m: &MqttMessage| match publish {
        Some((t, payload)) => m.topic == t && m.payload == *payload,
        None => !(skip_retained && m.retained),
    };
    let found = async {
        if let Some(m) = early.filter(&wanted) {
            return Ok(Some(m));
        }
        loop {
            if let Packet::Publish(m) = read_packet(s).await?
                && wanted(&m)
            {
                return Ok::<_, ProtoError>(Some(m));
            }
        }
    };
    reply.message = match tokio::time::timeout(wait, found).await {
        Ok(Ok(m)) => m.map(|m| (m, wait_from.elapsed())),
        Ok(Err(e)) => return Err(e),
        Err(_) => None,
    };
    let _ = send(s, &[0xe0, 0]).await;
    Ok(reply)
}

#[async_trait]
impl MqttClient for SystemMqtt {
    async fn run(&self, req: &MqttRequest) -> Result<MqttReply, ProtoError> {
        let started = Instant::now();
        let work = async {
            let tcp = tokio::net::TcpStream::connect(req.addr)
                .await
                .map_err(|e| io_error(&format!("connect to {}", req.addr), &e))?;
            let _ = tcp.set_nodelay(true);
            match &req.tls {
                None => {
                    let mut tcp = tcp;
                    converse(&mut tcp, req, started.elapsed(), started).await
                }
                Some(policy) => {
                    let mut h = handshake(tcp, policy, req.addr).await?;
                    let mut reply =
                        converse(&mut h.stream, req, started.elapsed(), started).await?;
                    reply.peer_chain = h.chain;
                    reply.protocol = h.protocol;
                    Ok(reply)
                }
            }
        };
        // The wait for a message ends inside `converse`, a little before the timeout; this bound
        // is for a broker that does not get as far as the subscription.
        let bound = req.timeout + Duration::from_millis(200);
        match tokio::time::timeout(bound, work).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "the broker at {} did not answer within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_packet_layout() {
        let p = connect_packet("c1", None);
        assert_eq!(
            p,
            [
                0x10, 14, 0, 4, b'M', b'Q', b'T', b'T', 4, 0x02, 0, 0, 0, 2, b'c', b'1'
            ]
        );
        let login = Login {
            username: "u".into(),
            password: "pw".into(),
        };
        let p = connect_packet("c1", Some(&login));
        assert_eq!(p[9], 0xc2);
        assert!(p.ends_with(&[0, 1, b'u', 0, 2, b'p', b'w']));
    }

    #[test]
    fn lengths_use_the_variable_encoding() {
        let mut v = Vec::new();
        push_length(&mut v, 321);
        assert_eq!(v, [0xc1, 0x02]);
        let p = publish_packet("a/b", &[7u8; 200]);
        assert_eq!(&p[..3], [0x30, 0xcd, 0x01]);
    }

    #[test]
    fn publish_with_and_without_a_packet_id() {
        let body = [0, 1, b't', b'h', b'i'];
        let m = parse_packet(0x31, &body).unwrap();
        assert_eq!(
            m,
            Packet::Publish(MqttMessage {
                topic: "t".into(),
                payload: b"hi".to_vec(),
                retained: true
            })
        );
        // QoS 1 carries a packet id after the topic, which is not part of the payload.
        let body = [0, 1, b't', 0, 9, b'h', b'i'];
        let Packet::Publish(m) = parse_packet(0x32, &body).unwrap() else {
            panic!("not a publish");
        };
        assert_eq!(m.payload, b"hi");
        assert!(!m.retained);
        assert!(parse_packet(0x30, &[0, 9, b't']).is_err());
    }
}
