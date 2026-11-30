//! The receivers on real sockets: datagrams and TCP streams sent to the loopback address, read
//! by the same code that listens on port 162 and 514 in production. SNMP traps are sent by the
//! SNMP library's own sender (v2c, informs and v3) and by hand-built bytes (v1), syslog by
//! plain sockets.

use async_snmp::{Auth, AuthProtocol, AuthoritativeEngine, Client, LocalEngine, PrivProtocol, oid};
use chrono::Utc;
use probeward_model::{Credential, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level};
use probeward_sensors::proto::receiver::store::ReceiverLimits;
use probeward_sensors::proto::receiver::{
    Body, ListenConfig, ReceiverBatch, ReceiverClient, ReceiverKind, ReceiverQuery, SystemReceivers,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const COMMUNITY: &str = "never-stored-community";

fn config(limits: ReceiverLimits) -> ListenConfig {
    ListenConfig {
        trap: SocketAddr::new(LOOPBACK, 0),
        syslog: SocketAddr::new(LOOPBACK, 0),
        syslog_tcp: true,
        limits,
    }
}

fn query(kind: ReceiverKind, credential: Option<Credential>) -> ReceiverQuery {
    ReceiverQuery {
        kind,
        sources: vec![LOOPBACK],
        now: Utc::now(),
        window_secs: 300,
        credential,
    }
}

/// The address a listener bound, from the first fetch's `udp 127.0.0.1:PORT`.
fn port_of(batch: &ReceiverBatch, proto: &str) -> SocketAddr {
    batch
        .listening
        .iter()
        .find_map(|l| l.strip_prefix(&format!("{proto} ")))
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| panic!("no {proto} listener in {:?}", batch.listening))
}

/// Fetch until `want` messages are there or a few seconds pass.
async fn until(
    r: &SystemReceivers,
    kind: ReceiverKind,
    credential: Option<Credential>,
    want: usize,
) -> ReceiverBatch {
    let mut last = None;
    for _ in 0..60 {
        let b = r
            .fetch(&query(kind, credential.clone()))
            .await
            .expect("fetch");
        if b.messages.len() >= want {
            return b;
        }
        last = Some(b);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "wanted {want} messages, have {:?}",
        last.map(|b| b.messages)
    );
}

fn trap_of(b: &ReceiverBatch, i: usize) -> probeward_sensors::proto::receiver::TrapMessage {
    match &b.messages[i].body {
        Body::Trap(t) => t.clone(),
        Body::Syslog(_) => panic!("a syslog message"),
    }
}

fn v3(level: SnmpV3Level, auth: &str, privacy: &str) -> Credential {
    Credential::SnmpV3 {
        username: "trapuser".into(),
        level,
        auth_protocol: Some(SnmpAuthProtocol::Sha256),
        auth_password: Some(auth.to_owned()),
        priv_protocol: Some(SnmpPrivProtocol::Aes128),
        priv_password: Some(privacy.to_owned()),
    }
}

// ---------------------------------------------------------------------------------- traps

#[tokio::test]
async fn a_v2c_trap_is_stored_without_its_community() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let first = r
        .fetch(&query(ReceiverKind::Trap, None))
        .await
        .expect("listening");
    assert!(first.messages.is_empty());
    let target = port_of(&first, "udp");
    let client = Client::builder(target.to_string(), Auth::v2c(COMMUNITY))
        .connect()
        .await
        .expect("client");
    client
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3), 4242, vec![])
        .await
        .expect("sent");
    let b = until(&r, ReceiverKind::Trap, None, 1).await;
    let t = trap_of(&b, 0);
    assert_eq!((t.version.as_str(), t.confirmed), ("2c", false));
    assert_eq!(t.trap_oid, "1.3.6.1.6.3.1.1.5.3");
    assert_eq!(t.trap_name.as_deref(), Some("linkDown"));
    assert_eq!(t.uptime_ticks, 4242);
    assert_eq!(b.messages[0].source, LOOPBACK);
    let kept = format!("{:?}", b.messages);
    assert!(
        !kept.contains(COMMUNITY),
        "a community is a credential and is not kept"
    );
}

#[tokio::test]
async fn an_inform_is_kept_and_acknowledged() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap(),
        "udp",
    );
    let client = Client::builder(target.to_string(), Auth::v2c(COMMUNITY))
        .request_timeout(Duration::from_secs(3))
        .connect()
        .await
        .unwrap();
    client
        .send_inform(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2), 77, vec![])
        .await
        .expect("the receiver acknowledges the inform");
    let b = until(&r, ReceiverKind::Trap, None, 1).await;
    let t = trap_of(&b, 0);
    assert!(t.confirmed);
    assert_eq!(t.trap_name.as_deref(), Some("warmStart"));
}

fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    if body.len() < 128 {
        v.push(u8::try_from(body.len()).unwrap());
    } else {
        v.extend([
            0x82,
            u8::try_from(body.len() >> 8).unwrap(),
            u8::try_from(body.len() & 0xff).unwrap(),
        ]);
    }
    v.extend_from_slice(body);
    v
}

/// An SNMPv1 trap PDU: enterprise 1.3.6.1.4.1.8072.9999, generic enterpriseSpecific, specific 7.
fn v1_trap() -> Vec<u8> {
    let enterprise = ber(0x06, &[0x2b, 6, 1, 4, 1, 0xbf, 0x08, 0xce, 0x0f]);
    let varbind = ber(
        0x30,
        &[
            ber(0x06, &[0x2b, 6, 1, 2, 1, 1, 5, 0]),
            ber(0x04, b"edge-router"),
        ]
        .concat(),
    );
    let pdu = [
        enterprise,
        ber(0x40, &[192, 0, 2, 1]),
        ber(0x02, &[6]),
        ber(0x02, &[7]),
        ber(0x43, &[0x01, 0x00]),
        ber(0x30, &varbind),
    ]
    .concat();
    ber(
        0x30,
        &[
            ber(0x02, &[0]),
            ber(0x04, COMMUNITY.as_bytes()),
            ber(0xa4, &pdu),
        ]
        .concat(),
    )
}

#[tokio::test]
async fn a_v1_trap_is_read_and_mapped_to_a_trap_oid() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap(),
        "udp",
    );
    let s = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    s.send_to(&v1_trap(), target).await.unwrap();
    let b = until(&r, ReceiverKind::Trap, None, 1).await;
    let t = trap_of(&b, 0);
    assert_eq!(t.version, "1");
    // RFC 3584: enterprise, then 0, then the specific trap number.
    assert_eq!(t.trap_oid, "1.3.6.1.4.1.8072.9999.0.7");
    assert_eq!(t.varbinds.len(), 1);
    assert_eq!(t.varbinds[0].oid, "1.3.6.1.2.1.1.5.0");
    assert_eq!(t.varbinds[0].value, "edge-router");
}

#[tokio::test]
async fn garbage_and_unwatched_senders_are_not_kept() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let mut q = query(ReceiverKind::Trap, None);
    q.sources = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))];
    let first = r.fetch(&q).await.unwrap();
    let target = port_of(&first, "udp");
    let s = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    // Not watched: dropped before it is read, and not even counted against anyone.
    s.send_to(&v1_trap(), target).await.unwrap();
    // Give the listener time to read and drop it before the loopback is watched.
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Watch the loopback, then send something that is not SNMP.
    let b = r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap();
    assert!(b.messages.is_empty());
    s.send_to(b"GET / HTTP/1.1\r\n\r\n", target).await.unwrap();
    s.send_to(&[0x30, 0x03, 0x02, 0x01, 0x03], target)
        .await
        .unwrap();
    let mut rejected = 0;
    for _ in 0..60 {
        let b = r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap();
        assert!(b.messages.is_empty());
        rejected = b.rejected;
        if rejected >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rejected, 2, "both are counted as unreadable");
}

/// A v3 sender with its own engine, as a device is: the trap carries the sender's engine.
async fn v3_sender(
    target: SocketAddr,
    level: SnmpV3Level,
    auth: &str,
    privacy: &str,
) -> Client<async_snmp::UdpHandle> {
    let engine = AuthoritativeEngine::install(async_snmp::generate_engine_id().unwrap(), |_| {
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();
    let usm = async_snmp::UsmConfig::new("trapuser");
    let usm = match level {
        SnmpV3Level::AuthPriv => usm
            .auth_priv(AuthProtocol::Sha256, auth, PrivProtocol::Aes128, privacy)
            .unwrap(),
        _ => usm.auth(AuthProtocol::Sha256, auth).unwrap(),
    };
    Client::builder(target.to_string(), usm)
        .local_engine(LocalEngine::new(engine).unwrap())
        .connect()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_v3_trap_is_read_with_the_sensors_credential_and_only_then() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let good = v3(
        SnmpV3Level::AuthPriv,
        "authpass12345678",
        "privpass12345678",
    );
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Trap, Some(good.clone())))
            .await
            .unwrap(),
        "udp",
    );
    let sender = v3_sender(
        target,
        SnmpV3Level::AuthPriv,
        "authpass12345678",
        "privpass12345678",
    )
    .await;
    sender
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 4), 5, vec![])
        .await
        .unwrap();
    let b = until(&r, ReceiverKind::Trap, Some(good.clone()), 1).await;
    let t = trap_of(&b, 0);
    assert_eq!(t.version, "3");
    assert_eq!(t.user.as_deref(), Some("trapuser"));
    assert_eq!(t.security.as_deref(), Some("authPriv"));
    assert_eq!(t.trap_name.as_deref(), Some("linkUp"));
    let kept = format!("{:?}", b.messages);
    assert!(!kept.contains("authpass") && !kept.contains("privpass"));

    // A sender whose passwords are other than the sensor's is counted as unreadable.
    let wrong = v3_sender(
        target,
        SnmpV3Level::AuthPriv,
        "otherpass1234567",
        "otherpriv1234567",
    )
    .await;
    wrong
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3), 6, vec![])
        .await
        .unwrap();
    let mut rejected = 0;
    for _ in 0..60 {
        let b = r
            .fetch(&query(ReceiverKind::Trap, Some(good.clone())))
            .await
            .unwrap();
        assert_eq!(b.messages.len(), 1, "the forged one is not counted");
        rejected = b.rejected;
        if rejected >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(rejected >= 1);
}

#[tokio::test]
async fn a_v3_message_without_a_credential_is_unreadable_not_stored() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap(),
        "udp",
    );
    let sender = v3_sender(target, SnmpV3Level::AuthNoPriv, "authpass12345678", "").await;
    sender
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3), 1, vec![])
        .await
        .unwrap();
    let mut b = r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap();
    for _ in 0..60 {
        if b.rejected > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        b = r.fetch(&query(ReceiverKind::Trap, None)).await.unwrap();
    }
    assert!(b.messages.is_empty());
    assert_eq!(b.rejected, 1);
}

#[tokio::test]
async fn a_credential_of_authpriv_does_not_accept_a_message_that_is_not_encrypted() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let cred = v3(
        SnmpV3Level::AuthPriv,
        "authpass12345678",
        "privpass12345678",
    );
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Trap, Some(cred.clone())))
            .await
            .unwrap(),
        "udp",
    );
    // Signed but not encrypted, with the right password: below the level the sensor asked for.
    let sender = v3_sender(target, SnmpV3Level::AuthNoPriv, "authpass12345678", "").await;
    sender
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3), 1, vec![])
        .await
        .unwrap();
    let mut b = r
        .fetch(&query(ReceiverKind::Trap, Some(cred.clone())))
        .await
        .unwrap();
    for _ in 0..60 {
        if b.rejected > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        b = r
            .fetch(&query(ReceiverKind::Trap, Some(cred.clone())))
            .await
            .unwrap();
    }
    assert!(b.messages.is_empty());
    assert_eq!(b.rejected, 1);
}

// ---------------------------------------------------------------------------------- syslog

#[tokio::test]
async fn syslog_over_udp_in_both_formats() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap(),
        "udp",
    );
    let s = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    s.send_to(
        b"<34>Nov 30 10:00:00 host1 sshd[77]: Failed password for admin",
        target,
    )
    .await
    .unwrap();
    s.send_to(
        b"<165>1 2026-11-30T10:00:01Z host1 app 12 ID1 - disk is full",
        target,
    )
    .await
    .unwrap();
    let b = until(&r, ReceiverKind::Syslog, None, 2).await;
    let rfcs: Vec<u16> = b
        .messages
        .iter()
        .map(|m| match &m.body {
            Body::Syslog(s) => s.rfc,
            Body::Trap(_) => 0,
        })
        .collect();
    assert_eq!(rfcs, [3164, 5424]);
    match &b.messages[0].body {
        Body::Syslog(s) => {
            assert_eq!((s.facility, s.severity), (4, 2));
            assert_eq!(s.app.as_deref(), Some("sshd"));
            assert_eq!(s.message, "Failed password for admin");
        }
        Body::Trap(_) => panic!(),
    }
}

#[tokio::test]
async fn syslog_over_tcp_with_lines_and_with_octet_counting() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let b = r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap();
    let tcp = port_of(&b, "tcp");
    let mut a = TcpStream::connect(tcp).await.unwrap();
    a.write_all(b"<14>Nov 30 10:00:00 h1 cron[1]: first\n<14>Nov 30 10:00:01 h1 cron[1]: second\n")
        .await
        .unwrap();
    a.flush().await.unwrap();
    let mut c = TcpStream::connect(tcp).await.unwrap();
    let msg = "<14>1 2026-11-30T10:00:02Z h1 app - - - third";
    c.write_all(format!("{} {msg}", msg.len()).as_bytes())
        .await
        .unwrap();
    c.flush().await.unwrap();
    let b = until(&r, ReceiverKind::Syslog, None, 3).await;
    let texts: Vec<String> = b
        .messages
        .iter()
        .filter_map(|m| match &m.body {
            Body::Syslog(s) => Some(s.message.clone()),
            Body::Trap(_) => None,
        })
        .collect();
    for want in ["first", "second", "third"] {
        assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
    }
}

#[tokio::test]
async fn a_tcp_peer_nobody_watches_is_closed_and_not_read() {
    let r = SystemReceivers::new(config(ReceiverLimits::default()));
    let mut q = query(ReceiverKind::Syslog, None);
    q.sources = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))];
    let tcp = port_of(&r.fetch(&q).await.unwrap(), "tcp");
    let mut s = TcpStream::connect(tcp).await.unwrap();
    let _ = s.write_all(b"<14>hello\n").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let b = r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap();
    assert!(b.messages.is_empty());
}

#[tokio::test]
async fn a_flood_is_cut_at_the_rate_limit_and_counted() {
    let limits = ReceiverLimits {
        rate_per_sec: 5.0,
        burst: 10,
        ..ReceiverLimits::default()
    };
    let r = SystemReceivers::new(config(limits));
    let target = port_of(
        &r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap(),
        "udp",
    );
    let s = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    for i in 0..300 {
        s.send_to(format!("<14>host flood {i}").as_bytes(), target)
            .await
            .unwrap();
    }
    // Wait until everything sent has been seen as kept or dropped.
    let mut b = r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap();
    for _ in 0..100 {
        let seen = b.messages.len() + usize::try_from(b.rate_limited).unwrap();
        if seen >= 290 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        b = r.fetch(&query(ReceiverKind::Syslog, None)).await.unwrap();
    }
    assert!(b.messages.len() <= 30, "kept {}", b.messages.len());
    assert!(b.rate_limited >= 250, "dropped {}", b.rate_limited);
}

#[tokio::test]
async fn a_second_source_keeps_its_own_allowance_during_a_flood() {
    let limits = ReceiverLimits {
        rate_per_sec: 1.0,
        burst: 3,
        ..ReceiverLimits::default()
    };
    let r = SystemReceivers::new(config(limits));
    let quiet = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let mut q = query(ReceiverKind::Syslog, None);
    q.sources = vec![LOOPBACK, quiet];
    let target = port_of(&r.fetch(&q).await.unwrap(), "udp");
    let noisy = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let calm = UdpSocket::bind((quiet, 0)).await.unwrap();
    for i in 0..100 {
        noisy
            .send_to(format!("<14>noisy {i}").as_bytes(), target)
            .await
            .unwrap();
    }
    calm.send_to(b"<14>calm one", target).await.unwrap();
    let mut got = false;
    for _ in 0..60 {
        let b = r.fetch(&q).await.unwrap();
        got = b.messages.iter().any(|m| m.source == quiet);
        if got {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got,
        "the flood of one device does not use up another's allowance"
    );
}

// ---------------------------------------------------------------------------------- ports

#[tokio::test]
async fn a_port_another_program_holds_is_named_in_the_failure() {
    let held = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let mut cfg = config(ReceiverLimits::default());
    cfg.trap = held.local_addr().unwrap();
    let r = SystemReceivers::new(cfg);
    let e = r
        .fetch(&query(ReceiverKind::Trap, None))
        .await
        .expect_err("the port is taken");
    assert_eq!(e.kind, probeward_model::FailureKind::Config);
    assert!(e.message.contains("another program"), "{e}");
    assert!(e.message.contains("PROBEWARD_TRAP_LISTEN"), "{e}");
    // Once the other program lets go, the next poll after the pause listens.
    drop(held);
}

#[tokio::test]
async fn a_privileged_port_names_the_capability_it_needs() {
    // Only meaningful for an ordinary user: root may bind anything.
    if std::fs::read_to_string("/proc/self/status")
        .map(|s| {
            s.lines()
                .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0"))
        })
        .unwrap_or(true)
    {
        return;
    }
    let mut cfg = config(ReceiverLimits::default());
    cfg.syslog = SocketAddr::new(LOOPBACK, 514);
    let r = SystemReceivers::new(cfg);
    let e = r
        .fetch(&query(ReceiverKind::Syslog, None))
        .await
        .expect_err("an ordinary user may not bind port 514");
    assert!(e.message.contains("CAP_NET_BIND_SERVICE"), "{e}");
    assert!(e.message.contains("PROBEWARD_SYSLOG_LISTEN"), "{e}");
}
