//! The system clients of SIP and LDAP against servers started by the test on the loopback: the
//! parts that need a socket but no lab. The answers a real server gives are in `live_protocols.rs`.

mod common;

use common::servers::self_signed_for;
use probeward_model::FailureKind;
use probeward_sensors::proto::ldap::{
    LdapClient, LdapRequest, LdapScope, LdapSecurity, SystemLdap,
};
use probeward_sensors::proto::pin::fingerprint_of;
use probeward_sensors::proto::sip::{SipClient, SipRequest, SipTransport, SystemSip};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

fn sip_request(server: SocketAddr, transport: SipTransport) -> SipRequest {
    SipRequest {
        server,
        transport,
        domain: "pbx.example.test".into(),
        server_name: None,
        verify_tls: false,
        tls_fingerprint: None,
        timeout: Duration::from_secs(3),
    }
}

/// The answer to an OPTIONS request: its Call-ID and CSeq echoed, as a server must.
fn answer_to(request: &str, status: &str, extra: &str) -> String {
    let header = |name: &str| {
        request
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    format!(
        "SIP/2.0 {status}\r\nVia: {}\r\nCall-ID: {}\r\nCSeq: {}\r\n{extra}Content-Length: 0\r\n\r\n",
        header("Via:"),
        header("Call-ID:"),
        header("CSeq:")
    )
}

async fn udp_server(drop_first: usize) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = sock.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut seen = 0;
        while let Ok(Ok((n, from))) =
            tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await
        {
            seen += 1;
            if seen <= drop_first {
                continue;
            }
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(
                text.starts_with("OPTIONS sip:pbx.example.test SIP/2.0\r\n"),
                "{text}"
            );
            let _ = sock
                .send_to(answer_to(&text, "100 Trying", "").as_bytes(), from)
                .await;
            let _ = sock
                .send_to(
                    answer_to(&text, "200 OK", "Server: LoopbackPBX\r\n").as_bytes(),
                    from,
                )
                .await;
        }
    });
    (addr, task)
}

#[tokio::test]
async fn sip_over_udp_waits_for_the_final_answer_after_a_provisional_one() {
    let (addr, task) = udp_server(0).await;
    let r = SystemSip
        .options(&sip_request(addr, SipTransport::Udp))
        .await
        .expect("answered");
    assert_eq!((r.status, r.reason.as_str()), (200, "OK"));
    assert_eq!(r.server.as_deref(), Some("LoopbackPBX"));
    task.abort();
}

#[tokio::test]
async fn sip_over_udp_asks_again_when_a_datagram_is_lost() {
    let (addr, task) = udp_server(1).await;
    let r = SystemSip
        .options(&sip_request(addr, SipTransport::Udp))
        .await
        .expect("answered after a resend");
    assert_eq!(r.status, 200);
    assert!(r.elapsed >= Duration::from_millis(450), "{:?}", r.elapsed);
    task.abort();
}

#[tokio::test]
async fn sip_over_udp_times_out_when_nobody_answers() {
    let quiet = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let mut req = sip_request(quiet.local_addr().expect("addr"), SipTransport::Udp);
    req.timeout = Duration::from_millis(600);
    let e = SystemSip.options(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Timeout);
}

async fn tcp_server(reply: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 4096];
        let n = s.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let out = if reply.is_empty() {
            answer_to(&text, "200 OK", "")
        } else {
            reply.to_owned()
        };
        let _ = s.write_all(out.as_bytes()).await;
        let _ = s.flush().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    (addr, task)
}

#[tokio::test]
async fn sip_over_tcp() {
    let (addr, task) = tcp_server("").await;
    let r = SystemSip
        .options(&sip_request(addr, SipTransport::Tcp))
        .await
        .expect("answered");
    assert_eq!(r.status, 200);
    assert!(r.peer_chain.is_empty());
    task.await.expect("server");
}

#[tokio::test]
async fn sip_over_tcp_refuses_something_that_is_not_sip() {
    let (addr, _t) = tcp_server("HTTP/1.1 400 Bad Request\r\n\r\n").await;
    let e = SystemSip
        .options(&sip_request(addr, SipTransport::Tcp))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(e.message.contains("not a SIP response"), "{e}");
}

#[tokio::test]
async fn sip_over_tcp_reports_a_closed_connection_and_a_refused_port() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let t = tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            drop(s);
        }
    });
    let e = SystemSip
        .options(&sip_request(addr, SipTransport::Tcp))
        .await
        .unwrap_err();
    assert!(
        matches!(e.kind, FailureKind::Protocol | FailureKind::Unreachable),
        "{e}"
    );
    t.await.expect("server");
    // Nothing listens there any more.
    let e = SystemSip
        .options(&sip_request(addr, SipTransport::Tcp))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Unreachable);
}

/// A TLS server that answers one OPTIONS request with 200, or only completes the handshake
/// when `answer` is false.
async fn tls_server(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    answer: bool,
) -> (SocketAddr, JoinHandle<()>) {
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
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        if !answer {
            tokio::time::sleep(Duration::from_millis(300)).await;
            return;
        }
        let mut buf = vec![0u8; 4096];
        let n = tls.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = tls
            .write_all(answer_to(&text, "200 OK", "").as_bytes())
            .await;
        let _ = tls.flush().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    (addr, task)
}

#[tokio::test]
async fn sip_over_tls_reads_the_certificate_and_obeys_a_pin() {
    let (cert, key) = self_signed_for(&["localhost"], 2020, 2090);
    let pin = fingerprint_of(cert.as_ref());

    // Without verification the answer comes back with the certificate the server presented.
    let (addr, task) = tls_server(vec![cert.clone()], key.clone_key(), true).await;
    let r = SystemSip
        .options(&sip_request(addr, SipTransport::Tls))
        .await
        .expect("answered");
    assert_eq!(r.status, 200);
    assert_eq!(r.peer_chain.first().map(Vec::as_slice), Some(cert.as_ref()));
    task.await.expect("server");

    // The right pin is enough, with no trust store and whatever the name.
    let (addr, task) = tls_server(vec![cert.clone()], key.clone_key(), true).await;
    let mut req = sip_request(addr, SipTransport::Tls);
    req.verify_tls = true;
    req.tls_fingerprint = Some(pin.clone());
    req.server_name = Some("another.example.test".into());
    assert_eq!(SystemSip.options(&req).await.expect("pinned").status, 200);
    task.await.expect("server");

    // Another certificate is refused, with both fingerprints in the message.
    let (addr, _t) = tls_server(vec![cert.clone()], key.clone_key(), true).await;
    let mut req = sip_request(addr, SipTransport::Tls);
    req.tls_fingerprint = Some("ab".repeat(32));
    let e = SystemSip.options(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(
        e.message.contains("fingerprint") && e.message.contains("update tls_fingerprint"),
        "{e}"
    );
}

#[tokio::test]
async fn sip_over_tls_without_a_pin_says_which_certificate_to_trust() {
    let (cert, key) = self_signed_for(&["localhost"], 2020, 2090);
    let pin = fingerprint_of(cert.as_ref());
    // The same server is connected to twice: once to be refused, once to read what it presented.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let t = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        }
    });
    let mut req = sip_request(addr, SipTransport::Tls);
    req.verify_tls = true;
    let e = SystemSip.options(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol);
    assert!(e.message.starts_with("TLS error"), "{e}");
    assert!(
        e.message
            .contains(&probeward_sensors::proto::pin::display_fingerprint(&pin)),
        "{e}"
    );
    t.abort();
}

// ------------------------------------------------------------------------------------ LDAP

fn ldap_request(server: SocketAddr, security: LdapSecurity) -> LdapRequest {
    LdapRequest {
        server,
        security,
        server_name: Some("localhost".into()),
        verify_tls: false,
        tls_fingerprint: None,
        bind: None,
        base: "dc=example,dc=test".into(),
        scope: LdapScope::Subtree,
        filter: "(objectClass=*)".into(),
        attributes: Vec::new(),
        size_limit: 10,
        timeout: Duration::from_secs(3),
    }
}

#[tokio::test]
async fn ldaps_refuses_a_certificate_other_than_the_pinned_one() {
    let (cert, key) = self_signed_for(&["localhost"], 2020, 2090);
    let (addr, task) = tls_server(vec![cert], key, false).await;
    let mut req = ldap_request(addr, LdapSecurity::Ldaps);
    req.tls_fingerprint = Some("cd".repeat(32));
    let e = SystemLdap.search(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol, "{e}");
    assert!(
        e.message.starts_with("TLS error") && e.message.contains("update tls_fingerprint"),
        "{e}"
    );
    task.abort();
}

#[tokio::test]
async fn ldaps_with_verification_offers_the_fingerprint_of_an_untrusted_certificate() {
    let (cert, key) = self_signed_for(&["localhost"], 2020, 2090);
    let pin = fingerprint_of(cert.as_ref());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let t = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        }
    });
    let mut req = ldap_request(addr, LdapSecurity::Ldaps);
    req.verify_tls = true;
    let e = SystemLdap.search(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol, "{e}");
    assert!(e.message.contains("not trusted"), "{e}");
    assert!(
        e.message
            .contains(&probeward_sensors::proto::pin::display_fingerprint(&pin)),
        "{e}"
    );
    t.abort();
}

#[tokio::test]
async fn ldap_to_a_server_that_hangs_up_or_is_not_ldap_fails_cleanly() {
    // Closes at once.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            drop(s);
        }
    });
    let e = SystemLdap
        .search(&ldap_request(addr, LdapSecurity::None))
        .await
        .unwrap_err();
    assert!(!e.message.is_empty());

    // Speaks something else.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let mut req = ldap_request(addr, LdapSecurity::None);
    req.timeout = Duration::from_millis(700);
    let e = SystemLdap.search(&req).await.unwrap_err();
    assert!(!e.message.is_empty());

    // Nothing there.
    let e = SystemLdap
        .search(&ldap_request(
            "127.0.0.1:9".parse().expect("addr"),
            LdapSecurity::None,
        ))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Unreachable, "{e}");
}
