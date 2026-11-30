//! The SMTP, IMAP and POP3 clients against scripted servers on the loopback interface: the
//! words they send, how they upgrade to TLS, and what they refuse to accept.

use probeward_model::FailureKind;
use probeward_sensors::ProtoError;
use probeward_sensors::proto::login::Login;
use probeward_sensors::proto::mail::{
    MailCheckRequest, MailClient, MailEndpoint, MailProtocol, MailboxRequest, SubmitRequest,
    SystemMail, TlsMode,
};
use probeward_sensors::proto::pin::fingerprint_of;
use probeward_sensors::proto::tls::TlsPolicy;
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const NAME: &str = "mail.example.test";

struct Pki {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn pki() -> Pki {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec![NAME.to_owned()]).expect("params");
    p.distinguished_name.push(DnType::CommonName, NAME);
    let cert = p.self_signed(&key).expect("cert");
    Pki {
        cert: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

enum Step {
    /// Bytes for the client.
    Say(String),
    /// A line from the client that starts with this.
    Expect(String),
    /// Lines from the client up to a line that is a single dot, kept for the test.
    Collect,
    /// The server side of a TLS handshake.
    Tls,
    /// Do nothing for a while.
    Silence(Duration),
}
use Step::*;

fn s(text: &str) -> Step {
    Say(text.to_owned())
}
fn e(text: &str) -> Step {
    Expect(text.to_owned())
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

struct Server {
    addr: SocketAddr,
    /// What went wrong on the server's side, if anything.
    problems: Arc<Mutex<Vec<String>>>,
    collected: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn check(&self) {
        let p = self.problems.lock().expect("lock");
        assert!(p.is_empty(), "the scripted server saw: {p:?}");
    }
}

/// A server that handles one connection per script, in order.
async fn serve(pki: &Pki, scripts: Vec<Vec<Step>>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let problems = Arc::new(Mutex::new(Vec::new()));
    let collected = Arc::new(Mutex::new(Vec::new()));
    let acceptor = {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(pki.cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.clone())),
            )
            .expect("server config");
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    };
    let (p, c) = (problems.clone(), collected.clone());
    tokio::spawn(async move {
        for script in scripts {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let mut io = BufReader::new(Box::new(tcp) as Box<dyn Duplex>);
            for step in script {
                match step {
                    Say(text) => {
                        let _ = io.get_mut().write_all(text.as_bytes()).await;
                        let _ = io.get_mut().flush().await;
                    }
                    Expect(want) => {
                        let mut line = String::new();
                        match io.read_line(&mut line).await {
                            Ok(n) if n > 0 && line.starts_with(&want) => {}
                            other => {
                                p.lock().expect("lock").push(format!(
                                    "wanted a line starting {want:?}, got {line:?} ({other:?})"
                                ));
                                break;
                            }
                        }
                    }
                    Collect => loop {
                        let mut line = String::new();
                        match io.read_line(&mut line).await {
                            Ok(n) if n > 0 => {
                                if line == ".\r\n" {
                                    break;
                                }
                                c.lock().expect("lock").push(line);
                            }
                            _ => break,
                        }
                    },
                    Tls => {
                        let inner = io.into_inner();
                        match acceptor.accept(inner).await {
                            Ok(tls) => io = BufReader::new(Box::new(tls) as Box<dyn Duplex>),
                            Err(_) => return,
                        }
                    }
                    Silence(d) => tokio::time::sleep(d).await,
                }
            }
            // Give the client time to read the last words before the connection closes.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    Server {
        addr,
        problems,
        collected,
    }
}

fn endpoint(srv: &Server, protocol: MailProtocol, security: TlsMode, pki: &Pki) -> MailEndpoint {
    MailEndpoint {
        addr: srv.addr,
        protocol,
        security,
        tls: TlsPolicy {
            verify: true,
            pin: None,
            server_name: Some(NAME.to_owned()),
            roots: vec![pki.cert.clone()],
        },
        timeout: Duration::from_secs(5),
    }
}

fn login() -> Login {
    Login {
        username: "login".to_owned(),
        password: "secret".to_owned(),
    }
}

fn check_req(ep: MailEndpoint, with_login: bool) -> MailCheckRequest {
    MailCheckRequest {
        endpoint: ep,
        login: with_login.then(login),
        helo_name: Some("probe.example.test".to_owned()),
        mailbox: None,
        count_messages: false,
    }
}

// SMTP ------------------------------------------------------------------------------------------

fn smtp_starttls_script(extra_after_tls: Vec<Step>) -> Vec<Step> {
    let mut v = vec![
        s("220 mail.example.test ESMTP ready\r\n"),
        e("EHLO probe.example.test"),
        s("250-mail.example.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"),
        e("STARTTLS"),
        s("220 2.0.0 Ready to start TLS\r\n"),
        Tls,
        e("EHLO probe.example.test"),
        s("250-mail.example.test\r\n250 AUTH LOGIN PLAIN\r\n"),
    ];
    v.extend(extra_after_tls);
    v
}

#[tokio::test]
async fn smtp_upgrades_with_starttls_and_signs_in_with_plain() {
    let p = pki();
    // base64 of \0login\0secret
    let srv = serve(
        &p,
        vec![smtp_starttls_script(vec![
            e("AUTH PLAIN AGxvZ2luAHNlY3JldA=="),
            s("235 2.7.0 Authentication successful\r\n"),
            e("QUIT"),
            s("221 bye\r\n"),
        ])],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p),
        true,
    );
    let c = SystemMail::default().check(&req).await.expect("check");
    assert_eq!(c.greeting, "mail.example.test ESMTP ready");
    assert!(c.authenticated);
    assert_eq!(c.chain.first(), Some(&p.cert));
    assert!(c.tls_protocol.is_some());
    assert!(c.total >= c.connect);
    srv.check();
}

#[tokio::test]
async fn smtp_falls_back_to_login_when_plain_is_not_offered() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("220 hi\r\n"),
            e("EHLO"),
            s("250-hi\r\n250 AUTH LOGIN\r\n"),
            e("AUTH LOGIN"),
            s("334 VXNlcm5hbWU6\r\n"),
            e("bG9naW4="),
            s("334 UGFzc3dvcmQ6\r\n"),
            e("c2VjcmV0"),
            s("235 ok\r\n"),
            e("QUIT"),
            s("221 bye\r\n"),
        ]],
    )
    .await;
    let req = check_req(endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p), true);
    let c = SystemMail::default().check(&req).await.expect("check");
    assert!(c.authenticated);
    assert!(c.chain.is_empty());
    srv.check();
}

#[tokio::test]
async fn smtp_reports_a_rejected_login_without_repeating_the_password() {
    let p = pki();
    let srv = serve(
        &p,
        vec![smtp_starttls_script(vec![
            e("AUTH PLAIN"),
            s("535 5.7.8 Error: authentication failed\r\n"),
        ])],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p),
        true,
    );
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("rejected");
    assert_eq!(err.kind, FailureKind::AuthFailed);
    assert!(err.message.contains("535"), "{err}");
    assert!(!err.message.contains("secret"), "{err}");
}

#[tokio::test]
async fn starttls_that_is_asked_for_and_not_offered_is_a_failure() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("220 hi\r\n"),
            e("EHLO"),
            s("250-hi\r\n250 8BITMIME\r\n"),
        ]],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p),
        false,
    );
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("downgrade");
    assert_eq!(err.kind, FailureKind::Protocol);
    assert!(err.message.contains("does not offer STARTTLS"), "{err}");
}

#[tokio::test]
async fn data_sent_before_the_handshake_is_not_taken_into_the_protected_session() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("220 hi\r\n"),
            e("EHLO"),
            s("250-hi\r\n250 STARTTLS\r\n"),
            e("STARTTLS"),
            // The answer and a forged line in one go.
            s("220 go\r\n250 AUTH PLAIN injected\r\n"),
        ]],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p),
        false,
    );
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("injection");
    assert!(err.message.contains("before the TLS handshake"), "{err}");
}

#[tokio::test]
async fn a_greeting_that_is_not_ready_is_a_protocol_failure() {
    let p = pki();
    let srv = serve(&p, vec![vec![s("554 5.3.2 no service for you\r\n")]]).await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p),
        false,
    );
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("refused");
    assert_eq!(err.kind, FailureKind::Protocol);
    assert!(err.message.contains("554"), "{err}");
    // Not an SMTP server at all.
    let srv = serve(&p, vec![vec![s("SSH-2.0-OpenSSH_9.9\r\n")]]).await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p),
        false,
    );
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("not smtp");
    assert!(err.message.contains("not an SMTP reply"), "{err}");
}

#[tokio::test]
async fn a_silent_server_times_out_and_a_closed_port_is_unreachable() {
    let p = pki();
    let srv = serve(&p, vec![vec![Silence(Duration::from_secs(3))]]).await;
    let mut ep = endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p);
    ep.timeout = Duration::from_millis(300);
    let err = SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect_err("silent");
    assert_eq!(err.kind, FailureKind::Timeout);
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let ep = MailEndpoint {
        addr,
        ..endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p)
    };
    let err = SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect_err("closed");
    assert_eq!(err.kind, FailureKind::Unreachable);
}

#[tokio::test]
async fn the_certificate_is_judged_by_the_authority_or_the_pin_and_the_message_says_how() {
    let p = pki();
    let script = || smtp_starttls_script(vec![]);
    // Nobody trusts it: the message carries what to pin.
    let srv = serve(&p, vec![script()]).await;
    let mut ep = endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p);
    ep.tls.roots = Vec::new();
    let err = SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect_err("untrusted");
    assert!(err.message.contains("not trusted"), "{err}");
    assert!(
        err.message
            .contains(&probeward_sensors::proto::pin::display_fingerprint(
                &fingerprint_of(&p.cert)
            )),
        "{err}"
    );
    // Pinned to that certificate, it works without any authority.
    let srv = serve(
        &p,
        vec![smtp_starttls_script(vec![e("QUIT"), s("221 bye\r\n")])],
    )
    .await;
    let mut ep = endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p);
    ep.tls.roots = Vec::new();
    ep.tls.pin = Some(fingerprint_of(&p.cert));
    SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect("pinned");
    // Another pin is refused with both fingerprints.
    let srv = serve(&p, vec![script()]).await;
    let mut ep = endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p);
    ep.tls.pin = Some("ab".repeat(32));
    let err = SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect_err("wrong pin");
    assert!(
        err.message.contains("not the pinned") && err.message.contains("update tls_fingerprint"),
        "{err}"
    );
    // The wrong name.
    let srv = serve(&p, vec![script()]).await;
    let mut ep = endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p);
    ep.tls.server_name = Some("other.example.test".to_owned());
    let err = SystemMail::default()
        .check(&check_req(ep, false))
        .await
        .expect_err("name");
    assert!(err.message.contains("not valid for the name"), "{err}");
}

#[tokio::test]
async fn implicit_tls_starts_with_the_handshake() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            Tls,
            s("220 secure ready\r\n"),
            e("EHLO"),
            s("250 hi\r\n"),
            e("QUIT"),
            s("221 bye\r\n"),
        ]],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::Implicit, &p),
        false,
    );
    let c = SystemMail::default().check(&req).await.expect("check");
    assert_eq!(c.greeting, "secure ready");
    assert!(!c.chain.is_empty());
    // A server that is not speaking TLS is reported as such.
    let srv = serve(
        &p,
        vec![vec![
            s("220 plain\r\n"),
            Silence(Duration::from_millis(300)),
        ]],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Smtp, TlsMode::Implicit, &p),
        false,
    );
    let err = SystemMail::default().check(&req).await.expect_err("plain");
    assert!(err.message.contains("TLS"), "{err}");
}

#[tokio::test]
async fn a_message_is_sent_with_the_dots_doubled_and_the_envelope_apart_from_the_headers() {
    let p = pki();
    let srv = serve(
        &p,
        vec![smtp_starttls_script(vec![
            e("AUTH PLAIN"),
            s("235 ok\r\n"),
            e("MAIL FROM:<monitor@example.org>"),
            s("250 ok\r\n"),
            e("RCPT TO:<monitor@example.org>"),
            s("250 ok\r\n"),
            e("DATA"),
            s("354 go ahead\r\n"),
            Collect,
            s("250 2.0.0 Ok: queued as ABC123\r\n"),
            e("QUIT"),
            s("221 bye\r\n"),
        ])],
    )
    .await;
    let req = SubmitRequest {
        endpoint: endpoint(&srv, MailProtocol::Smtp, TlsMode::StartTls, &p),
        login: Some(login()),
        helo_name: Some("probe.example.test".to_owned()),
        from: "monitor@example.org".to_owned(),
        to: vec!["monitor@example.org".to_owned()],
        message: b"Subject: probeward-rt-1\n\n.leading dot\nplain\n".to_vec(),
    };
    let r = SystemMail::default().submit(&req).await.expect("submit");
    assert!(r.reply.contains("queued as ABC123"), "{}", r.reply);
    srv.check();
    assert_eq!(
        srv.collected.lock().expect("lock").clone(),
        [
            "Subject: probeward-rt-1\r\n",
            "\r\n",
            "..leading dot\r\n",
            "plain\r\n"
        ]
    );
    // An address that could end the command is refused before anything is sent.
    let mut bad = req.clone();
    bad.from = "a@b>\r\nRCPT TO:<x@y".to_owned();
    let err = SystemMail::default()
        .submit(&bad)
        .await
        .expect_err("bad address");
    assert_eq!(err.kind, FailureKind::Config);
}

#[tokio::test]
async fn a_refused_recipient_is_reported_with_its_answer() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("220 hi\r\n"),
            e("EHLO"),
            s("250 hi\r\n"),
            e("MAIL FROM"),
            s("250 ok\r\n"),
            e("RCPT TO"),
            s("554 5.7.1 Relay access denied\r\n"),
        ]],
    )
    .await;
    let req = SubmitRequest {
        endpoint: endpoint(&srv, MailProtocol::Smtp, TlsMode::Plain, &p),
        login: None,
        helo_name: None,
        from: "a@example.org".to_owned(),
        to: vec!["b@example.net".to_owned()],
        message: b"Subject: x\n\nbody\n".to_vec(),
    };
    let err = SystemMail::default()
        .submit(&req)
        .await
        .expect_err("refused");
    assert!(
        err.message.contains("554") && err.message.contains("recipient"),
        "{err}"
    );
}

// IMAP ------------------------------------------------------------------------------------------

const IMAP_GREETING: &str =
    "* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN UIDPLUS] Dovecot ready.\r\n";

fn imap_open_script() -> Vec<Step> {
    vec![
        s(IMAP_GREETING),
        e("pw1 CAPABILITY"),
        s(
            "* CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN UIDPLUS\r\npw1 OK Pre-login capabilities listed\r\n",
        ),
        e("pw2 AUTHENTICATE PLAIN AGxvZ2luAHNlY3JldA=="),
        s("pw2 OK Logged in\r\n"),
    ]
}

#[tokio::test]
async fn imap_signs_in_and_counts_a_mailbox() {
    let p = pki();
    let mut script = imap_open_script();
    script.extend([
        e("pw3 STATUS \"INBOX\" (MESSAGES)"),
        s("* STATUS \"INBOX\" (MESSAGES 5)\r\npw3 OK Status completed\r\n"),
        e("pw4 LOGOUT"),
        s("* BYE bye\r\npw4 OK Logout completed\r\n"),
    ]);
    let srv = serve(&p, vec![script]).await;
    let mut req = check_req(endpoint(&srv, MailProtocol::Imap, TlsMode::Plain, &p), true);
    req.mailbox = Some("INBOX".to_owned());
    let c = SystemMail::default().check(&req).await.expect("check");
    assert_eq!(c.greeting, "Dovecot ready.");
    assert_eq!(c.messages, Some(5));
    assert!(c.authenticated);
    srv.check();
}

#[tokio::test]
async fn imap_without_sasl_uses_login_and_a_rejected_login_is_an_auth_failure() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("* OK IMAP ready\r\n"),
            e("pw1 CAPABILITY"),
            s("* CAPABILITY IMAP4rev1\r\npw1 OK done\r\n"),
            e("pw2 LOGIN \"login\" \"secret\""),
            s("pw2 NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"),
        ]],
    )
    .await;
    let req = check_req(endpoint(&srv, MailProtocol::Imap, TlsMode::Plain, &p), true);
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("rejected");
    assert_eq!(err.kind, FailureKind::AuthFailed);
    assert!(!err.message.contains("secret"), "{err}");
    srv.check();
}

#[tokio::test]
async fn imap_login_is_refused_while_the_server_says_it_is_disabled() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("* OK IMAP ready\r\n"),
            e("pw1 CAPABILITY"),
            s("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\npw1 OK done\r\n"),
        ]],
    )
    .await;
    let req = check_req(endpoint(&srv, MailProtocol::Imap, TlsMode::Plain, &p), true);
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("disabled");
    assert!(err.message.contains("LOGINDISABLED"), "{err}");
}

#[tokio::test]
async fn imap_upgrades_with_starttls() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s(IMAP_GREETING),
            e("pw1 CAPABILITY"),
            s("* CAPABILITY IMAP4rev1 STARTTLS\r\npw1 OK done\r\n"),
            e("pw2 STARTTLS"),
            s("pw2 OK Begin TLS negotiation now.\r\n"),
            Tls,
            e("pw3 CAPABILITY"),
            s("* CAPABILITY IMAP4rev1\r\npw3 OK done\r\n"),
            e("pw4 LOGOUT"),
            s("pw4 OK bye\r\n"),
        ]],
    )
    .await;
    let req = check_req(
        endpoint(&srv, MailProtocol::Imap, TlsMode::StartTls, &p),
        false,
    );
    let c = SystemMail::default().check(&req).await.expect("check");
    assert!(!c.chain.is_empty());
    srv.check();
}

#[tokio::test]
async fn an_imap_session_finds_reads_literals_and_deletes_only_what_it_was_given() {
    let p = pki();
    let subject = |tag: &str| format!("Subject: {tag}\r\n\r\n");
    let (a, b) = (
        subject("probeward-rt-1-aaaa"),
        subject("probeward-rt-2-bbbb"),
    );
    let mut script = imap_open_script();
    script.extend([
        e("pw3 SELECT \"INBOX\""),
        s("* 2 EXISTS\r\npw3 OK [READ-WRITE] Select completed\r\n"),
        e("pw4 UID SEARCH SUBJECT \"probeward-rt-\""),
        s("* SEARCH 4 9\r\npw4 OK Search completed\r\n"),
        e("pw5 UID FETCH 4,9 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])"),
        s(&format!(
            "* 1 FETCH (UID 4 BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{a})\r\n\
             * 2 FETCH (UID 9 BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{b})\r\npw5 OK Fetch completed\r\n",
            a.len(),
            b.len()
        )),
        e("pw6 UID STORE 4 +FLAGS.SILENT (\\Deleted)"),
        s("pw6 OK Store completed\r\n"),
        e("pw7 UID EXPUNGE 4"),
        s("* 1 EXPUNGE\r\npw7 OK Expunge completed\r\n"),
        // The next look refreshes the mailbox first.
        e("pw8 NOOP"),
        s("pw8 OK Noop completed\r\n"),
        e("pw9 UID SEARCH"),
        s("* SEARCH\r\npw9 OK done\r\n"),
        e("pw10 LOGOUT"),
        s("pw10 OK bye\r\n"),
    ]);
    let srv = serve(&p, vec![script]).await;
    let req = MailboxRequest {
        endpoint: endpoint(&srv, MailProtocol::Imap, TlsMode::Plain, &p),
        login: login(),
        mailbox: "INBOX".to_owned(),
    };
    let mut session = SystemMail::default().open(&req).await.expect("open");
    let found = session.find("probeward-rt-").await.expect("find");
    assert_eq!(found.len(), 2);
    assert_eq!(
        (found[0].id.as_str(), found[0].subject.as_str()),
        ("4", "probeward-rt-1-aaaa")
    );
    assert_eq!(found[1].subject, "probeward-rt-2-bbbb");
    session
        .delete(&[found[0].id.clone()])
        .await
        .expect("delete");
    assert!(
        session
            .find("probeward-rt-")
            .await
            .expect("find")
            .is_empty()
    );
    // An id that is not a number never reaches the server.
    assert!(session.delete(&["4 +FLAGS".to_owned()]).await.is_err());
    session.close().await.expect("close");
    srv.check();
}

// POP3 ------------------------------------------------------------------------------------------

#[tokio::test]
async fn pop3_upgrades_with_stls_signs_in_and_counts() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("+OK Dovecot ready.\r\n"),
            e("CAPA"),
            s("+OK\r\nUSER\r\nSTLS\r\n.\r\n"),
            e("STLS"),
            s("+OK Begin TLS negotiation now.\r\n"),
            Tls,
            e("USER login"),
            s("+OK\r\n"),
            e("PASS secret"),
            s("+OK Logged in.\r\n"),
            e("STAT"),
            s("+OK 3 1234\r\n"),
            e("QUIT"),
            s("+OK Logging out.\r\n"),
        ]],
    )
    .await;
    let mut req = check_req(
        endpoint(&srv, MailProtocol::Pop3, TlsMode::StartTls, &p),
        true,
    );
    req.count_messages = true;
    let c = SystemMail::default().check(&req).await.expect("check");
    assert_eq!(c.greeting, "Dovecot ready.");
    assert_eq!(c.messages, Some(3));
    assert!(!c.chain.is_empty());
    srv.check();
}

#[tokio::test]
async fn pop3_reports_a_rejected_password() {
    let p = pki();
    let srv = serve(
        &p,
        vec![vec![
            s("+OK ready\r\n"),
            e("USER login"),
            s("+OK\r\n"),
            e("PASS secret"),
            s("-ERR [AUTH] Authentication failed.\r\n"),
        ]],
    )
    .await;
    let req = check_req(endpoint(&srv, MailProtocol::Pop3, TlsMode::Plain, &p), true);
    let err = SystemMail::default()
        .check(&req)
        .await
        .expect_err("rejected");
    assert_eq!(err.kind, FailureKind::AuthFailed);
    assert!(!err.message.contains("secret"), "{err}");
}

#[tokio::test]
async fn a_pop3_session_looks_again_by_signing_in_again_and_deletes_when_it_signs_out() {
    let p = pki();
    let sign_in = || {
        vec![
            s("+OK ready\r\n"),
            e("USER login"),
            s("+OK\r\n"),
            e("PASS secret"),
            s("+OK Logged in.\r\n"),
        ]
    };
    let mut first = sign_in(); // `open`
    first.extend([e("QUIT"), s("+OK bye\r\n")]);
    let mut second = sign_in(); // the first look
    second.extend([
        e("STAT"),
        s("+OK 2 100\r\n"),
        e("TOP 1 0"),
        s("+OK\r\nSubject: unrelated\r\n.\r\n"),
        e("TOP 2 0"),
        s("+OK\r\nFrom: a@b\r\nSubject: probeward-rt-9-cccc\r\n\r\n.\r\n"),
        e("DELE 2"),
        s("+OK Marked to be deleted.\r\n"),
        e("QUIT"),
        s("+OK Logging out, messages deleted.\r\n"),
    ]);
    let srv = serve(&p, vec![first, second]).await;
    let req = MailboxRequest {
        endpoint: endpoint(&srv, MailProtocol::Pop3, TlsMode::Plain, &p),
        login: login(),
        mailbox: String::new(),
    };
    let mut session = SystemMail::default().open(&req).await.expect("open");
    let found = session.find("probeward-rt-").await.expect("find");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "2");
    assert_eq!(found[0].subject, "probeward-rt-9-cccc");
    session.delete(&["2".to_owned()]).await.expect("delete");
    session.close().await.expect("close");
    srv.check();
}

#[test]
fn errors_name_nothing_secret() {
    let e = ProtoError::auth("the server rejected the login: 535");
    assert!(!e.to_string().contains("secret"));
    // The login type itself keeps its text out of Debug output.
    assert!(!format!("{:?}", login()).contains("secret"));
}
