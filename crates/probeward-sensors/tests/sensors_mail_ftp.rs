//! The SMTP, IMAP, POP3, mail round trip, FTP and SFTP sensors against scripted servers: what
//! they ask for, what they report, how they judge it and what they refuse when saved.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::proto::ftp::FtpSecurity;
use probeward_sensors::proto::mail::{MailProtocol, TlsMode};
use probeward_sensors::proto::remote::{RemoteFile, RemoteItem, RemoteTarget};
use probeward_sensors::testing::{
    FakeFtp, FakeMail, FakeSftp, Fakes, ftp_outcome, login, mail_check, snmp_v2c, ssh_password,
};
use probeward_sensors::{CredentialRequirement as Cred, PollOutput, ProtoError, Registry};
use rcgen::{CertificateParams, DnType, KeyPair, date_time_ymd};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

async fn run(kind: &str, params: Value, f: &Fakes, cred: Option<Credential>) -> PollOutput {
    build(kind, params).poll(&f.ctx(cred, at(0)), None).await
}

fn invalid(kind: &str, params: Value) -> String {
    Registry::new()
        .validate(kind, &params)
        .err()
        .unwrap_or_else(|| panic!("{kind} {params} should be refused"))
        .field
        .unwrap_or_default()
}

fn fakes_with_mail(check: Result<probeward_sensors::proto::mail::MailCheck, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.mail = Arc::new(FakeMail::new(check));
    f
}

// The three checks ------------------------------------------------------------------------------

#[tokio::test]
async fn smtp_reports_the_greeting_and_the_times() {
    let f = fakes_with_mail(Ok(mail_check("mail.example.org ESMTP ready", 41)));
    let out = run("smtp", json!({}), &f, None).await;
    assert_eq!(value(&out, "response_ms"), 41.0);
    assert_eq!(value(&out, "connect_ms"), 2.0);
    assert!(
        message(&out).contains("mail.example.org ESMTP ready"),
        "{}",
        message(&out)
    );
    assert_eq!(verdict(&out), None);
    assert_channels_declared("smtp", &out);
    let seen = f.mail.checks.lock().expect("lock");
    assert_eq!(seen[0].endpoint.addr.port(), 25);
    assert_eq!(seen[0].endpoint.protocol, MailProtocol::Smtp);
    assert_eq!(seen[0].endpoint.security, TlsMode::Plain);
    assert!(seen[0].login.is_none());
}

#[tokio::test]
async fn the_port_follows_the_way_the_connection_is_protected_unless_given() {
    for (kind, security, port, mode) in [
        ("smtp", "tls", 465, TlsMode::Implicit),
        ("smtp", "starttls", 25, TlsMode::StartTls),
        ("imap", "tls", 993, TlsMode::Implicit),
        ("imap", "none", 143, TlsMode::Plain),
        ("pop3", "tls", 995, TlsMode::Implicit),
        ("pop3", "starttls", 110, TlsMode::StartTls),
    ] {
        let f = fakes_with_mail(Ok(mail_check("hello", 5)));
        run(kind, json!({"security": security}), &f, None).await;
        let seen = f.mail.checks.lock().expect("lock");
        assert_eq!(seen[0].endpoint.addr.port(), port, "{kind} {security}");
        assert_eq!(seen[0].endpoint.security, mode, "{kind} {security}");
    }
    let f = fakes_with_mail(Ok(mail_check("hello", 5)));
    run(
        "smtp",
        json!({"security": "starttls", "port": 587}),
        &f,
        None,
    )
    .await;
    assert_eq!(
        f.mail.checks.lock().expect("lock")[0].endpoint.addr.port(),
        587
    );
}

#[tokio::test]
async fn a_greeting_without_the_expected_text_is_down_but_not_a_failure() {
    let f = fakes_with_mail(Ok(mail_check("other.example.org ESMTP", 10)));
    let out = run(
        "smtp",
        json!({"expect_banner": "mail.example.org"}),
        &f,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("does not contain"),
        "{}",
        message(&out)
    );
    let out = run("smtp", json!({"expect_banner": "other.example"}), &f, None).await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn signing_in_needs_the_login_credential_and_says_so() {
    let f = fakes_with_mail(Ok(mail_check("hi", 5)));
    let params = json!({"security": "starttls", "authenticate": true});
    let (kind, msg) = failure(&run("smtp", params.clone(), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("login credential"), "{msg}");
    let (kind, msg) = failure(&run("smtp", params.clone(), &f, Some(snmp_v2c())).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("snmp_v2c"), "{msg}");
    assert!(f.mail.checks.lock().expect("lock").is_empty());

    let mut ok = mail_check("hi", 5);
    ok.authenticated = true;
    let f = fakes_with_mail(Ok(ok));
    let out = run("smtp", params, &f, Some(login())).await;
    assert!(message(&out).contains("signed in"), "{}", message(&out));
    let seen = f.mail.checks.lock().expect("lock");
    assert!(seen[0].login.is_some());
    // What the request says about itself never shows the password.
    assert!(!format!("{:?}", seen[0]).contains("test-password"));
}

#[tokio::test]
async fn a_rejected_login_and_a_refused_connection_are_failures_of_their_kind() {
    let f = fakes_with_mail(Err(ProtoError::auth("the server rejected the login: 535")));
    let params = json!({"security": "tls", "authenticate": true});
    let (kind, _) = failure(&run("imap", params, &f, Some(login())).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    let f = fakes_with_mail(Err(ProtoError::unreachable("connect: connection refused")));
    let (kind, _) = failure(&run("pop3", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Unreachable);
}

#[tokio::test]
async fn imap_and_pop3_report_the_messages_they_were_asked_to_count() {
    let mut c = mail_check("Dovecot ready.", 60);
    c.authenticated = true;
    c.messages = Some(7);
    let f = fakes_with_mail(Ok(c));
    let imap = json!({"security": "tls", "authenticate": true, "mailbox": "INBOX"});
    let out = run("imap", imap, &f, Some(login())).await;
    assert_eq!(value(&out, "messages"), 7.0);
    assert!(message(&out).contains("7 message(s)"), "{}", message(&out));
    assert_channels_declared("imap", &out);
    let pop = json!({"security": "tls", "authenticate": true, "count_messages": true});
    let out = run("pop3", pop, &f, Some(login())).await;
    assert_eq!(value(&out, "messages"), 7.0);
    {
        let seen = f.mail.checks.lock().expect("lock");
        assert_eq!(seen[0].mailbox.as_deref(), Some("INBOX"));
        assert!(seen[1].count_messages);
    }
    // Without the parameters nothing is counted.
    run("imap", json!({}), &f, None).await;
    assert_eq!(f.mail.checks.lock().expect("lock")[2].mailbox, None);
}

fn self_signed(from: (i32, u8, u8), to: (i32, u8, u8)) -> Vec<u8> {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["mail.example.test".to_owned()]).expect("params");
    p.not_before = date_time_ymd(from.0, from.1, from.2);
    p.not_after = date_time_ymd(to.0, to.1, to.2);
    p.distinguished_name
        .push(DnType::CommonName, "mail.example.test");
    p.self_signed(&key).expect("cert").der().to_vec()
}

#[tokio::test]
async fn a_protected_connection_reports_how_long_its_certificate_lasts() {
    // The poll's clock is 2027-01-15.
    let mut c = mail_check("hi", 20);
    c.chain = vec![self_signed((2026, 1, 1), (2027, 2, 14))];
    c.tls_protocol = Some("TLSv1_3".into());
    let f = fakes_with_mail(Ok(c));
    let out = run("smtp", json!({"security": "starttls"}), &f, None).await;
    let days = value(&out, "cert_days_remaining");
    assert!((29.0..=31.0).contains(&days), "{days}");
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("TLS 1.3"), "{}", message(&out));
    assert_channels_declared("smtp", &out);

    let mut c = mail_check("hi", 20);
    c.chain = vec![self_signed((2025, 1, 1), (2026, 12, 1))];
    let f = fakes_with_mail(Ok(c));
    let out = run("imap", json!({"security": "tls"}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("expired"), "{}", message(&out));

    // The certificate can be left alone, and plain connections have none.
    let out = run(
        "imap",
        json!({"security": "tls", "check_certificate": false}),
        &f,
        None,
    )
    .await;
    assert!(!channels(&out).contains_key("cert_days_remaining"));
    assert_eq!(verdict(&out), None);
    let out = run(
        "imap",
        json!({}),
        &fakes_with_mail(Ok(mail_check("x", 1))),
        None,
    )
    .await;
    assert!(!channels(&out).contains_key("cert_days_remaining"));
}

#[tokio::test]
async fn the_certificate_rules_reach_the_client() {
    let f = fakes_with_mail(Ok(mail_check("hi", 5)));
    let pin = "ab".repeat(32);
    let params = json!({
        "security": "tls", "verify_tls": false, "tls_fingerprint": pin.to_uppercase(),
        "server_name": "mail.example.test"
    });
    run("smtp", params, &f, None).await;
    let seen = f.mail.checks.lock().expect("lock");
    let tls = &seen[0].endpoint.tls;
    assert!(!tls.verify);
    assert_eq!(tls.pin.as_deref(), Some(pin.as_str()));
    assert_eq!(tls.server_name.as_deref(), Some("mail.example.test"));
}

#[test]
fn what_would_leak_or_never_work_is_refused_when_saved() {
    // A password in the clear needs the administrator to say so.
    assert_eq!(
        invalid("smtp", json!({"authenticate": true})),
        "authenticate"
    );
    assert_eq!(
        invalid("imap", json!({"authenticate": true})),
        "authenticate"
    );
    assert_eq!(
        invalid("pop3", json!({"authenticate": true})),
        "authenticate"
    );
    let r = Registry::new();
    r.validate(
        "smtp",
        &json!({"authenticate": true, "allow_plaintext_login": true}),
    )
    .expect("allowed on purpose");
    r.validate("smtp", &json!({"authenticate": true, "security": "tls"}))
        .expect("protected");
    // Counting needs a login; a pin needs TLS.
    assert_eq!(invalid("imap", json!({"mailbox": "INBOX"})), "mailbox");
    assert_eq!(
        invalid("pop3", json!({"count_messages": true})),
        "count_messages"
    );
    assert_eq!(
        invalid("smtp", json!({"tls_fingerprint": "ab".repeat(32)})),
        "tls_fingerprint"
    );
    assert_eq!(
        invalid(
            "smtp",
            json!({"tls_fingerprint": "nope", "security": "tls"})
        ),
        "tls_fingerprint"
    );
    assert_eq!(invalid("smtp", json!({"port": 0})), "port");
    assert_eq!(
        invalid("smtp", json!({"expect_banner": ""})),
        "expect_banner"
    );
    assert_eq!(invalid("smtp", json!({"helo_name": "a b"})), "helo_name");
    assert_eq!(
        invalid("smtp", json!({"server_name": "a b", "security": "tls"})),
        "server_name"
    );
    assert_eq!(
        invalid(
            "imap",
            json!({"authenticate": true, "security": "tls", "mailbox": "in\nbox"})
        ),
        "mailbox"
    );
    assert_eq!(invalid("imap", json!({"bogus": 1})), "bogus");
}

#[test]
fn credentials_and_identities() {
    let r = Registry::new();
    for k in ["smtp", "imap", "pop3", "ftp"] {
        assert_eq!(r.required_credential(k), Some(Cred::OptionalLogin), "{k}");
    }
    assert_eq!(r.required_credential("mail_roundtrip"), Some(Cred::Login));
    assert_eq!(r.required_credential("sftp"), Some(Cred::Ssh));
    let id = |k: &str, p: Value| r.identity_key(k, &p).expect("identity");
    assert_eq!(id("smtp", json!({})), id("smtp", json!({"port": 25})));
    assert_ne!(id("smtp", json!({})), id("smtp", json!({"port": 587})));
    assert_ne!(
        id(
            "imap",
            json!({"mailbox": "A", "authenticate": true, "security": "tls"})
        ),
        id(
            "imap",
            json!({"mailbox": "B", "authenticate": true, "security": "tls"})
        )
    );
    assert_ne!(
        id(
            "ftp",
            json!({"anonymous": true, "item": "file", "path": "a"})
        ),
        id(
            "ftp",
            json!({"anonymous": true, "item": "file", "path": "b"})
        )
    );
}

// The round trip --------------------------------------------------------------------------------

fn roundtrip_params() -> Value {
    json!({"address": "monitor@example.org", "poll_interval_ms": 200})
}

fn roundtrip_fakes() -> Fakes {
    fakes_with_mail(Ok(mail_check("unused", 1)))
}

async fn roundtrip(f: &Fakes, params: Value, secs: i64) -> PollOutput {
    let mut ctx = f.ctx(Some(login()), at(secs));
    ctx.timeout = Duration::from_millis(2500);
    build("mail_roundtrip", params).poll(&ctx, None).await
}

#[tokio::test]
async fn a_message_that_arrives_is_found_timed_and_deleted() {
    let f = roundtrip_fakes();
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    assert!(value(&out, "roundtrip_ms") >= 0.0);
    assert_eq!(value(&out, "send_ms"), 30.0);
    assert_eq!(value(&out, "removed"), 0.0);
    assert_channels_declared("mail_roundtrip", &out);
    // Nothing of ours is left, and the session was ended so a POP3 server applies the deletion.
    assert!(f.mail.subjects().is_empty());
    let state = f.mail.mailbox.lock().expect("lock");
    assert_eq!(state.deleted.len(), 1);
    assert_eq!(state.closed, 1);
    drop(state);
    // The message was sent from and to the account, over submission with STARTTLS, and read back
    // over IMAPS.
    let sent = f.mail.submits.lock().expect("lock");
    assert_eq!(sent[0].from, "monitor@example.org");
    assert_eq!(sent[0].to, ["monitor@example.org"]);
    assert_eq!(sent[0].endpoint.addr.port(), 587);
    assert_eq!(sent[0].endpoint.security, TlsMode::StartTls);
    let text = String::from_utf8_lossy(&sent[0].message).into_owned();
    assert!(
        text.contains("Subject: probeward-roundtrip-1800000000-"),
        "{text}"
    );
    assert!(text.contains("Auto-Submitted: auto-generated"), "{text}");
    let opened = f.mail.opens.lock().expect("lock");
    assert_eq!(opened[0].endpoint.protocol, MailProtocol::Imap);
    assert_eq!(opened[0].endpoint.addr.port(), 993);
    assert_eq!(opened[0].endpoint.security, TlsMode::Implicit);
    assert_eq!(opened[0].mailbox, "INBOX");
}

#[tokio::test]
async fn a_message_that_is_late_is_waited_for() {
    let f = roundtrip_fakes();
    *f.mail.deliver_after_finds.lock().expect("lock") = Some(3);
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    assert!(value(&out, "delivery_ms") >= 400.0, "{:?}", channels(&out));
    assert!(f.mail.subjects().is_empty());
}

#[tokio::test]
async fn a_message_that_never_arrives_times_out_cleanly() {
    let f = roundtrip_fakes();
    *f.mail.deliver_after_finds.lock().expect("lock") = None;
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Timeout);
    assert!(
        msg.contains("accepted") && msg.contains("did not appear"),
        "{msg}"
    );
    // The session was still ended, so nothing stays locked.
    assert_eq!(f.mail.mailbox.lock().expect("lock").closed, 1);
}

#[tokio::test]
async fn a_message_that_shows_only_at_the_final_look_is_deleted_all_the_same() {
    let f = roundtrip_fakes();
    // Looks: one to clear out old messages, one in the loop, then the final one. The loop ends
    // after its first look because the next would be past the wait.
    *f.mail.deliver_after_finds.lock().expect("lock") = Some(2);
    let mut p = roundtrip_params();
    p["poll_interval_ms"] = json!(10_000);
    let out = roundtrip(&f, p, 0).await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    assert!(f.mail.subjects().is_empty());
    assert_eq!(f.mail.mailbox.lock().expect("lock").deleted.len(), 1);
}

#[tokio::test]
async fn leftovers_of_failed_runs_are_deleted_and_fresh_ones_are_not() {
    let f = roundtrip_fakes();
    // Two hours old, an hour old, and ten seconds old (another run in progress).
    f.mail.leave("probeward-roundtrip-1799992800-00000001");
    f.mail.leave("probeward-roundtrip-1799996400-00000002");
    f.mail.leave("probeward-roundtrip-1799999990-00000003");
    // Not made by the sensor at all, so nothing to do with it.
    f.mail.leave("Re: lunch");
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    assert_eq!(value(&out, "removed"), 2.0);
    assert_eq!(
        f.mail.subjects(),
        ["probeward-roundtrip-1799999990-00000003", "Re: lunch"]
    );
    assert!(message(&out).contains("removed 2 old"), "{}", message(&out));

    // A tag whose time cannot be read is old by definition.
    let f = roundtrip_fakes();
    f.mail.leave("probeward-roundtrip-garbage");
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    assert_eq!(value(&out, "removed"), 1.0);
}

#[tokio::test]
async fn leftovers_are_removed_also_when_the_new_message_never_arrives() {
    let f = roundtrip_fakes();
    *f.mail.deliver_after_finds.lock().expect("lock") = None;
    f.mail.leave("probeward-roundtrip-1799992800-00000001");
    let out = roundtrip(&f, roundtrip_params(), 0).await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    assert!(f.mail.subjects().is_empty());
}

#[tokio::test]
async fn failures_before_the_message_is_sent_say_where_they_happened() {
    let f = roundtrip_fakes();
    *f.mail.open_error.lock().expect("lock") =
        Some(ProtoError::auth("the server rejected the login"));
    let (kind, _) = failure(&roundtrip(&f, roundtrip_params(), 0).await);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(f.mail.submits.lock().expect("lock").is_empty());

    let f = roundtrip_fakes();
    *f.mail.submit_error.lock().expect("lock") =
        Some(ProtoError::protocol("SMTP refused the sender: 554"));
    let (kind, msg) = failure(&roundtrip(&f, roundtrip_params(), 0).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("554"), "{msg}");
    assert_eq!(f.mail.mailbox.lock().expect("lock").closed, 1);
}

#[tokio::test]
async fn pop3_can_read_the_message_back_and_the_login_is_required() {
    let f = roundtrip_fakes();
    let mut p = roundtrip_params();
    p["retrieval"] = json!("pop3");
    let out = roundtrip(&f, p.clone(), 0).await;
    assert!(value(&out, "roundtrip_ms") >= 0.0);
    {
        let opened = f.mail.opens.lock().expect("lock");
        assert_eq!(opened[0].endpoint.protocol, MailProtocol::Pop3);
        assert_eq!(opened[0].endpoint.addr.port(), 995);
    }
    let (kind, _) = failure(
        &build("mail_roundtrip", p)
            .poll(&f.ctx(None, at(0)), None)
            .await,
    );
    assert_eq!(kind, FailureKind::Config);
}

#[test]
fn the_round_trip_refuses_what_could_hurt_a_mailbox() {
    let ok = roundtrip_params();
    Registry::new()
        .validate("mail_roundtrip", &ok)
        .expect("valid");
    let with = |k: &str, v: Value| {
        let mut p = ok.clone();
        p[k] = v;
        p
    };
    assert_eq!(invalid("mail_roundtrip", json!({})), "address");
    for (field, value) in [
        ("address", json!("no-at-sign")),
        ("address", json!("a@b\r\nRCPT TO:<x@y>")),
        ("subject_prefix", json!("")),
        ("subject_prefix", json!("has space")),
        ("subject_prefix", json!("a".repeat(65))),
        ("cleanup_after_secs", json!(30)),
        ("poll_interval_ms", json!(10)),
        ("poll_interval_ms", json!(60_000)),
        ("smtp_port", json!(0)),
        ("retrieval_port", json!(0)),
        ("smtp_security", json!("none")),
        ("retrieval_security", json!("none")),
        ("mailbox", json!("")),
        ("tls_fingerprint", json!("zz")),
    ] {
        assert_eq!(
            invalid("mail_roundtrip", with(field, value.clone())),
            field,
            "{field}"
        );
    }
    Registry::new()
        .validate(
            "mail_roundtrip",
            &json!({"address": "a@b.c", "smtp_security": "none", "retrieval_security": "none",
                    "allow_plaintext_login": true}),
        )
        .expect("on purpose");
}

// FTP -------------------------------------------------------------------------------------------

fn file(name: &str, size: u64, modified: i64) -> RemoteFile {
    RemoteFile {
        name: name.into(),
        size: Some(size),
        modified: Some(modified),
        is_dir: false,
    }
}

fn fakes_with_ftp(item: RemoteItem) -> Fakes {
    let mut f = Fakes::new();
    f.ftp = Arc::new(FakeFtp::new(Ok(ftp_outcome(item))));
    f
}

#[tokio::test]
async fn ftp_signs_in_and_reports_the_times() {
    let f = fakes_with_ftp(RemoteItem::Nothing);
    let out = run("ftp", json!({"security": "starttls"}), &f, Some(login())).await;
    assert_eq!(value(&out, "login_ms"), 12.0);
    assert_eq!(value(&out, "response_ms"), 40.0);
    assert!(!channels(&out).contains_key("exists"));
    assert_channels_declared("ftp", &out);
    let seen = f.ftp.seen.lock().expect("lock");
    assert_eq!(seen[0].addr.port(), 21);
    assert_eq!(seen[0].security, FtpSecurity::Explicit);
    assert!(seen[0].passive);
    assert_eq!(seen[0].target, RemoteTarget::Nothing);
    assert!(!format!("{:?}", seen[0]).contains("test-password"));
}

#[tokio::test]
async fn ftp_signs_in_as_anonymous_without_a_credential() {
    let f = fakes_with_ftp(RemoteItem::Nothing);
    let out = run("ftp", json!({"anonymous": true}), &f, None).await;
    assert!(message(&out).contains("anonymous"), "{}", message(&out));
    assert!(f.ftp.seen.lock().expect("lock")[0].login.is_none());
    // Otherwise the credential is needed.
    let (kind, msg) = failure(&run("ftp", json!({"security": "tls"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("login credential"), "{msg}");
    let f = fakes_with_ftp(RemoteItem::Nothing);
    run("ftp", json!({"security": "tls"}), &f, Some(login())).await;
    let seen = f.ftp.seen.lock().expect("lock");
    assert_eq!(seen[0].addr.port(), 990);
    assert_eq!(seen[0].security, FtpSecurity::Implicit);
}

#[tokio::test]
async fn ftp_reads_a_file_and_dates_it_against_the_poll_clock() {
    let now = at(0).timestamp();
    let f = fakes_with_ftp(RemoteItem::File(Some(file(
        "file-1d.txt",
        13,
        now - 86_400,
    ))));
    let params = json!({"security": "starttls", "item": "file", "path": "files/file-1d.txt"});
    let out = run("ftp", params, &f, Some(login())).await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "size_bytes"), 13.0);
    assert_eq!(value(&out, "age_s"), 86_400.0);
    assert!(message(&out).contains("13 B"), "{}", message(&out));
    assert_channels_declared("ftp", &out);
    assert_eq!(
        f.ftp.seen.lock().expect("lock")[0].target,
        RemoteTarget::File("files/file-1d.txt".into())
    );
}

#[tokio::test]
async fn a_missing_file_is_a_reading_not_a_failure() {
    let f = fakes_with_ftp(RemoteItem::File(None));
    let params = json!({"anonymous": true, "item": "file", "path": "nightly.bak"});
    let out = run("ftp", params, &f, None).await;
    assert_eq!(value(&out, "exists"), 0.0);
    assert!(is_unknown(&out, "age_s"));
    assert!(
        message(&out).contains("does not exist"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn ftp_counts_the_files_of_a_folder_with_a_filter() {
    let now = at(0).timestamp();
    let f = fakes_with_ftp(RemoteItem::Folder(Some(vec![
        file("file-0d.txt", 12, now - 30),
        file("file-1d.txt", 12, now - 86_400),
        file("file-7d.txt", 12, now - 7 * 86_400),
        file("file-30d.log", 12, now - 30 * 86_400),
    ])));
    let params = json!({"anonymous": true, "item": "folder", "path": "files", "filter": "*.txt"});
    let out = run("ftp", params, &f, None).await;
    assert_eq!(value(&out, "file_count"), 3.0);
    assert_eq!(value(&out, "size_bytes"), 36.0);
    assert_eq!(value(&out, "age_s"), 30.0);
    let f = fakes_with_ftp(RemoteItem::Folder(None));
    let out = run(
        "ftp",
        json!({"anonymous": true, "item": "folder", "path": "gone"}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&out, "exists"), 0.0);
    assert_eq!(value(&out, "file_count"), 0.0);
}

#[tokio::test]
async fn a_folder_named_as_a_file_is_a_configuration_failure() {
    let f = fakes_with_ftp(RemoteItem::File(Some(RemoteFile {
        name: "files".into(),
        size: None,
        modified: None,
        is_dir: true,
    })));
    let params = json!({"anonymous": true, "item": "file", "path": "files"});
    let (kind, msg) = failure(&run("ftp", params, &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("is a folder"), "{msg}");
}

#[tokio::test]
async fn ftp_failures_keep_their_kind() {
    let mut f = Fakes::new();
    f.ftp = Arc::new(FakeFtp::new(Err(ProtoError::auth(
        "the server rejected the login",
    ))));
    let (kind, _) = failure(&run("ftp", json!({"anonymous": true}), &f, None).await);
    assert_eq!(kind, FailureKind::AuthFailed);
}

#[tokio::test]
async fn an_ftps_connection_reports_its_certificate() {
    let mut o = ftp_outcome(RemoteItem::Nothing);
    o.chain = vec![self_signed((2026, 1, 1), (2027, 2, 14))];
    let mut f = Fakes::new();
    f.ftp = Arc::new(FakeFtp::new(Ok(o)));
    let out = run("ftp", json!({"security": "starttls"}), &f, Some(login())).await;
    let days = value(&out, "cert_days_remaining");
    assert!((29.0..=31.0).contains(&days), "{days}");
}

#[test]
fn ftp_refuses_what_would_leak_or_cannot_work() {
    assert_eq!(invalid("ftp", json!({})), "security");
    let r = Registry::new();
    r.validate("ftp", &json!({"anonymous": true}))
        .expect("anonymous needs no protection");
    r.validate("ftp", &json!({"security": "starttls"}))
        .expect("protected");
    assert_eq!(
        invalid("ftp", json!({"anonymous": true, "item": "file"})),
        "path"
    );
    assert_eq!(
        invalid("ftp", json!({"anonymous": true, "path": "x"})),
        "item"
    );
    assert_eq!(
        invalid(
            "ftp",
            json!({"anonymous": true, "item": "file", "path": "x", "filter": "*"})
        ),
        "filter"
    );
    assert_eq!(
        invalid(
            "ftp",
            json!({"anonymous": true, "item": "folder", "path": "x\r\nDELE y"})
        ),
        "path"
    );
    assert_eq!(
        invalid("ftp", json!({"anonymous": true, "port": 0})),
        "port"
    );
    assert_eq!(
        invalid(
            "ftp",
            json!({"tls_fingerprint": "ab".repeat(32), "anonymous": true})
        ),
        "tls_fingerprint"
    );
}

// SFTP ------------------------------------------------------------------------------------------

fn fakes_with_sftp(item: Result<RemoteItem, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.sftp = Arc::new(FakeSftp::new("SHA256:one", item));
    f
}

#[tokio::test]
async fn sftp_signs_in_with_the_ssh_credential_and_records_the_host_key() {
    let f = fakes_with_sftp(Ok(RemoteItem::Nothing));
    let out = run("sftp", json!({}), &f, Some(ssh_password())).await;
    assert_eq!(value(&out, "login_ms"), 25.0);
    assert_eq!(value(&out, "connect_ms"), 5.0);
    assert_channels_declared("sftp", &out);
    assert_eq!(out.state, Some(json!({"host_key": "SHA256:one"})));
    let seen = f.sftp.seen.lock().expect("lock");
    assert_eq!(seen[0].addr.port(), 22);
    assert_eq!(seen[0].expected_host_key, None);
    assert!(!format!("{:?}", seen[0]).contains("test-password"));
}

#[tokio::test]
async fn sftp_refuses_a_changed_host_key_and_keeps_the_recorded_one() {
    let f = fakes_with_sftp(Ok(RemoteItem::Nothing));
    let first = run("sftp", json!({}), &f, Some(ssh_password())).await;
    f.sftp.set_host_key("SHA256:two");
    let out = build("sftp", json!({}))
        .poll(&f.ctx(Some(ssh_password()), at(60)), first.state.clone())
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("host key changed"), "{msg}");
    assert_eq!(out.state, first.state);
}

#[tokio::test]
async fn sftp_needs_an_ssh_credential() {
    let f = fakes_with_sftp(Ok(RemoteItem::Nothing));
    let (kind, _) = failure(&run("sftp", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    let (kind, msg) = failure(&run("sftp", json!({}), &f, Some(login())).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("login"), "{msg}");
    assert!(f.sftp.seen.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn sftp_reads_files_and_folders_like_ftp_does() {
    let now = at(0).timestamp();
    let f = fakes_with_sftp(Ok(RemoteItem::Folder(Some(vec![
        file("file-0d.txt", 12, now - 60),
        file("file-7d.txt", 12, now - 7 * 86_400),
    ]))));
    let params = json!({"item": "folder", "path": "files"});
    let out = run("sftp", params, &f, Some(ssh_password())).await;
    assert_eq!(value(&out, "file_count"), 2.0);
    assert_eq!(value(&out, "age_s"), 60.0);
    assert_eq!(
        f.sftp.seen.lock().expect("lock")[0].target,
        RemoteTarget::Folder("files".into())
    );
    let f = fakes_with_sftp(Ok(RemoteItem::File(None)));
    let params = json!({"item": "file", "path": "files/nightly.bak"});
    let out = run("sftp", params, &f, Some(ssh_password())).await;
    assert_eq!(value(&out, "exists"), 0.0);
    assert_channels_declared("sftp", &out);
}

#[test]
fn sftp_checks_its_parameters() {
    assert_eq!(invalid("sftp", json!({"port": 0})), "port");
    assert_eq!(invalid("sftp", json!({"item": "file"})), "path");
    assert_eq!(
        invalid("sftp", json!({"item": "file", "path": "a", "filter": "*"})),
        "filter"
    );
}
