//! The mail and file transfer sensors against real servers.
//!
//! Each group runs only when its variables are set, and prints one line saying so when they are
//! not. Nothing here changes a server beyond what the sensors do themselves: the round trip
//! sends tagged messages to the test account and deletes them again.
//!
//! Mail (`smtp`, `imap`, `pop3`, `mail_roundtrip`):
//! - `PROBEWARD_TEST_MAIL_HOST`: the server's address.
//! - `PROBEWARD_TEST_MAIL_NAME`: the name its certificate carries, sent as the TLS server name.
//! - `PROBEWARD_TEST_MAIL_USER`, `PROBEWARD_TEST_MAIL_PASSWORD`: an account on it.
//! - `PROBEWARD_TEST_MAIL_ADDRESS`: that account's mail address.
//! - `PROBEWARD_TEST_MAIL_CA_FILE`: the PEM file of the authority that issued the certificate.
//!
//! FTP (`ftp`): `PROBEWARD_TEST_FTP_HOST`, `_NAME`, `_USER`, `_PASSWORD`, `_CA_FILE` the same way,
//! and `PROBEWARD_TEST_FTP_FOLDER`, a folder of the account with files that are 0, 1, 7 and 30
//! days old, named `file-<n>d.txt`.
//!
//! SFTP (`sftp`): `PROBEWARD_TEST_SFTP_HOST`, `_USER`, `_PASSWORD` and `PROBEWARD_TEST_SFTP_FOLDER`
//! the same way. The account may be chrooted and limited to SFTP.

mod common;

use base64::Engine as _;
use chrono::Utc;
use common::{channels, failure, message, value, verdict};
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::proto::Clients;
use probeward_sensors::proto::ftp::SystemFtp;
use probeward_sensors::proto::login::Login;
use probeward_sensors::proto::mail::{
    MailClient, MailEndpoint, MailProtocol, SubmitRequest, SystemMail, TlsMode,
};
use probeward_sensors::proto::tls::TlsPolicy;
use probeward_sensors::{PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

struct Server {
    ip: IpAddr,
    name: String,
    user: String,
    password: String,
    ca: Vec<u8>,
    extra: String,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The first certificate of a PEM file, DER encoded.
fn pem_to_der(path: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let body: String = text
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `extra` is the one variable that differs between the groups: the mail address, or the folder.
fn server(test: &str, group: &str, extra: &str, needs_ca: bool) -> Option<Server> {
    let get = |s: &str| var(&format!("PROBEWARD_TEST_{group}_{s}"));
    let (Some(host), Some(user), Some(password)) = (get("HOST"), get("USER"), get("PASSWORD"))
    else {
        println!("{test}: PROBEWARD_TEST_{group}_HOST/USER/PASSWORD not set, live test not run");
        return None;
    };
    let extra_value = get(extra);
    let Some(extra_value) = extra_value else {
        println!("{test}: PROBEWARD_TEST_{group}_{extra} not set, live test not run");
        return None;
    };
    let ca = if needs_ca {
        let Some(ca) = get("CA_FILE") else {
            println!("{test}: PROBEWARD_TEST_{group}_CA_FILE not set, live test not run");
            return None;
        };
        pem_to_der(&ca)
    } else {
        Vec::new()
    };
    Some(Server {
        ip: host.parse().expect("the host variable is an IP address"),
        name: get("NAME").unwrap_or_default(),
        user,
        password,
        ca,
        extra: extra_value,
    })
}

fn clients(s: &Server) -> Clients {
    let mut c = Clients::system();
    if !s.ca.is_empty() {
        c.mail = Arc::new(SystemMail {
            extra_roots: vec![s.ca.clone()],
        });
        c.ftp = Arc::new(SystemFtp {
            extra_roots: vec![s.ca.clone()],
        });
    }
    c
}

fn ctx(s: &Server, credential: Credential, secs: u64) -> PollContext {
    PollContext {
        target: PollTarget {
            address: s.ip,
            hostname: None,
        },
        credential: Some(credential),
        timeout: Duration::from_secs(secs),
        now: Utc::now(),
        clients: clients(s),
    }
}

fn login(s: &Server, password: &str) -> Credential {
    Credential::Login {
        username: s.user.clone(),
        password: password.to_owned(),
    }
}

async fn poll(s: &Server, kind: &str, params: Value, credential: Credential) -> PollOutput {
    Registry::new()
        .build(kind, &params)
        .unwrap_or_else(|e| panic!("{kind}: {e}"))
        .poll(&ctx(s, credential, 20), None)
        .await
}

/// `label` is the sensor kind, optionally followed by a few words about the case.
fn ok(label: &str, out: &PollOutput) {
    let kind = label.split(' ').next().unwrap_or(label);
    assert!(out.outcome.is_ok(), "{label}: {:?}", out.outcome);
    common::assert_channels_declared(kind, out);
    println!("{label}: {} {:?}", message(out), channels(out));
}

fn tls_params(s: &Server, mut p: Value) -> Value {
    p["server_name"] = json!(s.name);
    p
}

// Mail ------------------------------------------------------------------------------------------

const MAIL: &str = "ADDRESS";

#[tokio::test]
async fn smtp_imap_and_pop3_check_every_way_of_connecting() {
    let Some(s) = server("smtp_imap_pop3", "MAIL", MAIL, true) else {
        return;
    };
    let cases: [(&str, Value); 9] = [
        ("smtp", json!({"security": "none"})),
        ("smtp", json!({"security": "starttls"})),
        ("smtp", json!({"security": "tls", "authenticate": true})),
        (
            "smtp",
            json!({"security": "starttls", "port": 587, "authenticate": true}),
        ),
        (
            "imap",
            json!({"security": "starttls", "authenticate": true, "mailbox": "INBOX"}),
        ),
        (
            "imap",
            json!({"security": "tls", "authenticate": true, "mailbox": "INBOX"}),
        ),
        (
            "pop3",
            json!({"security": "starttls", "authenticate": true, "count_messages": true}),
        ),
        (
            "pop3",
            json!({"security": "tls", "authenticate": true, "count_messages": true}),
        ),
        (
            "imap",
            json!({"security": "none", "expect_banner": "Dovecot"}),
        ),
    ];
    for (kind, params) in cases {
        let out = poll(
            &s,
            kind,
            tls_params(&s, params.clone()),
            login(&s, &s.password),
        )
        .await;
        println!("{kind} {params}");
        ok(kind, &out);
        assert_eq!(verdict(&out), None, "{kind} {params}: {}", message(&out));
        if params["security"] != "none" {
            let days = value(&out, "cert_days_remaining");
            assert!(days > 1.0, "{kind}: {days}");
        }
        if params.get("mailbox").is_some() || params.get("count_messages").is_some() {
            assert!(value(&out, "messages") >= 0.0);
        }
    }
}

#[tokio::test]
async fn mail_failures_say_what_is_wrong() {
    let Some(s) = server("mail_failures", "MAIL", MAIL, true) else {
        return;
    };
    // A wrong password.
    for (kind, params) in [
        (
            "smtp",
            json!({"security": "starttls", "port": 587, "authenticate": true}),
        ),
        ("imap", json!({"security": "tls", "authenticate": true})),
        ("pop3", json!({"security": "tls", "authenticate": true})),
    ] {
        let out = poll(
            &s,
            kind,
            tls_params(&s, params),
            login(&s, "not-the-password"),
        )
        .await;
        let (k, msg) = failure(&out);
        assert_eq!(k, FailureKind::AuthFailed, "{kind}: {msg}");
        assert!(
            !msg.contains("not-the-password") && !msg.contains(&s.password),
            "{msg}"
        );
        println!("{kind}, wrong password: {msg}");
    }
    // The name the certificate does not carry, and an authority nobody trusts.
    let wrong = json!({"security": "tls", "server_name": "other.example.test"});
    let (k, msg) = failure(&poll(&s, "imap", wrong, login(&s, &s.password)).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(msg.contains("not valid for the name used"), "{msg}");
    assert!(msg.contains("fingerprint"), "{msg}");
    println!("wrong name: {msg}");
    let mut no_ca = ctx(&s, login(&s, &s.password), 20);
    no_ca.clients = Clients::system();
    let out = Registry::new()
        .build("smtp", &tls_params(&s, json!({"security": "starttls"})))
        .expect("sensor")
        .poll(&no_ca, None)
        .await;
    let (k, msg) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(msg.contains("not trusted"), "{msg}");
    println!("untrusted authority: {msg}");
    // Pinning the certificate the server presents works without any authority, and another
    // fingerprint is refused with both shown.
    let fingerprint = msg
        .split("fingerprint ")
        .nth(1)
        .and_then(|t| t.split(';').next())
        .expect("fingerprint in message")
        .to_owned();
    let pinned = json!({"security": "starttls", "tls_fingerprint": fingerprint,
                        "server_name": s.name});
    let out = Registry::new()
        .build("smtp", &pinned)
        .expect("sensor")
        .poll(&no_ca, None)
        .await;
    println!("pinned:");
    ok("smtp", &out);
    let other = json!({"security": "starttls", "tls_fingerprint": "ab".repeat(32),
                       "server_name": s.name});
    let out = Registry::new()
        .build("smtp", &other)
        .expect("sensor")
        .poll(&no_ca, None)
        .await;
    let (k, msg) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        msg.contains("pinned") && msg.contains("update tls_fingerprint"),
        "{msg}"
    );
    println!("wrong pin: {msg}");
    // A port that speaks something else.
    let (k, msg) = failure(
        &poll(
            &s,
            "imap",
            json!({"security": "tls", "port": 143, "server_name": s.name}),
            login(&s, &s.password),
        )
        .await,
    );
    assert_eq!(k, FailureKind::Protocol);
    println!("TLS to a plain port: {msg}");
    // A greeting that is not the one expected.
    let out = poll(
        &s,
        "smtp",
        json!({"expect_banner": "no such server"}),
        login(&s, &s.password),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
}

async fn messages_in_inbox(s: &Server) -> f64 {
    let out = poll(
        s,
        "imap",
        tls_params(
            s,
            json!({"security": "tls", "authenticate": true, "mailbox": "INBOX"}),
        ),
        login(s, &s.password),
    )
    .await;
    value(&out, "messages")
}

#[tokio::test]
async fn the_round_trip_over_imap_and_pop3_leaves_nothing_behind() {
    let Some(s) = server("mail_roundtrip", "MAIL", MAIL, true) else {
        return;
    };
    let before = messages_in_inbox(&s).await;
    for retrieval in ["imap", "pop3"] {
        for _ in 0..2 {
            let params = tls_params(
                &s,
                json!({"address": s.extra, "retrieval": retrieval, "poll_interval_ms": 300}),
            );
            let mut c = ctx(&s, login(&s, &s.password), 40);
            c.now = Utc::now();
            let out = Registry::new()
                .build("mail_roundtrip", &params)
                .expect("sensor")
                .poll(&c, None)
                .await;
            println!("round trip, read back over {retrieval}");
            ok("mail_roundtrip", &out);
            assert!(value(&out, "roundtrip_ms") > 0.0);
        }
    }
    assert_eq!(messages_in_inbox(&s).await, before, "the mailbox grew");
}

#[tokio::test]
async fn the_round_trip_clears_out_what_failed_runs_left() {
    let Some(s) = server("mail_roundtrip_cleanup", "MAIL", MAIL, true) else {
        return;
    };
    let before = messages_in_inbox(&s).await;
    // Two leftovers from two hours ago, put there the way a failed run would have.
    let old = Utc::now().timestamp() - 7200;
    let mail = SystemMail {
        extra_roots: vec![s.ca.clone()],
    };
    for n in 0..2 {
        let tag = format!("probeward-roundtrip-{old}-0000000{n}");
        mail.submit(&SubmitRequest {
            endpoint: MailEndpoint {
                addr: std::net::SocketAddr::new(s.ip, 587),
                protocol: MailProtocol::Smtp,
                security: TlsMode::StartTls,
                tls: TlsPolicy {
                    verify: true,
                    pin: None,
                    server_name: Some(s.name.clone()),
                    roots: Vec::new(),
                },
                timeout: Duration::from_secs(20),
            },
            login: Some(Login {
                username: s.user.clone(),
                password: s.password.clone(),
            }),
            helo_name: None,
            from: s.extra.clone(),
            to: vec![s.extra.clone()],
            message: format!(
                "From: {a}\r\nTo: {a}\r\nSubject: {tag}\r\n\r\nleft over\r\n",
                a = s.extra
            )
            .into_bytes(),
        })
        .await
        .expect("leave a message");
    }
    // They arrive; wait until both are in the mailbox.
    let mut waited = 0;
    while messages_in_inbox(&s).await < before + 2.0 && waited < 20 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        waited += 1;
    }
    assert!(
        messages_in_inbox(&s).await >= before + 2.0,
        "leftovers did not arrive"
    );
    let params = tls_params(&s, json!({"address": s.extra, "poll_interval_ms": 300}));
    let out = Registry::new()
        .build("mail_roundtrip", &params)
        .expect("sensor")
        .poll(&ctx(&s, login(&s, &s.password), 40), None)
        .await;
    ok("mail_roundtrip", &out);
    assert_eq!(value(&out, "removed"), 2.0);
    assert_eq!(messages_in_inbox(&s).await, before);
}

#[tokio::test]
async fn the_round_trip_reports_a_wrong_password_before_sending_anything() {
    let Some(s) = server("mail_roundtrip_login", "MAIL", MAIL, true) else {
        return;
    };
    let params = tls_params(&s, json!({"address": s.extra}));
    let out = poll(&s, "mail_roundtrip", params, login(&s, "not-the-password")).await;
    let (k, msg) = failure(&out);
    assert_eq!(k, FailureKind::AuthFailed, "{msg}");
}

// FTP -------------------------------------------------------------------------------------------

const FOLDER: &str = "FOLDER";

#[tokio::test]
async fn ftps_signs_in_and_reads_files_of_known_age() {
    let Some(s) = server("ftp", "FTP", FOLDER, true) else {
        return;
    };
    let folder = s.extra.clone();
    let base = tls_params(&s, json!({"security": "starttls"}));

    let out = poll(&s, "ftp", base.clone(), login(&s, &s.password)).await;
    ok("ftp sign in", &out);
    assert!(value(&out, "cert_days_remaining") > 1.0);

    let mut p = base.clone();
    p["item"] = json!("folder");
    p["path"] = json!(folder);
    let out = poll(&s, "ftp", p.clone(), login(&s, &s.password)).await;
    ok("ftp folder", &out);
    assert_eq!(value(&out, "file_count"), 4.0);
    // The newest is the 0-day file, which was made when the server was set up.
    assert!(
        value(&out, "age_s") < 2.0 * 86_400.0,
        "{}",
        value(&out, "age_s")
    );
    let mut filtered = p.clone();
    filtered["filter"] = json!("file-?d.txt");
    let out = poll(&s, "ftp", filtered, login(&s, &s.password)).await;
    assert_eq!(value(&out, "file_count"), 3.0);

    for (days, name) in [
        (0, "file-0d.txt"),
        (1, "file-1d.txt"),
        (7, "file-7d.txt"),
        (30, "file-30d.txt"),
    ] {
        let mut p = base.clone();
        p["item"] = json!("file");
        p["path"] = json!(format!("{folder}/{name}"));
        let out = poll(&s, "ftp", p, login(&s, &s.password)).await;
        ok("ftp file", &out);
        let age = value(&out, "age_s");
        let want = f64::from(days) * 86_400.0;
        assert!(
            (want - 3600.0..=want + 2.0 * 86_400.0).contains(&age),
            "{name}: age {age}, want about {want}"
        );
        assert!(value(&out, "size_bytes") > 0.0);
    }

    let mut missing = base.clone();
    missing["item"] = json!("file");
    missing["path"] = json!(format!("{folder}/nightly.bak"));
    let out = poll(&s, "ftp", missing, login(&s, &s.password)).await;
    ok("ftp missing file", &out);
    assert_eq!(value(&out, "exists"), 0.0);
    let mut gone = base.clone();
    gone["item"] = json!("folder");
    gone["path"] = json!("no-such-folder");
    let out = poll(&s, "ftp", gone, login(&s, &s.password)).await;
    ok("ftp missing folder", &out);
    assert_eq!(value(&out, "exists"), 0.0);
}

#[tokio::test]
async fn ftp_without_protection_active_mode_and_failures() {
    let Some(s) = server("ftp_more", "FTP", FOLDER, true) else {
        return;
    };
    let folder = s.extra.clone();
    // Unprotected, on purpose.
    let plain = json!({"allow_plaintext_login": true, "item": "folder", "path": folder});
    let out = poll(&s, "ftp", plain, login(&s, &s.password)).await;
    ok("ftp plain", &out);
    assert_eq!(value(&out, "file_count"), 4.0);
    // Implicit FTPS is not offered by this server: the failure says so rather than hanging.
    let out = poll(
        &s,
        "ftp",
        tls_params(&s, json!({"security": "tls", "port": 21})),
        login(&s, &s.password),
    )
    .await;
    let (k, msg) = failure(&out);
    println!("implicit TLS on the explicit port: {k:?} {msg}");
    // A wrong password, and anonymous access, which this server does not allow.
    let params = tls_params(&s, json!({"security": "starttls"}));
    let (k, msg) = failure(&poll(&s, "ftp", params.clone(), login(&s, "not-the-password")).await);
    assert_eq!(k, FailureKind::AuthFailed, "{msg}");
    assert!(!msg.contains("not-the-password"), "{msg}");
    let mut anon = params.clone();
    anon["anonymous"] = json!(true);
    let (k, msg) = failure(&poll(&s, "ftp", anon, login(&s, &s.password)).await);
    assert_eq!(k, FailureKind::AuthFailed, "{msg}");
    // A certificate nobody trusts.
    let mut c = ctx(&s, login(&s, &s.password), 20);
    c.clients = Clients::system();
    let out = Registry::new()
        .build("ftp", &params)
        .expect("sensor")
        .poll(&c, None)
        .await;
    let (k, msg) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(msg.contains("fingerprint"), "{msg}");
    println!("untrusted authority: {msg}");
}

// SFTP ------------------------------------------------------------------------------------------

#[tokio::test]
async fn sftp_signs_in_and_reads_files_of_known_age() {
    let Some(s) = server("sftp", "SFTP", FOLDER, false) else {
        return;
    };
    let folder = s.extra.clone();
    let cred = Credential::SshPassword {
        username: s.user.clone(),
        password: s.password.clone(),
    };
    let out = poll(&s, "sftp", json!({}), cred.clone()).await;
    ok("sftp sign in", &out);
    let state = out.state.clone().expect("the host key is recorded");
    assert!(
        state["host_key"]
            .as_str()
            .is_some_and(|k| k.starts_with("SHA256:"))
    );

    let folder_params = json!({"item": "folder", "path": folder});
    let out = poll(&s, "sftp", folder_params.clone(), cred.clone()).await;
    ok("sftp folder", &out);
    assert_eq!(value(&out, "file_count"), 4.0);
    for (days, name) in [
        (0, "file-0d.txt"),
        (1, "file-1d.txt"),
        (7, "file-7d.txt"),
        (30, "file-30d.txt"),
    ] {
        let p = json!({"item": "file", "path": format!("{folder}/{name}")});
        let out = poll(&s, "sftp", p, cred.clone()).await;
        ok("sftp file", &out);
        let age = value(&out, "age_s");
        let want = f64::from(days) * 86_400.0;
        assert!(
            (want - 3600.0..=want + 2.0 * 86_400.0).contains(&age),
            "{name}: age {age}, want about {want}"
        );
    }
    let missing = json!({"item": "file", "path": format!("{folder}/nightly.bak")});
    let out = poll(&s, "sftp", missing, cred.clone()).await;
    ok("sftp missing file", &out);
    assert_eq!(value(&out, "exists"), 0.0);
    let gone = json!({"item": "folder", "path": "no-such-folder"});
    let out = poll(&s, "sftp", gone, cred.clone()).await;
    assert_eq!(value(&out, "exists"), 0.0);

    // The recorded host key is held to, and a wrong password is refused.
    let mut c = ctx(&s, cred.clone(), 20);
    let sensor = Registry::new().build("sftp", &json!({})).expect("sensor");
    let again = sensor.poll(&c, Some(state.clone())).await;
    assert!(again.outcome.is_ok(), "{:?}", again.outcome);
    let other = Some(json!({"host_key": "SHA256:not-this-one"}));
    let (k, msg) = failure(&sensor.poll(&c, other).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(msg.contains("host key changed"), "{msg}");
    c.credential = Some(Credential::SshPassword {
        username: s.user.clone(),
        password: "not-the-password".into(),
    });
    let (k, msg) = failure(&sensor.poll(&c, Some(state)).await);
    assert_eq!(k, FailureKind::AuthFailed, "{msg}");
    assert!(!msg.contains("not-the-password"), "{msg}");
}
