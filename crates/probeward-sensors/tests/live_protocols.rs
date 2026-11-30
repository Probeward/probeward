//! The LDAP, RADIUS, NTP, SIP and DHCP sensors against real servers.
//!
//! Set the variables below to run them; without them each test prints one line saying so and
//! returns. The addresses, names and credentials of a test lab never go into the repository.
//! Nothing here changes the servers: every request is a read, a login attempt or an OPTIONS.
//!
//! LDAP: `PROBEWARD_TEST_LDAP_HOST` (address), `PROBEWARD_TEST_LDAP_BASE` (a search base the
//! server holds entries below), `PROBEWARD_TEST_LDAP_USER` (the bind name, a distinguished name
//! whose first part is `uid=...`) and `PROBEWARD_TEST_LDAP_PASSWORD`. Optional:
//! `PROBEWARD_TEST_LDAP_NAME`, the host name the server's certificate is for, which the TLS tests
//! use as the name to check; the tests that verify a certificate against a trust store run only
//! when `SSL_CERT_FILE` names the file with the authority that issued it.
//!
//! RADIUS: `PROBEWARD_TEST_RADIUS_HOST`, `PROBEWARD_TEST_RADIUS_SECRET` (the shared secret),
//! `PROBEWARD_TEST_RADIUS_USER` and `PROBEWARD_TEST_RADIUS_PASSWORD`, an account that is
//! accepted.
//!
//! NTP: `PROBEWARD_TEST_NTP_HOST`. SIP: `PROBEWARD_TEST_SIP_HOST`, which must answer OPTIONS
//! with 200 over UDP and TCP.
//!
//! DHCP: `PROBEWARD_TEST_DHCP_VENDOR` (a vendor class the server answers; also the switch that
//! turns the test on), optionally `PROBEWARD_TEST_DHCP_INTERFACE` (the network interface to use)
//! and `PROBEWARD_TEST_DHCP_SERVER` (an address an offer must come from). DHCP needs UDP port
//! 68, which is privileged: when this process may not bind it the test says so and returns.
//! Run it as root, with `CAP_NET_BIND_SERVICE`, or in a container on the host network (see
//! `docs/sensors/dhcp.md`).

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

/// All of the named variables, or one line saying what is missing and `None`.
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

// ------------------------------------------------------------------------------------ LDAP

struct Ldap {
    host: String,
    base: String,
    user: String,
    password: String,
}

fn ldap(test: &str) -> Option<Ldap> {
    let [host, base, user, password] = vars(
        test,
        [
            "PROBEWARD_TEST_LDAP_HOST",
            "PROBEWARD_TEST_LDAP_BASE",
            "PROBEWARD_TEST_LDAP_USER",
            "PROBEWARD_TEST_LDAP_PASSWORD",
        ],
    )?;
    Some(Ldap {
        host,
        base,
        user,
        password,
    })
}

impl Ldap {
    fn login(&self) -> Option<Credential> {
        Some(Credential::Secret {
            value: format!("{}:{}", self.user, self.password),
        })
    }
}

#[tokio::test]
async fn ldap_anonymous_search_counts_entries() {
    let Some(l) = ldap("ldap_anonymous_search_counts_entries") else {
        return;
    };
    let out = poll(
        "ldap",
        json!({"base": l.base, "filter": "(objectClass=*)"}),
        &ctx(&l.host, None),
    )
    .await;
    assert!(value(&out, "entry_count") >= 1.0, "{:?}", out.outcome);
    assert!(value(&out, "response_ms") < 2000.0);
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_channels_declared("ldap", &out);
}

#[tokio::test]
async fn ldap_starttls_bound_search_reads_the_certificate_and_a_value() {
    let Some(l) = ldap("ldap_starttls_bound_search_reads_the_certificate_and_a_value") else {
        return;
    };
    // The account's own entry, and its uid, which is the first part of its name.
    let uid = l
        .user
        .split(',')
        .next()
        .and_then(|rdn| rdn.strip_prefix("uid="))
        .expect("the user variable starts with uid=")
        .to_owned();
    let out = poll(
        "ldap",
        json!({
            "security": "starttls", "base": l.user, "scope": "base",
            "attribute": "uid", "expected_value": uid, "verify_tls": false
        }),
        &ctx(&l.host, l.login()),
    )
    .await;
    assert_eq!(value(&out, "entry_count"), 1.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "value_found"), 1.0, "{}", message(&out));
    assert!(value(&out, "cert_days_remaining") > 0.0);
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_channels_declared("ldap", &out);

    // A value the entry does not have is a Down reading, with what was seen.
    let out = poll(
        "ldap",
        json!({
            "security": "starttls", "base": l.user, "scope": "base",
            "attribute": "uid", "expected_value": "nobody-has-this-uid", "verify_tls": false
        }),
        &ctx(&l.host, l.login()),
    )
    .await;
    assert_eq!(value(&out, "value_found"), 0.0);
    assert_eq!(verdict(&out), Some(Health::Down));
}

#[tokio::test]
async fn ldaps_with_a_pin_taken_from_the_server_and_with_a_wrong_one() {
    let Some(l) = ldap("ldaps_with_a_pin_taken_from_the_server_and_with_a_wrong_one") else {
        return;
    };
    // Read the certificate without trusting it, then pin exactly that one.
    use probeward_sensors::proto::tls::{SystemTls, TlsClient};
    let addr = std::net::SocketAddr::new(l.host.parse().expect("address"), 636);
    let peer = SystemTls
        .peer_chain(addr, None, Duration::from_secs(5))
        .await
        .expect("the LDAPS port presents a certificate");
    let pin = probeward_sensors::proto::pin::fingerprint_of(&peer.chain_der[0]);

    let out = poll(
        "ldap",
        json!({"security": "ldaps", "base": l.base, "tls_fingerprint": pin}),
        &ctx(&l.host, l.login()),
    )
    .await;
    assert!(value(&out, "entry_count") >= 1.0, "{:?}", out.outcome);
    assert!(value(&out, "cert_days_remaining") > 0.0);

    let out = poll(
        "ldap",
        json!({"security": "ldaps", "base": l.base, "tls_fingerprint": "00".repeat(32)}),
        &ctx(&l.host, l.login()),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("update tls_fingerprint"), "{msg}");
}

#[tokio::test]
async fn ldap_verifies_the_certificate_against_the_trust_store_when_one_is_given() {
    let Some(l) = ldap("ldap_verifies_the_certificate_against_the_trust_store_when_one_is_given")
    else {
        return;
    };
    let (Some(name), Some(_)) = (var("PROBEWARD_TEST_LDAP_NAME"), var("SSL_CERT_FILE")) else {
        println!(
            "ldap_verifies_the_certificate_against_the_trust_store_when_one_is_given: \
             PROBEWARD_TEST_LDAP_NAME and SSL_CERT_FILE not set, live test not run"
        );
        return;
    };
    for security in ["starttls", "ldaps"] {
        let out = poll(
            "ldap",
            json!({"security": security, "base": l.base, "server_name": name}),
            &ctx(&l.host, l.login()),
        )
        .await;
        assert!(
            value(&out, "entry_count") >= 1.0,
            "{security}: {:?}",
            out.outcome
        );
        assert_eq!(verdict(&out), None, "{security}: {}", message(&out));
    }
    // A name the certificate does not carry is refused, even though the authority is trusted.
    let out = poll(
        "ldap",
        json!({"security": "ldaps", "base": l.base, "server_name": "wrong-name.example.test"}),
        &ctx(&l.host, l.login()),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol, "{msg}");
}

#[tokio::test]
async fn ldap_a_wrong_password_is_an_authentication_failure_without_the_password() {
    let Some(l) = ldap("ldap_a_wrong_password_is_an_authentication_failure_without_the_password")
    else {
        return;
    };
    let wrong = Credential::Secret {
        value: format!("{}:not-the-password-{}", l.user, l.password.len()),
    };
    let out = poll(
        "ldap",
        json!({"security": "starttls", "base": l.base, "verify_tls": false}),
        &ctx(&l.host, Some(wrong)),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{msg}");
    assert!(
        !msg.contains(&l.password) && !msg.contains("not-the-password"),
        "{msg}"
    );
}

#[tokio::test]
async fn ldap_a_missing_base_is_a_down_reading() {
    let Some(l) = ldap("ldap_a_missing_base_is_a_down_reading") else {
        return;
    };
    let out = poll(
        "ldap",
        json!({"base": format!("ou=does-not-exist,{}", l.base)}),
        &ctx(&l.host, None),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down), "{:?}", out.outcome);
    assert!(
        message(&out).contains("does not exist"),
        "{}",
        message(&out)
    );
}

// ---------------------------------------------------------------------------------- RADIUS

struct Radius {
    host: String,
    secret: String,
    user: String,
    password: String,
}

fn radius(test: &str) -> Option<Radius> {
    let [host, secret, user, password] = vars(
        test,
        [
            "PROBEWARD_TEST_RADIUS_HOST",
            "PROBEWARD_TEST_RADIUS_SECRET",
            "PROBEWARD_TEST_RADIUS_USER",
            "PROBEWARD_TEST_RADIUS_PASSWORD",
        ],
    )?;
    Some(Radius {
        host,
        secret,
        user,
        password,
    })
}

impl Radius {
    fn credential(&self, secret: &str, password: &str) -> Credential {
        Credential::Radius {
            shared_secret: secret.to_owned(),
            username: self.user.clone(),
            password: password.to_owned(),
        }
    }
}

#[tokio::test]
async fn radius_accepts_the_right_login_by_pap() {
    let Some(r) = radius("radius_accepts_the_right_login_by_pap") else {
        return;
    };
    let out = poll(
        "radius",
        json!({}),
        &ctx(&r.host, Some(r.credential(&r.secret, &r.password))),
    )
    .await;
    assert_eq!(value(&out, "result"), 1.0, "{:?}", out.outcome);
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!(value(&out, "response_ms") < 3000.0);
    assert_channels_declared("radius", &out);
}

#[tokio::test]
async fn radius_a_wrong_password_is_a_reject_and_healthy_when_a_reject_is_expected() {
    let Some(r) =
        radius("radius_a_wrong_password_is_a_reject_and_healthy_when_a_reject_is_expected")
    else {
        return;
    };
    let wrong = r.credential(&r.secret, "this-is-not-the-password");
    let out = poll("radius", json!({}), &ctx(&r.host, Some(wrong.clone()))).await;
    assert_eq!(value(&out, "result"), 0.0, "{:?}", out.outcome);
    assert_eq!(verdict(&out), Some(Health::Down));

    let out = poll(
        "radius",
        json!({"expected": "reject"}),
        &ctx(&r.host, Some(wrong)),
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!(message(&out).contains("as expected"));
}

#[tokio::test]
async fn radius_a_wrong_shared_secret_is_a_timeout_that_says_so() {
    let Some(r) = radius("radius_a_wrong_shared_secret_is_a_timeout_that_says_so") else {
        return;
    };
    let mut c = ctx(&r.host, Some(r.credential("not-the-secret", &r.password)));
    c.timeout = Duration::from_secs(3);
    let out = poll("radius", json!({}), &c).await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Timeout, "{msg}");
    assert!(msg.contains("shared secret"), "{msg}");
    assert!(!msg.contains(&r.secret) && !msg.contains(&r.password));
}

#[tokio::test]
async fn radius_chap_is_tried() {
    let Some(r) = radius("radius_chap_is_tried") else {
        return;
    };
    // CHAP needs the server to hold the password in the clear. Whether it does is the
    // server's business: either answer is a real answer, and a timeout is not.
    let out = poll(
        "radius",
        json!({"method": "chap"}),
        &ctx(&r.host, Some(r.credential(&r.secret, &r.password))),
    )
    .await;
    let v = value(&out, "result");
    assert!(v == 0.0 || v == 1.0, "{:?}", out.outcome);
    println!(
        "radius_chap_is_tried: the server answered {}",
        if v == 1.0 { "accept" } else { "reject" }
    );
}

// ------------------------------------------------------------------------------------- NTP

#[tokio::test]
async fn ntp_reads_a_real_server() {
    let Some([host]) = vars("ntp_reads_a_real_server", ["PROBEWARD_TEST_NTP_HOST"]) else {
        return;
    };
    let out = poll("ntp", json!({}), &ctx(&host, None)).await;
    // The probe's clock is trusted to within a minute here; what matters is that the numbers
    // are the right size and the server says it is synchronised.
    assert!(
        value(&out, "offset_ms").abs() < 60_000.0,
        "{:?}",
        out.outcome
    );
    assert!(value(&out, "delay_ms") >= 0.0 && value(&out, "delay_ms") < 2000.0);
    assert!((1.0..16.0).contains(&value(&out, "stratum")));
    assert_eq!(value(&out, "leap"), 0.0);
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_channels_declared("ntp", &out);
    println!("ntp_reads_a_real_server: {}", message(&out));
}

// ------------------------------------------------------------------------------------- SIP

#[tokio::test]
async fn sip_options_over_udp_and_tcp() {
    let Some([host]) = vars("sip_options_over_udp_and_tcp", ["PROBEWARD_TEST_SIP_HOST"]) else {
        return;
    };
    for transport in ["udp", "tcp"] {
        let out = poll("sip", json!({"transport": transport}), &ctx(&host, None)).await;
        assert_eq!(
            value(&out, "status_code"),
            200.0,
            "{transport}: {:?}",
            out.outcome
        );
        assert_eq!(verdict(&out), None, "{transport}: {}", message(&out));
        assert_channels_declared("sip", &out);
    }
    // A status the server does not send is outside the expected set.
    let out = poll(
        "sip",
        json!({"expected_status": ["404"]}),
        &ctx(&host, None),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
}

// ------------------------------------------------------------------------------------ DHCP

#[tokio::test]
async fn dhcp_discover_gets_an_offer_and_never_requests_it() {
    let Some([vendor]) = vars(
        "dhcp_discover_gets_an_offer_and_never_requests_it",
        ["PROBEWARD_TEST_DHCP_VENDOR"],
    ) else {
        return;
    };
    let mut params = json!({"vendor_class": vendor, "wait_ms": 4000});
    if let Some(i) = var("PROBEWARD_TEST_DHCP_INTERFACE") {
        params["interface"] = json!(i);
    }
    let c = ctx("127.0.0.1", None);
    let out = poll("dhcp", params.clone(), &c).await;
    if let probeward_model::PollOutcome::Failed { kind, message } = &out.outcome
        && *kind == FailureKind::Config
        && message.contains("cannot bind UDP port 68")
    {
        println!(
            "dhcp_discover_gets_an_offer_and_never_requests_it: this process may not use \
             UDP port 68 ({message}); run it as root, with CAP_NET_BIND_SERVICE, or in a \
             container on the host network"
        );
        return;
    }
    assert_eq!(value(&out, "offer_received"), 1.0, "{:?}", out.outcome);
    assert!(value(&out, "response_ms") < 4000.0);
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_channels_declared("dhcp", &out);
    println!(
        "dhcp_discover_gets_an_offer_and_never_requests_it: {}",
        message(&out)
    );

    if let Some(server) = var("PROBEWARD_TEST_DHCP_SERVER") {
        params["expected_server"] = json!(server);
        let out = poll("dhcp", params.clone(), &c).await;
        assert_eq!(verdict(&out), None, "{}", message(&out));
        // Some other server is not the one that was expected.
        params["expected_server"] = json!("192.0.2.254");
        params["wait_ms"] = json!(1500);
        let out = poll("dhcp", params, &c).await;
        assert_eq!(verdict(&out), Some(Health::Down), "{}", message(&out));
    }

    // Without the vendor class the lab's other server may answer, or nobody: only that the
    // sensor reports one or the other cleanly.
    let out = poll("dhcp", json!({"wait_ms": 1500}), &c).await;
    let got = value(&out, "offer_received");
    assert!(got == 0.0 || got == 1.0);
}
