//! The LDAP, RADIUS, NTP, DHCP and SIP sensors against scripted protocol clients. The protocols
//! themselves are tested in their own modules, and against real servers in `live_protocols.rs`.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::dhcp::DhcpOffer;
use probeward_sensors::proto::ldap::{LdapEntry, LdapResponse, LdapScope, LdapSecurity};
use probeward_sensors::proto::ntp::NtpReply;
use probeward_sensors::proto::radius::{RadiusAuth, RadiusCode, RadiusReply};
use probeward_sensors::proto::sip::{SipReply, SipTransport};
use probeward_sensors::testing::{FakeDhcp, FakeLdap, FakeNtp, FakeRadius, FakeSip, Fakes};
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use serde_json::json;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ---------------------------------------------------------------------------------- NTP

fn ntp_reply(offset_ms: f64, stratum: u8, leap: u8) -> NtpReply {
    NtpReply {
        leap,
        version: 4,
        stratum,
        offset_s: offset_ms / 1000.0,
        delay_s: 0.012,
        root_dispersion_s: 0.001,
        reference: "192.0.2.1".into(),
    }
}

fn ntp_with(r: Result<NtpReply, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.ntp = Arc::new(FakeNtp::new(r));
    f
}

#[tokio::test]
async fn ntp_reports_offset_delay_stratum_and_leap() {
    let f = ntp_with(Ok(ntp_reply(-42.5, 2, 0)));
    let out = build("ntp", json!({})).poll(&f.ctx(None, t0()), None).await;
    assert!((value(&out, "offset_ms") + 42.5).abs() < 1e-9);
    assert!((value(&out, "delay_ms") - 12.0).abs() < 1e-9);
    assert_eq!(value(&out, "stratum"), 2.0);
    assert_eq!(value(&out, "leap"), 0.0);
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("stratum 2"), "{}", message(&out));
    assert_channels_declared("ntp", &out);
    assert_eq!(f.ntp.requests()[0].server.to_string(), "192.0.2.10:123");
}

#[tokio::test]
async fn an_unsynchronised_server_is_down_whatever_its_offset() {
    for r in [
        ntp_reply(1.0, 16, 3),
        ntp_reply(1.0, 3, 3),
        ntp_reply(1.0, 16, 0),
    ] {
        let out = build("ntp", json!({}))
            .poll(&ntp_with(Ok(r)).ctx(None, t0()), None)
            .await;
        assert_eq!(verdict(&out), Some(Health::Down));
        assert!(
            message(&out).contains("not synchronised"),
            "{}",
            message(&out)
        );
        assert_channels_declared("ntp", &out);
    }
}

#[tokio::test]
async fn a_pending_leap_second_is_noted_but_healthy() {
    let out = build("ntp", json!({}))
        .poll(&ntp_with(Ok(ntp_reply(0.0, 2, 1))).ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "leap"), 1.0);
    assert!(message(&out).contains("leap second"));
}

#[tokio::test]
async fn ntp_failures_pass_through() {
    let out = build("ntp", json!({"port": 1123}))
        .poll(
            &ntp_with(Err(ProtoError::timeout("no answer"))).ctx(None, t0()),
            None,
        )
        .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
}

// -------------------------------------------------------------------------------- RADIUS

fn radius_cred() -> Credential {
    Credential::Radius {
        shared_secret: "shared-secret-value".into(),
        username: "alice".into(),
        password: "alice-password-value".into(),
    }
}

fn radius_with(code: RadiusCode, message: Option<&str>) -> Fakes {
    let mut f = Fakes::new();
    f.radius = Arc::new(FakeRadius::new(Ok(RadiusReply {
        code,
        message: message.map(str::to_owned),
        elapsed: ms(9),
    })));
    f
}

#[tokio::test]
async fn radius_accept_is_healthy_by_default() {
    let f = radius_with(RadiusCode::Accept, Some("welcome"));
    let out = build("radius", json!({}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(value(&out, "result"), 1.0);
    assert_eq!(value(&out, "response_ms"), 9.0);
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("welcome"), "{}", message(&out));
    assert_channels_declared("radius", &out);
    let seen = &f.radius.requests()[0];
    assert_eq!(seen.server.to_string(), "192.0.2.10:1812");
    assert_eq!(seen.auth, RadiusAuth::Pap);
    assert_eq!(seen.username, "alice");
    assert_eq!(seen.nas_identifier, "probeward");
}

#[tokio::test]
async fn radius_reject_is_down_unless_it_is_what_was_expected() {
    let f = radius_with(RadiusCode::Reject, None);
    let out = build("radius", json!({}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "result"), 0.0);
    assert!(
        message(&out).contains("password is wrong"),
        "{}",
        message(&out)
    );

    let out = build("radius", json!({"expected": "reject", "method": "chap"}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("as expected"), "{}", message(&out));
    assert_eq!(f.radius.requests()[1].auth, RadiusAuth::Chap);

    // The login that should be refused was let in.
    let f = radius_with(RadiusCode::Accept, None);
    let out = build("radius", json!({"expected": "reject"}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("should be refused"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn radius_challenge_can_be_the_expected_answer() {
    let f = radius_with(RadiusCode::Challenge, None);
    let out = build("radius", json!({"expected": "challenge"}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "result"), 2.0);
}

#[tokio::test]
async fn radius_timeout_is_a_collection_failure_and_a_missing_credential_is_config() {
    let f = Fakes::new();
    let out = build("radius", json!({}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
    let out = build("radius", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("radius credential"), "{msg}");
}

#[tokio::test]
async fn radius_secrets_stay_out_of_every_message() {
    let f = radius_with(RadiusCode::Reject, Some("denied"));
    let out = build("radius", json!({}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    let text = format!("{:?}", out);
    assert!(!text.contains("shared-secret-value") && !text.contains("alice-password-value"));
}

// ---------------------------------------------------------------------------------- DHCP

fn offer(server: [u8; 4], addr: [u8; 4], elapsed: u64) -> DhcpOffer {
    DhcpOffer {
        server: Ipv4Addr::from(server),
        address: Ipv4Addr::from(addr),
        lease_secs: Some(3600),
        subnet_mask: None,
        router: None,
        elapsed: ms(elapsed),
    }
}

fn dhcp_with(r: Result<Vec<DhcpOffer>, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.dhcp = Arc::new(FakeDhcp::new(r));
    f
}

#[tokio::test]
async fn dhcp_reports_the_offer_its_server_and_the_time() {
    let f = dhcp_with(Ok(vec![offer([192, 0, 2, 1], [192, 0, 2, 77], 14)]));
    let out = build("dhcp", json!({"vendor_class": "probeward-test"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "offer_received"), 1.0);
    assert_eq!(value(&out, "response_ms"), 14.0);
    assert_eq!(value(&out, "offer_count"), 1.0);
    assert_eq!(verdict(&out), None);
    let m = message(&out);
    assert!(
        m.contains("192.0.2.77") && m.contains("from 192.0.2.1"),
        "{m}"
    );
    assert_channels_declared("dhcp", &out);
    let d = &f.dhcp.requests()[0];
    assert_eq!(d.vendor_class.as_deref(), Some("probeward-test"));
    // The address a device is polled at gives the same hardware address every time.
    build("dhcp", json!({"vendor_class": "probeward-test"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(f.dhcp.requests()[1].mac, d.mac);
}

#[tokio::test]
async fn no_offer_is_a_down_reading_not_a_failure() {
    let f = dhcp_with(Ok(vec![]));
    let out = build("dhcp", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "offer_received"), 0.0);
    assert!(is_unknown(&out, "response_ms"));
    assert!(message(&out).starts_with("no DHCP offer within 3000 ms"));
    assert_channels_declared("dhcp", &out);
}

#[tokio::test]
async fn an_offer_from_the_wrong_server_is_down_and_a_second_server_is_named() {
    let f = dhcp_with(Ok(vec![offer([192, 0, 2, 66], [192, 0, 2, 70], 8)]));
    let out = build("dhcp", json!({"expected_server": "192.0.2.1"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    let m = message(&out);
    assert!(
        m.contains("no offer from the expected server 192.0.2.1") && m.contains("192.0.2.66"),
        "{m}"
    );

    // The expected server answers second: its offer is the one reported, the other is named.
    let f = dhcp_with(Ok(vec![
        offer([192, 0, 2, 66], [192, 0, 2, 70], 8),
        offer([192, 0, 2, 1], [192, 0, 2, 77], 12),
    ]));
    let out = build("dhcp", json!({"expected_server": "192.0.2.1"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "offer_count"), 2.0);
    let m = message(&out);
    assert!(
        m.contains("192.0.2.77") && m.contains("also answered: 192.0.2.66"),
        "{m}"
    );
}

#[tokio::test]
async fn dhcp_cannot_bind_is_a_config_failure_with_the_remedy() {
    let f = dhcp_with(Err(ProtoError::config(
        "cannot bind UDP port 68: permission denied. CAP_NET_BIND_SERVICE",
    )));
    let out = build("dhcp", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("CAP_NET_BIND_SERVICE"));
}

#[tokio::test]
async fn dhcp_never_waits_longer_than_the_poll_timeout() {
    let f = dhcp_with(Ok(vec![]));
    let mut ctx = f.ctx(None, t0());
    ctx.timeout = Duration::from_millis(1000);
    build("dhcp", json!({"wait_ms": 20000}))
        .poll(&ctx, None)
        .await;
    assert!(f.dhcp.requests()[0].timeout <= Duration::from_millis(900));
}

// ------------------------------------------------------------------------------------ SIP

fn sip_reply(status: u16, reason: &str) -> SipReply {
    SipReply {
        status,
        reason: reason.into(),
        elapsed: ms(21),
        server: Some("TestPBX 1.0".into()),
        peer_chain: Vec::new(),
    }
}

fn sip_with(r: Result<SipReply, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.sip = Arc::new(FakeSip::new(r));
    f
}

#[tokio::test]
async fn sip_200_is_healthy_and_reports_status_and_time() {
    let f = sip_with(Ok(sip_reply(200, "OK")));
    let out = build("sip", json!({})).poll(&f.ctx(None, t0()), None).await;
    assert_eq!(value(&out, "status_code"), 200.0);
    assert_eq!(value(&out, "response_ms"), 21.0);
    assert_eq!(verdict(&out), None);
    assert!(message(&out).contains("TestPBX"), "{}", message(&out));
    assert_channels_declared("sip", &out);
    let r = &f.sip.requests()[0];
    assert_eq!(r.transport, SipTransport::Udp);
    assert_eq!(r.server.to_string(), "192.0.2.10:5060");
    assert_eq!(r.domain, "192.0.2.10");
}

#[tokio::test]
async fn sip_status_outside_the_expected_set_is_down_and_the_set_is_configurable() {
    let f = sip_with(Ok(sip_reply(404, "Not Found")));
    let out = build("sip", json!({})).poll(&f.ctx(None, t0()), None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("[200]"), "{}", message(&out));
    let out = build("sip", json!({"expected_status": ["200", "4xx"]}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn sip_uses_the_configured_transport_port_and_domain() {
    let f = sip_with(Ok(sip_reply(200, "OK")));
    build(
        "sip",
        json!({"transport": "tcp", "domain": "pbx.example.org"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    build("sip", json!({"transport": "tls"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    let seen = f.sip.requests();
    assert_eq!(seen[0].transport, SipTransport::Tcp);
    assert_eq!(seen[0].domain, "pbx.example.org");
    assert_eq!(seen[1].server.port(), 5061);
    assert_eq!(seen[1].transport, SipTransport::Tls);
}

#[tokio::test]
async fn sip_timeout_is_a_collection_failure() {
    let f = sip_with(Err(ProtoError::timeout("no final answer")));
    let out = build("sip", json!({})).poll(&f.ctx(None, t0()), None).await;
    assert_eq!(failure(&out).0, FailureKind::Timeout);
}

// ------------------------------------------------------------------------------------ LDAP

fn entry(attrs: &[(&str, &[&str])]) -> LdapEntry {
    LdapEntry {
        dn: "uid=a,dc=example,dc=org".into(),
        attributes: attrs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
            .collect::<HashMap<_, _>>(),
    }
}

fn ldap_response(entries: usize, sample: Vec<LdapEntry>) -> LdapResponse {
    LdapResponse {
        connect: ms(5),
        total: ms(18),
        entries,
        sample,
        ..LdapResponse::default()
    }
}

fn ldap_with(r: Result<LdapResponse, ProtoError>) -> Fakes {
    let mut f = Fakes::new();
    f.ldap = Arc::new(FakeLdap::new(r));
    f
}

fn secret(v: &str) -> Credential {
    Credential::Secret { value: v.into() }
}

#[tokio::test]
async fn ldap_counts_entries_and_times_the_whole_exchange() {
    let f = ldap_with(Ok(ldap_response(3, vec![])));
    let out = build(
        "ldap",
        json!({"base": "dc=example,dc=org", "filter": "(objectClass=person)"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(value(&out, "entry_count"), 3.0);
    assert_eq!(value(&out, "response_ms"), 18.0);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("ldap", &out);
    let r = &f.ldap.requests()[0];
    assert_eq!(r.server.to_string(), "192.0.2.10:389");
    assert_eq!(r.security, LdapSecurity::None);
    assert_eq!(r.scope, LdapScope::Subtree);
    assert!(r.bind.is_none(), "no credential means no bind");
    assert!(r.attributes.is_empty());
}

#[tokio::test]
async fn ldap_binds_with_the_secret_and_uses_the_secure_port() {
    let f = ldap_with(Ok(ldap_response(1, vec![])));
    let out = build(
        "ldap",
        json!({"base": "dc=x", "security": "ldaps", "check_certificate": false}),
    )
    .poll(&f.ctx(Some(secret("uid=monitor,dc=x:pa:ss")), t0()), None)
    .await;
    assert_eq!(verdict(&out), None);
    let r = &f.ldap.requests()[0];
    assert_eq!(r.server.port(), 636);
    assert_eq!(r.security, LdapSecurity::Ldaps);
    let b = r.bind.as_ref().expect("bound");
    assert_eq!(
        (b.dn.as_str(), b.password.as_str()),
        ("uid=monitor,dc=x", "pa:ss")
    );
    // The password is in no message or debug text.
    assert!(!format!("{:?}", f.ldap.requests()).contains("pa:ss"));
    assert!(!message(&out).contains("pa:ss"));
}

#[tokio::test]
async fn ldap_credential_problems_are_config_failures() {
    let f = ldap_with(Ok(ldap_response(1, vec![])));
    let out = build("ldap", json!({"base": "dc=x"}))
        .poll(&f.ctx(Some(secret("no-colon-here")), t0()), None)
        .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("<bind name>:<password>"), "{msg}");
    assert!(!msg.contains("no-colon-here"));
    let out = build("ldap", json!({"base": "dc=x"}))
        .poll(&f.ctx(Some(radius_cred()), t0()), None)
        .await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    assert!(f.ldap.requests().is_empty());
}

#[tokio::test]
async fn ldap_no_entries_and_a_missing_base_are_readings() {
    let f = ldap_with(Ok(ldap_response(0, vec![])));
    let out = build("ldap", json!({"base": "dc=x"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(value(&out, "entry_count"), 0.0);
    assert_eq!(
        verdict(&out),
        None,
        "the template's limit turns this Down, not the sensor"
    );

    let mut r = ldap_response(0, vec![]);
    r.base_missing = true;
    let f = ldap_with(Ok(r));
    let out = build("ldap", json!({"base": "dc=gone"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains("does not exist"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn ldap_checks_an_attribute_value_without_regard_to_case() {
    let sample = vec![
        entry(&[("mail", &["a@example.org"])]),
        entry(&[("Mail", &["B@Example.org", "c@example.org"])]),
    ];
    let f = ldap_with(Ok(ldap_response(2, sample)));
    let found = build(
        "ldap",
        json!({"base": "dc=x", "attribute": "mail", "expected_value": "b@example.ORG"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(value(&found, "value_found"), 1.0);
    assert_eq!(verdict(&found), None);
    assert_eq!(f.ldap.requests()[0].attributes, ["mail"]);
    assert_channels_declared("ldap", &found);

    let missing = build(
        "ldap",
        json!({"base": "dc=x", "attribute": "mail", "expected_value": "nobody@example.org"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert_eq!(value(&missing, "value_found"), 0.0);
    assert_eq!(verdict(&missing), Some(Health::Down));
    assert!(
        message(&missing).contains("values seen: a@example.org"),
        "{}",
        message(&missing)
    );

    let no_attr = build(
        "ldap",
        json!({"base": "dc=x", "attribute": "telephoneNumber", "expected_value": "1"}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    assert!(
        message(&no_attr).contains("no entry has that attribute"),
        "{}",
        message(&no_attr)
    );
}

#[tokio::test]
async fn ldap_says_when_the_size_limit_stopped_the_search() {
    let mut r = ldap_response(1000, vec![]);
    r.size_limit_hit = true;
    let f = ldap_with(Ok(r));
    let out = build("ldap", json!({"base": "dc=x"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert!(message(&out).contains("at least 1000"), "{}", message(&out));
}

#[tokio::test]
async fn ldap_failures_keep_their_kind() {
    for (e, kind) in [
        (
            ProtoError::auth("invalid credentials"),
            FailureKind::AuthFailed,
        ),
        (ProtoError::timeout("slow"), FailureKind::Timeout),
        (ProtoError::protocol("TLS error: x"), FailureKind::Protocol),
        (ProtoError::unreachable("refused"), FailureKind::Unreachable),
    ] {
        let out = build("ldap", json!({"base": "dc=x"}))
            .poll(&ldap_with(Err(e)).ctx(None, t0()), None)
            .await;
        assert_eq!(failure(&out).0, kind);
    }
}

fn leaf(from: (i32, u8, u8), to: (i32, u8, u8)) -> Vec<u8> {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["ldap.example.test".to_owned()]).expect("params");
    p.not_before = date_time_ymd(from.0, from.1, from.2);
    p.not_after = date_time_ymd(to.0, to.1, to.2);
    p.self_signed(&key).expect("cert").der().to_vec()
}

#[tokio::test]
async fn ldap_over_tls_reports_the_certificate_and_an_expired_one_is_down() {
    // t0() is 2027-01-15.
    let mut r = ldap_response(2, vec![]);
    r.peer_chain = vec![leaf((2026, 1, 1), (2027, 3, 1))];
    let f = ldap_with(Ok(r));
    let out = build("ldap", json!({"base": "dc=x", "security": "starttls"}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert!((value(&out, "cert_days_remaining") - 45.0).abs() < 1.5);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("ldap", &out);
    assert_eq!(f.ldap.requests()[0].security, LdapSecurity::StartTls);

    let mut r = ldap_response(2, vec![]);
    r.peer_chain = vec![leaf((2020, 1, 1), (2021, 1, 1))];
    let out = build("ldap", json!({"base": "dc=x", "security": "ldaps"}))
        .poll(&ldap_with(Ok(r)).ctx(None, t0()), None)
        .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("expired"), "{}", message(&out));

    // Without TLS there is no certificate to report.
    let out = build("ldap", json!({"base": "dc=x"}))
        .poll(
            &ldap_with(Ok(ldap_response(1, vec![]))).ctx(None, t0()),
            None,
        )
        .await;
    assert!(!channels(&out).contains_key("cert_days_remaining"));
}

#[tokio::test]
async fn ldap_pins_and_names_reach_the_client() {
    let f = ldap_with(Ok(ldap_response(1, vec![])));
    let pin = "ab".repeat(32);
    build(
        "ldap",
        json!({"base": "dc=x", "security": "starttls", "tls_fingerprint": pin,
               "server_name": "ldap.example.org", "verify_tls": false}),
    )
    .poll(&f.ctx(None, t0()), None)
    .await;
    let r = &f.ldap.requests()[0];
    assert_eq!(r.tls_fingerprint.as_deref(), Some(pin.as_str()));
    assert_eq!(r.server_name.as_deref(), Some("ldap.example.org"));
    assert!(!r.verify_tls);
}
