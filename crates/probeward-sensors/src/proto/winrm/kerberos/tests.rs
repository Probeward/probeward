use super::*;
use crate::proto::winrm::{
    Security, SystemWinrm, WinrmClient, WinrmTarget, WqlQuery, connect, wire_counts,
};
use probeward_model::{Credential, FailureKind, WindowsAuth};
use std::time::Duration;

fn key(etype: i32, byte: u8) -> Key {
    let len = if etype == AES256 { 32 } else { 16 };
    Key {
        etype,
        value: vec![byte; len],
    }
}

/// The acceptor's side of RFC 4121 sealing, written from the RFC for the tests.
fn acceptor_seal(k: &Key, seq: u64, plain: &[u8], rrc: u16) -> (Vec<u8>, Vec<u8>) {
    let flags = SENT_BY_ACCEPTOR | SEALED | ACCEPTOR_SUBKEY;
    let header = wrap_header(flags, 0, seq);
    let mut to_encrypt = plain.to_vec();
    to_encrypt.extend_from_slice(&header);
    let mut body = k.encrypt(KU_ACCEPTOR_SEAL, &to_encrypt).expect("encrypt");
    let n = body.len();
    body.rotate_right(usize::from(rrc) % n);
    let mut token = wrap_header(flags, rrc, seq).to_vec();
    token.extend_from_slice(&body);
    let split = token.len() - plain.len();
    (token[..split].to_vec(), token[split..].to_vec())
}

fn acceptor_unseal(k: &Key, sig: &[u8], data: &[u8]) -> Vec<u8> {
    let rrc = usize::from(u16::from_be_bytes([sig[6], sig[7]]));
    let mut body = sig[16..].to_vec();
    body.extend_from_slice(data);
    let n = body.len();
    body.rotate_left(rrc % n);
    let plain = k.decrypt(KU_INITIATOR_SEAL, &body).expect("decrypt");
    plain[..plain.len() - 16].to_vec()
}

#[test]
fn sealed_messages_have_the_windows_layout_and_round_trip() {
    let k = key(AES256, 7);
    let mut s = Session {
        key: k.clone(),
        acceptor_subkey: true,
        send_seq: 41,
    };
    let msg = b"<s:Envelope>hello</s:Envelope>";
    let (sig, data) = s.seal(msg).expect("seal");
    // 16-byte token header, 16-byte confounder, 16-byte encrypted header copy, 12-byte HMAC.
    assert_eq!(sig.len(), 60);
    assert_eq!(data.len(), msg.len());
    assert_eq!(&sig[..4], &[0x05, 0x04, SEALED | ACCEPTOR_SUBKEY, 0xff]);
    assert_eq!(u16::from_be_bytes([sig[6], sig[7]]), RRC);
    assert_eq!(u64::from_be_bytes(sig[8..16].try_into().unwrap()), 41);
    assert_eq!(acceptor_unseal(&k, &sig, &data), msg);
    let (sig2, _) = s.seal(msg).expect("seal");
    assert_eq!(u64::from_be_bytes(sig2[8..16].try_into().unwrap()), 42);

    for rrc in [0, 12, 28, 60] {
        let (sig, data) = acceptor_seal(&k, 9, b"answer", rrc);
        assert_eq!(
            s.unseal(&sig, &data).expect("unseal"),
            b"answer",
            "rrc {rrc}"
        );
    }
}

#[test]
fn a_tampered_or_reflected_message_is_refused() {
    let k = key(AES128, 3);
    let mut s = Session {
        key: k.clone(),
        acceptor_subkey: true,
        send_seq: 0,
    };
    let (sig, mut data) = acceptor_seal(&k, 1, b"answer", RRC);
    data[0] ^= 1;
    let e = s.unseal(&sig, &data).unwrap_err();
    assert!(e.message.contains("integrity"), "{e:?}");
    // Our own message sent back to us lacks the acceptor flag.
    let (sig, data) = s.seal(b"question").expect("seal");
    let e = s.unseal(&sig, &data).unwrap_err();
    assert!(e.message.contains("from this client"), "{e:?}");
    let e = s.unseal(&[0; 8], b"").unwrap_err();
    assert!(e.message.contains("too short"), "{e:?}");
    // A header that disagrees with its encrypted copy.
    let (mut sig, data) = acceptor_seal(&k, 1, b"answer", RRC);
    sig[15] ^= 1;
    let e = s.unseal(&sig, &data).unwrap_err();
    assert!(e.message.contains("does not match"), "{e:?}");
}

fn request(now: DateTime<Utc>) -> Request {
    Request {
        user: "monitor".into(),
        realm: "EXAMPLE.TEST".into(),
        password: "pw".into(),
        kdc: "127.0.0.1".into(),
        service_host: "web.example.test".into(),
        now,
        channel_bindings: [0; 16],
    }
}

#[test]
fn the_spnego_token_carries_a_mutual_ap_req_with_the_gss_checksum() {
    let now = Utc::now();
    let r = request(now);
    let service_key = key(AES256, 1);
    let ticket = ApplicationTag(picky_krb::data_types::TicketInner {
        tkt_vno: ExplicitContextTag0::from(int(5)),
        realm: ExplicitContextTag1::from(kstring("EXAMPLE.TEST").unwrap()),
        sname: ExplicitContextTag2::from(principal(NT_SRV_INST, &["HTTP", "web"]).unwrap()),
        enc_part: ExplicitContextTag3::from(service_key.encrypted(2, b"ticket").unwrap()),
    });
    let subkey = key(AES256, 2);
    let token = ap_req_token(&r, &ticket, &service_key, &subkey, 1234).expect("token");
    let init: ApplicationTag0<GssApiNegInit> = der_from(&token, "token").expect("SPNEGO");
    assert_eq!(init.0.oid, oid(SPNEGO_OID).unwrap());
    let neg = init.0.neg_token_init.0;
    assert_eq!(
        neg.mech_types.0.as_ref().unwrap().0.0,
        vec![oid(KRB5_OID).unwrap()]
    );
    let mech = neg.mech_token.0.as_ref().unwrap().0.0.clone();
    let krb = KrbMessage::<ApplicationTag<ApReqInner, 14>>::decode_application_krb_message(&mech)
        .expect("krb5 token");
    assert_eq!(krb.0.krb5_token_id, [0x01, 0x00]);
    let ap = krb.0.krb_msg.0;
    // The first byte of a DER bit string counts its unused bits.
    assert_eq!(ap.ap_options.0.0.as_bytes(), &[0, 0x20, 0, 0, 0]);
    let plain = service_key
        .decrypt(KU_AP_REQ_AUTHENTICATOR, &ap.authenticator.0.cipher.0.0)
        .expect("authenticator");
    let auth: ApplicationTag<AuthenticatorInner, 2> = der_from(&plain, "auth").unwrap();
    let auth = auth.0;
    let ck = auth.cksum.0.as_ref().unwrap();
    assert_eq!(int_value(&ck.0.cksumtype.0).unwrap(), 0x8003);
    let sum = &ck.0.checksum.0.0;
    assert_eq!(sum.len(), 24);
    assert_eq!(&sum[..4], &16u32.to_le_bytes());
    assert_eq!(&sum[20..], &GSS_FLAGS.to_le_bytes());
    assert_eq!(
        int_value(&auth.seq_number.0.as_ref().unwrap().0).unwrap(),
        1234
    );
    assert_eq!(
        Key::from_asn1(&auth.subkey.0.as_ref().unwrap().0)
            .unwrap()
            .value,
        subkey.value
    );
    assert_eq!(auth.ctime.0, kerberos_time(now).unwrap().0);
}

#[test]
fn kdc_errors_become_failure_kinds_people_can_act_on() {
    let r = request(Utc::now());
    let err = |code: u32| {
        let e = KrbErrorInner {
            pvno: ExplicitContextTag0::from(int(5)),
            msg_type: ExplicitContextTag1::from(int(30)),
            ctime: Optional::from(None),
            cusec: Optional::from(None),
            stime: picky_asn1::wrapper::ExplicitContextTag4::from(kerberos_time(r.now).unwrap().0),
            susec: picky_asn1::wrapper::ExplicitContextTag5::from(int(0)),
            error_code: picky_asn1::wrapper::ExplicitContextTag6::from(code),
            crealm: Optional::from(None),
            cname: Optional::from(None),
            realm: picky_asn1::wrapper::ExplicitContextTag9::from(kstring("EXAMPLE.TEST").unwrap()),
            sname: picky_asn1::wrapper::ExplicitContextTag10::from(
                principal(NT_SRV_INST, &["krbtgt", "EXAMPLE.TEST"]).unwrap(),
            ),
            e_text: Optional::from(None),
            e_data: Optional::from(None),
        };
        kdc_error(&e, &r)
    };
    for (code, kind, text) in [
        (
            6,
            FailureKind::AuthFailed,
            "does not know the user monitor@EXAMPLE.TEST",
        ),
        (
            18,
            FailureKind::AuthFailed,
            "disabled, locked out or expired",
        ),
        (23, FailureKind::AuthFailed, "has expired"),
        (24, FailureKind::AuthFailed, "rejected the password"),
        (
            7,
            FailureKind::Config,
            "no service principal HTTP/web.example.test",
        ),
        (14, FailureKind::Config, "no AES key"),
        (37, FailureKind::Config, "synchronise both with NTP"),
        (68, FailureKind::Config, "not responsible for the realm"),
        (60, FailureKind::Protocol, "Kerberos error 60"),
    ] {
        let e = err(code);
        assert_eq!(e.kind, kind, "{code}");
        assert!(e.message.contains(text), "{code}: {}", e.message);
        assert!(!e.message.contains("pw"), "{}", e.message);
    }
}

#[test]
fn rc4_and_des_are_refused_by_name() {
    assert!(suite(23).unwrap_err().message.contains("RC4"));
    assert!(suite(3).unwrap_err().message.contains("only AES"));
    assert!(suite(18).is_ok() && suite(17).is_ok());
}

#[test]
fn numbers_decode_with_their_sign() {
    assert_eq!(int_value(&int(0)).unwrap(), 0);
    assert_eq!(int_value(&int(0x7fff_ffff)).unwrap(), 0x7fff_ffff);
    assert_eq!(int_value(&int(0x8003)).unwrap(), 0x8003);
    assert_eq!(
        int_value(&IntegerAsn1::from_bytes_be_signed(vec![0xff])).unwrap(),
        -1
    );
    assert!(int_value(&IntegerAsn1::from_bytes_be_unsigned(vec![1; 5])).is_err());
}

#[tokio::test]
async fn kdc_addresses_take_an_optional_port() {
    let d = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        kdc_address("127.0.0.1", d).await.unwrap(),
        "127.0.0.1:88".parse().unwrap()
    );
    assert_eq!(
        kdc_address("127.0.0.1:750", d).await.unwrap(),
        "127.0.0.1:750".parse().unwrap()
    );
    assert_eq!(
        kdc_address("::1", d).await.unwrap(),
        "[::1]:88".parse().unwrap()
    );
    assert_eq!(
        kdc_address("[::1]:89", d).await.unwrap(),
        "[::1]:89".parse().unwrap()
    );
    let e = kdc_address("no-such-kdc.invalid", d).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Config);
}

#[tokio::test]
async fn an_unreachable_or_silent_kdc_is_reported_as_such() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut r = request(Utc::now());
    r.kdc = format!("127.0.0.1:{port}");
    let e = begin(&r, Instant::now() + Duration::from_secs(5))
        .await
        .err()
        .expect("fails");
    assert_eq!(e.kind, FailureKind::Unreachable, "{e:?}");

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    r.kdc = silent.local_addr().unwrap().to_string();
    let hold = tokio::spawn(async move {
        let (_s, _) = silent.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let e = begin(&r, Instant::now() + Duration::from_millis(300))
        .await
        .err()
        .expect("fails");
    assert_eq!(e.kind, FailureKind::Timeout, "{e:?}");
    hold.abort();
}

#[tokio::test]
async fn an_oversized_kdc_reply_is_refused() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await.unwrap();
        let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut req).await.unwrap();
        s.write_all(&(10_000_000u32).to_be_bytes()).await.unwrap();
    });
    let e = kdc_call(addr, b"x", Instant::now() + Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(e.message.contains("more than"), "{e:?}");
}

// The lab: an MIT KDC and a WS-Man endpoint on MIT GSSAPI (tests/kerberos-lab). ------------

struct Lab {
    kdc: String,
    wsman: SocketAddr,
    password: String,
}

/// The lab tests count KDC requests, which are counted for the whole process.
static LAB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn lab() -> Option<Lab> {
    // The same three variables point at a Windows domain controller for the `dc_` tests,
    // which also set the realm; the MIT lab's users and realm do not exist there.
    if std::env::var("PROBEWARD_TEST_KRB_REALM").is_ok() {
        println!("PROBEWARD_TEST_KRB_REALM is set, so the MIT lab tests are not run");
        return None;
    }
    let (Ok(kdc), Ok(wsman), Ok(password)) = (
        std::env::var("PROBEWARD_TEST_KRB_KDC"),
        std::env::var("PROBEWARD_TEST_KRB_WSMAN"),
        std::env::var("PROBEWARD_TEST_KRB_PASSWORD"),
    ) else {
        println!("PROBEWARD_TEST_KRB_KDC/WSMAN/PASSWORD not set, Kerberos lab test not run");
        return None;
    };
    Some(Lab {
        kdc,
        wsman: wsman.parse().expect("WSMAN as address:port"),
        password,
    })
}

fn lab_target(lab: &Lab, user: &str, password: &str, host: &str, auth: WindowsAuth) -> WinrmTarget {
    WinrmTarget {
        addr: lab.wsman,
        host: Some(host.into()),
        https: false,
        accept_self_signed: false,
        credential: Credential::Windows {
            username: user.into(),
            password: password.into(),
            domain: None,
            realm: Some("EXAMPLE.TEST".into()),
            kdc: Some(lab.kdc.clone()),
            auth,
            tls_accept_self_signed: false,
        },
        timeout: Duration::from_secs(10),
    }
}

async fn lab_login(t: &WinrmTarget) -> Result<crate::proto::winrm::Session, ProtoError> {
    connect(t, Instant::now() + t.timeout).await
}

#[tokio::test]
async fn lab_a_password_ticket_logs_in_and_messages_are_sealed_both_ways() {
    let Some(lab) = lab() else { return };
    let _one_at_a_time = LAB.lock().await;
    for (user, auth) in [
        ("monitor", WindowsAuth::Kerberos),
        // Negotiate with a realm is Kerberos, not NTLM.
        ("monitor", WindowsAuth::Negotiate),
        // An account without pre-authentication gets its ticket in one round trip.
        ("nopreauth", WindowsAuth::Kerberos),
    ] {
        let t = lab_target(&lab, user, &lab.password, "wsman.example.test", auth);
        let mut s = lab_login(&t).await.expect("login");
        assert!(matches!(s.security, Security::Kerberos(_)), "{user}");
        let q = WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem");
        for _ in 0..3 {
            let rows = s.enumerate(&q).await.expect("a sealed query");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].text("Caption"), Some("Kerberos lab"));
        }
    }
}

#[tokio::test]
async fn lab_the_lab_refuses_clear_text_after_login() {
    let Some(lab) = lab() else { return };
    let _one_at_a_time = LAB.lock().await;
    let t = lab_target(
        &lab,
        "monitor",
        &lab.password,
        "wsman.example.test",
        WindowsAuth::Kerberos,
    );
    let mut s = lab_login(&t).await.expect("login");
    s.security = Security::Transport;
    let q = WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem");
    assert!(s.enumerate(&q).await.is_err());
}

#[tokio::test]
async fn lab_failures_name_their_cause() {
    let Some(lab) = lab() else { return };
    let _one_at_a_time = LAB.lock().await;
    let host = "wsman.example.test";
    let cases = [
        (
            lab_target(
                &lab,
                "monitor",
                "wrong-password",
                host,
                WindowsAuth::Kerberos,
            ),
            FailureKind::AuthFailed,
            "rejected the password for monitor@EXAMPLE.TEST",
        ),
        (
            lab_target(
                &lab,
                "nopreauth",
                "wrong-password",
                host,
                WindowsAuth::Kerberos,
            ),
            FailureKind::AuthFailed,
            "the password is wrong",
        ),
        (
            lab_target(&lab, "nobody", &lab.password, host, WindowsAuth::Kerberos),
            FailureKind::AuthFailed,
            "does not know the user nobody@EXAMPLE.TEST",
        ),
        (
            lab_target(
                &lab,
                "monitor",
                &lab.password,
                "nospn.example.test",
                WindowsAuth::Kerberos,
            ),
            FailureKind::Config,
            "no service principal HTTP/nospn.example.test",
        ),
        (
            // The SPN exists, but the endpoint holds another account's key.
            lab_target(
                &lab,
                "monitor",
                &lab.password,
                "other.example.test",
                WindowsAuth::Kerberos,
            ),
            FailureKind::AuthFailed,
            "could not decrypt the Kerberos ticket",
        ),
    ];
    for (t, kind, text) in cases {
        let e = lab_login(&t).await.err().expect("fails");
        println!("{kind:?}: {}", e.message);
        assert_eq!(e.kind, kind, "{}", e.message);
        assert!(e.message.contains(text), "{}", e.message);
        assert!(!e.message.contains(&lab.password));
    }
}

#[tokio::test]
async fn lab_a_clock_that_is_off_is_named() {
    let Some(lab) = lab() else { return };
    let _one_at_a_time = LAB.lock().await;
    let mut r = request(Utc::now() + chrono::TimeDelta::hours(1));
    r.kdc = lab.kdc.clone();
    r.password = lab.password.clone();
    r.service_host = "wsman.example.test".into();
    let e = begin(&r, Instant::now() + Duration::from_secs(10))
        .await
        .err()
        .expect("fails");
    assert_eq!(e.kind, FailureKind::Config, "{e:?}");
    assert!(e.message.contains("clocks"), "{}", e.message);
}

#[tokio::test]
async fn lab_the_session_and_the_service_ticket_are_kept_for_the_next_poll() {
    let Some(lab) = lab() else { return };
    let _one_at_a_time = LAB.lock().await;
    let client = SystemWinrm::default();
    let pool = client.pool.as_ref().expect("a pool");
    let t = lab_target(
        &lab,
        "monitor",
        &lab.password,
        "wsman.example.test",
        WindowsAuth::Kerberos,
    );
    let q = [WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem")];
    let poll = || async {
        let r = client.query(&t, &q).await.expect("the exchange");
        assert!(r.iter().all(Result::is_ok), "{r:?}");
    };

    // Only the KDC counter is used here: the lab tests run one at a time, but other tests
    // in the process make HTTP requests at the same time.
    let kdc = || wire_counts().kdc_requests;
    let start = kdc();
    poll().await;
    // AS-REQ without pre-authentication, AS-REQ with it, TGS-REQ.
    assert_eq!(kdc() - start, 3);
    assert_eq!(pool.counts(), (1, 1), "a session and a ticket are kept");

    poll().await;
    assert_eq!(kdc() - start, 3, "the kept session needs no ticket");
    assert_eq!(pool.counts(), (1, 1));

    // A new connection (the kept one taken away) still needs no KDC: the ticket is kept.
    let (_, key) = pool.keys(&t);
    drop(pool.take(&key, Instant::now()));
    assert_eq!(pool.counts(), (0, 1));
    poll().await;
    assert_eq!(
        kdc() - start,
        3,
        "the kept ticket opened the new connection"
    );
    assert_eq!(pool.counts(), (1, 1));

    // A wrong password for the same target is a new credential: the KDC is asked, refuses,
    // and nothing of the good credential is handed out for it.
    let bad = lab_target(
        &lab,
        "monitor",
        "wrong-password",
        "wsman.example.test",
        WindowsAuth::Kerberos,
    );
    let e = client.query(&bad, &q).await.expect_err("refused");
    assert_eq!(e.kind, FailureKind::AuthFailed, "{e:?}");
    assert!(kdc() - start > 3);
    assert_eq!(
        pool.counts(),
        (1, 1),
        "the good credential's session and ticket stay"
    );
}

// A Windows domain controller. ----------------------------------------------------------------
//
// PROBEWARD_TEST_KRB_KDC (the controller, with or without a port), _WSMAN (its WinRM address
// and port), _PASSWORD, and for these tests also _REALM (`CORP.EXAMPLE`), _USER (the account
// name without the realm) and _HOST (the controller's DNS name, which the service principal
// is made from; it need not resolve on the machine that runs the test).

struct Dc {
    lab: Lab,
    realm: String,
    user: String,
    host: String,
}

fn dc() -> Option<Dc> {
    let (Ok(realm), Ok(user), Ok(host)) = (
        std::env::var("PROBEWARD_TEST_KRB_REALM"),
        std::env::var("PROBEWARD_TEST_KRB_USER"),
        std::env::var("PROBEWARD_TEST_KRB_HOST"),
    ) else {
        println!("PROBEWARD_TEST_KRB_REALM/USER/HOST not set, domain controller test not run");
        return None;
    };
    let (Ok(kdc), Ok(wsman), Ok(password)) = (
        std::env::var("PROBEWARD_TEST_KRB_KDC"),
        std::env::var("PROBEWARD_TEST_KRB_WSMAN"),
        std::env::var("PROBEWARD_TEST_KRB_PASSWORD"),
    ) else {
        println!("PROBEWARD_TEST_KRB_KDC/WSMAN/PASSWORD not set, domain controller test not run");
        return None;
    };
    Some(Dc {
        lab: Lab {
            kdc,
            wsman: wsman.parse().expect("WSMAN as address:port"),
            password,
        },
        realm,
        user,
        host,
    })
}

fn dc_target(dc: &Dc, password: &str, host: &str, auth: WindowsAuth) -> WinrmTarget {
    let mut t = lab_target(&dc.lab, &dc.user, password, host, auth);
    if let Credential::Windows { realm, .. } = &mut t.credential {
        *realm = Some(dc.realm.clone());
    }
    t.timeout = Duration::from_secs(20);
    t
}

#[tokio::test]
async fn dc_kerberos_logs_in_to_a_domain_controller_and_seals_both_ways() {
    let Some(dc) = dc() else { return };
    let _one_at_a_time = LAB.lock().await;
    for auth in [WindowsAuth::Kerberos, WindowsAuth::Negotiate] {
        let t = dc_target(&dc, &dc.lab.password, &dc.host, auth);
        let mut s = lab_login(&t).await.expect("login");
        assert!(matches!(s.security, Security::Kerberos(_)));
        let q = WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem");
        for _ in 0..3 {
            let rows = s.enumerate(&q).await.expect("a sealed query");
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0]
                    .text("Caption")
                    .is_some_and(|c| c.contains("Windows"))
            );
        }
    }
}

#[tokio::test]
async fn dc_failures_name_their_cause() {
    let Some(dc) = dc() else { return };
    let _one_at_a_time = LAB.lock().await;
    let wrong = dc_target(&dc, "wrong-password", &dc.host, WindowsAuth::Kerberos);
    let e = lab_login(&wrong).await.err().expect("fails");
    println!("{:?}: {}", e.kind, e.message);
    assert_eq!(e.kind, FailureKind::AuthFailed, "{}", e.message);
    assert!(!e.message.contains("wrong-password"));
    assert!(!e.message.contains(&dc.lab.password));

    let nospn = dc_target(
        &dc,
        &dc.lab.password,
        &format!("nospn.{}", dc.realm.to_lowercase()),
        WindowsAuth::Kerberos,
    );
    let e = lab_login(&nospn).await.err().expect("fails");
    println!("{:?}: {}", e.kind, e.message);
    assert_eq!(e.kind, FailureKind::Config, "{}", e.message);
    assert!(e.message.contains("no service principal"), "{}", e.message);
}

#[tokio::test]
async fn dc_the_session_and_the_service_ticket_are_kept_for_the_next_poll() {
    let Some(dc) = dc() else { return };
    let _one_at_a_time = LAB.lock().await;
    let client = SystemWinrm::default();
    let pool = client.pool.as_ref().expect("a pool");
    let t = dc_target(&dc, &dc.lab.password, &dc.host, WindowsAuth::Kerberos);
    let q = [WqlQuery::cimv2("SELECT Caption FROM Win32_OperatingSystem")];
    let kdc = || wire_counts().kdc_requests;
    let start = kdc();
    let r = client.query(&t, &q).await.expect("the exchange");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    // AS-REQ without pre-authentication, AS-REQ with it, TGS-REQ. Other tests in the process
    // count too, so this is a lower bound and the second poll is measured on its own.
    assert!(kdc() - start >= 3);
    assert_eq!(pool.counts(), (1, 1));
    let after_first = kdc();
    let r = client.query(&t, &q).await.expect("the exchange");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    assert_eq!(kdc(), after_first, "the kept session needs no ticket");
}
