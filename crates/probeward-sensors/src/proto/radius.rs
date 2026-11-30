//! RADIUS (RFC 2865) client: one Access-Request with PAP or CHAP, and the check of the answer.
//!
//! Every request carries a Message-Authenticator (RFC 3579), which servers that have closed the
//! "Blast-RADIUS" hole insist on and the rest ignore. The reply is accepted only when its
//! Response Authenticator, and its Message-Authenticator when it has one, prove that the server
//! knows the shared secret.

use crate::error::{ProtoError, io_error};
use crate::proto::winrm::ntlm::{hmac_md5, md5};
use crate::proto::winrm::random_bytes;
use async_trait::async_trait;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const ACCESS_REQUEST: u8 = 1;
const ACCESS_ACCEPT: u8 = 2;
const ACCESS_REJECT: u8 = 3;
const ACCESS_CHALLENGE: u8 = 11;

const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;
const CHAP_PASSWORD: u8 = 3;
const NAS_IDENTIFIER: u8 = 32;
const REPLY_MESSAGE: u8 = 18;
const CHAP_CHALLENGE: u8 = 60;
const MESSAGE_AUTHENTICATOR: u8 = 80;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RadiusAuth {
    Pap,
    Chap,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RadiusCode {
    Accept,
    Reject,
    /// The server wants more from the user (a token, a second factor). It is alive and has
    /// recognised the client, but it has not decided.
    Challenge,
}

impl RadiusCode {
    pub fn name(self) -> &'static str {
        match self {
            RadiusCode::Accept => "Access-Accept",
            RadiusCode::Reject => "Access-Reject",
            RadiusCode::Challenge => "Access-Challenge",
        }
    }
}

#[derive(Clone)]
pub struct RadiusRequest {
    pub server: SocketAddr,
    pub secret: String,
    pub username: String,
    pub password: String,
    pub auth: RadiusAuth,
    pub nas_identifier: String,
    pub timeout: Duration,
}

impl fmt::Debug for RadiusRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RadiusRequest")
            .field("server", &self.server)
            .field("auth", &self.auth)
            .field("credentials", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadiusReply {
    pub code: RadiusCode,
    /// The server's Reply-Message, cleaned of control characters and cut short.
    pub message: Option<String>,
    pub elapsed: Duration,
}

#[async_trait]
pub trait RadiusClient: Send + Sync {
    async fn authenticate(&self, req: &RadiusRequest) -> Result<RadiusReply, ProtoError>;
}

pub struct SystemRadius;

fn push_attr(out: &mut Vec<u8>, kind: u8, value: &[u8]) -> Result<(), ProtoError> {
    let len = u8::try_from(value.len() + 2)
        .map_err(|_| ProtoError::config("a RADIUS attribute is longer than 253 bytes"))?;
    out.push(kind);
    out.push(len);
    out.extend_from_slice(value);
    Ok(())
}

/// RFC 2865 section 5.2: the password, padded to whole blocks, masked block by block with
/// MD5 of the secret and the previous cipher block (the request authenticator for the first).
fn hide_password(password: &[u8], secret: &[u8], request_auth: &[u8; 16]) -> Vec<u8> {
    let mut padded = password.to_vec();
    padded.resize(padded.len().div_ceil(16).max(1) * 16, 0);
    let mut out = Vec::with_capacity(padded.len());
    let mut prev: Vec<u8> = request_auth.to_vec();
    for block in padded.chunks(16) {
        let mask = md5(&[secret, &prev]);
        let cipher: Vec<u8> = block.iter().zip(mask).map(|(p, m)| p ^ m).collect();
        prev.clone_from(&cipher);
        out.extend_from_slice(&cipher);
    }
    out
}

/// A request and the authenticator it was sent with. Pure, apart from the random numbers the
/// caller passes in, so the tests can check it byte for byte.
pub(crate) fn build_request(
    req: &RadiusRequest,
    id: u8,
    request_auth: [u8; 16],
    chap_challenge: [u8; 16],
    chap_id: u8,
) -> Result<Vec<u8>, ProtoError> {
    let secret = req.secret.as_bytes();
    let mut attrs = Vec::new();
    push_attr(&mut attrs, USER_NAME, req.username.as_bytes())?;
    match req.auth {
        RadiusAuth::Pap => {
            let hidden = hide_password(req.password.as_bytes(), secret, &request_auth);
            push_attr(&mut attrs, USER_PASSWORD, &hidden)?;
        }
        RadiusAuth::Chap => {
            let digest = md5(&[&[chap_id], req.password.as_bytes(), &chap_challenge]);
            let mut value = vec![chap_id];
            value.extend_from_slice(&digest);
            push_attr(&mut attrs, CHAP_PASSWORD, &value)?;
            push_attr(&mut attrs, CHAP_CHALLENGE, &chap_challenge)?;
        }
    }
    push_attr(&mut attrs, NAS_IDENTIFIER, req.nas_identifier.as_bytes())?;
    // The Message-Authenticator covers the whole packet with its own value zeroed.
    let ma_at = 20 + attrs.len() + 2;
    push_attr(&mut attrs, MESSAGE_AUTHENTICATOR, &[0u8; 16])?;
    let total = u16::try_from(20 + attrs.len())
        .map_err(|_| ProtoError::config("the RADIUS request is too long"))?;
    let mut p = Vec::with_capacity(usize::from(total));
    p.push(ACCESS_REQUEST);
    p.push(id);
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&request_auth);
    p.extend_from_slice(&attrs);
    let mac = hmac_md5(secret, &[&p]);
    p[ma_at..ma_at + 16].copy_from_slice(&mac);
    Ok(p)
}

fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

/// Check and read an answer to the request that was sent with `request_auth` and `id`.
pub(crate) fn parse_reply(
    p: &[u8],
    id: u8,
    request_auth: &[u8; 16],
    secret: &[u8],
) -> Result<(RadiusCode, Option<String>), ProtoError> {
    if p.len() < 20 {
        return Err(ProtoError::protocol(
            "the RADIUS answer is shorter than a header",
        ));
    }
    let declared = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if declared < 20 || declared > p.len() {
        return Err(ProtoError::protocol(
            "the RADIUS answer's length field does not fit the datagram",
        ));
    }
    let p = &p[..declared];
    if p[1] != id {
        return Err(ProtoError::protocol(
            "the RADIUS answer belongs to a different request",
        ));
    }
    let code = match p[0] {
        ACCESS_ACCEPT => RadiusCode::Accept,
        ACCESS_REJECT => RadiusCode::Reject,
        ACCESS_CHALLENGE => RadiusCode::Challenge,
        other => {
            return Err(ProtoError::protocol(format!(
                "the RADIUS answer has code {other}, not an Access-Accept, -Reject or -Challenge"
            )));
        }
    };
    // Response Authenticator = MD5(Code, ID, Length, Request Authenticator, Attributes, Secret).
    let expected = md5(&[&p[..4], request_auth, &p[20..], secret]);
    if p[4..20] != expected {
        return Err(ProtoError::protocol(
            "the RADIUS answer failed authentication: the server signed it with a different \
             shared secret than the one in the credential",
        ));
    }
    let mut message = String::new();
    let mut rest = &p[20..];
    let mut ma: Option<usize> = None;
    let mut at = 20usize;
    while !rest.is_empty() {
        if rest.len() < 2 || usize::from(rest[1]) < 2 || usize::from(rest[1]) > rest.len() {
            return Err(ProtoError::protocol(
                "the RADIUS answer has a damaged attribute list",
            ));
        }
        let len = usize::from(rest[1]);
        let value = &rest[2..len];
        match rest[0] {
            REPLY_MESSAGE => message.push_str(&printable(value)),
            MESSAGE_AUTHENTICATOR if value.len() == 16 => ma = Some(at + 2),
            _ => {}
        }
        rest = &rest[len..];
        at += len;
    }
    if let Some(ma_at) = ma {
        // The answer's own Message-Authenticator is computed with the request's authenticator
        // in the header and its own value zeroed.
        let mut copy = p.to_vec();
        copy[4..20].copy_from_slice(request_auth);
        copy[ma_at..ma_at + 16].fill(0);
        if p[ma_at..ma_at + 16] != hmac_md5(secret, &[&copy]) {
            return Err(ProtoError::protocol(
                "the RADIUS answer's Message-Authenticator is wrong: the shared secret differs",
            ));
        }
    }
    let message = message.trim().to_owned();
    Ok((code, (!message.is_empty()).then_some(message)))
}

#[async_trait]
impl RadiusClient for SystemRadius {
    async fn authenticate(&self, req: &RadiusRequest) -> Result<RadiusReply, ProtoError> {
        let rnd = random_bytes::<34>()?;
        let mut request_auth = [0u8; 16];
        request_auth.copy_from_slice(&rnd[..16]);
        let mut challenge = [0u8; 16];
        challenge.copy_from_slice(&rnd[16..32]);
        let (id, chap_id) = (rnd[32], rnd[33]);
        let packet = build_request(req, id, request_auth, challenge, chap_id)?;

        let bind = if req.server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|e| io_error("open a UDP socket", &e))?;
        sock.connect(req.server)
            .await
            .map_err(|e| io_error(&format!("connect to {}", req.server), &e))?;
        let started = Instant::now();
        // UDP loses datagrams: ask again, with the same identifier and authenticator, after a
        // third and two thirds of the time allowed, as RFC 5080 recommends for a client.
        let mut next_send = Duration::ZERO;
        let mut buf = vec![0u8; 4096];
        loop {
            let waited = started.elapsed();
            if waited >= next_send && next_send < req.timeout {
                sock.send(&packet)
                    .await
                    .map_err(|e| io_error(&format!("send to {}", req.server), &e))?;
                next_send += req.timeout / 3;
            }
            let wake = next_send.min(req.timeout);
            let wait = wake.saturating_sub(started.elapsed());
            if started.elapsed() >= req.timeout {
                return Err(ProtoError::timeout(format!(
                    "{} did not answer within {} ms: the server is down, it does not accept \
                     requests from this probe's address, or it ignored a request signed with a \
                     different shared secret",
                    req.server,
                    req.timeout.as_millis()
                )));
            }
            match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                Err(_) => continue,
                Ok(Err(e)) => return Err(io_error(&format!("receive from {}", req.server), &e)),
                Ok(Ok(n)) => {
                    // An answer to some other request is not ours: keep waiting.
                    if n < 20 || buf[1] != id {
                        continue;
                    }
                    let (code, message) =
                        parse_reply(&buf[..n], id, &request_auth, req.secret.as_bytes())?;
                    return Ok(RadiusReply {
                        code,
                        message,
                        elapsed: started.elapsed(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(auth: RadiusAuth) -> RadiusRequest {
        RadiusRequest {
            server: "192.0.2.1:1812".parse().expect("address"),
            secret: "testing123".into(),
            username: "alice".into(),
            password: "correct horse".into(),
            auth,
            nas_identifier: "probeward".into(),
            timeout: Duration::from_secs(1),
        }
    }

    /// A server's answer to `request`, signed with `secret`.
    fn answer(code: u8, id: u8, request_auth: &[u8; 16], secret: &[u8], attrs: &[u8]) -> Vec<u8> {
        let len = u16::try_from(20 + attrs.len()).expect("short");
        let mut p = vec![code, id];
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(attrs);
        let auth = md5(&[&p[..4], request_auth, &p[20..], secret]);
        p[4..20].copy_from_slice(&auth);
        p
    }

    #[test]
    fn the_password_is_hidden_as_rfc_2865_describes() {
        // The worked example of the RFC does not exist; check the construction instead: the
        // first block is the password XOR MD5(secret + authenticator), and the result is undone
        // by doing the same again.
        let auth = [7u8; 16];
        let hidden = hide_password(b"hunter2", b"s3cret", &auth);
        assert_eq!(hidden.len(), 16);
        let mask = md5(&[b"s3cret", &auth]);
        let mut plain: Vec<u8> = hidden.iter().zip(mask).map(|(h, m)| h ^ m).collect();
        assert!(plain.starts_with(b"hunter2"));
        plain.truncate(7);
        assert_eq!(plain, b"hunter2");
        // 17 bytes need two blocks, the second masked with the first cipher block.
        let long = hide_password(&[b'a'; 17], b"s3cret", &auth);
        assert_eq!(long.len(), 32);
        let mask2 = md5(&[b"s3cret", &long[..16]]);
        assert_eq!(long[16] ^ mask2[0], b'a');
        assert_eq!(long[17] ^ mask2[1], 0);
        // An empty password is one block of padding.
        assert_eq!(hide_password(b"", b"s3cret", &auth).len(), 16);
    }

    #[test]
    fn a_pap_request_is_well_formed_and_signed() {
        let r = req(RadiusAuth::Pap);
        let auth = [9u8; 16];
        let p = build_request(&r, 42, auth, [0; 16], 0).expect("builds");
        assert_eq!(p[0], ACCESS_REQUEST);
        assert_eq!(p[1], 42);
        assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), p.len());
        assert_eq!(&p[4..20], &auth);
        // User-Name first.
        assert_eq!(&p[20..22], &[USER_NAME, 7]);
        assert_eq!(&p[22..27], b"alice");
        // The clear password appears nowhere in the packet.
        assert!(!p.windows(13).any(|w| w == b"correct horse"));
        // The Message-Authenticator is the last attribute and checks out.
        let ma_at = p.len() - 16;
        assert_eq!(&p[ma_at - 2..ma_at], &[MESSAGE_AUTHENTICATOR, 18]);
        let mut zeroed = p.clone();
        zeroed[ma_at..].fill(0);
        assert_eq!(p[ma_at..], hmac_md5(b"testing123", &[&zeroed]));
    }

    #[test]
    fn a_chap_request_carries_the_challenge_and_its_response() {
        let r = req(RadiusAuth::Chap);
        let challenge = [3u8; 16];
        let p = build_request(&r, 1, [0; 16], challenge, 5).expect("builds");
        assert!(p.windows(16).any(|w| w == challenge));
        let digest = md5(&[&[5], b"correct horse", &challenge]);
        assert!(p.windows(16).any(|w| w == digest));
        assert!(!p.windows(13).any(|w| w == b"correct horse"));
        // No User-Password in a CHAP request.
        let mut rest = &p[20..];
        while !rest.is_empty() {
            assert_ne!(rest[0], USER_PASSWORD);
            rest = &rest[usize::from(rest[1])..];
        }
    }

    #[test]
    fn an_overlong_value_is_refused_not_truncated() {
        let mut r = req(RadiusAuth::Pap);
        r.username = "u".repeat(300);
        assert!(build_request(&r, 1, [0; 16], [0; 16], 0).is_err());
    }

    #[test]
    fn replies_are_authenticated_and_read() {
        let auth = [1u8; 16];
        let mut msg = vec![REPLY_MESSAGE, 2 + 7];
        msg.extend_from_slice(b"welcome");
        let ok = answer(ACCESS_ACCEPT, 9, &auth, b"s3cret", &msg);
        assert_eq!(
            parse_reply(&ok, 9, &auth, b"s3cret").expect("accepted"),
            (RadiusCode::Accept, Some("welcome".to_owned()))
        );
        let no = answer(ACCESS_REJECT, 9, &auth, b"s3cret", &[]);
        assert_eq!(
            parse_reply(&no, 9, &auth, b"s3cret").expect("rejected"),
            (RadiusCode::Reject, None)
        );
        let ch = answer(ACCESS_CHALLENGE, 9, &auth, b"s3cret", &[]);
        assert_eq!(
            parse_reply(&ch, 9, &auth, b"s3cret").expect("challenged").0,
            RadiusCode::Challenge
        );
    }

    #[test]
    fn a_reply_signed_with_another_secret_is_not_believed() {
        let auth = [1u8; 16];
        let forged = answer(ACCESS_ACCEPT, 9, &auth, b"other", &[]);
        let e = parse_reply(&forged, 9, &auth, b"s3cret").unwrap_err();
        assert!(e.message.contains("shared secret"), "{e}");
        // Tampering with the code after signing is caught too.
        let mut tampered = answer(ACCESS_REJECT, 9, &auth, b"s3cret", &[]);
        tampered[0] = ACCESS_ACCEPT;
        assert!(parse_reply(&tampered, 9, &auth, b"s3cret").is_err());
    }

    #[test]
    fn a_wrong_message_authenticator_is_caught_and_a_right_one_passes() {
        let auth = [1u8; 16];
        let mut attrs = vec![MESSAGE_AUTHENTICATOR, 18];
        attrs.extend_from_slice(&[0u8; 16]);
        // Sign: first the Message-Authenticator over the packet with the request's
        // authenticator, then the Response Authenticator over everything.
        let build = |secret: &[u8]| {
            let len = u16::try_from(20 + attrs.len()).expect("short");
            let mut p = vec![ACCESS_ACCEPT, 4];
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(&auth);
            p.extend_from_slice(&attrs);
            let mac = hmac_md5(secret, &[&p]);
            p[22..38].copy_from_slice(&mac);
            let resp = md5(&[&p[..4], &auth, &p[20..], secret]);
            p[4..20].copy_from_slice(&resp);
            p
        };
        assert!(parse_reply(&build(b"s3cret"), 4, &auth, b"s3cret").is_ok());
        let mut bad = build(b"s3cret");
        // Damage the Message-Authenticator and re-sign only the Response Authenticator.
        bad[30] ^= 1;
        let resp = md5(&[&bad[..4], &auth, &bad[20..], b"s3cret"]);
        bad[4..20].copy_from_slice(&resp);
        let e = parse_reply(&bad, 4, &auth, b"s3cret").unwrap_err();
        assert!(e.message.contains("Message-Authenticator"), "{e}");
    }

    #[test]
    fn damaged_replies_are_errors_not_panics() {
        let auth = [1u8; 16];
        for bytes in [
            vec![],
            vec![2, 1, 0, 20],
            answer(7, 1, &auth, b"s", &[]),
            {
                let mut p = answer(ACCESS_ACCEPT, 1, &auth, b"s", &[18, 40, 1]);
                p[3] = 100;
                p
            },
            answer(ACCESS_ACCEPT, 1, &auth, b"s", &[18, 1]),
            answer(ACCESS_ACCEPT, 1, &auth, b"s", &[18]),
        ] {
            assert!(parse_reply(&bytes, 1, &auth, b"s").is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn debug_never_shows_the_secret_or_the_password() {
        let text = format!("{:?}", req(RadiusAuth::Pap));
        assert!(
            !text.contains("testing123") && !text.contains("correct horse"),
            "{text}"
        );
        assert!(!text.contains("alice"), "{text}");
    }

    /// Find an attribute in a request.
    fn attr(p: &[u8], kind: u8) -> Option<Vec<u8>> {
        let mut rest = &p[20..];
        while rest.len() >= 2 {
            let len = usize::from(rest[1]);
            if rest[0] == kind {
                return Some(rest[2..len].to_vec());
            }
            rest = &rest[len..];
        }
        None
    }

    /// What a server does: check the Message-Authenticator, decrypt the password, compare it,
    /// answer signed with `sign_with`. It ignores the first `drop_first` datagrams, as a lossy
    /// network would.
    async fn server(
        secret: &'static [u8],
        sign_with: &'static [u8],
        accept_password: &'static str,
        drop_first: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<usize>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = sock.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut received = 0usize;
            loop {
                let Ok(Ok((n, from))) =
                    tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
                else {
                    return received;
                };
                received += 1;
                if received <= drop_first {
                    continue;
                }
                let p = &buf[..n];
                let mut auth = [0u8; 16];
                auth.copy_from_slice(&p[4..20]);
                let ma = attr(p, MESSAGE_AUTHENTICATOR).expect("Message-Authenticator");
                let mut zeroed = p.to_vec();
                let at = zeroed.windows(16).position(|w| w == ma).expect("position");
                zeroed[at..at + 16].fill(0);
                if ma != hmac_md5(secret, &[&zeroed]) {
                    continue; // a real server drops what it cannot authenticate
                }
                let accepted = match attr(p, USER_PASSWORD) {
                    Some(hidden) => {
                        let mask = md5(&[secret, &auth]);
                        let plain: Vec<u8> = hidden.iter().zip(mask).map(|(h, m)| h ^ m).collect();
                        let end = plain.iter().position(|b| *b == 0).unwrap_or(plain.len());
                        &plain[..end] == accept_password.as_bytes()
                    }
                    None => attr(p, CHAP_PASSWORD).is_some(),
                };
                let reply = answer(
                    if accepted {
                        ACCESS_ACCEPT
                    } else {
                        ACCESS_REJECT
                    },
                    p[1],
                    &auth,
                    sign_with,
                    &[],
                );
                let _ = sock.send_to(&reply, from).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn a_real_exchange_accepts_and_rejects() {
        let (addr, _task) = server(b"testing123", b"testing123", "correct horse", 0).await;
        let mut r = req(RadiusAuth::Pap);
        r.server = addr;
        let ok = SystemRadius.authenticate(&r).await.expect("answered");
        assert_eq!(ok.code, RadiusCode::Accept);
        r.password = "wrong".into();
        let no = SystemRadius.authenticate(&r).await.expect("answered");
        assert_eq!(no.code, RadiusCode::Reject);
        r.auth = RadiusAuth::Chap;
        assert!(SystemRadius.authenticate(&r).await.is_ok());
    }

    #[tokio::test]
    async fn a_lost_datagram_is_asked_again() {
        let (addr, task) = server(b"testing123", b"testing123", "correct horse", 1).await;
        let mut r = req(RadiusAuth::Pap);
        r.server = addr;
        r.timeout = Duration::from_millis(900);
        let ok = SystemRadius.authenticate(&r).await.expect("answered");
        assert_eq!(ok.code, RadiusCode::Accept);
        assert!(ok.elapsed >= Duration::from_millis(250), "{:?}", ok.elapsed);
        task.abort();
    }

    #[tokio::test]
    async fn a_server_with_another_secret_is_silent_or_not_believed() {
        // The client signs with its secret; the server cannot verify it and says nothing.
        let (addr, _t) = server(b"other-secret", b"other-secret", "correct horse", 0).await;
        let mut r = req(RadiusAuth::Pap);
        r.server = addr;
        r.timeout = Duration::from_millis(400);
        let e = SystemRadius.authenticate(&r).await.unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Timeout);
        assert!(e.message.contains("shared secret"), "{e}");
        // A server that accepts the request but signs its answer with another secret is caught.
        let (addr, _t) = server(b"testing123", b"forged", "correct horse", 0).await;
        r.server = addr;
        let e = SystemRadius.authenticate(&r).await.unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Protocol);
    }
}
