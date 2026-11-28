//! Kerberos 5 for WinRM: a ticket for `HTTP/<host>` got with the account's password (the
//! RFC 4120 AS and TGS exchanges, over TCP), the AP-REQ sent inside SPNEGO (RFC 4178,
//! RFC 4121 section 4.1), and the RFC 4121 wrap tokens that seal each message on a plain-HTTP
//! connection the way Windows lays them out for WinRM.
//!
//! Only the AES encryption types are offered. RC4 and DES are refused: a domain that still
//! needs them is told so rather than silently downgraded.

use crate::error::ProtoError;
use chrono::{DateTime, Datelike, Timelike, Utc};
use picky_asn1::bit_string::BitString;
use picky_asn1::date::Date;
use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag6,
    ExplicitContextTag7, ExplicitContextTag8, GeneralStringAsn1, GeneralizedTimeAsn1, IntegerAsn1,
    ObjectIdentifierAsn1, OctetStringAsn1, Optional,
};
use picky_asn1_der::application_tag::ApplicationTag;
use picky_krb::crypto::{ChecksumSuite, CipherSuite};
use picky_krb::data_types::{
    AuthenticatorInner, Checksum, EncApRepPartInner, EncryptedData, EncryptionKey, EtypeInfo2,
    KerberosStringAsn1, PaData, PaEncTsEnc, PrincipalName, Ticket,
};
use picky_krb::gss_api::{ApplicationTag0, GssApiNegInit, KrbMessage, NegTokenInit, NegTokenTarg1};
use picky_krb::messages::{
    ApRepInner, ApReqInner, EncKdcRepPart, KdcRep, KdcReq, KdcReqBody, KrbErrorInner,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AES256: i32 = 18;
const AES128: i32 = 17;
const NT_PRINCIPAL: u8 = 1;
const NT_SRV_INST: u8 = 2;
const PA_TGS_REQ: u8 = 1;
const PA_ENC_TIMESTAMP: u8 = 2;
const PA_ETYPE_INFO2: u8 = 19;
const KRB5_OID: &str = "1.2.840.113554.1.2.2";
const SPNEGO_OID: &str = "1.3.6.1.5.5.2";
/// The GSS checksum type of an AP-REQ authenticator (RFC 4121 section 4.1.1).
const GSS_CHECKSUM: u16 = 0x8003;
/// Mutual authentication, replay and sequence detection, confidentiality and integrity.
const GSS_FLAGS: u32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x20;

// Key usage numbers (RFC 4120 section 7.5.1, RFC 4121 section 2).
const KU_PA_ENC_TIMESTAMP: i32 = 1;
const KU_AS_REP: i32 = 3;
const KU_TGS_REQ_CHECKSUM: i32 = 6;
const KU_TGS_REQ_AUTHENTICATOR: i32 = 7;
const KU_TGS_REP: i32 = 8;
const KU_AP_REQ_AUTHENTICATOR: i32 = 11;
const KU_AP_REP: i32 = 12;
const KU_ACCEPTOR_SEAL: i32 = 22;
const KU_INITIATOR_SEAL: i32 = 24;

// Wrap token flags (RFC 4121 section 4.2.2).
const SENT_BY_ACCEPTOR: u8 = 0x01;
const SEALED: u8 = 0x02;
const ACCEPTOR_SUBKEY: u8 = 0x04;
/// The rotation Windows uses for a sealed AES token: the 16-byte encrypted header copy and the
/// 12-byte checksum move to the front, so the WinRM signature is the 60-byte token head and
/// the data part has exactly the plaintext's length.
const RRC: u16 = 28;

/// The most a KDC reply may be. A ticket with a large PAC is a few kilobytes.
const MAX_KDC_REPLY: usize = 256 * 1024;

pub(crate) struct Request {
    /// The account name without the realm.
    pub user: String,
    /// Upper case.
    pub realm: String,
    pub password: String,
    /// `host` or `host:port`; port 88 when none is given.
    pub kdc: String,
    /// The DNS name in the service principal `HTTP/<service_host>`.
    pub service_host: String,
    /// Read once by the caller, so the exchange itself is deterministic in tests.
    pub now: DateTime<Utc>,
    /// MD5 of the GSS channel bindings, all zeros without TLS.
    pub channel_bindings: [u8; 16],
}

#[derive(Clone)]
struct Key {
    etype: i32,
    value: Vec<u8>,
}

impl Key {
    fn suite(&self) -> Result<CipherSuite, ProtoError> {
        suite(self.etype)
    }
    fn encrypt(&self, usage: i32, plain: &[u8]) -> Result<Vec<u8>, ProtoError> {
        self.suite()?
            .cipher()
            .encrypt(&self.value, usage, plain)
            .map_err(|e| ProtoError::internal(format!("Kerberos encryption failed: {e}")))
    }
    fn decrypt(&self, usage: i32, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        self.suite()?
            .cipher()
            .decrypt(&self.value, usage, data)
            .map_err(|e| ProtoError::protocol(format!("Kerberos decryption failed: {e}")))
    }
    fn encrypted(&self, usage: i32, plain: &[u8]) -> Result<EncryptedData, ProtoError> {
        Ok(EncryptedData {
            etype: ExplicitContextTag0::from(int(self.etype as u32)),
            kvno: Optional::from(None),
            cipher: ExplicitContextTag2::from(OctetStringAsn1::from(self.encrypt(usage, plain)?)),
        })
    }
    fn from_asn1(k: &EncryptionKey) -> Result<Key, ProtoError> {
        let etype = int_value(&k.key_type.0)?;
        suite(etype)?;
        Ok(Key {
            etype,
            value: k.key_value.0.0.clone(),
        })
    }
    fn to_asn1(&self) -> EncryptionKey {
        EncryptionKey {
            key_type: ExplicitContextTag0::from(int(self.etype as u32)),
            key_value: ExplicitContextTag1::from(OctetStringAsn1::from(self.value.clone())),
        }
    }
}

fn suite(etype: i32) -> Result<CipherSuite, ProtoError> {
    match etype {
        AES256 => Ok(CipherSuite::Aes256CtsHmacSha196),
        AES128 => Ok(CipherSuite::Aes128CtsHmacSha196),
        23 | 24 => Err(ProtoError::config(
            "the KDC chose RC4 for this ticket; Probeward uses only AES. Enable AES for the \
             account (msDS-SupportedEncryptionTypes) and change its password once",
        )),
        other => Err(ProtoError::config(format!(
            "the KDC chose Kerberos encryption type {other}; Probeward uses only AES (17 and 18)"
        ))),
    }
}

/// The SPNEGO token to send, and what is needed to check the server's answer.
pub(crate) struct Pending {
    pub token: Vec<u8>,
    service_key: Key,
    subkey: Key,
    seq: u32,
    ctime: DateTime<Utc>,
}

/// An established security context.
pub(crate) struct Session {
    key: Key,
    /// True when the acceptor chose its own subkey; both directions then use it and say so.
    acceptor_subkey: bool,
    send_seq: u64,
}

/// A service ticket for `HTTP/<host>` with its session key. It can open any number of
/// connections until it expires, without asking the KDC again.
#[derive(Clone)]
pub(crate) struct ServiceTicket {
    ticket: Ticket,
    key: Key,
    /// When the KDC says the ticket stops being valid.
    pub expires: DateTime<Utc>,
}

/// Gets a service ticket for `HTTP/<host>` and builds the SPNEGO token that carries it.
#[cfg(test)]
pub(crate) async fn begin(r: &Request, deadline: Instant) -> Result<Pending, ProtoError> {
    let t = service_ticket(r, deadline).await?;
    begin_with(r, &t)
}

/// Asks the KDC for a ticket-granting ticket with the password, then for the service ticket.
pub(crate) async fn service_ticket(
    r: &Request,
    deadline: Instant,
) -> Result<ServiceTicket, ProtoError> {
    let kdc = kdc_address(&r.kdc, deadline).await?;
    let user_key_and_tgt = as_exchange(r, kdc, deadline).await?;
    let (ticket, key, expires) = tgs_exchange(r, kdc, deadline, &user_key_and_tgt).await?;
    Ok(ServiceTicket {
        ticket,
        key,
        expires,
    })
}

/// Builds the SPNEGO token for one new connection from a service ticket: a fresh
/// authenticator, subkey and sequence number every time.
pub(crate) fn begin_with(r: &Request, t: &ServiceTicket) -> Result<Pending, ProtoError> {
    let subkey = random_key(t.key.etype)?;
    let seq = random_u31()?;
    let token = ap_req_token(r, &t.ticket, &t.key, &subkey, seq)?;
    Ok(Pending {
        token,
        service_key: t.key.clone(),
        subkey,
        seq,
        ctime: r.now,
    })
}

impl Pending {
    /// Checks the server's mutual authentication answer and sets up the message keys.
    pub(crate) fn finish(self, token: &[u8]) -> Result<Session, ProtoError> {
        let ap_rep = ap_rep_from(token)?;
        let enc = &ap_rep.enc_part.0;
        let plain = self
            .service_key
            .decrypt(KU_AP_REP, &enc.cipher.0.0)
            .map_err(|_| {
                ProtoError::auth(
                    "the server's Kerberos answer does not decrypt with the ticket's session \
                     key: it is not the service the ticket was issued for",
                )
            })?;
        let part: ApplicationTag<EncApRepPartInner, 27> = der_from(&plain, "the AP-REP")?;
        let part = part.0;
        let (ctime, cusec) = kerberos_time(self.ctime)?;
        if part.ctime.0 != ctime || int_value(&part.cusec.0)? != cusec {
            return Err(ProtoError::auth(
                "the server's Kerberos answer is not for this request (its time stamp differs)",
            ));
        }
        let (key, acceptor_subkey) = match part.subkey.0.as_ref() {
            Some(k) => (Key::from_asn1(&k.0)?, true),
            None => (self.subkey.clone(), false),
        };
        Ok(Session {
            key,
            acceptor_subkey,
            send_seq: u64::from(self.seq),
        })
    }
}

impl Session {
    /// Seals one message: the WinRM signature (the token head) and the encrypted message.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ProtoError> {
        let flags = SEALED
            | if self.acceptor_subkey {
                ACCEPTOR_SUBKEY
            } else {
                0
            };
        let header = wrap_header(flags, 0, self.send_seq);
        self.send_seq = self.send_seq.wrapping_add(1);
        let mut to_encrypt = Vec::with_capacity(plain.len() + 16);
        to_encrypt.extend_from_slice(plain);
        to_encrypt.extend_from_slice(&header);
        let mut body = self.key.encrypt(KU_INITIATOR_SEAL, &to_encrypt)?;
        let rrc = usize::from(RRC) % body.len().max(1);
        body.rotate_right(rrc);
        let mut head = wrap_header(flags, RRC, u64::from_be_bytes(seq_bytes(&header))).to_vec();
        // Everything but the plaintext-sized part of the ciphertext goes in the signature.
        let split = body.len() - plain.len();
        head.extend_from_slice(&body[..split]);
        Ok((head, body[split..].to_vec()))
    }

    /// Checks and decrypts a message from the server.
    pub(crate) fn unseal(&mut self, sig: &[u8], data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let bad = |why: &str| ProtoError::protocol(format!("the server's sealed message {why}"));
        if sig.len() < 16 {
            return Err(bad("is too short"));
        }
        let header = &sig[..16];
        if header[..2] != [0x05, 0x04] || header[3] != 0xff {
            return Err(bad("is not a Kerberos wrap token"));
        }
        let flags = header[2];
        if flags & SENT_BY_ACCEPTOR == 0 {
            return Err(bad("claims to come from this client"));
        }
        if flags & SEALED == 0 {
            return Err(bad("is not encrypted"));
        }
        let ec = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let rrc = usize::from(u16::from_be_bytes([header[6], header[7]]));
        let mut body = Vec::with_capacity(sig.len() - 16 + data.len());
        body.extend_from_slice(&sig[16..]);
        body.extend_from_slice(data);
        if body.is_empty() {
            return Err(bad("is empty"));
        }
        let n = body.len();
        body.rotate_left(rrc % n);
        let plain = self
            .key
            .decrypt(KU_ACCEPTOR_SEAL, &body)
            .map_err(|_| bad("fails its integrity check"))?;
        if plain.len() < ec + 16 {
            return Err(bad("is too short"));
        }
        let copy = &plain[plain.len() - 16..];
        // The encrypted copy of the header carries a zero rotation count; the rest must match.
        if copy[..6] != header[..6] || copy[8..] != header[8..] {
            return Err(bad("has a header that does not match its encrypted copy"));
        }
        Ok(plain[..plain.len() - ec - 16].to_vec())
    }
}

fn wrap_header(flags: u8, rrc: u16, seq: u64) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0] = 0x05;
    h[1] = 0x04;
    h[2] = flags;
    h[3] = 0xff;
    // EC stays zero: AES in CTS mode needs no padding.
    h[6..8].copy_from_slice(&rrc.to_be_bytes());
    h[8..].copy_from_slice(&seq.to_be_bytes());
    h
}

fn seq_bytes(header: &[u8; 16]) -> [u8; 8] {
    let mut s = [0u8; 8];
    s.copy_from_slice(&header[8..]);
    s
}

/// What a 401 carrying a Kerberos error says, for the message shown to the user.
pub(crate) fn rejection(token: &[u8]) -> Option<String> {
    let inner = spnego_response_token(token).ok()?;
    let msg =
        KrbMessage::<ApplicationTag<KrbErrorInner, 30>>::decode_application_krb_message(&inner)
            .ok()?;
    let e = msg.0.krb_msg.0;
    let code = e.error_code.0;
    Some(match code {
        37 => "the clocks of Probeward and the target differ too much (Kerberos allows five \
               minutes); synchronise both with NTP"
            .to_owned(),
        31 | 35 | 41 | 44 => {
            "the target could not decrypt the Kerberos ticket: the SPN HTTP/<name> is \
                    registered on a different account than the one the target runs as"
                .to_owned()
        }
        _ => format!("the target answered with Kerberos error {code}"),
    })
}

// The KDC ------------------------------------------------------------------------------------

async fn kdc_address(kdc: &str, deadline: Instant) -> Result<SocketAddr, ProtoError> {
    let kdc = kdc.trim();
    if let Ok(a) = kdc.parse::<SocketAddr>() {
        return Ok(a);
    }
    let target = match kdc.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => kdc.to_owned(),
        _ if kdc.parse::<std::net::IpAddr>().is_ok() && kdc.contains(':') => format!("[{kdc}]:88"),
        _ => format!("{kdc}:88"),
    };
    let lookup = tokio::net::lookup_host(target.clone());
    let mut addrs = tokio::time::timeout_at(deadline.into(), lookup)
        .await
        .map_err(|_| ProtoError::timeout(format!("looking up the KDC {kdc} took too long")))?
        .map_err(|e| {
            ProtoError::config(format!(
                "cannot find the KDC {kdc} ({e}); set the KDC on the credential or make the \
                 realm's name resolve to a domain controller"
            ))
        })?;
    addrs
        .next()
        .ok_or_else(|| ProtoError::config(format!("the KDC name {kdc} has no address")))
}

/// One request and reply over TCP, which frames each message with its 4-byte length.
async fn kdc_call(kdc: SocketAddr, msg: &[u8], deadline: Instant) -> Result<Vec<u8>, ProtoError> {
    super::wire::count(&super::wire::KDC_REQUESTS);
    let work = async {
        let mut s = tokio::net::TcpStream::connect(kdc)
            .await
            .map_err(|e| ProtoError::unreachable(format!("cannot reach the KDC at {kdc}: {e}")))?;
        let len = u32::try_from(msg.len())
            .map_err(|_| ProtoError::internal("Kerberos request too large"))?;
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(msg);
        let io = |e: std::io::Error| ProtoError::protocol(format!("the KDC at {kdc}: {e}"));
        s.write_all(&out).await.map_err(io)?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await.map_err(io)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_KDC_REPLY {
            return Err(ProtoError::protocol(format!(
                "the KDC at {kdc} sent a reply of {len} bytes, more than the {MAX_KDC_REPLY} allowed"
            )));
        }
        let mut reply = vec![0u8; len];
        s.read_exact(&mut reply).await.map_err(io)?;
        Ok(reply)
    };
    tokio::time::timeout_at(deadline.into(), work)
        .await
        .map_err(|_| ProtoError::timeout(format!("no answer from the KDC at {kdc} in time")))?
}

enum Reply {
    Rep(KdcRep),
    Error(KrbErrorInner),
}

fn kdc_reply(bytes: &[u8], rep_tag: u8) -> Result<Reply, ProtoError> {
    match bytes.first() {
        Some(&b) if b == 0x60 | rep_tag => {
            if rep_tag == 11 {
                let r: ApplicationTag<KdcRep, 11> = der_from(bytes, "the KDC reply")?;
                Ok(Reply::Rep(r.0))
            } else {
                let r: ApplicationTag<KdcRep, 13> = der_from(bytes, "the KDC reply")?;
                Ok(Reply::Rep(r.0))
            }
        }
        Some(0x7e) => {
            let e: ApplicationTag<KrbErrorInner, 30> = der_from(bytes, "the KDC error")?;
            Ok(Reply::Error(e.0))
        }
        _ => Err(ProtoError::protocol(
            "the KDC sent something that is not a Kerberos reply",
        )),
    }
}

fn kdc_error(e: &KrbErrorInner, r: &Request) -> ProtoError {
    let who = format!("{}@{}", r.user, r.realm);
    let code = e.error_code.0;
    let text = e
        .e_text
        .0
        .as_ref()
        .map(|t| format!(": {}", t.0.0.as_utf8()))
        .unwrap_or_default();
    match code {
        6 => ProtoError::auth(format!("the KDC does not know the user {who}")),
        18 => ProtoError::auth(format!(
            "the KDC refused {who}: the account is disabled, locked out or expired"
        )),
        23 => ProtoError::auth(format!("the password of {who} has expired")),
        24 => ProtoError::auth(format!("the KDC rejected the password for {who}")),
        7 => ProtoError::config(format!(
            "the KDC has no service principal HTTP/{} in {}: register it (setspn -S) or set \
             the device's host name to the name it is registered under",
            r.service_host, r.realm
        )),
        14 => ProtoError::config(format!(
            "the KDC has no AES key for {who}; enable AES for the account and change its \
             password once"
        )),
        37 => ProtoError::config(
            "the clocks of Probeward and the KDC differ too much (Kerberos allows five \
             minutes); synchronise both with NTP",
        ),
        68 => ProtoError::config(format!(
            "the KDC is not responsible for the realm {}; check the realm and the KDC on the \
             credential",
            r.realm
        )),
        _ => ProtoError::protocol(format!("the KDC answered with Kerberos error {code}{text}")),
    }
}

struct Tgt {
    ticket: Ticket,
    session_key: Key,
}

async fn as_exchange(r: &Request, kdc: SocketAddr, deadline: Instant) -> Result<Tgt, ProtoError> {
    let body = kdc_req_body(
        r,
        Some(principal(NT_PRINCIPAL, &[&r.user])?),
        principal(NT_SRV_INST, &["krbtgt", &r.realm])?,
        // forwardable, renewable, canonicalize, renewable-ok
        [0x40, 0x81, 0x00, 0x10],
    )?;
    let nonce = int_value(&body.nonce.0)?;
    let first = der(&as_req(&body, vec![]), "the AS-REQ")?;
    let (rep, user_key) = match kdc_reply(&kdc_call(kdc, &first, deadline).await?, 11)? {
        // An account that does not require pre-authentication gets its ticket straight away.
        Reply::Rep(rep) => {
            let etype = int_value(&rep.enc_part.0.etype.0)?;
            let salt = rep
                .padata
                .0
                .as_ref()
                .and_then(|p| salt_from_padata(&p.0.0, etype));
            let key = string_to_key(r, etype, salt)?;
            (rep, key)
        }
        Reply::Error(e) if e.error_code.0 == 25 => {
            let (etype, salt) = preauth_etype(&e)?;
            let key = string_to_key(r, etype, salt)?;
            let (ts, usec) = kerberos_time(r.now)?;
            let stamp = PaEncTsEnc {
                patimestamp: ExplicitContextTag0::from(ts),
                pausec: Optional::from(Some(ExplicitContextTag1::from(int(usec as u32)))),
            };
            let enc = key.encrypted(KU_PA_ENC_TIMESTAMP, &der(&stamp, "the time stamp")?)?;
            let pa = pa_data(PA_ENC_TIMESTAMP, der(&enc, "the time stamp")?);
            let second = der(&as_req(&body, vec![pa]), "the AS-REQ")?;
            match kdc_reply(&kdc_call(kdc, &second, deadline).await?, 11)? {
                Reply::Rep(rep) => (rep, key),
                Reply::Error(e) => return Err(kdc_error(&e, r)),
            }
        }
        Reply::Error(e) => return Err(kdc_error(&e, r)),
    };
    let plain = user_key
        .decrypt(KU_AS_REP, &rep.enc_part.0.cipher.0.0)
        .map_err(|_| {
            ProtoError::auth(format!(
                "the KDC's answer does not decrypt with the password of {}@{}: the password is wrong",
                r.user, r.realm
            ))
        })?;
    let part = enc_kdc_rep_part(&plain)?;
    if int_value(&part.nonce.0)? != nonce {
        return Err(ProtoError::protocol(
            "the KDC's answer is for another request",
        ));
    }
    Ok(Tgt {
        ticket: rep.ticket.0,
        session_key: Key::from_asn1(&part.key.0)?,
    })
}

async fn tgs_exchange(
    r: &Request,
    kdc: SocketAddr,
    deadline: Instant,
    tgt: &Tgt,
) -> Result<(Ticket, Key, DateTime<Utc>), ProtoError> {
    let body = kdc_req_body(
        r,
        None,
        principal(NT_SRV_INST, &["HTTP", &r.service_host])?,
        // forwardable, renewable, canonicalize
        [0x40, 0x81, 0x00, 0x00],
    )?;
    let nonce = int_value(&body.nonce.0)?;
    let checksum_type = match tgt.session_key.etype {
        AES256 => ChecksumSuite::HmacSha196Aes256,
        _ => ChecksumSuite::HmacSha196Aes128,
    };
    let sum = checksum_type
        .hasher()
        .checksum(
            &tgt.session_key.value,
            KU_TGS_REQ_CHECKSUM,
            &der(&body, "the TGS-REQ")?,
        )
        .map_err(|e| ProtoError::internal(format!("Kerberos checksum failed: {e}")))?;
    let cksum = Checksum {
        cksumtype: ExplicitContextTag0::from(int(u32::from(checksum_type))),
        checksum: ExplicitContextTag1::from(OctetStringAsn1::from(sum)),
    };
    let authenticator = authenticator(r, Some(cksum), None, None)?;
    let ap_req = ApReqInner {
        pvno: ExplicitContextTag0::from(int(5)),
        msg_type: ExplicitContextTag1::from(int(14)),
        ap_options: ExplicitContextTag2::from(flags([0, 0, 0, 0])),
        ticket: ExplicitContextTag3::from(tgt.ticket.clone()),
        authenticator: ExplicitContextTag4::from(tgt.session_key.encrypted(
            KU_TGS_REQ_AUTHENTICATOR,
            &der(&authenticator, "the authenticator")?,
        )?),
    };
    let ap_req: ApplicationTag<ApReqInner, 14> = ApplicationTag(ap_req);
    let pa = pa_data(PA_TGS_REQ, der(&ap_req, "the AP-REQ")?);
    let req: ApplicationTag<KdcReq, 12> = ApplicationTag(KdcReq {
        pvno: ExplicitContextTag1::from(int(5)),
        msg_type: ExplicitContextTag2::from(int(12)),
        padata: Optional::from(Some(ExplicitContextTag3::from(Asn1SequenceOf::from(vec![
            pa,
        ])))),
        req_body: ExplicitContextTag4::from(body),
    });
    let rep = match kdc_reply(
        &kdc_call(kdc, &der(&req, "the TGS-REQ")?, deadline).await?,
        13,
    )? {
        Reply::Rep(rep) => rep,
        Reply::Error(e) => return Err(kdc_error(&e, r)),
    };
    let plain = tgt
        .session_key
        .decrypt(KU_TGS_REP, &rep.enc_part.0.cipher.0.0)?;
    let part = enc_kdc_rep_part(&plain)?;
    if int_value(&part.nonce.0)? != nonce {
        return Err(ProtoError::protocol(
            "the KDC's answer is for another request",
        ));
    }
    let t = &part.end_time.0.0;
    let expires =
        chrono::NaiveDate::from_ymd_opt(t.year().into(), t.month().into(), t.day().into())
            .and_then(|d| d.and_hms_opt(t.hour().into(), t.minute().into(), t.second().into()))
            .map(|n| n.and_utc())
            .ok_or_else(|| ProtoError::protocol("the KDC's ticket has an invalid end time"))?;
    Ok((rep.ticket.0, Key::from_asn1(&part.key.0)?, expires))
}

fn as_req(body: &KdcReqBody, padata: Vec<PaData>) -> ApplicationTag<KdcReq, 10> {
    ApplicationTag(KdcReq {
        pvno: ExplicitContextTag1::from(int(5)),
        msg_type: ExplicitContextTag2::from(int(10)),
        padata: Optional::from(if padata.is_empty() {
            None
        } else {
            Some(ExplicitContextTag3::from(Asn1SequenceOf::from(padata)))
        }),
        req_body: ExplicitContextTag4::from(body.clone()),
    })
}

fn kdc_req_body(
    r: &Request,
    cname: Option<PrincipalName>,
    sname: PrincipalName,
    options: [u8; 4],
) -> Result<KdcReqBody, ProtoError> {
    let (till, _) = kerberos_time(r.now + chrono::TimeDelta::hours(10))?;
    Ok(KdcReqBody {
        kdc_options: ExplicitContextTag0::from(flags(options)),
        cname: Optional::from(cname.map(ExplicitContextTag1::from)),
        realm: ExplicitContextTag2::from(kstring(&r.realm)?),
        sname: Optional::from(Some(ExplicitContextTag3::from(sname))),
        from: Optional::from(None),
        till: picky_asn1::wrapper::ExplicitContextTag5::from(till),
        rtime: Optional::from(None),
        nonce: ExplicitContextTag7::from(int(random_u31()?)),
        etype: ExplicitContextTag8::from(Asn1SequenceOf::from(vec![
            int(AES256 as u32),
            int(AES128 as u32),
        ])),
        addresses: Optional::from(None),
        enc_authorization_data: Optional::from(None),
        additional_tickets: Optional::from(None),
    })
}

fn enc_kdc_rep_part(plain: &[u8]) -> Result<EncKdcRepPart, ProtoError> {
    // Windows labels the encrypted part of an AS-REP as a TGS one, so either tag is accepted.
    match plain.first() {
        Some(0x79) => Ok(der_from::<ApplicationTag<EncKdcRepPart, 25>>(plain, "the KDC reply")?.0),
        Some(0x7a) => Ok(der_from::<ApplicationTag<EncKdcRepPart, 26>>(plain, "the KDC reply")?.0),
        _ => Err(ProtoError::protocol(
            "the KDC's encrypted answer has an unknown form",
        )),
    }
}

fn preauth_etype(e: &KrbErrorInner) -> Result<(i32, Option<String>), ProtoError> {
    let none = || {
        ProtoError::config(
            "the KDC offers no AES key for the account; enable AES for it and change its \
             password once",
        )
    };
    let data = e.e_data.0.as_ref().ok_or_else(none)?;
    let padata: Asn1SequenceOf<PaData> = der_from(&data.0.0, "the KDC's pre-authentication hint")?;
    for etype in [AES256, AES128] {
        if find_etype(&padata.0, etype) {
            return Ok((etype, salt_from_padata(&padata.0, etype)));
        }
    }
    Err(none())
}

fn etype_info(padata: &[PaData]) -> Option<EtypeInfo2> {
    let pa = padata
        .iter()
        .find(|p| p.padata_type.0.as_unsigned_bytes_be() == [PA_ETYPE_INFO2])?;
    der_from(&pa.padata_data.0.0, "ETYPE-INFO2").ok()
}

fn find_etype(padata: &[PaData], etype: i32) -> bool {
    etype_info(padata).is_some_and(|info| {
        info.0
            .iter()
            .any(|e| int_value(&e.etype.0).ok() == Some(etype))
    })
}

/// The salt the KDC names for `etype`, if it names one; otherwise the default salt applies.
fn salt_from_padata(padata: &[PaData], etype: i32) -> Option<String> {
    let info = etype_info(padata)?;
    let entry = info
        .0
        .iter()
        .find(|e| int_value(&e.etype.0).ok() == Some(etype))?;
    let salt = entry.salt.0.as_ref()?;
    Some(salt.0.0.as_utf8().to_owned())
}

fn string_to_key(r: &Request, etype: i32, salt: Option<String>) -> Result<Key, ProtoError> {
    // RFC 4120 section 4: the default salt is the realm followed by the name's components.
    let salt = salt.unwrap_or_else(|| format!("{}{}", r.realm, r.user));
    let value = suite(etype)?
        .cipher()
        .generate_key_from_password(r.password.as_bytes(), salt.as_bytes())
        .map_err(|e| ProtoError::internal(format!("Kerberos key derivation failed: {e}")))?;
    Ok(Key { etype, value })
}

// The AP exchange ----------------------------------------------------------------------------

fn authenticator(
    r: &Request,
    cksum: Option<Checksum>,
    subkey: Option<&Key>,
    seq: Option<u32>,
) -> Result<ApplicationTag<AuthenticatorInner, 2>, ProtoError> {
    let (ctime, cusec) = kerberos_time(r.now)?;
    Ok(ApplicationTag(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0::from(int(5)),
        crealm: ExplicitContextTag1::from(kstring(&r.realm)?),
        cname: ExplicitContextTag2::from(principal(NT_PRINCIPAL, &[&r.user])?),
        cksum: Optional::from(cksum.map(ExplicitContextTag3::from)),
        cusec: ExplicitContextTag4::from(int(cusec as u32)),
        ctime: ExplicitContextTag5::from(ctime),
        subkey: Optional::from(subkey.map(|k| ExplicitContextTag6::from(k.to_asn1()))),
        seq_number: Optional::from(seq.map(|s| ExplicitContextTag7::from(int(s)))),
        authorization_data: Optional::from(None),
    }))
}

fn ap_req_token(
    r: &Request,
    ticket: &Ticket,
    service_key: &Key,
    subkey: &Key,
    seq: u32,
) -> Result<Vec<u8>, ProtoError> {
    let mut gss = Vec::with_capacity(24);
    gss.extend_from_slice(&16u32.to_le_bytes());
    gss.extend_from_slice(&r.channel_bindings);
    gss.extend_from_slice(&GSS_FLAGS.to_le_bytes());
    let cksum = Checksum {
        cksumtype: ExplicitContextTag0::from(int(u32::from(GSS_CHECKSUM))),
        checksum: ExplicitContextTag1::from(OctetStringAsn1::from(gss)),
    };
    let auth = authenticator(r, Some(cksum), Some(subkey), Some(seq))?;
    let ap_req: ApplicationTag<ApReqInner, 14> = ApplicationTag(ApReqInner {
        pvno: ExplicitContextTag0::from(int(5)),
        msg_type: ExplicitContextTag1::from(int(14)),
        // mutual-required
        ap_options: ExplicitContextTag2::from(flags([0x20, 0, 0, 0])),
        ticket: ExplicitContextTag3::from(ticket.clone()),
        authenticator: ExplicitContextTag4::from(
            service_key.encrypted(KU_AP_REQ_AUTHENTICATOR, &der(&auth, "the authenticator")?)?,
        ),
    });
    let krb5 = oid(KRB5_OID)?;
    let inner = ApplicationTag0(KrbMessage {
        krb5_oid: krb5.clone(),
        krb5_token_id: [0x01, 0x00],
        krb_msg: ap_req,
    });
    let mech_token = der(&inner, "the GSS token")?;
    let init = ApplicationTag0(GssApiNegInit {
        oid: oid(SPNEGO_OID)?,
        neg_token_init: ExplicitContextTag0::from(NegTokenInit {
            mech_types: Optional::from(Some(ExplicitContextTag0::from(Asn1SequenceOf::from(
                vec![krb5],
            )))),
            req_flags: Optional::from(None),
            mech_token: Optional::from(Some(ExplicitContextTag2::from(OctetStringAsn1::from(
                mech_token,
            )))),
            mech_list_mic: Optional::from(None),
        }),
    });
    der(&init, "the SPNEGO token")
}

/// The krb5 token inside a SPNEGO answer; a bare krb5 token is passed through.
fn spnego_response_token(token: &[u8]) -> Result<Vec<u8>, ProtoError> {
    match token.first() {
        Some(0x60) => Ok(token.to_vec()),
        Some(0xa1) => {
            let resp: NegTokenTarg1 = der_from(token, "the SPNEGO answer")?;
            let resp = resp.0;
            if let Some(result) = resp.neg_result.0.as_ref() {
                // ENUMERATED: 0 accept-completed, 1 accept-incomplete, 2 reject.
                if result.0.0.last() == Some(&2) && resp.response_token.0.is_none() {
                    return Err(ProtoError::auth("the server rejected the Kerberos ticket"));
                }
            }
            resp.response_token
                .0
                .as_ref()
                .map(|t| t.0.0.clone())
                .ok_or_else(|| ProtoError::protocol("the SPNEGO answer carries no Kerberos token"))
        }
        _ => Err(ProtoError::protocol(
            "the server's Negotiate answer is not SPNEGO",
        )),
    }
}

fn ap_rep_from(token: &[u8]) -> Result<ApRepInner, ProtoError> {
    let inner = spnego_response_token(token)?;
    if let Ok(m) =
        KrbMessage::<ApplicationTag<ApRepInner, 15>>::decode_application_krb_message(&inner)
        && m.0.krb5_token_id == [0x02, 0x00]
    {
        return Ok(m.0.krb_msg.0);
    }
    if let Ok(m) =
        KrbMessage::<ApplicationTag<KrbErrorInner, 30>>::decode_application_krb_message(&inner)
    {
        return Err(ProtoError::auth(format!(
            "the server refused the Kerberos ticket (Kerberos error {})",
            m.0.krb_msg.0.error_code.0
        )));
    }
    Err(ProtoError::protocol(
        "the server's Kerberos answer is neither an AP-REP nor an error",
    ))
}

// ASN.1 helpers ------------------------------------------------------------------------------

fn der<T: Serialize>(v: &T, what: &str) -> Result<Vec<u8>, ProtoError> {
    picky_asn1_der::to_vec(v).map_err(|e| ProtoError::internal(format!("encoding {what}: {e}")))
}

fn der_from<T: DeserializeOwned>(b: &[u8], what: &str) -> Result<T, ProtoError> {
    picky_asn1_der::from_bytes(b).map_err(|e| ProtoError::protocol(format!("decoding {what}: {e}")))
}

fn int(v: u32) -> IntegerAsn1 {
    IntegerAsn1::from_bytes_be_unsigned(v.to_be_bytes().to_vec())
}

fn int_value(i: &IntegerAsn1) -> Result<i32, ProtoError> {
    let b = i.as_signed_bytes_be();
    if b.len() > 4 {
        return Err(ProtoError::protocol("a Kerberos number is out of range"));
    }
    let negative = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut out = [if negative { 0xff } else { 0 }; 4];
    out[4 - b.len()..].copy_from_slice(b);
    Ok(i32::from_be_bytes(out))
}

fn flags(bytes: [u8; 4]) -> BitStringAsn1 {
    BitStringAsn1::from(BitString::with_bytes(bytes.to_vec()))
}

fn kstring(s: &str) -> Result<KerberosStringAsn1, ProtoError> {
    Ia5String::from_string(s.to_owned())
        .map(GeneralStringAsn1::from)
        .map_err(|_| ProtoError::config(format!("Kerberos names must be plain ASCII: {s}")))
}

fn principal(kind: u8, parts: &[&str]) -> Result<PrincipalName, ProtoError> {
    Ok(PrincipalName {
        name_type: ExplicitContextTag0::from(int(u32::from(kind))),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
            parts
                .iter()
                .map(|p| kstring(p))
                .collect::<Result<Vec<_>, _>>()?,
        )),
    })
}

fn pa_data(kind: u8, data: Vec<u8>) -> PaData {
    PaData {
        padata_type: ExplicitContextTag1::from(int(u32::from(kind))),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(data)),
    }
}

fn oid(s: &str) -> Result<ObjectIdentifierAsn1, ProtoError> {
    oid::ObjectIdentifier::try_from(s)
        .map(ObjectIdentifierAsn1::from)
        .map_err(|_| ProtoError::internal(format!("bad object identifier {s}")))
}

/// Kerberos time has whole seconds; the microseconds travel separately.
fn kerberos_time(t: DateTime<Utc>) -> Result<(GeneralizedTimeAsn1, i32), ProtoError> {
    let d = Date::new(
        u16::try_from(t.year()).map_err(|_| ProtoError::internal("year out of range"))?,
        t.month() as u8,
        t.day() as u8,
        t.hour() as u8,
        t.minute() as u8,
        t.second().min(59) as u8,
    )
    .ok_or_else(|| ProtoError::internal("time out of range"))?;
    Ok((
        GeneralizedTimeAsn1::from(d),
        (t.timestamp_subsec_micros() % 1_000_000) as i32,
    ))
}

fn random_u31() -> Result<u32, ProtoError> {
    Ok(u32::from_be_bytes(super::random_bytes::<4>()?) & 0x7fff_ffff)
}

fn random_key(etype: i32) -> Result<Key, ProtoError> {
    let value = match etype {
        AES256 => super::random_bytes::<32>()?.to_vec(),
        _ => super::random_bytes::<16>()?.to_vec(),
    };
    Ok(Key { etype, value })
}

#[cfg(test)]
mod tests;
