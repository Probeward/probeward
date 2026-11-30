//! NTLMv2 ([MS-NLMP]) for the client side of an HTTP `Negotiate` exchange, with the session
//! security (sealing and signing) WinRM needs to encrypt messages over plain HTTP.
//!
//! Only NTLMv2 with extended session security, 128-bit keys and key exchange is offered.
//! A server that cannot do that is refused rather than talked down to LM or NTLMv1.

use md4::Md4;
use md5::{Digest, Md5};
use rc4::{KeyInit, Rc4, StreamCipher};

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";

pub(crate) const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
pub(crate) const REQUEST_TARGET: u32 = 0x0000_0004;
pub(crate) const NEGOTIATE_SIGN: u32 = 0x0000_0010;
pub(crate) const NEGOTIATE_SEAL: u32 = 0x0000_0020;
pub(crate) const NEGOTIATE_NTLM: u32 = 0x0000_0200;
pub(crate) const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
pub(crate) const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
pub(crate) const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
pub(crate) const NEGOTIATE_VERSION: u32 = 0x0200_0000;
pub(crate) const NEGOTIATE_128: u32 = 0x2000_0000;
pub(crate) const NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
pub(crate) const NEGOTIATE_56: u32 = 0x8000_0000;

/// What the client asks for. Sealing needs signing, key exchange and 128-bit keys.
const CLIENT_FLAGS: u32 = NEGOTIATE_UNICODE
    | REQUEST_TARGET
    | NEGOTIATE_SIGN
    | NEGOTIATE_SEAL
    | NEGOTIATE_NTLM
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_TARGET_INFO
    | NEGOTIATE_VERSION
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH
    | NEGOTIATE_56;

/// The server must grant all of these for message encryption to be possible.
const REQUIRED_FLAGS: u32 = NEGOTIATE_SIGN
    | NEGOTIATE_SEAL
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH;

/// Windows 10 / Server 2016 and later, NTLM revision 15. Informational only.
const VERSION: [u8; 8] = [10, 0, 0x63, 0x45, 0, 0, 0, 0x0F];

const AV_EOL: u16 = 0;
const AV_NB_COMPUTER_NAME: u16 = 1;
const AV_DNS_COMPUTER_NAME: u16 = 3;
const AV_FLAGS: u16 = 6;
const AV_TIMESTAMP: u16 = 7;
const AV_TARGET_NAME: u16 = 9;
const AV_CHANNEL_BINDINGS: u16 = 10;

/// An NTLM exchange went wrong in a way the caller reports as a protocol fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NtlmError(pub String);

impl std::fmt::Display for NtlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(m: impl Into<String>) -> NtlmError {
    NtlmError(m.into())
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn from_utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// HMAC-MD5 (RFC 2104), written out because the construction cannot fail and the generic
/// one returns a `Result` for key lengths it would never reject.
pub(crate) fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Md5::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner: [u8; 16] = inner.finalize().into();
    md5(&[&opad, &inner])
}

pub(crate) fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn rc4(key: &[u8], data: &[u8]) -> Result<Vec<u8>, NtlmError> {
    let mut c = Rc4::new_from_slice(key).map_err(|_| err("RC4 key of an invalid length"))?;
    let mut out = data.to_vec();
    c.apply_keystream(&mut out);
    Ok(out)
}

/// `NTOWFv2`: the NTLMv2 response key.
pub(crate) fn ntowf_v2(user: &str, domain: &str, password: &str) -> [u8; 16] {
    let nt_hash: [u8; 16] = Md4::digest(utf16le(password)).into();
    let identity = format!("{}{domain}", user.to_uppercase());
    hmac_md5(&nt_hash, &[&utf16le(&identity)])
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn read_u16(b: &[u8], at: usize) -> Result<u16, NtlmError> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| err("the NTLM challenge is truncated"))
}
fn read_u32(b: &[u8], at: usize) -> Result<u32, NtlmError> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| err("the NTLM challenge is truncated"))
}

/// A `(length, maxlength, offset)` field pointing into the message payload.
fn read_field(b: &[u8], at: usize) -> Result<&[u8], NtlmError> {
    let len = usize::from(read_u16(b, at)?);
    let offset = usize::try_from(read_u32(b, at + 4)?).map_err(|_| err("bad NTLM offset"))?;
    if len == 0 {
        return Ok(&[]);
    }
    b.get(offset..offset.saturating_add(len))
        .ok_or_else(|| err("an NTLM field points outside the message"))
}

/// The first message: what the client supports.
pub(crate) fn negotiate_message() -> Vec<u8> {
    let mut m = Vec::with_capacity(40);
    m.extend_from_slice(SIGNATURE);
    put_u32(&mut m, 1);
    put_u32(&mut m, CLIENT_FLAGS);
    // Empty domain and workstation fields; their offsets point at the end of the header.
    for _ in 0..2 {
        put_u16(&mut m, 0);
        put_u16(&mut m, 0);
        put_u32(&mut m, 40);
    }
    m.extend_from_slice(&VERSION);
    m
}

/// The server's challenge, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    /// AV pairs as `(id, value)`, without the terminating `MsvAvEOL`.
    pub target_info: Vec<(u16, Vec<u8>)>,
    /// The NetBIOS name of the server, when it sent one. Kept for error messages.
    pub computer_name: Option<String>,
}

impl Challenge {
    pub(crate) fn parse(b: &[u8]) -> Result<Challenge, NtlmError> {
        if b.len() < 48 || &b[..8] != SIGNATURE {
            return Err(err(
                "the server's Negotiate answer is not an NTLM challenge",
            ));
        }
        if read_u32(b, 8)? != 2 {
            return Err(err("expected an NTLM CHALLENGE_MESSAGE"));
        }
        let flags = read_u32(b, 20)?;
        let mut server_challenge = [0u8; 8];
        server_challenge.copy_from_slice(&b[24..32]);
        let info = if flags & NEGOTIATE_TARGET_INFO != 0 {
            read_field(b, 40)?
        } else {
            &[]
        };
        let mut target_info = Vec::new();
        let mut i = 0;
        while i + 4 <= info.len() {
            let id = u16::from_le_bytes([info[i], info[i + 1]]);
            let len = usize::from(u16::from_le_bytes([info[i + 2], info[i + 3]]));
            let value = info
                .get(i + 4..i + 4 + len)
                .ok_or_else(|| err("the NTLM target information is truncated"))?;
            if id == AV_EOL {
                break;
            }
            target_info.push((id, value.to_vec()));
            i += 4 + len;
        }
        let computer_name = target_info
            .iter()
            .find(|(id, _)| *id == AV_DNS_COMPUTER_NAME)
            .or_else(|| {
                target_info
                    .iter()
                    .find(|(id, _)| *id == AV_NB_COMPUTER_NAME)
            })
            .map(|(_, v)| from_utf16le(v));
        Ok(Challenge {
            flags,
            server_challenge,
            target_info,
            computer_name,
        })
    }

    fn timestamp(&self) -> Option<[u8; 8]> {
        self.target_info
            .iter()
            .find(|(id, v)| *id == AV_TIMESTAMP && v.len() == 8)
            .map(|(_, v)| {
                let mut t = [0u8; 8];
                t.copy_from_slice(v);
                t
            })
    }
}

/// Inputs to the AUTHENTICATE message that come from outside: randomness, the clock and the
/// channel the exchange runs on. Kept apart so the message can be checked against the
/// specification's worked example.
#[derive(Clone, Debug)]
pub(crate) struct AuthInputs {
    pub client_challenge: [u8; 8],
    pub exported_session_key: [u8; 16],
    /// Windows FILETIME, used only when the server sent no timestamp of its own.
    pub filetime_now: u64,
    /// `HTTP/host`, sent as `MsvAvTargetName` so the server can tell the client meant it.
    pub target_spn: Option<String>,
    /// MD5 of the `gss_channel_bindings_struct`, for HTTPS. All zeros means none.
    pub channel_bindings: [u8; 16],
}

/// A finished client exchange: the message to send and the keys for session security.
pub(crate) struct Authenticated {
    pub message: Vec<u8>,
    pub session: Session,
}

/// Build the AUTHENTICATE message for `user` in `domain`.
pub(crate) fn authenticate(
    negotiate: &[u8],
    challenge_bytes: &[u8],
    challenge: &Challenge,
    user: &str,
    domain: &str,
    password: &str,
    inputs: &AuthInputs,
) -> Result<Authenticated, NtlmError> {
    let missing = REQUIRED_FLAGS & !challenge.flags;
    if missing != 0 {
        return Err(err(format!(
            "the server does not offer NTLMv2 with 128-bit session security \
             (missing flags {missing:#010x}); message encryption is impossible"
        )));
    }
    // Use the flags both sides agreed on.
    let flags = CLIENT_FLAGS & challenge.flags;

    let server_time = challenge.timestamp();
    let timestamp = server_time.unwrap_or(inputs.filetime_now.to_le_bytes());

    // The target information sent back: the server's, plus our flags, target name and
    // channel bindings. A MIC is sent when the server gave a timestamp, as MS-NLMP requires.
    let with_mic = server_time.is_some();
    let mut pairs: Vec<(u16, Vec<u8>)> = challenge
        .target_info
        .iter()
        .filter(|(id, _)| !matches!(*id, AV_FLAGS | AV_TARGET_NAME | AV_CHANNEL_BINDINGS))
        .cloned()
        .collect();
    let mut av_flags = challenge
        .target_info
        .iter()
        .find(|(id, v)| *id == AV_FLAGS && v.len() == 4)
        .map_or(0, |(_, v)| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
    if with_mic {
        av_flags |= 0x2;
    }
    if av_flags != 0 {
        pairs.push((AV_FLAGS, av_flags.to_le_bytes().to_vec()));
    }
    pairs.push((AV_CHANNEL_BINDINGS, inputs.channel_bindings.to_vec()));
    if let Some(spn) = &inputs.target_spn {
        pairs.push((AV_TARGET_NAME, utf16le(spn)));
    }
    let mut info = Vec::new();
    for (id, v) in &pairs {
        put_u16(&mut info, *id);
        put_u16(
            &mut info,
            u16::try_from(v.len()).map_err(|_| err("NTLM target information value too long"))?,
        );
        info.extend_from_slice(v);
    }
    put_u16(&mut info, AV_EOL);
    put_u16(&mut info, 0);

    let key = ntowf_v2(user, domain, password);
    let mut temp = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
    temp.extend_from_slice(&timestamp);
    temp.extend_from_slice(&inputs.client_challenge);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(&info);
    temp.extend_from_slice(&[0; 4]);
    let nt_proof = hmac_md5(&key, &[&challenge.server_challenge, &temp]);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&temp);
    // With a server timestamp the LMv2 response is all zeros (MS-NLMP 3.3.2).
    let lm_response = if with_mic {
        vec![0u8; 24]
    } else {
        let mut r = hmac_md5(
            &key,
            &[&challenge.server_challenge, &inputs.client_challenge],
        )
        .to_vec();
        r.extend_from_slice(&inputs.client_challenge);
        r
    };
    let session_base_key = hmac_md5(&key, &[&nt_proof]);
    let encrypted_key = rc4(&session_base_key, &inputs.exported_session_key)?;

    let domain_b = utf16le(domain);
    let user_b = utf16le(user);
    let workstation_b: Vec<u8> = Vec::new();
    let payloads: [&[u8]; 6] = [
        &lm_response,
        &nt_response,
        &domain_b,
        &user_b,
        &workstation_b,
        &encrypted_key,
    ];
    let header_len = 88usize;
    let mut m = Vec::new();
    m.extend_from_slice(SIGNATURE);
    put_u32(&mut m, 3);
    let mut offset = header_len;
    for p in payloads {
        let len = u16::try_from(p.len()).map_err(|_| err("NTLM field too long"))?;
        put_u16(&mut m, len);
        put_u16(&mut m, len);
        put_u32(
            &mut m,
            u32::try_from(offset).map_err(|_| err("NTLM message too long"))?,
        );
        offset += p.len();
    }
    put_u32(&mut m, flags);
    m.extend_from_slice(&VERSION);
    let mic_at = m.len();
    m.extend_from_slice(&[0u8; 16]);
    for p in payloads {
        m.extend_from_slice(p);
    }
    if with_mic {
        let mic = hmac_md5(
            &inputs.exported_session_key,
            &[negotiate, challenge_bytes, &m],
        );
        m[mic_at..mic_at + 16].copy_from_slice(&mic);
    }
    Ok(Authenticated {
        message: m,
        session: Session::new(&inputs.exported_session_key)?,
    })
}

const C2S_SIGN: &[u8] = b"session key to client-to-server signing key magic constant\0";
const S2C_SIGN: &[u8] = b"session key to server-to-client signing key magic constant\0";
const C2S_SEAL: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const S2C_SEAL: &[u8] = b"session key to server-to-client sealing key magic constant\0";

struct Direction {
    sign_key: [u8; 16],
    seal: Rc4,
    seq: u32,
}

/// Session security after a successful exchange: sealing towards the server and unsealing
/// what it sends back. Each direction keeps its own RC4 state and sequence number, so
/// messages must be processed in the order they travel.
pub(crate) struct Session {
    out: Direction,
    inc: Direction,
}

impl Session {
    pub(crate) fn new(exported_session_key: &[u8; 16]) -> Result<Session, NtlmError> {
        let dir = |sign: &[u8], seal: &[u8]| -> Result<Direction, NtlmError> {
            let seal_key = md5(&[exported_session_key, seal]);
            Ok(Direction {
                sign_key: md5(&[exported_session_key, sign]),
                seal: Rc4::new_from_slice(&seal_key).map_err(|_| err("RC4 key"))?,
                seq: 0,
            })
        };
        Ok(Session {
            out: dir(C2S_SIGN, C2S_SEAL)?,
            inc: dir(S2C_SIGN, S2C_SEAL)?,
        })
    }

    /// Encrypt a message to the server. Returns the 16-byte signature and the sealed data.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> ([u8; 16], Vec<u8>) {
        let d = &mut self.out;
        let mut sealed = plaintext.to_vec();
        d.seal.apply_keystream(&mut sealed);
        let sig = mac(d, plaintext);
        (sig, sealed)
    }

    /// Decrypt a message from the server and check its signature.
    pub(crate) fn unseal(&mut self, signature: &[u8], sealed: &[u8]) -> Result<Vec<u8>, NtlmError> {
        if signature.len() != 16 {
            return Err(err(format!(
                "an NTLM signature is 16 bytes, the server sent {}",
                signature.len()
            )));
        }
        let d = &mut self.inc;
        let mut plain = sealed.to_vec();
        d.seal.apply_keystream(&mut plain);
        let expected = mac(d, &plain);
        if expected[..] != signature[..] {
            return Err(err(
                "the server's message signature does not verify; the response was altered or \
                 the session keys disagree",
            ));
        }
        Ok(plain)
    }
}

fn mac(d: &mut Direction, message: &[u8]) -> [u8; 16] {
    let seq = d.seq.to_le_bytes();
    let digest = hmac_md5(&d.sign_key, &[&seq, message]);
    let mut checksum = [0u8; 8];
    checksum.copy_from_slice(&digest[..8]);
    d.seal.apply_keystream(&mut checksum);
    let mut sig = [0u8; 16];
    sig[..4].copy_from_slice(&1u32.to_le_bytes());
    sig[4..12].copy_from_slice(&checksum);
    sig[12..].copy_from_slice(&seq);
    d.seq = d.seq.wrapping_add(1);
    sig
}

/// The `MsvAvChannelBindings` value for a TLS connection: MD5 over a
/// `gss_channel_bindings_struct` with empty addresses and `application_data` of
/// `tls-server-end-point:` followed by the certificate hash (RFC 5929).
pub(crate) fn channel_bindings_md5(application_data: &[u8]) -> [u8; 16] {
    let mut s = vec![0u8; 16];
    let len = u32::try_from(application_data.len()).unwrap_or(u32::MAX);
    s.extend_from_slice(&len.to_le_bytes());
    s.extend_from_slice(application_data);
    md5(&[&s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // MS-NLMP 4.2.4: NTLMv2 authentication, worked example.
    #[test]
    fn ntowf_v2_matches_the_specification() {
        assert_eq!(
            ntowf_v2("User", "Domain", "Password").to_vec(),
            hex("0c868a403bfd7a93a3001ef22ef02e3f")
        );
    }

    fn spec_challenge() -> (Vec<u8>, Challenge) {
        // MS-NLMP 4.2.4.3 CHALLENGE_MESSAGE.
        let bytes = hex(concat!(
            "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef",
            "00000000000000002400240044000000060070170000000f53006500720076",
            "006500720002000c0044006f006d00610069006e0001000c00530065007200",
            "7600650072000000000000000000"
        ));
        let c = Challenge::parse(&bytes).unwrap();
        (bytes, c)
    }

    #[test]
    fn parses_the_specification_challenge() {
        let (_, c) = spec_challenge();
        assert_eq!(c.server_challenge.to_vec(), hex("0123456789abcdef"));
        assert_eq!(c.target_info.len(), 2);
        assert_eq!(c.computer_name.as_deref(), Some("Server"));
        assert!(c.timestamp().is_none());
    }

    #[test]
    fn nt_proof_and_session_key_match_the_specification() {
        // Rebuild the NTLMv2 response the way the example does (time 0, no extra pairs)
        // and compare NTProofStr and the encrypted session key.
        let (_, c) = spec_challenge();
        let key = ntowf_v2("User", "Domain", "Password");
        let mut info = Vec::new();
        for (id, v) in &c.target_info {
            put_u16(&mut info, *id);
            put_u16(&mut info, v.len() as u16);
            info.extend_from_slice(v);
        }
        put_u32(&mut info, 0);
        let mut temp = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
        temp.extend_from_slice(&[0; 8]);
        temp.extend_from_slice(&[0xaa; 8]);
        temp.extend_from_slice(&[0; 4]);
        temp.extend_from_slice(&info);
        temp.extend_from_slice(&[0; 4]);
        let proof = hmac_md5(&key, &[&c.server_challenge, &temp]);
        assert_eq!(proof.to_vec(), hex("68cd0ab851e51c96aabc927bebef6a1c"));
        let base = hmac_md5(&key, &[&proof]);
        assert_eq!(base.to_vec(), hex("8de40ccadbc14a82f15cb0ad0de95ca3"));
        assert_eq!(
            rc4(&base, &[0x55; 16]).unwrap(),
            hex("c5dad2544fc9799094ce1ce90bc9d03e")
        );
    }

    #[test]
    fn sealing_matches_the_specification() {
        // MS-NLMP 4.2.4.4: "Plaintext" sealed with the example's session key.
        let mut s = Session::new(&[0x55; 16]).unwrap();
        let (sig, sealed) = s.seal(&utf16le("Plaintext"));
        assert_eq!(sealed, hex("54e50165bf1936dc996020c1811b0f06fb5f"));
        assert_eq!(sig.to_vec(), hex("010000007fb38ec5c55d497600000000"));
    }

    #[test]
    fn a_session_unseals_what_its_peer_sealed() {
        // Swap the directions to play the server.
        let key = [0x42; 16];
        let mut client = Session::new(&key).unwrap();
        let mut server = Session::new(&key).unwrap();
        std::mem::swap(&mut server.out, &mut server.inc);
        for msg in [&b"first"[..], b"second message", b""] {
            let (sig, sealed) = server.seal(msg);
            assert_eq!(client.unseal(&sig, &sealed).unwrap(), msg);
        }
        let (mut sig, sealed) = server.seal(b"tampered");
        sig[5] ^= 1;
        assert!(client.unseal(&sig, &sealed).is_err());
    }

    #[test]
    fn authenticate_message_has_a_valid_mic_when_the_server_sends_a_timestamp() {
        let (_, mut c) = spec_challenge();
        c.target_info
            .push((AV_TIMESTAMP, vec![1, 2, 3, 4, 5, 6, 7, 8]));
        let neg = negotiate_message();
        let chal = b"challenge-bytes".to_vec();
        let inputs = AuthInputs {
            client_challenge: [0xaa; 8],
            exported_session_key: [0x55; 16],
            filetime_now: 0,
            target_spn: Some("HTTP/host.example.test".into()),
            channel_bindings: [0; 16],
        };
        let a = authenticate(&neg, &chal, &c, "User", "Domain", "Password", &inputs).unwrap();
        let m = a.message;
        assert_eq!(&m[..8], SIGNATURE);
        let mut zeroed = m.clone();
        zeroed[72..88].copy_from_slice(&[0; 16]);
        let mic = hmac_md5(&[0x55; 16], &[&neg, &chal, &zeroed]);
        assert_eq!(&m[72..88], &mic);
        // LMv2 is all zeros once a MIC is sent.
        assert_eq!(read_field(&m, 12).unwrap(), &[0u8; 24]);
        assert_eq!(read_field(&m, 36).unwrap(), utf16le("User"));
    }

    #[test]
    fn refuses_a_server_without_session_security() {
        let (_, mut c) = spec_challenge();
        c.flags &= !NEGOTIATE_SEAL;
        let inputs = AuthInputs {
            client_challenge: [0; 8],
            exported_session_key: [0; 16],
            filetime_now: 0,
            target_spn: None,
            channel_bindings: [0; 16],
        };
        let e = authenticate(&[], &[], &c, "u", "d", "p", &inputs)
            .err()
            .unwrap();
        assert!(e.0.contains("session security"), "{e}");
    }
}
