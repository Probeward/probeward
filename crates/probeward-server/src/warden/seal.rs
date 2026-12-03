//! How the core hands a session's credentials to a Warden.
//!
//! The Warden makes an X25519 key pair for one request and sends the public half. The core makes
//! its own pair for the answer, derives a key from the shared secret with HKDF-SHA256 and encrypts
//! the credentials with ChaCha20-Poly1305. Both private keys are used once and are gone after the
//! exchange, so an answer that was recorded on the way (a proxy's log, a trace) cannot be opened
//! later, not even with everything the Warden keeps on disk. The session id is bound into the key
//! and the associated data, so an answer cannot be replayed into another session.
//!
//! The bearer token over TLS is what authenticates the Warden; this layer keeps credential values
//! out of the response body.

use data_encoding::BASE64;
use probeward_model::{SealedBundle, SessionId};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const LABEL: &[u8] = b"probeward warden seal v1";
const PUBLIC_KEY_LEN: usize = 32;
const KEY_LEN: usize = 32;

/// Says nothing about why: a caller must not learn which check failed, and no message can carry
/// key material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("the public key is not a base64 X25519 key")]
    PublicKey,
    #[error("the sealed credentials could not be opened")]
    Open,
    #[error("the credentials could not be sealed")]
    Seal,
}

struct OkmLen;

impl KeyType for OkmLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

fn decode_public(b64: &str) -> Result<Vec<u8>, SealError> {
    let bytes = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| SealError::PublicKey)?;
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(SealError::PublicKey);
    }
    Ok(bytes)
}

fn derive(
    shared: &[u8],
    session: SessionId,
    sender: &[u8],
    recipient: &[u8],
) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let salt = Salt::new(HKDF_SHA256, session.0.as_bytes());
    let prk = salt.extract(shared);
    let info = [LABEL, sender, recipient];
    prk.expand(&info, OkmLen).ok()?.fill(key.as_mut()).ok()?;
    Some(key)
}

/// The Warden's half: a key pair for one credential request.
pub struct SealKey {
    private: EphemeralPrivateKey,
    public: Vec<u8>,
}

impl SealKey {
    pub fn generate() -> Result<SealKey, SealError> {
        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| SealError::Seal)?;
        let public = private
            .compute_public_key()
            .map_err(|_| SealError::Seal)?
            .as_ref()
            .to_vec();
        Ok(SealKey { private, public })
    }

    /// What goes into `CredentialRequest::public_key`.
    pub fn public_key(&self) -> String {
        BASE64.encode(&self.public)
    }

    /// Opens the core's answer. Consumes the key: a second answer cannot be opened with it.
    pub fn open(
        self,
        session: SessionId,
        bundle: &SealedBundle,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let sender = decode_public(&bundle.public_key).map_err(|_| SealError::Open)?;
        let nonce: [u8; NONCE_LEN] = BASE64
            .decode(bundle.nonce.as_bytes())
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or(SealError::Open)?;
        let mut buf = Zeroizing::new(
            BASE64
                .decode(bundle.ciphertext.as_bytes())
                .map_err(|_| SealError::Open)?,
        );
        let recipient = self.public;
        let key = agree_ephemeral(
            self.private,
            &UnparsedPublicKey::new(&X25519, &sender),
            |shared| derive(shared, session, &sender, &recipient),
        )
        .ok()
        .flatten()
        .ok_or(SealError::Open)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).map_err(|_| SealError::Open)?,
        );
        let len = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(session.0.as_bytes()),
                buf.as_mut_slice(),
            )
            .map_err(|_| SealError::Open)?
            .len();
        buf.truncate(len);
        Ok(buf)
    }
}

/// The core's half: encrypts `plaintext` to the public key of one request.
pub fn seal(
    recipient_public_key: &str,
    session: SessionId,
    plaintext: &[u8],
) -> Result<SealedBundle, SealError> {
    let recipient = decode_public(recipient_public_key)?;
    let rng = SystemRandom::new();
    let private = EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| SealError::Seal)?;
    let sender = private
        .compute_public_key()
        .map_err(|_| SealError::Seal)?
        .as_ref()
        .to_vec();
    let key = agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&X25519, &recipient),
        |shared| derive(shared, session, &sender, &recipient),
    )
    .ok()
    .flatten()
    .ok_or(SealError::PublicKey)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).map_err(|_| SealError::Seal)?,
    );
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut nonce).map_err(|_| SealError::Seal)?;
    let mut buf = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(session.0.as_bytes()),
        &mut *buf,
    )
    .map_err(|_| SealError::Seal)?;
    Ok(SealedBundle {
        public_key: BASE64.encode(&sender),
        nonce: BASE64.encode(&nonce),
        ciphertext: BASE64.encode(&buf),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = br#"[{"id":"x","credential":{"kind":"ssh_password"}}]"#;

    #[test]
    fn what_the_core_seals_the_warden_opens() {
        let session = SessionId::new();
        let key = SealKey::generate().expect("key");
        let bundle = seal(&key.public_key(), session, SECRET).expect("seal");
        assert_eq!(key.open(session, &bundle).expect("open").as_slice(), SECRET);
    }

    #[test]
    fn the_answer_does_not_contain_the_plaintext() {
        let key = SealKey::generate().expect("key");
        let bundle = seal(&key.public_key(), SessionId::new(), SECRET).expect("seal");
        let raw = BASE64.decode(bundle.ciphertext.as_bytes()).expect("base64");
        assert!(!raw.windows(8).any(|w| SECRET.windows(8).any(|s| s == w)));
    }

    #[test]
    fn an_answer_for_another_session_does_not_open() {
        let key = SealKey::generate().expect("key");
        let bundle = seal(&key.public_key(), SessionId::new(), SECRET).expect("seal");
        assert_eq!(key.open(SessionId::new(), &bundle), Err(SealError::Open));
    }

    #[test]
    fn another_key_does_not_open_it() {
        let session = SessionId::new();
        let key = SealKey::generate().expect("key");
        let other = SealKey::generate().expect("key");
        let bundle = seal(&key.public_key(), session, SECRET).expect("seal");
        assert_eq!(other.open(session, &bundle), Err(SealError::Open));
    }

    #[test]
    fn a_changed_answer_does_not_open() {
        let session = SessionId::new();
        let key = SealKey::generate().expect("key");
        let mut bundle = seal(&key.public_key(), session, SECRET).expect("seal");
        let mut raw = BASE64.decode(bundle.ciphertext.as_bytes()).expect("base64");
        raw[0] ^= 1;
        bundle.ciphertext = BASE64.encode(&raw);
        assert_eq!(key.open(session, &bundle), Err(SealError::Open));
    }

    #[test]
    fn a_malformed_public_key_is_refused() {
        let session = SessionId::new();
        assert_eq!(
            seal("not base64!", session, SECRET),
            Err(SealError::PublicKey)
        );
        assert_eq!(
            seal(&BASE64.encode(&[1u8; 16]), session, SECRET),
            Err(SealError::PublicKey)
        );
    }
}
