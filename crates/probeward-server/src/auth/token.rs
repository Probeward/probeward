//! Random tokens and recovery codes.

use sha2::{Digest, Sha256};

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A 256-bit random session token, URL-safe.
pub fn session_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(data_encoding::BASE64URL_NOPAD.encode(&b))
}

/// Recovery codes look like `k7qd-3mzx-a9pe`: 60 bits from an alphabet without look-alikes.
pub fn recovery_code() -> Result<String, String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    let chars: Vec<char> = b
        .iter()
        .map(|x| ALPHABET[usize::from(*x) % ALPHABET.len()] as char)
        .collect();
    Ok(format!(
        "{}-{}-{}",
        chars[0..4].iter().collect::<String>(),
        chars[4..8].iter().collect::<String>(),
        chars[8..12].iter().collect::<String>()
    ))
}

/// Normalise a typed recovery code (case, spaces, missing dashes) before hashing it.
pub fn normalise_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Recovery codes are random with 60 bits of entropy, so a fast hash is enough to keep them
/// unreadable at rest; a slow hash would only slow down login.
pub fn hash_recovery_code(code: &str) -> String {
    hex(&Sha256::digest(normalise_recovery_code(code).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_codes() {
        let a = session_token().unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, session_token().unwrap());
        let c = recovery_code().unwrap();
        assert_eq!(c.len(), 14);
        assert_eq!(
            hash_recovery_code(&c),
            hash_recovery_code(&c.to_uppercase().replace('-', " "))
        );
        assert_eq!(hex(&[0, 255]), "00ff");
    }
}
