//! Time-based one-time passwords (RFC 6238 with HMAC-SHA-1, six digits, 30-second steps),
//! the parameters every authenticator app supports.

use chrono::{DateTime, Utc};
use hmac::{KeyInit, Mac};
use std::collections::HashMap;
use std::sync::Mutex;

pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Accept one step either side for clock drift.
pub const WINDOW: i64 = 1;

type HmacSha1 = hmac::Hmac<sha1::Sha1>;

/// A new random 160-bit secret, base32 without padding as authenticator apps expect.
pub fn generate_secret() -> Result<String, String> {
    let mut b = [0u8; 20];
    getrandom::fill(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(data_encoding::BASE32_NOPAD.encode(&b))
}

/// The `otpauth://` URI for a QR code.
pub fn provisioning_uri(secret: &str, issuer: &str, account: &str) -> String {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    // Spaces must be %20 in the label: `+` is not decoded by every app.
    let label = format!("{}:{}", enc(issuer), enc(account)).replace('+', "%20");
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        enc(issuer).replace('+', "%20")
    )
}

fn code_at(key: &[u8], counter: u64) -> Option<u32> {
    let mut mac = HmacSha1::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = usize::from(h[h.len() - 1] & 0x0f);
    let bin = (u32::from(h[offset] & 0x7f) << 24)
        | (u32::from(h[offset + 1]) << 16)
        | (u32::from(h[offset + 2]) << 8)
        | u32::from(h[offset + 3]);
    Some(bin % 10u32.pow(DIGITS))
}

/// The time step a code matched, if it matches within the window.
pub fn verify(secret_b32: &str, code: &str, now: DateTime<Utc>) -> Option<i64> {
    let code = code.trim().replace(' ', "");
    if code.len() != DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let key = data_encoding::BASE32_NOPAD
        .decode(secret_b32.trim_end_matches('=').as_bytes())
        .ok()?;
    let step = now.timestamp().div_euclid(STEP_SECS);
    let mut matched = None;
    // Check every candidate so the time taken does not say which one matched.
    for s in (step - WINDOW)..=(step + WINDOW) {
        let Ok(counter) = u64::try_from(s) else {
            continue;
        };
        if let Some(c) = code_at(&key, counter)
            && subtle::ConstantTimeEq::ct_eq(&c.to_be_bytes()[..], &want.to_be_bytes()[..]).into()
        {
            matched = Some(s);
        }
    }
    matched
}

/// Remembers the last step used per user so a code cannot be replayed within its window.
/// In memory only: after a restart a code seen in the last minute could be used once more,
/// which needs the code and the password and is accepted.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    last: Mutex<HashMap<uuid::Uuid, i64>>,
}

impl ReplayGuard {
    /// True if the step is newer than the last one used by this user, and records it.
    pub fn accept(&self, user: uuid::Uuid, step: i64) -> bool {
        let mut map = self.last.lock().unwrap_or_else(|p| p.into_inner());
        match map.get(&user) {
            Some(last) if *last >= step => false,
            _ => {
                map.insert(user, step);
                true
            }
        }
    }
}

/// The current code, for tests and for the CLI.
pub fn current_code(secret_b32: &str, now: DateTime<Utc>) -> Option<String> {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret_b32.as_bytes())
        .ok()?;
    let step = u64::try_from(now.timestamp().div_euclid(STEP_SECS)).ok()?;
    code_at(&key, step).map(|c| format!("{c:06}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn rfc_6238_vectors() {
        // RFC 6238 appendix B, SHA-1 key "12345678901234567890", truncated to six digits.
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        for (t, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            let at = Utc.timestamp_opt(t, 0).unwrap();
            assert_eq!(current_code(&secret, at).unwrap(), code, "t={t}");
            assert!(verify(&secret, code, at).is_some());
        }
    }

    #[test]
    fn window_and_replay() {
        let secret = generate_secret().unwrap();
        let t = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let code = current_code(&secret, t).unwrap();
        assert!(verify(&secret, &code, t + chrono::TimeDelta::seconds(30)).is_some());
        assert!(verify(&secret, &code, t + chrono::TimeDelta::seconds(90)).is_none());
        assert!(verify(&secret, "12345", t).is_none());
        assert!(verify(&secret, "abcdef", t).is_none());
        let g = ReplayGuard::default();
        let u = uuid::Uuid::now_v7();
        let step = verify(&secret, &code, t).unwrap();
        assert!(g.accept(u, step));
        assert!(!g.accept(u, step));
        assert!(g.accept(u, step + 1));
    }

    #[test]
    fn uri() {
        let u = provisioning_uri("ABC", "Probeward", "jo smith");
        assert_eq!(
            u,
            "otpauth://totp/Probeward:jo%20smith?secret=ABC&issuer=Probeward&algorithm=SHA1&digits=6&period=30"
        );
    }
}
