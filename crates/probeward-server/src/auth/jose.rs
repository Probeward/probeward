//! Verifying OpenID Connect ID tokens: JWS compact serialisation signed with an asymmetric key
//! from the provider's JWKS, and the claims OpenID Connect Core 3.1.3.7 requires.
//!
//! Written on `ring` (already the TLS crypto provider) rather than a JOSE crate, because only
//! verification is needed and the rules are short. The allowed algorithms are a fixed list of
//! asymmetric ones: `none` and the HMAC family are refused whatever the token's header says,
//! and a key is only used with the algorithm family of its own type, so a public key can never
//! be used as an HMAC secret.

use chrono::{DateTime, TimeDelta, Utc};
use data_encoding::BASE64URL_NOPAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

/// Algorithms an ID token may be signed with.
pub const ALLOWED_ALGS: [&str; 9] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// How far clocks may disagree.
pub const LEEWAY_SECS: i64 = 60;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JoseError {
    #[error("the ID token is not a signed JWT")]
    Malformed,
    #[error("the ID token is signed with {0}, which is not allowed")]
    Algorithm(String),
    #[error("the provider has no key for the ID token")]
    UnknownKey,
    #[error("the ID token's signature is not valid")]
    Signature,
    #[error("the ID token was issued by someone else")]
    Issuer,
    #[error("the ID token is for another client")]
    Audience,
    #[error("the ID token has expired")]
    Expired,
    #[error("the ID token is not valid yet")]
    NotYetValid,
    #[error("the ID token does not belong to this login")]
    Nonce,
    #[error("the ID token has no subject")]
    Subject,
}

impl JoseError {
    /// A short code for the login page and the audit record.
    pub fn code(&self) -> &'static str {
        match self {
            JoseError::Malformed => "malformed_token",
            JoseError::Algorithm(_) => "algorithm_not_allowed",
            JoseError::UnknownKey => "unknown_key",
            JoseError::Signature => "bad_signature",
            JoseError::Issuer => "wrong_issuer",
            JoseError::Audience => "wrong_audience",
            JoseError::Expired => "token_expired",
            JoseError::NotYetValid => "token_not_yet_valid",
            JoseError::Nonce => "nonce_mismatch",
            JoseError::Subject => "no_subject",
        }
    }
}

/// One public key of a JWKS. Private members, if a provider sent any, are ignored.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Jwks {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
}

/// What a verified ID token says.
#[derive(Clone, Debug, PartialEq)]
pub struct IdClaims {
    pub issuer: String,
    pub subject: String,
    pub claims: Value,
}

impl IdClaims {
    pub fn string(&self, name: &str) -> Option<String> {
        self.claims
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// The values of a groups claim: an array of strings, or one string. A dotted name reaches
    /// into nested objects (`realm_access.roles`).
    pub fn groups(&self, name: &str) -> Vec<String> {
        let mut v = Some(&self.claims);
        for part in name.split('.') {
            v = v.and_then(|x| x.get(part));
        }
        match v {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => vec![],
        }
    }
}

/// What the token must match.
#[derive(Clone, Debug)]
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: DateTime<Utc>,
}

fn b64(s: &str) -> Result<Vec<u8>, JoseError> {
    BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| JoseError::Malformed)
}

/// The `kid` and `alg` of a token's header, to pick a key before verifying.
pub fn peek_kid(token: &str) -> Result<(Option<String>, String), JoseError> {
    let head = token.split('.').next().ok_or(JoseError::Malformed)?;
    let h: Header = serde_json::from_slice(&b64(head)?).map_err(|_| JoseError::Malformed)?;
    Ok((h.kid, h.alg))
}

fn key_fits(k: &Jwk, alg: &str) -> bool {
    if k.use_.as_deref().is_some_and(|u| u != "sig") {
        return false;
    }
    if k.alg.as_deref().is_some_and(|a| a != alg) {
        return false;
    }
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => k.kty == "RSA",
        "ES256" => k.kty == "EC" && k.crv.as_deref() == Some("P-256"),
        "ES384" => k.kty == "EC" && k.crv.as_deref() == Some("P-384"),
        "EdDSA" => k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519"),
        _ => false,
    }
}

/// The key the token names, if the set has it. Without a `kid`, the only fitting key.
pub fn find_key<'a>(jwks: &'a Jwks, kid: Option<&str>, alg: &str) -> Option<&'a Jwk> {
    let mut fitting = jwks.keys.iter().filter(|k| key_fits(k, alg));
    match kid {
        Some(kid) => fitting.find(|k| k.kid.as_deref() == Some(kid)),
        None => {
            let first = fitting.next();
            if fitting.next().is_some() {
                None
            } else {
                first
            }
        }
    }
}

fn check_signature(key: &Jwk, alg: &str, message: &[u8], sig: &[u8]) -> Result<(), JoseError> {
    let bad = |_| JoseError::Signature;
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            let n = b64(key.n.as_deref().ok_or(JoseError::UnknownKey)?)?;
            let e = b64(key.e.as_deref().ok_or(JoseError::UnknownKey)?)?;
            let params: &signature::RsaParameters = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                _ => &signature::RSA_PSS_2048_8192_SHA512,
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(params, message, sig)
                .map_err(bad)
        }
        "ES256" | "ES384" => {
            let x = b64(key.x.as_deref().ok_or(JoseError::UnknownKey)?)?;
            let y = b64(key.y.as_deref().ok_or(JoseError::UnknownKey)?)?;
            let mut point = Vec::with_capacity(1 + x.len() + y.len());
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            let params = if alg == "ES256" {
                &signature::ECDSA_P256_SHA256_FIXED
            } else {
                &signature::ECDSA_P384_SHA384_FIXED
            };
            UnparsedPublicKey::new(params, &point)
                .verify(message, sig)
                .map_err(bad)
        }
        "EdDSA" => {
            let x = b64(key.x.as_deref().ok_or(JoseError::UnknownKey)?)?;
            UnparsedPublicKey::new(&signature::ED25519, &x)
                .verify(message, sig)
                .map_err(bad)
        }
        other => Err(JoseError::Algorithm(other.to_owned())),
    }
}

fn audience_ok(claims: &Value, client_id: &str) -> bool {
    let auds: Vec<&str> = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => return false,
    };
    if !auds.contains(&client_id) {
        return false;
    }
    // With several audiences the authorised party must be us (Core 3.1.3.7, items 4 and 5).
    match claims.get("azp").and_then(Value::as_str) {
        Some(azp) => azp == client_id,
        None => auds.len() == 1,
    }
}

fn time_claim(claims: &Value, name: &str) -> Option<DateTime<Utc>> {
    let secs = claims.get(name)?.as_f64()?;
    DateTime::from_timestamp(secs as i64, 0)
}

/// Verify an ID token against a key set and what it must match.
pub fn verify(token: &str, jwks: &Jwks, expect: &Expect<'_>) -> Result<IdClaims, JoseError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JoseError::Malformed);
    };
    let header: Header = serde_json::from_slice(&b64(h)?).map_err(|_| JoseError::Malformed)?;
    if !ALLOWED_ALGS.contains(&header.alg.as_str()) {
        return Err(JoseError::Algorithm(header.alg));
    }
    // No extension is understood, so a token that requires one cannot be accepted (RFC 7515 4.1.11).
    if header.crit.is_some() {
        return Err(JoseError::Malformed);
    }
    let key = find_key(jwks, header.kid.as_deref(), &header.alg).ok_or(JoseError::UnknownKey)?;
    let sig = b64(s)?;
    let message = format!("{h}.{p}");
    check_signature(key, &header.alg, message.as_bytes(), &sig)?;
    let claims: Value = serde_json::from_slice(&b64(p)?).map_err(|_| JoseError::Malformed)?;
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(JoseError::Issuer)?;
    if issuer != expect.issuer {
        return Err(JoseError::Issuer);
    }
    if !audience_ok(&claims, expect.client_id) {
        return Err(JoseError::Audience);
    }
    let leeway = TimeDelta::seconds(LEEWAY_SECS);
    let exp = time_claim(&claims, "exp").ok_or(JoseError::Expired)?;
    if exp + leeway <= expect.now {
        return Err(JoseError::Expired);
    }
    if let Some(nbf) = time_claim(&claims, "nbf")
        && nbf - leeway > expect.now
    {
        return Err(JoseError::NotYetValid);
    }
    if let Some(iat) = time_claim(&claims, "iat")
        && iat - leeway > expect.now
    {
        return Err(JoseError::NotYetValid);
    }
    let nonce_ok = claims
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                n.as_bytes(),
                expect.nonce.as_bytes(),
            ))
        });
    if !nonce_ok {
        return Err(JoseError::Nonce);
    }
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or(JoseError::Subject)?
        .to_owned();
    Ok(IdClaims {
        issuer: issuer.to_owned(),
        subject,
        claims,
    })
}

#[doc(hidden)]
pub mod testing;

#[cfg(test)]
mod tests;
