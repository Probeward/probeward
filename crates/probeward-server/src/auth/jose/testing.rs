//! Signing keys generated on the spot, for tests and the in-process test provider. Never used
//! by the server itself.

use super::{Jwk, Jwks};
use data_encoding::BASE64URL_NOPAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::Value;

/// A freshly generated signing key with its public JWK.
pub struct TestKey {
    pub kid: String,
    pub alg: &'static str,
    kind: Kind,
}

enum Kind {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl TestKey {
    /// A P-256 key for ES256.
    pub fn es256(kid: &str) -> Result<TestKey, String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "cannot generate a P-256 key")?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| "cannot load the P-256 key")?;
        Ok(TestKey {
            kid: kid.into(),
            alg: "ES256",
            kind: Kind::Es256(kp),
        })
    }

    /// An Ed25519 key for EdDSA.
    pub fn ed25519(kid: &str) -> Result<TestKey, String> {
        let rng = SystemRandom::new();
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "cannot generate an Ed25519 key")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "cannot load the Ed25519 key")?;
        Ok(TestKey {
            kid: kid.into(),
            alg: "EdDSA",
            kind: Kind::Ed25519(kp),
        })
    }

    pub fn jwk(&self) -> Jwk {
        let enc = |b: &[u8]| BASE64URL_NOPAD.encode(b);
        match &self.kind {
            Kind::Es256(kp) => {
                let p = kp.public_key().as_ref();
                Jwk {
                    kty: "EC".into(),
                    kid: Some(self.kid.clone()),
                    alg: Some(self.alg.into()),
                    use_: Some("sig".into()),
                    n: None,
                    e: None,
                    crv: Some("P-256".into()),
                    x: Some(enc(&p[1..33])),
                    y: Some(enc(&p[33..65])),
                }
            }
            Kind::Ed25519(kp) => Jwk {
                kty: "OKP".into(),
                kid: Some(self.kid.clone()),
                alg: Some(self.alg.into()),
                use_: Some("sig".into()),
                n: None,
                e: None,
                crv: Some("Ed25519".into()),
                x: Some(enc(kp.public_key().as_ref())),
                y: None,
            },
        }
    }

    pub fn jwk_json(&self) -> Value {
        let k = self.jwk();
        let mut v = serde_json::json!({ "kty": k.kty, "kid": k.kid, "alg": k.alg, "use": "sig" });
        for (name, val) in [("crv", k.crv), ("x", k.x), ("y", k.y)] {
            if let Some(val) = val {
                v[name] = Value::String(val);
            }
        }
        v
    }

    pub fn raw_sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.kind {
            Kind::Es256(kp) => kp
                .sign(&SystemRandom::new(), message)
                .map(|s| s.as_ref().to_vec())
                .unwrap_or_default(),
            Kind::Ed25519(kp) => kp.sign(message).as_ref().to_vec(),
        }
    }

    /// A compact JWS of `claims`, with this key's `kid` and algorithm in the header.
    pub fn sign(&self, claims: &Value) -> String {
        self.sign_with_header(
            &serde_json::json!({ "alg": self.alg, "kid": self.kid, "typ": "JWT" }),
            claims,
        )
    }

    pub fn sign_with_header(&self, header: &Value, claims: &Value) -> String {
        let enc = |v: &Value| BASE64URL_NOPAD.encode(v.to_string().as_bytes());
        let input = format!("{}.{}", enc(header), enc(claims));
        let sig = self.raw_sign(input.as_bytes());
        format!("{input}.{}", BASE64URL_NOPAD.encode(&sig))
    }
}

pub fn jwks(keys: &[&TestKey]) -> Jwks {
    Jwks {
        keys: keys.iter().map(|k| k.jwk()).collect(),
    }
}
