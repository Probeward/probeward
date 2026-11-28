use super::testing::{TestKey, jwks};
use super::*;
use serde_json::json;

const ISS: &str = "https://login.example.test/realms/acme";
const CLIENT: &str = "probeward";
const NONCE: &str = "n-0S6_WzA2Mj";

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn claims() -> Value {
    json!({
        "iss": ISS, "aud": CLIENT, "sub": "248289761001", "nonce": NONCE,
        "iat": 1_800_000_000 - 10, "exp": 1_800_000_000 + 300,
        "groups": ["noc", "branch-oslo"], "realm_access": { "roles": ["ops"] },
    })
}

fn expect() -> Expect<'static> {
    Expect {
        issuer: ISS,
        client_id: CLIENT,
        nonce: NONCE,
        now: now(),
    }
}

#[test]
fn accepts_a_good_token_with_each_key_type() {
    for key in [
        TestKey::es256("k1").unwrap(),
        TestKey::ed25519("k2").unwrap(),
    ] {
        let set = jwks(&[&key]);
        let got = verify(&key.sign(&claims()), &set, &expect()).unwrap();
        assert_eq!(got.subject, "248289761001");
        assert_eq!(got.issuer, ISS);
        assert_eq!(got.groups("groups"), vec!["noc", "branch-oslo"]);
        assert_eq!(got.groups("realm_access.roles"), vec!["ops"]);
    }
}

#[test]
fn refuses_wrong_audience_issuer_nonce_and_times() {
    let key = TestKey::es256("k1").unwrap();
    let set = jwks(&[&key]);
    let with = |k: &str, v: Value| {
        let mut c = claims();
        c[k] = v;
        verify(&key.sign(&c), &set, &expect())
    };
    assert_eq!(with("aud", json!("someone-else")), Err(JoseError::Audience));
    assert_eq!(
        with("aud", json!(["someone-else", CLIENT])),
        Err(JoseError::Audience),
        "several audiences need azp"
    );
    let mut c = claims();
    c["aud"] = json!(["someone-else", CLIENT]);
    c["azp"] = json!(CLIENT);
    assert!(verify(&key.sign(&c), &set, &expect()).is_ok());
    assert_eq!(
        with("iss", json!("https://evil.test")),
        Err(JoseError::Issuer)
    );
    assert_eq!(with("nonce", json!("other")), Err(JoseError::Nonce));
    assert_eq!(
        with("exp", json!(1_800_000_000 - 61)),
        Err(JoseError::Expired)
    );
    assert!(
        with("exp", json!(1_800_000_000 - 30)).is_ok(),
        "within the leeway"
    );
    assert_eq!(
        with("nbf", json!(1_800_000_000 + 600)),
        Err(JoseError::NotYetValid)
    );
    assert_eq!(with("sub", json!("")), Err(JoseError::Subject));
    let mut c = claims();
    c.as_object_mut().unwrap().remove("nonce");
    assert_eq!(
        verify(&key.sign(&c), &set, &expect()),
        Err(JoseError::Nonce)
    );
}

#[test]
fn refuses_a_bad_signature_and_an_unknown_key() {
    let key = TestKey::es256("k1").unwrap();
    let other = TestKey::es256("k1").unwrap();
    let token = other.sign(&claims());
    assert_eq!(
        verify(&token, &jwks(&[&key]), &expect()),
        Err(JoseError::Signature)
    );
    let token = TestKey::es256("k9").unwrap().sign(&claims());
    assert_eq!(
        verify(&token, &jwks(&[&key]), &expect()),
        Err(JoseError::UnknownKey)
    );
    // A tampered payload under a good signature.
    let good = key.sign(&claims());
    let mut parts: Vec<&str> = good.split('.').collect();
    let mut c = claims();
    c["sub"] = json!("admin");
    let forged = BASE64URL_NOPAD.encode(c.to_string().as_bytes());
    parts[1] = &forged;
    assert_eq!(
        verify(&parts.join("."), &jwks(&[&key]), &expect()),
        Err(JoseError::Signature)
    );
}

#[test]
fn refuses_none_hmac_and_key_confusion() {
    let key = TestKey::es256("k1").unwrap();
    let set = jwks(&[&key]);
    let enc = |v: &Value| BASE64URL_NOPAD.encode(v.to_string().as_bytes());
    let unsigned = format!("{}.{}.", enc(&json!({"alg": "none"})), enc(&claims()));
    assert_eq!(
        verify(&unsigned, &set, &expect()),
        Err(JoseError::Algorithm("none".into()))
    );
    for alg in ["HS256", "HS384", "HS512", "none", "NONE", "ES512"] {
        let t = key.sign_with_header(&json!({"alg": alg, "kid": "k1"}), &claims());
        assert_eq!(
            verify(&t, &set, &expect()),
            Err(JoseError::Algorithm(alg.into())),
            "{alg}"
        );
    }
    // An EC key is never used for an RSA or EdDSA algorithm.
    let t = key.sign_with_header(&json!({"alg": "EdDSA", "kid": "k1"}), &claims());
    assert_eq!(verify(&t, &set, &expect()), Err(JoseError::UnknownKey));
    // A key marked for encryption is not used to verify.
    let mut enc_set = set.clone();
    enc_set.keys[0].use_ = Some("enc".into());
    assert_eq!(
        verify(&key.sign(&claims()), &enc_set, &expect()),
        Err(JoseError::UnknownKey)
    );
    // Critical extensions are not understood.
    let t = key.sign_with_header(
        &json!({"alg": "ES256", "kid": "k1", "crit": ["exp"]}),
        &claims(),
    );
    assert_eq!(verify(&t, &set, &expect()), Err(JoseError::Malformed));
}

#[test]
fn picks_the_rotated_key_by_kid() {
    let old = TestKey::es256("2025").unwrap();
    let new = TestKey::ed25519("2026").unwrap();
    let set = jwks(&[&old, &new]);
    assert!(verify(&old.sign(&claims()), &set, &expect()).is_ok());
    assert!(verify(&new.sign(&claims()), &set, &expect()).is_ok());
    // Without a kid, a set with several fitting keys is ambiguous.
    let a = TestKey::es256("a").unwrap();
    let b = TestKey::es256("b").unwrap();
    let t = a.sign_with_header(&json!({"alg": "ES256"}), &claims());
    assert_eq!(
        verify(&t, &jwks(&[&a, &b]), &expect()),
        Err(JoseError::UnknownKey)
    );
    assert!(verify(&t, &jwks(&[&a]), &expect()).is_ok());
}

#[test]
fn malformed_tokens_are_refused() {
    let set = jwks(&[&TestKey::es256("k1").unwrap()]);
    for t in ["", "a.b", "a.b.c.d", "!!!.e30.", "e30.e30.e30"] {
        assert!(verify(t, &set, &expect()).is_err(), "{t}");
    }
}
