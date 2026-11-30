//! AWS Signature Version 4, written on the hashing crates the workspace already has.
//!
//! The AWS SDK was left out on purpose: it brings its own HTTP and TLS stack, so the certificate
//! rules (system store, `verify_tls`, pinning) would no longer be the product's. This module only
//! computes the headers; the request goes through [`crate::proto::web::WebClient`].
//!
//! Checked against the signature test suite AWS publishes (see the tests).

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// What a request is signed with. `Debug` shows nothing of the secret parts.
pub struct Signer<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub region: &'a str,
    /// The service's signing name, `monitoring` for CloudWatch.
    pub service: &'a str,
}

impl std::fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("region", &self.region)
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

/// The request as the signature sees it.
pub struct Unsigned<'a> {
    pub method: &'a str,
    /// The `Host` header value: the host, and the port when it is not the scheme's default.
    pub host: &'a str,
    /// The path as it is sent, already percent-encoded once.
    pub path: &'a str,
    /// The query as it is sent, without the `?`. Empty for none.
    pub query: &'a str,
    /// Further headers to sign, such as `content-type` and `x-amz-target`.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

/// What signing produced: everything but the headers the caller supplied.
pub struct Signed {
    /// `X-Amz-Date`, `X-Amz-Security-Token` when there is a session token, and `Authorization`.
    pub headers: Vec<(String, String)>,
    /// The signature alone, for tests and for messages that need no secret.
    pub signature: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC takes a key of any length, so the only error `new_from_slice` has cannot occur.
    match HmacSha256::new_from_slice(key) {
        Ok(mut m) => {
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Percent-encode everything but the unreserved characters, with upper-case hexadecimal.
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b))
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let pair = (b[i] == b'%' && i + 2 < b.len())
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match pair {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(if b[i] == b'+' { b' ' } else { b[i] });
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical path: for every service but S3 each segment is encoded a second time.
fn canonical_path(path: &str) -> String {
    let path = if path.is_empty() { "/" } else { path };
    uri_encode(path, true)
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (uri_encode(&decode(k), false), uri_encode(&decode(v), false))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Signer<'_> {
    /// Sign a request made at `now`.
    pub fn sign(&self, req: &Unsigned<'_>, now: DateTime<Utc>) -> Signed {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let day = now.format("%Y%m%d").to_string();

        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), canonical_value(req.host)),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        if let Some(t) = self.session_token {
            headers.push(("x-amz-security-token".into(), canonical_value(t)));
        }
        for (k, v) in req.headers {
            headers.push((k.to_ascii_lowercase(), canonical_value(v)));
        }
        headers.sort();
        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            req.method,
            canonical_path(req.path),
            canonical_query(req.query),
            canonical_headers,
            signed_headers,
            sha256_hex(req.body)
        );
        let scope = format!("{day}/{}/{}/aws4_request", self.region, self.service);
        let string_to_sign = format!(
            "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac(
            format!("AWS4{}", self.secret_access_key).as_bytes(),
            day.as_bytes(),
        );
        let k_region = hmac(&k_date, self.region.as_bytes());
        let k_service = hmac(&k_region, self.service.as_bytes());
        let k_signing = hmac(&k_service, b"aws4_request");
        let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        );
        let mut out = vec![("X-Amz-Date".to_owned(), amz_date)];
        if let Some(t) = self.session_token {
            out.push(("X-Amz-Security-Token".to_owned(), t.to_owned()));
        }
        out.push(("Authorization".to_owned(), authorization));
        Signed {
            headers: out,
            signature,
            canonical_request,
            string_to_sign,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// The key pair and date of AWS's published test suite. They are documentation values.
    fn suite() -> Signer<'static> {
        Signer {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
            region: "us-east-1",
            service: "service",
        }
    }

    fn suite_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap()
    }

    fn req<'a>(
        method: &'a str,
        query: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> Unsigned<'a> {
        Unsigned {
            method,
            host: "example.amazonaws.com",
            path: "/",
            query,
            headers,
            body,
        }
    }

    #[test]
    fn get_vanilla() {
        let s = suite().sign(&req("GET", "", &[], b""), suite_time());
        assert_eq!(
            s.canonical_request,
            "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            s.string_to_sign,
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n\
             bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63"
        );
        assert_eq!(
            s.signature,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        let auth = &s.headers[s.headers.len() - 1];
        assert_eq!(
            auth.1,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn post_vanilla() {
        let s = suite().sign(&req("POST", "", &[], b""), suite_time());
        assert_eq!(
            s.signature,
            "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
        );
    }

    #[test]
    fn get_vanilla_query_is_sorted_by_name() {
        let s = suite().sign(
            &req("GET", "Param2=value2&Param1=value1", &[], b""),
            suite_time(),
        );
        assert_eq!(
            s.signature,
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        );
    }

    #[test]
    fn post_form_with_a_signed_content_type() {
        let s = suite().sign(
            &req(
                "POST",
                "",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                b"Param1=value1",
            ),
            suite_time(),
        );
        assert_eq!(
            s.signature,
            "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
        );
    }

    #[test]
    fn the_documented_iam_example() {
        // The worked example of the Signature Version 4 documentation.
        let signer = Signer {
            service: "iam",
            ..suite()
        };
        let s = signer.sign(
            &Unsigned {
                method: "GET",
                host: "iam.amazonaws.com",
                path: "/",
                query: "Action=ListUsers&Version=2010-05-08",
                headers: &[(
                    "Content-Type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                )],
                body: b"",
            },
            suite_time(),
        );
        assert_eq!(
            s.signature,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn a_session_token_is_signed_and_sent() {
        let signer = Signer {
            session_token: Some("tok"),
            ..suite()
        };
        let s = signer.sign(&req("GET", "", &[], b""), suite_time());
        assert!(s.canonical_request.contains("x-amz-security-token:tok\n"));
        assert!(
            s.headers
                .iter()
                .any(|(k, v)| k == "X-Amz-Security-Token" && v == "tok")
        );
        assert!(s.headers.last().is_some_and(|(_, v)| {
            v.contains("SignedHeaders=host;x-amz-date;x-amz-security-token")
        }));
    }

    #[test]
    fn encoding_and_decoding_agree_on_awkward_text() {
        assert_eq!(uri_encode("a b/c~d", false), "a%20b%2Fc~d");
        assert_eq!(uri_encode("a b/c", true), "a%20b/c");
        assert_eq!(decode("a%20b+c%2"), "a b c%2");
        assert_eq!(canonical_query("b=%41&a=1&a="), "a=&a=1&b=A");
    }

    #[test]
    fn debug_shows_nothing_secret() {
        let s = format!("{:?}", suite());
        assert!(!s.contains("wJalr") && !s.contains("AKID"), "{s}");
    }
}
