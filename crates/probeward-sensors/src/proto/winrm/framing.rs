//! The `multipart/encrypted` body WinRM uses for message-level encryption over plain HTTP
//! ([MS-WSMV] 2.2.9.1.1). Each SOAP message is sealed with the session key of the
//! authenticated connection and wrapped like this:
//!
//! ```text
//! --Encrypted Boundary
//! \tContent-Type: application/HTTP-SPNEGO-session-encrypted
//! \tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=<plaintext length>
//! --Encrypted Boundary
//! \tContent-Type: application/octet-stream
//! <u32 LE signature length><signature><sealed message>--Encrypted Boundary--
//! ```

use crate::error::ProtoError;
use crate::proto::winrm::http::find;

pub(crate) const CONTENT_TYPE: &str = "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"";
const BOUNDARY: &[u8] = b"--Encrypted Boundary";
const PROTOCOL: &str = "application/HTTP-SPNEGO-session-encrypted";

pub(crate) fn build(plaintext_len: usize, signature: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(sealed.len() + signature.len() + 256);
    m.extend_from_slice(BOUNDARY);
    m.extend_from_slice(b"\r\n");
    m.extend_from_slice(format!("\tContent-Type: {PROTOCOL}\r\n").as_bytes());
    m.extend_from_slice(
        format!(
            "\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={plaintext_len}\r\n"
        )
        .as_bytes(),
    );
    m.extend_from_slice(BOUNDARY);
    m.extend_from_slice(b"\r\n");
    m.extend_from_slice(b"\tContent-Type: application/octet-stream\r\n");
    let sig_len = u32::try_from(signature.len()).unwrap_or(u32::MAX);
    m.extend_from_slice(&sig_len.to_le_bytes());
    m.extend_from_slice(signature);
    m.extend_from_slice(sealed);
    m.extend_from_slice(BOUNDARY);
    m.extend_from_slice(b"--\r\n");
    m
}

/// The signature and sealed message of an encrypted response, and the plaintext length the
/// server announced.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parts<'a> {
    pub length: usize,
    pub signature: &'a [u8],
    pub sealed: &'a [u8],
}

pub(crate) fn parse(body: &[u8]) -> Result<Parts<'_>, ProtoError> {
    let bad =
        |what: &str| ProtoError::protocol(format!("malformed encrypted WinRM response: {what}"));
    let marker = b"Length=";
    let at = find(body, marker).ok_or_else(|| bad("no OriginalContent length"))?;
    let digits: Vec<u8> = body[at + marker.len()..]
        .iter()
        .copied()
        .take_while(u8::is_ascii_digit)
        .collect();
    let length: usize = std::str::from_utf8(&digits)
        .ok()
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| bad("unreadable OriginalContent length"))?;
    let octet = b"application/octet-stream\r\n";
    let start = find(body, octet).ok_or_else(|| bad("no octet-stream part"))? + octet.len();
    let rest = &body[start..];
    let sig_len = rest
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .ok_or_else(|| bad("truncated signature length"))?;
    let signature = rest
        .get(4..4 + sig_len)
        .ok_or_else(|| bad("truncated signature"))?;
    let sealed = rest
        .get(4 + sig_len..4 + sig_len + length)
        .ok_or_else(|| bad("the sealed message is shorter than announced"))?;
    Ok(Parts {
        length,
        signature,
        sealed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let sealed = b"\x00\r\n--Encrypted Boundary binary that looks like a boundary";
        let m = build(sealed.len(), &[7u8; 16], sealed);
        let p = parse(&m).unwrap();
        assert_eq!(p.length, sealed.len());
        assert_eq!(p.signature, &[7u8; 16]);
        assert_eq!(p.sealed, sealed);
    }

    #[test]
    fn rejects_truncated_bodies() {
        let m = build(100, &[1; 16], &[2; 10]);
        assert!(parse(&m).is_err());
        assert!(parse(b"not multipart").is_err());
    }
}
