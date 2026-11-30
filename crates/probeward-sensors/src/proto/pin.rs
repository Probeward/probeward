//! Certificate pinning for the HTTP clients.
//!
//! A pinned connection is accepted if and only if the SHA-256 of the server's leaf certificate
//! (its DER encoding, as `openssl x509 -fingerprint -sha256` prints it) equals the pin. The
//! chain, the validity dates and the name are not looked at: the pin is what the administrator
//! decided to trust, so a self-signed or expired certificate works and a perfectly valid one
//! from another key does not. The handshake signatures are still checked, so the server has to
//! hold the key of the pinned certificate.

use crate::proto::tls::{SystemTls, TlsClient, ring_provider};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// The text a pinned handshake failure starts with after its prefix; the HTTP clients pick it
/// out of the error chain.
pub(crate) const MISMATCH_MARK: &str = "pinned certificate mismatch: ";

/// Read a fingerprint written as 64 hexadecimal digits, with or without colons, in either case.
/// Returns it as 64 lower-case digits.
pub fn normalise_fingerprint(text: &str) -> Result<String, String> {
    let digits: String = text
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if digits.len() != 64 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "must be the SHA-256 fingerprint of the certificate: 64 hexadecimal digits, with or \
             without colons"
                .to_owned(),
        );
    }
    Ok(digits)
}

/// The usual way to write a fingerprint: upper case pairs separated by colons.
pub fn display_fingerprint(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .map(|p| String::from_utf8_lossy(p).to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":")
}

/// The fingerprint of a DER certificate, as 64 lower-case hexadecimal digits.
pub fn fingerprint_of(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug)]
struct Pinned {
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// 64 lower-case digits.
    pin: String,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = fingerprint_of(end_entity.as_ref());
        if seen == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "{MISMATCH_MARK}the server presented a certificate with the SHA-256 fingerprint \
                 {}, which is not the pinned {}",
                display_fingerprint(&seen),
                display_fingerprint(&self.pin)
            )))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS configuration that accepts exactly the certificate with this fingerprint
/// (64 lower-case digits, see [`normalise_fingerprint`]).
pub(crate) fn pinned_config(pin: &str) -> Result<ClientConfig, String> {
    let provider = ring_provider();
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(pinned_verifier(provider, pin))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The verifier behind [`pinned_config`], for configurations that wrap it.
pub(crate) fn pinned_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
    pin: &str,
) -> Arc<dyn ServerCertVerifier> {
    Arc::new(Pinned {
        provider,
        pin: pin.to_owned(),
    })
}

/// The fingerprint of the certificate a server presents, read without trusting it. `None` when
/// the handshake does not complete: the caller already has an error to report.
pub(crate) async fn presented_fingerprint(
    addr: SocketAddr,
    server_name: Option<&str>,
    timeout: Duration,
) -> Option<String> {
    let peer = SystemTls
        .peer_chain(addr, server_name, timeout.min(Duration::from_secs(5)))
        .await
        .ok()?;
    peer.chain_der.first().map(|der| fingerprint_of(der))
}

/// Add what an administrator needs to the message of a failed certificate check: the
/// fingerprint the server presented, and that it can be pinned. Used when no pin was set.
pub(crate) async fn with_presented_fingerprint(
    message: String,
    url: &str,
    connect_addr: Option<SocketAddr>,
    timeout: Duration,
) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return message;
    };
    let host = parsed.host_str().map(str::to_owned);
    let addr = match (connect_addr, &host, parsed.port_or_known_default()) {
        (Some(a), _, _) => Some(a),
        (None, Some(h), Some(port)) => match h.parse::<IpAddr>() {
            Ok(ip) => Some(SocketAddr::new(ip, port)),
            Err(_) => tokio::net::lookup_host((h.as_str(), port))
                .await
                .ok()
                .and_then(|mut it| it.next()),
        },
        _ => None,
    };
    let Some(addr) = addr else { return message };
    let name = host.filter(|h| h.parse::<IpAddr>().is_err());
    match presented_fingerprint(addr, name.as_deref(), timeout).await {
        Some(fp) => format!(
            "{message}. The server presented a certificate with the SHA-256 fingerprint {}; to \
             trust exactly that certificate, set tls_fingerprint to it",
            display_fingerprint(&fp)
        ),
        None => message,
    }
}

/// What [`with_presented_fingerprint`] does for an error of a connection made straight to an
/// address, as LDAP and SIP do: when the certificate was refused and no pin was set, say which
/// fingerprint the server presented and that it can be pinned.
pub(crate) async fn explain_refused_certificate(
    mut err: crate::ProtoError,
    pinned: bool,
    addr: SocketAddr,
    server_name: Option<&str>,
    timeout: Duration,
) -> crate::ProtoError {
    if !pinned
        && err.kind == probeward_model::FailureKind::Protocol
        && (err.message.contains("is not trusted")
            || err.message.contains("is not valid for the address"))
        && let Some(fp) = presented_fingerprint(addr, server_name, timeout).await
    {
        err.message = format!(
            "{}. The server presented a certificate with the SHA-256 fingerprint {}; to trust \
             exactly that certificate, set tls_fingerprint to it",
            err.message,
            display_fingerprint(&fp)
        );
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_read_in_either_form_and_case() {
        let hex = "ab".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(normalise_fingerprint(&hex).as_deref(), Ok(hex.as_str()));
        assert_eq!(normalise_fingerprint(&colons).as_deref(), Ok(hex.as_str()));
        assert_eq!(
            normalise_fingerprint(&format!("  {colons}\n")).as_deref(),
            Ok(hex.as_str())
        );
        assert_eq!(display_fingerprint(&hex), colons);
        for bad in [
            "",
            "abc",
            &"zz".repeat(32),
            &"ab".repeat(31),
            &"ab".repeat(33),
        ] {
            assert!(normalise_fingerprint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_fingerprint_is_the_sha256_of_the_der() {
        // SHA-256 of the empty string.
        assert_eq!(
            fingerprint_of(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
