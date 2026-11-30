use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsPeer {
    /// The certificates the server sent, leaf first, DER encoded.
    pub chain_der: Vec<Vec<u8>>,
    /// Negotiated protocol version, for example `TLSv1_3`.
    pub protocol: Option<String>,
}

#[async_trait]
pub trait TlsClient: Send + Sync {
    /// Complete a TLS handshake and return the certificates the server presented. The
    /// chain is not validated: reading an expired or untrusted certificate is the point.
    async fn peer_chain(
        &self,
        addr: SocketAddr,
        server_name: Option<&str>,
        timeout: Duration,
    ) -> Result<TlsPeer, ProtoError>;
}

pub struct SystemTls;

/// Accepts any certificate. Used only to read what a server presents; nothing is sent
/// over the connection, so there is nothing for a man in the middle to take.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A verifier that accepts any certificate, for callers that were told to.
pub(crate) fn accept_any(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Arc<dyn ServerCertVerifier> {
    Arc::new(AcceptAny(provider))
}

pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Where a capturing verifier leaves the certificates it was shown, leaf first, DER encoded.
/// Shared between the verifier inside the TLS configuration and the caller that reads them once
/// the request is done.
#[derive(Clone, Default, Debug)]
pub(crate) struct ChainSlot(Arc<Mutex<Vec<Vec<u8>>>>);

impl ChainSlot {
    pub(crate) fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
    fn put(&self, chain: Vec<Vec<u8>>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = chain;
    }
}

/// Records the certificates the server presents and leaves the decision to the verifier it
/// wraps. This is how an HTTP request reads the dates of the very certificate it was answered
/// over, without a second connection: the HTTP library hands out the leaf alone.
#[derive(Debug)]
struct Capturing {
    inner: Arc<dyn ServerCertVerifier>,
    slot: ChainSlot,
    /// The name to check the certificate against, when it is not the one the library passes in.
    /// A client that connects to an address it was given, but means a host name, sets it.
    name: Option<ServerName<'static>>,
}

impl ServerCertVerifier for Capturing {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.slot.put(
            std::iter::once(end_entity)
                .chain(intermediates)
                .map(|c| c.as_ref().to_vec())
                .collect(),
        );
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            self.name.as_ref().unwrap_or(server_name),
            ocsp_response,
            now,
        )
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// What the HTTP library does with `verify_tls` off, kept as it was: no check of the
/// certificate or of the handshake signatures, and every signature scheme offered, so that old
/// devices which still sign with SHA-1 keep answering.
#[derive(Debug)]
struct Unverified;

impl ServerCertVerifier for Unverified {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

/// A TLS configuration for one HTTP request that keeps the server's certificates in `slot`.
///
/// It decides exactly as the request would without it: by the pin when there is one, else by
/// the operating system's trust store, or not at all with `verify_tls` off. The protocol
/// versions and the offered application protocol are the HTTP library's.
pub(crate) fn capturing_config(
    verify_tls: bool,
    pin: Option<&str>,
    slot: ChainSlot,
) -> Result<ClientConfig, String> {
    capturing_config_for(verify_tls, pin, slot, None, vec![b"http/1.1".to_vec()])
}

/// [`capturing_config`] for a protocol other than HTTP: the application protocols it offers (none
/// for most) and, when the connection is made to an address but the certificate belongs to a
/// name, the name to check it against.
pub(crate) fn capturing_config_for(
    verify_tls: bool,
    pin: Option<&str>,
    slot: ChainSlot,
    name: Option<ServerName<'static>>,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, String> {
    let provider = ring_provider();
    let inner = certificate_rules(&provider, verify_tls, pin)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capturing { inner, slot, name }))
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// The certificate rules every client shares: the pin when there is one, else the operating
/// system's trust store, or nothing at all with `verify_tls` off.
fn certificate_rules(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    verify_tls: bool,
    pin: Option<&str>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    Ok(match pin {
        Some(pin) => super::pin::pinned_verifier(provider.clone(), pin),
        None if verify_tls => Arc::new(
            rustls_platform_verifier::Verifier::new(provider.clone())
                .map_err(|e| format!("TLS trust store: {e}"))?,
        ),
        None => Arc::new(Unverified),
    })
}

/// A TLS configuration for a database connection: the same certificate rules as the web
/// sensors (the pin, else the trust store, else none with `verify_tls` off), and no
/// application protocol, because the database protocols negotiate TLS in their own way.
pub(crate) fn database_config(
    verify_tls: bool,
    pin: Option<&str>,
    tls12_only: bool,
    slot: ChainSlot,
) -> Result<ClientConfig, String> {
    let provider = ring_provider();
    let inner = certificate_rules(&provider, verify_tls, pin)?;
    // Keep what the server presented, so a refusal can say which certificate it was.
    let verifier: Arc<dyn ServerCertVerifier> = Arc::new(Capturing {
        inner,
        slot,
        name: None,
    });
    let builder = ClientConfig::builder_with_provider(provider);
    // SQL Server stops using the encrypted channel after the login when the server asks for
    // that, and TLS 1.3 sends session tickets after the handshake, which would still be in
    // flight then. TLS 1.2 sends nothing after the handshake.
    let builder = if tls12_only {
        builder.with_protocol_versions(&[&rustls::version::TLS12])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| format!("TLS setup: {e}"))?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[async_trait]
impl TlsClient for SystemTls {
    async fn peer_chain(
        &self,
        addr: SocketAddr,
        server_name: Option<&str>,
        timeout: Duration,
    ) -> Result<TlsPeer, ProtoError> {
        let provider = ring_provider();
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ProtoError::internal(format!("TLS setup: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        let name = match server_name {
            Some(n) => ServerName::try_from(n.to_owned())
                .map_err(|_| ProtoError::config(format!("invalid server name {n:?}")))?,
            None => ServerName::IpAddress(addr.ip().into()),
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        let run = async {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| io_error(&format!("connect to {addr}"), &e))?;
            let tls = connector.connect(name, tcp).await.map_err(|e| {
                ProtoError::protocol(format!("TLS handshake with {addr} failed: {e}"))
            })?;
            let (_, conn) = tls.get_ref();
            let chain_der = conn
                .peer_certificates()
                .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect::<Vec<_>>())
                .unwrap_or_default();
            if chain_der.is_empty() {
                return Err(ProtoError::protocol(format!(
                    "{addr} completed the TLS handshake without presenting a certificate"
                )));
            }
            Ok(TlsPeer {
                chain_der,
                protocol: conn.protocol_version().map(|v| format!("{v:?}")),
            })
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "TLS handshake with {addr} did not finish within {} ms",
                timeout.as_millis()
            ))),
        }
    }
}

/// A failed TLS handshake of a protocol other than HTTP (LDAP, SIP), in the words the HTTP
/// sensors use, so that a certificate problem reads the same everywhere. `text` is the error and
/// its causes.
pub(crate) fn handshake_error(text: &str) -> ProtoError {
    if let Some(at) = text.find(super::pin::MISMATCH_MARK) {
        let rest = &text[at + super::pin::MISMATCH_MARK.len()..];
        return ProtoError::protocol(format!(
            "TLS error: {rest}. If the certificate was renewed, compare the fingerprint with the \
             new one and update tls_fingerprint"
        ));
    }
    match super::http::tls_reason(&text.to_ascii_lowercase()) {
        Some(reason) => ProtoError::protocol(format!("TLS error: {reason}")),
        None => ProtoError::protocol(format!("TLS error: {text}")),
    }
}
