use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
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
