//! TLS configuration for the probe channel, both ends. TLS 1.3 only, rustls with ring.
//!
//! * The core's listener asks for a client certificate but does not require one, because a
//!   probe that is pairing has none yet. A certificate that is offered must chain to the probe
//!   CA **and** be on the current trust list ([`TrustList`]); a revoked or unknown one fails the
//!   handshake. The session endpoint then refuses a connection without a certificate.
//! * A pairing probe has only its token. [`PinnedCaVerifier`] accepts the core's certificate
//!   only if the chain the core sends includes a CA whose fingerprint matches the pin in the
//!   token, and the leaf verifies against that CA for [`CORE_NAME`]. There is no "trust on
//!   first use": a machine in the middle cannot produce a matching CA.
//! * A paired probe verifies the core against the CA certificate it saved at pairing.

use super::pki::{CORE_NAME, ServerIdentity, fingerprint};
use probeward_model::ProbeId;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The name every probe verifies the core under, whatever address it dials.
pub fn core_server_name() -> Result<ServerName<'static>, String> {
    ServerName::try_from(CORE_NAME).map_err(|e| e.to_string())
}

/// The fingerprints of client certificates the listener accepts, and whose they are. Changed
/// at once on pairing and revocation.
#[derive(Default, Debug)]
pub struct TrustList {
    by_fingerprint: RwLock<HashMap<[u8; 32], ProbeId>>,
}

impl TrustList {
    pub fn replace(&self, entries: impl IntoIterator<Item = ([u8; 32], ProbeId)>) {
        let map: HashMap<_, _> = entries.into_iter().collect();
        if let Ok(mut m) = self.by_fingerprint.write() {
            *m = map;
        }
    }

    pub fn insert(&self, fp: [u8; 32], probe: ProbeId) {
        if let Ok(mut m) = self.by_fingerprint.write() {
            // One certificate per probe: pairing again replaces the old one.
            m.retain(|_, p| *p != probe);
            m.insert(fp, probe);
        }
    }

    pub fn remove_probe(&self, probe: ProbeId) {
        if let Ok(mut m) = self.by_fingerprint.write() {
            m.retain(|_, p| *p != probe);
        }
    }

    pub fn probe_of(&self, cert_der: &[u8]) -> Option<ProbeId> {
        self.by_fingerprint
            .read()
            .ok()
            .and_then(|m| m.get(&fingerprint(cert_der)).copied())
    }
}

/// Probe CA chain check plus the trust list.
#[derive(Debug)]
struct ProbeClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    trust: Arc<TrustList>,
}

impl ClientCertVerifier for ProbeClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)?;
        if self.trust.probe_of(end_entity).is_none() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(ClientCertVerified::assertion())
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
}

fn roots(ca_der: &CertificateDer<'_>) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    roots
        .add(ca_der.clone().into_owned())
        .map_err(|e| format!("the probe CA certificate is not usable: {e}"))?;
    Ok(Arc::new(roots))
}

/// The probe listener's TLS configuration.
pub fn server_config(
    ca_der: &CertificateDer<'_>,
    identity: ServerIdentity,
    trust: Arc<TrustList>,
) -> Result<Arc<ServerConfig>, String> {
    let p = provider();
    let inner = WebPkiClientVerifier::builder_with_provider(roots(ca_der)?, p.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| e.to_string())?;
    let verifier = Arc::new(ProbeClientVerifier { inner, trust });
    let config = ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.chain, identity.key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(config))
}

/// Verifies the core during pairing against the CA pin carried in the token.
#[derive(Debug)]
pub struct PinnedCaVerifier {
    pin: Vec<u8>,
    provider: Arc<CryptoProvider>,
    /// The CA certificate that matched, for the probe to save.
    pub seen_ca: std::sync::Mutex<Option<CertificateDer<'static>>>,
}

impl PinnedCaVerifier {
    pub fn new(pin: Vec<u8>) -> Self {
        PinnedCaVerifier {
            pin,
            provider: provider(),
            seen_ca: std::sync::Mutex::new(None),
        }
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let Some(ca) = intermediates
            .iter()
            .find(|c| fingerprint(c)[..self.pin.len()] == self.pin[..])
        else {
            return Err(rustls::Error::General(
                "the core's certificate authority does not match the pairing token; check the token, or someone is intercepting the connection".into(),
            ));
        };
        let roots = roots(ca).map_err(rustls::Error::General)?;
        let v = WebPkiServerVerifier::builder_with_provider(roots, self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let name = core_server_name().map_err(rustls::Error::General)?;
        let ok = v.verify_server_cert(end_entity, &[], &name, ocsp_response, now)?;
        if let Ok(mut s) = self.seen_ca.lock() {
            *s = Some(ca.clone().into_owned());
        }
        Ok(ok)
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

/// A pairing probe's TLS configuration: no client certificate, the core checked against the pin.
pub fn pairing_client_config(verifier: Arc<PinnedCaVerifier>) -> Result<Arc<ClientConfig>, String> {
    let c = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(c))
}

/// A paired probe's TLS configuration: its certificate, the core checked against the saved CA.
pub fn session_client_config(
    ca_der: &CertificateDer<'_>,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, String> {
    let c = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(ca_der)?)
        .with_client_auth_cert(vec![cert], key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(c))
}
