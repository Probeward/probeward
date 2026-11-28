//! The probe certificate authority and the certificates it issues.
//!
//! The core holds one CA (ECDSA P-256). It signs the core's probe-listener certificate, issued
//! afresh at every start for the fixed name [`CORE_NAME`], and each probe's client certificate,
//! issued once at pairing from a certificate signing request: the probe's private key never
//! leaves the probe. Probes verify the core against the CA they pinned at pairing, under
//! [`CORE_NAME`] whatever host name or address they dial, so moving the core to another address
//! needs no new certificates.
//!
//! Client certificates are long-lived (ten years). Expiry is not what keeps a lost probe out: the
//! listener accepts only certificates whose fingerprint is on the current list of paired,
//! unrevoked probes, and revocation takes a probe off that list at once.

use probeward_model::{ProbeId, Timestamp};
use probeward_store::IssuedCert;
use probeward_store::vault::ProbeCa;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The DNS name in the core's probe-listener certificate, and the name probes verify.
pub const CORE_NAME: &str = "probeward-core";

/// Probe client certificates: ten years.
const PROBE_CERT_DAYS: i64 = 3650;
/// The listener certificate is reissued at every start; a year is plenty.
const SERVER_CERT_DAYS: i64 = 397;
const CA_DAYS: i64 = 365 * 30;
/// Certificates start an hour in the past, so a probe whose clock is a little behind still
/// accepts them.
const BACKDATE_SECS: i64 = 3600;

/// SHA-256 of a DER certificate.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

pub fn fingerprint_hex(der: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&fingerprint(der))
}

fn odt(t: Timestamp) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(t.timestamp())
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

fn serial() -> Result<SerialNumber, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    // Positive and non-zero, as RFC 5280 asks.
    b[0] = (b[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&b))
}

fn validity(params: &mut CertificateParams, now: Timestamp, days: i64) {
    params.not_before = odt(now - chrono::TimeDelta::seconds(BACKDATE_SECS));
    params.not_after = odt(now + chrono::TimeDelta::days(days));
}

/// A fresh CA, for [`probeward_store::vault::Vault::probe_ca`] to seal on first start.
pub fn generate_ca(now: Timestamp) -> Result<ProbeCa, String> {
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Probeward probe CA");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.serial_number = Some(serial()?);
    validity(&mut params, now, CA_DAYS);
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok(ProbeCa {
        cert_der: cert.der().to_vec(),
        key_der: Zeroizing::new(key.serialize_der()),
    })
}

/// The loaded CA, able to sign.
pub struct CoreCa {
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for CoreCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreCa")
            .field("fingerprint", &fingerprint_hex(&self.cert_der))
            .finish_non_exhaustive()
    }
}

/// The core's listener identity: certificate chain (leaf, CA) and key.
pub struct ServerIdentity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl CoreCa {
    pub fn load(ca: &ProbeCa) -> Result<CoreCa, String> {
        let key = KeyPair::try_from(ca.key_der.as_slice()).map_err(|e| e.to_string())?;
        let cert_der = CertificateDer::from(ca.cert_der.clone());
        let issuer = Issuer::from_ca_cert_der(&cert_der, key).map_err(|e| e.to_string())?;
        Ok(CoreCa { cert_der, issuer })
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.cert_der)
    }

    /// A new listener certificate for [`CORE_NAME`], with a key that lives only in memory.
    pub fn server_identity(&self, now: Timestamp) -> Result<ServerIdentity, String> {
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params =
            CertificateParams::new(vec![CORE_NAME.to_owned()]).map_err(|e| e.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CORE_NAME);
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(serial()?);
        params.use_authority_key_identifier_extension = true;
        validity(&mut params, now, SERVER_CERT_DAYS);
        let cert = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| e.to_string())?;
        Ok(ServerIdentity {
            chain: vec![cert.der().clone(), self.cert_der.clone()],
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        })
    }

    /// Sign a probe's certificate request. Only the public key is taken from the request; the
    /// subject is set here, from the probe id, so a probe cannot choose its own identity.
    pub fn sign_probe(
        &self,
        csr_der: &[u8],
        probe: ProbeId,
        now: Timestamp,
    ) -> Result<(CertificateDer<'static>, IssuedCert), String> {
        let csr = CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(
            csr_der.to_vec(),
        ))
        .map_err(|e| format!("the certificate request is not valid: {e}"))?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("probeward probe {}", probe.0));
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            format!("urn:probeward:probe:{}", probe.0)
                .try_into()
                .map_err(|_| "cannot encode the probe id".to_owned())?,
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let serial = serial()?;
        let serial_hex = data_encoding::HEXLOWER.encode(serial.as_ref());
        params.serial_number = Some(serial);
        params.use_authority_key_identifier_extension = true;
        validity(&mut params, now, PROBE_CERT_DAYS);
        let cert = params
            .signed_by(&csr.public_key, &self.issuer)
            .map_err(|e| e.to_string())?;
        let der = cert.der().clone();
        Ok((
            der.clone(),
            IssuedCert {
                fingerprint: fingerprint_hex(&der),
                serial: serial_hex,
                not_after: now + chrono::TimeDelta::days(PROBE_CERT_DAYS),
            },
        ))
    }
}

/// A probe's new key pair and certificate request: (PKCS#8 key DER, CSR DER).
pub fn probe_key_and_csr() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), String> {
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "probeward probe");
    params.distinguished_name = dn;
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
    Ok((Zeroizing::new(key.serialize_der()), csr.der().to_vec()))
}

// Pairing tokens ---------------------------------------------------------------------------------

const TOKEN_PREFIX: &str = "PWP1";
const SECRET_LEN: usize = 20;
/// The token pins the CA by the first 20 bytes (160 bits) of its SHA-256: enough that nobody can
/// make another certificate to match, and short enough to paste.
const PIN_LEN: usize = 20;

/// A pairing token as handed to the operator: `PWP1-<secret>-<CA pin>`, base32.
pub struct PairingToken {
    pub secret: Zeroizing<Vec<u8>>,
    pub pin: Vec<u8>,
}

impl PairingToken {
    pub fn generate(ca_fingerprint: &[u8; 32]) -> Result<PairingToken, String> {
        let mut s = vec![0u8; SECRET_LEN];
        getrandom::fill(&mut s).map_err(|e| format!("no randomness: {e}"))?;
        Ok(PairingToken {
            secret: Zeroizing::new(s),
            pin: ca_fingerprint[..PIN_LEN].to_vec(),
        })
    }

    pub fn encode(&self) -> Zeroizing<String> {
        let b32 = data_encoding::BASE32_NOPAD;
        Zeroizing::new(format!(
            "{TOKEN_PREFIX}-{}-{}",
            b32.encode(&self.secret),
            b32.encode(&self.pin)
        ))
    }

    pub fn parse(s: &str) -> Result<PairingToken, String> {
        let bad = || "this is not a Probeward pairing token (it starts with PWP1-)".to_owned();
        let s = s.trim();
        let mut parts = s.split('-');
        if parts.next() != Some(TOKEN_PREFIX) {
            return Err(bad());
        }
        let b32 = data_encoding::BASE32_NOPAD;
        let secret = parts
            .next()
            .and_then(|p| b32.decode(p.to_ascii_uppercase().as_bytes()).ok())
            .filter(|v| v.len() == SECRET_LEN)
            .ok_or_else(bad)?;
        let pin = parts
            .next()
            .and_then(|p| b32.decode(p.to_ascii_uppercase().as_bytes()).ok())
            .filter(|v| v.len() == PIN_LEN)
            .ok_or_else(bad)?;
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(PairingToken {
            secret: Zeroizing::new(secret),
            pin,
        })
    }

    /// What the database keeps: SHA-256 of the secret.
    pub fn hash(&self) -> Vec<u8> {
        Sha256::digest(&*self.secret).to_vec()
    }

    pub fn pins(&self, cert_der: &[u8]) -> bool {
        fingerprint(cert_der)[..PIN_LEN] == self.pin[..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        chrono::DateTime::from_timestamp(1_790_000_000, 0).expect("time")
    }

    #[test]
    fn a_token_round_trips_and_pins_the_ca() {
        let ca = generate_ca(now()).expect("ca");
        let fp = fingerprint(&ca.cert_der);
        let t = PairingToken::generate(&fp).expect("token");
        let text = t.encode();
        assert!(text.starts_with("PWP1-"));
        let back =
            PairingToken::parse(&text.to_lowercase().replace("pwp1", "PWP1")).expect("parse");
        assert_eq!(&*back.secret, &*t.secret);
        assert!(back.pins(&ca.cert_der));
        let other = generate_ca(now()).expect("ca");
        assert!(!back.pins(&other.cert_der));
        assert!(PairingToken::parse("PWP1-AAAA-BBBB").is_err());
        assert!(PairingToken::parse("hello").is_err());
    }

    #[test]
    fn a_probe_certificate_carries_the_probe_id_not_what_the_request_asked_for() {
        let ca = CoreCa::load(&generate_ca(now()).expect("ca")).expect("load");
        let (_key, csr) = probe_key_and_csr().expect("csr");
        let probe = ProbeId::new();
        let (der, issued) = ca.sign_probe(&csr, probe, now()).expect("sign");
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("x509");
        let san = parsed
            .subject_alternative_name()
            .expect("ext")
            .expect("san");
        let text = format!("{:?}", san.value);
        assert!(text.contains(&probe.0.to_string()), "{text}");
        assert_eq!(issued.fingerprint, fingerprint_hex(&der));
        assert!(ca.sign_probe(b"not a csr", probe, now()).is_err());
    }
}
