//! Own certificate authority (PLAN §7.1): root and intermediate CAs, leaf certificates for servers,
//! clients and nodes, revocation lists and export formats.
//!
//! Keys are generated with `ring` (ECDSA P-256/P-384, Ed25519). RSA keys of legacy systems are accepted
//! through certificate signing requests; generating RSA keys would need another crypto backend.

pub mod ocsp;
pub mod vault;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams,
    CertificateSigningRequestParams, CrlDistributionPoint, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SanType, SerialNumber, SignatureAlgorithm,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// Errors of the PKI.
#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    /// Invalid request (names, validity, CSR).
    #[error("{0}")]
    Invalid(String),
    /// Certificate generation or signing failed.
    #[error("certificate error: {0}")]
    Certificate(#[from] rcgen::Error),
    /// Key encryption at rest failed.
    #[error("key vault: {0}")]
    Vault(String),
    /// Export failed.
    #[error("export: {0}")]
    Export(String),
}

/// Key algorithm of generated keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    /// ECDSA with NIST P-256 (default; widest client support).
    #[default]
    EcdsaP256,
    /// ECDSA with NIST P-384.
    EcdsaP384,
    /// Ed25519.
    Ed25519,
}

impl KeyAlgorithm {
    const fn rcgen(self) -> &'static SignatureAlgorithm {
        match self {
            Self::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            Self::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }
}

/// What a leaf certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// TLS server (targets, gateways towards edges).
    Server,
    /// TLS client (gateway towards targets, API consumers).
    Client,
    /// Cluster node: server and client, identified by a URI SAN `spiffe://opngw/node/<id>`.
    Node,
}

impl Profile {
    /// Maximum validity of the profile (short lifetimes reduce the need for revocation).
    #[must_use]
    pub const fn max_days(self) -> i64 {
        match self {
            Self::Server | Self::Client => 397,
            Self::Node => 30,
        }
    }
}

/// A CA certificate with its key (the key only lives in memory; persist it sealed).
pub struct Authority {
    /// CA certificate (DER).
    pub cert: CertificateDer<'static>,
    /// Certificates above this CA up to the root (DER, nearest first); empty for a root.
    pub parents: Vec<CertificateDer<'static>>,
    key: KeyPair,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("parents", &self.parents.len())
            .finish_non_exhaustive()
    }
}

/// An issued leaf certificate.
#[derive(Debug, Clone)]
pub struct Issued {
    /// Leaf certificate (DER).
    pub cert: CertificateDer<'static>,
    /// Issuing CA and its parents up to the root (DER, nearest first).
    pub chain: Vec<CertificateDer<'static>>,
    /// Private key (PKCS#8 DER) if it was generated here; `None` for CSRs.
    pub key: Option<Vec<u8>>,
    /// Serial number (hex).
    pub serial: String,
    /// Expiry.
    pub not_after: OffsetDateTime,
}

/// Where relying parties check revocation; written into issued certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revocation {
    /// CRL distribution point.
    pub crl_url: Option<String>,
    /// OCSP responder (authority information access).
    pub ocsp_url: Option<String>,
}

/// Parameters of a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafRequest {
    /// Profile.
    pub profile: Profile,
    /// Common name.
    pub common_name: String,
    /// DNS names, IP addresses or (for nodes) URIs.
    pub subject_alt_names: Vec<String>,
    /// Validity in days (at most [`Profile::max_days`]).
    pub validity_days: i64,
    /// Key: generate with this algorithm, or sign the public key of a CSR (PEM).
    pub key: KeySource,
}

/// Where the key of a leaf comes from.
#[derive(Debug, Clone)]
pub enum KeySource {
    /// Generate a key pair (returned in [`Issued::key`]).
    Generate(KeyAlgorithm),
    /// Use the public key of a PKCS#10 request (PEM); the private key stays with the requester.
    Csr(String),
}

fn random_serial() -> Result<SerialNumber, PkiError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| PkiError::Invalid("random number generator failed".into()))?;
    // Positive and without a leading zero byte: DER encodes it in exactly 16 bytes, so the stored
    // hex form equals the serial in the certificate, CRL and OCSP.
    bytes[0] = (bytes[0] & 0x7f).max(1);
    Ok(SerialNumber::from_slice(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn name(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "opngw");
    dn.push(DnType::CommonName, common_name);
    dn
}

fn validity(params: &mut CertificateParams, days: i64) {
    // Backdate a little against clock skew between issuer and verifier.
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(days);
}

impl Authority {
    /// Creates a self-signed root CA (keep it offline or in an HSM in production, §7.1).
    ///
    /// # Errors
    ///
    /// Returns an error if key generation or signing fails.
    pub fn new_root(
        common_name: &str,
        algorithm: KeyAlgorithm,
        validity_days: i64,
    ) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(algorithm.rcgen())?;
        let mut params = CertificateParams::default();
        params.distinguished_name = name(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(random_serial()?);
        params.key_identifier_method = KeyIdMethod::Sha256;
        validity(&mut params, validity_days);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert: cert.der().clone(),
            parents: Vec::new(),
            key,
        })
    }

    /// Creates an intermediate CA signed by this CA (may only issue leaf certificates).
    ///
    /// # Errors
    ///
    /// Returns an error if key generation or signing fails.
    pub fn new_intermediate(
        &self,
        common_name: &str,
        algorithm: KeyAlgorithm,
        validity_days: i64,
    ) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(algorithm.rcgen())?;
        let mut params = CertificateParams::default();
        params.distinguished_name = name(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(random_serial()?);
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.use_authority_key_identifier_extension = true;
        validity(&mut params, validity_days);
        let cert = params.signed_by(&key, &self.issuer()?)?;
        let mut parents = vec![self.cert.clone()];
        parents.extend(self.parents.iter().cloned());
        Ok(Self {
            cert: cert.der().clone(),
            parents,
            key,
        })
    }

    /// Restores a CA from its certificate chain and private key (PKCS#8 DER).
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be parsed.
    pub fn from_parts(
        cert: CertificateDer<'static>,
        parents: Vec<CertificateDer<'static>>,
        key_pkcs8: &[u8],
    ) -> Result<Self, PkiError> {
        let key = KeyPair::try_from(&PrivatePkcs8KeyDer::from(key_pkcs8.to_vec()))?;
        Ok(Self { cert, parents, key })
    }

    /// Private key (PKCS#8 DER) for sealed storage.
    #[must_use]
    pub fn key_pkcs8(&self) -> Vec<u8> {
        self.key.serialize_der()
    }

    /// Whether the key belongs to the certificate (checked before re-importing an offline key).
    #[must_use]
    pub fn key_matches(&self) -> bool {
        x509_parser::parse_x509_certificate(&self.cert).is_ok_and(|(_, cert)| {
            *cert.tbs_certificate.subject_pki.subject_public_key.data
                == *rcgen::PublicKeyData::der_bytes(&self.key)
        })
    }

    fn issuer(&self) -> Result<Issuer<'static, &KeyPair>, PkiError> {
        Ok(Issuer::from_ca_cert_der(&self.cert, &self.key)?)
    }

    /// Issues a leaf certificate.
    ///
    /// # Errors
    ///
    /// Returns an error if the request is invalid (names, validity, CSR) or signing fails.
    pub fn issue(
        &self,
        request: &LeafRequest,
        revocation: &Revocation,
    ) -> Result<Issued, PkiError> {
        if request.validity_days < 1 || request.validity_days > request.profile.max_days() {
            return Err(PkiError::Invalid(format!(
                "validity must be 1–{} days for this profile",
                request.profile.max_days()
            )));
        }
        if request.common_name.trim().is_empty() || request.common_name.len() > 64 {
            return Err(PkiError::Invalid(
                "common name must have 1–64 characters".into(),
            ));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = name(&request.common_name);
        params.subject_alt_names = request
            .subject_alt_names
            .iter()
            .map(|san| san_type(san, request.profile))
            .collect::<Result<_, _>>()?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = match request.profile {
            Profile::Server => vec![ExtendedKeyUsagePurpose::ServerAuth],
            Profile::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
            Profile::Node => vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        };
        let serial = random_serial()?;
        let serial_hex = hex(serial.as_ref());
        params.serial_number = Some(serial);
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        if let Some(url) = &revocation.crl_url {
            params.crl_distribution_points = vec![CrlDistributionPoint {
                uris: vec![url.clone()],
            }];
        }
        if let Some(url) = &revocation.ocsp_url {
            params.custom_extensions.push(ocsp::aia_extension(url));
        }
        validity(&mut params, request.validity_days);
        let not_after = params.not_after;
        let issuer = self.issuer()?;
        let (cert, key) = match &request.key {
            KeySource::Generate(algorithm) => {
                let key = KeyPair::generate_for(algorithm.rcgen())?;
                (params.signed_by(&key, &issuer)?, Some(key.serialize_der()))
            }
            KeySource::Csr(pem) => {
                let csr = CertificateSigningRequestParams::from_pem(pem)
                    .map_err(|e| PkiError::Invalid(format!("invalid CSR: {e}")))?;
                // Only the public key of the CSR is used; names and usages come from the request.
                (params.signed_by(&csr.public_key, &issuer)?, None)
            }
        };
        let mut chain = vec![self.cert.clone()];
        chain.extend(self.parents.iter().cloned());
        Ok(Issued {
            cert: cert.der().clone(),
            chain,
            key,
            serial: serial_hex,
            not_after,
        })
    }

    /// Signs a certificate revocation list.
    ///
    /// # Errors
    ///
    /// Returns an error if a serial is not hex or signing fails.
    pub fn crl(
        &self,
        number: u64,
        revoked: &[(String, OffsetDateTime)],
        next_update_hours: i64,
    ) -> Result<Vec<u8>, PkiError> {
        let now = OffsetDateTime::now_utc();
        let revoked_certs = revoked
            .iter()
            .map(|(serial, at)| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&parse_hex(serial)?),
                    revocation_time: *at,
                    reason_code: Some(RevocationReason::Unspecified),
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>, PkiError>>()?;
        let params = CertificateRevocationListParams {
            this_update: now,
            next_update: now + Duration::hours(next_update_hours),
            crl_number: SerialNumber::from(number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        Ok(params.signed_by(&self.issuer()?)?.der().to_vec())
    }
}

fn parse_hex(text: &str) -> Result<Vec<u8>, PkiError> {
    if !text.len().is_multiple_of(2) {
        return Err(PkiError::Invalid("serial must be hex".into()));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&text[i..i + 2], 16)
                .map_err(|_| PkiError::Invalid("serial must be hex".into()))
        })
        .collect()
}

fn san_type(value: &str, profile: Profile) -> Result<SanType, PkiError> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Ok(SanType::IpAddress(ip));
    }
    if value.starts_with("spiffe://") {
        let allowed = match profile {
            Profile::Node => true,
            // An application environment's identity towards the gateways' bindings listener
            // (ADR-0083): a client certificate of the infrastructure CA; a gateway's (or edge's)
            // target client certificate, which components with `mtls` recognise (ADR-0162 §3).
            Profile::Client => {
                value.starts_with("spiffe://opngw/environment/")
                    || value.starts_with("spiffe://opngw/gateway/")
                    || value.starts_with("spiffe://opngw/edge/")
            }
            Profile::Server => false,
        };
        if !allowed {
            return Err(PkiError::Invalid(
                "URI names are reserved for node and environment certificates".into(),
            ));
        }
        let uri = value
            .to_owned()
            .try_into()
            .map_err(|_| PkiError::Invalid(format!("invalid URI {value:?}")))?;
        return Ok(SanType::URI(uri));
    }
    let valid = !value.is_empty()
        && value.len() <= 253
        && value.trim_start_matches("*.").split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !valid {
        return Err(PkiError::Invalid(format!("invalid DNS name {value:?}")));
    }
    let dns = value
        .to_ascii_lowercase()
        .try_into()
        .map_err(|_| PkiError::Invalid(format!("invalid DNS name {value:?}")))?;
    Ok(SanType::DnsName(dns))
}

/// Export formats (PLAN §7.1).
pub mod export {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use rustls_pki_types::CertificateDer;

    use crate::PkiError;

    fn pem_block(label: &str, der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// One certificate as PEM.
    #[must_use]
    pub fn pem(cert: &CertificateDer<'_>) -> String {
        pem_block("CERTIFICATE", cert)
    }

    /// Leaf followed by its chain (nearest first) as PEM bundle; the root is left out because clients
    /// must have it as trust anchor anyway.
    #[must_use]
    pub fn bundle(cert: &CertificateDer<'_>, chain: &[CertificateDer<'_>]) -> String {
        let intermediates = chain.len().saturating_sub(1);
        std::iter::once(cert)
            .chain(chain.iter().take(intermediates))
            .map(|c| pem(c))
            .collect()
    }

    /// Private key (PKCS#8) as PEM.
    #[must_use]
    pub fn key_pem(pkcs8: &[u8]) -> String {
        pem_block("PRIVATE KEY", pkcs8)
    }

    /// Certificate revocation list as PEM.
    #[must_use]
    pub fn crl_pem(der: &[u8]) -> String {
        pem_block("X509 CRL", der)
    }

    /// PKCS#12 (`.p12`/`.pfx`) with key and full chain, encrypted with PBES2/AES-256 and HMAC-SHA256.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be parsed or the password is shorter than 8 characters.
    pub fn pkcs12(
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        key_pkcs8: &[u8],
        password: &str,
    ) -> Result<Vec<u8>, PkiError> {
        if password.chars().count() < 8 {
            return Err(PkiError::Export(
                "PKCS#12 password must have at least 8 characters".into(),
            ));
        }
        let err = |e: p12_keystore::error::Error| PkiError::Export(e.to_string());
        let key = p12_keystore::PrivateKey::from_der(key_pkcs8).map_err(err)?;
        let certs = std::iter::once(cert)
            .chain(chain)
            .map(|c| p12_keystore::Certificate::from_der(c))
            .collect::<Result<Vec<_>, _>>()
            .map_err(err)?;
        let mut store = p12_keystore::KeyStore::new();
        store.add_entry(
            "opngw",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(p12_keystore::PrivateKeyChain::new(
                b"opngw".as_slice(),
                key,
                certs,
            )),
        );
        store.writer(password).write().map_err(err)
    }

    /// Reads certificate (DER) and private key (PKCS#8 DER) from a PKCS#12 file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be decrypted or holds no key with a certificate.
    pub fn pkcs12_open(data: &[u8], password: &str) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
        let err = |e: p12_keystore::error::Error| PkiError::Export(e.to_string());
        let store = p12_keystore::KeyStore::from_pkcs12(
            data,
            password,
            p12_keystore::Pkcs12ImportPolicy::Relaxed,
        )
        .map_err(err)?;
        let (_, chain) = store
            .private_key_chain()
            .ok_or_else(|| PkiError::Export("no private key in the PKCS#12 file".into()))?;
        let cert = chain
            .certs()
            .first()
            .ok_or_else(|| PkiError::Export("no certificate in the PKCS#12 file".into()))?;
        Ok((cert.as_der().to_vec(), chain.key().as_der().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use rustls::pki_types::{PrivateKeyDer, ServerName};

    fn hierarchy() -> (Authority, Authority) {
        let root = Authority::new_root("opngw test root", KeyAlgorithm::EcdsaP384, 3650).unwrap();
        let tenant = root
            .new_intermediate("opngw tenant mtls", KeyAlgorithm::EcdsaP256, 1095)
            .unwrap();
        (root, tenant)
    }

    pub(crate) fn generate(profile: Profile, cn: &str, sans: &[&str]) -> LeafRequest {
        LeafRequest {
            profile,
            common_name: cn.into(),
            subject_alt_names: sans.iter().map(|s| (*s).to_owned()).collect(),
            validity_days: 30,
            key: KeySource::Generate(KeyAlgorithm::EcdsaP256),
        }
    }

    /// Full mutual TLS 1.3 handshake with certificates from the hierarchy: proves chains, usages and
    /// names are accepted by rustls/webpki.
    #[tokio::test]
    async fn issued_certificates_work_for_mutual_tls() {
        let (root, tenant) = hierarchy();
        let server = tenant
            .issue(
                &generate(Profile::Server, "target", &["target.internal", "10.0.0.5"]),
                &Revocation::default(),
            )
            .unwrap();
        let client = tenant
            .issue(
                &generate(Profile::Client, "gateway", &[]),
                &Revocation::default(),
            )
            .unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.cert.clone()).unwrap();
        let roots = Arc::new(roots);
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots.clone(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let chain = |i: &Issued| {
            std::iter::once(i.cert.clone())
                .chain(i.chain[..1].iter().cloned())
                .collect::<Vec<_>>()
        };
        let key = |i: &Issued| PrivateKeyDer::Pkcs8(i.key.clone().unwrap().into());
        let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain(&server), key(&server))
            .unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain(&client), key(&client))
            .unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_side = tokio::spawn(async move { acceptor.accept(b).await.map(|_| ()) });
        let name = ServerName::try_from("target.internal").unwrap();
        let client_result = connector.connect(name, a).await;
        let server_result = server_side.await.unwrap();
        assert!(server_result.is_ok(), "server: {server_result:?}");
        assert!(client_result.is_ok(), "client: {:?}", client_result.err());
    }

    #[test]
    fn profiles_and_requests_are_checked() {
        let (_, tenant) = hierarchy();
        let mut too_long = generate(Profile::Node, "n", &[]);
        too_long.validity_days = 31;
        assert!(tenant.issue(&too_long, &Revocation::default()).is_err());
        assert!(
            tenant
                .issue(
                    &generate(Profile::Server, "s", &["spiffe://opngw/node/1"]),
                    &Revocation::default(),
                )
                .is_err()
        );
        assert!(
            tenant
                .issue(
                    &generate(Profile::Server, "s", &["bad name"]),
                    &Revocation::default()
                )
                .is_err()
        );
        // Environment identities are client certificates; node URIs are not.
        assert!(
            tenant
                .issue(
                    &generate(
                        Profile::Client,
                        "e",
                        &["spiffe://opngw/environment/a/production"]
                    ),
                    &Revocation::default(),
                )
                .is_ok()
        );
        assert!(
            tenant
                .issue(
                    &generate(Profile::Client, "c", &["spiffe://opngw/node/1"]),
                    &Revocation::default(),
                )
                .is_err()
        );
        // Gateways' target client certificates name the node (ADR-0162 §3).
        assert!(
            tenant
                .issue(
                    &generate(Profile::Client, "g", &["spiffe://opngw/gateway/1"]),
                    &Revocation::default(),
                )
                .is_ok()
        );
        let node = tenant
            .issue(
                &generate(Profile::Node, "n", &["spiffe://opngw/node/1"]),
                &Revocation::default(),
            )
            .unwrap();
        assert_eq!(node.serial.len(), 32);
    }

    #[test]
    fn csr_keys_stay_with_the_requester() {
        let (_, tenant) = hierarchy();
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let csr = CertificateParams::new(vec!["evil.example".to_owned()])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        let mut request = generate(Profile::Server, "target", &["target.internal"]);
        request.key = KeySource::Csr(csr.pem().unwrap());
        let issued = tenant
            .issue(
                &request,
                &Revocation {
                    crl_url: Some("https://pki.example/crl/tenant.crl".into()),
                    ocsp_url: Some("https://pki.example/ocsp/tenant".into()),
                },
            )
            .unwrap();
        assert!(issued.key.is_none());
        let (_, parsed) = x509_parser::parse_x509_certificate(&issued.cert).unwrap();
        let names: Vec<String> = parsed
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            names,
            ["DNSName(target.internal)"],
            "names from the CSR are ignored"
        );
        assert_eq!(
            &*parsed.public_key().subject_public_key.data,
            rcgen::PublicKeyData::der_bytes(&key)
        );
        let aia = parsed
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(a) => Some(a),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            aia.accessdescs[0].access_location.to_string(),
            "URI(https://pki.example/ocsp/tenant)"
        );
    }

    #[test]
    fn crl_and_exports() {
        let (root, tenant) = hierarchy();
        let issued = tenant
            .issue(&generate(Profile::Client, "c", &[]), &Revocation::default())
            .unwrap();
        let crl = tenant
            .crl(1, &[(issued.serial.clone(), OffsetDateTime::now_utc())], 24)
            .unwrap();
        let (_, parsed) = x509_parser::parse_x509_crl(&crl).unwrap();
        assert_eq!(parsed.iter_revoked_certificates().count(), 1);
        assert!(export::crl_pem(&crl).starts_with("-----BEGIN X509 CRL-----"));

        let bundle = export::bundle(&issued.cert, &issued.chain);
        assert_eq!(
            bundle.matches("BEGIN CERTIFICATE").count(),
            2,
            "leaf + intermediate, no root"
        );
        let key = issued.key.unwrap();
        let p12 = export::pkcs12(&issued.cert, &issued.chain, &key, "correct horse").unwrap();
        let parsed = p12_keystore::KeyStore::from_pkcs12(
            &p12,
            "correct horse",
            p12_keystore::Pkcs12ImportPolicy::default(),
        )
        .unwrap();
        assert!(parsed.private_key_chain().is_some());
        assert!(export::pkcs12(&issued.cert, &issued.chain, &key, "short").is_err());

        let restored = Authority::from_parts(
            tenant.cert.clone(),
            tenant.parents.clone(),
            &tenant.key_pkcs8(),
        )
        .unwrap();
        assert!(
            restored
                .issue(
                    &generate(Profile::Server, "s", &["a.example"]),
                    &Revocation::default()
                )
                .is_ok()
        );
        assert_eq!(restored.parents[0], root.cert);
    }

    #[test]
    fn pkcs12_round_trip_keeps_the_key() {
        let root =
            Authority::new_root("opngw offline root", KeyAlgorithm::EcdsaP384, 3650).unwrap();
        assert!(root.key_matches());
        let p12 =
            export::pkcs12(&root.cert, &[], &root.key_pkcs8(), "correct horse battery").unwrap();
        assert!(export::pkcs12_open(&p12, "wrong password!!").is_err());
        let (cert, key) = export::pkcs12_open(&p12, "correct horse battery").unwrap();
        assert_eq!(cert, root.cert.to_vec());
        let restored = Authority::from_parts(CertificateDer::from(cert), vec![], &key).unwrap();
        assert!(restored.key_matches());
        let other = Authority::new_root("other", KeyAlgorithm::EcdsaP384, 10).unwrap();
        let mixed = Authority::from_parts(root.cert.clone(), vec![], &other.key_pkcs8()).unwrap();
        assert!(!mixed.key_matches());
    }
}
