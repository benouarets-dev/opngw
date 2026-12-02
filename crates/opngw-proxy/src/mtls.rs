//! Client certificate (mTLS) verification for API consumers (PLAN §5.4, M11).
//!
//! Public listeners attach [`ConsumerClients`] as an optional `rustls` [`ClientCertVerifier`]:
//! - When no tenant (and no static `listener.tls.client_ca`) configures consumer mTLS,
//!   `offer_client_auth()` returns `false` so handshakes stay untouched.
//! - When consumer mTLS trust is active, clients without a certificate still complete TLS (for
//!   public, API-key, and OAuth routes), while clients presenting a certificate prove key
//!   possession during the handshake and are verified per-route against the route's specific
//!   tenant CA, active serial allowlist, revocation list, and optional subject allowlist.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use opngw_core::snapshot::ClientTrust;
use ring::digest::{SHA256, digest};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use x509_parser::extensions::GeneralName;

/// Verified client certificate extracted from a TLS connection and attached to requests.
#[derive(Debug, Clone)]
pub struct ClientCert {
    /// Leaf certificate DER bytes.
    pub der: CertificateDer<'static>,
    /// Intermediate certificates presented during the TLS handshake.
    pub intermediates: Vec<CertificateDer<'static>>,
    /// Subject Common Name (CN), if present.
    pub common_name: Option<String>,
    /// Subject Alternative Names (DNS, URI, RFC822 email).
    pub sans: Vec<String>,
    /// Normalized lowercase hex serial number (leading zeroes stripped).
    pub serial_hex: String,
    /// Lowercase hex SHA-256 fingerprint of the leaf DER.
    pub fingerprint_sha256: String,
}

impl ClientCert {
    /// Parses the peer certificate chain returned by `rustls::ServerConnection::peer_certificates`.
    #[must_use]
    pub fn from_chain(chain: &[CertificateDer<'_>]) -> Option<Self> {
        let (leaf, rest) = chain.split_first()?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
        let common_name = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(str::to_owned);
        let mut sans = Vec::new();
        if let Ok(Some(san)) = parsed.subject_alternative_name() {
            for name in &san.value.general_names {
                match name {
                    GeneralName::DNSName(v) | GeneralName::URI(v) | GeneralName::RFC822Name(v) => {
                        sans.push((*v).to_owned());
                    }
                    _ => {}
                }
            }
        }
        let serial_hex = normalize_serial_bytes(parsed.raw_serial());
        let fingerprint_sha256 = hex_lower(digest(&SHA256, leaf.as_ref()).as_ref());
        Some(Self {
            der: leaf.clone().into_owned(),
            intermediates: rest.iter().map(|c| c.clone().into_owned()).collect(),
            common_name,
            sans,
            serial_hex,
            fingerprint_sha256,
        })
    }

    /// Stable consumer identifier for `X-Opngw-Identity` and logs: CN, first SAN, or SHA-256
    /// fingerprint prefix.
    #[must_use]
    pub fn identity(&self) -> String {
        if let Some(cn) = &self.common_name
            && !cn.is_empty()
        {
            return cn.clone();
        }
        if let Some(san) = self.sans.first()
            && !san.is_empty()
        {
            return san.clone();
        }
        self.fingerprint_sha256[..16].to_owned()
    }

    /// Whether the certificate's CN or any SAN matches one of `allowed` (exact match).
    #[must_use]
    pub fn matches_subject(&self, allowed: &[String]) -> bool {
        if allowed.is_empty() {
            return true;
        }
        self.common_name
            .as_deref()
            .is_some_and(|cn| allowed.iter().any(|a| a == cn))
            || self.sans.iter().any(|san| allowed.iter().any(|a| a == san))
    }
}

#[derive(Debug)]
struct TenantVerifier {
    verifier: Arc<dyn ClientCertVerifier>,
    allowed_serials: Option<HashSet<String>>,
    revoked_serials: HashSet<String>,
}

#[derive(Debug, Default)]
struct ConsumerTrust {
    /// Combined verifier used during the TLS handshake (union of all configured tenant CAs).
    combined: Option<Arc<dyn ClientCertVerifier>>,
    /// Per-tenant verifiers and serial allow/revocation lists enforced per route.
    tenants: HashMap<String, TenantVerifier>,
}

/// Dynamic, lock-free consumer mTLS trust store and `rustls` [`ClientCertVerifier`].
#[derive(Debug)]
pub struct ConsumerClients {
    trust: ArcSwap<ConsumerTrust>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Default for ConsumerClients {
    fn default() -> Self {
        Self {
            trust: ArcSwap::from_pointee(ConsumerTrust::default()),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ConsumerClients {
    /// Installs the per-tenant consumer trust entries from a routing snapshot.
    pub fn set(&self, entries: &[ClientTrust]) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut union_roots = RootCertStore::empty();
        let mut tenants = HashMap::new();
        for entry in entries {
            let mut roots = RootCertStore::empty();
            let mut loaded = 0usize;
            for cert in CertificateDer::pem_slice_iter(entry.ca_pem.as_bytes()).flatten() {
                if roots.add(cert.clone()).is_ok() {
                    let _ = union_roots.add(cert);
                    loaded += 1;
                }
            }
            if loaded == 0 {
                continue;
            }
            let Ok(verifier) =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
            else {
                tracing::warn!(tenant = %entry.tenant, "cannot build consumer mTLS verifier");
                continue;
            };
            tenants.insert(
                entry.tenant.clone(),
                TenantVerifier {
                    verifier,
                    allowed_serials: entry.allowed_serials.as_ref().map(|list| {
                        list.iter()
                            .map(|s| normalize_serial_hex(s))
                            .collect::<HashSet<_>>()
                    }),
                    revoked_serials: entry
                        .revoked_serials
                        .iter()
                        .map(|s| normalize_serial_hex(s))
                        .collect(),
                },
            );
        }
        let combined = if union_roots.is_empty() {
            None
        } else {
            WebPkiClientVerifier::builder_with_provider(Arc::new(union_roots), provider)
                .allow_unauthenticated()
                .build()
                .ok()
        };
        self.trust
            .store(Arc::new(ConsumerTrust { combined, tenants }));
    }

    /// Verifies that `cert` is trusted for `tenant`, not revoked, and (when an explicit active
    /// serial allowlist is published for this tenant) issued to this tenant.
    ///
    /// # Errors
    ///
    /// Returns a short machine-readable denial reason on failure.
    pub fn verify_for_tenant(
        &self,
        tenant: Option<&str>,
        cert: &ClientCert,
    ) -> Result<(), &'static str> {
        let trust = self.trust.load();
        let key = tenant.unwrap_or_default();
        let tv = trust.tenants.get(key).ok_or("mtls_not_configured")?;
        tv.verifier
            .verify_client_cert(&cert.der, &cert.intermediates, UnixTime::now())
            .map_err(|_| "certificate_untrusted")?;
        if tv.revoked_serials.contains(&cert.serial_hex) {
            return Err("certificate_revoked");
        }
        if let Some(allowed) = &tv.allowed_serials
            && !allowed.contains(&cert.serial_hex)
        {
            return Err("certificate_not_allowed");
        }
        Ok(())
    }
}

impl ClientCertVerifier for ConsumerClients {
    fn offer_client_auth(&self) -> bool {
        self.trust.load().combined.is_some()
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let trust = self.trust.load();
        let Some(combined) = trust.combined.as_ref() else {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        };
        combined.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn normalize_serial_bytes(bytes: &[u8]) -> String {
    normalize_serial_hex(&hex_lower(bytes))
}

/// Normalizes a hex serial number to lowercase with leading zeroes removed (matching `opngw-pki`
/// and X.509 ASN.1 positive INTEGER encodings consistently).
fn normalize_serial_hex(hex: &str) -> String {
    let lower = hex.trim().to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue_ca_and_client(
        ca_cn: &str,
        client_cn: &str,
    ) -> (String, CertificateDer<'static>, String) {
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, ca_cn);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut leaf_params = rcgen::CertificateParams::new(vec![client_cn.to_owned()]).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, client_cn);
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let cert = ClientCert::from_chain(&[leaf.der().clone()]).unwrap();
        (ca.pem(), leaf.der().clone(), cert.serial_hex)
    }

    #[test]
    fn enforces_tenant_isolation_revocation_and_subjects() {
        let (ca_a, leaf_a, serial_a) = issue_ca_and_client("CA-A", "partner-a.example");
        let (ca_b, leaf_b, serial_b) = issue_ca_and_client("CA-B", "partner-b.example");
        let cert_a = ClientCert::from_chain(&[leaf_a]).unwrap();
        let cert_b = ClientCert::from_chain(&[leaf_b]).unwrap();

        let clients = ConsumerClients::default();
        assert!(!clients.offer_client_auth());

        clients.set(&[
            ClientTrust {
                tenant: "tenant-a".into(),
                ca_pem: ca_a,
                allowed_serials: Some(vec![serial_a]),
                revoked_serials: vec![],
            },
            ClientTrust {
                tenant: "tenant-b".into(),
                ca_pem: ca_b,
                allowed_serials: None,
                revoked_serials: vec![serial_b],
            },
        ]);
        assert!(clients.offer_client_auth());
        assert!(!clients.client_auth_mandatory());

        // Tenant A cert works for tenant-a, rejected for tenant-b.
        assert_eq!(clients.verify_for_tenant(Some("tenant-a"), &cert_a), Ok(()));
        assert_eq!(
            clients.verify_for_tenant(Some("tenant-b"), &cert_a),
            Err("certificate_untrusted")
        );
        // Tenant B cert is revoked -> rejected.
        assert_eq!(
            clients.verify_for_tenant(Some("tenant-b"), &cert_b),
            Err("certificate_revoked")
        );
        assert!(cert_a.matches_subject(&["partner-a.example".into()]));
        assert!(!cert_a.matches_subject(&["other.example".into()]));
    }
}
