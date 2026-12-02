//! Certificates of the public listener, selected per connection by SNI: an exact host match first,
//! then a `*.` wildcard of the parent domain, then the default certificate from the config file.
//!
//! Certificates from the control plane (ACME) are swapped in atomically, so new handshakes use
//! renewed certificates without a restart.
//!
//! Handshakes offering the ALPN protocol `acme-tls/1` are ACME TLS-ALPN-01 validations (RFC 8737):
//! they get the challenge certificate for their SNI name or no certificate at all, never a real one.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::{ArcSwap, ArcSwapOption};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use opngw_core::snapshot::AcmeTlsAlpnChallenge;

/// ALPN protocol of ACME TLS-ALPN-01 validation requests.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// SNI-based certificate selection for the public listener.
#[derive(Default)]
pub struct ListenerCerts {
    default: ArcSwapOption<CertifiedKey>,
    by_host: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
    /// TLS-ALPN-01 challenge certificates by host, with the key authorization they were made for.
    alpn: ArcSwap<HashMap<String, (String, Arc<CertifiedKey>)>>,
}

impl std::fmt::Debug for ListenerCerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerCerts")
            .field("hosts", &self.by_host.load().len())
            .finish_non_exhaustive()
    }
}

/// Parses a PEM chain and private key into a certified key.
///
/// # Errors
///
/// Returns an error if the PEM is invalid, the key type is unsupported or does not match the leaf.
pub fn certified_key(chain_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if chain.is_empty() {
        return Err("no certificate in chain".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| e.to_string())?;
    let provider = rustls::crypto::ring::default_provider();
    let certified = CertifiedKey::from_der(chain, key, &provider).map_err(|e| e.to_string())?;
    Ok(certified)
}

impl ListenerCerts {
    /// Sets the default certificate (from the configuration file).
    pub fn set_default(&self, key: Arc<CertifiedKey>) {
        self.default.store(Some(key));
    }

    /// Leaf DER bytes of the default certificate, if configured.
    #[must_use]
    pub fn default_cert_der(&self) -> Option<CertificateDer<'static>> {
        self.default.load().as_ref()?.cert.first().cloned()
    }

    /// Replaces all host certificates: `(hosts, key)` pairs.
    pub fn set(&self, entries: Vec<(Vec<String>, Arc<CertifiedKey>)>) {
        let mut map = HashMap::new();
        for (hosts, key) in entries {
            for host in hosts {
                map.insert(host.to_ascii_lowercase(), Arc::clone(&key));
            }
        }
        self.by_host.store(Arc::new(map));
    }

    /// Replaces the TLS-ALPN-01 challenges. Certificates of unchanged challenges are kept; new ones
    /// get a fresh self-signed certificate with the `acmeIdentifier` extension.
    pub fn set_alpn_challenges(&self, challenges: &[AcmeTlsAlpnChallenge]) {
        let current = self.alpn.load();
        let mut map = HashMap::new();
        for c in challenges {
            let host = c.host.to_ascii_lowercase();
            let key = match current.get(&host) {
                Some((auth, key)) if *auth == c.key_authorization => Arc::clone(key),
                _ => match challenge_key(&host, &c.key_authorization) {
                    Ok(key) => Arc::new(key),
                    Err(err) => {
                        tracing::warn!(host, error = %err, "cannot create the TLS-ALPN-01 certificate");
                        continue;
                    }
                },
            };
            map.insert(host, (c.key_authorization.clone(), key));
        }
        self.alpn.store(Arc::new(map));
    }

    /// Number of hosts with their own certificate.
    #[must_use]
    pub fn hosts(&self) -> usize {
        self.by_host.load().len()
    }

    fn lookup(&self, server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = server_name {
            let name = name.to_ascii_lowercase();
            let map = self.by_host.load();
            if let Some(key) = map.get(&name) {
                return Some(Arc::clone(key));
            }
            if let Some((_, parent)) = name.split_once('.')
                && let Some(key) = map.get(&format!("*.{parent}"))
            {
                return Some(Arc::clone(key));
            }
        }
        self.default.load_full()
    }
}

impl ResolvesServerCert for ListenerCerts {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let acme = client_hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == ACME_TLS_ALPN));
        if acme {
            let host = client_hello.server_name()?.to_ascii_lowercase();
            return self.alpn.load().get(&host).map(|(_, key)| Arc::clone(key));
        }
        self.lookup(client_hello.server_name())
    }
}

/// Self-signed certificate for a TLS-ALPN-01 validation (RFC 8737 §3).
fn challenge_key(host: &str, key_authorization: &str) -> Result<CertifiedKey, String> {
    let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
    let mut params =
        rcgen::CertificateParams::new(vec![host.to_owned()]).map_err(|e| e.to_string())?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest.as_ref()));
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    // Not `CertifiedKey::from_der`: its consistency check parses the certificate with webpki, which
    // rejects the critical `acmeIdentifier` extension. The key was generated for it just now.
    let private = PrivateKeyDer::try_from(key.serialize_der()).map_err(ToString::to_string)?;
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(private)
        .map_err(|e| e.to_string())?;
    Ok(CertifiedKey::new(vec![cert.der().clone()], signing))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Arc<CertifiedKey> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        Arc::new(certified_key(&cert.pem(), &signing_key.serialize_pem()).unwrap())
    }

    #[test]
    fn selects_exact_then_wildcard_then_default() {
        let certs = ListenerCerts::default();
        let (default, exact, wildcard) =
            (key("default"), key("api.example.com"), key("*.example.com"));
        certs.set_default(Arc::clone(&default));
        certs.set(vec![
            (vec!["API.example.com".into()], Arc::clone(&exact)),
            (vec!["*.example.com".into()], Arc::clone(&wildcard)),
        ]);
        let pick = |n: Option<&str>| certs.lookup(n).unwrap();
        assert!(Arc::ptr_eq(&pick(Some("api.example.com")), &exact));
        assert!(Arc::ptr_eq(&pick(Some("www.example.com")), &wildcard));
        assert!(Arc::ptr_eq(&pick(Some("a.b.example.com")), &default));
        assert!(Arc::ptr_eq(&pick(None), &default));
    }

    #[test]
    fn acme_tls_alpn_certificates_carry_the_digest() {
        let certs = ListenerCerts::default();
        let challenge = |auth: &str| AcmeTlsAlpnChallenge {
            host: "Shop.example.com".into(),
            key_authorization: auth.into(),
        };
        certs.set_alpn_challenges(&[challenge("token.thumbprint")]);
        let first = Arc::clone(&certs.alpn.load()["shop.example.com"].1);
        let (_, parsed) = x509_parser::parse_x509_certificate(&first.cert[0]).unwrap();
        let ext = parsed
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .unwrap();
        assert!(ext.critical);
        let digest = ring::digest::digest(&ring::digest::SHA256, b"token.thumbprint");
        assert_eq!(
            &ext.value[2..],
            digest.as_ref(),
            "OCTET STRING of the digest"
        );
        // Unchanged challenge: same certificate; changed: a new one; removed: gone.
        certs.set_alpn_challenges(&[challenge("token.thumbprint")]);
        assert!(Arc::ptr_eq(
            &first,
            &certs.alpn.load()["shop.example.com"].1
        ));
        certs.set_alpn_challenges(&[challenge("other.thumbprint")]);
        assert!(!Arc::ptr_eq(
            &first,
            &certs.alpn.load()["shop.example.com"].1
        ));
        certs.set_alpn_challenges(&[]);
        assert!(certs.alpn.load().is_empty());
    }

    #[test]
    fn rejects_mismatched_key() {
        let a = rcgen::generate_simple_self_signed(vec!["a".into()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["b".into()]).unwrap();
        assert!(certified_key(&a.cert.pem(), &b.signing_key.serialize_pem()).is_err());
    }
}
