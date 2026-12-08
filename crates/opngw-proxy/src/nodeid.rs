//! Node identities for node-to-node mTLS (edge ↔ gateway, ADR-0012 addendum).
//!
//! Every node holds a certificate of the infrastructure CA with the URI SAN
//! `spiffe://opngw/<role>/<node id>`, requested over the sync API and renewed automatically. A peer
//! is accepted only if its certificate chains to the infrastructure CA from the snapshot **and** its
//! node id is listed there for the expected role – a removed node is rejected with the next
//! configuration version, before its certificate expires. Host names play no role.

use std::collections::HashSet;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use opngw_core::snapshot::NodeTrust;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    SignatureScheme,
};
use rustls_pki_types::pem::PemObject;

/// Trust domain of all node identities.
pub const TRUST_DOMAIN: &str = "opngw";

/// Node role in an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Load balancer in front of the gateways.
    Edge,
    /// Gateway.
    Gateway,
}

impl Role {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Gateway => "gateway",
        }
    }
}

/// The node id in a certificate's `spiffe://opngw/<role>/<id>` URI SAN, if it has one for `role`.
#[must_use]
pub fn node_id(cert: &CertificateDer<'_>, role: Role) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).ok()?;
    let prefix = format!("spiffe://{TRUST_DOMAIN}/{}/", role.as_str());
    let san = parsed.subject_alternative_name().ok().flatten()?;
    let mut ids = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::URI(uri) => uri.strip_prefix(prefix.as_str()),
            _ => None,
        });
    let id = ids.next()?;
    // Exactly one identity, and a plain id (no path tricks).
    (ids.next().is_none() && !id.is_empty() && !id.contains('/')).then(|| id.to_owned())
}

/// This node's own certificate (server certificate of node listeners, client certificate later).
#[derive(Debug, Default)]
pub struct NodeIdentity {
    key: ArcSwapOption<CertifiedKey>,
}

impl NodeIdentity {
    /// Installs a (renewed) certificate.
    pub fn set(&self, key: Arc<CertifiedKey>) {
        self.key.store(Some(key));
    }

    /// Whether a certificate is installed.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.key.load().is_some()
    }

    /// The certificate, if installed.
    #[must_use]
    pub fn key(&self) -> Option<Arc<CertifiedKey>> {
        self.key.load_full()
    }
}

impl ResolvesServerCert for NodeIdentity {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.key.load_full()
    }
}

#[derive(Debug)]
struct Members {
    roots: Arc<RootCertStore>,
    client: Arc<dyn ClientCertVerifier>,
    edges: HashSet<String>,
    gateways: HashSet<String>,
}

/// Trust anchor and members from the snapshot; verifies peers of node-to-node connections.
#[derive(Debug)]
pub struct Peers {
    members: ArcSwapOption<Members>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Default for Peers {
    fn default() -> Self {
        Self {
            members: ArcSwapOption::empty(),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl Peers {
    /// Applies the node trust of a snapshot (`None`: no PKI yet, every peer is rejected).
    pub fn set(&self, trust: Option<&NodeTrust>) {
        let members = trust.and_then(|t| {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(t.ca_pem.as_bytes()).flatten() {
                if roots.add(cert).is_err() {
                    tracing::warn!("invalid node trust anchor in the snapshot");
                }
            }
            let roots = Arc::new(roots);
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let client = WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), provider)
                .build()
                .map_err(|e| tracing::warn!(error = %e, "cannot use the node trust anchor"))
                .ok()?;
            Some(Arc::new(Members {
                roots,
                client,
                edges: t.edges.iter().cloned().collect(),
                gateways: t.gateways.iter().cloned().collect(),
            }))
        });
        self.members.store(members);
    }

    fn member(&self, cert: &CertificateDer<'_>, role: Role) -> Result<String, Error> {
        let members = self.members.load();
        let members = members
            .as_ref()
            .ok_or_else(|| Error::General("no node trust anchor yet".into()))?;
        let id = node_id(cert, role).ok_or(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))?;
        let listed = match role {
            Role::Edge => &members.edges,
            Role::Gateway => &members.gateways,
        };
        if listed.contains(&id) {
            Ok(id)
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
}

/// Client certificate verification of a gateway's edge listener: listed edge nodes (traffic) and
/// listed gateways (rate limit counts of the region; the listener restricts what they may call).
#[derive(Debug)]
pub struct EdgeClients(pub Arc<Peers>);

impl ClientCertVerifier for EdgeClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let members = self.0.members.load_full();
        let members = members
            .as_ref()
            .ok_or_else(|| Error::General("no node trust anchor yet".into()))?;
        members
            .client
            .verify_client_cert(end_entity, intermediates, now)?;
        self.0
            .member(end_entity, Role::Edge)
            .or_else(|_| self.0.member(end_entity, Role::Gateway))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.algorithms.supported_schemes()
    }
}

/// Server certificate verification for an edge connecting to gateways: only listed gateway nodes,
/// whatever host name was dialed (used by `opngw-edge`, M6).
#[derive(Debug)]
pub struct GatewayServers(pub Arc<Peers>);

impl ServerCertVerifier for GatewayServers {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let members = self.0.members.load_full();
        let members = members
            .as_ref()
            .ok_or_else(|| Error::General("no node trust anchor yet".into()))?;
        let parsed = ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &members.roots,
            intermediates,
            now,
            self.0.algorithms.all,
        )?;
        self.0.member(end_entity, Role::Gateway)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.algorithms.supported_schemes()
    }
}

/// TLS 1.3 server configuration of a gateway's edge listener.
#[must_use]
pub fn edge_listener_config(
    identity: Arc<NodeIdentity>,
    peers: Arc<Peers>,
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = match rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
    {
        Ok(builder) => builder,
        // Not reachable with the ring provider.
        Err(_) => rustls::ServerConfig::builder(),
    };
    let mut config = builder
        .with_client_cert_verifier(Arc::new(EdgeClients(peers)))
        .with_cert_resolver(identity);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// TLS 1.3 client configuration of an edge towards gateways.
#[must_use]
pub fn edge_client_config(
    identity: &NodeIdentity,
    peers: Arc<Peers>,
) -> Option<rustls::ClientConfig> {
    let key = identity.key()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let resolver = Arc::new(FixedClientCert(key));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(GatewayServers(peers)))
        .with_client_cert_resolver(resolver);
    Some(config)
}

#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The environment in a certificate's single `spiffe://opngw/environment/<application>/
/// <environment>` URI SAN (ADR-0083): `<application>/<environment>`.
#[must_use]
pub fn environment_id(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).ok()?;
    let san = parsed.subject_alternative_name().ok().flatten()?;
    let mut uris = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let uri = uris.next()?;
    if uris.next().is_some() {
        return None;
    }
    let id = uri.strip_prefix(opngw_core::snapshot::ENVIRONMENT_IDENTITY)?;
    let (application, environment) = id.split_once('/')?;
    let plain = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (plain(application) && plain(environment)).then(|| id.to_owned())
}

/// Client certificate verification of a gateway's bindings listener (ADR-0083): certificates of
/// the infrastructure CA that carry an environment identity. Which bindings the environment
/// reaches is decided after the handshake.
#[derive(Debug)]
pub struct EnvironmentClients(pub Arc<Peers>);

impl ClientCertVerifier for EnvironmentClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let members = self.0.members.load_full();
        let members = members
            .as_ref()
            .ok_or_else(|| Error::General("no node trust anchor yet".into()))?;
        members
            .client
            .verify_client_cert(end_entity, intermediates, now)?;
        environment_id(end_entity).ok_or(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.algorithms.supported_schemes()
    }
}

/// TLS 1.3 server configuration of a gateway's bindings listener.
#[must_use]
pub fn bindings_listener_config(
    identity: Arc<NodeIdentity>,
    peers: Arc<Peers>,
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = match rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
    {
        Ok(builder) => builder,
        // Not reachable with the ring provider.
        Err(_) => rustls::ServerConfig::builder(),
    };
    let mut config = builder
        .with_client_cert_verifier(Arc::new(EnvironmentClients(peers)))
        .with_cert_resolver(identity);
    // A runner's proxy asks for `h2` when HTTP/2 follows (ADR-0162 §4); data bindings ask for
    // nothing and get nothing.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}
