//! TLS configuration of the public listener (rustls). The certificate from the configuration file
//! is the default; certificates from the control plane are selected by SNI ([`ListenerCerts`]).

use std::sync::Arc;

use opngw_core::config::{TlsConfig, TlsVersion};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::certs::ListenerCerts;

/// Errors while building the TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Certificate or key file could not be read or parsed.
    #[error("cannot load {what} from {path}: {source}")]
    Pem {
        /// `certificate` or `private key`.
        what: &'static str,
        /// File path.
        path: String,
        /// Parse error.
        source: rustls_pki_types::pem::Error,
    },
    /// The certificate file contains no certificate.
    #[error("no certificate found in {0}")]
    NoCertificate(String),
    /// rustls rejected the configuration (e.g. key does not match the certificate).
    #[error("invalid TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    /// Only one of `cert` and `key` is set, or the fallback certificate cannot be generated.
    #[error("listener.tls: {0}")]
    Config(String),
}

/// The default certificate: from the files, or self-signed for `localhost`.
fn default_certificate(
    config: &TlsConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let (cert, key) = match (&config.cert, &config.key) {
        (Some(cert), Some(key)) => (cert, key),
        (None, None) => {
            tracing::warn!(
                "listener.tls has no certificate: using a self-signed one for names without a certificate from the control plane"
            );
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .map_err(|e| TlsError::Config(e.to_string()))?;
            let key = PrivateKeyDer::try_from(generated.signing_key.serialize_der())
                .map_err(|e| TlsError::Config(e.to_owned()))?;
            return Ok((vec![generated.cert.der().clone()], key));
        }
        _ => return Err(TlsError::Config("set both cert and key, or neither".into())),
    };
    let cert_path = cert.display().to_string();
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|source| TlsError::Pem {
            what: "certificate",
            path: cert_path.clone(),
            source,
        })?;
    if chain.is_empty() {
        return Err(TlsError::NoCertificate(cert_path));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|source| TlsError::Pem {
        what: "private key",
        path: key.display().to_string(),
        source,
    })?;
    Ok((chain, key))
}

/// Builds the server configuration: TLS 1.3 (optionally 1.2), ALPN `h2` and `http/1.1`; the
/// configured certificate becomes the default of `certs`.
///
/// # Errors
///
/// Returns an error if certificate or key cannot be loaded or do not match.
pub fn server_config(
    config: &TlsConfig,
    certs: Arc<ListenerCerts>,
    clients: Arc<crate::mtls::ConsumerClients>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let (chain, key) = default_certificate(config)?;

    let versions: &[&rustls::SupportedProtocolVersion] = match config.min_version {
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
        TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let default = rustls::sign::CertifiedKey::from_der(chain, key, &provider)?;
    certs.set_default(Arc::new(default));
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(clients)
        .with_cert_resolver(certs);
    // `acme-tls/1` last: only negotiated when a client offers nothing else (ACME validation).
    server.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        crate::certs::ACME_TLS_ALPN.to_vec(),
    ];
    Ok(Arc::new(server))
}

/// Builds a QUIC server configuration for HTTP/3 from the listener's TLS configuration (M13).
/// Shares the dynamic SNI certificate resolver and consumer mTLS verifier with TCP HTTPS.
///
/// # Errors
///
/// Returns an error if the TLS configuration is incompatible with QUIC (TLS 1.3 required).
pub fn quic_server_config(
    tls: &ServerConfig,
    limits: &opngw_core::config::Limits,
) -> Result<quinn::ServerConfig, TlsError> {
    let mut h3_tls = tls.clone();
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    h3_tls.max_early_data_size = 0;
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(h3_tls))
        .map_err(|e| TlsError::Config(format!("HTTP/3 QUIC TLS: {e}")))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(limits.max_concurrent_streams));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(16));
    if let Ok(idle) = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60)) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(20)));
    server.transport_config(Arc::new(transport));
    Ok(server)
}
