//! TLS to targets (PLAN §7.2): TLS 1.3 only, target certificates must chain to the configured trust
//! anchors (the opngw root), and the gateway presents its client certificate (mTLS).
//!
//! The client is rebuilt only when trust anchors or the client certificate change, so connection
//! pools survive ordinary configuration updates.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::proxy::Body;

/// HTTPS client for targets.
pub type HttpsClient = Client<HttpsConnector<HttpConnector>, Body>;

#[derive(Default)]
struct State {
    trust: Vec<String>,
    identity: Option<(String, String)>,
}

/// Holds the current TLS client for targets.
pub struct Upstream {
    state: Mutex<State>,
    client: ArcSwapOption<HttpsClient>,
    /// HTTP/2 only (ALPN `h2`), for pools with `protocol = "http2"`.
    client_h2: ArcSwapOption<HttpsClient>,
    idle_per_target: usize,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("ready", &self.client.load().is_some())
            .finish_non_exhaustive()
    }
}

/// Errors when loading TLS material for targets.
#[derive(Debug, thiserror::Error)]
#[error("upstream TLS: {0}")]
pub struct UpstreamError(String);

impl Upstream {
    /// No TLS client until trust anchors are known.
    #[must_use]
    pub fn new(idle_per_target: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            client: ArcSwapOption::empty(),
            client_h2: ArcSwapOption::empty(),
            idle_per_target,
        }
    }

    /// Client for pools with `tls` (HTTP/1.1 or HTTP/2), if trust anchors are configured.
    #[must_use]
    pub fn client(&self, http2: bool) -> Option<Arc<HttpsClient>> {
        if http2 {
            self.client_h2.load_full()
        } else {
            self.client.load_full()
        }
    }

    /// Sets the trust anchors (PEM, from the snapshot or file); rebuilds the client if they changed.
    pub fn set_trust(&self, trust: &[String]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.trust == trust {
            return;
        }
        state.trust = trust.to_vec();
        self.rebuild(&state);
    }

    /// Sets the client certificate chain and key (PEM); rebuilds the client.
    ///
    /// # Errors
    ///
    /// Returns an error if certificate or key cannot be parsed or do not match.
    pub fn set_identity(&self, chain_pem: &str, key_pem: &str) -> Result<(), UpstreamError> {
        // Validate before replacing the working identity.
        build_config(&[], Some((chain_pem, key_pem)))?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.identity = Some((chain_pem.to_owned(), key_pem.to_owned()));
        self.rebuild(&state);
        Ok(())
    }

    fn rebuild(&self, state: &State) {
        if state.trust.is_empty() {
            self.client.store(None);
            self.client_h2.store(None);
            return;
        }
        let identity = state
            .identity
            .as_ref()
            .map(|(c, k)| (c.as_str(), k.as_str()));
        match build_config(&state.trust, identity) {
            Ok(config) => {
                let builder = HttpsConnectorBuilder::new()
                    .with_tls_config(config.clone())
                    .https_only();
                self.client.store(Some(Arc::new(
                    self.build(builder.enable_http1().build(), false),
                )));
                let builder = HttpsConnectorBuilder::new()
                    .with_tls_config(config)
                    .https_only();
                self.client_h2.store(Some(Arc::new(
                    self.build(builder.enable_http2().build(), true),
                )));
                tracing::info!(
                    client_certificate = identity.is_some(),
                    "upstream TLS client ready"
                );
            }
            Err(err) => tracing::error!(error = %err, "cannot build upstream TLS client"),
        }
    }

    fn build(&self, connector: HttpsConnector<HttpConnector>, http2: bool) -> HttpsClient {
        Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(self.idle_per_target)
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_timer(TokioTimer::new())
            .timer(TokioTimer::new())
            .http2_only(http2)
            .build(connector)
    }
}

fn build_config(
    trust: &[String],
    identity: Option<(&str, &str)>,
) -> Result<rustls::ClientConfig, UpstreamError> {
    let err = |e: &dyn std::fmt::Display| UpstreamError(e.to_string());
    let mut roots = rustls::RootCertStore::empty();
    for pem in trust {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.map_err(|e| err(&e))?).map_err(|e| err(&e))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| err(&e))?
        .with_root_certificates(roots);
    // ALPN (`http/1.1` or `h2`) is set by the connector builder, which rejects pre-set protocols.
    let config = match identity {
        Some((chain_pem, key_pem)) => {
            let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| err(&e))?;
            if chain.is_empty() {
                return Err(UpstreamError("client certificate chain is empty".into()));
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| err(&e))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| err(&e))?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(config)
}
