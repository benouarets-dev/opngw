//! TLS to targets (PLAN §7.2): TLS 1.3 only, target certificates must chain to the configured trust
//! anchors (the opngw root), and the gateway presents its client certificate (mTLS).
//!
//! The client is rebuilt only when trust anchors or the client certificate change, so connection
//! pools survive ordinary configuration updates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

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
    /// The TLS configuration of both clients, for clients that check a fixed name.
    config: ArcSwapOption<rustls::ClientConfig>,
    /// Clients that check a fixed name in place of the target address (a hosted component's,
    /// ADR-0162 §3), by name and HTTP/2; emptied when the configuration changes.
    named: Mutex<HashMap<(String, bool), Arc<HttpsClient>>>,
    idle_per_target: usize,
}

/// Most clients with a fixed name kept at once (one per component with `mtls` and protocol).
const MAX_NAMED: usize = 4096;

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
            config: ArcSwapOption::empty(),
            named: Mutex::new(HashMap::new()),
            idle_per_target,
        }
    }

    /// The TLS configuration for targets (trust anchors and client certificate), if trust
    /// anchors are configured; for connections other than HTTP requests.
    #[must_use]
    pub fn tls_config(&self) -> Option<Arc<rustls::ClientConfig>> {
        self.config.load_full()
    }

    /// Client for pools with `tls` whose targets' certificates must carry `name` (and get it as
    /// SNI) instead of the target address, if trust anchors are configured.
    #[must_use]
    pub fn client_named(&self, http2: bool, name: &str) -> Option<Arc<HttpsClient>> {
        let config = self.config.load_full()?;
        let server_name = ServerName::try_from(name.to_owned()).ok()?;
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = named.get(&(name.to_owned(), http2)) {
            return Some(Arc::clone(client));
        }
        if named.len() >= MAX_NAMED {
            named.clear();
        }
        let builder = HttpsConnectorBuilder::new()
            .with_tls_config((*config).clone())
            .https_only()
            .with_server_name_resolver(FixedServerNameResolver::new(server_name));
        let connector = if http2 {
            builder.enable_http2().build()
        } else {
            builder.enable_http1().build()
        };
        let client = Arc::new(self.build(connector, http2));
        named.insert((name.to_owned(), http2), Arc::clone(&client));
        Some(client)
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
        self.named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        if state.trust.is_empty() {
            self.client.store(None);
            self.client_h2.store(None);
            self.config.store(None);
            return;
        }
        let identity = state
            .identity
            .as_ref()
            .map(|(c, k)| (c.as_str(), k.as_str()));
        match build_config(&state.trust, identity) {
            Ok(config) => {
                self.config.store(Some(Arc::new(config.clone())));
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;

    /// A CA, a target certificate for `names`, and a client certificate, as PEM.
    struct Pki {
        root: String,
        target: (String, String),
        client: (String, String),
    }

    fn issue(names: &[&str]) -> Pki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).unwrap();
        let leaf = |names: Vec<String>| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(names)
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            (cert.pem(), key.serialize_pem())
        };
        Pki {
            root: ca.pem(),
            target: leaf(names.iter().map(|n| (*n).to_owned()).collect()),
            client: leaf(vec!["gateway".to_owned()]),
        }
    }

    /// A TLS 1.3 target on loopback that answers `ok` to clients with a certificate of the CA.
    async fn target(pki: &Pki) -> std::net::SocketAddr {
        let chain = CertificateDer::pem_slice_iter(pki.target.0.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(pki.target.1.as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pki.root.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(|_| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(Bytes::from_static(b"ok")),
                        ))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        address
    }

    async fn get(client: &HttpsClient, address: std::net::SocketAddr) -> Result<String, String> {
        let request = hyper::Request::get(format!("https://{address}/"))
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let response = client
            .request(request)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// A hosted component's certificate names the component, not the published address it is
    /// reached by (ADR-0162 §3): the named client checks the name, the plain one the address.
    #[tokio::test]
    async fn a_named_client_checks_the_component_name_instead_of_the_address() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let pki = issue(&["api", "api.production.shop.internal"]);
        let address = target(&pki).await;
        let upstream = Upstream::new(4);
        assert!(
            upstream.client_named(false, "api").is_none(),
            "no trust yet"
        );
        upstream.set_trust(std::slice::from_ref(&pki.root));
        upstream.set_identity(&pki.client.0, &pki.client.1).unwrap();

        let named = upstream.client_named(false, "api").unwrap();
        assert_eq!(get(&named, address).await.unwrap(), "ok");
        // The same client is reused for the name.
        assert!(Arc::ptr_eq(
            &named,
            &upstream.client_named(false, "api").unwrap()
        ));
        // The address is not in the certificate, and neither is another component's name.
        let plain = upstream.client(false).unwrap();
        assert!(get(&plain, address).await.is_err());
        let other = upstream.client_named(false, "web").unwrap();
        assert!(get(&other, address).await.is_err());
        // A new client certificate (renewal) replaces the cached clients.
        let renewed = issue(&["unused"]);
        upstream
            .set_identity(&renewed.client.0, &renewed.client.1)
            .unwrap();
        let after = upstream.client_named(false, "api").unwrap();
        assert!(!Arc::ptr_eq(&named, &after));
        // The target does not trust the other CA's client certificate.
        assert!(get(&after, address).await.is_err());
    }
}
