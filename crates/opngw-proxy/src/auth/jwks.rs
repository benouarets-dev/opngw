//! Cache of a directory's JSON Web Key Set, fetched over HTTPS (public CA roots).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;

use super::jwt::{Jwk, JwkSet};

/// Keys are refreshed after this time even if every `kid` is known.
const MAX_AGE: Duration = Duration::from_secs(600);
/// Minimum time between two fetches (protects the IdP against unknown-`kid` floods).
const MIN_REFETCH: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 1024 * 1024;

/// HTTPS client used for JWKS requests (cheap to clone).
pub type HttpsClientHandle = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;
type HttpsClient = HttpsClientHandle;

/// Shared HTTPS client for all key sets (public CA roots).
#[must_use]
pub fn https_client() -> HttpsClient {
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_only()
        .enable_http1()
        .enable_http2()
        .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

/// HTTPS client trusting the given roots (public roots plus an internal IdP's CA).
#[must_use]
pub fn https_client_with(roots: rustls::RootCertStore) -> HttpsClient {
    let Ok(builder) = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions() else {
        return https_client();
    };
    let tls = builder.with_root_certificates(roots).with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .enable_http2()
        .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

#[derive(Debug, Default)]
struct State {
    keys: Arc<JwkSet>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

/// Cached key set of one `jwks_uri`.
pub struct JwksCache {
    uri: String,
    client: HttpsClient,
    /// Keys come with the configuration and are never fetched.
    fixed: bool,
    state: Mutex<State>,
    fetch: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for JwksCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwksCache")
            .field("uri", &self.uri)
            .finish_non_exhaustive()
    }
}

impl JwksCache {
    /// Creates an empty cache; keys are fetched on first use.
    #[must_use]
    pub fn new(uri: String, client: HttpsClient) -> Self {
        Self {
            uri,
            client,
            fixed: false,
            state: Mutex::new(State::default()),
            fetch: tokio::sync::Mutex::new(()),
        }
    }

    /// Creates a cache with fixed keys (tests, static configuration).
    #[must_use]
    pub fn with_keys(uri: String, client: HttpsClient, keys: JwkSet) -> Self {
        let mut cache = Self::new(uri, client);
        cache.fixed = true;
        {
            let mut state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.keys = Arc::new(keys);
            state.fetched = Some(Instant::now() + Duration::from_hours(365 * 24));
        }
        cache
    }

    /// URI of the key set.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    fn lookup(&self, kid: Option<&str>) -> (Option<Jwk>, bool, bool) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = super::jwt::select_key(&state.keys, kid).cloned();
        let fresh = state
            .fetched
            .is_some_and(|t| t.elapsed() < MAX_AGE || t > Instant::now());
        let may_fetch = state.attempted.is_none_or(|t| t.elapsed() >= MIN_REFETCH);
        (key, fresh, may_fetch)
    }

    /// Returns the key for `kid`, refreshing the set if it is stale or the key is unknown.
    pub async fn key(&self, kid: Option<&str>) -> Option<Jwk> {
        let (key, fresh, may_fetch) = self.lookup(kid);
        if self.fixed || (key.is_some() && fresh) || !may_fetch {
            return key;
        }
        let _guard = self.fetch.lock().await;
        // Another request may have refreshed the set while this one waited.
        let (again, _, may_fetch) = self.lookup(kid);
        if again.is_some() && !may_fetch {
            return again;
        }
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .attempted = Some(Instant::now());
        match tokio::time::timeout(FETCH_TIMEOUT, self.fetch_keys()).await {
            Ok(Ok(keys)) => {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.keys = Arc::new(keys);
                state.fetched = Some(Instant::now());
            }
            Ok(Err(err)) => tracing::warn!(uri = %self.uri, error = %err, "cannot load JWKS"),
            Err(_) => tracing::warn!(uri = %self.uri, "JWKS request timed out"),
        }
        self.lookup(kid).0.or(key)
    }

    async fn fetch_keys(&self) -> Result<JwkSet, String> {
        let uri = self.uri.parse::<http::Uri>().map_err(|e| e.to_string())?;
        let response = self.client.get(uri).await.map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("status {}", response.status()));
        }
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }
}
