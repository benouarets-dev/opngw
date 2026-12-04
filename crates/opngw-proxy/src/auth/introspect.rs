//! OAuth 2.0 token introspection (RFC 7662) for opaque access tokens.
//!
//! The client secret never travels in the snapshot: nodes fetch it by `secret_id` over the
//! authenticated sync API and keep it in [`Secrets`]. Answers are cached per token hash – active
//! tokens until `exp` (at most 60 s), inactive ones for 10 s – so the endpoint sees one request per
//! token and minute, not one per API call.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use opngw_core::auth::IntrospectionConfig;
use ring::digest::{SHA256, digest};
use rustls_pki_types::CertificateDer;
use serde::Deserialize;

/// HTTPS client that can POST (introspection).
pub type PostClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 64 * 1024;
const MAX_CACHE: usize = 10_000;
const ACTIVE_TTL: u64 = 60;
const INACTIVE_TTL: u64 = 10;
const LEEWAY: u64 = 60;

/// Root store with the public CA roots plus `extra` (e.g. the CA of an internal IdP).
#[must_use]
pub fn roots(extra: &[CertificateDer<'static>]) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for cert in extra {
        if let Err(err) = roots.add(cert.clone()) {
            tracing::warn!(error = %err, "ignoring an invalid identity provider CA certificate");
        }
    }
    roots
}

/// HTTPS-only client for introspection endpoints.
#[must_use]
pub fn client(roots: rustls::RootCertStore) -> PostClient {
    let connector = match rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    {
        Ok(builder) => HttpsConnectorBuilder::new()
            .with_tls_config(builder.with_root_certificates(roots).with_no_client_auth()),
        // Not reachable with the ring provider; fall back to the public roots.
        Err(_) => HttpsConnectorBuilder::new().with_webpki_roots(),
    }
    .https_only()
    .enable_http1()
    .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

/// Client for the token endpoints of user directories (ADR-0112): https, or http to the own
/// device for directories on `localhost` (callers check the address with
/// [`opngw_core::auth::endpoint_ok`]).
#[must_use]
pub fn sign_in_client(roots: rustls::RootCertStore) -> PostClient {
    let connector = match rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    {
        Ok(builder) => HttpsConnectorBuilder::new()
            .with_tls_config(builder.with_root_certificates(roots).with_no_client_auth()),
        Err(_) => HttpsConnectorBuilder::new().with_webpki_roots(),
    }
    .https_or_http()
    .enable_http1()
    .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

/// Client secrets of introspection endpoints, by `secret_id` (filled by the sync client).
#[derive(Debug, Default)]
pub struct Secrets(ArcSwap<HashMap<String, String>>);

impl Secrets {
    /// Secret for an id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<String> {
        self.0.load().get(id).cloned()
    }

    /// Whether a secret is known.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        self.0.load().contains_key(id)
    }

    /// Adds a secret.
    pub fn insert(&self, id: &str, secret: &str) {
        self.0.rcu(|current| {
            let mut next = HashMap::clone(current);
            next.insert(id.to_owned(), secret.to_owned());
            next
        });
    }

    /// Keeps only the given ids.
    pub fn retain(&self, ids: &[&str]) {
        self.0.rcu(|current| {
            let mut next = HashMap::clone(current);
            next.retain(|id, _| ids.contains(&id.as_str()));
            next
        });
    }
}

/// What an active token grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// `sub`.
    pub subject: Option<String>,
    /// `client_id`.
    pub client_id: Option<String>,
    /// Scopes from `scope`.
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Answer {
    active: bool,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    exp: Option<u64>,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    aud: Option<Audience>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains_any(&self, accepted: &[String]) -> bool {
        match self {
            Self::One(a) => accepted.contains(a),
            Self::Many(list) => list.iter().any(|a| accepted.contains(a)),
        }
    }
}

/// Checks an introspection answer like a JWT: active, time window, issuer, audience.
fn validate(
    answer: Answer,
    issuer: &str,
    audiences: &[String],
    now: u64,
) -> Result<(Claims, u64), &'static str> {
    if !answer.active {
        return Err("inactive_token");
    }
    if answer.exp.is_some_and(|exp| now >= exp + LEEWAY) {
        return Err("expired_token");
    }
    if answer.nbf.is_some_and(|nbf| now + LEEWAY < nbf) {
        return Err("token_not_yet_valid");
    }
    if answer.iss.as_deref().is_some_and(|iss| iss != issuer) {
        return Err("wrong_issuer");
    }
    // Required like for JWTs: otherwise tokens for other APIs of the same IdP would be accepted.
    if !answer
        .aud
        .as_ref()
        .is_some_and(|aud| aud.contains_any(audiences))
    {
        return Err("wrong_audience");
    }
    let until = answer
        .exp
        .map_or(now + ACTIVE_TTL, |exp| exp.min(now + ACTIVE_TTL));
    Ok((
        Claims {
            subject: answer.sub,
            client_id: answer.client_id,
            scopes: answer.scope.map_or_else(Vec::new, |s| {
                s.split_whitespace().map(str::to_owned).collect()
            }),
        },
        until,
    ))
}

#[derive(Debug, Clone)]
struct Entry {
    until: u64,
    result: Result<Claims, &'static str>,
}

/// Introspection of one directory, with its answer cache.
#[derive(Debug)]
pub struct Introspector {
    config: IntrospectionConfig,
    client: PostClient,
    secrets: Arc<Secrets>,
    cache: Mutex<HashMap<[u8; 32], Entry>>,
}

impl Introspector {
    /// Introspector for an endpoint.
    #[must_use]
    pub fn new(config: IntrospectionConfig, client: PostClient, secrets: Arc<Secrets>) -> Self {
        Self {
            config,
            client,
            secrets,
            cache: Mutex::default(),
        }
    }

    /// Configuration (to reuse the introspector, and its cache, across versions).
    #[must_use]
    pub const fn config(&self) -> &IntrospectionConfig {
        &self.config
    }

    /// Asks the endpoint (or the cache) whether `token` is active for this directory.
    ///
    /// # Errors
    ///
    /// Returns the reason for logs and metrics if the token is not accepted.
    pub async fn introspect(
        &self,
        token: &str,
        issuer: &str,
        audiences: &[String],
        now: u64,
    ) -> Result<Claims, &'static str> {
        let mut key = [0u8; 32];
        key.copy_from_slice(digest(&SHA256, token.as_bytes()).as_ref());
        if let Some(entry) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .filter(|e| now < e.until)
        {
            return entry.result.clone();
        }
        let answer = match self.ask(token).await {
            Ok(answer) => answer,
            Err(err) => {
                // Not cached: the next request tries again.
                tracing::warn!(endpoint = %self.config.endpoint, error = %err, "token introspection failed");
                return Err("introspection_unavailable");
            }
        };
        let (result, until) = match validate(answer, issuer, audiences, now) {
            Ok((claims, until)) => (Ok(claims), until),
            Err(reason) => (Err(reason), now + INACTIVE_TTL),
        };
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= MAX_CACHE {
            cache.retain(|_, e| now < e.until);
            if cache.len() >= MAX_CACHE {
                cache.clear();
            }
        }
        cache.insert(
            key,
            Entry {
                until,
                result: result.clone(),
            },
        );
        result
    }

    async fn ask(&self, token: &str) -> Result<Answer, String> {
        let secret = self
            .secrets
            .get(&self.config.secret_id)
            .ok_or("client secret not received from the control plane yet")?;
        // RFC 6749 §2.3.1: id and secret are form-encoded before Basic encoding.
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let basic = STANDARD.encode(format!(
            "{}:{}",
            encode(&self.config.client_id),
            encode(&secret)
        ));
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .append_pair("token_type_hint", "access_token")
            .finish();
        let request = Request::post(&self.config.endpoint)
            .header(header::AUTHORIZATION, format!("Basic {basic}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(Full::from(body))
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| "timeout".to_owned())?
            .map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(json: &str) -> Answer {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn validates_like_a_jwt() {
        let aud = ["api://orders".to_owned()];
        let ok = answer(
            r#"{"active":true,"scope":"orders:read orders:write","client_id":"c1","sub":"u1","exp":1000,"iss":"https://idp","aud":["x","api://orders"]}"#,
        );
        let (claims, until) = validate(ok, "https://idp", &aud, 900).unwrap();
        assert_eq!(claims.scopes, ["orders:read", "orders:write"]);
        assert_eq!(claims.subject.as_deref(), Some("u1"));
        assert_eq!(until, 960, "cached at most 60 s");
        for (json, reason) in [
            (r#"{"active":false}"#, "inactive_token"),
            (
                r#"{"active":true,"exp":800,"aud":"api://orders"}"#,
                "expired_token",
            ),
            (
                r#"{"active":true,"iss":"https://evil","aud":"api://orders"}"#,
                "wrong_issuer",
            ),
            (r#"{"active":true,"aud":"api://other"}"#, "wrong_audience"),
            (r#"{"active":true}"#, "wrong_audience"),
        ] {
            assert_eq!(
                validate(answer(json), "https://idp", &aud, 900).unwrap_err(),
                reason,
                "{json}"
            );
        }
    }

    #[test]
    fn secrets_are_replaced_and_pruned() {
        let secrets = Secrets::default();
        secrets.insert("a", "1");
        secrets.insert("b", "2");
        secrets.retain(&["b"]);
        assert_eq!(secrets.get("a"), None);
        assert_eq!(secrets.get("b").as_deref(), Some("2"));
    }
}
