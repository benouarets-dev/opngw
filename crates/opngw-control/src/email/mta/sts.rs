//! MTA-STS (RFC 8461) for direct delivery (ADR-0123 §3): the `_mta-sts` TXT record, the policy
//! fetched over HTTPS, its cache, and which MX hosts a policy allows.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use time::OffsetDateTime;

use super::dns::Resolve;
use crate::clock;

/// Largest policy file (RFC 8461 §3.3: 64 KiB).
const MAX_POLICY: usize = 64 * 1024;
/// Longest a policy is cached (RFC 8461 §3.2: `max_age` up to 31557600).
const MAX_AGE: i64 = 31_557_600;
/// Time a policy fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// What a policy asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Deliver only to matching hosts over verified TLS.
    Enforce,
    /// Deliver as without a policy; report would-be failures.
    Testing,
    /// No policy.
    None,
}

/// A parsed policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// `mx` patterns, lower case: `mail.example.com` or `*.example.net`.
    pub mx: Vec<String>,
    /// Seconds the policy may be cached.
    pub max_age: i64,
}

impl Policy {
    /// Parses a policy file.
    ///
    /// # Errors
    ///
    /// Returns what is missing or wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut version = None;
        let mut mode = None;
        let mut mx = Vec::new();
        let mut max_age = None;
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "version" => version = Some(value.to_owned()),
                "mode" => {
                    mode = Some(match value {
                        "enforce" => Mode::Enforce,
                        "testing" => Mode::Testing,
                        "none" => Mode::None,
                        other => return Err(format!("unknown mode {other:?}")),
                    });
                }
                "mx" => mx.push(value.trim_end_matches('.').to_ascii_lowercase()),
                "max_age" => {
                    max_age = Some(
                        value
                            .parse::<i64>()
                            .map_err(|_| format!("max_age {value:?}"))?
                            .clamp(0, MAX_AGE),
                    );
                }
                _ => {}
            }
        }
        if version.as_deref() != Some("STSv1") {
            return Err("version is not STSv1".into());
        }
        let mode = mode.ok_or("no mode")?;
        if mode != Mode::None && mx.is_empty() {
            return Err("no mx".into());
        }
        Ok(Self {
            mode,
            mx,
            max_age: max_age.ok_or("no max_age")?,
        })
    }

    /// Whether `host` matches one of the policy's `mx` patterns (a `*.` covers one label).
    #[must_use]
    pub fn allows(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.mx
            .iter()
            .any(|pattern| match pattern.strip_prefix("*.") {
                Some(suffix) => host
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
                None => *pattern == host,
            })
    }
}

/// The `id` of a `_mta-sts` TXT record (`v=STSv1; id=…`), if it is one.
#[must_use]
pub fn record_id(txt: &str) -> Option<String> {
    let mut fields = txt.split(';').map(str::trim);
    if fields.next() != Some("v=STSv1") {
        return None;
    }
    fields
        .filter_map(|f| f.split_once('='))
        .find(|(k, _)| k.trim() == "id")
        .map(|(_, v)| v.trim().to_owned())
        .filter(|id| {
            !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// Fetches policy files.
#[async_trait]
pub trait Fetch: Send + Sync + std::fmt::Debug {
    /// The body of `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
    ///
    /// # Errors
    ///
    /// Returns why there is none (a failed fetch).
    async fn fetch(&self, domain: &str) -> Result<String, String>;
}

/// The HTTPS fetcher: the web PKI's roots plus the configured CA, no redirects, 10 s, 64 KiB.
pub struct Https(HyperClient<HttpsConnector<HttpConnector>, Empty<Bytes>>);

impl std::fmt::Debug for Https {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Https").finish_non_exhaustive()
    }
}

impl Https {
    /// A fetcher that also trusts the certificates in `extra_ca` (PEM).
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the certificates.
    pub fn new(extra_ca: Option<&[u8]>) -> Result<Self, String> {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(pem) = extra_ca {
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| format!("email.delivery.ca: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("email.delivery.ca: {e}"))?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self(
            HyperClient::builder(TokioExecutor::new()).build(connector),
        ))
    }
}

#[async_trait]
impl Fetch for Https {
    async fn fetch(&self, domain: &str) -> Result<String, String> {
        let request = Request::get(format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"))
            .header(
                hyper::header::USER_AGENT,
                format!("opngw/{}", opngw_core::VERSION),
            )
            .body(Empty::new())
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(FETCH_TIMEOUT, self.0.request(request))
            .await
            .map_err(|_| "no answer within 10 s".to_owned())?
            .map_err(|e| e.to_string())?;
        // Redirects are not followed (RFC 8461 §3.3).
        if response.status() != hyper::StatusCode::OK {
            return Err(format!("HTTP {}", response.status()));
        }
        let body = tokio::time::timeout(
            FETCH_TIMEOUT,
            Limited::new(response.into_body(), MAX_POLICY).collect(),
        )
        .await
        .map_err(|_| "the policy did not arrive within 10 s".to_owned())?
        .map_err(|e| e.to_string())?
        .to_bytes();
        String::from_utf8(body.to_vec()).map_err(|_| "the policy is not UTF-8".into())
    }
}

/// Fixed policy files per domain (tests).
#[derive(Debug, Default)]
pub struct StaticFetch(Mutex<HashMap<String, String>>);

impl StaticFetch {
    /// Sets the policy file of `domain`.
    pub fn set(&self, domain: &str, policy: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain.to_owned(), policy.to_owned());
    }
}

#[async_trait]
impl Fetch for StaticFetch {
    async fn fetch(&self, domain: &str) -> Result<String, String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned()
            .ok_or_else(|| "HTTP 404".into())
    }
}

#[derive(Debug, Clone)]
struct Cached {
    id: String,
    policy: Policy,
    until: OffsetDateTime,
}

/// Policies per domain, in memory (ADR-0123 §3).
#[derive(Debug)]
pub struct Cache {
    fetch: Arc<dyn Fetch>,
    policies: Mutex<HashMap<String, Cached>>,
}

impl Cache {
    #[must_use]
    pub fn new(fetch: Arc<dyn Fetch>) -> Self {
        Self {
            fetch,
            policies: Mutex::new(HashMap::new()),
        }
    }

    fn cached(&self, domain: &str) -> Option<Cached> {
        self.policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .filter(|c| c.until > clock::now())
            .cloned()
    }

    /// How many policies are cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether none is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The policy of `domain`, if it has one: the cached one while its TXT `id` is unchanged,
    /// otherwise a fresh fetch; a failed fetch keeps a still valid cached policy.
    pub async fn policy(&self, dns: &dyn Resolve, domain: &str) -> Option<Policy> {
        let cached = self.cached(domain);
        let id = match dns.txt(&format!("_mta-sts.{domain}")).await {
            Ok(records) => {
                let ids: Vec<String> = records.iter().filter_map(|t| record_id(t)).collect();
                // Exactly one record counts (RFC 8461 §3.1).
                match ids.as_slice() {
                    [one] => Some(one.clone()),
                    _ => None,
                }
            }
            Err(error) => {
                tracing::debug!(%domain, %error, "MTA-STS record not readable");
                None
            }
        };
        let Some(id) = id else {
            // Without a record a cached policy still applies until it expires (§5.1).
            return cached.map(|c| c.policy);
        };
        if let Some(cached) = &cached
            && cached.id == id
        {
            return Some(cached.policy.clone());
        }
        match self
            .fetch
            .fetch(domain)
            .await
            .and_then(|t| Policy::parse(&t))
        {
            Ok(policy) => {
                let until = clock::now() + time::Duration::seconds(policy.max_age);
                self.policies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        domain.to_owned(),
                        Cached {
                            id,
                            policy: policy.clone(),
                            until,
                        },
                    );
                Some(policy)
            }
            Err(error) => {
                tracing::warn!(%domain, %error, "MTA-STS policy not fetched");
                cached.map(|c| c.policy)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_parse_and_match() {
        let policy = Policy::parse(
            "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n",
        )
        .unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        assert!(policy.allows("mail.example.com"));
        assert!(policy.allows("MX1.example.net."));
        assert!(!policy.allows("a.b.example.net"), "one label only");
        assert!(!policy.allows("example.net"));
        assert!(Policy::parse("version: STSv1\nmode: enforce\nmax_age: 1\n").is_err());
        assert!(Policy::parse("mode: enforce\nmx: a\nmax_age: 1\n").is_err());
        assert_eq!(
            Policy::parse("version: STSv1\nmode: testing\nmx: a\nmax_age: 99999999999\n")
                .unwrap()
                .max_age,
            MAX_AGE
        );
        assert_eq!(
            record_id("v=STSv1; id=20261205T01;").as_deref(),
            Some("20261205T01")
        );
        assert_eq!(record_id("v=spf1 -all"), None);
    }
}
