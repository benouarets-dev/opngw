//! Tenant-isolated HTTP response cache for gateway (L2) and edge (L1) tiers (PLAN §9.1, M13).
//!
//! Every entry is keyed strictly by `(tenant, host, method, path_and_query, vary_values)` so one
//! tenant can never observe, overwrite, or purge another tenant's responses. Respects RFC 9111
//! cacheability rules (`Cache-Control`, `Set-Cookie`, `Vary`, `ETag`/`If-None-Match`), supports
//! `Cache-Tag` / `Surrogate-Key` invalidation, stale-while-error fallback, and bounded memory
//! budgets.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming};
use opngw_core::config::{CacheConfig, RouteConfig};
use opngw_core::regional::CachePurgeRequest;

use crate::proxy::{Body, BoxError, full};

/// Result of buffering an upstream body up to a cache size cap.
pub enum BoundedBody {
    /// The complete body fit within the configured limit.
    Complete(Bytes),
    /// The body exceeded the limit; stream this untouched body directly to the client.
    Overflow(Body),
}

impl std::fmt::Debug for BoundedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Complete(bytes) => f.debug_tuple("Complete").field(&bytes.len()).finish(),
            Self::Overflow(_) => f.write_str("Overflow(..)"),
        }
    }
}

struct PrefixedStream {
    prefix: VecDeque<Frame<Bytes>>,
    rest: Incoming,
}

impl HttpBody for PrefixedStream {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.rest)
            .poll_frame(cx)
            .map_err(BoxError::from)
    }
}

/// Buffers `body` up to `max_bytes`; on overflow streams the already-read prefix + remainder
/// transparently without dropping bytes.
///
/// # Errors
///
/// Returns an error if reading frames from upstream fails.
pub async fn buffer_up_to(mut body: Incoming, max_bytes: usize) -> Result<BoundedBody, BoxError> {
    let mut collected = BytesMut::new();
    let mut frames = VecDeque::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(BoxError::from)?;
        if let Some(data) = frame.data_ref() {
            if collected.len().saturating_add(data.len()) > max_bytes {
                frames.push_back(frame);
                return Ok(BoundedBody::Overflow(
                    PrefixedStream {
                        prefix: frames,
                        rest: body,
                    }
                    .boxed(),
                ));
            }
            collected.extend_from_slice(data);
        }
        frames.push_back(frame);
    }
    Ok(BoundedBody::Complete(collected.freeze()))
}

/// Diagnostic header indicating cache tier and status (`HIT`, `EDGE-HIT`, `MISS`, `STALE`, `BYPASS`).
pub static X_OPNGW_CACHE: HeaderName = HeaderName::from_static("x-opngw-cache");
static CACHE_TAG: HeaderName = HeaderName::from_static("cache-tag");
static SURROGATE_KEY: HeaderName = HeaderName::from_static("surrogate-key");

/// Total in-memory body budget per node (64 MiB).
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum cached entries per node.
const MAX_ENTRIES: usize = 16_384;
/// Maximum tags indexed per entry.
const MAX_TAGS_PER_ENTRY: usize = 16;

/// Strictly tenant-scoped cache key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Owning tenant id (empty string for static un-tenanted routes).
    pub tenant: String,
    /// Normalized host (lower case, without port).
    pub host: String,
    /// HTTP method (`GET` or `HEAD`).
    pub method: String,
    /// Request path + query string.
    pub path_and_query: String,
    /// Normalized values of configured `vary` headers.
    pub vary: Vec<(String, String)>,
}

/// One stored HTTP response.
#[derive(Debug, Clone)]
pub struct CachedEntry {
    /// HTTP status code.
    pub status: StatusCode,
    /// Filtered response headers (excluding hop-by-hop and `Set-Cookie`).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Response body bytes.
    pub body: Bytes,
    /// Optional `ETag` value for conditional `If-None-Match` checks.
    pub etag: Option<String>,
    /// Cache invalidation tags (`Cache-Tag` / `Surrogate-Key`).
    pub tags: Vec<String>,
    /// Unix timestamp (seconds) when stored.
    pub stored_at: u64,
    /// Freshness deadline (Unix seconds).
    pub fresh_until: u64,
    /// Stale-while-error deadline (Unix seconds).
    pub stale_until: u64,
    /// Last access timestamp for LRU eviction.
    last_used: u64,
}

impl CachedEntry {
    /// Seconds elapsed since this entry was stored.
    #[must_use]
    pub const fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.stored_at)
    }

    /// Renders this cached entry as an HTTP response, honoring `If-None-Match` when present.
    #[must_use]
    pub fn to_response(
        &self,
        if_none_match: Option<&str>,
        cache_status: &'static str,
        now: u64,
    ) -> Response<Body> {
        let not_modified = self
            .etag
            .as_deref()
            .is_some_and(|etag| if_none_match.is_some_and(|inm| etag_matches(inm, etag)));
        let (status, body) = if not_modified {
            (StatusCode::NOT_MODIFIED, full(Bytes::new()))
        } else {
            (self.status, full(self.body.clone()))
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        for (name, value) in &self.headers {
            if not_modified && *name == header::CONTENT_LENGTH {
                continue;
            }
            response.headers_mut().append(name.clone(), value.clone());
        }
        response
            .headers_mut()
            .insert(header::AGE, HeaderValue::from(self.age(now)));
        response.headers_mut().insert(
            X_OPNGW_CACHE.clone(),
            HeaderValue::from_static(cache_status),
        );
        response
    }
}

/// Lookup result from [`ResponseCache`].
#[derive(Debug, Clone)]
pub enum Lookup {
    /// Entry is fresh and ready to serve directly.
    Fresh(CachedEntry),
    /// Entry is expired but still eligible for `stale-while-error`.
    Stale(CachedEntry),
    /// Not found or expired beyond stale allowance.
    Miss,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<CacheKey, CachedEntry>,
    total_bytes: usize,
}

/// Bounded tenant-isolated in-memory response cache.
#[derive(Debug, Default)]
pub struct ResponseCache {
    inner: Mutex<Inner>,
}

impl ResponseCache {
    /// Looks up `key` at Unix time `now`.
    #[must_use]
    pub fn lookup(&self, key: &CacheKey, now: u64) -> Lookup {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = inner.entries.get_mut(key) else {
            return Lookup::Miss;
        };
        if now <= entry.fresh_until {
            entry.last_used = now;
            return Lookup::Fresh(entry.clone());
        }
        if now <= entry.stale_until {
            entry.last_used = now;
            return Lookup::Stale(entry.clone());
        }
        if let Some(removed) = inner.entries.remove(key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.body.len());
        }
        Lookup::Miss
    }

    /// Inserts or replaces a cacheable response for `key`.
    #[allow(clippy::too_many_arguments)]
    pub fn store(
        &self,
        key: CacheKey,
        status: StatusCode,
        headers: &HeaderMap,
        body: Bytes,
        ttl_seconds: u32,
        stale_seconds: u32,
        now: u64,
    ) {
        if body.len() > MAX_TOTAL_BYTES / 4 {
            return;
        }
        let filtered = filter_cacheable_headers(headers);
        let etag = headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let tags = extract_tags(headers);
        let fresh_until = now.saturating_add(u64::from(ttl_seconds));
        let stale_until = fresh_until.saturating_add(u64::from(stale_seconds));
        let entry = CachedEntry {
            status,
            headers: filtered,
            body,
            etag,
            tags,
            stored_at: now,
            fresh_until,
            stale_until,
            last_used: now,
        };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(old) = inner.entries.remove(&key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(old.body.len());
        }
        evict_for_capacity(&mut inner, entry.body.len(), now);
        inner.total_bytes = inner.total_bytes.saturating_add(entry.body.len());
        inner.entries.insert(key, entry);
    }

    /// Purges entries belonging strictly to `tenant` matching `request`.
    #[must_use]
    pub fn purge(&self, tenant: &str, request: &CachePurgeRequest) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let host_filter = request.host.as_deref().map(str::to_ascii_lowercase);
        let before = inner.entries.len();
        inner.entries.retain(|key, entry| {
            if key.tenant != tenant {
                return true;
            }
            if let Some(host) = &host_filter
                && key.host != *host
            {
                return true;
            }
            if request.all {
                return false;
            }
            let path_only = key
                .path_and_query
                .split_once('?')
                .map_or(key.path_and_query.as_str(), |(p, _)| p);
            let path_match = request.paths.iter().any(|pattern| {
                pattern.strip_suffix('*').map_or_else(
                    || path_only == pattern || key.path_and_query == *pattern,
                    |prefix| path_only.starts_with(prefix),
                )
            });
            let tag_match = request
                .tags
                .iter()
                .any(|tag| entry.tags.iter().any(|t| t == tag));
            !(path_match || tag_match)
        });
        inner.total_bytes = inner.entries.values().map(|e| e.body.len()).sum();
        u64::try_from(before.saturating_sub(inner.entries.len())).unwrap_or(u64::MAX)
    }

    /// Number of stored entries across all tenants (diagnostics/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Whether the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn evict_for_capacity(inner: &mut Inner, incoming: usize, now: u64) {
    if inner.entries.len() < MAX_ENTRIES && inner.total_bytes + incoming <= MAX_TOTAL_BYTES {
        return;
    }
    inner.entries.retain(|_, e| now <= e.stale_until);
    inner.total_bytes = inner.entries.values().map(|e| e.body.len()).sum();
    while inner.entries.len() >= MAX_ENTRIES || inner.total_bytes + incoming > MAX_TOTAL_BYTES {
        let Some(oldest) = inner
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if let Some(removed) = inner.entries.remove(&oldest) {
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.body.len());
        }
    }
}

/// Builds a strictly tenant-scoped cache key from the incoming request.
#[must_use]
pub fn build_key(
    tenant: Option<&str>,
    host: Option<&str>,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    config: &CacheConfig,
) -> CacheKey {
    let mut vary = Vec::with_capacity(config.vary.len());
    for name in &config.vary {
        let lower = name.to_ascii_lowercase();
        let val = headers
            .get(lower.as_str())
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_owned();
        vary.push((lower, val));
    }
    CacheKey {
        tenant: tenant.unwrap_or_default().to_owned(),
        host: host.unwrap_or_default().to_ascii_lowercase(),
        method: method.as_str().to_owned(),
        path_and_query: path_and_query.to_owned(),
        vary,
    }
}

/// Whether the incoming request is eligible for cache lookup/storage.
#[must_use]
pub fn is_request_cacheable(method: &Method, headers: &HeaderMap, is_public: bool) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    if !is_public
        || headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::COOKIE)
    {
        return false;
    }
    if let Some(cc) = headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
    {
        let lower = cc.to_ascii_lowercase();
        if lower.contains("no-store") || lower.contains("no-cache") {
            return false;
        }
    }
    true
}

/// Computes the effective cache TTL in seconds for an upstream response, or `None` if uncacheable.
#[must_use]
pub fn response_ttl(status: StatusCode, headers: &HeaderMap, config: &CacheConfig) -> Option<u32> {
    if !matches!(
        status,
        StatusCode::OK
            | StatusCode::NON_AUTHORITATIVE_INFORMATION
            | StatusCode::NO_CONTENT
            | StatusCode::MOVED_PERMANENTLY
            | StatusCode::PERMANENT_REDIRECT
            | StatusCode::NOT_FOUND
            | StatusCode::GONE
    ) {
        return None;
    }
    if headers.contains_key(header::SET_COOKIE) {
        return None;
    }
    if let Some(vary) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        for part in vary.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if matches!(token.as_str(), "*" | "authorization" | "cookie") {
                return None;
            }
        }
    }
    let mut s_maxage: Option<u32> = None;
    let mut max_age: Option<u32> = None;
    for value in headers.get_all(header::CACHE_CONTROL) {
        let Ok(text) = value.to_str() else { continue };
        for directive in text.split(',') {
            let trimmed = directive.trim().to_ascii_lowercase();
            if matches!(trimmed.as_str(), "no-store" | "private" | "no-cache") {
                return None;
            }
            if let Some(secs) = trimmed.strip_prefix("s-maxage=") {
                s_maxage = secs.trim().parse::<u32>().ok();
            } else if let Some(secs) = trimmed.strip_prefix("max-age=") {
                max_age = secs.trim().parse::<u32>().ok();
            }
        }
    }
    let ttl = s_maxage.or(max_age).unwrap_or(config.default_ttl_seconds);
    if ttl == 0 {
        return None;
    }
    Some(ttl.min(config.max_ttl_seconds))
}

fn filter_cacheable_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                *name,
                &header::SET_COOKIE
                    | &header::AGE
                    | &header::CONNECTION
                    | &header::TRANSFER_ENCODING
            ) && *name != X_OPNGW_CACHE
        })
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect()
}

fn extract_tags(headers: &HeaderMap) -> Vec<String> {
    let mut tags = Vec::new();
    for header_name in [&CACHE_TAG, &SURROGATE_KEY] {
        for value in headers.get_all(header_name) {
            let Ok(text) = value.to_str() else { continue };
            for part in text.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                let tag = part.trim();
                if !tag.is_empty()
                    && tags.len() < MAX_TAGS_PER_ENTRY
                    && !tags.iter().any(|t| t == tag)
                {
                    tags.push(tag.to_owned());
                }
            }
        }
    }
    tags
}

fn strip_weak(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed.strip_prefix("W/").unwrap_or(trimmed)
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = strip_weak(etag);
    if_none_match.split(',').any(|candidate| {
        let c = candidate.trim();
        c == "*" || strip_weak(c) == target
    })
}

/// Edge-tier (L1) cache policy table derived from the active `RoutingSnapshot` (M13).
#[derive(Debug, Default)]
pub struct EdgeCachePolicies {
    rules: Vec<EdgeCacheRule>,
}

#[derive(Debug)]
struct EdgeCacheRule {
    host: Option<String>,
    prefix: String,
    tenant: String,
    config: CacheConfig,
}

impl EdgeCachePolicies {
    /// Extracts tiered cache policies for public routes from `routes`.
    #[must_use]
    pub fn from_snapshot(routes: &[RouteConfig]) -> Self {
        let mut rules: Vec<EdgeCacheRule> = routes
            .iter()
            .filter_map(|r| {
                let cfg = r.cache.as_ref()?;
                if !cfg.enabled || !cfg.tiered || !r.access.public {
                    return None;
                }
                Some(EdgeCacheRule {
                    host: r.host.as_ref().map(|h| h.to_ascii_lowercase()),
                    prefix: r.prefix.clone(),
                    tenant: r.tenant.clone().unwrap_or_default(),
                    config: cfg.clone(),
                })
            })
            .collect();
        // Longest prefix first so more specific routes win.
        rules.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Self { rules }
    }

    /// Resolves `(tenant, CacheConfig)` for `(host, path)` on the edge tier.
    #[must_use]
    pub fn match_request(&self, host: Option<&str>, path: &str) -> Option<(&str, &CacheConfig)> {
        let host = host.map(str::to_ascii_lowercase);
        let mut best: Option<(usize, usize, &EdgeCacheRule)> = None;
        for rule in &self.rules {
            let host_rank = match (&rule.host, host.as_deref()) {
                (None, _) => Some(0),
                (Some(h), Some(req)) if h == req => Some(usize::MAX),
                (Some(h), Some(req)) => h.strip_prefix('*').and_then(|suffix| {
                    (req.len() > suffix.len() && req.ends_with(suffix)).then_some(suffix.len())
                }),
                _ => None,
            };
            let Some(host_rank) = host_rank else {
                continue;
            };
            let prefix_matches = rule.prefix == "/"
                || path == rule.prefix
                || path
                    .strip_prefix(&rule.prefix)
                    .is_some_and(|rest| rest.starts_with('/'));
            if !prefix_matches {
                continue;
            }
            let key = (host_rank, rule.prefix.len());
            if best.is_none_or(|(bh, bp, _)| key > (bh, bp)) {
                best = Some((host_rank, rule.prefix.len(), rule));
            }
        }
        best.map(|(_, _, r)| (r.tenant.as_str(), &r.config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> CacheConfig {
        CacheConfig {
            enabled: true,
            default_ttl_seconds: 60,
            max_ttl_seconds: 300,
            max_body_bytes: 1_048_576,
            stale_while_error_seconds: 120,
            tiered: true,
            vary: vec!["accept-encoding".into()],
        }
    }

    #[test]
    fn isolates_tenants_honors_vary_etag_stale_and_purge() {
        let cache = ResponseCache::default();
        let c = cfg();
        let mut req_h = HeaderMap::new();
        req_h.insert("accept-encoding", HeaderValue::from_static("gzip"));
        let k1 = build_key(
            Some("t1"),
            Some("api.example"),
            &Method::GET,
            "/items?p=1",
            &req_h,
            &c,
        );
        let k2 = build_key(
            Some("t2"),
            Some("api.example"),
            &Method::GET,
            "/items?p=1",
            &req_h,
            &c,
        );

        let mut resp_h = HeaderMap::new();
        resp_h.insert(header::ETAG, HeaderValue::from_static("\"v1\""));
        resp_h.insert(
            CACHE_TAG.clone(),
            HeaderValue::from_static("catalog, featured"),
        );
        cache.store(
            k1.clone(),
            StatusCode::OK,
            &resp_h,
            Bytes::from_static(b"t1-data"),
            30,
            60,
            1_000,
        );
        cache.store(
            k2.clone(),
            StatusCode::OK,
            &resp_h,
            Bytes::from_static(b"t2-data"),
            30,
            60,
            1_000,
        );

        // Tenant 1 only sees its own body; conditional ETag returns 304.
        let Lookup::Fresh(e1) = cache.lookup(&k1, 1_010) else {
            panic!("expected fresh hit");
        };
        assert_eq!(e1.body, Bytes::from_static(b"t1-data"));
        let r304 = e1.to_response(Some("W/\"v1\""), "HIT", 1_010);
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(r304.headers().get(&X_OPNGW_CACHE).unwrap(), "HIT");

        // After 30 s, entry transitions to Stale within stale_while_error window.
        assert!(matches!(cache.lookup(&k1, 1_050), Lookup::Stale(_)));

        // Purging by tag for tenant 1 never touches tenant 2.
        let purged = cache.purge(
            "t1",
            &CachePurgeRequest {
                tags: vec!["catalog".into()],
                ..Default::default()
            },
        );
        assert_eq!(purged, 1);
        assert!(matches!(cache.lookup(&k1, 1_010), Lookup::Miss));
        assert!(matches!(cache.lookup(&k2, 1_010), Lookup::Fresh(_)));
    }

    #[test]
    fn respects_cache_control_private_no_store_and_set_cookie() {
        let c = cfg();
        let mut h = HeaderMap::new();
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, s-maxage=900, max-age=10"),
        );
        assert_eq!(response_ttl(StatusCode::OK, &h, &c), Some(300));

        h.insert(header::SET_COOKIE, HeaderValue::from_static("sid=1"));
        assert_eq!(response_ttl(StatusCode::OK, &h, &c), None);

        let mut priv_h = HeaderMap::new();
        priv_h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60"),
        );
        assert_eq!(response_ttl(StatusCode::OK, &priv_h, &c), None);
    }
}
