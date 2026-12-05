//! URL transformations like Cloudflare Images (ADR-0131 §3): `/cdn-cgi/image/<options>/<source>`
//! on the hosts of applications with an `images` resource. The source is fetched through the same
//! host's route (paths) or from an allowed remote origin (`https://` URLs), transformed by
//! `opngw-images` on a bounded blocking pool and kept in the gateway's response cache. Errors
//! answer with `Cf-Resized: err=<code>` (or a redirect to the source with `onerror=redirect`).

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use opngw_core::snapshot::ImageHost;
use opngw_images::{Error as ImageError, Output, Request as ImageRequest, Transform};
use tokio::sync::Semaphore;

use crate::cache::{CacheKey, Lookup};
use crate::proxy::{Body, Gateway, InboundBody, full};

/// Path prefix of URL transformations.
pub const PREFIX: &str = "/cdn-cgi/image/";
/// Marks the gateway's own source fetches; such requests are never transformed again.
pub static FETCH_HEADER: HeaderName = HeaderName::from_static("x-opngw-image-fetch");
static CF_RESIZED: HeaderName = HeaderName::from_static("cf-resized");
/// Time to fetch a source.
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// Time for one transformation.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Redirects followed per source.
const MAX_REDIRECTS: usize = 5;
/// Freshness of a transformation whose source names none.
const DEFAULT_TTL: u32 = 3600;
/// Transformations waiting for a core at most.
const MAX_QUEUED: usize = 64;

struct Pool {
    cores: Semaphore,
    queue: Semaphore,
}

static POOL: LazyLock<Pool> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
    Pool {
        cores: Semaphore::new(cores),
        queue: Semaphore::new(cores + MAX_QUEUED),
    }
});

static REMOTE: LazyLock<crate::auth::introspect::PostClient> =
    LazyLock::new(|| crate::auth::introspect::client(crate::auth::introspect::roots(&[])));

/// The HTTP status of an error answer.
fn status_of(code: u16) -> StatusCode {
    match code {
        9401 | 9406 | 9419 | 9420 | 9421 | 9432 => StatusCode::BAD_REQUEST,
        9403 | 9408 => StatusCode::FORBIDDEN,
        9404 => StatusCode::NOT_FOUND,
        9402 | 9413 => StatusCode::PAYLOAD_TOO_LARGE,
        9412 | 9520 | 9523 => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        9504 | 9509 | 9519 => StatusCode::BAD_GATEWAY,
        9529 => StatusCode::GATEWAY_TIMEOUT,
        9422 => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn error_response(e: &ImageError) -> Response<Body> {
    let mut response = Response::new(full(format!("ERROR {}: {}\n", e.code, e.message)));
    *response.status_mut() = status_of(e.code);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&format!("err={}", e.code)) {
        headers.insert(CF_RESIZED.clone(), value);
    }
    if e.code == 9422 {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

/// Whether a request is a URL transformation this gateway answers.
pub(crate) fn wanted(
    gateway: &Gateway,
    path: &str,
    headers: &HeaderMap,
    host: Option<&str>,
) -> Option<Arc<ImageHost>> {
    if !path.starts_with(PREFIX) || headers.contains_key(&FETCH_HEADER) {
        return None;
    }
    gateway.routing().image_host(host?)
}

/// Where the source comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// A path of the same host (with its query).
    Local(String),
    /// An allowed remote `https://` URL.
    Remote(Uri),
}

fn host_allowed(origins: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    origins.iter().any(|o| match o.strip_prefix("*.") {
        Some(domain) => host.ends_with(&format!(".{domain}")),
        None => *o == host,
    })
}

/// Resolves a source (or a redirect target) against the request's host.
fn resolve(source: &str, own_host: &str, origins: &[String]) -> Result<Source, ImageError> {
    if source.contains(' ') || !source.is_ascii() {
        return Err(ImageError::new(
            9419,
            "the source URL has spaces or unescaped characters",
        ));
    }
    if source.starts_with("http://") {
        return Err(ImageError::new(9406, "the source must be an https URL"));
    }
    if source.starts_with("https://") {
        let uri: Uri = source
            .parse()
            .map_err(|_| ImageError::new(9419, "the source URL is malformed"))?;
        let host = uri.host().unwrap_or_default();
        if host.eq_ignore_ascii_case(own_host) {
            let path = uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            return Ok(Source::Local(path.to_owned()));
        }
        if !host_allowed(origins, host) {
            return Err(ImageError::new(
                9408,
                format!("{host} is not an allowed origin of the images resource"),
            ));
        }
        return Ok(Source::Remote(uri));
    }
    if source.contains("://") || source.starts_with("//") {
        return Err(ImageError::new(
            9406,
            "the source must be an https URL or a path",
        ));
    }
    let path = if source.starts_with('/') {
        source.to_owned()
    } else {
        format!("/{source}")
    };
    if path.starts_with(PREFIX) {
        return Err(ImageError::new(
            9403,
            "the source is itself a transformation (loop)",
        ));
    }
    Ok(Source::Local(path))
}

/// A fetched source.
struct Fetched {
    body: Bytes,
    content_type: Option<String>,
    cache_control: Option<String>,
}

fn origin_error(status: StatusCode) -> ImageError {
    match status.as_u16() {
        404 | 410 => ImageError::new(9404, "the source was not found"),
        400..=499 => ImageError::new(9408, format!("the origin answered {status}")),
        _ => ImageError::new(9509, format!("the origin answered {status}")),
    }
}

async fn fetch(
    gateway: &Gateway,
    mut source: Source,
    own_host: &str,
    origins: &[String],
    peer: SocketAddr,
) -> Result<Fetched, ImageError> {
    for _ in 0..=MAX_REDIRECTS {
        let response: Response<Body> = match &source {
            Source::Local(path) => {
                let request = Request::builder()
                    .method(Method::GET)
                    .uri(path.as_str())
                    .header(header::HOST, own_host)
                    .header(header::ACCEPT, "image/*")
                    .header(&FETCH_HEADER, "1")
                    .body(InboundBody::from_bytes(Bytes::new()))
                    .map_err(|_| ImageError::new(9419, "the source path is malformed"))?;
                // A task of its own: the gateway's request future contains this one.
                let this = gateway.this().ok_or_else(|| {
                    ImageError::new(9504, "the gateway cannot reach its own hosts")
                })?;
                tokio::spawn(async move { this.handle_body(request, peer).await })
                    .await
                    .map_err(|_| ImageError::new(9504, "the source fetch failed"))?
            }
            Source::Remote(uri) => {
                let request = Request::builder()
                    .method(Method::GET)
                    .uri(uri.clone())
                    .header(header::ACCEPT, "image/*")
                    .header(header::USER_AGENT, "opngw-images")
                    .body(Full::new(Bytes::new()))
                    .map_err(|_| ImageError::new(9419, "the source URL is malformed"))?;
                let response = tokio::time::timeout(FETCH_TIMEOUT, REMOTE.request(request))
                    .await
                    .map_err(|_| ImageError::new(9504, "the origin did not answer in time"))?
                    .map_err(|e| {
                        ImageError::new(9504, format!("the origin is unreachable: {e}"))
                    })?;
                response.map(|b| b.map_err(crate::proxy::BoxError::from).boxed())
            }
        };
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ImageError::new(9420, "the origin redirected without a location"))?;
            source = resolve(location, own_host, origins)
                .map_err(|e| ImageError::new(9420, format!("redirect: {}", e.message)))?;
            continue;
        }
        if !status.is_success() {
            return Err(origin_error(status));
        }
        let text = |name: header::HeaderName| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let content_type = text(header::CONTENT_TYPE);
        let cache_control = text(header::CACHE_CONTROL);
        if content_type
            .as_deref()
            .is_some_and(|t| t.starts_with("text/html"))
        {
            return Err(ImageError::new(
                9412,
                "the origin answered with a non-image (HTML)",
            ));
        }
        let body = tokio::time::timeout(
            FETCH_TIMEOUT,
            read_body(response.into_body(), opngw_images::MAX_INPUT),
        )
        .await
        .map_err(|_| ImageError::new(9504, "the origin did not send the image in time"))??;
        return Ok(Fetched {
            body,
            content_type,
            cache_control,
        });
    }
    Err(ImageError::new(
        9421,
        "the origin redirected too many times",
    ))
}

/// Reads a source of at most `limit` bytes. (Not `http_body_util::Limited`: its error conversion
/// is not general enough for the `Send` future the gateway needs.)
async fn read_body(mut body: Body, limit: usize) -> Result<Bytes, ImageError> {
    let too_large = || ImageError::new(9402, "the image is too large or the connection broke");
    let mut buffer = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| too_large())?;
        if let Ok(data) = frame.into_data() {
            if buffer.len() + data.len() > limit {
                return Err(too_large());
            }
            buffer.extend_from_slice(&data);
        }
    }
    Ok(buffer.freeze())
}

/// Freshness of a transformation from its source's `Cache-Control`; `None`: not cacheable.
fn ttl(cache_control: Option<&str>) -> Option<u32> {
    let Some(value) = cache_control else {
        return Some(DEFAULT_TTL);
    };
    let value = value.to_ascii_lowercase();
    if value.contains("no-store") || value.contains("private") || value.contains("no-cache") {
        return None;
    }
    let max_age = value.split(',').find_map(|d| {
        let d = d.trim();
        d.strip_prefix("s-maxage=")
            .or_else(|| d.strip_prefix("max-age="))
            .and_then(|v| v.parse::<u32>().ok())
    });
    match max_age {
        Some(0) => None,
        Some(seconds) => Some(seconds),
        None => Some(DEFAULT_TTL),
    }
}

/// The format a `format=auto` answer takes for this client (part of the cache key).
fn accepted(format: opngw_images::Format, accept: &str) -> &'static str {
    if format != opngw_images::Format::Auto {
        return "";
    }
    if accept.contains("image/avif") {
        "avif"
    } else if accept.contains("image/webp") {
        "webp"
    } else {
        "-"
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Splits `/cdn-cgi/image/<options>/<source>` (with the request's query on the source).
fn split(path_and_query: &str) -> Option<(&str, &str)> {
    path_and_query.strip_prefix(PREFIX)?.split_once('/')
}

/// Answers a URL transformation.
/// Boxed as a `Send` trait object: the source fetch runs the gateway's own request future, which
/// contains this one, so its type must not be opaque.
pub(crate) fn serve<'a>(
    gateway: &'a Gateway,
    method: &'a Method,
    headers: &'a HeaderMap,
    path_and_query: &'a str,
    host: &'a ImageHost,
    peer: SocketAddr,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Body>> + Send + 'a>> {
    Box::pin(async move {
        if *method != Method::GET && *method != Method::HEAD {
            let mut response = Response::new(full(Bytes::new()));
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
        let Some((options, source)) = split(path_and_query) else {
            return error_response(&ImageError::invalid(
                "expected /cdn-cgi/image/<options>/<source>",
            ));
        };
        let transform = match Transform::parse_url(options) {
            Ok(t) => t,
            Err(e) => return error_response(&e),
        };
        let redirect = transform.onerror_redirect;
        match transformed(
            gateway,
            method,
            headers,
            path_and_query,
            host,
            peer,
            transform,
            source,
        )
        .await
        {
            Ok(response) => response,
            Err(e) if redirect && e.code != 9403 => {
                let mut response = Response::new(full(Bytes::new()));
                *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
                let location = if source.starts_with("https://") || source.starts_with('/') {
                    source.to_owned()
                } else {
                    format!("/{source}")
                };
                if let Ok(value) = HeaderValue::from_str(&location) {
                    response.headers_mut().insert(header::LOCATION, value);
                }
                if let Ok(value) = HeaderValue::from_str(&format!("err={}", e.code)) {
                    response.headers_mut().insert(CF_RESIZED.clone(), value);
                }
                response
            }
            Err(e) => error_response(&e),
        }
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn transformed(
    gateway: &Gateway,
    method: &Method,
    headers: &HeaderMap,
    path_and_query: &str,
    host: &ImageHost,
    peer: SocketAddr,
    transform: Transform,
    source: &str,
) -> Result<Response<Body>, ImageError> {
    let output = Output::of(&transform);
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let width_hint = ["sec-ch-width", "width"]
        .iter()
        .find_map(|n| headers.get(*n)?.to_str().ok()?.parse::<u32>().ok());
    let key = CacheKey {
        tenant: host.tenant.clone(),
        host: host.host.clone(),
        method: "GET".into(),
        path_and_query: path_and_query.to_owned(),
        vary: vec![
            (
                "x-opngw-image-format".into(),
                accepted(output.format, &accept).into(),
            ),
            (
                "x-opngw-image-width".into(),
                width_hint.map_or_else(String::new, |w| w.to_string()),
            ),
        ],
    };
    let now = unix_now();
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    if let Lookup::Fresh(entry) = gateway.routing().cache().lookup(&key, now) {
        return Ok(head_only(
            method,
            entry.to_response(if_none_match, "HIT", now),
        ));
    }

    let resolved = resolve(source, &host.host, &host.origins)?;
    let fetched = fetch(gateway, resolved, &host.host, &host.origins, peer).await?;
    let source_type = fetched.content_type.clone();
    let input = fetched.body.clone();
    let started = std::time::Instant::now();
    let Ok(_queued) = POOL.queue.try_acquire() else {
        return Err(ImageError::new(
            9422,
            "too many transformations at once; retry",
        ));
    };
    let permit = POOL
        .cores
        .acquire()
        .await
        .map_err(|_| ImageError::new(9529, "the image pool is closed"))?;
    let task = tokio::task::spawn_blocking(move || {
        opngw_images::process(&ImageRequest {
            input: &input,
            transforms: vec![transform],
            draws: Vec::new(),
            output,
            accept: Some(&accept),
            width_hint,
        })
    });
    let processed = match tokio::time::timeout(TIMEOUT, task).await {
        Ok(Ok(result)) => result?,
        Ok(Err(_)) => return Err(ImageError::new(9523, "the transformation failed")),
        Err(_) => return Err(ImageError::new(9529, "the transformation timed out")),
    };
    drop(permit);
    let elapsed = started.elapsed().as_millis();

    let mut warnings: Vec<&str> = processed.warnings.clone();
    let (body, content_type) = if processed.body.len() > fetched.body.len()
        && source_type.as_deref() == Some(processed.content_type)
    {
        warnings.push("original is smaller");
        (fetched.body.clone(), processed.content_type.to_owned())
    } else {
        (
            Bytes::from(processed.body),
            processed.content_type.to_owned(),
        )
    };
    let ttl = ttl(fetched.cache_control.as_deref());
    if ttl.is_none() {
        warnings.push("cache-control is too restrictive");
    }
    let mut out = HeaderMap::new();
    let set = |out: &mut HeaderMap, name: HeaderName, value: &str| {
        if let Ok(v) = HeaderValue::from_str(value) {
            out.insert(name, v);
        }
    };
    set(&mut out, header::CONTENT_TYPE, &content_type);
    set(&mut out, header::CONTENT_LENGTH, &body.len().to_string());
    set(
        &mut out,
        header::CACHE_CONTROL,
        &ttl.map_or_else(|| "no-store".to_owned(), |s| format!("public, max-age={s}")),
    );
    set(&mut out, header::ETAG, &format!("\"{:016x}\"", fnv(&body)));
    set(
        &mut out,
        CF_RESIZED.clone(),
        &format!("internal=ok/- q={} n={elapsed}", processed.quality),
    );
    if processed.vary_accept {
        out.insert(header::VARY, HeaderValue::from_static("Accept"));
    }
    for warning in &warnings {
        if let Ok(v) = HeaderValue::from_str(&format!("cf-images 299 \"{warning}\"")) {
            out.append(header::WARNING, v);
        }
    }
    if let Some(seconds) = ttl {
        gateway
            .routing()
            .cache()
            .store(key, StatusCode::OK, &out, body.clone(), seconds, 0, now);
    }
    let etag = out
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    if if_none_match.is_some_and(|inm| inm.split(',').any(|t| t.trim() == etag || t.trim() == "*"))
    {
        let mut response = Response::new(full(Bytes::new()));
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        out.remove(header::CONTENT_LENGTH);
        *response.headers_mut() = out;
        return Ok(response);
    }
    let mut response = Response::new(full(body));
    *response.headers_mut() = out;
    Ok(head_only(method, response))
}

fn head_only(method: &Method, response: Response<Body>) -> Response<Body> {
    if *method == Method::HEAD {
        response.map(|_| full(Bytes::new()))
    } else {
        response
    }
}

/// FNV-1a, for entity tags of transformed images.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn sources() {
        let origins = vec!["cdn.example.net".to_owned(), "*.images.example".to_owned()];
        assert_eq!(
            resolve("img/a.jpg?v=1", "app.example.com", &origins).unwrap(),
            Source::Local("/img/a.jpg?v=1".into())
        );
        assert_eq!(
            resolve("https://app.example.com/a.png", "app.example.com", &origins).unwrap(),
            Source::Local("/a.png".into())
        );
        assert!(matches!(
            resolve(
                "https://x.images.example/a.png",
                "app.example.com",
                &origins
            )
            .unwrap(),
            Source::Remote(_)
        ));
        assert_eq!(
            resolve("https://evil.example/a.png", "h", &origins)
                .unwrap_err()
                .code,
            9408
        );
        assert_eq!(
            resolve("http://cdn.example.net/a.png", "h", &origins)
                .unwrap_err()
                .code,
            9406
        );
        assert_eq!(
            resolve("/cdn-cgi/image/w=1/a.png", "h", &origins)
                .unwrap_err()
                .code,
            9403
        );
        assert_eq!(resolve("a b.png", "h", &origins).unwrap_err().code, 9419);
        assert_eq!(
            split("/cdn-cgi/image/w=10,f=auto/img/a.jpg?x=1"),
            Some(("w=10,f=auto", "img/a.jpg?x=1"))
        );
    }

    #[test]
    fn freshness_and_status() {
        assert_eq!(ttl(None), Some(DEFAULT_TTL));
        assert_eq!(ttl(Some("public, max-age=60")), Some(60));
        assert_eq!(ttl(Some("private, max-age=60")), None);
        assert_eq!(ttl(Some("no-store")), None);
        assert_eq!(status_of(9404), StatusCode::NOT_FOUND);
        assert_eq!(status_of(9401), StatusCode::BAD_REQUEST);
        assert_eq!(
            accepted(opngw_images::Format::Auto, "image/avif,image/webp"),
            "avif"
        );
        assert_eq!(accepted(opngw_images::Format::Jpeg, "image/avif"), "");
    }
}
