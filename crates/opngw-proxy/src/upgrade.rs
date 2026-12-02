//! WebSocket connections and gRPC (ADR-0031): the WebSocket handshake is forwarded like a request,
//! and once the target switched protocols the two connections are joined; gRPC requests get gRPC
//! errors.

use std::sync::Arc;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;

/// Slots of the client connection (connection limits); a WebSocket keeps them while it is open,
/// although the HTTP connection that carried the handshake has ended.
#[derive(Clone)]
pub struct ConnectionGuard {
    _slots: Arc<dyn std::any::Any + Send + Sync>,
}

impl ConnectionGuard {
    /// Holds `slots` until the connection and every WebSocket it opened are closed.
    pub fn new(slots: impl std::any::Any + Send + Sync) -> Self {
        Self {
            _slots: Arc::new(slots),
        }
    }
}

impl std::fmt::Debug for ConnectionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionGuard").finish_non_exhaustive()
    }
}

/// Whether `token` is one of the comma-separated values of `name` (case-insensitive).
fn has_token(headers: &HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case(token))
}

/// An HTTP/1.1 WebSocket handshake (RFC 6455 §4.1). WebSocket over HTTP/2 (RFC 8441) is not
/// offered, so browsers open an HTTP/1.1 connection for it.
pub fn is_websocket<B>(request: &Request<B>) -> bool {
    request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && has_token(request.headers(), &header::CONNECTION, "upgrade")
        && has_token(request.headers(), &header::UPGRADE, "websocket")
}

/// Restores the handshake headers that the hop-by-hop cleanup removed.
pub fn restore_upgrade_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

#[must_use]
/// Whether the client accepts trailers (`TE: trailers`, required by gRPC).
pub fn accepts_trailers(headers: &HeaderMap) -> bool {
    has_token(headers, &header::TE, "trailers")
}

/// The client side of a WebSocket handshake that is being forwarded.
#[derive(Default)]
pub struct Pending {
    client: Option<OnUpgrade>,
    guard: Option<ConnectionGuard>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("websocket", &self.client.is_some())
            .finish_non_exhaustive()
    }
}

impl Pending {
    /// Takes the client upgrade and connection guard from a forwarded handshake (and restores its
    /// upgrade headers); for other requests nothing is upgraded.
    pub fn take(parts: &mut http::request::Parts, websocket: bool) -> Self {
        let guard = parts.extensions.remove::<ConnectionGuard>();
        if !websocket {
            return Self::default();
        }
        restore_upgrade_headers(&mut parts.headers);
        Self {
            client: parts.extensions.remove::<OnUpgrade>(),
            guard,
        }
    }

    /// Starts the tunnel if the target switched protocols; whether it did, or `None` if it
    /// switched without a forwarded handshake.
    pub fn finish<B>(
        self,
        response: &mut Response<B>,
        opened: impl FnOnce() + Send + 'static,
        closed: impl FnOnce() + Send + 'static,
    ) -> Option<bool> {
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Some(false);
        }
        tunnel(self.client?, response, self.guard, opened, closed);
        Some(true)
    }
}

/// Joins the client and target connections once both upgrades completed; `closed` runs when the
/// WebSocket ends. Returns at once.
fn tunnel<B>(
    client: OnUpgrade,
    target: &mut Response<B>,
    guard: Option<ConnectionGuard>,
    opened: impl FnOnce() + Send + 'static,
    closed: impl FnOnce() + Send + 'static,
) {
    let target = hyper::upgrade::on(target);
    tokio::spawn(async move {
        let _guard = guard;
        let (client, target) = match tokio::join!(client, target) {
            (Ok(client), Ok(target)) => (client, target),
            (client, target) => {
                tracing::debug!(
                    client = client.is_ok(),
                    target = target.is_ok(),
                    "websocket upgrade failed"
                );
                return;
            }
        };
        opened();
        let (mut client, mut target) = (TokioIo::new(client), TokioIo::new(target));
        if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut target).await {
            tracing::debug!(error = %err, "websocket closed with error");
        }
        closed();
    });
}

/// Whether the request is a gRPC call (`application/grpc`, `application/grpc+proto`, …).
pub fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v == "application/grpc" || v.starts_with("application/grpc+")
        })
}

/// gRPC status code for a gateway rejection with this HTTP status.
#[must_use]
pub const fn grpc_status(status: StatusCode) -> u16 {
    match status.as_u16() {
        400 => 3,              // INVALID_ARGUMENT
        401 => 16,             // UNAUTHENTICATED
        403 => 7,              // PERMISSION_DENIED
        404 | 405 | 410 => 12, // UNIMPLEMENTED
        413 | 429 => 8,        // RESOURCE_EXHAUSTED
        502 | 503 => 14,       // UNAVAILABLE
        504 => 4,              // DEADLINE_EXCEEDED
        _ => 2,                // UNKNOWN
    }
}

/// A trailers-only gRPC response (status `200`, `grpc-status` and `grpc-message` as headers),
/// which gRPC clients read as the call's status.
pub fn grpc_error(status: StatusCode, message: &str) -> Response<crate::proxy::Body> {
    let mut response = Response::new(crate::proxy::full(Bytes::new()));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    headers.insert("grpc-status", HeaderValue::from(grpc_status(status)));
    if let Ok(message) = HeaderValue::from_str(message) {
        headers.insert("grpc-message", message);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_handshakes() {
        let handshake = |connection: &str, upgrade: &str| {
            Request::get("/ws")
                .header(header::CONNECTION, connection)
                .header(header::UPGRADE, upgrade)
                .body(())
                .unwrap()
        };
        assert!(is_websocket(&handshake("Upgrade", "websocket")));
        assert!(is_websocket(&handshake("keep-alive, upgrade", "WebSocket")));
        assert!(!is_websocket(&handshake("keep-alive", "websocket")));
        assert!(!is_websocket(&handshake("upgrade", "h2c")));
        let mut post = handshake("upgrade", "websocket");
        *post.method_mut() = Method::POST;
        assert!(!is_websocket(&post));
    }

    #[test]
    fn grpc_requests_and_errors() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc+proto"),
        );
        assert!(is_grpc(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc-web"),
        );
        assert!(!is_grpc(&headers));
        let response = grpc_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["grpc-status"], "8");
        assert_eq!(response.headers()["grpc-message"], "rate_limited");
        assert_eq!(grpc_status(StatusCode::UNAUTHORIZED), 16);
    }
}
