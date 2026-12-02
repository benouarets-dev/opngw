# ADR-0031: WebSockets and gRPC

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §5.2 and §9 (traffic management), M7

## Context

The gateway forwarded HTTP/1.1 only and removed the `Upgrade` header, so WebSocket handshakes
reached the target as plain requests. Targets were always reached over HTTP/1.1, and `TE` was
dropped as a hop-by-hop header. That rules out gRPC: it needs HTTP/2 to the target, trailers for
the call status and `TE: trailers`. Gateway rejections were JSON, which gRPC clients only report as
a generic failure.

## Decision

- **WebSockets per route.**
  - `websockets = true` on a route forwards HTTP/1.1 WebSocket handshakes (`GET`, `Connection:
    upgrade`, `Upgrade: websocket`). Without it the `Upgrade` header is removed as before.
  - The handshake goes through the whole pipeline like any request: rate limits, firewall rules,
    authentication, retries on another target and the circuit breaker.
  - When the target answers `101`, the gateway joins the client and target connections and
    copies bytes in both directions until one side closes. Frames are not parsed. Route timeouts
    apply to the handshake only. There is no idle timeout; WebSocket applications send their own
    pings.
  - A `101` the gateway did not ask for becomes `502`.
  - **Origins.** Browsers send a WebSocket handshake from any page without a preflight. With CORS
    on the route, only the allowed origins can connect; others get `403` (protection against
    cross-site WebSocket hijacking). Without CORS the target decides.
  - The open WebSocket keeps the client connection's slots (`max_connections`,
    `max_connections_per_ip`), although the HTTP connection that carried the handshake has
    ended.
  - Metric: `opngw_websocket_connections{route}`.
  - HTTP/2 WebSockets (RFC 8441, extended CONNECT) are not offered. Browsers then open an
    HTTP/1.1 connection for the WebSocket.
- **HTTP/2 to targets.**
  - Pools have `protocol = "http1"` (default) or `"http2"`. HTTP/2 is h2c without `tls` and h2 by
    ALPN with it. Health checks use the pool's protocol.
  - WebSocket handshakes use HTTP/1.1 even with HTTP/2 pools.
- **gRPC.**
  - gRPC is not a separate route type. Requests with `content-type: application/grpc` (or
    `application/grpc+…`) are forwarded like other requests. Trailers pass through as body frames.
  - `TE: trailers` is kept, the only `TE` value HTTP/2 allows (RFC 9113 §8.2.2). Other `TE` values
    are still removed.
  - Gateway rejections of gRPC calls are trailers-only responses: HTTP `200` with `grpc-status`
    and `grpc-message`. Mapping:

    | Gateway status | gRPC status |
    |---|---|
    | 400 | `INVALID_ARGUMENT` (3) |
    | 401 | `UNAUTHENTICATED` (16) |
    | 403 (also `challenge` rules) | `PERMISSION_DENIED` (7) |
    | 404, 405, 410 | `UNIMPLEMENTED` (12) |
    | 413, 429 | `RESOURCE_EXHAUSTED` (8) |
    | 502, 503 | `UNAVAILABLE` (14) |
    | 504 | `DEADLINE_EXCEEDED` (4) |
    | others | `UNKNOWN` (2) |

  - gRPC clients cannot solve a challenge, so a `challenge` rule acts as a block for them.
  - `max_body_bytes` limits the whole request stream, also for streaming calls.
  - gRPC-Web is not translated. It is forwarded as an ordinary HTTP request.
- **Edge nodes.**
  - Edges pass WebSocket handshakes on to the gateway, which decides by the route, and tunnel
    them after `101`.
  - gRPC calls go from the edge to the gateway over HTTP/2, because HTTP/1.1 drops trailers
    when the length is known. Everything else stays on HTTP/1.1, which keeps the client's `Host`.
  - The gateway's edge listener takes the host from `Host`, not from the HTTP/2 `:authority`
    (which names the gateway). Only authenticated edges reach this listener.
- **Console.** The pool dialog has a protocol select, and the route dialog has a "WebSockets"
  switch. The tables show the protocol and a WebSocket badge.

## Consequences

- WebSocket and gRPC services can sit behind opngw with the same authentication, limits and
  firewall rules as HTTP APIs.
- A gateway restart or configuration drain does not wait for open WebSockets. Clients reconnect.
- Rate limits count WebSocket handshakes and gRPC calls, not WebSocket messages or messages on a
  gRPC stream.
- Health checks of gRPC pools are HTTP requests to `health_check.path` over HTTP/2. The gRPC
  health protocol (`grpc.health.v1`) is not implemented yet.
