//! HTTP/3 (QUIC) public listener shared by `opngw-gateway` and `opngw-edge` (M13).
//!
//! Uses `quinn` + `h3` + `h3-quinn` over the exact same `rustls::ServerConfig` (SNI certificates
//! and consumer mTLS verifier) as the TCP HTTPS listener, bounded by [`Limits`].

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::BodyExt;
use opngw_core::config::Limits;
use opngw_core::net::Network;
use rustls_pki_types::CertificateDer;
use tokio::sync::{Semaphore, watch};

use crate::metrics::Metrics;
use crate::mtls::ClientCert;
use crate::proxy::{Body, InboundBody, full};
use crate::server::ServerError;

/// Binds a QUIC UDP endpoint on `addr` configured for HTTP/3 (`ALPN = h3`).
///
/// # Errors
///
/// Returns an error if the QUIC TLS config cannot be built or the UDP socket cannot bind.
pub fn bind(
    addr: SocketAddr,
    tls: &rustls::ServerConfig,
    limits: &Limits,
) -> Result<quinn::Endpoint, ServerError> {
    let quic = crate::tls::quic_server_config(tls, limits)?;
    quinn::Endpoint::server(quic, addr).map_err(|source| ServerError::Bind {
        address: format!("udp://{addr}"),
        source,
    })
}

/// Adds `Alt-Svc: h3=":<port>"; ma=86400` to an HTTP/1.1 or HTTP/2 response when not already set.
pub(crate) fn insert_alt_svc(headers: &mut HeaderMap, port: u16) {
    if headers.contains_key(header::ALT_SVC) {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")) {
        headers.insert(header::ALT_SVC, value);
    }
}

/// Serves incoming QUIC / HTTP/3 connections until `stop` becomes `true`.
pub async fn serve<F, Fut>(
    endpoint: quinn::Endpoint,
    limits: Limits,
    metrics: Arc<Metrics>,
    trusted: Arc<[Network]>,
    handler: F,
    mut stop: watch::Receiver<bool>,
) where
    F: Fn(Request<InboundBody>, SocketAddr, Option<Arc<ClientCert>>) -> Fut
        + Send
        + Sync
        + Clone
        + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    let per_client = crate::connlimit::PerClient::new(limits.max_connections_per_ip);
    if let Ok(address) = endpoint.local_addr() {
        tracing::info!(%address, "HTTP/3 (QUIC) listener ready");
    }

    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            _ = stop.changed() => break,
        };
        let Some(incoming) = incoming else { break };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            metrics.connection_rejected();
            incoming.refuse();
            continue;
        };
        let peer = incoming.remote_address();
        let slot = if Network::any_contains(&trusted, peer.ip()) {
            None
        } else {
            let Some(slot) = per_client.acquire(peer.ip()) else {
                metrics.connection_rejected_per_ip();
                incoming.refuse();
                continue;
            };
            Some(slot)
        };
        let metrics = Arc::clone(&metrics);
        let limits = limits.clone();
        let trusted = Arc::clone(&trusted);
        let handler = handler.clone();
        tokio::spawn(async move {
            let _guard = (permit, slot);
            handle_connection(incoming, peer, &limits, &metrics, &trusted, handler).await;
        });
    }

    endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
    endpoint.wait_idle().await;
}

async fn handle_connection<F, Fut>(
    incoming: quinn::Incoming,
    peer: SocketAddr,
    limits: &Limits,
    metrics: &Metrics,
    trusted: &[Network],
    handler: F,
) where
    F: Fn(Request<InboundBody>, SocketAddr, Option<Arc<ClientCert>>) -> Fut
        + Send
        + Sync
        + Clone
        + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let Ok(Ok(conn)) = tokio::time::timeout(limits.header_timeout(), incoming).await else {
        metrics.tls_failure();
        return;
    };
    let client_cert = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|chain| ClientCert::from_chain(&chain))
        .map(Arc::new);

    let mut h3_conn = match h3::server::builder()
        .max_field_section_size(limits.max_header_bytes as u64)
        .build(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(error = %err, "HTTP/3 connection setup failed");
            metrics.tls_failure();
            return;
        }
    };

    metrics.connection_opened();
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let handler = handler.clone();
                let cert = client_cert.clone();
                let max_body = limits.max_body_bytes;
                let trusted = trusted.to_vec();
                tokio::spawn(async move {
                    handle_stream(resolver, peer, max_body, &trusted, cert, handler).await;
                });
            }
            Ok(None) => break,
            Err(err) => {
                tracing::debug!(error = %err, "HTTP/3 connection closed");
                break;
            }
        }
    }
    metrics.connection_closed();
}

async fn handle_stream<F, Fut>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer: SocketAddr,
    max_body_bytes: u64,
    trusted: &[Network],
    client_cert: Option<Arc<ClientCert>>,
    handler: F,
) where
    F: Fn(Request<InboundBody>, SocketAddr, Option<Arc<ClientCert>>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let Ok((mut req, mut stream)) = resolver.resolve_request().await else {
        return;
    };
    *req.version_mut() = Version::HTTP_3;
    let client = crate::forwarded::forwarded_client(req.headers(), peer, trusted);

    let mut body_buf = BytesMut::new();
    let mut exceeded = false;
    let limit = usize::try_from(max_body_bytes).unwrap_or(usize::MAX);
    while let Ok(Some(mut chunk)) = stream.recv_data().await {
        let len = chunk.remaining();
        if body_buf.len().saturating_add(len) > limit {
            exceeded = true;
            break;
        }
        body_buf.extend_from_slice(&chunk.copy_to_bytes(len));
    }

    let response = if exceeded {
        let mut resp = Response::new(full(
            r#"{"error":"payload_too_large","message":"request body exceeds limit"}"#,
        ));
        *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    } else {
        let (parts, ()) = req.into_parts();
        let request = Request::from_parts(parts, InboundBody::from_bytes(body_buf.freeze()));
        handler(request, client, client_cert).await
    };

    let (parts, mut body) = response.into_parts();
    let head = Response::from_parts(parts, ());
    if stream.send_response(head).await.is_err() {
        return;
    }
    while let Some(Ok(frame)) = body.frame().await {
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
            && stream.send_data(data).await.is_err()
        {
            return;
        }
    }
    let _ = stream.finish().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_core::config::TlsConfig;

    #[tokio::test]
    async fn http3_quic_get_and_post_roundtrip() {
        let certs = Arc::new(crate::certs::ListenerCerts::default());
        let clients = Arc::new(crate::mtls::ConsumerClients::default());
        let tls = crate::tls::server_config(&TlsConfig::default(), certs.clone(), clients).unwrap();
        let limits = Limits::default();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let endpoint = bind(addr, &tls, &limits).unwrap();
        let server_addr = endpoint.local_addr().unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve(
            endpoint,
            limits,
            Arc::new(Metrics::default()),
            Arc::from([]),
            |req, _peer, _cert| async move {
                let path = req.uri().path().to_owned();
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let text = format!("{path}:{}", String::from_utf8_lossy(&body));
                let mut resp = Response::new(full(text));
                resp.headers_mut()
                    .insert("x-proto", HeaderValue::from_static("h3"));
                resp
            },
            stop_rx,
        ));

        // Build a QUIC client trusting the listener's self-signed certificate.
        let leaf_der = certs.default_cert_der().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf_der).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(quic_client);
        let conn = client_ep
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = Request::builder()
            .method("POST")
            .uri("https://localhost/hello")
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(req).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"quic-body"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-proto").unwrap(), "h3");
        let mut out = BytesMut::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            let n = chunk.remaining();
            out.extend_from_slice(&chunk.copy_to_bytes(n));
        }
        assert_eq!(&out[..], b"/hello:quic-body");

        drop(send_request);
        driver_task.abort();
        let _ = stop_tx.send(true);
        let _ = server_task.await;
    }
}
