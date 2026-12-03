//! PostgreSQL listener for standalone databases (ADR-0081). Clients connect with TLS only, in
//! either of PostgreSQL's two ways:
//!
//! - classic: an 8-byte `SSLRequest`, answered with `S`, then the TLS handshake;
//! - direct (PostgreSQL 17+, `sslnegotiation=direct`): the TLS handshake right away, with the
//!   ALPN protocol `postgresql`.
//!
//! The certificate is chosen by SNI like on the HTTPS listener; the SNI host also selects the
//! database. After the handshake the connection is passed on, as bytes, to the instance on its
//! runner. A `GSSENCRequest` is declined (`N`), a plaintext startup answered with an error.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use opngw_core::net::Network;
use opngw_core::snapshot::PostgresRoute;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::certs::ListenerCerts;

/// ALPN protocol of PostgreSQL over TLS.
pub const ALPN: &[u8] = b"postgresql";
const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
/// Time for the client to finish negotiation and handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Time to reach the instance.
const CONNECT: Duration = Duration::from_secs(5);
/// Open connections at most.
const MAX_CONNECTIONS: usize = 4096;

/// Databases by host.
#[derive(Debug, Default)]
pub struct Routes(ArcSwap<HashMap<String, Arc<PostgresRoute>>>);

impl Routes {
    /// Replaces the routes (from a snapshot).
    pub fn set(&self, routes: &[PostgresRoute]) {
        self.0.store(Arc::new(
            routes
                .iter()
                .map(|r| (r.host.to_ascii_lowercase(), Arc::new(r.clone())))
                .collect(),
        ));
    }

    fn get(&self, host: &str) -> Option<Arc<PostgresRoute>> {
        self.0.load().get(&host.to_ascii_lowercase()).cloned()
    }
}

/// TLS for the listener: the listener's certificates by SNI, no client certificates, ALPN
/// `postgresql` only.
///
/// # Errors
///
/// rustls refuses the protocol versions.
pub fn tls_config(certs: Arc<ListenerCerts>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// A FATAL `ErrorResponse` (protocol 3.0) for a client that did not ask for TLS.
fn error_response(message: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    for (code, value) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', "08P01"),
        (b'M', message),
    ] {
        fields.push(code);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&u32::try_from(fields.len() + 4).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&fields);
    out
}

/// How the client starts.
#[derive(Debug, PartialEq, Eq)]
enum Start {
    /// `SSLRequest` answered; TLS follows.
    Classic,
    /// A TLS `ClientHello` (direct TLS).
    Direct,
}

/// Reads the client's negotiation up to the TLS handshake.
async fn negotiate(stream: &mut TcpStream) -> Result<Start, String> {
    loop {
        let mut first = [0u8; 1];
        let n = stream.peek(&mut first).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed".into());
        }
        if first[0] == 0x16 {
            return Ok(Start::Direct);
        }
        let mut head = [0u8; 8];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| e.to_string())?;
        let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let code = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        match (length, code) {
            (8, SSL_REQUEST) => {
                stream.write_all(b"S").await.map_err(|e| e.to_string())?;
                return Ok(Start::Classic);
            }
            (8, GSSENC_REQUEST) => {
                stream.write_all(b"N").await.map_err(|e| e.to_string())?;
            }
            _ => {
                let _ = stream
                    .write_all(&error_response(
                        "this server accepts TLS connections only (sslmode=require or stricter)",
                    ))
                    .await;
                return Err("plaintext startup".into());
            }
        }
    }
}

async fn connect(targets: &[String]) -> Result<TcpStream, String> {
    let mut last = "no target".to_owned();
    for target in targets {
        match tokio::time::timeout(CONNECT, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = format!("{target}: {e}"),
            Err(_) => last = format!("{target}: timed out"),
        }
    }
    Err(last)
}

/// One client connection.
async fn serve(
    mut stream: TcpStream,
    peer: SocketAddr,
    routes: Arc<Routes>,
    tls: Arc<ServerConfig>,
) -> Result<(), String> {
    let start = tokio::time::timeout(HANDSHAKE, negotiate(&mut stream))
        .await
        .map_err(|_| "negotiation timed out".to_owned())??;
    let acceptor =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let handshake = async {
        let accepted = acceptor.await.map_err(|e| e.to_string())?;
        let hello = accepted.client_hello();
        let host = hello
            .server_name()
            .ok_or("no SNI: connect by host name")?
            .to_owned();
        let offers_alpn = hello.alpn().is_some_and(|mut p| p.any(|p| p == ALPN));
        // Direct TLS must name the protocol (PostgreSQL's own rule against cross-protocol use).
        if start == Start::Direct && !offers_alpn {
            return Err("direct TLS without ALPN postgresql".to_owned());
        }
        let route = routes
            .get(&host)
            .ok_or_else(|| format!("no database {host}"))?;
        if !route.allow.is_empty() && !Network::any_contains(&route.allow, peer.ip()) {
            return Err(format!("{} is not allowed for {host}", peer.ip()));
        }
        let mut config = (*tls).clone();
        if !offers_alpn {
            // Older clients in the classic negotiation send no ALPN.
            config.alpn_protocols.clear();
        }
        let stream = accepted
            .into_stream(Arc::new(config))
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((stream, route))
    };
    let (mut client, route) = tokio::time::timeout(HANDSHAKE, handshake)
        .await
        .map_err(|_| "handshake timed out".to_owned())??;
    let mut upstream = connect(&route.targets).await?;
    let _ = upstream.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Serves the listener until `stop` turns true.
pub async fn run(
    listener: TcpListener,
    routes: Arc<Routes>,
    certs: Arc<ListenerCerts>,
    mut stop: watch::Receiver<bool>,
) {
    let tls = match tls_config(certs) {
        Ok(tls) => tls,
        Err(error) => {
            tracing::error!(%error, "PostgreSQL listener: invalid TLS configuration");
            return;
        }
    };
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    if let Ok(address) = listener.local_addr() {
        tracing::info!(%address, "PostgreSQL listener");
    }
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    tracing::warn!(error = %err, "PostgreSQL accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = stop.changed() => return,
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (routes, tls) = (Arc::clone(&routes), Arc::clone(&tls));
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = serve(stream, peer, routes, tls).await {
                tracing::debug!(%peer, error, "PostgreSQL connection refused");
            }
        });
    }
}

#[cfg(test)]
mod tests;
