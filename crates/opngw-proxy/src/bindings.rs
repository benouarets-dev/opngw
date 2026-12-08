//! Bindings listener (ADR-0083): the runners' bindings proxies reach the data services of the
//! installation (object storage, SQLite, standalone PostgreSQL) through it, never from outside.
//!
//! TLS 1.3 with the gateway's node identity; the client presents an environment identity of the
//! infrastructure CA (`spiffe://opngw/environment/<application>/<environment>`) and names the
//! binding by SNI (`<binding>.binding.opngw`). A connection whose environment does not have that
//! binding in the snapshot is closed after the handshake; otherwise its bytes are passed on to
//! the binding's target. A component with `mtls` gets TLS from the gateway instead, offering the
//! application protocol the client negotiated (`h2` for HTTP/2 and gRPC, ADR-0162 §4).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use opngw_core::snapshot::{BINDING_SNI_SUFFIX, BindingRoute};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::nodeid::{NodeIdentity, Peers};
use crate::upstream::Upstream;

/// Time for the client to finish the handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Time to reach the data service.
const CONNECT: Duration = Duration::from_secs(5);
/// Open connections at most.
const MAX_CONNECTIONS: usize = 16_384;

/// Bindings by environment and name, and the gateway's region.
#[derive(Debug, Default)]
pub struct Routes(
    ArcSwap<HashMap<(String, String), Arc<BindingRoute>>>,
    arc_swap::ArcSwapOption<String>,
);

impl Routes {
    /// Replaces the bindings (from a snapshot); `region` is this gateway's, if known.
    pub fn set(&self, routes: &[BindingRoute], region: Option<Arc<String>>) {
        self.0.store(Arc::new(
            routes
                .iter()
                .map(|r| ((r.environment.clone(), r.name.clone()), Arc::new(r.clone())))
                .collect(),
        ));
        self.1.store(region);
    }

    /// The targets to try, in order: those of the gateway's region first (ADR-0125 addendum),
    /// then the binding's own.
    fn targets(&self, route: &BindingRoute) -> Vec<String> {
        let region = self.1.load();
        let mut out: Vec<String> = region
            .as_deref()
            .and_then(|own| route.regional.iter().find(|r| &r.region == own))
            .map_or_else(Vec::new, |r| r.targets.clone());
        for target in &route.targets {
            if !out.contains(target) {
                out.push(target.clone());
            }
        }
        out
    }

    fn get(&self, environment: &str, name: &str) -> Option<Arc<BindingRoute>> {
        self.0
            .load()
            .get(&(environment.to_owned(), name.to_owned()))
            .cloned()
    }
}

async fn connect(targets: &[String]) -> Result<TcpStream, String> {
    let mut last = "no target (not running)".to_owned();
    for target in targets {
        match tokio::time::timeout(CONNECT, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = format!("{target}: {e}"),
            Err(_) => last = format!("{target}: timed out"),
        }
    }
    Err(last)
}

/// One proxy connection.
async fn serve(
    stream: TcpStream,
    routes: Arc<Routes>,
    tls: Arc<ServerConfig>,
    upstream: Arc<Upstream>,
) -> Result<(), String> {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let mut client = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream))
        .await
        .map_err(|_| "handshake timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let (environment, name, alpn) = {
        let (_, connection) = client.get_ref();
        let alpn = connection.alpn_protocol().map(<[u8]>::to_vec);
        let environment = connection
            .peer_certificates()
            .and_then(|certs| certs.first())
            .and_then(crate::nodeid::environment_id)
            .ok_or("no environment identity")?;
        let name = connection
            .server_name()
            .and_then(|sni| sni.strip_suffix(BINDING_SNI_SUFFIX))
            .filter(|name| !name.is_empty() && !name.contains('.'))
            .ok_or("no binding named by SNI")?
            .to_owned();
        (environment, name, alpn)
    };
    let route = routes
        .get(&environment, &name)
        .ok_or_else(|| format!("{environment} has no binding {name}"))?;
    let mut target = connect(&routes.targets(&route)).await?;
    let _ = target.set_nodelay(true);
    match &route.tls_name {
        // A component with `mtls` (ADR-0162 §3): TLS with the gateway's target client
        // certificate, the component's name checked in its certificate.
        Some(name) => {
            let mut config = upstream
                .tls_config()
                .ok_or("no TLS configuration for targets")?;
            // HTTP/2 needs ALPN `h2` over TLS: ask the component for what the client asked.
            if let Some(protocol) = alpn {
                let mut with = (*config).clone();
                with.alpn_protocols = vec![protocol];
                config = Arc::new(with);
            }
            let server_name =
                rustls_pki_types::ServerName::try_from(name.clone()).map_err(|e| e.to_string())?;
            let mut target = tokio::time::timeout(
                HANDSHAKE,
                tokio_rustls::TlsConnector::from(config).connect(server_name, target),
            )
            .await
            .map_err(|_| "target handshake timed out".to_owned())?
            .map_err(|e| format!("target handshake: {e}"))?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
        }
        None => {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
        }
    }
    Ok(())
}

/// Serves the listener until `stop` turns true.
pub async fn run(
    listener: TcpListener,
    routes: Arc<Routes>,
    identity: Arc<NodeIdentity>,
    peers: Arc<Peers>,
    upstream: Arc<Upstream>,
    mut stop: watch::Receiver<bool>,
) {
    let tls = crate::nodeid::bindings_listener_config(identity, peers);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    if let Ok(address) = listener.local_addr() {
        tracing::info!(%address, "bindings listener");
    }
    loop {
        let (stream, peer): (TcpStream, SocketAddr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    tracing::warn!(error = %err, "bindings accept failed");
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
        let (routes, tls, upstream) =
            (Arc::clone(&routes), Arc::clone(&tls), Arc::clone(&upstream));
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = serve(stream, routes, tls, upstream).await {
                tracing::debug!(%peer, error, "binding connection refused");
            }
        });
    }
}

#[cfg(test)]
mod tests;
