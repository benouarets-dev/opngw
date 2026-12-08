//! Listeners: public HTTPS endpoint, optional plain HTTP endpoint (ACME HTTP-01 and redirects) and
//! internal admin endpoint, with graceful shutdown.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use opngw_core::config::{GatewayConfig, Limits, SyncClientConfig};
use opngw_core::net::Network;
use opngw_core::snapshot::RoutingSnapshot;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::auth::identity::IdentitySigner;
use crate::metrics::Metrics;
use crate::proxy::Gateway;
use crate::routing::Routing;
use crate::tls::{self, TlsError};

/// Time given to open connections to finish after a shutdown signal.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors while starting the gateway.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// TLS certificate or key problem.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// Upstream TLS files (static mode) are invalid.
    #[error("upstream TLS: {0}")]
    UpstreamTls(String),
    /// The identity signing key could not be loaded or created.
    #[error("identity key: {0}")]
    Identity(String),
    /// The CA file for identity provider endpoints (`idp_ca`) is invalid.
    #[error("idp_ca: {0}")]
    IdpCa(String),
    /// A country or network database could not be opened.
    #[error(transparent)]
    GeoIp(crate::geoip::GeoIpError),
    /// A local leaked-credential hash list could not be opened.
    #[error(transparent)]
    Leaked(crate::leaked::LeakedError),
    /// Static route protection rules could not be compiled.
    #[error("{0}")]
    RouteProtection(String),
    /// A listener could not be bound.
    #[error("cannot listen on {address}: {source}")]
    Bind {
        /// Configured address.
        address: String,
        /// Underlying error.
        source: std::io::Error,
    },
}

/// A bound, not yet running gateway.
#[derive(Debug)]
pub struct Server {
    listener: TcpListener,
    h3: Option<quinn::Endpoint>,
    dns: Option<crate::dns::DnsListener>,
    /// Inbound mail on a gateway (ADR-0157).
    smtp: Option<crate::mail::SmtpServer>,
    http: Option<TcpListener>,
    edge: Option<TcpListener>,
    bindings: Option<TcpListener>,
    admin: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    gateway: Arc<Gateway>,
    routing: Arc<Routing>,
    signer: Arc<IdentitySigner>,
    sync: Option<SyncClientConfig>,
    metrics: Arc<Metrics>,
    limits: Limits,
    geoip: Option<Arc<crate::geoip::GeoIp>>,
    leaked: Option<Arc<crate::leaked::LeakedStore>>,
    balancers: Balancers,
    /// Edge listener address reported to the control plane.
    edge_advertise: Option<String>,
}

/// Load balancers in front of the public listener (PLAN §6.3).
#[derive(Debug, Clone, Default)]
pub(crate) struct Balancers {
    /// HTTP mode: client address from `X-Forwarded-For`.
    pub(crate) trusted: Arc<[Network]>,
    /// TCP mode: client address from the PROXY protocol header.
    pub(crate) proxy_protocol: Arc<[Network]>,
}

impl Balancers {
    /// The client address of a new connection (PROXY protocol header of TCP-mode balancers) and
    /// its per-client slot; `None` closes the connection.
    pub(crate) async fn admit(
        &self,
        stream: &mut tokio::net::TcpStream,
        peer: SocketAddr,
        per_client: &Arc<crate::connlimit::PerClient>,
        metrics: &Metrics,
        timeout: Duration,
    ) -> Option<(SocketAddr, Option<crate::connlimit::Slot>)> {
        let peer = if Network::any_contains(&self.proxy_protocol, peer.ip()) {
            let header = crate::forwarded::read_proxy_header(stream, peer);
            match tokio::time::timeout(timeout, header).await {
                Ok(Ok(client)) => client,
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, %peer, "PROXY protocol header rejected");
                    metrics.connection_rejected();
                    return None;
                }
                Err(_) => {
                    metrics.connection_rejected();
                    return None;
                }
            }
        } else {
            peer
        };
        // Behind an HTTP-mode balancer every connection comes from the balancer: the per-client
        // limit would throttle all clients together.
        if Network::any_contains(&self.trusted, peer.ip()) {
            return Some((peer, None));
        }
        let Some(slot) = per_client.acquire(peer.ip()) else {
            metrics.connection_rejected_per_ip();
            return None;
        };
        Some((peer, Some(slot)))
    }
}

impl Server {
    /// Loads TLS material and binds both listeners.
    ///
    /// # Errors
    ///
    /// Returns an error if TLS material or route protection rules are invalid, or binding fails.
    pub async fn bind(config: &GatewayConfig) -> Result<Self, ServerError> {
        let metrics = Arc::new(Metrics::default());
        let routing = gateway_routing(config, &metrics)?;
        let tls = tls::server_config(
            &config.listener.tls,
            Arc::clone(routing.listener()),
            routing.consumer_clients(),
        )?;
        let signer = load_identity_signer(config)?;
        let (geoip, leaked) = open_local_stores(config)?;
        let gateway = Arc::new(
            Gateway::new(
                Arc::clone(&routing),
                Arc::clone(&signer),
                config.limits.clone(),
                Arc::clone(&metrics),
            )
            .with_geoip(geoip.clone())
            .with_leaked(leaked.clone()),
        );
        gateway.bind_self();
        let mut file_routing = config
            .sync
            .is_none()
            .then(|| file_snapshot(config))
            .transpose()?;
        if let Some(files) = &config.upstream_tls {
            let read = |path: &std::path::Path| {
                std::fs::read_to_string(path)
                    .map_err(|e| ServerError::UpstreamTls(format!("{}: {e}", path.display())))
            };
            routing
                .upstream()
                .set_identity(&read(&files.cert)?, &read(&files.key)?)
                .map_err(|e| ServerError::UpstreamTls(e.to_string()))?;
            if let Some(snapshot) = file_routing.as_mut() {
                snapshot.upstream_trust = vec![read(&files.ca)?];
            }
        }

        let edge = match &config.listener.edge_address {
            Some(address) => Some(bind(address).await?),
            None => None,
        };
        let edge_advertise = config.listener.edge_advertise.clone().or_else(|| {
            edge.as_ref()
                .and_then(|l| l.local_addr().ok())
                .map(|a| a.to_string())
        });
        if config.listener.postgres_address.is_some() {
            tracing::warn!(
                "[listener] postgres_address is ignored: the public PostgreSQL listener was \
                 removed (ADR-0083)"
            );
        }
        let listener = bind(&config.listener.address).await?;
        let h3 = bind_optional_h3(config, &listener, &tls)?;
        let (dns, smtp) = bind_dns_and_smtp(config, &tls).await?;
        let server = Self {
            listener,
            h3,
            dns,
            smtp,
            http: match &config.listener.http_address {
                Some(address) => Some(bind(address).await?),
                None => None,
            },
            edge,
            edge_advertise,
            bindings: match &config.listener.bindings_address {
                Some(address) => Some(bind(address).await?),
                None => None,
            },
            admin: bind(&config.admin.address).await?,
            tls,
            gateway,
            routing,
            signer,
            sync: config.sync.clone(),
            metrics,
            limits: config.limits.clone(),
            geoip,
            leaked,
            balancers: Balancers {
                trusted: config.listener.trusted_proxies.clone().into(),
                proxy_protocol: config.listener.proxy_protocol.clone().into(),
            },
        };
        if let Some(snapshot) = &file_routing {
            server
                .routing
                .apply(snapshot)
                .map_err(ServerError::RouteProtection)?;
        }
        Ok(server)
    }

    /// The routing configuration in effect (for tests and the sync client).
    #[must_use]
    pub fn routing(&self) -> Arc<Routing> {
        Arc::clone(&self.routing)
    }

    /// Address of the public HTTPS listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket address cannot be determined.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Address of the public HTTP/3 (QUIC/UDP) listener, if enabled.
    #[must_use]
    pub fn http3_addr(&self) -> Option<SocketAddr> {
        self.h3.as_ref().and_then(|ep| ep.local_addr().ok())
    }

    /// Address of the authoritative DNS listener (UDP/TCP), if configured.
    #[must_use]
    pub fn dns_addr(&self) -> Option<SocketAddr> {
        self.dns.as_ref().and_then(|d| d.local_addr().ok())
    }

    /// Address of the inbound SMTP listener, if configured (ADR-0157).
    #[must_use]
    pub fn smtp_addr(&self) -> Option<SocketAddr> {
        self.smtp.as_ref().and_then(|s| s.local_addr().ok())
    }

    /// Address of the plain HTTP listener, if configured.
    #[must_use]
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// Address of the edge listener, if configured.
    #[must_use]
    pub fn edge_addr(&self) -> Option<SocketAddr> {
        self.edge.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// Address of the PostgreSQL listener, if configured (ADR-0081).
    #[must_use]
    pub fn bindings_addr(&self) -> Option<SocketAddr> {
        self.bindings.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// Address of the admin listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket address cannot be determined.
    pub fn admin_addr(&self) -> std::io::Result<SocketAddr> {
        self.admin.local_addr()
    }

    /// Serves until `shutdown` completes, then drains open connections (at most 30 s).
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let (stop_tx, stop_rx) = watch::channel(false);
        let builder = connection_builder(&self.limits);
        let h3_port = self.http3_addr().map(|a| a.port());
        let background = spawn_background(
            Background {
                sync: self.sync.clone(),
                edge_advertise: self.edge_advertise.clone(),
                http: self.http,
                edge: self.edge,
                h3: self.h3,
                dns: self.dns,
                smtp: self.smtp,
                admin: self.admin,
                geoip: self.geoip.clone(),
                leaked: self.leaked.clone(),
                limits: self.limits.clone(),
                trusted: Arc::clone(&self.balancers.trusted),
            },
            &self.signer,
            &self.gateway,
            &self.routing,
            &self.metrics,
            &builder,
            &stop_rx,
        );

        let mut background = background;
        if let Some(listener) = self.bindings {
            background.push(tokio::spawn(crate::bindings::run(
                listener,
                Arc::clone(self.routing.bindings()),
                Arc::clone(self.routing.node_identity()),
                Arc::clone(self.routing.peers()),
                Arc::clone(self.routing.upstream()),
                stop_rx.clone(),
            )));
        }
        let acceptor = TlsAcceptor::from(Arc::clone(&self.tls));
        let graceful = GracefulShutdown::new();
        let connections = Arc::new(Semaphore::new(self.limits.max_connections));
        let per_client = crate::connlimit::PerClient::new(self.limits.max_connections_per_ip);
        if let Ok(address) = self.listener.local_addr() {
            tracing::info!(%address, "gateway listening");
        }

        tokio::pin!(shutdown);
        loop {
            let (stream, peer) = tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        // e.g. EMFILE: back off instead of spinning.
                        tracing::warn!(error = %err, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                () = &mut shutdown => break,
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                self.metrics.connection_rejected();
                continue;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(serve_public_connection(
                stream,
                peer,
                permit,
                PublicConnCtx {
                    acceptor: acceptor.clone(),
                    gateway: Arc::clone(&self.gateway),
                    metrics: Arc::clone(&self.metrics),
                    builder: builder.clone(),
                    watcher: graceful.watcher(),
                    handshake_timeout: self.limits.header_timeout(),
                    balancers: self.balancers.clone(),
                    per_client: per_client.clone(),
                    h3_port,
                },
            ));
        }

        drop(self.listener);
        self.routing.drain();
        tracing::info!("shutting down, draining connections");
        if tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("drain timeout reached, closing remaining connections");
        }
        let _ = stop_tx.send(true);
        self.routing.stop();
        for task in background {
            let _ = task.await;
        }
        tracing::info!("gateway stopped");
    }
}

struct PublicConnCtx {
    acceptor: TlsAcceptor,
    gateway: Arc<Gateway>,
    metrics: Arc<Metrics>,
    builder: auto::Builder<TokioExecutor>,
    watcher: hyper_util::server::graceful::Watcher,
    handshake_timeout: Duration,
    balancers: Balancers,
    per_client: Arc<crate::connlimit::PerClient>,
    h3_port: Option<u16>,
}

async fn serve_public_connection(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    permit: tokio::sync::OwnedSemaphorePermit,
    ctx: PublicConnCtx,
) {
    let Some((peer, slot)) = ctx
        .balancers
        .admit(
            &mut stream,
            peer,
            &ctx.per_client,
            &ctx.metrics,
            ctx.handshake_timeout,
        )
        .await
    else {
        return;
    };
    let guard = crate::upgrade::ConnectionGuard::new((permit, slot));
    let stream = crate::hello::Recorder::new(stream);
    let tls = match tokio::time::timeout(ctx.handshake_timeout, ctx.acceptor.accept(stream)).await {
        Ok(Ok(tls)) if !acme_validation(&tls) => tls,
        Ok(Ok(_)) => return,
        _ => return ctx.metrics.tls_failure(),
    };
    ctx.metrics.connection_opened();
    let hello = tls.get_ref().0.hello();
    let client_cert = peer_client_cert(&tls);
    let service = public_service(
        ctx.gateway,
        hello,
        client_cert,
        peer,
        ctx.balancers.trusted,
        guard,
        ctx.h3_port,
    );
    let connection = ctx
        .builder
        .serve_connection_with_upgrades(TokioIo::new(tls), TowerToHyperService::new(service));
    // A connection that fails below the requests (a protocol error, a reset, a timeout) is
    // logged with the client network, so a request that never reached the handler is visible.
    if let Err(err) = ctx.watcher.watch(connection).await {
        tracing::info!(
            target: "opngw::access",
            outcome = "connection_error",
            client = %crate::connlimit::pseudonym(peer.ip()),
            error = %err,
            "connection closed with error"
        );
    }
    ctx.metrics.connection_closed();
}

/// Request handler of one public connection: passes the recorded `ClientHello` on and takes the
/// client address from trusted proxies.
#[allow(clippy::too_many_arguments)]
fn public_service(
    gateway: Arc<Gateway>,
    hello: Option<Arc<opngw_waf::tls::ClientHello>>,
    client_cert: Option<Arc<crate::mtls::ClientCert>>,
    peer: SocketAddr,
    trusted: Arc<[Network]>,
    guard: crate::upgrade::ConnectionGuard,
    h3_port: Option<u16>,
) -> impl tower::Service<
    Request<Incoming>,
    Response = Response<crate::proxy::Body>,
    Error = Infallible,
    Future = impl Future<Output = Result<Response<crate::proxy::Body>, Infallible>> + Send,
> + Clone {
    tower::service_fn(move |mut request: Request<Incoming>| {
        let gateway = Arc::clone(&gateway);
        if let Some(hello) = &hello {
            request.extensions_mut().insert(Arc::clone(hello));
        }
        if let Some(cert) = &client_cert {
            request.extensions_mut().insert(Arc::clone(cert));
        }
        request.extensions_mut().insert(guard.clone());
        let client = crate::forwarded::forwarded_client(request.headers(), peer, &trusted);
        async move {
            let mut resp = gateway.handle(request, client).await;
            if let Some(port) = h3_port {
                crate::h3_server::insert_alt_svc(resp.headers_mut(), port);
            }
            Ok::<_, Infallible>(resp)
        }
    })
}

fn gateway_routing(
    config: &GatewayConfig,
    metrics: &Arc<Metrics>,
) -> Result<Arc<Routing>, ServerError> {
    let idp_ca = match &config.idp_ca {
        Some(path) => {
            use rustls_pki_types::pem::PemObject;
            rustls_pki_types::CertificateDer::pem_file_iter(path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| ServerError::IdpCa(format!("{}: {e}", path.display())))?
        }
        None => Vec::new(),
    };
    let mut routing = Routing::new(Arc::clone(metrics)).with_idp_ca(&idp_ca);
    if let Some(sync) = &config.sync {
        routing = routing.with_regional_logs(sync.state_dir.join("logs"));
    }
    if let Some(local) = &config.local_management {
        routing = routing
            .with_local_management(local)
            .map_err(ServerError::RouteProtection)?;
    }
    Ok(Arc::new(routing))
}

/// Pools, routes, keys and directories of the configuration file (static mode).
fn file_snapshot(config: &GatewayConfig) -> Result<RoutingSnapshot, ServerError> {
    let client_trust = match &config.listener.tls.client_ca {
        Some(path) => {
            let ca_pem = std::fs::read_to_string(path).map_err(|e| {
                ServerError::Tls(tls::TlsError::Config(format!("{}: {e}", path.display())))
            })?;
            vec![opngw_core::snapshot::ClientTrust {
                tenant: String::new(),
                ca_pem,
                allowed_serials: None,
                revoked_serials: Vec::new(),
            }]
        }
        None => Vec::new(),
    };
    Ok(RoutingSnapshot {
        version: 0,
        pools: config.pools.clone(),
        routes: config.routes.clone(),
        api_keys: config.api_keys.clone(),
        directories: config.directories.clone(),
        identity_keys: Vec::new(),
        upstream_trust: Vec::new(),
        listener_certificates: Vec::new(),
        acme_challenges: Vec::new(),
        acme_tls_alpn: Vec::new(),
        rules: Vec::new(),
        lists: Vec::new(),
        waf: Vec::new(),
        schemas: Vec::new(),
        node_trust: None,
        regional_retention: Vec::new(),
        client_trust,
        dns_zones: Vec::new(),
        bindings: Vec::new(),
        image_hosts: Vec::new(),
        turn: None,
    })
}

pub(crate) async fn bind(address: &str) -> Result<TcpListener, ServerError> {
    TcpListener::bind(address)
        .await
        .map_err(|source| ServerError::Bind {
            address: address.to_owned(),
            source,
        })
}

pub(crate) fn connection_builder(limits: &Limits) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout())
        .max_buf_size(limits.max_header_bytes);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.max_concurrent_streams)
        .initial_stream_window_size(limits.h2_stream_window_bytes)
        .initial_connection_window_size(limits.h2_connection_window_bytes)
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        .keep_alive_interval(Some(Duration::from_secs(30)));
    builder
}

/// Concurrent plain HTTP connections (challenges and redirects only).
const MAX_HTTP_CONNECTIONS: usize = 1024;
const ACME_PREFIX: &str = "/.well-known/acme-challenge/";

fn load_identity_signer(config: &GatewayConfig) -> Result<Arc<IdentitySigner>, ServerError> {
    let key_file = config.identity.key_file.clone().or_else(|| {
        config
            .sync
            .as_ref()
            .map(|s| s.state_dir.join("identity.pk8"))
    });
    let signer = if let Some(path) = key_file {
        IdentitySigner::load_or_create(&path)
    } else {
        tracing::warn!("no identity key file: using an ephemeral key (changes on every start)");
        IdentitySigner::ephemeral()
    };
    signer.map(Arc::new).map_err(ServerError::Identity)
}

fn peer_client_cert<S>(
    tls: &tokio_rustls::server::TlsStream<S>,
) -> Option<Arc<crate::mtls::ClientCert>> {
    tls.get_ref()
        .1
        .peer_certificates()
        .and_then(crate::mtls::ClientCert::from_chain)
        .map(Arc::new)
}

type LocalStores = (
    Option<Arc<crate::geoip::GeoIp>>,
    Option<Arc<crate::leaked::LeakedStore>>,
);

fn open_local_stores(config: &GatewayConfig) -> Result<LocalStores, ServerError> {
    let geoip = config
        .geoip
        .as_ref()
        .map(|g| crate::geoip::GeoIp::open(&g.databases).map(Arc::new))
        .transpose()
        .map_err(ServerError::GeoIp)?;
    let leaked = config
        .leaked_credentials
        .as_ref()
        .map(|l| crate::leaked::LeakedStore::open(&l.lists).map(Arc::new))
        .transpose()
        .map_err(ServerError::Leaked)?;
    Ok((geoip, leaked))
}

fn bind_optional_h3(
    config: &GatewayConfig,
    listener: &TcpListener,
    tls: &rustls::ServerConfig,
) -> Result<Option<quinn::Endpoint>, ServerError> {
    if !config.listener.http3 {
        return Ok(None);
    }
    let udp_addr = listener.local_addr().map_err(|source| ServerError::Bind {
        address: config.listener.address.clone(),
        source,
    })?;
    crate::h3_server::bind(udp_addr, tls, &config.limits).map(Some)
}

/// The optional DNS server and inbound SMTP listener of a gateway.
async fn bind_dns_and_smtp(
    config: &GatewayConfig,
    tls: &rustls::ServerConfig,
) -> Result<
    (
        Option<crate::dns::DnsListener>,
        Option<crate::mail::SmtpServer>,
    ),
    ServerError,
> {
    let dns = match &config.dns {
        Some(cfg) => Some(crate::dns::DnsListener::bind(cfg).await?),
        None => None,
    };
    let smtp = match (&config.smtp, &config.sync) {
        (Some(cfg), Some(sync)) => Some(bind_smtp(cfg, sync, tls).await?),
        _ => None,
    };
    Ok((dns, smtp))
}

/// Binds the inbound SMTP listener of a gateway (ADR-0157): the edge's listener, asking the
/// control plane over the gateway's node channel.
async fn bind_smtp(
    cfg: &opngw_core::config::SmtpConfig,
    sync: &SyncClientConfig,
    tls: &rustls::ServerConfig,
) -> Result<crate::mail::SmtpServer, ServerError> {
    let error = |source| ServerError::Bind {
        address: cfg.address.clone(),
        source,
    };
    let checker = crate::mail::auth::Checker::system(&cfg.hostname)
        .map_err(|e| error(std::io::Error::other(e)))?;
    let inbound = Arc::new(crate::mail::client::ControlInbound::new(sync.clone()));
    crate::mail::SmtpServer::bind(cfg, tls, inbound, Arc::new(checker))
        .await
        .map_err(error)
}

/// Plain HTTP endpoint: answers ACME HTTP-01 challenges, redirects everything else to HTTPS.
/// Listeners and the sync client that run next to the public listener.
struct Background {
    sync: Option<SyncClientConfig>,
    edge_advertise: Option<String>,
    http: Option<TcpListener>,
    edge: Option<TcpListener>,
    h3: Option<quinn::Endpoint>,
    dns: Option<crate::dns::DnsListener>,
    smtp: Option<crate::mail::SmtpServer>,
    admin: TcpListener,
    geoip: Option<Arc<crate::geoip::GeoIp>>,
    leaked: Option<Arc<crate::leaked::LeakedStore>>,
    limits: Limits,
    trusted: Arc<[Network]>,
}

/// Starts the sync client and the HTTP, edge and admin listeners; awaited on shutdown.
/// Writes the regional logs every second and removes expired days every hour (ADR-0042).
async fn write_regional_logs(routing: Arc<Routing>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    let mut runs: u64 = 0;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => {}
        }
        let Some(logs) = routing.regional() else {
            return;
        };
        match logs.flush() {
            Ok(0) => {}
            Ok(dropped) => tracing::warn!(dropped, "regional log records dropped (buffer full)"),
            Err(err) => tracing::warn!(error = %err, "regional logs not written, retrying"),
        }
        if runs.is_multiple_of(3600) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let removed = logs.prune(now);
            if removed > 0 {
                tracing::info!(removed, "expired regional log files removed");
            }
        }
        runs += 1;
        if *stop.borrow() {
            return;
        }
    }
}

fn spawn_background(
    tasks: Background,
    signer: &IdentitySigner,
    gateway: &Arc<Gateway>,
    routing: &Arc<Routing>,
    metrics: &Arc<Metrics>,
    builder: &auto::Builder<TokioExecutor>,
    stop: &watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    if tasks.sync.is_some() {
        handles.push(tokio::spawn(crate::gossip::run(
            Arc::clone(routing),
            Arc::clone(gateway),
            stop.clone(),
        )));
    }
    if tasks.sync.is_some() {
        handles.push(tokio::spawn(write_regional_logs(
            Arc::clone(routing),
            stop.clone(),
        )));
    }
    if let Some(config) = tasks.sync {
        let advertise = crate::sync::Advertise {
            identity: Some(signer.public_key().clone()),
            edge_address: tasks.edge_advertise,
        };
        handles.push(tokio::spawn(crate::sync::run(
            config,
            Arc::clone(routing),
            advertise,
            stop.clone(),
        )));
    }
    if let Some(listener) = tasks.http {
        handles.push(tokio::spawn(serve_http(
            listener,
            Arc::clone(routing),
            stop.clone(),
        )));
    }
    if let Some(listener) = tasks.edge {
        let tls = crate::nodeid::edge_listener_config(
            Arc::clone(routing.node_identity()),
            Arc::clone(routing.peers()),
        );
        handles.push(tokio::spawn(serve_edge(
            listener,
            tls,
            Arc::clone(gateway),
            Arc::clone(routing),
            Arc::clone(metrics),
            builder.clone(),
            stop.clone(),
        )));
    }
    if let Some(dns) = tasks.dns {
        handles.push(tokio::spawn(dns.serve(Arc::clone(routing), stop.clone())));
    }
    if let Some(smtp) = tasks.smtp {
        handles.push(tokio::spawn(smtp.serve(stop.clone())));
    }
    if let Some(endpoint) = tasks.h3 {
        let gw = Arc::clone(gateway);
        handles.push(tokio::spawn(crate::h3_server::serve(
            endpoint,
            tasks.limits,
            Arc::clone(metrics),
            tasks.trusted,
            move |mut req, peer, cert| {
                let gw = Arc::clone(&gw);
                if let Some(cert) = cert {
                    req.extensions_mut().insert(cert);
                }
                async move { gw.handle_body(req, peer).await }
            },
            stop.clone(),
        )));
    }
    if let Some(geoip) = tasks.geoip {
        handles.push(tokio::spawn(geoip.watch(stop.clone())));
    }
    if let Some(leaked) = tasks.leaked {
        handles.push(tokio::spawn(leaked.watch(stop.clone())));
    }
    let ready = Arc::clone(routing);
    handles.push(tokio::spawn(serve_admin(
        tasks.admin,
        Arc::clone(metrics),
        move || ready.is_ready(),
        stop.clone(),
    )));
    handles
}

/// Listener for edge nodes: TLS 1.3 with this node's identity; only edge nodes listed in the
/// snapshot get through the handshake (mTLS). Requests are handled like on the public listener.
async fn serve_edge(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    gateway: Arc<Gateway>,
    routing: Arc<Routing>,
    metrics: Arc<Metrics>,
    builder: auto::Builder<TokioExecutor>,
    mut stop: watch::Receiver<bool>,
) {
    if let Ok(address) = listener.local_addr() {
        tracing::info!(%address, "edge listener (node mTLS)");
    }
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(_) => continue,
            },
            _ = stop.changed() => return,
        };
        let acceptor = acceptor.clone();
        let gateway = Arc::clone(&gateway);
        let routing = Arc::clone(&routing);
        let metrics = Arc::clone(&metrics);
        let builder = builder.clone();
        tokio::spawn(async move {
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
            else {
                metrics.tls_failure();
                return;
            };
            // The verifier admitted a listed edge or gateway; gateways may only share counts.
            let sender = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|cert| crate::nodeid::node_id(cert, crate::nodeid::Role::Gateway));
            let service = tower::service_fn(move |mut request: Request<Incoming>| {
                let (gateway, routing) = (Arc::clone(&gateway), Arc::clone(&routing));
                // Over HTTP/2 (gRPC) the :authority is this gateway; the edge sends the client's
                // host as `Host`.
                if request.uri().authority().is_some()
                    && let Some(path) = request.uri().path_and_query().cloned()
                {
                    *request.uri_mut() = path.into();
                }
                let sender = sender.clone();
                // Edge nodes are authenticated by mTLS and forward the client address.
                let client = crate::forwarded::edge_client(request.headers(), peer);
                async move {
                    if let Some(sender) = sender {
                        let response =
                            crate::gossip::receive(&routing, &gateway, &sender, request).await;
                        return Ok::<_, Infallible>(response);
                    }
                    if request.uri().path() == crate::edge::HEALTH_PATH {
                        return Ok(crate::edge::health_response(routing.is_ready()));
                    }
                    Ok(gateway.handle(request, client).await)
                }
            });
            let _ = builder
                .serve_connection_with_upgrades(
                    TokioIo::new(tls),
                    TowerToHyperService::new(service),
                )
                .await;
        });
    }
}

pub(crate) async fn serve_http(
    listener: TcpListener,
    routing: Arc<Routing>,
    mut stop: watch::Receiver<bool>,
) {
    if let Ok(address) = listener.local_addr() {
        tracing::info!(%address, "HTTP listener (ACME challenges, redirect to HTTPS)");
    }
    let connections = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => continue,
            },
            _ = stop.changed() => return,
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            continue;
        };
        let routing = Arc::clone(&routing);
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let response = http_response(&request, &routing);
                async move { Ok::<_, Infallible>(response) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn http_response<B>(request: &Request<B>, routing: &Routing) -> Response<Full<Bytes>> {
    let text = |status: StatusCode, body: String| {
        let mut response = Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        response
    };
    let path = request.uri().path();
    if let Some(token) = path.strip_prefix(ACME_PREFIX) {
        return match routing.acme_response(token) {
            Some(key_authorization) => text(StatusCode::OK, key_authorization),
            None => text(StatusCode::NOT_FOUND, "not found\n".into()),
        };
    }
    // Only a valid host name goes into the Location header (no header injection, no open redirect
    // to arbitrary syntax); the port is dropped, HTTPS is expected on 443.
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name))
        .and_then(opngw_core::config::normalize_host)
        .filter(|h| !h.starts_with("*."));
    let Some(host) = host else {
        return text(StatusCode::BAD_REQUEST, "missing or invalid host\n".into());
    };
    let target = request
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    match http::HeaderValue::try_from(format!("https://{host}{target}")) {
        Ok(location) => {
            let mut response = text(StatusCode::PERMANENT_REDIRECT, String::new());
            response.headers_mut().insert(header::LOCATION, location);
            response
        }
        Err(_) => text(StatusCode::BAD_REQUEST, "invalid request target\n".into()),
    }
}

/// Admin endpoint: `/metrics`, `/healthz`, `/readyz`. Plain HTTP/1.1 – bind it internally only.
pub(crate) async fn serve_admin(
    listener: TcpListener,
    metrics: Arc<Metrics>,
    ready: impl Fn() -> bool + Clone + Send + Sync + 'static,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => continue,
            },
            _ = stop.changed() => return,
        };
        let metrics = Arc::clone(&metrics);
        let ready = ready.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let metrics = Arc::clone(&metrics);
                let ready = ready();
                async move { Ok::<_, Infallible>(admin_response(request.uri().path(), &metrics, ready)) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn admin_response(path: &str, metrics: &Metrics, ready: bool) -> Response<Full<Bytes>> {
    let (status, content_type, body) = match path {
        "/metrics" => (
            StatusCode::OK,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
            metrics.encode(),
        ),
        "/healthz" => (StatusCode::OK, "text/plain", "ok\n".to_owned()),
        // Not ready until a configuration is active (file or first snapshot from the sync API).
        "/readyz" if ready => (StatusCode::OK, "text/plain", "ok\n".to_owned()),
        "/readyz" => (
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            "not ready\n".to_owned(),
        ),
        _ => (
            StatusCode::NOT_FOUND,
            "text/plain",
            "not found\n".to_owned(),
        ),
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static(content_type),
    );
    response
}

/// A TLS-ALPN-01 validation: the handshake is the answer (RFC 8737 §3), no HTTP follows.
pub(crate) fn acme_validation<IO>(tls: &tokio_rustls::server::TlsStream<IO>) -> bool {
    tls.get_ref().1.alpn_protocol() == Some(crate::certs::ACME_TLS_ALPN)
}
