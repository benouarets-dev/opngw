//! Startup of the management API: store, WebAuthn, setup token, HTTP(S) listener.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;

use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use webauthn_rs::WebauthnBuilder;

use crate::api::{self, AppState};
use crate::auth::{Ceremonies, Token};
use crate::config::{ControlConfig, TlsFiles};
use crate::domain::Surface;
use crate::store::{ConfigStore, SqliteStore, Store};
use crate::sync::{self, Signer, SyncHub, SyncService};
use opngw_pki::vault::Vault;

/// Startup errors.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// Database could not be opened or migrated.
    #[error("database: {0}")]
    Store(#[from] crate::store::StoreError),
    /// WebAuthn relying party could not be configured.
    #[error("webauthn: {0}")]
    Webauthn(String),
    /// TLS material is invalid.
    #[error("tls: {0}")]
    Tls(String),
    /// The listener could not be bound.
    #[error("cannot listen on {0}: {1}")]
    Bind(std::net::SocketAddr, std::io::Error),
    /// The snapshot signing key could not be loaded or created.
    #[error("signing key: {0}")]
    SigningKey(String),
    /// The mail settings are invalid.
    #[error("mail: {0}")]
    Mail(String),
    /// Declared setup keys, CA setup or the sync API certificate failed.
    #[error("bootstrap: {0}")]
    Bootstrap(String),
    /// The push section cannot be used (access token).
    #[error("push: {0}")]
    Push(String),
    /// The registry section cannot be used (password, CA file).
    #[error("registry: {0}")]
    Registry(String),
}

/// Application states of the two API surfaces (ADR-0017). Stores, signer, hub and vault are
/// shared; origin, WebAuthn, ceremonies and the setup token belong to one surface.
#[derive(Debug)]
pub struct States {
    /// Tenant console (public listener).
    pub tenant: Arc<AppState>,
    /// Platform console (private listener).
    pub platform: Arc<AppState>,
    /// The store itself, for the `jobs` lease (ADR-0151).
    pub sql: crate::store::SqlStore,
    /// This instance and whether it runs the background jobs.
    pub leader: Arc<crate::leader::Leader>,
}

fn webauthn(rp_id: &str, origin: &url::Url) -> Result<webauthn_rs::Webauthn, StartError> {
    WebauthnBuilder::new(rp_id, origin)
        .and_then(|b| b.rp_name("opngw").build())
        .map_err(|e| StartError::Webauthn(e.to_string()))
}

/// Directory for tenant exports and imports: `transfers` next to a SQLite database file, else the
/// system's temporary directory.
fn transfer_dir(database: &str) -> std::path::PathBuf {
    database
        .strip_prefix("sqlite://")
        .map(|p| p.split('?').next().unwrap_or(p))
        .filter(|p| !p.is_empty() && *p != ":memory:")
        .and_then(|p| {
            std::path::Path::new(p)
                .parent()
                .map(std::path::Path::to_path_buf)
        })
        .map_or_else(std::env::temp_dir, |dir| dir.join("transfers"))
}

/// The vault of the PKI's master key, if the PKI is configured.
fn vault(config: &ControlConfig) -> Result<Option<Arc<Vault>>, StartError> {
    config
        .pki
        .as_ref()
        .map(|pki| {
            Vault::load_or_create(&pki.master_key)
                .map(Arc::new)
                .map_err(|e| StartError::SigningKey(e.to_string()))
        })
        .transpose()
}

/// The WebAuthn relying party id: configured, or the host of the public origin.
fn rp_id(config: &ControlConfig) -> Result<String, StartError> {
    match &config.rp_id {
        Some(rp_id) => Ok(rp_id.clone()),
        None => config
            .public_origin
            .host_str()
            .map(str::to_owned)
            .ok_or_else(|| StartError::Webauthn("public_origin has no host".into())),
    }
}

/// Builds the application states: opens the store and prepares WebAuthn and the setup token.
///
/// # Errors
///
/// Returns an error if the database or the WebAuthn configuration is invalid.
#[allow(clippy::too_many_lines)]
pub async fn state(config: &ControlConfig) -> Result<States, StartError> {
    let store = Arc::new(
        SqliteStore::open_with(
            &config.database.url,
            config.database.max_connections.unwrap_or(16),
        )
        .await?,
    );
    let signer =
        Arc::new(Signer::load_or_create(&config.signing_key).map_err(StartError::SigningKey)?);
    tracing::info!(public_key = %signer.public_key(), "snapshot signing key loaded");
    let fingerprint = settings_fingerprint(config, &signer)
        .map_err(|e| StartError::Store(crate::store::StoreError::Invalid(e)))?;
    let latest =
        republish_if_settings_changed(store.as_ref(), &signer, config, &fingerprint).await?;
    let hub = Arc::new(SyncHub::new(latest).with_rollout(config.rollout.clone()));
    let rp_id = rp_id(config)?;

    match ensure_setup_token(store.as_ref()).await? {
        SetupToken::Created(secret) => {
            // Logged once, when it is created: whoever can read the server log may set up the
            // installation. Only its hash is stored, so later starts cannot print it again.
            tracing::warn!(
                setup_token = %secret,
                "no users yet – open the platform console and complete the setup with this one-time token"
            );
        }
        SetupToken::Pending(created_at) => tracing::warn!(
            created_at = %crate::clock::format(created_at),
            "no users yet – complete the setup with the setup token logged when it was created, \
             or print a fresh one with `opngw-control setup-token --rotate`"
        ),
        SetupToken::NotNeeded => {}
    }
    let vault = vault(config)?;
    let acme_wake = Arc::new(tokio::sync::Notify::new());
    let mail = mailer(config)?;
    let email = email(config, &store, vault.as_ref())?;
    let billing = Arc::new(crate::billing::Billing::new(
        store.clone(),
        vault.clone(),
        crate::billing::Endpoints::default(),
        &config.origin(),
    ));
    let oidc = crate::sso::oidc::Client::default();
    // One hub each for both surfaces: the tenant API wakes the nodes the sync API serves.
    let runner_hub = Arc::<crate::runner::RunnerHub>::default();
    runner_hub.browsers.configure(&config.origin(), &signer);
    let storage_hub = Arc::new(crate::storage::StorageHub::new(config.storage.params()));
    let database_hub = Arc::<crate::databases::DatabaseHub>::default();
    let registry = config
        .registry
        .as_ref()
        .map(crate::registry::Registry::new)
        .transpose()
        .map_err(StartError::Registry)?;
    // The relay installation key lives next to the signing key unless configured (ADR-0163 §3).
    let mut push = config.push.clone();
    if push.relay.installation_key_file.is_none() {
        push.relay.installation_key_file =
            Some(config.signing_key.with_file_name("push-relay.key"));
    }
    let apps = Arc::new(
        crate::apps::Apps::new(store.clone(), &push)
            .map_err(StartError::Push)?
            .with_platform_origin(config.platform_origin())
            .with_mfa_required(config.mfa.required_for_admins),
    );
    let updates = Arc::new(crate::updates::Updates::new(
        config.updates.clone(),
        store.clone(),
    ));
    let realtime = Arc::new(crate::realtime::Realtime::new(config.realtime.clone()));
    let make = |surface: Surface, origin: String, webauthn| {
        Arc::new(AppState {
            realtime: Arc::clone(&realtime),
            analytics_engine: config.analytics_engine,
            config: store.clone(),
            pki: store.clone(),
            acme: store.clone(),
            infrastructure: store.clone(),
            secrets: store.clone(),
            applications: store.clone(),
            hosting: store.clone(),
            github: store.clone(),
            hosting_config: config.hosting.clone(),
            runners: store.clone(),
            runner_hub: Arc::clone(&runner_hub),
            storage: store.clone(),
            storage_hub: Arc::clone(&storage_hub),
            databases: store.clone(),
            database_hub: Arc::clone(&database_hub),
            transfer: store.clone(),
            transfer_dir: transfer_dir(&config.database.url),
            acme_wake: Arc::clone(&acme_wake),
            acme_enabled: config.acme.is_some(),
            dns_webhooks: config
                .acme
                .as_ref()
                .map_or_else(Vec::new, crate::config::AcmeConfig::webhook_prefixes),
            dns_technitium: config.dns.technitium.prefixes(),
            trusted_domains: config.domains.suffixes(),
            acme_server: store.clone(),
            sso: store.clone(),
            realms: store.clone(),
            realm_orgs: store.clone(),
            realm_attributes: store.clone(),
            realm_federation: store.clone(),
            realm_sso: store.clone(),
            realm_ceremonies: api::login::Ceremonies::default(),
            login: login_settings(config),
            mail: mail.clone(),
            email: email.clone(),
            billing: Arc::clone(&billing),
            scim: store.clone(),
            oidc: oidc.clone(),
            dns: Arc::new(crate::domains::SystemDns),
            vault: vault.clone(),
            pki_public_url: config
                .pki
                .as_ref()
                .and_then(|p| p.public_url.as_ref())
                .map(|u| u.as_str().trim_end_matches('/').to_owned()),
            signer: Arc::clone(&signer),
            hub: Arc::clone(&hub),
            store: store.clone(),
            webauthn,
            ceremonies: Ceremonies::default(),
            origin,
            tenant_origin: config.origin(),
            surface,
            sessions: config.sessions.clone(),
            organizations: config.organizations,
            registry: registry.clone(),
            registry_store: store.clone(),
            apps: Arc::clone(&apps),
            updates: Arc::clone(&updates),
        })
    };
    Ok(States {
        sql: (*store).clone(),
        leader: {
            let leader = crate::leader::Leader::new(crate::leader::default_name());
            let _ = leader.settings.set(fingerprint);
            leader
        },
        tenant: make(
            Surface::Tenant,
            config.origin(),
            webauthn(&rp_id, &config.public_origin)?,
        ),
        // The installation is set up in the platform console only.
        platform: make(
            Surface::Platform,
            config.platform_origin(),
            webauthn(&rp_id, &config.platform.public_origin)?,
        ),
    })
}

/// The setup token after a start of `opngw-control`.
#[derive(Debug)]
pub enum SetupToken {
    /// The installation has users; no setup is possible.
    NotNeeded,
    /// A new token (the plaintext, shown exactly once).
    Created(String),
    /// The token created at this time is still valid (only its hash is stored).
    Pending(time::OffsetDateTime),
}

/// Creates the one-time setup token of an installation without users, unless one is pending:
/// the token survives restarts (automatic updates restart the control plane) until the first
/// user exists, and only its SHA-256 is stored.
///
/// # Errors
///
/// Returns an error if the database cannot be read or written.
pub async fn ensure_setup_token(store: &dyn Store) -> Result<SetupToken, crate::store::StoreError> {
    if store.user_count().await? != 0 {
        return Ok(SetupToken::NotNeeded);
    }
    if let Some((_, created_at)) = store.setup_token().await? {
        return Ok(SetupToken::Pending(created_at));
    }
    let token = Token::generate();
    store.replace_setup_token(&token.hash).await?;
    Ok(SetupToken::Created(token.secret))
}

/// Replaces the pending setup token by a new one and returns its plaintext
/// (`opngw-control setup-token --rotate`); the old token stops working at once, also in a
/// running control plane.
///
/// # Errors
///
/// Returns an error if the installation already has users or the database cannot be written.
pub async fn rotate_setup_token(store: &dyn Store) -> Result<String, crate::store::StoreError> {
    let token = Token::generate();
    store.replace_setup_token(&token.hash).await?;
    Ok(token.secret)
}

/// Marks an unchanged snapshot in [`republish_if_settings_changed`] (aborts its transaction).
const UNCHANGED: &str = "snapshot unchanged";

/// Fingerprint of what `config`'s settings contribute to the routing snapshot (platform routes,
/// `[realtime]`, the sign-in upstream …): the hex SHA-256 of the snapshot of an empty store.
///
/// # Errors
///
/// Returns the message of an invalid configuration.
pub fn settings_fingerprint(config: &ControlConfig, signer: &Signer) -> Result<String, String> {
    let upstream = login_settings(config).upstream;
    let snapshot = signer.sign(&crate::gateway::merge(
        0,
        &crate::gateway::SnapshotInput::default(),
        &upstream,
    )?)?;
    Ok(snapshot.sha256.iter().fold(String::new(), |mut hex, b| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

/// The latest signed snapshot, republished as a new version when this start's settings change
/// what it would contain: nodes resume from the version they know, so without a new version they
/// would keep routing by the previous settings until the next configuration change.
///
/// Several instances (ADR-0153) must not take turns: the snapshot is republished only when its
/// bytes differ and every other live instance reports the same settings fingerprint; otherwise
/// the instance warns and serves the stored version (the last instance of a rolling change
/// publishes).
async fn republish_if_settings_changed(
    store: &SqliteStore,
    signer: &Arc<Signer>,
    config: &ControlConfig,
    fingerprint: &str,
) -> Result<Option<crate::gateway::SignedSnapshot>, StartError> {
    let Some(latest) = store.latest_snapshot().await? else {
        return Ok(None);
    };
    let login = login_settings(config).upstream;
    let current = signer
        .sign(
            &crate::gateway::merge(
                latest.version,
                &store.current_snapshot_input().await?,
                &login,
            )
            .map_err(crate::store::StoreError::Invalid)?,
        )
        .map_err(crate::store::StoreError::Invalid)?;
    if current.bytes == latest.bytes {
        return Ok(Some(latest));
    }
    let since = crate::clock::now() - time::Duration::seconds(45);
    let others: Vec<String> = store
        .control_instances(since)
        .await?
        .into_iter()
        .filter(|i| i.settings_sha.as_deref().is_some_and(|s| s != fingerprint))
        .map(|i| i.name)
        .collect();
    if !others.is_empty() {
        tracing::warn!(
            instances = ?others,
            "control.toml settings differ from the running control plane instances: the routing \
             snapshot is not republished; give every instance the same settings"
        );
        return Ok(Some(latest));
    }
    let key = Arc::clone(signer);
    let previous = latest.clone();
    let build = move |version: u64, input: &crate::gateway::SnapshotInput| {
        // Another instance may have published in between: compare with what is stored now.
        let same = key.sign(&crate::gateway::merge(previous.version, input, &login)?)?;
        if same.bytes == previous.bytes {
            return Err(UNCHANGED.to_owned());
        }
        key.sign(&crate::gateway::merge(version, input, &login)?)
    };
    match store.publish(&build, None).await {
        Ok(published) => {
            tracing::info!(
                version = published.version,
                "settings changed the routing snapshot: republished"
            );
            Ok(Some(published))
        }
        Err(crate::store::StoreError::Invalid(reason)) if reason == UNCHANGED => Ok(Some(latest)),
        Err(err) => {
            // The previous version still routes; the next configuration change publishes.
            tracing::warn!(error = %err, "cannot republish for changed settings");
            Ok(Some(latest))
        }
    }
}

fn login_settings(config: &ControlConfig) -> api::login::LoginSettings {
    let mut settings =
        config
            .login
            .as_ref()
            .map_or_else(Default::default, |l| api::login::LoginSettings {
                enabled: true,
                allow_localhost: l.allow_localhost,
                oidc_upstream_hosts: l.oidc_upstream_hosts.clone(),
                upstream: crate::gateway::LoginUpstream {
                    targets: l.upstream.clone(),
                    tls: l.upstream_tls,
                    platform_routes: Vec::new(),
                    public_buckets: None,
                    s3_host: None,
                },
            });
    settings
        .upstream
        .platform_routes
        .clone_from(&config.platform_routes);
    // The Stream host (ADR-0131 §6): playback, upload URLs and the job API, cached.
    if let Some(stream) = config.hosting.as_ref().and_then(|h| h.stream.as_ref())
        && let Some(host) = &stream.host
    {
        settings
            .upstream
            .platform_routes
            .push(crate::config::PlatformRoute {
                host: host.clone(),
                prefix: "/".into(),
                upstream: stream.upstream.clone(),
                upstream_tls: false,
                max_body_bytes: Some((crate::stream::MAX_CHUNK as u64) + (1 << 20)),
                timeout_ms: Some(300_000),
                cache: true,
            });
    }
    // The challenges host (ADR-0160): the widget script, its iframe and siteverify, not cached
    // except the script (its own Cache-Control).
    if let Some(challenges) = config.hosting.as_ref().and_then(|h| h.challenges.as_ref())
        && let Some(host) = &challenges.host
    {
        settings
            .upstream
            .platform_routes
            .push(crate::config::PlatformRoute {
                host: host.clone(),
                prefix: "/".into(),
                upstream: challenges.upstream.clone(),
                upstream_tls: false,
                max_body_bytes: Some(64 * 1024),
                timeout_ms: Some(30_000),
                cache: true,
            });
    }
    // The public realtime API under the API host (ADR-0155 addendum 2026-12-06): HTTP and the
    // meeting join WebSocket to the realtime listener; the host's other paths stay as they are.
    settings
        .upstream
        .platform_routes
        .extend(config.realtime.platform_routes());
    settings.upstream.public_buckets = config
        .hosting
        .as_ref()
        .and_then(crate::config::HostingConfig::public_buckets);
    // Buckets' CORS rules ride on the S3 endpoint's platform route (ADR-0127 addendum).
    settings.upstream.s3_host = config
        .hosting
        .as_ref()
        .and_then(|h| h.storage_endpoint.as_deref())
        .and_then(|e| e.parse::<hyper::Uri>().ok())
        .and_then(|u| u.host().map(str::to_ascii_lowercase));
    settings
}

/// The queue of mails, if a mail server is configured.
fn mailer(config: &ControlConfig) -> Result<Option<crate::mail::Mailer>, StartError> {
    let Some(settings) = &config.mail else {
        return Ok(None);
    };
    let smtp = crate::mail::Smtp::new(settings).map_err(StartError::Mail)?;
    Ok(Some(crate::mail::Mailer::start(Arc::new(smtp))))
}

/// The email service (ADR-0108), if `[email]` is configured; the relay client or the own MTA
/// (ADR-0123) is created now, connections only when messages go out.
fn email(
    config: &ControlConfig,
    store: &Arc<SqliteStore>,
    vault: Option<&Arc<Vault>>,
) -> Result<Option<Arc<crate::email::Email>>, StartError> {
    let Some(settings) = &config.email else {
        return Ok(None);
    };
    let vault = vault.ok_or_else(|| StartError::Mail("[email] requires [pki]".into()))?;
    let hello = settings
        .helo
        .clone()
        .or_else(|| config.public_origin.host_str().map(str::to_owned))
        .unwrap_or_else(|| "localhost".into());
    // The relay (ADR-0108) or opngw's own MTA (ADR-0123).
    let mut email = match (settings.mode(), &settings.relay) {
        (crate::email::mta::Mode::Relay, Some(relay)) => {
            let relay = crate::mail::Relay::new(relay, &hello).map_err(StartError::Mail)?;
            crate::email::Email::new(
                settings.clone(),
                store.clone(),
                Arc::clone(vault),
                Arc::new(crate::domains::SystemDns),
                Arc::new(relay),
            )
        }
        (crate::email::mta::Mode::Relay, None) => {
            return Err(StartError::Mail(
                "email.delivery.mode \"relay\" needs [email.relay]".into(),
            ));
        }
        (crate::email::mta::Mode::Direct, _) => {
            let mta = crate::email::mta::Mta::from_config(settings.delivery_settings(), &hello)
                .map_err(StartError::Mail)?;
            tracing::info!(helo = %hello, "email leaves through opngw's own MTA (direct delivery)");
            crate::email::Email::new(
                settings.clone(),
                store.clone(),
                Arc::clone(vault),
                Arc::new(crate::domains::SystemDns),
                Arc::new(mta.clone()),
            )
            .with_mta(mta)
        }
    }
    .with_origin(config.public_origin.as_str());
    // Inbound mail through the edges (ADR-0111).
    if let Some(routing) = &settings.routing {
        email = email.with_routing(crate::email::routing::Routing::new(
            routing.clone(),
            store.clone(),
            Arc::new(crate::domains::SystemDns),
        ));
    }
    Ok(Some(Arc::new(email)))
}

fn tls_acceptor(files: &TlsFiles) -> Result<TlsAcceptor, StartError> {
    let tls = |e: &dyn std::fmt::Display| StartError::Tls(e.to_string());
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| tls(&e))?;
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|e| tls(&e))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls(&e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| tls(&e))?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

pub(crate) fn auto_acceptor(cert: Arc<crate::bootstrap::SyncCert>) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = match rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
    {
        Ok(builder) => builder,
        Err(_) => rustls::ServerConfig::builder(),
    };
    let mut server = builder.with_no_client_auth().with_cert_resolver(cert);
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(server))
}

/// Background jobs of the control plane: staged rollouts, audit checkpoints, retention, log
/// export and the ACME client.
/// With several instances on PostgreSQL every instance follows the snapshots, the rollout and
/// the hub changes of the others (ADR-0153); nothing on SQLite.
fn spawn_cluster(
    config: &ControlConfig,
    state: &Arc<AppState>,
    states: &States,
    stop_rx: &watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    (states.sql.engine() == crate::store::db::Engine::Postgres).then(|| {
        let url = crate::store::postgres_url(&config.database.url).ok();
        tokio::spawn(crate::cluster::run(
            states.sql.clone(),
            Arc::clone(&state.config),
            crate::cluster::Hubs {
                sync: Arc::clone(&state.hub),
                runner: Arc::clone(&state.runner_hub),
                storage: Arc::clone(&state.storage_hub),
                database: Arc::clone(&state.database_hub),
            },
            Arc::clone(&states.leader),
            url,
            stop_rx.clone(),
        ))
    })
}

fn spawn_jobs(
    state: &Arc<AppState>,
    config: &ControlConfig,
    stop_rx: &watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut jobs = vec![
        tokio::spawn(crate::sync::rollout(
            Arc::clone(&state.hub),
            Arc::clone(&state.config),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::audit::run_checkpoints(
            Arc::clone(&state.store),
            Arc::clone(&state.signer),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::retention::run(
            Arc::clone(&state.config),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::export::run(Arc::clone(state), stop_rx.clone())),
        // Analytics Engine retention (ADR-0140 §5).
        tokio::spawn(crate::analytics_engine::run_retention(
            Arc::clone(state),
            stop_rx.clone(),
        )),
        // Replica sets of the buckets (ADR-0139).
        tokio::spawn(crate::storage::run_placement(
            Arc::clone(&state.storage),
            Arc::clone(&state.storage_hub),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::hosting::run(Arc::clone(state), stop_rx.clone())),
        // Realtime database changes: the tails, on control planes with a realtime listener
        // (ADR-0170 §5).
        tokio::spawn(crate::realtime_changes::tail::run(
            Arc::clone(state),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::apps::run(Arc::clone(state), stop_rx.clone())),
        tokio::spawn(crate::mfa::run_live_activities(
            Arc::clone(state),
            stop_rx.clone(),
        )),
        // Rotated environment ACME keys at the end of their grace (ADR-0162 §3).
        tokio::spawn(crate::acme_server::run_retirement(
            Arc::clone(state),
            stop_rx.clone(),
        )),
        tokio::spawn(crate::billing::run(Arc::clone(state), stop_rx.clone())),
        tokio::spawn(crate::provisioning::run(Arc::clone(state), stop_rx.clone())),
        // Domains below `[domains] trusted_suffixes` (ADR-0115 §5).
        tokio::spawn(api::domain_trust::run(Arc::clone(state), stop_rx.clone())),
        // Scheduled deletions of tenants and organizations (ADR-0164 addendum).
        tokio::spawn(api::deletions::run(Arc::clone(state), stop_rx.clone())),
        // Pipelines roll staged records into their sinks (ADR-0159 §4).
        crate::pipelines::spawn(state, stop_rx.clone()),
        tokio::spawn(crate::stream::worker::run(
            Arc::clone(state),
            stop_rx.clone(),
        )),
        // Domain verification records opngw published (ADR-0115).
        tokio::spawn(api::dns_records::run(Arc::clone(state), stop_rx.clone())),
        tokio::spawn(crate::updates::run(
            Arc::clone(&state.updates),
            stop_rx.clone(),
        )),
        tokio::spawn(api::login::run_purge(
            Arc::clone(&state.realms),
            stop_rx.clone(),
        )),
    ];
    if let Some(email) = &state.email {
        jobs.push(tokio::spawn(crate::email::run(
            Arc::clone(email),
            stop_rx.clone(),
        )));
        // SMTP submission (ADR-0108 §10).
        if let Some(submission) = email.config.submission.clone() {
            let backend = Arc::new(crate::email::submission::ControlBackend(Arc::clone(state)));
            let stop = stop_rx.clone();
            jobs.push(tokio::spawn(async move {
                match crate::email::submission::serve(submission, backend, stop).await {
                    Ok(listeners) => {
                        for listener in listeners {
                            let _ = listener.await;
                        }
                    }
                    Err(error) => tracing::error!(%error, "SMTP submission did not start"),
                }
            }));
        }
    }
    if let Some(acme) = config.acme.clone() {
        jobs.push(tokio::spawn(crate::acme::run(
            Arc::clone(state),
            acme,
            stop_rx.clone(),
        )));
    }
    jobs
}

/// Where nodes ship backups (ADR-0067, ADR-0069): `[hosting] backup_endpoint` with the vault.
fn backup_target(state: &AppState) -> Option<crate::databases::BackupTarget> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
        .zip(state.vault.clone())
        .map(|(endpoint, vault)| crate::databases::BackupTarget {
            endpoint,
            storage: Arc::clone(&state.storage),
            vault,
        })
}

/// The sync API with the runner (ADR-0053), storage (ADR-0061) and database (ADR-0065) APIs next
/// to it.
fn sync_service(state: &Arc<AppState>) -> SyncService {
    SyncService::new(
        Arc::clone(&state.config),
        Arc::clone(&state.hub),
        Arc::clone(&state.signer),
    )
    .with_login(state.login.upstream.clone())
    .with_scale(Arc::clone(state))
    .with_pki_opt(state.vault.clone().map(|vault| crate::sync::NodePki {
        store: Arc::clone(&state.pki),
        vault,
        revocation: crate::api::revocation_urls(
            state.pki_public_url.as_deref(),
            crate::api::TENANT_CA,
        ),
        acme: Arc::clone(&state.acme),
    }))
    .with_runner(
        crate::runner::RunnerService::new(
            Arc::clone(&state.config),
            Arc::clone(&state.runners),
            Arc::clone(&state.runner_hub),
            Arc::clone(&state.signer),
        )
        .with_secrets(Arc::clone(&state.hosting), state.vault.clone())
        .with_backup(backup_target(state))
        .with_object_backups(state.hosting_config.as_ref().map_or_else(
            || {
                Some(time::Duration::minutes(i64::from(
                    crate::config::OBJECTS_BACKUP_MINUTES,
                )))
            },
            crate::config::HostingConfig::objects_backup_interval,
        ))
        .with_postgres_jobs(Arc::clone(&state.databases))
        .with_identities(Arc::clone(&state.pki), state.vault.clone())
        .with_alerts(Arc::clone(&state.store), state.mail.clone())
        .with_repository_ca(
            state
                .hosting_config
                .as_ref()
                .and_then(|h| h.repository_ca_file.clone()),
        )
        .with_internal_dns(
            state
                .hosting_config
                .as_ref()
                .map(|h| h.internal_dns.clone()),
            state
                .email
                .as_ref()
                .is_some_and(|e| e.config.submission.is_some()),
        )
        .with_bindings(
            state
                .hosting_config
                .as_ref()
                .and_then(|h| h.bindings.as_ref())
                .zip(state.vault.clone())
                .map(|(b, vault)| {
                    crate::runner::Bindings::new(b.address.clone(), Arc::clone(&state.pki), vault)
                        .with_secrets(Arc::clone(&state.hosting), Arc::clone(&state.storage))
                }),
        ),
    )
    .with_storage(
        crate::storage::StorageService::new(
            Arc::clone(&state.config),
            Arc::clone(&state.storage),
            Arc::clone(&state.storage_hub),
            state.vault.clone(),
        )
        .with_quota(
            state
                .hosting_config
                .as_ref()
                .and_then(|h| h.storage_quota_bytes),
        ),
    )
    .with_databases(
        crate::databases::DatabaseService::new(
            Arc::clone(&state.config),
            Arc::clone(&state.databases),
            Arc::clone(&state.database_hub),
        )
        .with_backup(backup_target(state))
        .with_editor(state.vault.clone().map(|vault| crate::databases::Editor {
            storage: Arc::clone(&state.storage),
            vault,
        }))
        .with_replication(state.vault.clone().map(|vault| crate::databases::Editor {
            storage: Arc::clone(&state.storage),
            vault,
        })),
    )
}

/// Serves the tenant and the platform API until `shutdown` completes.
///
/// # Errors
///
/// Returns an error if TLS material is invalid or a listener cannot be bound.
#[allow(clippy::too_many_lines)]
pub async fn serve(
    config: &ControlConfig,
    states: States,
    shutdown: impl Future<Output = ()>,
) -> Result<(), StartError> {
    let state = &states.platform;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    crate::bootstrap::run(config, state)
        .await
        .map_err(StartError::Bootstrap)?;
    let mut renew_task = None;
    let sync_task = if let Some(sync_config) = &config.sync {
        let acceptor = if let Some(files) = &sync_config.tls {
            tls_acceptor(files)?
        } else {
            let cert = crate::bootstrap::SyncCert::new(state, sync_config)
                .await
                .map_err(StartError::Bootstrap)?;
            renew_task = Some(tokio::spawn(Arc::clone(&cert).renew(
                Arc::clone(state),
                sync_config.clone(),
                stop_rx.clone(),
            )));
            auto_acceptor(cert)
        };
        let listener = TcpListener::bind(sync_config.address)
            .await
            .map_err(|e| StartError::Bind(sync_config.address, e))?;
        tracing::info!(address = %sync_config.address, "sync API listening");
        let service = sync_service(state);
        Some(tokio::spawn(sync::serve(
            listener,
            acceptor,
            service,
            stop_rx.clone(),
        )))
    } else {
        tracing::warn!("no [sync] section: deployments are stored but not distributed to nodes");
        None
    };

    let cluster = spawn_cluster(config, state, &states, &stop_rx);
    // Only the holder of the `jobs` lease runs the background jobs (ADR-0151).
    let jobs = {
        let (state, config) = (Arc::clone(state), config.clone());
        tokio::spawn(crate::leader::supervise(
            states.sql.clone(),
            Arc::clone(&states.leader),
            stop_rx.clone(),
            move |stop| spawn_jobs(&state, &config, stop),
        ))
    };

    let tenant = listen(
        config.listener.address,
        config.listener.tls.as_ref(),
        "tenant",
    )
    .await?;
    let platform = listen(
        config.platform.address,
        config.platform.tls.as_ref(),
        "platform",
    )
    .await?;
    let surfaces = [
        spawn_login(config, &states.tenant, &stop_rx).await?,
        spawn_registry(config, &states.tenant, &stop_rx).await?,
        spawn_bindings_api(config, &states.tenant, &stop_rx).await?,
        spawn_stream_host(config, &states.tenant, &stop_rx).await?,
        spawn_challenges_host(config, &states.tenant, &stop_rx).await?,
        spawn_realtime(config, &states.tenant, &stop_rx).await?,
        spawn_acme_directory(config, &states.tenant, &stop_rx).await?,
    ];
    let tenant_task = tokio::spawn(serve_http(
        tenant.0,
        tenant.1,
        api::router(Arc::clone(&states.tenant)),
        stop_rx.clone(),
    ));
    let platform_task = tokio::spawn(serve_http(
        platform.0,
        platform.1,
        api::router(Arc::clone(&states.platform)),
        stop_rx,
    ));

    shutdown.await;
    let _ = stop_tx.send(true);
    let _ = tenant_task.await;
    let _ = platform_task.await;
    for task in surfaces.into_iter().flatten() {
        let _ = task.await;
    }
    if let Some(task) = renew_task {
        task.abort();
    }
    if let Some(cluster) = cluster {
        let _ = cluster.await;
    }
    // The supervisor stops the jobs and releases the lease; abort what hangs.
    let jobs_abort = jobs.abort_handle();
    if tokio::time::timeout(std::time::Duration::from_secs(10), jobs)
        .await
        .is_err()
    {
        jobs_abort.abort();
    }
    if let Some(task) = sync_task {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
    }
    tracing::info!("management API stopped");
    Ok(())
}

/// The sign-in API of user directories, if it is configured.
async fn spawn_login(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(login) = &config.login else {
        return Ok(None);
    };
    let (listener, acceptor) = listen(login.address, login.tls.as_ref(), "login").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        acceptor,
        api::login::router(Arc::clone(state)),
        stop_rx.clone(),
    ))))
}

/// The registry listener (ADR-0077), if it is configured.
async fn spawn_registry(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(registry) = &config.registry else {
        return Ok(None);
    };
    let (listener, acceptor) = listen(registry.address, registry.tls.as_ref(), "registry").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        acceptor,
        crate::registry::router(Arc::clone(state)),
        stop_rx.clone(),
    ))))
}

/// The platform ACME directory (ADR-0114), if it is configured.
async fn spawn_acme_directory(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(directory) = &config.acme_directory else {
        return Ok(None);
    };
    let listener = TcpListener::bind(directory.address)
        .await
        .map_err(|e| StartError::Bind(directory.address, e))?;
    crate::acme_server::platform::serve(
        Arc::clone(state),
        directory.clone(),
        listener,
        stop_rx.clone(),
    )
    .await
    .map(Some)
    .map_err(StartError::Bootstrap)
}

/// The bindings API for the gateways (ADR-0091), if it is configured.
async fn spawn_bindings_api(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(address) = config
        .hosting
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
        .and_then(|b| b.control_listen)
    else {
        return Ok(None);
    };
    let (listener, _) = listen(address, None, "bindings").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        None,
        api::workflow_bindings::router(Arc::clone(state))
            .merge(api::email_bindings::router(Arc::clone(state)))
            .merge(api::image_bindings::router(Arc::clone(state)))
            .merge(api::stream_bindings::router(Arc::clone(state)))
            .merge(api::realtime_bindings::router(Arc::clone(state))),
        stop_rx.clone(),
    ))))
}

/// The Stream host for the gateways (`[hosting.stream] listen`, ADR-0131 addendum 2026-12-06),
/// if it is configured.
/// The public realtime API's own listener (`[realtime] listen`, ADR-0155 addendum 2026-12-06).
async fn spawn_realtime(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(address) = config.realtime.listen else {
        return Ok(None);
    };
    let (listener, _) = listen(address, None, "realtime").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        None,
        api::realtime_host_router(Arc::clone(state)),
        stop_rx.clone(),
    ))))
}

/// The challenges host for the gateways (`[hosting.challenges] listen`, ADR-0160), if it is
/// configured.
async fn spawn_challenges_host(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(address) = config
        .hosting
        .as_ref()
        .and_then(|h| h.challenges.as_ref())
        .and_then(|s| s.listen)
    else {
        return Ok(None);
    };
    let Some(router) = api::challenges_host_router(Arc::clone(state)) else {
        return Ok(None);
    };
    let (listener, _) = listen(address, None, "challenges").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        None,
        router,
        stop_rx.clone(),
    ))))
}

async fn spawn_stream_host(
    config: &ControlConfig,
    state: &Arc<AppState>,
    stop_rx: &watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, StartError> {
    let Some(address) = config
        .hosting
        .as_ref()
        .and_then(|h| h.stream.as_ref())
        .and_then(|s| s.listen)
    else {
        return Ok(None);
    };
    let Some(router) = api::stream_host_router(Arc::clone(state)) else {
        return Ok(None);
    };
    let (listener, _) = listen(address, None, "stream").await?;
    Ok(Some(tokio::spawn(serve_http(
        listener,
        None,
        router,
        stop_rx.clone(),
    ))))
}

async fn listen(
    address: std::net::SocketAddr,
    tls: Option<&TlsFiles>,
    surface: &'static str,
) -> Result<(TcpListener, Option<TlsAcceptor>), StartError> {
    let acceptor = tls.map(tls_acceptor).transpose()?;
    let listener = TcpListener::bind(address)
        .await
        .map_err(|e| StartError::Bind(address, e))?;
    tracing::info!(%address, tls = acceptor.is_some(), surface, "management API listening");
    Ok((listener, acceptor))
}

/// Accepts connections for one API surface until `stop` is set, then drains them (at most 30 s).
pub(crate) async fn serve_http(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    app: Router,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let graceful = GracefulShutdown::new();
    let builder = auto::Builder::new(TokioExecutor::new());
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(_) => continue,
            },
            _ = stop.changed() => break,
        };
        let app = app.clone();
        let builder = builder.clone();
        let acceptor = acceptor.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let service = TowerToHyperService::new(
                app.map_request(|r: hyper::Request<Incoming>| r.map(axum::body::Body::new))
                    .map_err(|e: Infallible| match e {}),
            );
            if let Some(acceptor) = acceptor {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), service);
                    let _ = watcher.watch(conn.into_owned()).await;
                }
            } else {
                let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
                let _ = watcher.watch(conn.into_owned()).await;
            }
        });
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(30), graceful.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock;

    /// A changed `control.toml` (here a platform route) publishes a new version at the next
    /// start; unchanged settings do not, and neither do settings that differ from another live
    /// instance's (ADR-0153; ADR-0155 addendum 2026-12-06).
    #[tokio::test]
    async fn changed_settings_republish_the_snapshot() {
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n";
        let plain = ControlConfig::from_toml(base).unwrap();
        let routed = ControlConfig::from_toml(&format!(
            "{base}[[platform_route]]\nhost = \"console.example.com\"\nupstream = [\"control:3000\"]\n"
        ))
        .unwrap();
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        let signer = Arc::new(Signer::ephemeral());
        let (plain_sha, routed_sha) = (
            settings_fingerprint(&plain, &signer).unwrap(),
            settings_fingerprint(&routed, &signer).unwrap(),
        );
        assert_ne!(plain_sha, routed_sha);
        let start = |config: &ControlConfig, sha: &str| {
            let (store, signer, config, sha) = (
                store.clone(),
                Arc::clone(&signer),
                config.clone(),
                sha.to_owned(),
            );
            async move {
                republish_if_settings_changed(&store, &signer, &config, &sha)
                    .await
                    .unwrap()
                    .map(|s| s.version)
            }
        };
        assert_eq!(
            start(&plain, &plain_sha).await,
            None,
            "nothing published yet"
        );
        let login = login_settings(&plain).upstream;
        let key = Arc::clone(&signer);
        let first = store
            .publish(
                &move |v, input| key.sign(&crate::gateway::merge(v, input, &login)?),
                None,
            )
            .await
            .unwrap()
            .version;
        // A second instance with the same settings starts: nothing to republish.
        let instance = |name: &str, sha: &str| crate::store::ControlInstance {
            id: uuid::Uuid::now_v7(),
            name: name.into(),
            started_at: clock::now(),
            last_seen: clock::now(),
            version: "0".into(),
            address: None,
            settings_sha: Some(sha.into()),
        };
        store
            .heartbeat_instance(&instance("a", &plain_sha))
            .await
            .unwrap();
        assert_eq!(start(&plain, &plain_sha).await, Some(first));
        // Another instance runs different settings: warn, keep the stored version.
        assert_eq!(start(&routed, &routed_sha).await, Some(first));
        // Once every live instance runs the new settings, the last one to start publishes; a
        // later start with the same settings does not publish again.
        store
            .heartbeat_instance(&instance("b", &routed_sha))
            .await
            .unwrap();
        end_instance(&store, "a").await;
        assert_eq!(start(&routed, &routed_sha).await, Some(first + 1));
        assert_eq!(start(&routed, &routed_sha).await, Some(first + 1));
    }

    /// Ends instance `name` (it stopped).
    async fn end_instance(store: &SqliteStore, name: &str) {
        let mut ended = store
            .control_instances(clock::now() - time::Duration::minutes(1))
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.name == name)
            .unwrap();
        ended.last_seen = clock::now() - time::Duration::minutes(5);
        store.heartbeat_instance(&ended).await.unwrap();
    }
}
