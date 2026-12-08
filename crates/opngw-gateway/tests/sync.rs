//! M2 outcome end to end: a route created through the management API is deployed, pushed over the
//! sync API and served by the gateway live; the gateway keeps serving after the control plane is
//! gone, also across a restart (static stability).

// Test helpers abort on setup errors; that is the desired behavior in tests.
// End-to-end scenarios read best as one sequence, even when long.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{Organization, Tenant, User};
use opngw_control::store::{Bootstrap, Session, SqliteStore, Store, StoredPasskey};
use opngw_control::sync::{self, Signer, SyncHub, SyncService};
use opngw_core::config::GatewayConfig;
use opngw_proxy::Server;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "http://localhost:3000";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "opngw-sync-{name}-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn upstream(body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        // A header set by a firewall rule is echoed (firewall test).
                        let tier = req
                            .headers()
                            .get("x-tier")
                            .and_then(|v| v.to_str().ok())
                            .map_or_else(String::new, |v| format!(" tier={v}"));
                        let text = format!("{body} {}{tier}", req.uri().path());
                        // Read the request body like a real application: answering first and
                        // closing with unread data makes Linux reset the connection while the
                        // gateway still writes (EPIPE), which the gateway reports as 502.
                        let _ = req.into_body().collect().await;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// Control plane: management API (in-process router) + sync API on a TLS listener.
struct Control {
    app: axum::Router,
    state: Arc<AppState>,
    session: String,
    tenant: Uuid,
    sync_addr: SocketAddr,
    stop: watch::Sender<bool>,
    /// TXT records for domain verification.
    dns: Arc<opngw_control::domains::StaticDns>,
    /// Mails to the platform admins (runner alerts).
    mails: Arc<opngw_control::mail::Recorder>,
}

async fn control(dir: &Path) -> Control {
    control_with(dir, None).await
}

/// Control plane with a staged rollout policy (ADR-0027).
async fn control_with(dir: &Path, rollout: Option<sync::RolloutPolicy>) -> Control {
    control_inner(dir, rollout, "http://127.0.0.1:9").await
}

/// Control plane whose builds read repositories from `github_api` (a fake GitHub in tests).
async fn control_inner(
    dir: &Path,
    rollout: Option<sync::RolloutPolicy>,
    github_api: &str,
) -> Control {
    control_full(dir, rollout, github_api, None).await
}

/// Control plane with bindings (ADR-0083): `bindings` says where the data services are.
async fn control_full(
    dir: &Path,
    rollout: Option<sync::RolloutPolicy>,
    github_api: &str,
    bindings: Option<opngw_control::config::BindingsConfig>,
) -> Control {
    // Public buckets (ADR-0127) at the bindings' storage node.
    let public_buckets = bindings
        .as_ref()
        .map(|b| opngw_control::gateway::PublicBuckets {
            domain: Some("pub.example.com".into()),
            upstream: vec![b.storage.clone()],
            rate_limit_per_minute: 1200,
        });
    let store = Arc::new(SqliteStore::open("sqlite::memory:").await.unwrap());
    let admin = User {
        id: Uuid::now_v7(),
        email: "admin@example.com".into(),
        display_name: "Admin".into(),
        super_admin: true,
        platform_admin: true,
        sso_idp_id: None,
        created_at: clock::now(),
    };
    let org = Organization {
        id: Uuid::now_v7(),
        name: "Acme".into(),
        slug: "acme".into(),
        created_at: clock::now(),
    };
    let tenant = Tenant {
        id: Uuid::now_v7(),
        organization_id: org.id,
        name: "Default".into(),
        slug: "default".into(),
        created_at: clock::now(),
        region: None,
    };
    let tenant_id = tenant.id;
    store
        .bootstrap(&Bootstrap {
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id: admin.id,
                name: "test".into(),
                credential_id: "x".into(),
                credential: "{}".into(),
                created_at: clock::now(),
                last_used_at: None,
            },
            user: admin.clone(),
            organization: org,
            tenant,
        })
        .await
        .unwrap();
    let token = Token::generate();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: admin.id,
                expires_at: clock::now() + clock::hours(1),
                last_seen_at: clock::now(),
                created_at: clock::now(),
                persistent: false,
                surface: opngw_control::domain::Surface::Platform,
                mfa: None,
            },
            AuditEntry::new(Some(admin.id), "session.create", "test"),
        )
        .await
        .unwrap();

    let hub = Arc::new(SyncHub::new(None).with_rollout(rollout));
    let signer = Arc::new(Signer::ephemeral());
    let origin = url::Url::parse(ORIGIN).unwrap();
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap());
    let dns = Arc::new(opngw_control::domains::StaticDns::default());
    let state = Arc::new(AppState {
        analytics_engine: opngw_control::analytics_engine::AnalyticsEngineConfig::default(),
        realtime: Arc::default(),
        trusted_domains: Vec::new(),
        config: store.clone(),
        pki: store.clone(),
        acme: store.clone(),
        infrastructure: store.clone(),
        secrets: store.clone(),
        applications: store.clone(),
        hosting: store.clone(),
        github: store.clone(),
        hosting_config: Some(opngw_control::config::HostingConfig {
            build_registry: "registry:5000".into(),
            pull_registry: "localhost:5000".into(),
            storage_endpoint: Some("https://s3.example.com".into()),
            database_endpoint: Some("https://db.example.com".into()),
            backup_endpoint: Some("http://storage:9000".into()),
            storage_quota_bytes: None,
            public_buckets: None,
            objects_backup_minutes: None,
            postgres_images: std::collections::BTreeMap::from([(
                "17".to_owned(),
                format!(
                    "docker.io/library/postgres:17-alpine@sha256:{}",
                    "c".repeat(64)
                ),
            )]),
            postgres_domain: None,
            postgres_port: 5432,
            bindings,
            stream: None,
            challenges: None,
            github_api: github_api.into(),
            github_web: github_api.into(),
            github_oidc: github_api.into(),
            internal_dns: opngw_control::internal_dns::InternalDnsConfig::default(),
            sandbox: opngw_control::config::SandboxPolicy::default(),
            memory_reserve_bytes: None,
            dns_target: None,
            dns_addresses: Vec::new(),
            allow_private_repositories: true,
            repository_ca_file: None,
        }),
        runners: store.clone(),
        runner_hub: Arc::default(),
        storage: store.clone(),
        storage_hub: Arc::default(),
        databases: store.clone(),
        database_hub: Arc::default(),
        transfer: store.clone(),
        transfer_dir: std::env::temp_dir(),
        acme_wake: Arc::new(tokio::sync::Notify::new()),
        acme_enabled: true,
        dns_webhooks: vec![hook_prefix()],
        // ADR-0116: the Technitium server of `scripts/technitium-test.sh`, when it runs.
        dns_technitium: technitium_env()
            .into_iter()
            .map(|(url, _)| format!("{url}/"))
            .collect(),
        acme_server: store.clone(),
        sso: store.clone(),
        realms: store.clone(),
        realm_orgs: store.clone(),
        realm_attributes: store.clone(),
        realm_federation: store.clone(),
        realm_sso: store.clone(),
        realm_ceremonies: api::login::Ceremonies::default(),
        login: api::login::LoginSettings {
            enabled: true,
            allow_localhost: true,
            oidc_upstream_hosts: Vec::new(),
            upstream: opngw_control::gateway::LoginUpstream {
                targets: vec!["127.0.0.1:9".into()],
                tls: false,
                platform_routes: Vec::new(),
                public_buckets,
                s3_host: None,
            },
        },
        mail: None,
        email: None,
        billing: Arc::new(opngw_control::billing::Billing::new(
            store.clone(),
            None,
            opngw_control::billing::Endpoints::default(),
            ORIGIN,
        )),
        scim: store.clone(),
        oidc: opngw_control::sso::oidc::Client::default(),
        dns: dns.clone(),
        vault: Some(vault.clone()),
        pki_public_url: Some("https://control.example".into()),
        signer: signer.clone(),
        hub: hub.clone(),
        store: store.clone(),
        webauthn: webauthn_rs::WebauthnBuilder::new("localhost", &origin)
            .unwrap()
            .build()
            .unwrap(),
        ceremonies: Ceremonies::default(),
        origin: ORIGIN.into(),
        tenant_origin: ORIGIN.into(),
        surface: opngw_control::domain::Surface::Platform,
        sessions: SessionConfig::default(),
        organizations: opngw_control::config::OrganizationsConfig::default(),
        registry: None,
        registry_store: store.clone(),
        apps: Arc::new(
            opngw_control::apps::Apps::new(
                store.clone(),
                &opngw_control::config::PushConfig {
                    enabled: false,
                    ..Default::default()
                },
            )
            .unwrap(),
        ),
        updates: Arc::new(opngw_control::updates::Updates::new(None, store.clone())),
    });

    // Sync API with a self-signed certificate; the gateway trusts exactly this certificate.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("sync-ca.pem"), cert.cert.pem()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.cert.der().to_vec())],
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sync_addr = listener.local_addr().unwrap();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(sync::rollout(
        Arc::clone(&hub),
        store.clone(),
        stop_rx.clone(),
    ));
    let mails = Arc::new(opngw_control::mail::Recorder::default());
    let runner = opngw_control::runner::RunnerService::new(
        store.clone(),
        store.clone(),
        Arc::clone(&state.runner_hub),
        Arc::clone(&signer),
    )
    .with_secrets(store.clone(), Some(Arc::clone(&vault)))
    .with_identities(store.clone(), Some(Arc::clone(&vault)))
    .with_alerts(
        store.clone(),
        Some(opngw_control::mail::Mailer::start(mails.clone())),
    )
    .with_backup(Some(opngw_control::databases::BackupTarget {
        endpoint: "http://storage:9000".into(),
        storage: store.clone(),
        vault: Arc::clone(&vault),
    }))
    .with_internal_dns(
        Some(opngw_control::internal_dns::InternalDnsConfig {
            upstreams: vec!["9.9.9.9".into()],
            service_addresses: vec!["10.0.0.2".parse().unwrap()],
            ..opngw_control::internal_dns::InternalDnsConfig::default()
        }),
        true,
    );
    let storage = opngw_control::storage::StorageService::new(
        store.clone(),
        store.clone(),
        Arc::clone(&state.storage_hub),
        Some(Arc::clone(&vault)),
    );
    let service = SyncService::new(store.clone(), hub, signer)
        .with_login(state.login.upstream.clone())
        .with_scale(Arc::clone(&state))
        .with_pki(sync::NodePki {
            store: store.clone(),
            vault: Arc::clone(&vault),
            revocation: opngw_pki::Revocation::default(),
            acme: store.clone(),
        })
        .with_runner(runner)
        .with_storage(storage)
        .with_databases(
            opngw_control::databases::DatabaseService::new(
                store.clone(),
                store.clone(),
                Arc::clone(&state.database_hub),
            )
            .with_backup(Some(opngw_control::databases::BackupTarget {
                endpoint: "http://storage:9000".into(),
                storage: store.clone(),
                vault: Arc::clone(&vault),
            }))
            .with_replication(Some(opngw_control::databases::Editor {
                storage: store.clone(),
                vault: Arc::clone(&vault),
            })),
        );
    tokio::spawn(sync::serve(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        service,
        stop_rx,
    ));

    Control {
        app: api::router(Arc::clone(&state)),
        state,
        dns,
        session: token.secret,
        tenant: tenant_id,
        sync_addr,
        stop,
        mails,
    }
}

async fn call(
    app: &axum::Router,
    session: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("cookie", format!("{SESSION_COOKIE}={session}"))
        .header("origin", ORIGIN);
    let body = match body {
        Some(b) => {
            request = request.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct Gateway {
    addr: SocketAddr,
    http: Option<SocketAddr>,
    edge: Option<SocketAddr>,
    dns: Option<SocketAddr>,
    routing: Arc<opngw_proxy::routing::Routing>,
    admin: SocketAddr,
    root: CertificateDer<'static>,
    _stop: oneshot::Sender<()>,
}

async fn gateway(dir: &Path, control: &Control, signing_key: &str, token: &str) -> Gateway {
    gateway_with(dir, control, signing_key, token, "").await
}

/// Gateway with additional top-level configuration (before the first table).
async fn gateway_with_prelude(
    dir: &Path,
    control: &Control,
    signing_key: &str,
    token: &str,
    prelude: &str,
) -> Gateway {
    gateway_config(dir, control, signing_key, token, prelude, "").await
}

async fn gateway_with(
    dir: &Path,
    control: &Control,
    signing_key: &str,
    token: &str,
    listener_extra: &str,
) -> Gateway {
    gateway_config(dir, control, signing_key, token, "", listener_extra).await
}

async fn gateway_config(
    dir: &Path,
    control: &Control,
    signing_key: &str,
    token: &str,
    prelude: &str,
    listener_extra: &str,
) -> Gateway {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("gw.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("gw-key.pem"), cert.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("node.token"), token).unwrap();
    let d = dir.display();
    let toml = format!(
        r#"
        {prelude}
        [listener]
        address = "127.0.0.1:0"
        tls = {{ cert = "{d}/gw.pem", key = "{d}/gw-key.pem" }}
        {listener_extra}
        [admin]
        address = "127.0.0.1:0"
        [sync]
        endpoint = "https://localhost:{port}"
        ca = "{d}/sync-ca.pem"
        token_file = "{d}/node.token"
        signing_key = "{signing_key}"
        state_dir = "{d}/state"
        "#,
        port = control.sync_addr.port(),
    );
    let server = Server::bind(&GatewayConfig::from_toml(&toml).unwrap())
        .await
        .unwrap();
    let (addr, admin) = (server.local_addr().unwrap(), server.admin_addr().unwrap());
    let http = server.http_addr();
    let edge = server.edge_addr();
    let dns = server.dns_addr();
    let routing = server.routing();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Gateway {
        addr,
        http,
        edge,
        dns,
        routing,
        admin,
        root: cert.cert.der().clone(),
        _stop: tx,
    }
}

async fn get(gw: &Gateway, path: &str) -> (StatusCode, String) {
    get_auth(gw, path, None).await
}

async fn get_auth(gw: &Gateway, path: &str, bearer: Option<&str>) -> (StatusCode, String) {
    let authorization = bearer.map(|token| format!("Bearer {token}"));
    let headers: Vec<(&str, &str)> = authorization
        .iter()
        .map(|value| ("authorization", value.as_str()))
        .collect();
    get_with(gw, path, &headers).await
}

/// GET over TLS 1.3 (rustls client, no ALPN) with extra request headers.
async fn get_with(gw: &Gateway, path: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let (status, _, body) = send_gw(gw, "GET", path, headers, Vec::new()).await;
    (status, body)
}

/// A request over TLS 1.3 to the public listener; returns status, headers and body.
async fn send_gw(
    gw: &Gateway,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let host = headers.iter().find(|(name, _)| *name == "host");
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host.map_or("localhost", |(_, value)| value));
    for (name, value) in headers.iter().filter(|(name, _)| *name != "host") {
        request = request.header(*name, *value);
    }
    let request = request.body(Full::new(Bytes::from(body))).unwrap();
    let response = sender.send_request(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn ready(gw: &Gateway) -> StatusCode {
    let tcp = TcpStream::connect(gw.admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get("/readyz")
        .header("host", "admin")
        .body(Full::<Bytes>::default())
        .unwrap();
    sender.send_request(request).await.unwrap().status()
}

/// Polls until the gateway answers `path` with 200, or panics after 10 s.
async fn eventually_ok(gw: &Gateway, path: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = get(gw, path).await;
        if status == StatusCode::OK {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "{path} still answers {status}: {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `gw` runs the latest published version. Firewall changes deploy on every save
/// (ADR-0082), so the first rule taking effect says nothing about the ones saved after it.
async fn synced(control: &Control, gw: &Gateway) {
    let latest = control.state.hub.status().stable_version;
    let deadline = Instant::now() + Duration::from_secs(10);
    while gw.routing.version() < latest {
        assert!(
            Instant::now() < deadline,
            "gateway at version {}, published {latest}",
            gw.routing.version()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn routes_from_the_console_go_live_and_survive_a_control_plane_outage() {
    let dir = temp_dir("e2e");
    let target = upstream("hello-target").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    // Register the gateway node.
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-1", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    // On subscribe the node reports its identity key; the control plane publishes a version that
    // distributes it, so the gateway becomes ready (without routes yet) and serves its key.
    let deadline = Instant::now() + Duration::from_secs(10);
    while ready(&gw).await != StatusCode::OK {
        assert!(
            Instant::now() < deadline,
            "identity key version not received"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        get(&gw, "/hello/x").await.0,
        StatusCode::NOT_FOUND,
        "nothing deployed yet"
    );
    let (_, nodes) = call(app, session, "GET", "/api/v1/nodes", None).await;
    assert_eq!(
        nodes[0]["reported_version"], 2,
        "node registration (1), identity keys (2)"
    );
    let (_, jwks) = get(&gw, "/.well-known/opngw/jwks.json").await;
    let jwks: Value = serde_json::from_str(&jwks).unwrap();
    assert_eq!(
        jwks["keys"].as_array().unwrap().len(),
        1,
        "own key, distributed once: {jwks}"
    );

    // Create API, pool and route, then deploy.
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "hello" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "hello", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/hello", "pool_id": pool["id"], "access": { "public": true } });
    let (status, _) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, deployed) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");

    let body = eventually_ok(&gw, "/hello/world").await;
    assert_eq!(body, "hello-target /hello/world");
    assert_eq!(ready(&gw).await, StatusCode::OK);

    // A second change arrives live as well.
    let route = json!({ "api_id": api_obj["id"], "prefix": "/second", "pool_id": pool["id"], "strip_prefix": true, "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/second/x").await, "hello-target /x");

    // Rollout status shows the ACK of version 2.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (_, rollout) = call(app, session, "GET", &format!("{base}/rollout"), None).await;
        let node = &rollout["nodes"][0];
        let required = rollout["required_version"].as_u64().unwrap();
        if node["reported_version"].as_u64() >= Some(required) && node["report_ok"] == true {
            assert_eq!(
                required, 4,
                "registration (1), identity keys (2), first deploy (3), second deploy (4)"
            );
            break;
        }
        assert!(Instant::now() < deadline, "no ACK: {rollout}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Control plane outage: the gateway keeps serving …
    control.stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(get(&gw, "/hello/again").await.0, StatusCode::OK);

    // … and a restarted gateway restores the last configuration from disk.
    drop(gw);
    let restarted = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        eventually_ok(&restarted, "/second/y").await,
        "hello-target /y"
    );
}

/// Target that only accepts TLS 1.3 clients with a certificate of the opngw tenant CA.
async fn mtls_target(chain_pem: &str, key_pem: &str, root_pem: &str) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(root_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let client_cn = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first().cloned())
                    .map_or_else(String::new, |der| {
                        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
                        let uris: Vec<String> = cert
                            .subject_alternative_name()
                            .ok()
                            .flatten()
                            .map_or_else(Vec::new, |san| {
                                san.value
                                    .general_names
                                    .iter()
                                    .filter_map(|name| match name {
                                        x509_parser::extensions::GeneralName::URI(uri) => {
                                            Some((*uri).to_owned())
                                        }
                                        _ => None,
                                    })
                                    .collect()
                            });
                        format!("{} uris={}", cert.subject(), uris.join(","))
                    });
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let text = format!("mtls-target {} client={}", req.uri().path(), client_cn);
                    async move { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text)))) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn traffic_to_targets_is_mutually_authenticated() {
    let dir = temp_dir("mtls");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, pki) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED, "{pki}");

    // Target certificate from the tenant CA, issued through the management API.
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let request = json!({ "profile": "server", "common_name": "orders", "names": ["127.0.0.1"] });
    let (status, issued) = call(
        app,
        session,
        "POST",
        &format!("{base}/certificates"),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let target = mtls_target(
        issued["chain_pem"].as_str().unwrap(),
        issued["private_key_pem"].as_str().unwrap(),
        issued["root_pem"].as_str().unwrap(),
    )
    .await;

    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-mtls", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let pool = json!({ "name": "orders", "targets": [target.to_string()], "tls": true,
        "health_check": { "path": "/healthz", "interval_ms": 100 } });
    let (status, pool) = call(app, session, "POST", &format!("{base}/pools"), Some(pool)).await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    let (status, deployed) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");

    let body = eventually_ok(&gw, "/orders/42").await;
    assert!(body.starts_with("mtls-target /orders/42"), "{body}");
    assert!(
        body.contains("CN=opngw gateway gw-mtls"),
        "gateway presented its node client certificate: {body}"
    );
    // Its URI name tells components with `mtls` a gateway (ADR-0162 §3).
    assert!(
        body.contains(&format!(
            "uris=spiffe://opngw/gateway/{}",
            node["node"]["id"].as_str().unwrap()
        )),
        "{body}"
    );
    // The client key was generated on the node and is stored there only.
    let key = std::fs::read_to_string(dir.join("state/upstream-client.key")).unwrap();
    assert!(key.contains("PRIVATE KEY"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("state/upstream-client.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

// ----------------------------------------------------------------------------- ACME (Pebble)

/// Kills a child process when dropped.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Port of the webhook DNS provider mock (allowed in every test control plane).
fn hook_port() -> u16 {
    static PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
    *PORT.get_or_init(free_port)
}

fn hook_prefix() -> String {
    format!("http://127.0.0.1:{}/hook/", hook_port())
}

/// POSTs JSON over plain HTTP; returns the status.
async fn post_json(addr: SocketAddr, path: &str, body: &Value) -> StatusCode {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::post(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    sender.send_request(request).await.unwrap().status()
}

/// Webhook DNS provider for the tests: forwards `present`/`cleanup` to challtestsrv's DNS server
/// (management API) and records the calls.
async fn dns_hook(management: SocketAddr, calls: Arc<Mutex<Vec<String>>>) {
    use axum::extract::Json as AxumJson;
    use axum::http::HeaderMap;
    let app = axum::Router::new().route(
        "/hook/acme/{action}",
        axum::routing::post(
            move |axum::extract::Path(action): axum::extract::Path<String>,
                  headers: HeaderMap,
                  AxumJson(body): AxumJson<Value>| {
                let calls = Arc::clone(&calls);
                async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer hook-secret")
                    {
                        return StatusCode::UNAUTHORIZED;
                    }
                    let fqdn = body["fqdn"].as_str().unwrap().to_owned();
                    let forward = match action.as_str() {
                        "present" => json!({ "host": fqdn, "value": body["value"] }),
                        _ => json!({ "host": fqdn }),
                    };
                    let path = if action == "present" {
                        "/set-txt"
                    } else {
                        "/clear-txt"
                    };
                    calls.lock().unwrap().push(format!("{action} {fqdn}"));
                    post_json(management, path, &forward).await
                }
            },
        ),
    );
    let listener = TcpListener::bind(("127.0.0.1", hook_port())).await.unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
        assert!(Instant::now() < deadline, "port {port} not listening");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Starts Pebble with a DNS test server that resolves every name to 127.0.0.1; HTTP-01
/// validation connects to `http_port` (the gateway's HTTP listener), TLS-ALPN-01 to `tls_port`.
/// Returns the directory URL and the DNS test server's management address (TXT records).
async fn pebble(
    dir: &Path,
    tools: &Path,
    http_port: u16,
    tls_port: u16,
) -> (String, SocketAddr, Vec<Child>) {
    let (dns, acme, management) = (free_port(), free_port(), free_port());
    let dns_management: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let challtestsrv = std::process::Command::new(tools.join("bin/pebble-challtestsrv"))
        .args([
            "-dnsserver",
            &format!("127.0.0.1:{dns}"),
            "-defaultIPv4",
            "127.0.0.1",
            "-defaultIPv6",
            "",
        ])
        .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
        .args(["-management", &dns_management.to_string()])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let certs = tools.join("certs");
    let config = json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{acme}"),
        "managementListenAddress": format!("127.0.0.1:{management}"),
        "certificate": certs.join("localhost.pem"),
        "privateKey": certs.join("localhost-key.pem"),
        "httpPort": http_port,
        "tlsPort": tls_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
    }});
    std::fs::write(dir.join("pebble.json"), config.to_string()).unwrap();
    let pebble = std::process::Command::new(tools.join("bin/pebble"))
        .arg("-config")
        .arg(dir.join("pebble.json"))
        .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let children = vec![Child(challtestsrv), Child(pebble)];
    wait_for_port(acme).await;
    wait_for_port(dns_management.port()).await;
    (
        format!("https://localhost:{acme}/dir"),
        dns_management,
        children,
    )
}

/// TLS handshake with SNI `host`, trusting only `anchor`; the presented leaf if it verifies.
async fn tls_leaf(
    gw: &Gateway,
    host: &str,
    anchor: &CertificateDer<'static>,
) -> Option<(
    CertificateDer<'static>,
    tokio_rustls::client::TlsStream<TcpStream>,
)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(anchor.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
        .await
        .ok()?;
    let leaf = tls.get_ref().1.peer_certificates()?[0].clone().into_owned();
    Some((leaf, tls))
}

/// Plain HTTP request to the gateway's HTTP listener.
async fn get_http(gw: &Gateway, host: &str, path: &str) -> Response<Incoming> {
    let tcp = TcpStream::connect(gw.http.unwrap()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", host)
        .body(Full::<Bytes>::default())
        .unwrap();
    sender.send_request(request).await.unwrap()
}

/// M4: a public certificate requested in the management API is ordered by the control plane from
/// an ACME CA (Pebble, real HTTP-01 validation through the gateway's HTTP listener), distributed
/// to the gateway and served by SNI. Run by `scripts/check.sh` with `OPNGW_PEBBLE`.
#[tokio::test]
#[ignore = "needs Pebble: scripts/pebble.sh, then OPNGW_PEBBLE=.tools/pebble"]
async fn acme_certificates_are_issued_and_served_by_sni() {
    const HOST: &str = "shop.opngw.test";
    let tools = PathBuf::from(std::env::var("OPNGW_PEBBLE").expect("OPNGW_PEBBLE"));
    let dir = temp_dir("acme");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-acme", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        r#"http_address = "127.0.0.1:0""#,
    )
    .await;
    let (directory, _, _children) =
        pebble(&dir, &tools, gw.http.unwrap().port(), free_port()).await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let target = upstream("shop").await;
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "host": HOST, "prefix": "/shop", "pool_id": pool["id"], "access": { "public": true } });
    let (status, body) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Only hosts of the tenant's own routes, no wildcards (they need DNS-01).
    for hosts in [json!(["other.opngw.test"]), json!(["*.opngw.test"])] {
        let (status, _) = call(
            app,
            session,
            "POST",
            &format!("{base}/public-certificates"),
            Some(json!({ "hosts": hosts })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, requested) = call(
        app,
        session,
        "POST",
        &format!("{base}/public-certificates"),
        Some(json!({ "hosts": [HOST] })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{requested}");

    let (stop, stop_rx) = watch::channel(false);
    let acme = opngw_control::config::AcmeConfig {
        directory: url::Url::parse(&directory).unwrap(),
        contact: vec![],
        accept_terms: true,
        ca_bundle: Some(tools.join("certs/pebble.minica.pem")),
        dns_webhooks: vec![],
        cloudflare_api: String::new(),
    };
    tokio::spawn(opngw_control::acme::run(
        Arc::clone(&control.state),
        acme,
        stop_rx,
    ));

    let deadline = Instant::now() + Duration::from_secs(60);
    let cert = loop {
        let (_, list) = call(
            app,
            session,
            "GET",
            &format!("{base}/public-certificates"),
            None,
        )
        .await;
        let cert = list[0].clone();
        match cert["status"].as_str() {
            Some("valid") => break cert,
            Some("failed") => panic!("ACME order failed: {cert}"),
            _ => {}
        }
        assert!(Instant::now() < deadline, "certificate not issued: {cert}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(cert["not_after"].is_string());

    // The gateway serves the issued certificate for the host (anchor: Pebble's intermediate).
    let stored = control.state.acme.public_certs().await.unwrap();
    let chain = CertificateDer::pem_slice_iter(stored[0].chain_pem.as_deref().unwrap().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let anchor = chain.last().unwrap().clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    let (leaf, tls) = loop {
        // Until the key is installed, the default (self-signed) certificate fails verification.
        if let Some(found) = tls_leaf(&gw, HOST, &anchor).await {
            break found;
        }
        assert!(
            Instant::now() < deadline,
            "gateway does not serve the ACME certificate"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(leaf, chain[0]);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get("/shop/")
        .header("host", HOST)
        .body(Full::<Bytes>::default())
        .unwrap();
    assert_eq!(
        sender.send_request(request).await.unwrap().status(),
        StatusCode::OK
    );

    // Other names still get the default certificate.
    let (default_leaf, _) = tls_leaf(&gw, "localhost", &gw.root).await.unwrap();
    assert_eq!(default_leaf, gw.root);

    // The key was fetched over the sync API and stored with mode 0600; challenges are gone.
    let keys: Vec<_> = std::fs::read_dir(dir.join("state/listener"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(keys.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            keys[0].metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let response = get_http(&gw, HOST, "/.well-known/acme-challenge/unknown").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Everything else on plain HTTP is redirected to HTTPS.
    let response = get_http(&gw, HOST, "/shop/cart?x=1").await;
    assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        response.headers()["location"],
        format!("https://{HOST}/shop/cart?x=1")
    );
    let response = get_http(&gw, "evil host", "/").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let _ = stop.send(true);
}

/// M4: TLS-ALPN-01 (validated through the gateway's TLS listener) and DNS-01 with a wildcard name
/// (TXT record written by the tenant's webhook DNS provider) against Pebble.
#[tokio::test]
#[ignore = "needs Pebble: scripts/pebble.sh, then OPNGW_PEBBLE=.tools/pebble"]
async fn acme_tls_alpn_and_dns01_wildcards() {
    const ALPN_HOST: &str = "alpn.opngw.test";
    const SHOP_HOST: &str = "shop.wild.opngw.test";
    let tools = PathBuf::from(std::env::var("OPNGW_PEBBLE").expect("OPNGW_PEBBLE"));
    let dir = temp_dir("acme-alpn-dns");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-acme2", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        r#"http_address = "127.0.0.1:0""#,
    )
    .await;
    // HTTP-01 must not be usable here: Pebble's HTTP port points nowhere.
    let (directory, dns_management, _children) =
        pebble(&dir, &tools, free_port(), gw.addr.port()).await;
    let hook_calls = Arc::new(Mutex::new(Vec::new()));
    dns_hook(dns_management, Arc::clone(&hook_calls)).await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let target = upstream("wild").await;
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "wild" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "wild", "targets": [target.to_string()] })),
    )
    .await;
    for host in [ALPN_HOST, SHOP_HOST] {
        let route = json!({ "api_id": api_obj["id"], "host": host, "prefix": "/", "pool_id": pool["id"], "access": { "public": true } });
        let (status, body) =
            call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // DNS providers: webhooks only below the allowed prefix; the secret is never returned.
    let provider = |url: &str| json!({ "name": "hook", "kind": "webhook", "url": url, "secret": "hook-secret", "propagation_seconds": 0 });
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns-providers"),
        Some(provider("http://169.254.169.254/latest")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, hook) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns-providers"),
        Some(provider(&format!("{}acme", hook_prefix()))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    assert!(hook.get("secret").is_none());

    let certs_path = format!("{base}/public-certificates");
    let request = |body: Value| call(app, session, "POST", &certs_path, Some(body));
    let (status, _) =
        request(json!({ "hosts": ["*.wild.opngw.test"], "challenge": "http-01" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wildcards need dns-01");
    let (status, _) =
        request(json!({ "hosts": ["*.wild.opngw.test"], "challenge": "dns-01" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "dns-01 needs a provider");
    let (status, _) = request(
        json!({ "hosts": ["*.other.opngw.test"], "challenge": "dns-01", "dns_provider_id": hook["id"] }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "no route directly below other.opngw.test"
    );
    let (status, body) = request(json!({ "hosts": [ALPN_HOST], "challenge": "tls-alpn-01" })).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, body) = request(json!({ "hosts": ["*.wild.opngw.test"], "challenge": "dns-01", "dns_provider_id": hook["id"] })).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/dns-providers/{}", hook["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "provider in use");

    let (stop, stop_rx) = watch::channel(false);
    let acme = opngw_control::config::AcmeConfig {
        directory: url::Url::parse(&directory).unwrap(),
        contact: vec![],
        accept_terms: true,
        ca_bundle: Some(tools.join("certs/pebble.minica.pem")),
        dns_webhooks: vec![hook_prefix()],
        cloudflare_api: String::new(),
    };
    tokio::spawn(opngw_control::acme::run(
        Arc::clone(&control.state),
        acme,
        stop_rx,
    ));

    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (_, list) = call(
            app,
            session,
            "GET",
            &format!("{base}/public-certificates"),
            None,
        )
        .await;
        let certs = list.as_array().unwrap();
        if let Some(failed) = certs.iter().find(|c| c["status"] == "failed") {
            panic!("ACME order failed: {failed}");
        }
        if certs.iter().all(|c| c["status"] == "valid") {
            break;
        }
        assert!(Instant::now() < deadline, "certificates not issued: {list}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let calls = hook_calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [
            "present _acme-challenge.wild.opngw.test.",
            "cleanup _acme-challenge.wild.opngw.test."
        ]
    );

    // The gateway serves both: the wildcard for any name directly below, the ALPN certificate for
    // its host; challenges and records are gone.
    let stored = control.state.acme.public_certs().await.unwrap();
    for (sni, wanted) in [
        (SHOP_HOST, "*.wild.opngw.test"),
        ("other.wild.opngw.test", "*.wild.opngw.test"),
        (ALPN_HOST, ALPN_HOST),
    ] {
        let cert = stored.iter().find(|c| c.hosts == [wanted]).unwrap();
        let chain = CertificateDer::pem_slice_iter(cert.chain_pem.as_deref().unwrap().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let anchor = chain.last().unwrap().clone();
        let deadline = Instant::now() + Duration::from_secs(10);
        let leaf = loop {
            if let Some((leaf, _)) = tls_leaf(&gw, sni, &anchor).await {
                break leaf;
            }
            assert!(
                Instant::now() < deadline,
                "gateway does not serve {wanted} for {sni}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(leaf, chain[0], "{sni}");
    }
    let _ = stop.send(true);
}

// ----------------------------------------------------------------------------- ACME (own directory)

/// TXT records of the fake DNS server, by lower-case name without the trailing dot.
type TxtRecords = Arc<Mutex<std::collections::HashMap<String, Vec<String>>>>;

/// A minimal UDP DNS server: every name has the A record 127.0.0.1 and no AAAA record; TXT
/// records come from `txt`. Enough for HTTP-01 and DNS-01 validation of the platform directory.
async fn fake_dns(txt: TxtRecords) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let query = &buf[..len];
            if len < 12 {
                continue;
            }
            // Question: labels up to the root label, then type and class.
            let mut pos = 12;
            let mut labels = Vec::new();
            while pos < len && query[pos] != 0 {
                let n = usize::from(query[pos]);
                if pos + 1 + n > len {
                    break;
                }
                labels.push(String::from_utf8_lossy(&query[pos + 1..=pos + n]).to_lowercase());
                pos += 1 + n;
            }
            let end = pos + 5;
            if end > len {
                continue;
            }
            let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
            let name = labels.join(".");
            let answers: Vec<Vec<u8>> = match qtype {
                1 => vec![vec![127, 0, 0, 1]],
                16 => txt
                    .lock()
                    .unwrap()
                    .get(&name)
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|value| {
                        let mut rdata = vec![u8::try_from(value.len()).unwrap()];
                        rdata.extend(value.as_bytes());
                        rdata
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let mut response = Vec::new();
            response.extend(&query[..2]);
            response.extend([0x81, 0x80, 0, 1]);
            response.extend(u16::try_from(answers.len()).unwrap().to_be_bytes());
            response.extend([0, 0, 0, 0]);
            response.extend(&query[12..end]);
            for rdata in answers {
                response.extend([0xc0, 0x0c]);
                response.extend(qtype.to_be_bytes());
                response.extend([0, 1, 0, 0, 0, 0]);
                response.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
                response.extend(rdata);
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    address
}

/// Webhook DNS provider that writes into the fake DNS server's TXT records.
async fn txt_hook(txt: TxtRecords, calls: Arc<Mutex<Vec<String>>>) {
    use axum::extract::Json as AxumJson;
    use axum::http::HeaderMap;
    let app = axum::Router::new().route(
        "/hook/acme/{action}",
        axum::routing::post(
            move |axum::extract::Path(action): axum::extract::Path<String>,
                  headers: HeaderMap,
                  AxumJson(body): AxumJson<Value>| {
                let (txt, calls) = (Arc::clone(&txt), Arc::clone(&calls));
                async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer hook-secret")
                    {
                        return StatusCode::UNAUTHORIZED;
                    }
                    let fqdn = body["fqdn"].as_str().unwrap().to_owned();
                    let name = fqdn.trim_end_matches('.').to_lowercase();
                    let mut records = txt.lock().unwrap();
                    if action == "present" {
                        let value = body["value"].as_str().unwrap().to_owned();
                        records.entry(name).or_default().push(value);
                    } else {
                        records.remove(&name);
                    }
                    calls.lock().unwrap().push(format!("{action} {fqdn}"));
                    StatusCode::OK
                }
            },
        ),
    );
    let listener = TcpListener::bind(("127.0.0.1", hook_port())).await.unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
}

/// ADR-0114: the control plane's own ACME client orders certificates from the installation's
/// platform ACME directory exactly like from Let's Encrypt – only `directory` and `ca_bundle`
/// differ. HTTP-01 is validated through the gateway's HTTP listener, DNS-01 (wildcard) through a
/// fake DNS server fed by the tenant's webhook DNS provider; the chains lead to the installation's
/// root, which is all the client trusts. Then: domain policy and revocation over ACME.
#[tokio::test]
async fn platform_acme_directory_issues_through_the_same_client() {
    use instant_acme::{Account, Identifier, NewAccount, NewOrder, RevocationRequest};

    const HTTP_HOST: &str = "shop.opngw.test";
    const WILD_HOST: &str = "shop.wild.opngw.test";
    let dir = temp_dir("acme-platform");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-acme-platform", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        r#"http_address = "127.0.0.1:0""#,
    )
    .await;

    // The installation's root is the only trust anchor of the client (`ca_bundle`).
    let roots = control.state.pki.authorities().await.unwrap();
    let root = CertificateDer::from(
        roots
            .iter()
            .find(|c| c.id == "root")
            .unwrap()
            .cert_der
            .clone(),
    );
    let root_pem = dir.join("installation-root.pem");
    std::fs::write(&root_pem, opngw_pki::export::pem(&root)).unwrap();

    let txt: TxtRecords = Arc::default();
    let resolver = fake_dns(Arc::clone(&txt)).await;
    let hook_calls = Arc::new(Mutex::new(Vec::new()));
    txt_hook(Arc::clone(&txt), Arc::clone(&hook_calls)).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stop_rx) = watch::channel(false);
    let directory_config = opngw_control::config::AcmeDirectoryConfig {
        address: listener.local_addr().unwrap(),
        names: vec!["localhost".into()],
        domains: vec!["opngw.test".into()],
        resolver: Some(resolver),
        http_port: gw.http.unwrap().port(),
        validity_days: 30,
        orders_per_hour: 300,
        accounts_per_hour: 50,
    };
    opngw_control::acme_server::platform::serve(
        Arc::clone(&control.state),
        directory_config,
        listener,
        stop_rx.clone(),
    )
    .await
    .unwrap();
    let directory = format!("https://localhost:{port}/acme/platform/directory");

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let target = upstream("shop").await;
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    for host in [HTTP_HOST, WILD_HOST] {
        let route = json!({ "api_id": api_obj["id"], "host": host, "prefix": "/", "pool_id": pool["id"], "access": { "public": true } });
        let (status, body) =
            call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let provider = json!({ "name": "hook", "kind": "webhook", "url": format!("{}acme", hook_prefix()), "secret": "hook-secret", "propagation_seconds": 0 });
    let (status, hook) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns-providers"),
        Some(provider),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let certs_path = format!("{base}/public-certificates");
    let (status, body) = call(
        app,
        session,
        "POST",
        &certs_path,
        Some(json!({ "hosts": [HTTP_HOST] })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, body) = call(app, session, "POST", &certs_path, Some(json!({ "hosts": ["*.wild.opngw.test"], "challenge": "dns-01", "dns_provider_id": hook["id"] }))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // The production client, unchanged; only directory and ca_bundle point at the installation.
    let acme = opngw_control::config::AcmeConfig {
        directory: url::Url::parse(&directory).unwrap(),
        contact: vec![],
        accept_terms: true,
        ca_bundle: Some(root_pem.clone()),
        dns_webhooks: vec![hook_prefix()],
        cloudflare_api: String::new(),
    };
    tokio::spawn(opngw_control::acme::run(
        Arc::clone(&control.state),
        acme,
        stop_rx,
    ));
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (_, list) = call(app, session, "GET", &certs_path, None).await;
        let certs = list.as_array().unwrap();
        if let Some(failed) = certs.iter().find(|c| c["status"] == "failed") {
            panic!("ACME order failed: {failed}");
        }
        if certs.iter().all(|c| c["status"] == "valid") {
            break;
        }
        assert!(Instant::now() < deadline, "certificates not issued: {list}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        hook_calls.lock().unwrap().clone(),
        [
            "present _acme-challenge.wild.opngw.test.",
            "cleanup _acme-challenge.wild.opngw.test."
        ]
    );

    // Leaf ← listener CA ← installation root; the gateway serves both, verified against the root.
    let stored = control.state.acme.public_certs().await.unwrap();
    let (_, root_cert) = x509_parser::parse_x509_certificate(&root).unwrap();
    let mut leaves = Vec::new();
    for (sni, wanted) in [
        (HTTP_HOST, HTTP_HOST),
        (WILD_HOST, "*.wild.opngw.test"),
        ("other.wild.opngw.test", "*.wild.opngw.test"),
    ] {
        let cert = stored.iter().find(|c| c.hosts == [wanted]).unwrap();
        let chain = CertificateDer::pem_slice_iter(cert.chain_pem.as_deref().unwrap().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(chain.len(), 2, "leaf and listener CA");
        let (_, ca) = x509_parser::parse_x509_certificate(&chain[1]).unwrap();
        assert_eq!(ca.issuer(), root_cert.subject());
        assert!(ca.subject().to_string().contains("listener"));
        let deadline = Instant::now() + Duration::from_secs(10);
        let leaf = loop {
            if let Some((leaf, _)) = tls_leaf(&gw, sni, &root).await {
                break leaf;
            }
            assert!(
                Instant::now() < deadline,
                "gateway does not serve {wanted} for {sni}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(leaf, chain[0], "{sni}");
        leaves.push(leaf);
    }
    assert!(txt.lock().unwrap().is_empty(), "DNS-01 record removed");

    // Only names below the configured domains; other accounts cannot revoke.
    let new_account = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (other, _) = Account::builder_with_root(&root_pem)
        .unwrap()
        .create(&new_account, directory.clone(), None)
        .await
        .unwrap();
    let foreign = [Identifier::Dns("shop.example.com".into())];
    assert!(other.new_order(&NewOrder::new(&foreign)).await.is_err());
    let revoke = RevocationRequest {
        certificate: &leaves[0],
        reason: None,
    };
    assert!(other.revoke(&revoke).await.is_err());

    // The ordering account (the control plane's, sealed at rest) revokes; OCSP/CRL see it.
    let sealed = control
        .state
        .acme
        .acme_account(&directory)
        .await
        .unwrap()
        .unwrap();
    let plain = control
        .state
        .vault
        .as_ref()
        .unwrap()
        .open(&format!("acme-account:{directory}"), &sealed)
        .unwrap();
    let owner = Account::builder_with_root(&root_pem)
        .unwrap()
        .from_credentials(serde_json::from_slice(&plain).unwrap())
        .await
        .unwrap();
    owner.revoke(&revoke).await.unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(&leaves[0]).unwrap();
    let serial = leaf
        .tbs_certificate
        .raw_serial()
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
    let record = control
        .state
        .pki
        .certificate(&serial)
        .await
        .unwrap()
        .unwrap();
    assert!(record.revoked_at.is_some());
    assert!(owner.revoke(&revoke).await.is_err(), "already revoked");
    let _ = stop.send(true);
}

/// The Technitium DNS Server of `scripts/technitium-test.sh` (ADR-0116): base URL and API token.
fn technitium_env() -> Option<(String, String)> {
    let url = std::env::var("OPNGW_TECHNITIUM_URL").ok()?;
    let token = std::env::var("OPNGW_TECHNITIUM_TOKEN").ok()?;
    Some((url.trim_end_matches('/').to_owned(), token))
}

/// ADR-0116 with ADR-0114: a wildcard and its base name through DNS-01 with a tenant's
/// Technitium provider, validated by the platform ACME directory against the same Technitium
/// server as resolver. Runs only with `scripts/technitium-test.sh` (a real Technitium container);
/// skipped otherwise.
#[tokio::test]
async fn platform_acme_directory_dns01_through_technitium() {
    let Some((technitium, _)) = technitium_env() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let (_, token) = technitium_env().unwrap();
    let resolver: SocketAddr = std::env::var("OPNGW_TECHNITIUM_DNS")
        .expect("OPNGW_TECHNITIUM_DNS")
        .parse()
        .unwrap();
    let dir = temp_dir("acme-technitium");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let roots = control.state.pki.authorities().await.unwrap();
    let root = roots
        .iter()
        .find(|c| c.id == "root")
        .unwrap()
        .cert_der
        .clone();
    let root_pem = dir.join("installation-root.pem");
    std::fs::write(
        &root_pem,
        opngw_pki::export::pem(&CertificateDer::from(root.clone())),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stop_rx) = watch::channel(false);
    let directory_config = opngw_control::config::AcmeDirectoryConfig {
        address: listener.local_addr().unwrap(),
        names: vec!["localhost".into()],
        domains: vec!["opngw.test".into()],
        resolver: Some(resolver),
        http_port: 9,
        validity_days: 30,
        orders_per_hour: 300,
        accounts_per_hour: 50,
    };
    opngw_control::acme_server::platform::serve(
        Arc::clone(&control.state),
        directory_config,
        listener,
        stop_rx.clone(),
    )
    .await
    .unwrap();
    let directory = format!("https://localhost:{port}/acme/platform/directory");

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let target = upstream("tech").await;
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "tech" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "tech", "targets": [target.to_string()] })),
    )
    .await;
    for host in ["app.opngw.test", "shop.app.opngw.test"] {
        let route = json!({ "api_id": api_obj["id"], "host": host, "prefix": "/", "pool_id": pool["id"], "access": { "public": true } });
        let (status, body) =
            call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    // Not allowed by the operator: refused before anything is stored.
    let (status, _) = call(app, session, "POST", &format!("{base}/dns-providers"), Some(json!({ "name": "lan", "kind": "technitium", "url": "http://10.0.0.10:5380", "secret": "x" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let provider = json!({ "name": "technitium", "kind": "technitium", "url": technitium, "secret": token, "propagation_seconds": 0 });
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns-providers"),
        Some(provider),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(
        !created.to_string().contains(&token),
        "the token is never returned"
    );
    let certs_path = format!("{base}/public-certificates");
    let (status, body) = call(app, session, "POST", &certs_path, Some(json!({ "hosts": ["*.app.opngw.test", "app.opngw.test"], "challenge": "dns-01", "dns_provider_id": created["id"] }))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let acme = opngw_control::config::AcmeConfig {
        directory: url::Url::parse(&directory).unwrap(),
        contact: vec![],
        accept_terms: true,
        ca_bundle: Some(root_pem.clone()),
        dns_webhooks: vec![],
        cloudflare_api: String::new(),
    };
    tokio::spawn(opngw_control::acme::run(
        Arc::clone(&control.state),
        acme,
        stop_rx,
    ));
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (_, list) = call(app, session, "GET", &certs_path, None).await;
        let certs = list.as_array().unwrap();
        if let Some(failed) = certs.iter().find(|c| c["status"] == "failed") {
            panic!("ACME order failed: {failed}");
        }
        if !certs.is_empty() && certs.iter().all(|c| c["status"] == "valid") {
            break;
        }
        assert!(Instant::now() < deadline, "certificate not issued: {list}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let stored = control.state.acme.public_certs().await.unwrap();
    let cert = stored
        .iter()
        .find(|c| c.hosts.iter().any(|h| h == "*.app.opngw.test"))
        .unwrap();
    let chain = CertificateDer::pem_slice_iter(cert.chain_pem.as_deref().unwrap().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(&chain[0]).unwrap();
    let names: Vec<String> = leaf
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        names.iter().any(|n| n.contains("*.app.opngw.test")),
        "{names:?}"
    );

    // Both challenge records were removed again.
    let provider = opngw_control::dns::Provider::new(
        "technitium",
        &opngw_control::dns::Settings {
            url: Some(technitium.clone()),
            propagation_seconds: 0,
        },
        token,
        "",
        &[format!("{technitium}/")],
    )
    .unwrap();
    let left = provider
        .records_at(
            &opngw_control::dns::Client::default(),
            "_acme-challenge.app.opngw.test",
        )
        .await
        .unwrap();
    assert!(left.is_empty(), "DNS-01 records left: {left:?}");
    let _ = stop.send(true);
}

/// HTTPS introspection endpoint of a mock IdP, with its own CA. Accepts `good-token` for client
/// `gw-client` / `s3cret`; counts the calls.
async fn mock_introspection(dir: &Path, calls: Arc<Mutex<usize>>) -> SocketAddr {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    std::fs::write(dir.join("idp-ca.pem"), ca.pem()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    let calls = Arc::clone(&calls);
                    async move {
                        *calls.lock().unwrap() += 1;
                        let auth = request
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        let body = String::from_utf8_lossy(&body).into_owned();
                        // base64("gw-client:s3cret")
                        let expected = "Basic Z3ctY2xpZW50OnMzY3JldA==";
                        let answer = if auth.as_deref() != Some(expected) {
                            json!({ "error": "invalid_client" })
                        } else if body.contains("token=good-token") {
                            json!({ "active": true, "scope": "orders:read", "client_id": "svc",
                                    "sub": "svc-1", "exp": clock::now().unix_timestamp() + 300,
                                    "iss": "https://idp.test", "aud": ["api://orders"] })
                        } else {
                            json!({ "active": false })
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            answer.to_string(),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    addr
}

/// M3: opaque access tokens are checked with the directory's introspection endpoint (RFC 7662);
/// the client secret reaches the gateway only over the sync API, answers are cached.
#[tokio::test]
async fn opaque_tokens_are_introspected() {
    let dir = temp_dir("introspection");
    let target = upstream("orders").await;
    let calls = Arc::new(Mutex::new(0));
    let idp = mock_introspection(&dir, Arc::clone(&calls)).await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let base = format!("/api/v1/tenants/{}", control.tenant);

    let directory = |secret: Option<&str>| {
        let mut introspection = json!({
            "endpoint": format!("https://localhost:{}/introspect", idp.port()),
            "client_id": "gw-client",
        });
        if let Some(secret) = secret {
            introspection["client_secret"] = json!(secret);
        }
        json!({ "name": "idp", "issuer": "https://idp.test", "jwks_uri": format!("https://localhost:{}/jwks", idp.port()),
                "audiences": ["api://orders"], "introspection": introspection })
    };
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/directories"),
        Some(directory(None)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the secret is required");
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/directories"),
        Some(directory(Some("s3cret"))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(created["introspection"].get("client_secret").is_none());
    let secret_id = created["introspection"]["secret_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Updating without a secret keeps it.
    let (status, updated) = call(
        app,
        session,
        "PUT",
        &format!("{base}/directories/{}", created["id"].as_str().unwrap()),
        Some(directory(None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["introspection"]["secret_id"], secret_id.as_str());

    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"],
        "access": { "oauth": { "directory": created["id"], "scopes": ["orders:read"] } } });
    let (status, body) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-introspect", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with_prelude(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        &format!(r#"idp_ca = "{}/idp-ca.pem""#, dir.display()),
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = get_auth(&gw, "/orders/1", Some("good-token")).await;
        if status == StatusCode::OK {
            assert_eq!(body, "orders /orders/1");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "opaque token not accepted: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = *calls.lock().unwrap();
    assert_eq!(
        get_auth(&gw, "/orders/2", Some("good-token")).await.0,
        StatusCode::OK
    );
    assert_eq!(*calls.lock().unwrap(), before, "answer cached");
    assert_eq!(
        get_auth(&gw, "/orders/3", Some("revoked-token")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_auth(&gw, "/orders/4", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    // The secret is stored for restarts (0600) and never part of the snapshot.
    let path = dir.join("state/secrets").join(&secret_id);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "s3cret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let snapshot = std::fs::read_to_string(dir.join("state/snapshot.json")).unwrap();
    assert!(!snapshot.contains("s3cret"));
    assert!(snapshot.contains(&secret_id));
}

/// TLS handshake from an "edge" (its node identity, verifying the gateway's) to a gateway's edge
/// listener, then `GET path`; `None` if the handshake is rejected.
async fn via_edge(
    edge: &Gateway,
    identity: &opngw_proxy::nodeid::NodeIdentity,
    gw: &Gateway,
    path: &str,
) -> Option<(StatusCode, String)> {
    let config =
        opngw_proxy::nodeid::edge_client_config(identity, Arc::clone(edge.routing.peers()))?;
    let tcp = TcpStream::connect(gw.edge.unwrap()).await.ok()?;
    // The dialed name does not matter: the gateway is identified by its node id.
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("gateway.internal").unwrap(), tcp)
        .await
        .ok()?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .ok()?;
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", "localhost")
        .body(Full::<Bytes>::default())
        .unwrap();
    // TLS 1.3: a rejected client certificate surfaces on the first read.
    let response = sender.send_request(request).await.ok()?;
    let status = response.status();
    let body = response.into_body().collect().await.ok()?.to_bytes();
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

/// M4 outcome: client → (TLS) edge → (mTLS, node identities) gateway → (mTLS) target, with every
/// certificate issued and renewed by the control plane. Removed edge nodes are rejected at once.
#[tokio::test]
async fn edge_and_gateway_authenticate_with_node_identities() {
    let dir = temp_dir("node-identity");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);

    // mTLS target with a tenant CA certificate, public route.
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, issued) = call(
        app,
        session,
        "POST",
        &format!("{base}/certificates"),
        Some(json!({ "profile": "server", "common_name": "orders", "names": ["127.0.0.1"] })),
    )
    .await;
    let target = mtls_target(
        issued["chain_pem"].as_str().unwrap(),
        issued["private_key_pem"].as_str().unwrap(),
        issued["root_pem"].as_str().unwrap(),
    )
    .await;
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let pool = json!({ "name": "orders", "targets": [target.to_string()], "tls": true,
        "health_check": { "path": "/healthz", "interval_ms": 100 } });
    let (_, pool) = call(app, session, "POST", &format!("{base}/pools"), Some(pool)).await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let node = |name: &'static str, role: &'static str| {
        call(
            app,
            session,
            "POST",
            "/api/v1/nodes",
            Some(json!({ "name": name, "role": role })),
        )
    };
    let (_, gw_node) = node("gw-a", "gateway").await;
    let (_, edge_node) = node("edge-a", "edge").await;
    let start = |sub: &'static str, node: Value, listener: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move {
            gateway_with(
                &sub,
                control,
                node["signing_key"].as_str().unwrap(),
                node["token"].as_str().unwrap(),
                listener,
            )
            .await
        }
    };
    let gw = start("gw", gw_node.clone(), r#"edge_address = "127.0.0.1:0""#).await;
    // The edge's sync client runs the same code; its node identity has the role "edge".
    let edge = start("edge", edge_node.clone(), "").await;

    let deadline = Instant::now() + Duration::from_secs(15);
    let (status, body) = loop {
        if let Some(answer) = via_edge(&edge, edge.routing.node_identity(), &gw, "/orders/7").await
            && answer.0 == StatusCode::OK
        {
            break answer;
        }
        assert!(Instant::now() < deadline, "edge → gateway path not ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("mtls-target /orders/7"), "{body}");

    // Identities: spiffe://opngw/<role>/<node id>, from the infrastructure CA.
    let edge_cert = edge.routing.node_identity().key().unwrap();
    assert_eq!(
        opngw_proxy::nodeid::node_id(&edge_cert.cert[0], opngw_proxy::nodeid::Role::Edge)
            .as_deref(),
        edge_node["node"]["id"].as_str()
    );
    let gw_cert = gw.routing.node_identity().key().unwrap();
    assert_eq!(
        opngw_proxy::nodeid::node_id(&gw_cert.cert[0], opngw_proxy::nodeid::Role::Gateway)
            .as_deref(),
        gw_node["node"]["id"].as_str()
    );
    assert!(
        std::fs::read_to_string(dir.join("edge/state/node-identity.key"))
            .unwrap()
            .contains("PRIVATE KEY")
    );

    // A gateway identity is not an edge: it may only share rate limit counts, not send traffic.
    assert_eq!(
        via_edge(&edge, gw.routing.node_identity(), &gw, "/orders/8")
            .await
            .map(|(status, _)| status),
        Some(StatusCode::FORBIDDEN)
    );

    // Removing the edge node rejects it with the next version, although its certificate is valid.
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!(
            "/api/v1/nodes/{}",
            edge_node["node"]["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let deadline = Instant::now() + Duration::from_secs(10);
    while via_edge(&edge, edge.routing.node_identity(), &gw, "/orders/9")
        .await
        .is_some()
    {
        assert!(Instant::now() < deadline, "removed edge still accepted");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// M5: custom firewall rules and lists are part of the draft, validated with positions, deployed
/// with the next revision and enforced by the gateway (block, `set_header`, lists).
#[tokio::test]
async fn firewall_rules_are_deployed_and_enforced() {
    let dir = temp_dir("firewall");
    let target = upstream("fw").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-fw", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "fw" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "fw", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/fw", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/fw/x").await, "fw /fw/x");

    // Lists and rules; mistakes are reported with their position.
    let (status, office) = call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/lists"),
        Some(json!({ "name": "office", "items": ["127.0.0.1", "10.0.0.0/8"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{office}");
    let rule = |expression: &str, action: Value| json!({ "description": expression, "expression": expression, "action": action });
    let rules = format!("{base}/firewall/rules");
    let (status, body) = call(
        app,
        session,
        "POST",
        &rules,
        Some(rule(r#"http.pth == "/""#, json!({ "type": "log" }))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("at 0: unknown field http.pth"),
        "{body}"
    );
    for (expression, action) in [
        (
            r#"http.path starts_with "/fw""#,
            json!({ "type": "set_header", "name": "x-tier", "value": "fw" }),
        ),
        (
            r#"http.path starts_with "/fw/admin" and not ip.src in $office"#,
            json!({ "type": "block" }),
        ),
        (
            r#"http.arg["evil"] == "1""#,
            json!({ "type": "block", "status": 451 }),
        ),
        (r#"http.path contains "watch""#, json!({ "type": "log" })),
    ] {
        let (status, body) =
            call(app, session, "POST", &rules, Some(rule(expression, action))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/firewall/lists/{}", office["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a rule uses the list"
    );

    // Firewall changes go live on save (ADR-0082): nothing stays in the draft.
    let (_, changes) = call(app, session, "GET", &format!("{base}/changes"), None).await;
    assert_eq!(changes["rules"]["added"], 0, "{changes}");
    assert_eq!(changes["lists"]["added"], 0, "{changes}");

    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/fw/x").await.1 != "fw /fw/x tier=fw" {
        assert!(Instant::now() < deadline, "rules not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    synced(&control, &gw).await;
    let (status, body) = get(&gw, "/fw/x?evil=1").await;
    assert_eq!(status.as_u16(), 451);
    assert!(body.contains(r#""error":"blocked""#), "{body}");
    assert_eq!(
        get(&gw, "/fw/admin/users").await.0,
        StatusCode::OK,
        "client is in $office"
    );

    // Changing the list (live on save) blocks the admin path for this client.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/lists/{}", office["id"].as_str().unwrap()),
        Some(json!({ "name": "office", "items": ["10.0.0.0/8"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/fw/admin/users").await.0 != StatusCode::FORBIDDEN {
        assert!(Instant::now() < deadline, "list change not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Rate limiting rule: two login attempts per minute and user name; keys are checked on save.
    let limit = |keys: Value| json!({ "type": "rate_limit", "requests": 2, "window_seconds": 60, "keys": keys });
    let (status, body) = call(
        app,
        session,
        "POST",
        &rules,
        Some(rule(
            r#"http.path == "/fw/login""#,
            limit(json!([r#"http.path == "/""#])),
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a condition is no key: {body}"
    );
    let (status, body) = call(
        app,
        session,
        "POST",
        &rules,
        Some(rule(
            r#"http.path == "/fw/login""#,
            limit(json!([r#"http.arg["user"]"#])),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut statuses = Vec::new();
    while !statuses.contains(&StatusCode::TOO_MANY_REQUESTS) {
        assert!(
            Instant::now() < deadline,
            "rate limit rule not active: {statuses:?}"
        );
        statuses.push(get(&gw, "/fw/login?user=alice").await.0);
    }
    assert_eq!(
        get(&gw, "/fw/login?user=alice").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        get(&gw, "/fw/login?user=bob").await.0,
        StatusCode::OK,
        "other key"
    );
    assert_eq!(
        get(&gw, "/fw/other?user=alice").await.0,
        StatusCode::OK,
        "condition not met"
    );
}

#[tokio::test]
async fn network_bot_and_size_rules() {
    use opngw_proxy::geoip::testdb::{Value as Db, build};
    let dir = temp_dir("geoip");
    let geo = dir.join("geo.mmdb");
    std::fs::write(
        &geo,
        build(
            &[(
                [127, 0, 0, 0].into(),
                8,
                Db::Map(vec![
                    ("country", Db::Map(vec![("iso_code", Db::Str("DE"))])),
                    ("autonomous_system_number", Db::U32(64_500)),
                ]),
            )],
            "test",
        ),
    )
    .unwrap();
    let target = upstream("geo").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-geo", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with_prelude(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        &format!("[geoip]\ndatabases = [\"{}\"]", geo.display()),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "geo" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "geo", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/geo", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    let small = |limit: u64| json!({ "api_id": api_obj["id"], "prefix": "/small", "pool_id": pool["id"], "access": { "public": true }, "max_body_bytes": limit });
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(small(0)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(small(16)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["max_body_bytes"], 16);
    let (_, countries) = call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/lists"),
        Some(json!({ "name": "embargo", "items": ["DE", "XX"] })),
    )
    .await;
    assert!(countries["id"].is_string(), "{countries}");
    for (expression, status) in [
        (r#"http.path == "/geo/us" and ip.country == "US""#, 403),
        (r#"http.path == "/geo/c" and ip.country in $embargo"#, 451),
        (r#"http.path == "/geo/a" and ip.asn in {64500, 64501}"#, 429),
        (r#"http.path == "/geo/bot" and bot.score < 10"#, 403),
        (r#"http.path == "/geo/browser" and bot.score < 60"#, 403),
        (
            r#"http.path == "/geo/ja4" and tls.ja4 starts_with "t13d""#,
            409,
        ),
        (r#"http.path starts_with "/geo/ch""#, 0),
    ] {
        let action = if status == 0 {
            json!({ "type": "challenge" })
        } else {
            json!({ "type": "block", "status": status })
        };
        let rule = json!({ "description": expression, "expression": expression, "action": action });
        let (code, body) = call(
            app,
            session,
            "POST",
            &format!("{base}/firewall/rules"),
            Some(rule),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/geo/us").await, "geo /geo/us");
    synced(&control, &gw).await;
    assert_eq!(get(&gw, "/geo/c").await.0.as_u16(), 451);
    assert_eq!(get(&gw, "/geo/a").await.0.as_u16(), 429);

    // Bot score: no user agent is a bot, an app with its own user agent is not, a script that
    // copies a browser user agent over a non-browser TLS stack is.
    assert_eq!(get(&gw, "/geo/bot").await.0.as_u16(), 403);
    let app = [("user-agent", "ExampleApp/1.0 (iOS)")];
    assert_eq!(get_with(&gw, "/geo/bot", &app).await.0, StatusCode::OK);
    let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let copied = [
        ("user-agent", chrome),
        ("accept", "text/html"),
        ("accept-language", "de"),
        ("sec-fetch-mode", "navigate"),
        ("sec-ch-ua", "\"Chromium\";v=\"131\""),
    ];
    assert_eq!(get_with(&gw, "/geo/browser", &copied).await.0.as_u16(), 403);
    // The JA4 fingerprint of the TLS 1.3 connection with SNI.
    assert_eq!(get(&gw, "/geo/ja4").await.0.as_u16(), 409);

    // Challenge: API clients get 403, browsers the page; the solved proof of work sets a
    // clearance cookie that lets the client through.
    let (status, body) = get(&gw, "/geo/ch").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("challenge_required"), "{body}");
    let html = [("accept", "text/html")];
    let (status, headers, page) = send_gw(&gw, "GET", "/geo/ch/a?b=1", &html, Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("'nonce-")
    );
    let challenge = page
        .split(r#"name="challenge" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    let nonce = opngw_proxy::challenge::work(&challenge).unwrap();
    let form = format!("challenge={challenge}&nonce={nonce}&to=%2Fgeo%2Fch%2Fa%3Fb%3D1");
    let form_type = [("content-type", "application/x-www-form-urlencoded")];
    let (status, headers, _) = send_gw(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_type,
        form.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers["location"], "/geo/ch/a?b=1");
    let cookie = headers["set-cookie"].to_str().unwrap();
    assert!(
        cookie.contains("HttpOnly; Secure; SameSite=Lax"),
        "{cookie}"
    );
    let clearance = cookie.split(';').next().unwrap();
    let (status, body) = get_with(&gw, "/geo/ch/a?b=1", &[("cookie", clearance)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "geo /geo/ch/a"));
    // A wrong answer sets no cookie.
    let wrong = format!("challenge={challenge}&nonce=x&to=%2F");
    let (status, headers, _) = send_gw(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_type,
        wrong.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!headers.contains_key("set-cookie"));

    // The route's body limit applies on top of the node's.
    let post = |n: usize| post_gw(&gw, "/small/x", "text/plain", vec![b'a'; n]);
    assert_eq!(post(16).await.0, StatusCode::OK);
    assert_eq!(post(17).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        post_gw(&gw, "/geo/x", "text/plain", vec![b'a'; 17]).await.0,
        StatusCode::OK
    );
}

/// M5 positive security: requests of an API with an OpenAPI document are validated (path as the
/// API sees it after a stripped prefix, parameters, JSON body); monitor mode only reports.
#[tokio::test]
async fn openapi_documents_validate_requests() {
    let dir = temp_dir("openapi");
    let target = upstream("api").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-oas", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/shop", "strip_prefix": true,
        "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    let schema_url = format!("{base}/apis/{}/schema", api_obj["id"].as_str().unwrap());
    let document = json!({
        "openapi": "3.0.3",
        "info": { "title": "Shop", "version": "1" },
        "paths": {
            "/items/{id}": { "get": { "parameters": [
                { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
            ] } },
            "/orders": { "post": { "requestBody": { "required": true, "content": {
                "application/json": { "schema": { "type": "object", "required": ["sku"],
                    "additionalProperties": false,
                    "properties": { "sku": { "type": "string" }, "qty": { "type": "integer", "minimum": 1 } } } }
            } } } }
        }
    });
    let (status, body) = call(
        app,
        session,
        "PUT",
        &schema_url,
        Some(
            json!({ "mode": "block", "document": { "openapi": "3.0.3", "paths": { "/a": { "get": {
            "parameters": [{ "$ref": "#/components/parameters/missing" }] } } } } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"].as_str().unwrap().contains("not found"),
        "{body}"
    );
    let (status, body) = call(
        app,
        session,
        "PUT",
        &schema_url,
        Some(json!({ "mode": "block", "document": document })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/shop/items/x").await.0 != StatusCode::BAD_REQUEST {
        assert!(Instant::now() < deadline, "validation not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        get(&gw, "/shop/items/5").await,
        (StatusCode::OK, "api /items/5".into())
    );
    assert_eq!(get(&gw, "/shop/admin").await.0, StatusCode::BAD_REQUEST);
    let json = "application/json";
    let order = |body: &str| post_gw(&gw, "/shop/orders", json, body.as_bytes().to_vec());
    assert_eq!(order(r#"{"sku":"A-1","qty":2}"#).await.0, StatusCode::OK);
    assert_eq!(
        order(r#"{"sku":"A-1","qty":0}"#).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        order(r#"{"sku":"A-1","admin":true}"#).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_gw(&gw, "/shop/orders", "text/plain", b"x".to_vec())
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // Monitor mode reports the same violations but lets the requests through.
    call(
        app,
        session,
        "PUT",
        &schema_url,
        Some(json!({ "mode": "monitor", "document": document })),
    )
    .await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    // The test target answers every path.
    while get(&gw, "/shop/admin").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "monitor mode not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(order(r#"{"sku":"A-1","qty":0}"#).await.0, StatusCode::OK);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, events) = call(
            app,
            session,
            "GET",
            &format!("{base}/security-events?rule=schema:"),
            None,
        )
        .await;
        let text = events.to_string();
        if text.contains("schema:body") && text.contains("\"log\"") {
            assert!(text.contains("body/qty"), "{text}");
            break;
        }
        assert!(Instant::now() < deadline, "schema events missing: {text}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// M7 OpenAPI import: two documents become one API with two versions, each validated against
/// its own document, behind one route per version (server URLs `…/v1/shop`, `…/v2/shop`).
#[tokio::test]
async fn openapi_documents_are_imported() {
    let dir = temp_dir("import");
    let target = upstream("api").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-import", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    let document = |version: &str, id: Value, extra: &str| {
        json!({
            "openapi": "3.1.0",
            "info": { "title": "Shop", "version": version },
            "servers": [{ "url": format!("https://shop.example.com/v{version}/shop") }],
            "paths": {
                "/items/{id}": { "get": { "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": id }
                ] } },
                extra: { "get": {} }
            }
        })
    };
    let import_url = format!("{base}/apis/import");
    let import = |body: Value| call(app, session, "POST", &import_url, Some(body));
    let v1 = json!({ "document": document("1", json!({ "type": "integer" }), "/stock"),
        "version": "1", "status": "stable", "mode": "block", "pool_id": pool["id"], "host": "",
        "access": { "public": true } });
    let (status, body) = import(v1.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["api"]["name"], "Shop");
    assert_eq!(body["route"]["prefix"], "/shop");
    assert_eq!(body["route"]["version"], "1");
    assert!(
        body["created"]["api"].as_bool().unwrap() && body["created"]["route"].as_bool().unwrap()
    );
    let api_id = body["api"]["id"].clone();

    // A dry run reports without storing; importing the same document again keeps the route.
    let v2 = json!({ "document": document("2", json!({ "type": "string", "pattern": "^[a-z]+$" }), "/reviews"),
        "version": "2", "status": "beta", "mode": "block", "pool_id": pool["id"], "host": "",
        "access": { "public": true }, "dry_run": true });
    let (status, body) = import(v2.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["created"]["version"].as_bool().unwrap() && !body["created"]["api"].as_bool().unwrap()
    );
    let (_, routes) = call(app, session, "GET", &format!("{base}/routes"), None).await;
    assert_eq!(routes.as_array().unwrap().len(), 1);
    let mut v2 = v2;
    v2["dry_run"] = json!(false);
    assert_eq!(import(v2).await.0, StatusCode::OK);
    let (status, body) = import(v1).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !body["created"]["route"].as_bool().unwrap()
            && !body["created"]["version"].as_bool().unwrap()
    );
    assert_eq!(body["api"]["id"], api_id);
    let (_, routes) = call(app, session, "GET", &format!("{base}/routes"), None).await;
    assert_eq!(routes.as_array().unwrap().len(), 2, "{routes}");

    // Another API cannot take over the route of an imported one.
    let (status, _) = import(
        json!({ "document": document("1", json!({}), "/x"), "name": "Other",
        "version": "1", "pool_id": pool["id"], "host": "", "access": { "public": true } }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body) = import(json!({ "document": { "openapi": "3.1.0", "paths": {} },
        "pool_id": pool["id"], "access": { "public": true } }))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/shop/items/5").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "import not deployed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Stable v1 answers the default path; each version is checked against its own document.
    assert_eq!(get(&gw, "/shop/items/x").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        get(&gw, "/v1/shop/items/5").await,
        (StatusCode::OK, "api /shop/items/5".into())
    );
    assert_eq!(get(&gw, "/v1/shop/stock").await.0, StatusCode::OK);
    assert_eq!(
        get(&gw, "/v1/shop/reviews").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(get(&gw, "/v2/shop/items/abc").await.0, StatusCode::OK);
    assert_eq!(
        get(&gw, "/v2/shop/items/5").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(get(&gw, "/v2/shop/reviews").await.0, StatusCode::OK);
    assert_eq!(
        get_with(&gw, "/shop/reviews", &[("api-version", "2")])
            .await
            .0,
        StatusCode::OK
    );

    // Without its own document a version falls back to the API's.
    let api_id = api_id.as_str().unwrap();
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/apis/{api_id}/versions/2/schema"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/v2/shop/items/5").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "version document not removed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn declarative_configuration_is_applied() {
    let dir = temp_dir("declarative");
    let target = upstream("api").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-declarative", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let config_url = format!("/api/v1/tenants/{}/config", control.tenant);
    let routes_url = format!("/api/v1/tenants/{}/routes", control.tenant);
    let dry_url = format!("{config_url}?dry_run=true");
    let apply = |dry_run: bool, doc: Value| {
        let url = if dry_run { &dry_url } else { &config_url };
        call(app, session, "PUT", url, Some(doc))
    };
    let document = json!({
        "format": 1,
        "pools": [{ "name": "shop", "targets": [target.to_string()] }],
        "apis": [{ "name": "Shop", "versions": [{ "name": "1", "status": "stable" }] }],
        "routes": [{ "api": "Shop", "version": "1", "prefix": "/shop", "pool": "shop",
            "access": { "public": true } }],
        "lists": [{ "name": "office", "items": ["10.0.0.0/8"] }],
        "rules": [{ "description": "admin from the office only",
            "expression": "http.path starts_with \"/shop/admin\" and not ip.src in $office",
            "action": { "type": "block", "status": 403 } }]
    });

    // A dry run reports what would change without storing it.
    let (status, body) = apply(true, document.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["changes"]["routes"]["added"], 1);
    assert_eq!(body["changes"]["rules"]["added"], 1);
    let (_, routes) = call(app, session, "GET", &routes_url, None).await;
    assert_eq!(routes, json!([]));

    let (status, body) = apply(false, document.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["pools"]["added"], 1);
    let (_, routes) = call(app, session, "GET", &routes_url, None).await;
    let route_id = routes[0]["id"].clone();

    // The export names objects instead of using ids; applying it again changes nothing.
    let (status, exported) = call(app, session, "GET", &config_url, None).await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["routes"][0]["pool"], "shop");
    assert_eq!(exported["routes"][0]["api"], "Shop");
    assert!(exported["routes"][0].get("id").is_none(), "{exported}");
    let (status, body) = apply(false, exported.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for kind in ["apis", "pools", "routes", "rules", "lists", "waf"] {
        assert_eq!(
            body["changes"][kind],
            json!({ "added": 0, "changed": 0, "removed": 0 }),
            "{kind}"
        );
    }

    // A changed route keeps its id; sections that are absent stay as they are.
    let mut changed = json!({ "format": 1, "routes": exported["routes"].clone() });
    changed["routes"][0]["timeout_ms"] = json!(5000);
    let (status, body) = apply(false, changed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["changes"]["routes"],
        json!({ "added": 0, "changed": 1, "removed": 0 })
    );
    assert_eq!(body["changes"]["rules"]["removed"], 0);
    let (_, routes) = call(app, session, "GET", &routes_url, None).await;
    assert_eq!(routes[0]["id"], route_id);
    assert_eq!(routes[0]["timeout_ms"], 5000);

    // Invalid documents name the place of the error and store nothing.
    let mut unknown_pool = document.clone();
    unknown_pool["routes"][0]["pool"] = json!("missing");
    let mut two_stable = document.clone();
    two_stable["apis"][0]["versions"] = json!([{ "name": "1", "status": "stable" },
        { "name": "2", "status": "stable" }]);
    let cases = [
        (unknown_pool, "routes[0]: unknown pool"),
        (two_stable, "apis[0]: at most one version"),
        (
            json!({ "format": 1, "pools": [] }),
            "its pool is no longer configured",
        ),
        (json!({ "format": 2 }), "format 2"),
    ];
    for (doc, message) in cases {
        let (status, body) = apply(false, doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["message"].as_str().unwrap().contains(message),
            "{body}"
        );
    }
    let (status, _) = apply(false, json!({ "format": 1, "pool": [] })).await;
    assert!(status.is_client_error());

    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("/api/v1/tenants/{}/deployments", control.tenant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, "/shop/items").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "configuration not deployed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(get(&gw, "/v1/shop/admin").await.0, StatusCode::FORBIDDEN);

    // Removing the rules through the document leaves everything else in place.
    let (status, body) = apply(false, json!({ "format": 1, "rules": [] })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["rules"]["removed"], 1);
    assert_eq!(body["changes"]["routes"]["changed"], 0);
}

/// POST with a body over TLS to the gateway's public listener.
async fn post_gw(
    gw: &Gateway,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::post(path)
        .header("host", "localhost")
        .header("content-type", content_type)
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// M5: the managed ruleset inspects path, arguments, cookies, headers and form/JSON bodies; it
/// only records findings in monitor mode (the default), blocks in block mode and honors exceptions.
#[tokio::test]
async fn managed_rules_block_attacks_and_honor_exceptions() {
    let dir = temp_dir("waf");
    let target = upstream("app").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-waf", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "app" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "app", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/app", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let sqli = "/app/items?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";

    // Default: monitor – the request passes.
    assert_eq!(eventually_ok(&gw, "/app/x").await, "app /app/x");
    assert_eq!(get(&gw, sqli).await.0, StatusCode::OK);
    let (_, waf) = call(app, session, "GET", &format!("{base}/firewall/waf"), None).await;
    assert_eq!(waf["mode"], "monitor");

    // Block, with an exception for SQL-like search terms in arg:q below /app/search.
    let (status, body) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({ "mode": "block", "disabled": ["nope"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let settings = json!({ "mode": "block", "exceptions": [
        { "rule": "sqli", "path_prefix": "/app/search", "location": "arg:q" }
    ] });
    let (status, body) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(settings),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Live on save (ADR-0082): nothing stays in the draft.
    let (_, changes) = call(app, session, "GET", &format!("{base}/changes"), None).await;
    assert_eq!(changes["waf"]["changed"], 0, "{changes}");

    let deadline = Instant::now() + Duration::from_secs(10);
    while get(&gw, sqli).await.0 != StatusCode::FORBIDDEN {
        assert!(Instant::now() < deadline, "block mode not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, body) = get(&gw, sqli).await;
    assert!(body.contains(r#""error":"blocked""#), "{body}");
    for path in [
        "/app/files?name=..%2F..%2F..%2Fetc%2Fpasswd",
        "/app/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
        "/app/x?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    ] {
        assert_eq!(get(&gw, path).await.0, StatusCode::FORBIDDEN, "{path}");
    }
    // The exception lets the same SQL through as a search term – only there.
    let search = "/app/search?q=1%27%20UNION%20SELECT%20a%20FROM%20b--";
    assert_eq!(get(&gw, search).await.0, StatusCode::OK);
    assert_eq!(
        get(&gw, &search.replace("q=", "term=")).await.0,
        StatusCode::FORBIDDEN
    );
    // Everyday values pass.
    assert_eq!(
        get(
            &gw,
            "/app/x?name=Patrick%20O%27Brien&plan=select%20a%20plan"
        )
        .await
        .0,
        StatusCode::OK
    );

    // Bodies: JSON and form fields are inspected, harmless ones forwarded unchanged.
    let json_attack = br#"{"comment":"<img src=x onerror=alert(1)>"}"#.to_vec();
    assert_eq!(
        post_gw(&gw, "/app/comments", "application/json", json_attack)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let form_attack = b"cmd=x%3B%20cat%20%2Fetc%2Fpasswd".to_vec();
    assert_eq!(
        post_gw(
            &gw,
            "/app/run",
            "application/x-www-form-urlencoded",
            form_attack
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = post_gw(
        &gw,
        "/app/comments",
        "application/json",
        br#"{"comment":"nice"}"#.to_vec(),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "app /app/comments")
    );
    // Bodies above the buffer limit are streamed without body inspection.
    let mut big = b"{\"pad\":\"".to_vec();
    big.extend(std::iter::repeat_n(b'a', 200 * 1024));
    big.extend(b"\",\"x\":\"<script>alert(1)</script>\"}");
    assert_eq!(
        post_gw(&gw, "/app/upload", "application/json", big).await.0,
        StatusCode::OK
    );

    // The security events reach the control plane (batched over the sync API), filterable, with
    // the location but never the value.
    let deadline = Instant::now() + Duration::from_secs(10);
    let events = loop {
        let (status, events) = call(
            app,
            session,
            "GET",
            &format!("{base}/security-events?action=block&rule=managed:sqli"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        if events.as_array().is_some_and(|e| e.len() >= 2) {
            break events;
        }
        assert!(Instant::now() < deadline, "events not delivered: {events}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let first = &events[0];
    assert_eq!(first["rule"], "managed:sqli.union", "{events}");
    assert_eq!(first["action"], "block");
    assert_eq!(first["location"], "arg:term");
    assert_eq!(first["route"], "*/app");
    assert_eq!(first["method"], "GET");
    assert!(
        !events.to_string().contains("UNION"),
        "no request content: {events}"
    );
    let (_, page) = call(
        app,
        session,
        "GET",
        &format!("{base}/security-events?limit=1&before={}", first["id"]),
        None,
    )
    .await;
    assert_eq!(page.as_array().unwrap().len(), 1);
    assert!(page[0]["id"].as_i64() < first["id"].as_i64());

    // Spam heuristics on form bodies: honeypot field, identical bodies; this client was blocked
    // above, so its reputation counts too unless excepted.
    let form = "application/x-www-form-urlencoded";
    let spam = |exceptions: Value| {
        json!({ "mode": "block", "exceptions": exceptions,
            "spam": { "enabled": true, "honeypots": ["website"], "duplicates": 1 } })
    };
    let base = &base;
    let deploy = |settings: Value| async move {
        let (status, body) = call(
            app,
            session,
            "PUT",
            &format!("{base}/firewall/waf"),
            Some(settings),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        call(app, session, "POST", &format!("{base}/deployments"), None).await;
    };
    deploy(spam(json!([{ "rule": "spam.reputation" }]))).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while post_gw(&gw, "/app/contact", form, b"name=Ada&website=x".to_vec())
        .await
        .0
        != StatusCode::FORBIDDEN
    {
        assert!(Instant::now() < deadline, "spam settings not active");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let comment = || {
        post_gw(
            &gw,
            "/app/contact",
            form,
            b"name=Ada&text=Hello+there".to_vec(),
        )
    };
    assert_eq!(comment().await.0, StatusCode::OK);
    assert_eq!(comment().await.0, StatusCode::FORBIDDEN, "identical body");
    deploy(spam(json!([]))).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while post_gw(&gw, "/app/contact", form, b"fresh=1".to_vec())
        .await
        .0
        != StatusCode::FORBIDDEN
    {
        assert!(Instant::now() < deadline, "reputation not applied");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// M5: quotas are counted across gateways by the control plane: after the reports (every 2 s) a
/// quota used up on two gateways together is refused on both.
#[tokio::test]
async fn quotas_are_counted_across_gateways() {
    let dir = temp_dir("quota");
    let target = upstream("q").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "q" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "q", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/q", "pool_id": pool["id"], "access": { "public": true },
        "quotas": [{ "key": "ip", "requests": 0, "period": "day" }] });
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(route.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "zero requests");
    let mut route = route;
    route["quotas"][0]["requests"] = json!(5);
    let (status, body) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let mut gateways = Vec::new();
    for name in ["gw-q1", "gw-q2"] {
        let (_, node) = call(
            app,
            session,
            "POST",
            "/api/v1/nodes",
            Some(json!({ "name": name, "role": "gateway" })),
        )
        .await;
        let sub = dir.join(name);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        gateways.push(
            gateway(
                &sub,
                &control,
                node["signing_key"].as_str().unwrap(),
                node["token"].as_str().unwrap(),
            )
            .await,
        );
    }
    let (gw1, gw2) = (&gateways[0], &gateways[1]);
    // Both run the route before anything is counted: waiting on one of them only let gw1 answer
    // 404 under load.
    synced(&control, gw1).await;
    synced(&control, gw2).await;
    assert_eq!(
        eventually_ok(gw2, "/q/warmup").await,
        "q /q/warmup",
        "gw2 has the route"
    );
    // The warm-up counted 1 on gw2; three more on gw1.
    for _ in 0..3 {
        assert_eq!(get(gw1, "/q/a").await.0, StatusCode::OK);
    }
    // After the reports both know the total (4). Within one report interval each gateway may let
    // one more through without knowing the other's (the soft limit): at most 4 + 2.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let mut allowed = 0;
    for gw in [gw1, gw2, gw1, gw2] {
        if get(gw, "/q/b").await.0 == StatusCode::OK {
            allowed += 1;
        }
    }
    assert!((1..=2).contains(&allowed), "{allowed} more allowed");
    tokio::time::sleep(Duration::from_millis(4500)).await;
    for gw in [gw1, gw2] {
        let (status, body) = get(gw, "/q/c").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(body.contains("rate_limited"), "{body}");
    }
}

/// A gateway without a token that joins with a setup key (and receives the signing key).
async fn joining_gateway(dir: &Path, control: &Control, setup_key: &str) -> Gateway {
    joining_node(dir, control, setup_key, "GW_eu.1", "").await
}

async fn joining_node(
    dir: &Path,
    control: &Control,
    setup_key: &str,
    name: &str,
    listener_extra: &str,
) -> Gateway {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("gw.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("gw-key.pem"), cert.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("setup.key"), setup_key).unwrap();
    let d = dir.display();
    let toml = format!(
        r#"
        [listener]
        address = "127.0.0.1:0"
        tls = {{ cert = "{d}/gw.pem", key = "{d}/gw-key.pem" }}
        {listener_extra}
        [admin]
        address = "127.0.0.1:0"
        [sync]
        endpoint = "https://localhost:{port}"
        ca = "{d}/sync-ca.pem"
        setup_key_file = "{d}/setup.key"
        node_name = "{name}"
        state_dir = "{d}/state"
        "#,
        port = control.sync_addr.port(),
    );
    let server = Server::bind(&GatewayConfig::from_toml(&toml).unwrap())
        .await
        .unwrap();
    let (addr, admin) = (server.local_addr().unwrap(), server.admin_addr().unwrap());
    let edge = server.edge_addr();
    let routing = server.routing();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Gateway {
        addr,
        http: None,
        edge,
        dns: None,
        routing,
        admin,
        root: cert.cert.der().clone(),
        _stop: tx,
    }
}

/// ADR-0125: the oldest database node keeps the primaries, the others run read replicas of the
/// databases with `read_replication.mode = auto` and learn of the rest only to delete their files.
#[tokio::test]
async fn database_nodes_receive_primaries_replicas_and_the_rest() {
    use opngw_proto::database::WatchRequest;
    use opngw_proto::database::database_client::DatabaseClient;

    let dir = temp_dir("db-replicas");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "db", "role": "database", "ttl_hours": 1, "max_uses": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut client = sync_client(&dir, &control).await;
    let secret = created["secret"].as_str().unwrap();
    let first = join(&mut client, secret).await.unwrap();
    // Created a moment later: the second node is younger.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let second = join(&mut client, secret).await.unwrap();

    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut databases = DatabaseClient::new(channel);
    let watch = |token: String, url: &str| {
        let request = WatchRequest {
            known_version: 0,
            software_version: "0.1.6".into(),
            replication_url: url.into(),
        };
        let mut databases = databases.clone();
        async move {
            databases
                .watch(bearer(request, &token))
                .await
                .unwrap()
                .into_inner()
        }
    };
    let mut primary = watch(first.token.clone(), "http://db1:9100").await;
    let mut replica = watch(second.token.clone(), "http://db2:9100").await;

    let base = format!("/api/v1/tenants/{}/databases", control.tenant);
    let (status, plain) = call(
        app,
        session,
        "POST",
        &base,
        Some(json!({ "name": "plain" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{plain}");
    assert_eq!(plain["read_replication"]["mode"], "disabled");
    let (status, read) = call(
        app,
        session,
        "POST",
        &base,
        Some(json!({ "name": "read", "read_replication": { "mode": "auto" } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{read}");
    let (plain, read) = (
        plain["id"].as_str().unwrap().to_owned(),
        read["id"].as_str().unwrap().to_owned(),
    );

    let state = loop {
        let state = next_message(&mut primary).await;
        if state.databases.len() == 2 {
            break state;
        }
    };
    assert_eq!(state.elsewhere, Vec::<String>::new());
    for database in &state.databases {
        assert!(database.primary_url.is_empty() && database.replication_token.is_empty());
        assert_eq!(database.replication_token_hash.len(), 32);
    }
    let hash_of = |id: &str| {
        state
            .databases
            .iter()
            .find(|d| d.id == id)
            .unwrap()
            .replication_token_hash
            .clone()
    };
    let state = loop {
        let state = next_message(&mut replica).await;
        if state.databases.len() == 1 && state.elsewhere.len() == 1 {
            break state;
        }
    };
    assert_eq!(state.elsewhere, std::slice::from_ref(&plain));
    let copy = &state.databases[0];
    assert_eq!(copy.id, read);
    assert_eq!(copy.primary_url, "http://db1:9100");
    assert_eq!(copy.replication_token_hash, Vec::<u8>::new());
    let hash = ring::digest::digest(&ring::digest::SHA256, copy.replication_token.as_bytes());
    assert_eq!(hash.as_ref(), hash_of(&read).as_slice());

    // Disabled again: the replica's node only deletes its copy.
    let (status, body) = call(
        app,
        session,
        "PATCH",
        &format!("{base}/{read}"),
        Some(json!({ "read_replication": { "mode": "disabled" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["read_replication"]["mode"], "disabled");
    let (status, _) = call(
        app,
        session,
        "PATCH",
        &format!("{base}/{read}"),
        Some(json!({ "read_replication": { "mode": "sometimes" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let state = loop {
        let state = next_message(&mut replica).await;
        if state.databases.is_empty() {
            break state;
        }
    };
    let mut elsewhere = state.elsewhere.clone();
    elsewhere.sort();
    let mut both = vec![plain, read];
    both.sort();
    assert_eq!(elsewhere, both);

    // A node before agent 0.1.6 keeps receiving every database, as before.
    let mut old = databases
        .watch(bearer(
            WatchRequest {
                known_version: 0,
                software_version: "0.1.5".into(),
                replication_url: String::new(),
            },
            &second.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let state = next_message(&mut old).await;
    assert_eq!(state.databases.len(), 2);
    assert_eq!(state.elsewhere, Vec::<String>::new());
}

/// M19: database nodes receive the databases with the hashes of their tokens, never a token.
#[tokio::test]
async fn database_nodes_receive_databases_and_token_hashes() {
    use opngw_proto::database::WatchRequest;
    use opngw_proto::database::database_client::DatabaseClient;

    let dir = temp_dir("databases");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "db", "role": "database", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut client = sync_client(&dir, &control).await;
    let joined = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(joined.role, "database");
    let denied = client
        .subscribe(bearer(
            opngw_proto::sync::SubscribeRequest::default(),
            &joined.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut databases = DatabaseClient::new(channel);
    let mut stream = databases
        .watch(bearer(
            WatchRequest {
                known_version: 0,
                software_version: "test".into(),
                replication_url: String::new(),
            },
            &joined.token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(next_message(&mut stream).await.databases.len(), 0);

    let base = format!("/api/v1/tenants/{}/databases", control.tenant);
    let (status, db) = call(app, session, "POST", &base, Some(json!({ "name": "shop" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{db}");
    let (status, _) = call(app, session, "POST", &base, Some(json!({ "name": "shop" }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let id = db["id"].as_str().unwrap().to_owned();
    let (status, token) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/tokens"),
        Some(json!({ "name": "app" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let secret = token["token_secret"].as_str().unwrap().to_owned();
    let (_, listed) = call(app, session, "GET", &format!("{base}/{id}/tokens"), None).await;
    assert!(listed[0].get("token_secret").is_none(), "{listed}");

    let state = loop {
        let state = next_message(&mut stream).await;
        if state
            .databases
            .first()
            .is_some_and(|d| !d.token_hashes.is_empty())
        {
            break state;
        }
    };
    assert_eq!(state.databases[0].id, id);
    assert_eq!(state.databases[0].max_bytes, 1024 * 1024 * 1024);
    let hash = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    assert_eq!(state.databases[0].token_hashes, [hash.as_ref().to_vec()]);
    assert!(!format!("{state:?}").contains(&secret));

    let token_id = token["id"].as_str().unwrap();
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/{id}/tokens/{token_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        next_message(&mut stream).await.databases[0]
            .token_hashes
            .len(),
        0
    );
    // A point-in-time restore reaches the node as a request it applies once.
    let restore = format!("{base}/{id}/restore");
    let future = clock::format(clock::now() + clock::hours(1));
    let (status, _) = call(
        app,
        session,
        "POST",
        &restore,
        Some(json!({ "at": future })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let at = clock::format(clock::now());
    let (status, body) = call(app, session, "POST", &restore, Some(json!({ "at": at }))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["restored_to"], at);
    let requested = next_message(&mut stream).await;
    assert_eq!(requested.databases[0].restore_id.len(), 36);
    assert_ne!(requested.databases[0].restore_at_ms, 0);
    let (status, _) = call(app, session, "DELETE", &format!("{base}/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(next_message(&mut stream).await.databases.len(), 0);
}

/// Ids of the keys the control plane derives itself, known exactly so the helpers below never
/// mistake a user's key for one of them by its id's look.
struct DerivedKeys {
    /// The platform buckets' backup keys.
    platform: Vec<String>,
    /// The tenant's console key (ADR-0105).
    console: String,
}

/// Ids of the buckets' signing keys (ADR-0127 addendum) in `state`, first generation.
fn signing_ids(state: &opngw_proto::storage::StorageState) -> Vec<String> {
    state
        .buckets
        .iter()
        .map(|b| opngw_control::storage::signing_key_id(b.id.parse().unwrap(), 0))
        .collect()
}

/// A storage state without the platform buckets of backups, their keys and the buckets'
/// signing keys.
fn tenant_only(
    mut state: opngw_proto::storage::StorageState,
    derived: &DerivedKeys,
) -> opngw_proto::storage::StorageState {
    // Signing keys are checked on their own.
    let signing = signing_ids(&state);
    state.buckets.retain(|b| !b.name.starts_with("opngw-"));
    state
        .keys
        .retain(|k| !derived.platform.contains(&k.id) && !signing.contains(&k.id));
    state
}

/// The state without the tenant's console key (ADR-0105), and that key.
fn console_key(
    mut state: opngw_proto::storage::StorageState,
    derived: &DerivedKeys,
) -> Option<(
    opngw_proto::storage::AccessKey,
    opngw_proto::storage::StorageState,
)> {
    let at = state.keys.iter().position(|k| k.id == derived.console)?;
    Some((state.keys.remove(at), state))
}

/// A TLS channel to the control plane's node APIs.
async fn storage_channel(dir: &Path, control: &Control) -> tonic::transport::Channel {
    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap()
}

async fn next_message<T>(stream: &mut tonic::Streaming<T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

async fn next_state(
    stream: &mut tonic::Streaming<opngw_proto::storage::StorageState>,
) -> opngw_proto::storage::StorageState {
    tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

/// ADR-0139: storage nodes report their private addresses, receive every bucket's replica set
/// with the peers and the replication secret, a primary's report makes a replacement ready, and
/// the API shows the replicas.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn storage_nodes_receive_placements_and_report_replicas() {
    use opngw_control::storage_placement::PlacementParams;
    use opngw_proto::storage::storage_client::StorageClient;
    use opngw_proto::storage::{BucketReport, ReplicaHealth, ReplicaReport, WatchRequest};

    let dir = temp_dir("storage-replication");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "storage", "role": "storage", "ttl_hours": 1, "max_uses": 4 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut client = sync_client(&dir, &control).await;
    let mut nodes = Vec::new();
    for _ in 0..4 {
        let joined = join(&mut client, created["secret"].as_str().unwrap())
            .await
            .unwrap();
        nodes.push((joined.node_id, joined.token));
    }
    let mut storage = StorageClient::new(storage_channel(&dir, &control).await);
    let report = |n: usize, buckets: Vec<BucketReport>| ReplicaReport {
        s3_url: format!("http://10.0.0.{n}:9000"),
        replication_url: format!("http://10.0.0.{n}:9001"),
        buckets,
        software_version: "test".into(),
        capabilities: vec!["chunks".into()],
    };
    // Addresses must be URLs.
    let mut bad = report(0, Vec::new());
    bad.s3_url = "10.0.0.1:9000".into();
    let denied = storage.report(bearer(bad, &nodes[0].1)).await.unwrap_err();
    assert_eq!(denied.code(), tonic::Code::InvalidArgument);
    // Three nodes report; the fourth stays silent for now.
    for (n, (_, token)) in nodes.iter().enumerate().take(3) {
        storage
            .report(bearer(report(n, Vec::new()), token))
            .await
            .unwrap();
    }
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("/api/v1/tenants/{}/storage/buckets", control.tenant),
        Some(json!({ "name": "media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let path = format!(
        "/api/v1/tenants/{}/storage/buckets/media/replication",
        control.tenant
    );
    let (status, view) = call(app, session, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "unplaced");

    let store = Arc::clone(&control.state.storage);
    let platform: Vec<Uuid> = opngw_control::storage::platform_buckets()
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    let params = PlacementParams::default();
    let now = opngw_control::clock::now();
    assert!(
        store
            .reconcile_storage_placements(params, &platform, now)
            .await
            .unwrap()
    );
    // Settled: a second pass changes nothing.
    assert!(
        !store
            .reconcile_storage_placements(params, &platform, now)
            .await
            .unwrap()
    );
    let mut stream = storage
        .watch(bearer(
            WatchRequest {
                known_version: 0,
                software_version: "test".into(),
            },
            &nodes[1].1,
        ))
        .await
        .unwrap()
        .into_inner();
    let state = next_state(&mut stream).await;
    assert_eq!(state.node_id, nodes[1].0);
    assert_eq!(state.replication_secret.len(), 32);
    assert_eq!(state.peers.len(), 3);
    assert!(
        state
            .peers
            .iter()
            .all(|p| p.replication_url.ends_with(":9001"))
    );
    // Every bucket, the platform's included, has three ready replicas.
    assert_eq!(state.buckets.len(), 3);
    let media = state.buckets.iter().find(|b| b.name == "media").unwrap();
    let placement = media.placement.as_ref().unwrap();
    assert_eq!(placement.epoch, 1);
    assert_eq!(placement.replicas.len(), 3);
    assert!(placement.replicas.iter().all(|r| r.ready));
    // Every replica reported the `chunks` capability: the bucket writes chunks (ADR-0161).
    assert!(media.chunks);
    assert_eq!(media.chunk_key.len(), 32);
    let primary = placement.replicas[0].node_id.clone();
    let token_of = |id: &str| nodes.iter().find(|(n, _)| n == id).unwrap().1.clone();
    let index_of = |id: &str| nodes.iter().position(|(n, _)| n == id).unwrap();

    // The primary reports itself serving and its followers in sync.
    let followers: Vec<String> = placement.replicas[1..]
        .iter()
        .map(|r| r.node_id.clone())
        .collect();
    let primary_report = |followers: &[String]| BucketReport {
        bucket: "media".into(),
        epoch: 1,
        primary: true,
        active: true,
        replicas: followers
            .iter()
            .map(|f| ReplicaHealth {
                node_id: f.clone(),
                in_sync: true,
                last_contact_ms: Some(100),
            })
            .collect(),
        stored_bytes: 4096,
        scrub_repaired: 1,
        scrub_failed: 0,
    };
    storage
        .report(bearer(
            report(index_of(&primary), vec![primary_report(&followers)]),
            &token_of(&primary),
        ))
        .await
        .unwrap();
    let (_, view) = call(app, session, "GET", &path, None).await;
    assert_eq!(view["status"], "replicated", "{view}");
    assert_eq!(view["replication_factor"], 3);
    assert_eq!(view["replicas"][0]["role"], "primary");
    let (status, page) = call(app, session, "GET", "/api/v1/storage/replication", None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 3);

    // The fourth node reports; a follower goes silent past `replace_after`: the fourth replaces
    // it as filling, and the primary's report makes it ready.
    let silent = followers[0].clone();
    let fourth = nodes[3].0.clone();
    let later = now + Duration::from_secs(1000);
    for (n, (id, _)) in nodes.iter().enumerate() {
        if *id != silent {
            // Reports at `later`: through the store, as the clock cannot be moved.
            let row = opngw_control::store::StorageReport {
                s3_url: format!("http://10.0.0.{n}:9000"),
                replication_url: format!("http://10.0.0.{n}:9001"),
                buckets: Vec::new(),
                capabilities: vec!["chunks".into()],
            };
            store
                .storage_report(
                    Uuid::parse_str(id).unwrap(),
                    &row,
                    &opngw_control::storage::platform_buckets(),
                    later,
                )
                .await
                .unwrap();
        }
    }
    assert!(
        store
            .reconcile_storage_placements(params, &platform, later)
            .await
            .unwrap()
    );
    let (_, view) = call(app, session, "GET", &path, None).await;
    assert_eq!(view["status"], "degraded", "{view}");
    let replicas = view["replicas"].as_array().unwrap();
    assert!(replicas.iter().all(|r| r["node_id"] != silent.as_str()));
    let filling = replicas
        .iter()
        .find(|r| r["node_id"] == fourth.as_str())
        .unwrap();
    assert_eq!(filling["ready"], false);
    let now_followers: Vec<String> = replicas[1..]
        .iter()
        .map(|r| r["node_id"].as_str().unwrap().to_owned())
        .collect();
    storage
        .report(bearer(
            report(index_of(&primary), vec![primary_report(&now_followers)]),
            &token_of(&primary),
        ))
        .await
        .unwrap();
    let (_, view) = call(app, session, "GET", &path, None).await;
    assert_eq!(view["status"], "replicated", "{view}");

    // The primary goes silent past `failover_after`: a ready follower takes over under a new
    // epoch.
    let much_later = later + Duration::from_secs(60);
    for (n, (id, _)) in nodes.iter().enumerate() {
        if *id != silent && *id != primary {
            let row = opngw_control::store::StorageReport {
                s3_url: format!("http://10.0.0.{n}:9000"),
                replication_url: format!("http://10.0.0.{n}:9001"),
                buckets: Vec::new(),
                capabilities: vec!["chunks".into()],
            };
            store
                .storage_report(
                    Uuid::parse_str(id).unwrap(),
                    &row,
                    &opngw_control::storage::platform_buckets(),
                    much_later,
                )
                .await
                .unwrap();
        }
    }
    assert!(
        store
            .reconcile_storage_placements(params, &platform, much_later)
            .await
            .unwrap()
    );
    let (_, view) = call(app, session, "GET", &path, None).await;
    assert_eq!(view["epoch"], 2, "{view}");
    assert_ne!(view["replicas"][0]["node_id"], primary.as_str());
}

/// M19: storage nodes receive buckets with their data keys and access keys with their secrets
/// over the storage API, and nothing of the data plane.
#[tokio::test]
async fn storage_nodes_receive_buckets_and_access_keys() {
    use opngw_proto::storage::WatchRequest;
    use opngw_proto::storage::storage_client::StorageClient;

    let dir = temp_dir("storage");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "storage", "role": "storage", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut client = sync_client(&dir, &control).await;
    let joined = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(joined.role, "storage");

    // No routing configuration, tenant secrets or target certificates.
    let denied = client
        .subscribe(bearer(
            opngw_proto::sync::SubscribeRequest::default(),
            &joined.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    let certify = opngw_proto::sync::CertifyRequest {
        csr_pem: String::new(),
        purpose: String::new(),
    };
    let denied = client
        .certify(bearer(certify, &joined.token))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut storage = StorageClient::new(channel);
    let watch = || WatchRequest {
        known_version: 0,
        software_version: "test".into(),
    };
    // The storage API is for storage nodes only.
    let gateway = join(&mut client, &setup_key(&control, "gateway", "eu").await)
        .await
        .unwrap();
    let denied = storage
        .watch(bearer(watch(), &gateway.token))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    // A node that knows nothing receives the (empty) state at once.
    let mut stream = storage
        .watch(bearer(watch(), &joined.token))
        .await
        .unwrap()
        .into_inner();
    // Beside the tenants' buckets the node always serves the platform bucket of database
    // backups, with a key of its own.
    let first = next_state(&mut stream).await;
    let names: Vec<&str> = first.buckets.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["opngw-backups", "opngw-postgres-backups"]);
    assert_eq!(first.keys[0].buckets, ["opngw-backups"]);
    assert_eq!(first.keys[1].buckets, ["opngw-postgres-backups"]);
    assert_ne!(first.keys[0].secret, first.keys[1].secret);
    assert_ne!(first.buckets[0].data_key, first.buckets[1].data_key);
    let backup_secret = first.keys[0].secret.clone();
    let postgres_secret = first.keys[1].secret.clone();
    let derived = DerivedKeys {
        platform: first.keys.iter().map(|k| k.id.clone()).collect(),
        console: opngw_control::storage::console_credentials(
            control.state.storage.as_ref(),
            control.state.vault.as_ref().unwrap(),
            control.tenant,
        )
        .await
        .unwrap()
        .0,
    };
    let first = tenant_only(first, &derived);
    assert!(first.buckets.is_empty() && first.keys.is_empty());

    let base = format!("/api/v1/tenants/{}/storage", control.tenant);
    for name in ["media", "backups"] {
        let (status, body) = call(
            app,
            session,
            "POST",
            &format!("{base}/buckets"),
            Some(json!({ "name": name })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/buckets"),
        Some(json!({ "name": "media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/buckets"),
        Some(json!({ "name": "Bad_Name" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, key) = call(
        app,
        session,
        "POST",
        &format!("{base}/keys"),
        Some(json!({ "name": "uploads", "write": true, "buckets": ["media"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let secret = key["secret"].as_str().unwrap().to_owned();
    let id = key["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/keys"),
        Some(json!({ "name": "unknown", "buckets": ["missing"] })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, listed) = call(app, session, "GET", &format!("{base}/keys"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["total"], 1);
    assert!(listed["keys"][0].get("secret").is_none(), "{listed}");
    assert_eq!(listed["keys"][0]["buckets"], json!(["media"]));
    for (path, total) in [
        ("keys?q=UPL", 1),
        ("keys?q=none", 0),
        ("buckets?q=MED", 1),
        ("buckets?limit=1", 2),
    ] {
        let (_, page) = call(app, session, "GET", &format!("{base}/{path}"), None).await;
        assert_eq!(page["total"], total, "{path}: {page}");
    }

    // The latest state reaches the node with data keys and the secret. States are pushed as the
    // control plane changes, so an earlier one may still be in flight: wait for the final one.
    let state = loop {
        let raw = next_state(&mut stream).await;
        // Every bucket gets a write key for signed URLs, limited to it (ADR-0127 addendum).
        let signing_ids = signing_ids(&raw);
        let mut signing: Vec<String> = raw
            .keys
            .iter()
            .filter(|k| signing_ids.contains(&k.id) && k.write && !k.all_buckets)
            .flat_map(|k| k.buckets.clone())
            .collect();
        signing.sort();
        let state = tenant_only(raw, &derived);
        if state.buckets.len() == 2 && state.keys.len() == 2 && signing == ["backups", "media"] {
            // The tenant's console key (ADR-0105) reaches all its buckets; the rest are its own keys.
            if let Some((console, state)) = console_key(state, &derived)
                && console.all_buckets
                && console.write
                && console.buckets.is_empty()
            {
                break state;
            }
        }
    };
    let names: Vec<&str> = state.buckets.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["backups", "media"]);
    assert!(state.buckets.iter().all(|b| b.data_key.len() == 32));
    assert_ne!(state.buckets[0].data_key, state.buckets[1].data_key);
    assert_eq!(state.keys[0].id, id);
    assert_eq!(state.keys[0].secret, secret);
    assert_eq!(state.keys[0].buckets, ["media"]);
    assert!(state.keys[0].write && !state.keys[0].all_buckets);

    // Without its only bucket the key reaches nothing and is left out.
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/buckets/media"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let state = tenant_only(next_state(&mut stream).await, &derived);
    assert_eq!(state.buckets.len(), 1);
    // Only the console key is left: the tenant still has a bucket.
    assert_eq!(state.keys.len(), 1, "a key without buckets reaches nothing");
    assert_eq!(state.keys[0].id, derived.console);
    // The database stream hands out the same backup key.
    let mut databases = opngw_proto::database::database_client::DatabaseClient::new(
        storage_channel(&dir, &control).await,
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "db", "role": "database", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let node = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    let mut db_stream = databases
        .watch(bearer(
            opngw_proto::database::WatchRequest::default(),
            &node.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let backup = next_message(&mut db_stream).await.backup.unwrap();
    assert_eq!(backup.endpoint, "http://storage:9000");
    assert_eq!(backup.bucket, "opngw-backups");
    assert_eq!(backup.secret_access_key, backup_secret);

    // Runners get the PostgreSQL backup bucket, with its own key.
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "runner", "role": "runner", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let runner = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    let target = opngw_proto::runner::runner_client::RunnerClient::new(
        storage_channel(&dir, &control).await,
    )
    .backup_target(bearer(
        opngw_proto::runner::BackupTargetRequest {},
        &runner.token,
    ))
    .await
    .unwrap()
    .into_inner();
    assert_eq!(target.bucket, "opngw-postgres-backups");
    assert_eq!(target.access_key_id, "OGWPGBACKUPS00000000");
    assert_eq!(target.secret_access_key, postgres_secret);
    // Other roles cannot ask for it.
    let denied = opngw_proto::runner::runner_client::RunnerClient::new(
        storage_channel(&dir, &control).await,
    )
    .backup_target(bearer(
        opngw_proto::runner::BackupTargetRequest {},
        &node.token,
    ))
    .await
    .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    let (_, audit) = call(
        app,
        session,
        "GET",
        &format!("/api/v1/tenants/{}/audit", control.tenant),
        None,
    )
    .await;
    let audit = audit.to_string();
    for action in [
        "storage.bucket.create",
        "storage.key.create",
        "storage.bucket.delete",
    ] {
        assert!(audit.contains(action), "{action}: {audit}");
    }
    assert!(!audit.contains(&secret));
}

/// The healthy container of `workload`, as a runner reports it.
fn report_containers(
    workload: &opngw_core::workload::Workload,
) -> Vec<opngw_proto::runner::Container> {
    vec![opngw_proto::runner::Container {
        workload: workload.id.clone(),
        replica: 0,
        state: "healthy".into(),
        fingerprint: workload.fingerprint(),
        address: "127.0.0.1:32768".into(),
        exit_code: None,
        message: String::new(),
        ..opngw_proto::runner::Container::default()
    }]
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn runners_receive_signed_assignments_and_report_containers() {
    use opngw_control::store::Application;
    use opngw_core::workload::{Assignment, Workload};
    use opngw_proto::runner::runner_client::RunnerClient;
    use opngw_proto::runner::{Container, RunnerReport, WatchRequest};
    use ring::signature::{ED25519, UnparsedPublicKey};

    let dir = temp_dir("runner");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "runners", "role": "runner", "ttl_hours": 1, "max_uses": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut client = sync_client(&dir, &control).await;
    let joined = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(joined.role, "runner");
    let node = Uuid::parse_str(&joined.node_id).unwrap();

    // Runners get no routing configuration, tenant secrets or target certificates.
    let subscribe = opngw_proto::sync::SubscribeRequest::default();
    let denied = client
        .subscribe(bearer(subscribe, &joined.token))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    let certify = opngw_proto::sync::CertifyRequest {
        csr_pem: String::new(),
        purpose: String::new(),
    };
    let denied = client
        .certify(bearer(certify, &joined.token))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut runner = RunnerClient::new(channel);
    let watch = WatchRequest {
        known_version: 0,
        software_version: "test".into(),
    };
    let mut stream = runner
        .watch(bearer(watch, &joined.token))
        .await
        .unwrap()
        .into_inner();

    // Assign one workload of an application: the runner receives it signed.
    let application = Application {
        id: Uuid::now_v7(),
        tenant_id: control.tenant,
        name: "shop".into(),
        manifest: "version: 1\nname: shop\ncomponents: {}\n".into(),
        created_at: clock::now(),
        updated_at: clock::now(),
    };
    control
        .state
        .applications
        .create_application(
            &application,
            AuditEntry::new(None, "application.create", "test"),
        )
        .await
        .unwrap();
    let workload = Workload {
        id: "shop-production-web".into(),
        tenant: control.tenant.to_string(),
        application: application.id.to_string(),
        environment: "production".into(),
        component: "web".into(),
        image: format!("ghcr.io/acme/web@sha256:{}", "a".repeat(64)),
        port: Some(3000),
        publish: true,
        replicas: 1,
        network: "shop-production".into(),
        ..Workload::default()
    };
    let version = control
        .state
        .runners
        .assign(
            node,
            control.tenant,
            application.id,
            "production",
            std::slice::from_ref(&workload),
        )
        .await
        .unwrap();
    control.state.runner_hub.notify();
    let message = tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(message.version, version);
    let key = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &joined.signing_key,
    )
    .unwrap();
    UnparsedPublicKey::new(&ED25519, &key)
        .verify(&message.assignment, &message.signature)
        .unwrap();
    let assignment = Assignment::from_json(&message.assignment).unwrap();
    assert_eq!(assignment.workloads, std::slice::from_ref(&workload));

    let report = RunnerReport {
        version,
        error: String::new(),
        containers: report_containers(&workload),
        ..RunnerReport::default()
    };
    runner.report(bearer(report, &joined.token)).await.unwrap();
    let containers = control
        .state
        .runners
        .application_containers(application.id)
        .await
        .unwrap();
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].state, "healthy");
    assert_eq!(containers[0].address.as_deref(), Some("127.0.0.1:32768"));

    // The disk it measured shows on the node (ADR-0169 addendum, requirement 3).
    let gib = 1u64 << 30;
    let disk = opngw_proto::runner::DiskReport {
        file_systems: vec![
            opngw_proto::runner::FileSystemSpace {
                path: "/var/lib/opngw-agent".into(),
                total_bytes: 100 * gib,
                available_bytes: 40 * gib,
            },
            opngw_proto::runner::FileSystemSpace {
                path: "/var/lib/containerd".into(),
                total_bytes: 100 * gib,
                // Under 5 %: low.
                available_bytes: 3 * gib,
            },
        ],
        volumes: vec![
            opngw_proto::runner::VolumeUsage {
                name: "opngw-small".into(),
                used_bytes: 10,
            },
            opngw_proto::runner::VolumeUsage {
                name: "opngw-large".into(),
                used_bytes: 5 * gib,
            },
        ],
        measured_at: 1_800_000_000,
    };
    let measured = RunnerReport {
        version,
        containers: report_containers(&workload),
        disk: Some(disk.clone()),
        // More available than the total is cut to the total.
        memory: Some(opngw_proto::runner::MemoryReport {
            total_bytes: 8 * gib,
            available_bytes: 9 * gib,
            measured_at: 1_800_000_000,
        }),
        ..RunnerReport::default()
    };
    runner
        .report(bearer(measured, &joined.token))
        .await
        .unwrap();
    let (_, nodes) = call(app, session, "GET", "/api/v1/nodes", None).await;
    let node = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["role"] == "runner")
        .unwrap();
    assert_eq!(node["disk"]["measured_at"], "2027-01-15T08:00:00.000Z");
    assert_eq!(node["disk"]["file_systems"][0]["low"], false);
    assert_eq!(
        node["disk"]["file_systems"][1]["path"],
        "/var/lib/containerd"
    );
    assert_eq!(node["disk"]["file_systems"][1]["low"], true);
    assert_eq!(node["disk"]["volumes"][0]["name"], "opngw-large");
    assert_eq!(node["disk"]["volumes"][1]["used_bytes"], 10);
    // The memory it measured is kept for placement (M18).
    let memory = control.state.runners.runner_memory().await.unwrap();
    assert_eq!(memory.len(), 1);
    assert_eq!(memory[0].total_bytes, 8 * gib);
    assert_eq!(memory[0].available_bytes, 8 * gib);
    // Low on space: an event of the platform and a mail to the platform admins, once.
    let mut mails = Vec::new();
    for _ in 0..100 {
        mails = control.mails.take();
        if !mails.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].to, "admin@example.com");
    assert!(mails[0].subject.contains("low on disk space"));
    assert!(
        mails[0]
            .text
            .contains("/var/lib/containerd: 3.0 GiB free of 100.0 GiB"),
        "{}",
        mails[0].text
    );
    let actions = || async {
        control
            .state
            .store
            .audit_export(None)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.action)
            .filter(|a| a.starts_with("runner.disk_"))
            .collect::<Vec<_>>()
    };
    assert_eq!(actions().await, ["runner.disk_low"]);
    // A report without a measurement keeps the last one.
    let plain = RunnerReport {
        version,
        containers: report_containers(&workload),
        ..RunnerReport::default()
    };
    runner.report(bearer(plain, &joined.token)).await.unwrap();
    let (_, nodes) = call(app, session, "GET", "/api/v1/nodes", None).await;
    assert!(
        nodes
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["disk"]["volumes"][0]["name"] == "opngw-large")
    );
    assert_eq!(
        control.state.runners.runner_memory().await.unwrap().len(),
        1
    );
    // Still low, or back and forth around the limit: no second event or mail. Only clearly more
    // room (over 7 % and 1.5 GiB) ends it.
    let with_free = |bytes: u64| {
        let mut d = disk.clone();
        d.file_systems[1].available_bytes = bytes;
        d
    };
    let pendulum = [
        disk.clone(),
        with_free(6 * gib),
        with_free(4 * gib),
        with_free(6 * gib),
        with_free(30 * gib),
    ];
    for disk in pendulum {
        let report = RunnerReport {
            version,
            containers: report_containers(&workload),
            disk: Some(disk),
            ..RunnerReport::default()
        };
        runner.report(bearer(report, &joined.token)).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(control.mails.take().is_empty());
    assert_eq!(
        actions().await,
        ["runner.disk_low", "runner.disk_recovered"]
    );

    let bad = RunnerReport {
        version,
        error: String::new(),
        containers: vec![Container {
            state: "dancing".into(),
            ..Container::default()
        }],
        ..RunnerReport::default()
    };
    let refused = runner.report(bearer(bad, &joined.token)).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);

    // Deleting the application empties the assignment.
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!(
            "/api/tenants/{}/applications/{}?api-version=1",
            control.tenant, application.id
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let message = tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(message.version > version);
    assert_eq!(
        Assignment::from_json(&message.assignment)
            .unwrap()
            .workloads,
        []
    );

    // Gateways cannot watch assignments.
    let (_, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "gw", "role": "gateway", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    let gateway = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    let watch = WatchRequest::default();
    let denied = runner
        .watch(bearer(watch, &gateway.token))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
}

/// A runner as the control plane sees it: joined, with a Watch stream open.
struct FakeRunner {
    token: String,
    client: opngw_proto::runner::runner_client::RunnerClient<tonic::transport::Channel>,
    stream: tonic::Streaming<opngw_proto::runner::SignedAssignment>,
}

impl FakeRunner {
    async fn join(dir: &Path, control: &Control) -> Self {
        Self::join_as(dir, control, "").await
    }

    /// Joins and watches as a runner of this agent version (isolates need 0.1.5, ADR-0086).
    async fn join_as(dir: &Path, control: &Control, version: &str) -> Self {
        let (status, created) = call(
            &control.app,
            &control.session,
            "POST",
            "/api/v1/setup-keys",
            Some(json!({ "name": "runner", "role": "runner", "ttl_hours": 1, "max_uses": 1 })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let mut sync = sync_client(dir, control).await;
        let joined = join(&mut sync, created["secret"].as_str().unwrap())
            .await
            .unwrap();
        let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
        let channel = tonic::transport::Channel::from_shared(format!(
            "https://localhost:{}",
            control.sync_addr.port()
        ))
        .unwrap()
        .tls_config(
            tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(ca))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
        let mut client = opngw_proto::runner::runner_client::RunnerClient::new(channel);
        let stream = client
            .watch(bearer(
                opngw_proto::runner::WatchRequest {
                    known_version: 0,
                    software_version: version.into(),
                },
                &joined.token,
            ))
            .await
            .unwrap()
            .into_inner();
        Self {
            token: joined.token,
            client,
            stream,
        }
    }

    /// The next assignment's workloads.
    async fn next(&mut self) -> Vec<opngw_core::workload::Workload> {
        let message = tokio::time::timeout(Duration::from_secs(15), self.stream.message())
            .await
            .unwrap_or_else(|_| panic!("no assignment in time"))
            .unwrap()
            .unwrap();
        opngw_core::workload::Assignment::from_json(&message.assignment)
            .unwrap()
            .workloads
    }

    /// Reports every workload's replicas in one state, published at `address`.
    async fn report_at(
        &mut self,
        workloads: &[opngw_core::workload::Workload],
        state: &str,
        address: &str,
    ) {
        let containers = workloads
            .iter()
            .map(|w| opngw_proto::runner::Container {
                workload: w.id.clone(),
                replica: 0,
                state: state.into(),
                fingerprint: w.fingerprint(),
                address: address.into(),
                exit_code: None,
                message: String::new(),
                restarted_at: None,
                restart_reason: String::new(),
                restarts: 0,
                isolate_host: String::new(),
                restart_exit_code: None,
                heap_used_peak_bytes: 0,
                heap_limit_bytes: 0,
            })
            .collect();
        let report = opngw_proto::runner::RunnerReport {
            version: 0,
            error: String::new(),
            containers,
            ..opngw_proto::runner::RunnerReport::default()
        };
        self.client
            .report(bearer(report, &self.token))
            .await
            .unwrap();
    }

    /// Reports every workload's replicas in one state.
    async fn report(&mut self, workloads: &[opngw_core::workload::Workload], state: &str) {
        let containers = workloads
            .iter()
            .flat_map(|w| {
                (0..w.replicas).map(move |replica| opngw_proto::runner::Container {
                    workload: w.id.clone(),
                    replica,
                    state: state.into(),
                    fingerprint: w.fingerprint(),
                    address: if w.publish {
                        format!("127.0.0.1:{}", 30_000 + replica)
                    } else {
                        String::new()
                    },
                    exit_code: (state == "failed").then_some(1),
                    message: String::new(),
                    restarted_at: None,
                    restart_reason: String::new(),
                    restarts: 0,
                    isolate_host: String::new(),
                    restart_exit_code: None,
                    heap_used_peak_bytes: 0,
                    heap_limit_bytes: 0,
                })
            })
            .collect();
        let report = opngw_proto::runner::RunnerReport {
            version: 0,
            error: String::new(),
            containers,
            ..opngw_proto::runner::RunnerReport::default()
        };
        self.client
            .report(bearer(report, &self.token))
            .await
            .unwrap();
    }
}

async fn deployment_status(control: &Control, path: &str, want: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (_, body) = call(&control.app, &control.session, "GET", path, None).await;
        if body["status"] == want {
            return body;
        }
        assert!(Instant::now() < deadline, "deployment stuck: {body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// ADR-0118: runners from agent 0.1.6 on get their part of the internal DNS zone in the signed
/// assignment (their environments with application and environment names, `smtp.opngw`, the node
/// records and the upstreams); older runners get assignments without it.
#[tokio::test]
async fn runners_receive_the_internal_dns_zone() {
    let dir = temp_dir("internal-dns");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.6").await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  web:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let assignment = loop {
        let message = tokio::time::timeout(Duration::from_secs(15), runner.stream.message())
            .await
            .expect("no assignment in time")
            .unwrap()
            .unwrap();
        let assignment = opngw_core::workload::Assignment::from_json(&message.assignment).unwrap();
        if !assignment.workloads.is_empty() {
            break assignment;
        }
    };
    let zone = assignment
        .internal_dns
        .expect("internal_dns in the assignment");
    assert_eq!((zone.ttl, zone.component_ttl), (60, 5));
    assert_eq!(zone.upstreams, ["9.9.9.9:53".parse().unwrap()]);
    assert_eq!(zone.environments.len(), 1);
    let env = &zone.environments[0];
    assert_eq!(env.application, "shop");
    assert_eq!(env.environment, "production");
    assert_eq!(env.tenant, control.tenant.to_string());
    assert_eq!(env.network, assignment.workloads[0].network);
    assert_eq!(zone.services.len(), 1);
    assert_eq!(zone.services[0].name, "smtp.opngw");
    assert!(
        zone.nodes
            .iter()
            .any(|n| n.name.ends_with(".node.opngw") && n.addresses[0].is_loopback()),
        "{:?}",
        zone.nodes
    );

    // A runner before 0.1.6 refuses unknown fields and gets none.
    let mut old = runner
        .client
        .watch(bearer(
            opngw_proto::runner::WatchRequest {
                known_version: 0,
                software_version: "0.1.5".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let message = tokio::time::timeout(Duration::from_secs(15), old.message())
        .await
        .expect("no assignment in time")
        .unwrap()
        .unwrap();
    let text = String::from_utf8(message.assignment).unwrap();
    assert!(!text.contains("internal_dns"), "{text}");
}

/// M19: a bucket in `resources` is created with an access key that reaches only it; the
/// components receive bucket, endpoint and key id as variables and the secret as a secret.
#[tokio::test]
async fn components_get_identities_for_their_own_keys() {
    let dir = temp_dir("identities");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n    port: 8080\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let mut runner = FakeRunner::join(&dir, &control).await;
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let workloads = runner.next().await;
    let workload = workloads[0].id.clone();

    // The runner keeps the key; the control plane signs its public key with the workload CA.
    let key = rcgen::KeyPair::generate().unwrap();
    let csr = rcgen::CertificateParams::new(vec!["evil.example".to_owned()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let request = |workload: &str| opngw_proto::runner::IdentityRequest {
        workload: workload.to_owned(),
        csr_pem: csr.clone(),
    };
    let identities = runner
        .client
        .identities(bearer(
            opngw_proto::runner::IdentitiesRequest {
                requests: vec![request(&workload), request("someone-else")],
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner()
        .identities;
    assert_eq!(identities.len(), 2);
    let issued = &identities[0];
    assert_eq!(issued.error, "");
    assert!(issued.ca_pem.contains("BEGIN CERTIFICATE"));
    assert!(issued.not_after > time::OffsetDateTime::now_utc().unix_timestamp());
    let (_, pem) = x509_parser::pem::parse_x509_pem(issued.cert_pem.as_bytes()).unwrap();
    let cert = pem.parse_x509().unwrap();
    assert_eq!(
        cert.public_key().raw,
        rcgen::PublicKeyData::subject_public_key_info(&key).as_slice()
    );
    let san = format!(
        "{:?}",
        cert.subject_alternative_name().unwrap().unwrap().value
    );
    assert!(
        san.contains(&format!("spiffe://opngw/component/{id}/production/api")),
        "{san}"
    );
    assert!(san.contains("\"api.production.shop.internal\""), "{san}");
    assert!(!san.contains("evil.example"), "{san}");
    assert!(cert.issuer().to_string().contains("opngw workload CA"));
    // Only workloads assigned to the runner get one.
    assert_eq!(identities[1].error, "no such workload on this runner");
    assert_eq!(identities[1].cert_pem, "");
}

#[tokio::test]
async fn applications_get_their_buckets() {
    let dir = temp_dir("app-buckets");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    data_node(app, session, "storage").await;
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  files: {{ kind: bucket }}\ncomponents:\n  worker:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n    env:\n      S3_BUCKET: \"${{files-bucket}}\"\n      S3_ENDPOINT: \"${{files-endpoint}}\"\n      AWS_REGION: \"${{files-region}}\"\n      AWS_ACCESS_KEY_ID: \"${{files-access-key-id}}\"\n    secrets:\n      AWS_SECRET_ACCESS_KEY: files-secret-access-key\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let deployments = format!("{base}/{id}/deployments?api-version=1");
    let mut runner = FakeRunner::join(&dir, &control).await;
    let deploy = || async {
        let (status, body) = call(
            app,
            session,
            "POST",
            &deployments,
            Some(json!({ "environment": "production" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    };
    deploy().await;
    let workloads = runner.next().await;
    let env = &workloads[0].env;
    assert_eq!(env["S3_BUCKET"], "shop-production-files");
    assert_eq!(env["S3_ENDPOINT"], "https://s3.example.com");
    assert_eq!(env["AWS_REGION"], "auto");
    let key_id = env["AWS_ACCESS_KEY_ID"].clone();
    assert!(key_id.starts_with("OGW"), "{key_id}");
    let secrets = runner
        .client
        .secrets(bearer(
            opngw_proto::runner::SecretsRequest {
                workload: workloads[0].id.clone(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner()
        .values;
    let secret = secrets["AWS_SECRET_ACCESS_KEY"].clone();
    assert_eq!(secret.len(), 40);

    // The storage nodes get the bucket and a write key for it alone.
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(state.buckets.len(), 1);
    assert_eq!(state.buckets[0].name, "shop-production-files");
    assert_eq!(state.keys.len(), 1);
    assert_eq!(state.keys[0].id, key_id);
    assert_eq!(state.keys[0].buckets, ["shop-production-files"]);
    assert!(state.keys[0].write && !state.keys[0].all_buckets);

    // Another deployment keeps bucket and key.
    deploy().await;
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!((state.buckets.len(), state.keys.len()), (1, 1));
    assert_eq!(state.keys[0].id, key_id);

    // A revoked key is replaced at the next deployment; the bucket and its data stay.
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("/api/v1/tenants/{}/storage/keys/{key_id}", control.tenant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    deploy().await;
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(state.buckets.len(), 1);
    assert_eq!(state.keys.len(), 1);
    assert_ne!(state.keys[0].id, key_id);

    // Removing the application leaves the bucket (data is never removed with it).
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/{id}?api-version=1"),
        None,
    )
    .await;
    assert!(status.is_success(), "{status}");
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(state.buckets.len(), 1);
}

/// M19: a SQLite database in `resources` is created with a token; the components receive the query
/// URL as a variable and the token as a secret, the database node only the token's hash.
#[tokio::test]
async fn applications_get_their_databases() {
    let dir = temp_dir("app-databases");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    data_node(app, session, "database").await;
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  db: {{ kind: sqlite }}\ncomponents:\n  worker:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n    env:\n      DB_URL: \"${{db-url}}\"\n    secrets:\n      DB_TOKEN: db-token\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let mut runner = FakeRunner::join(&dir, &control).await;
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let workloads = runner.next().await;
    let state = control.state.databases.database_state().await.unwrap();
    assert_eq!(state.databases.len(), 1);
    let (database, hashes) = &state.databases[0];
    assert_eq!(database.name, "shop-production-db");
    assert_eq!(
        workloads[0].env["DB_URL"],
        format!("https://db.example.com/v1/databases/{}/query", database.id)
    );
    let secrets = runner
        .client
        .secrets(bearer(
            opngw_proto::runner::SecretsRequest {
                workload: workloads[0].id.clone(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner()
        .values;
    let token = &secrets["DB_TOKEN"];
    let hash = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    assert_eq!(hashes, &[hash.as_ref().to_vec()]);
}

/// M19: a PostgreSQL resource runs as a worker of the environment with the configured pinned image;
/// the components receive URLs with the application role (and the owner role for migrations).
#[tokio::test]
async fn applications_get_their_postgres() {
    let dir = temp_dir("app-postgres");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres, version: \"17\" }}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n    depends_on: [db]\n    env:\n      DB_HOST: \"${{db-host}}\"\n    secrets:\n      DATABASE_URL: db-url\n      MIGRATIONS_URL: db-owner-url\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let mut runner = FakeRunner::join(&dir, &control).await;
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let workloads = runner.next().await;
    let db = workloads.iter().find(|w| w.component == "db").unwrap();
    assert_eq!(
        db.image,
        format!(
            "docker.io/library/postgres:17-alpine@sha256:{}",
            "c".repeat(64)
        )
    );
    assert_eq!(db.port, Some(5432));
    assert!(!db.publish);
    assert!(db.command[2].contains("CREATE ROLE shop_app LOGIN NOBYPASSRLS"));
    assert_eq!(db.volumes[0].path, "/var/lib/postgresql");
    let api = workloads.iter().find(|w| w.component == "api").unwrap();
    assert_eq!(api.env["DB_HOST"], "db");
    let secrets = |workload: String| {
        let mut client = runner.client.clone();
        let token = runner.token.clone();
        async move {
            client
                .secrets(bearer(
                    opngw_proto::runner::SecretsRequest { workload },
                    &token,
                ))
                .await
                .unwrap()
                .into_inner()
                .values
        }
    };
    let api_secrets = secrets(api.id.clone()).await;
    let db_secrets = secrets(db.id.clone()).await;
    let app_url = &api_secrets["DATABASE_URL"];
    assert!(
        app_url.starts_with("postgres://shop_app:")
            && app_url.ends_with("@db:5432/shop?sslmode=disable"),
        "{app_url}"
    );
    assert!(
        app_url.contains(&db_secrets["PG_APP_PASSWORD"]),
        "the URL carries the password the instance creates the role with"
    );
    assert!(api_secrets["MIGRATIONS_URL"].starts_with("postgres://shop_owner:"));
    assert_eq!(db_secrets["POSTGRES_PASSWORD"].len(), 32);
    assert!(db.postgres_backup && db.postgres_restore.is_none());

    // A restore rolls the environment out again with the request on the instance only.
    let restore = format!("{base}/{id}/postgres/production/db/restore?api-version=1");
    let (status, _) = call(
        app,
        session,
        "POST",
        &restore,
        Some(json!({ "at": "nonsense" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/postgres/production/api/restore?api-version=1"),
        Some(json!({ "at": clock::format(clock::now()) })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let at = clock::now() - clock::hours(1);
    let (status, body) = call(
        app,
        session,
        "POST",
        &restore,
        Some(json!({ "at": clock::format(at) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let workloads = loop {
        let workloads = runner.next().await;
        if workloads.iter().any(|w| w.postgres_restore.is_some()) {
            break workloads;
        }
    };
    let db = workloads.iter().find(|w| w.component == "db").unwrap();
    let requested = db.postgres_restore.as_ref().unwrap();
    assert_eq!(
        requested.at_ms,
        u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap()
    );
    let api = workloads.iter().find(|w| w.component == "api").unwrap();
    assert!(api.postgres_restore.is_none());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn applications_deploy_through_release_and_rollout() {
    let dir = temp_dir("hosting");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let digest = |c: char| format!("@sha256:{}", c.to_string().repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/shop{}\n    start: shop serve\n    release: {{ command: shop migrate }}\n    port: 8080\n    health: {{ path: /healthz }}\n    secrets: {{ DATABASE_URL: database-url }}\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n",
        digest('a')
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let deployments = format!("{base}/{id}/deployments?api-version=1");

    // No runner yet, then a missing secret: both refused before anything runs.
    let (status, body) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body["message"].as_str().unwrap().contains("database-url"));
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/{id}/secrets/production/database-url?api-version=1"),
        Some(json!({ "value": "postgres://db/shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "no_runner");
    let (_, listed) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/secrets?api-version=1"),
        None,
    )
    .await;
    assert_eq!(listed[0]["name"], "database-url");
    assert!(listed[0].get("value").is_none());

    let mut runner = FakeRunner::join(&dir, &control).await;
    let (status, first) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_path = format!(
        "{base}/{id}/deployments/{}?api-version=1",
        first["id"].as_str().unwrap()
    );

    // Release step first, alone (nothing ran before).
    let release = runner.next().await;
    assert_eq!(release.len(), 1);
    assert_eq!(release[0].command, ["shop", "migrate"]);
    let secrets = runner
        .client
        .secrets(bearer(
            opngw_proto::runner::SecretsRequest {
                workload: release[0].id.clone(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner()
        .values;
    assert_eq!(secrets["DATABASE_URL"], "postgres://db/shop");
    let unknown = runner
        .client
        .secrets(bearer(
            opngw_proto::runner::SecretsRequest {
                workload: "other".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), tonic::Code::NotFound);
    runner.report(&release, "exited").await;

    // Then the service; live once it is healthy.
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].command, ["shop", "serve"]);
    assert!(services[0].publish);
    runner.report(&services, "healthy").await;
    let live = deployment_status(&control, &first_path, "succeeded").await;
    assert_eq!(live["containers"][0]["state"], "healthy");
    assert_eq!(live["containers"][0]["current"], true);

    // The gateway gets a pool with the reported address and the manifest's route.
    let deadline = Instant::now() + Duration::from_secs(15);
    let snapshot = loop {
        let latest = control.state.config.latest_snapshot().await.unwrap();
        let snapshot: Value =
            latest.map_or(Value::Null, |s| serde_json::from_slice(&s.bytes).unwrap());
        if snapshot["routes"]
            .as_array()
            .is_some_and(|r| r.iter().any(|r| r["host"] == "shop.example.com"))
        {
            break snapshot;
        }
        assert!(Instant::now() < deadline, "no application route published");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let route = snapshot["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["host"] == "shop.example.com")
        .unwrap();
    assert_eq!(route["access"]["public"], true);
    assert_eq!(route["tenant"], control.tenant.to_string());
    let pool = snapshot["pools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == route["pool"])
        .unwrap();
    assert_eq!(pool["targets"], json!(["127.0.0.1:30000"]));
    // Routes of the application are listed as managed; the list shows its live deployment.
    let (_, managed) = call(
        app,
        session,
        "GET",
        &format!(
            "/api/tenants/{}/managed-routes?api-version=1",
            control.tenant
        ),
        None,
    )
    .await;
    assert_eq!(managed[0]["host"], "shop.example.com");
    assert_eq!(managed[0]["application"], "shop");
    assert_eq!(managed[0]["access"], json!(["public"]));
    assert_eq!(managed[0]["targets"], 1);
    let (_, listed) = call(app, session, "GET", &format!("{base}?api-version=1"), None).await;
    assert_eq!(
        listed["applications"][0]["latest_deployment"]["status"],
        "succeeded"
    );

    // The application's host gets a certificate request (HTTP-01) for the tenant.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let certs = control.state.acme.public_certs().await.unwrap();
        if let Some(cert) = certs
            .iter()
            .find(|c| c.hosts == ["shop.example.com".to_owned()])
        {
            assert_eq!(cert.tenant_id, Some(control.tenant));
            assert_eq!(cert.challenge, opngw_control::store::Challenge::Http01);
            break;
        }
        assert!(Instant::now() < deadline, "no certificate requested");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Readiness is the runner's; the gateway gets only ready targets.
    assert!(
        pool.get("health_check").is_none_or(Value::is_null),
        "{pool}"
    );

    // Logs come from the runner on request (it answers the query by id).
    let (answers, outbound) = tokio::sync::mpsc::channel(4);
    let mut queries = runner
        .client
        .logs(bearer(
            tokio_stream::wrappers::ReceiverStream::new(outbound),
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    tokio::spawn(async move {
        while let Ok(Some(query)) = queries.message().await {
            let output = opngw_proto::runner::LogLine {
                replica: 0,
                stream: "stdout".into(),
                time: "2026-12-01T02:00:00Z".into(),
                text: format!("listening ({}, tail {})", query.workload, query.tail),
            };
            let answer = opngw_proto::runner::LogAnswer {
                id: query.id,
                lines: vec![output],
                error: String::new(),
            };
            if answers.send(answer).await.is_err() {
                return;
            }
        }
    });
    let logs_path = format!("{base}/{id}/logs?component=api&tail=50&api-version=1");
    let deadline = Instant::now() + Duration::from_secs(10);
    let logs = loop {
        let (status, body) = call(app, session, "GET", &logs_path, None).await;
        if status == StatusCode::OK {
            break body;
        }
        // The log stream registers asynchronously.
        assert!(Instant::now() < deadline, "{status}: {body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let text = logs["lines"][0]["text"].as_str().unwrap();
    assert!(
        text.contains(&services[0].id) && text.contains("tail 50"),
        "{logs}"
    );
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/logs?component=nope&api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A new image whose release step fails: the old version is assigned again.
    let (status, second) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production", "images": { "api": format!("ghcr.io/acme/shop{}", digest('b')) } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let during = runner.next().await;
    assert_eq!(during.len(), 2, "old service and new release side by side");
    let new_release: Vec<_> = during
        .iter()
        .filter(|w| w.kind == opngw_core::workload::WorkloadKind::Release)
        .cloned()
        .collect();
    runner.report(&new_release, "failed").await;
    let second_path = format!(
        "{base}/{id}/deployments/{}?api-version=1",
        second["id"].as_str().unwrap()
    );
    let failed = deployment_status(&control, &second_path, "failed").await;
    assert!(
        failed["message"].as_str().unwrap().contains("exit code 1"),
        "{failed}"
    );
    let restored = runner.next().await;
    assert_eq!(restored, services);

    // Rollback by redeploying the first deployment; the history lists all three.
    let (status, again) = call(
        app,
        session,
        "POST",
        &format!(
            "{base}/{id}/deployments/{}/redeploy?api-version=1",
            first["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert_eq!(again["images"]["api"], first["images"]["api"]);
    let (_, page) = call(app, session, "GET", &deployments, None).await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["deployments"][0]["id"], again["id"]);

    // Once it is live, the first deployment is no longer: one live deployment per environment.
    let release = runner.next().await;
    runner.report(&release, "exited").await;
    let services = runner.next().await;
    runner.report(&services, "healthy").await;
    let again_path = format!(
        "{base}/{id}/deployments/{}?api-version=1",
        again["id"].as_str().unwrap()
    );
    deployment_status(&control, &again_path, "succeeded").await;
    deployment_status(&control, &first_path, "superseded").await;
}

/// The commit `main` of [`fake_github`]'s repository points at.
const FAKE_COMMIT: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

/// A fake GitHub contents API: one private repository `acme/shop` readable with `ghs_test`,
/// whose `main` is [`FAKE_COMMIT`].
async fn fake_github(manifest: String) -> String {
    use axum::extract::Path as AxumPath;
    use axum::http::HeaderMap;
    let app = axum::Router::new().route(
        "/repos/acme/shop/commits/{*reference}",
        axum::routing::get(
            |AxumPath(reference): AxumPath<String>, headers: HeaderMap| async move {
                let authorized = headers
                    .get("authorization")
                    .is_some_and(|v| v == "Bearer ghs_test");
                if authorized && (reference == "main" || reference == FAKE_COMMIT) {
                    (StatusCode::OK, FAKE_COMMIT.to_owned())
                } else {
                    (StatusCode::NOT_FOUND, String::new())
                }
            },
        ),
    );
    let app = app.route(
        "/repos/acme/shop/contents/{*path}",
        axum::routing::get(
            move |AxumPath(path): AxumPath<String>, headers: HeaderMap| {
                let manifest = manifest.clone();
                async move {
                    let authorized = headers
                        .get("authorization")
                        .is_some_and(|v| v == "Bearer ghs_test");
                    if authorized && path == "opngw.yaml" {
                        (StatusCode::OK, manifest)
                    } else {
                        (StatusCode::NOT_FOUND, String::new())
                    }
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// A repository on a fake GitHub whose branch `main` moves: files per commit.
#[derive(Default)]
struct MovingRepo {
    head: String,
    commits: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

/// A fake GitHub (contents and commits API) serving `acme/shop` from a [`MovingRepo`], readable
/// with `ghs_test`.
async fn moving_github(repo: Arc<Mutex<MovingRepo>>) -> String {
    use axum::extract::{Path as AxumPath, Query};
    use axum::http::HeaderMap;
    let authorized = |headers: &HeaderMap| {
        headers
            .get("authorization")
            .is_some_and(|v| v == "Bearer ghs_test")
    };
    let commits = Arc::clone(&repo);
    let app = axum::Router::new()
        .route(
            "/repos/acme/shop/commits/{*reference}",
            axum::routing::get(
                move |AxumPath(reference): AxumPath<String>, headers: HeaderMap| {
                    let repo = Arc::clone(&commits);
                    async move {
                        let repo = repo.lock().unwrap();
                        if !authorized(&headers) {
                            return (StatusCode::NOT_FOUND, String::new());
                        }
                        if reference == "main" {
                            (StatusCode::OK, repo.head.clone())
                        } else if repo.commits.contains_key(&reference) {
                            (StatusCode::OK, reference)
                        } else {
                            (StatusCode::NOT_FOUND, String::new())
                        }
                    }
                },
            ),
        )
        .route(
            "/repos/acme/shop/contents/{*path}",
            axum::routing::get(
                move |AxumPath(path): AxumPath<String>,
                      Query(query): Query<std::collections::HashMap<String, String>>,
                      headers: HeaderMap| {
                    let repo = Arc::clone(&repo);
                    async move {
                        let repo = repo.lock().unwrap();
                        let reference = query.get("ref").map_or("main", String::as_str);
                        let commit = if reference == "main" {
                            repo.head.as_str()
                        } else {
                            reference
                        };
                        match repo.commits.get(commit).and_then(|files| files.get(&path)) {
                            Some(text) if authorized(&headers) => (StatusCode::OK, text.clone()),
                            _ => (StatusCode::NOT_FOUND, String::new()),
                        }
                    }
                },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// `opngw.yaml` and the OpenAPI document of one commit of the shop: both say `version`.
fn shop_commit(version: &str) -> std::collections::BTreeMap<String, String> {
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/shop@sha256:{}\n    port: 8080\n    env:\n      RELEASE: \"{version}\"\n    openapi: {{ path: openapi.json, validation: monitor }}\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n",
        "a".repeat(64)
    );
    let document = json!({
        "openapi": "3.1.0",
        "info": { "title": "Shop", "version": version },
        "paths": { format!("/v{version}/items"): { "get": { "responses": { "200": { "description": "ok" } } } } }
    });
    std::collections::BTreeMap::from([
        ("opngw.yaml".to_owned(), manifest),
        ("openapi.json".to_owned(), document.to_string()),
    ])
}

/// ADR-0054 addendum 2026-12-08: a deployment resolves the branch to one commit and reads the
/// manifest and the OpenAPI documents from it; a rollback deploys an earlier deployment's commit,
/// manifest and documents again, `"source": "current"` the branch's current ones.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn deployments_are_pinned_to_one_commit_and_roll_back_to_it() {
    let (sha1, sha2) = ("1".repeat(40), "2".repeat(40));
    let repo = Arc::new(Mutex::new(MovingRepo {
        head: sha1.clone(),
        commits: std::collections::BTreeMap::from([
            (sha1.clone(), shop_commit("1")),
            (sha2.clone(), shop_commit("2")),
        ]),
    }));
    let github = moving_github(Arc::clone(&repo)).await;
    let dir = temp_dir("pinned");

/// A builder node (ADR-0167) joined with a setup key of the role `builder`: its runner API client
/// and its token.
async fn join_builder(
    dir: &Path,
    control: &Control,
) -> (
    opngw_proto::runner::runner_client::RunnerClient<tonic::transport::Channel>,
    String,
) {
    let (status, created) = call(
        &control.app,
        &control.session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "builder", "role": "builder", "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut sync = sync_client(dir, control).await;
    let joined = join(&mut sync, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    // A builder holds no certificate (its only channel is the build stream).
    let denied = sync
        .certify(bearer(
            opngw_proto::sync::CertifyRequest {
                csr_pem: String::new(),
                purpose: "node".into(),
            },
            &joined.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(
        tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name("localhost"),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    (
        opngw_proto::runner::runner_client::RunnerClient::new(channel),
        joined.token,
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn builder_nodes_take_builds_and_nothing_else() {
    const PASSWORD: &str = "ghp_push_secret_42";
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    build:\n      dockerfile: Dockerfile\n      registry: ghcr\n      repository: acme/shop-api\n    port: 8080\n    routes:\n      - { host: shop.example.com, access: { public: true } }\n".to_owned();
    let github = fake_github(manifest).await;
    let dir = temp_dir("builders");
    let control = control_inner(&dir, None, &github).await;
    let (app, session) = (&control.app, control.session.as_str());
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/import?api-version=1"),
        Some(json!({ "repository": "https://github.com/acme/shop", "branch": "main", "token": "ghs_test" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let app_id: Uuid = id.parse().unwrap();
    let mut runner = FakeRunner::join(&dir, &control).await;
    let deployments = format!("{base}/{id}/deployments?api-version=1");
    let document = format!("{base}/{id}/environments/production/openapi/api?api-version=1");

    // Deploys a request and rolls it out; answers the deployment and the RELEASE it runs with.
    let mut roll_out = async |method: &str, path: &str, body: Option<Value>| {
        let (status, started) = call(app, session, method, path, body).await;
        assert_eq!(status, StatusCode::CREATED, "{started}");
        let services = runner.next().await;
        runner.report(&services, "healthy").await;
        let path = format!(
            "{base}/{id}/deployments/{}?api-version=1",
            started["id"].as_str().unwrap()
        );
        let done = deployment_status(&control, &path, "succeeded").await;
        let stored = control
            .state
            .hosting
            .app_deployment(app_id, done["id"].as_str().unwrap().parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let api = stored
            .services
            .iter()
            .find(|w| w.component == "api")
            .unwrap();
        (done, api.env["RELEASE"].clone())
    };

    // At sha1.
    let (first, release) = roll_out(
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(first["commit_sha"], sha1.as_str());
    assert_eq!(release, "1");
    let (_, live) = call(app, session, "GET", &document, None).await;
    assert_eq!(live["info"]["version"], "1", "{live}");

    // The branch moves on: a new deployment reads sha2's manifest and document.
    repo.lock().unwrap().head.clone_from(&sha2);
    let (second, release) = roll_out(
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(second["commit_sha"], sha2.as_str());
    assert_eq!(release, "2");
    let (_, live) = call(app, session, "GET", &document, None).await;
    assert_eq!(live["info"]["version"], "2", "{live}");
    let (_, page) = call(app, session, "GET", &deployments, None).await;
    assert_eq!(page["deployments"][0]["commit_sha"], sha2.as_str());
    assert_eq!(page["deployments"][1]["commit_sha"], sha1.as_str());

    // A rollback to the first deployment takes its commit, manifest and document, although the
    // branch points at sha2; the repository is not needed for it.
    let redeploy = format!(
        "{base}/{id}/deployments/{}/redeploy?api-version=1",
        first["id"].as_str().unwrap()
    );
    repo.lock().unwrap().commits.remove(&sha1);
    let (rollback, release) = roll_out("POST", &redeploy, None).await;
    assert_eq!(rollback["commit_sha"], sha1.as_str());
    assert_eq!(release, "1");
    let (_, live) = call(app, session, "GET", &document, None).await;
    assert_eq!(live["info"]["version"], "1", "{live}");
    let stored = control
        .state
        .hosting
        .app_deployment(app_id, rollback["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        stored.manifest.contains("RELEASE: \"1\""),
        "{}",
        stored.manifest
    );
    let audit = control
        .state
        .store
        .audit_records(
            opngw_control::store::AuditScope::Tenant(control.tenant),
            0,
            1,
            &opngw_control::store::AuditFilter {
                action: Some("application.deploy".into()),
                newest: true,
                before: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        audit[0].after.as_ref().unwrap()["commit_sha"],
        sha1.as_str()
    );

    // With "source": "current", the first deployment's images go out with sha2's configuration.
    let (current, release) =
        roll_out("POST", &redeploy, Some(json!({ "source": "current" }))).await;
    assert_eq!(current["commit_sha"], sha2.as_str());
    assert_eq!(current["images"], first["images"]);
    assert_eq!(release, "2");
    let (_, live) = call(app, session, "GET", &document, None).await;
    assert_eq!(live["info"]["version"], "2", "{live}");
    let (status, body) = call(
        app,
        session,
        "POST",
        &redeploy,
        Some(json!({ "source": "head" })),
    )
    .await;
    assert!(status.is_client_error(), "{body}");

    let deployments = format!("{base}/{id}/deployments?api-version=1");
    let mut runner = FakeRunner::join(&dir, &control).await;

    // Without the named registry the deployment is refused.
    let (status, refused) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert!(status.is_client_error(), "{refused}");
    assert!(refused.to_string().contains("build.registry"), "{refused}");
    let (status, registry) = call(
        app,
        session,
        "POST",
        &format!(
            "/api/tenants/{}/container-registries?api-version=1",
            control.tenant
        ),
        Some(json!({ "name": "ghcr", "host": "ghcr.io", "username": "acme-bot", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{registry}");

    let (mut builder, token) = join_builder(&dir, &control).await;
    // Everything but the build calls is closed to a builder.
    let watch = builder
        .watch(bearer(
            opngw_proto::runner::WatchRequest {
                known_version: 0,
                software_version: "0.1.6".into(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(watch.code(), tonic::Code::PermissionDenied);
    let secrets = builder
        .secrets(bearer(
            opngw_proto::runner::SecretsRequest {
                workload: "x".into(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(secrets.code(), tonic::Code::PermissionDenied);
    let pull = builder
        .pull_login(bearer(
            opngw_proto::runner::PullLoginRequest {
                workload: "x".into(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(pull.code(), tonic::Code::PermissionDenied);

    let mut builds = builder
        .builds(bearer(
            opngw_proto::runner::BuildsRequest {
                software_version: "0.1.6".into(),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    // The stream counts as contact: the builder is online before the deployment starts.
    let online = async {
        loop {
            let nodes = control.state.config.nodes().await.unwrap();
            if nodes.iter().any(|n| {
                n.role == opngw_core::NodeRole::Builder
                    && n.software_version.as_deref() == Some("0.1.6")
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), online)
        .await
        .unwrap();
    let (status, started) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{started}");

    // The builder (not the runner) gets the job with the push login for this build only.
    let job = tokio::time::timeout(Duration::from_secs(10), builds.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        job.image.starts_with("ghcr.io/acme/shop-api:"),
        "{}",
        job.image
    );
    let login = job.registry.clone().unwrap();
    assert_eq!(
        (
            login.host.as_str(),
            login.username.as_str(),
            login.password.as_str()
        ),
        ("ghcr.io", "acme-bot", PASSWORD)
    );
    assert_eq!(job.timeout_seconds, 55 * 60);
    builder
        .build_result(bearer(
            opngw_proto::runner::BuildReport {
                id: job.id.clone(),
                digest: digest('e'),
                error: String::new(),
                log: "#1 DONE".into(),
            },
            &token,
        ))
        .await
        .unwrap();

    // The runner runs the image from the external registry by digest and gets its pull login.
    let services = runner.next().await;
    let api = services.iter().find(|w| w.component == "api").unwrap();
    assert_eq!(api.image, format!("ghcr.io/acme/shop-api@{}", digest('e')));
    let login = runner
        .client
        .pull_login(bearer(
            opngw_proto::runner::PullLoginRequest {
                workload: api.id.clone(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (login.host.as_str(), login.password.as_str()),
        ("ghcr.io", PASSWORD)
    );
    runner.report(&services, "healthy").await;
    let detail = deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            started["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    // Nothing the API returns carries the password.
    assert!(!detail.to_string().contains(PASSWORD), "{detail}");
    let (_, list) = call(
        app,
        session,
        "GET",
        &format!(
            "/api/tenants/{}/container-registries?api-version=1",
            control.tenant
        ),
        None,
    )
    .await;
    assert!(!list.to_string().contains(PASSWORD), "{list}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn applications_build_from_their_repository() {
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    build:\n      context: services/api\n      dockerfile: Dockerfile\n      args: {{ VERSION: \"1\" }}\n    port: 8080\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n  db:\n    kind: worker\n    image: postgres@{}\n",
        digest('d')
    );
    let github = fake_github(manifest).await;
    let dir = temp_dir("builds");
    let control = control_inner(&dir, None, &github).await;
    let (app, session) = (&control.app, control.session.as_str());
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));

    // A private repository needs the token; the manifest comes from the repository itself.
    let import = |token: &str| json!({ "repository": "https://github.com/acme/shop", "branch": "main", "token": token });
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/import?api-version=1"),
        Some(import("")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "no_manifest");
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/import?api-version=1"),
        Some(import("ghs_test")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["name"], "shop");
    let id = created["id"].as_str().unwrap().to_owned();
    let (_, source) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/source?api-version=1"),
        None,
    )
    .await;
    assert_eq!(source["has_token"], true);
    assert!(!source.to_string().contains("ghs_test"), "{source}");

    let mut runner = FakeRunner::join(&dir, &control).await;
    let mut builds = runner
        .client
        .builds(bearer(
            opngw_proto::runner::BuildsRequest::default(),
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let deployments = format!("{base}/{id}/deployments?api-version=1");
    let (status, started) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{started}");
    assert_eq!(started["status"], "building");

    // The runner gets the build with the token (only for this build) and reports the digest.
    let job = tokio::time::timeout(Duration::from_secs(10), builds.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // As a Git source for BuildKit (without `.git` it would fetch the web page).
    assert_eq!(job.repository, "https://github.com/acme/shop.git");
    // The commit the branch pointed at when the deployment started (ADR-0054 addendum).
    assert_eq!(job.reference, FAKE_COMMIT);
    assert_eq!(started["commit_sha"], FAKE_COMMIT);
    assert_eq!(job.context, "services/api");
    assert_eq!(job.dockerfile, "Dockerfile");
    assert_eq!(job.args["VERSION"], "1");
    assert_eq!(job.git_token, "ghs_test");
    assert!(job.image.starts_with("registry:5000/"), "{}", job.image);
    assert!(
        job.image.ends_with(&format!(
            ":{}",
            &started["id"].as_str().unwrap().replace('-', "")[20..]
        )),
        "{}",
        job.image
    );
    runner
        .client
        .build_result(bearer(
            opngw_proto::runner::BuildReport {
                id: job.id.clone(),
                digest: digest('b'),
                error: String::new(),
                log: "#1 DONE".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap();

    // The deployment continues with the built image, pulled from the internal registry.
    let services = runner.next().await;
    let api = services.iter().find(|w| w.component == "api").unwrap();
    let path = job
        .image
        .strip_prefix("registry:5000/")
        .unwrap()
        .split(':')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(api.image, format!("localhost:5000/{path}@{}", digest('b')));
    runner.report(&services, "healthy").await;
    let detail = deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            started["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    assert_eq!(detail["builds"][0]["status"], "succeeded");
    assert_eq!(detail["builds"][0]["log"], "#1 DONE");

    // A failed build fails the deployment and leaves the live version alone.
    let (_, second) = call(
        app,
        session,
        "POST",
        &deployments,
        Some(json!({ "environment": "production" })),
    )
    .await;
    let job = tokio::time::timeout(Duration::from_secs(10), builds.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    runner
        .client
        .build_result(bearer(
            opngw_proto::runner::BuildReport {
                id: job.id,
                digest: String::new(),
                error: "the build failed (exit status: 1)".into(),
                log: "ERROR: go: missing module".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap();
    let failed = deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            second["id"].as_str().unwrap()
        ),
        "failed",
    )
    .await;
    assert!(
        failed["message"]
            .as_str()
            .unwrap()
            .starts_with("build of api"),
        "{failed}"
    );
}

/// Server-sent events of a response body, read as they arrive.
struct Events {
    body: Body,
    buffer: String,
}

impl Events {
    async fn open(control: &Control, path: &str) -> Self {
        let request = Request::builder()
            .uri(path)
            .header("cookie", format!("{SESSION_COOKIE}={}", control.session))
            .header("origin", ORIGIN)
            .body(Body::empty())
            .unwrap();
        let response = control.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        Self {
            body: response.into_body(),
            buffer: String::new(),
        }
    }

    /// The next event of this kind (others are skipped), as JSON.
    async fn next(&mut self, kind: &str) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            while let Some(end) = self.buffer.find("\n\n") {
                let event: String = self.buffer.drain(..end + 2).collect();
                let mut name = "message";
                let mut data = String::new();
                for line in event.lines() {
                    if let Some(n) = line.strip_prefix("event: ") {
                        name = n;
                    } else if let Some(d) = line.strip_prefix("data: ") {
                        data.push_str(d);
                    }
                }
                if name == kind {
                    return serde_json::from_str(&data).unwrap();
                }
            }
            let frame = tokio::time::timeout_at(deadline, self.body.frame())
                .await
                .unwrap_or_else(|_| panic!("no {kind} event"))
                .unwrap_or_else(|| panic!("the stream ended before a {kind} event"))
                .unwrap();
            if let Ok(data) = frame.into_data() {
                self.buffer.push_str(&String::from_utf8_lossy(&data));
            }
        }
    }
}

/// ADR-0102: a runner sends a build's output while it runs; the deployment events carry it,
/// bounded, and the end of the log is stored from the result as before. A runner that sends no
/// output (agents before live output) still gets its log stored.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn builds_stream_their_output_while_they_run() {
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    build:\n      context: .\n      dockerfile: Dockerfile\n    port: 8080\n".to_owned();
    let github = fake_github(manifest).await;
    let dir = temp_dir("build-output");
    let control = control_inner(&dir, None, &github).await;
    let (app, session) = (&control.app, control.session.as_str());
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let (_, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/import?api-version=1"),
        Some(json!({ "repository": "https://github.com/acme/shop", "branch": "main", "token": "ghs_test" })),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_owned();
    let runner = FakeRunner::join(&dir, &control).await;
    let mut client = runner.client.clone();
    let mut builds = client
        .builds(bearer(
            opngw_proto::runner::BuildsRequest::default(),
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let deploy = || async {
        let (status, started) = call(
            app,
            session,
            "POST",
            &format!("{base}/{id}/deployments?api-version=1"),
            Some(json!({ "environment": "production" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{started}");
        started["id"].as_str().unwrap().to_owned()
    };
    let deployment = deploy().await;
    let job = tokio::time::timeout(Duration::from_secs(10), builds.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut events = Events::open(
        &control,
        &format!("{base}/{id}/deployments/{deployment}/events?api-version=1"),
    )
    .await;
    assert_eq!(events.next("deployment").await["status"], "building");

    let live = client.clone();
    let send = |seq: u64, text: String| {
        let mut client = live.clone();
        let request = bearer(
            opngw_proto::runner::BuildOutputChunk {
                id: job.id.clone(),
                seq,
                text,
                ..Default::default()
            },
            &runner.token,
        );
        async move { client.build_output(request).await.unwrap().into_inner() }
    };
    assert!(
        !send(0, "#1 [internal] load build definition\n".into())
            .await
            .stop
    );
    let first = events.next("build_output").await;
    assert_eq!(first["component"], "api");
    assert_eq!(first["build"], job.id.as_str());
    assert_eq!(first["reset"], true);
    assert_eq!(first["text"], "#1 [internal] load build definition\n");
    assert_eq!(first["truncated"], false);
    assert!(!send(1, "#2 RUN go build\n".into()).await.stop);
    let next = events.next("build_output").await;
    assert_eq!(next["reset"], false, "appended: {next}");
    assert_eq!(next["text"], "#2 RUN go build\n");

    // A chunk over 16 KiB keeps its end and marks the output as incomplete.
    let long = format!("{}#3 DONE\n", "x".repeat(20 * 1024));
    assert!(!send(2, long).await.stop);
    let cut = events.next("build_output").await;
    assert_eq!(cut["truncated"], true);
    let text = cut["text"].as_str().unwrap();
    assert!(
        text.len() <= 16 * 1024 && text.ends_with("#3 DONE\n"),
        "{}",
        text.len()
    );

    // Output of a build that isn't running on this runner is refused.
    let unknown = client
        .build_output(bearer(
            opngw_proto::runner::BuildOutputChunk {
                id: Uuid::now_v7().to_string(),
                text: "x".into(),
                ..Default::default()
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(unknown.stop);

    // The result stores the end of the log as before; later output is not taken.
    client
        .build_result(bearer(
            opngw_proto::runner::BuildReport {
                id: job.id.clone(),
                digest: String::new(),
                error: "the build failed (exit status: 1)".into(),
                log: "#3 DONE\nERROR: exit 1".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap();
    assert!(send(3, "late\n".into()).await.stop);
    let failed = loop {
        let view = events.next("deployment").await;
        if view["status"] == "failed" {
            break view;
        }
    };
    assert_eq!(failed["builds"][0]["log"], "#3 DONE\nERROR: exit 1");

    // An agent without live output: no build_output events, the log arrives with the result.
    let deployment = deploy().await;
    let job = tokio::time::timeout(Duration::from_secs(10), builds.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut events = Events::open(
        &control,
        &format!("{base}/{id}/deployments/{deployment}/events?api-version=1"),
    )
    .await;
    assert_eq!(events.next("deployment").await["status"], "building");
    client
        .build_result(bearer(
            opngw_proto::runner::BuildReport {
                id: job.id,
                digest: String::new(),
                error: "the build failed".into(),
                log: "only the end".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap();
    let mut body = String::new();
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(15), events.body.frame())
        .await
        .unwrap()
    {
        if let Ok(data) = frame.unwrap().into_data() {
            body.push_str(&String::from_utf8_lossy(&data));
        }
    }
    body.insert_str(0, &events.buffer);
    assert!(!body.contains("event: build_output"), "{body}");
    assert!(body.contains(r#""log":"only the end""#), "{body}");
}

type SyncClient = opngw_proto::sync::sync_client::SyncClient<tonic::transport::Channel>;

/// A raw sync API client (what a node does on the wire).
async fn sync_client(dir: &Path, control: &Control) -> SyncClient {
    let ca = std::fs::read(dir.join("sync-ca.pem")).unwrap();
    let tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(ca))
        .domain_name("localhost");
    let channel = tonic::transport::Channel::from_shared(format!(
        "https://localhost:{}",
        control.sync_addr.port()
    ))
    .unwrap()
    .tls_config(tls)
    .unwrap()
    .connect()
    .await
    .unwrap();
    SyncClient::new(channel)
}

fn bearer<T>(message: T, secret: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {secret}").parse().unwrap());
    request
}

async fn join(
    client: &mut SyncClient,
    key: &str,
) -> Result<opngw_proto::sync::JoinResponse, tonic::Status> {
    let request = opngw_proto::sync::JoinRequest {
        name: "node".into(),
        software_version: "test".into(),
    };
    client
        .join(bearer(request, key))
        .await
        .map(tonic::Response::into_inner)
}

async fn rotate(
    client: &mut SyncClient,
    token: &str,
) -> Result<opngw_proto::sync::RotateResponse, tonic::Status> {
    client
        .rotate(bearer(opngw_proto::sync::RotateRequest {}, token))
        .await
        .map(tonic::Response::into_inner)
}

#[tokio::test]
async fn nodes_join_with_setup_keys_and_wait_for_approval() {
    let dir = temp_dir("join");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(
            json!({ "name": "eu gateways", "role": "gateway", "region": "eu-1",
                     "ttl_hours": 1, "max_uses": 1, "requires_approval": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_setup_"));
    for bad in [
        json!({ "name": "x", "role": "gateway", "ttl_hours": 0, "max_uses": 1 }),
        json!({ "name": "x", "role": "gateway", "ttl_hours": 1, "max_uses": 0 }),
        json!({ "name": "x", "role": "gateway", "region": "EU 1", "ttl_hours": 1, "max_uses": 1 }),
    ] {
        let (status, _) = call(app, session, "POST", "/api/v1/setup-keys", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let gw = joining_gateway(&dir, &control, &secret).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let node = loop {
        let (_, nodes) = call(app, session, "GET", "/api/v1/nodes", None).await;
        if let Some(node) = nodes.as_array().unwrap().first() {
            break node.clone();
        }
        assert!(Instant::now() < deadline, "node did not join");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(node["name"], "gw-eu-1", "name made valid");
    assert_eq!(node["region"], "eu-1");
    assert_eq!(node["approved"], false);
    // The node appears once the join is committed; the gateway writes its files right after.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dir.join("state/node.token").exists() {
        assert!(Instant::now() < deadline, "node token not stored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(dir.join("state/signing.key").exists());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(
        ready(&gw).await,
        StatusCode::OK,
        "no configuration before approval"
    );

    // The key was for one node only; unknown keys fail as well.
    let mut client = sync_client(&dir, &control).await;
    let used_up = join(&mut client, &secret).await.unwrap_err();
    assert_eq!(used_up.code(), tonic::Code::Unauthenticated);
    let unknown = join(&mut client, "opngw_setup_unknown").await.unwrap_err();
    assert_eq!(unknown.code(), tonic::Code::Unauthenticated);
    let (_, keys) = call(app, session, "GET", "/api/v1/setup-keys", None).await;
    assert_eq!(keys[0]["uses"], 1);

    let id = node["id"].as_str().unwrap();
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("/api/v1/nodes/{id}/approve"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let deadline = Instant::now() + Duration::from_secs(15);
    while ready(&gw).await != StatusCode::OK {
        assert!(
            Instant::now() < deadline,
            "approved node got no configuration"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let key_id = keys[0]["id"].as_str().unwrap();
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("/api/v1/setup-keys/{key_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, keys) = call(app, session, "GET", "/api/v1/setup-keys", None).await;
    assert!(keys[0]["revoked_at"].is_string());
    let (_, audit) = call(app, session, "GET", "/api/v1/audit/verify", None).await;
    assert_eq!(audit["ok"], true, "{audit}");
}

#[tokio::test]
async fn node_tokens_rotate_without_a_gap() {
    let dir = temp_dir("rotate");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, created) = call(
        app,
        session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": "edges", "role": "edge", "ttl_hours": 1, "max_uses": 5 })),
    )
    .await;
    let mut client = sync_client(&dir, &control).await;
    let joined = join(&mut client, created["secret"].as_str().unwrap())
        .await
        .unwrap();
    assert!(joined.approved);
    assert_eq!(joined.role, "edge");
    assert_eq!(joined.signing_key, control.state.signer.public_key());
    let first = joined.token;

    let idle = rotate(&mut client, &first).await.unwrap();
    assert!(
        idle.token.is_empty() && !idle.renew_certificates,
        "not due yet"
    );

    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("/api/v1/nodes/{}/rotate", joined.node_id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rotated = rotate(&mut client, &first).await.unwrap();
    assert!(!rotated.token.is_empty() && rotated.renew_certificates);
    // Until the new token is used, the old one still works (the node may not have stored it).
    assert_eq!(rotate(&mut client, &first).await.unwrap().token, "");
    rotate(&mut client, &rotated.token).await.unwrap();
    let old = rotate(&mut client, &first).await.unwrap_err();
    assert_eq!(old.code(), tonic::Code::Unauthenticated);
}

/// An edge node (`opngw-edge`) that joins with a setup key; `edge` holds nothing here.
async fn edge_node(dir: &Path, control: &Control, setup_key: &str) -> Gateway {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("edge.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("edge-key.pem"), cert.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("setup.key"), setup_key).unwrap();
    let d = dir.display();
    let toml = format!(
        r#"
        [listener]
        address = "127.0.0.1:0"
        tls = {{ cert = "{d}/edge.pem", key = "{d}/edge-key.pem" }}
        [admin]
        address = "127.0.0.1:0"
        [sync]
        endpoint = "https://localhost:{port}"
        ca = "{d}/sync-ca.pem"
        setup_key_file = "{d}/setup.key"
        node_name = "edge"
        state_dir = "{d}/state"
        "#,
        port = control.sync_addr.port(),
    );
    let config = opngw_core::config::EdgeConfig::from_toml(&toml).unwrap();
    let server = opngw_proxy::edge::EdgeServer::bind(&config).await.unwrap();
    let (addr, admin) = (server.local_addr().unwrap(), server.admin_addr().unwrap());
    let routing = server.routing();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Gateway {
        addr,
        http: None,
        edge: None,
        dns: None,
        routing,
        admin,
        root: cert.cert.der().clone(),
        _stop: tx,
    }
}

async fn admin_get(admin: SocketAddr, path: &str) -> (StatusCode, String) {
    let tcp = TcpStream::connect(admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", "admin")
        .body(Full::<Bytes>::default())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn setup_key(control: &Control, role: &str, region: &str) -> String {
    let (status, created) = call(
        &control.app,
        &control.session,
        "POST",
        "/api/v1/setup-keys",
        Some(json!({ "name": region, "role": role, "region": region, "ttl_hours": 1, "max_uses": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["secret"].as_str().unwrap().to_owned()
}

/// Requests served for the route on a gateway (from its metrics).
async fn served(gw: &Gateway) -> bool {
    admin_get(gw.admin, "/metrics")
        .await
        .1
        .lines()
        .any(|l| l.starts_with("opngw_requests_total{") && l.contains(r#"route="*/orders""#))
}

/// M6: an edge forwards to the healthy gateways of its own region over node mTLS and fails over
/// to another region; gateways report their edge listener, nodes join with setup keys.
#[tokio::test]
async fn edges_forward_to_healthy_gateways_by_region() {
    let dir = temp_dir("edge-tier");
    let target = upstream("orders").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let start = |sub: &'static str, key: String, name: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move {
            // 0.0.0.0: the control plane takes the address the gateway connects from.
            joining_node(&sub, control, &key, name, r#"edge_address = "0.0.0.0:0""#).await
        }
    };
    let eu = start("eu", setup_key(&control, "gateway", "eu").await, "gw-eu").await;
    let us = start("us", setup_key(&control, "gateway", "us").await, "gw-us").await;
    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "eu").await,
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "edge has no healthy gateway");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, nodes) = call(app, session, "GET", "/api/v1/nodes", None).await;
    let endpoints: Vec<&str> = nodes
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["role"] == "gateway")
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(endpoints, ["gw-eu", "gw-us"]);
    let members = edge.routing.gateways().members();
    assert_eq!(members.len(), 2);
    assert!(
        members
            .iter()
            .all(|m| m.address().starts_with("127.0.0.1:")),
        "{members:?}"
    );

    // The edge's region is eu: only gw-eu serves.
    for i in 0..4 {
        let body = eventually_ok(&edge, &format!("/orders/{i}")).await;
        assert!(body.starts_with("orders /orders/"), "{body}");
    }
    assert!(served(&eu).await, "gw-eu served");
    assert!(!served(&us).await, "gw-us idle while gw-eu is healthy");

    // gw-eu goes away: the edge fails over to gw-us.
    drop(eu);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, _) = get(&edge, "/orders/failover").await;
        if status == StatusCode::OK && served(&us).await {
            break;
        }
        assert!(Instant::now() < deadline, "no failover to gw-us");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let metrics = admin_get(edge.admin, "/metrics").await.1;
    assert!(
        metrics.contains(r#"opngw_target_healthy{pool="gateways""#),
        "{metrics}"
    );
}

/// M8 region pinning (ADR-0042): a tenant pinned to eu is served by eu gateways only – edges of
/// other regions send its host there, gateways elsewhere answer 421 and record nothing.
#[tokio::test]
async fn pinned_tenants_are_served_in_their_region_only() {
    let dir = temp_dir("pinned");
    let target = upstream("orders").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "host": "localhost", "prefix": "/orders",
        "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    let keyed = json!({ "api_id": api_obj["id"], "host": "localhost", "prefix": "/keyed",
        "pool_id": pool["id"], "access": { "api_key": { "scopes": [] } } });
    call(app, session, "POST", &format!("{base}/routes"), Some(keyed)).await;
    let (_, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/api-keys"),
        Some(json!({ "name": "client" })),
    )
    .await;
    let key = created["key"].as_str().unwrap().to_owned();
    let key_id = created["api_key"]["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/rules"),
        Some(
            json!({ "description": "no evil", "expression": r#"http.arg["evil"] == "1""#,
            "action": { "type": "block", "status": 403 } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let start = |sub: &'static str, key: String, name: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move { joining_node(&sub, control, &key, name, r#"edge_address = "0.0.0.0:0""#).await }
    };
    let eu = start("eu", setup_key(&control, "gateway", "eu").await, "gw-eu").await;
    let us = start("us", setup_key(&control, "gateway", "us").await, "gw-us").await;
    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    // The edge runs in us: unpinned traffic would stay there.
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "us").await,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "edge has no healthy gateway");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Pin the tenant (once, to a region with gateways).
    let (_, regions) = call(app, session, "GET", "/api/v1/regions", None).await;
    assert_eq!(regions, json!(["eu", "us"]));
    let (_, me) = call(app, session, "GET", "/api/v1/me", None).await;
    let org = me["organizations"][0]["organization"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let region = format!(
        "/api/v1/organizations/{org}/tenants/{}/region",
        control.tenant
    );
    let (status, _) = call(
        app,
        session,
        "PUT",
        &region,
        Some(json!({ "region": "mars" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no gateway in mars");
    let (status, pinned) = call(
        app,
        session,
        "PUT",
        &region,
        Some(json!({ "region": "eu" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(pinned["region"], "eu");
    let (status, _) = call(
        app,
        session,
        "PUT",
        &region,
        Some(json!({ "region": "us" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the region cannot change");

    // gw-us refuses the tenant; gw-eu serves it; the edge in us sends it to eu.
    // Wait until the gateways and the edge run the pinned configuration: probing gw-us earlier
    // would let it serve (and record) the tenant under the previous, unpinned configuration, and
    // an edge without the pin would still send it to gw-us.
    let deadline = Instant::now() + Duration::from_secs(20);
    while ![&us, &eu].iter().all(|gw| {
        gw.routing
            .current()
            .router
            .find(Some("localhost"), "/orders/1")
            .is_some_and(|route| route.region.as_deref() == Some("eu"))
    }) || edge
        .routing
        .gateways()
        .pinned_region("localhost")
        .as_deref()
        != Some("eu")
    {
        assert!(Instant::now() < deadline, "pin not active on the gateways");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, _, body) = send_gw(&us, "GET", "/orders/1", &[], Vec::new()).await;
        if status == StatusCode::MISDIRECTED_REQUEST {
            assert!(body.contains("wrong_region"), "{body}");
            break;
        }
        assert!(Instant::now() < deadline, "gw-us still serves: {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        send_gw(&eu, "GET", "/orders/2", &[], Vec::new()).await.0,
        StatusCode::OK
    );
    for i in 0..4 {
        let (status, body) = get(&edge, &format!("/orders/edge-{i}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let us_metrics = admin_get(us.admin, "/metrics").await.1;
    assert!(
        !us_metrics
            .lines()
            .any(|l| l.starts_with("opngw_requests_total{") && l.contains("localhost/orders")),
        "gw-us recorded the pinned tenant"
    );

    // Only gw-eu reports the tenant's traffic.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, live) = call(app, session, "GET", &format!("{base}/live"), None).await;
        let nodes: Vec<&str> = live["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["key"].as_str().unwrap())
            .collect();
        if !nodes.is_empty() {
            assert_eq!(nodes, ["gw-eu"]);
            break;
        }
        assert!(Instant::now() < deadline, "no traffic reported");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Stage 3: a log export destination receives the regional records.
    let (collector, received) = http_collector().await;
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/log-exports"),
        Some(json!({ "name": "siem", "kind": "webhook",
            "endpoint": format!("http://{collector}/hook"),
            "streams": ["traffic", "security_events"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    // Stage 2: the tenant's records stay on gw-eu; the control plane asks for them and stores none.
    assert_eq!(
        send_gw(
            &eu,
            "GET",
            "/keyed/1",
            &[("x-api-key", key.as_str())],
            Vec::new()
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_gw(&eu, "GET", "/orders/x?evil=1", &[], Vec::new())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let traffic = format!("{base}/traffic");
    let deadline = Instant::now() + Duration::from_secs(10);
    let entry = loop {
        let (status, list) = call(
            app,
            session,
            "GET",
            &format!("{traffic}?credential={key_id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        if let Some(entry) = list.as_array().unwrap().first() {
            break entry.clone();
        }
        assert!(Instant::now() < deadline, "regional traffic not found");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(entry["client"], "127.0.0.0/24");
    assert!(entry["request_id"].as_str().is_some_and(|r| !r.is_empty()));
    let (_, events) = call(
        app,
        session,
        "GET",
        &format!("{base}/security-events"),
        None,
    )
    .await;
    assert_eq!(events[0]["action"], "block", "{events}");
    let central = control
        .state
        .config
        .traffic(
            control.tenant,
            &opngw_control::gateway::TrafficFilter {
                limit: 500,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        central,
        [],
        "no traffic record of the pinned tenant in the control plane"
    );
    let central_events = control
        .state
        .config
        .security_events(
            control.tenant,
            &opngw_control::gateway::EventFilter {
                limit: 500,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        central_events.len(),
        0,
        "no security event of the pinned tenant either"
    );

    let sender = opngw_control::export::Sender::default();
    let mut backoff = opngw_control::export::Backoff::default();
    opngw_control::export::run_once(&control.state, &sender, &mut backoff).await;
    let batches = received.lock().unwrap().clone();
    let traffic_batch = batches
        .iter()
        .find(|r| r.3.contains(r#""stream":"traffic""#))
        .expect("regional traffic exported");
    assert!(traffic_batch.3.contains(&key_id), "the keyed request");
    assert!(
        batches
            .iter()
            .any(|r| r.3.contains(r#""stream":"security_events""#)),
        "regional security event exported"
    );
    let (_, exports) = call(app, session, "GET", &format!("{base}/log-exports"), None).await;
    assert_eq!(exports[0]["last_error"], Value::Null, "{exports}");
    let before = control
        .state
        .config
        .log_exports(control.tenant)
        .await
        .unwrap();
    assert_eq!(before[0].cursors.nodes.len(), 1, "a cursor for gw-eu");
    opngw_control::export::run_once(&control.state, &sender, &mut backoff).await;
    assert_eq!(received.lock().unwrap().len(), batches.len(), "nothing new");

    // Erasure per credential reaches the region.
    let (status, erased) = call(
        app,
        session,
        "DELETE",
        &format!("{base}/credentials/{key_id}/data"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert!(erased["traffic"].as_u64().unwrap() >= 1, "{erased}");
    let (_, left) = call(
        app,
        session,
        "GET",
        &format!("{traffic}?credential={key_id}"),
        None,
    )
    .await;
    assert_eq!(left, json!([]));

    // Pinned tenants deploy only routes with a host.
    let hostless = json!({ "api_id": api_obj["id"], "prefix": "/any", "pool_id": pool["id"],
        "access": { "public": true } });
    call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(hostless),
    )
    .await;
    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// M6: gateways of one region share their rate limit counts (D5); a client cannot get around a
/// limit by spreading requests over the gateways.
#[tokio::test]
async fn gateways_of_a_region_share_rate_limits() {
    let dir = temp_dir("region-limits");
    let target = upstream("orders").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"],
        "access": { "public": true },
        "rate_limits": [{ "key": "ip", "requests": 4, "window_seconds": 60 }] });
    let (status, body) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let start = |sub: &'static str, name: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move {
            let key = setup_key(control, "gateway", "eu").await;
            joining_node(&sub, control, &key, name, r#"edge_address = "127.0.0.1:0""#).await
        }
    };
    let (a, b) = (start("a", "gw-a").await, start("b", "gw-b").await);
    // Both know each other as peers once identities and the endpoint version arrived.
    let deadline = Instant::now() + Duration::from_secs(20);
    let peers = |gw: &Gateway| {
        let id = gw.routing.node_identity().key().and_then(|k| {
            opngw_proxy::nodeid::node_id(&k.cert[0], opngw_proxy::nodeid::Role::Gateway)
        });
        id.map_or(0, |id| gw.routing.gateways().peers_of(&id).len())
    };
    while peers(&a) != 1 || peers(&b) != 1 {
        assert!(Instant::now() < deadline, "gateways do not see each other");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eventually_ok(&a, "/orders/1").await;
    assert_eq!(get(&a, "/orders/2").await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(get(&b, "/orders/3").await.0, StatusCode::OK);
    assert_eq!(get(&b, "/orders/4").await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(600)).await;
    // Locally gw-a counted only two requests; with the region's counts the limit of 4 is reached.
    assert_eq!(get(&a, "/orders/5").await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(get(&b, "/orders/6").await.0, StatusCode::TOO_MANY_REQUESTS);
}

/// M6: staged rollout – a new version reaches the canary region first and the other regions only
/// after every canary activated it and the bake time passed.
#[tokio::test]
async fn versions_roll_out_to_canary_regions_first() {
    let dir = temp_dir("staged");
    let target = upstream("orders").await;
    let policy = sync::RolloutPolicy {
        canary_regions: vec!["eu".into()],
        bake_seconds: 2,
    };
    let control = control_with(&dir, Some(policy)).await;
    let (app, session) = (&control.app, control.session.as_str());
    let start = |sub: &'static str, region: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move {
            let key = setup_key(control, "gateway", region).await;
            joining_node(&sub, control, &key, region, "").await
        }
    };
    let (eu, us) = (start("eu", "eu").await, start("us", "us").await);
    let deadline = Instant::now() + Duration::from_secs(20);
    while ready(&eu).await != StatusCode::OK || ready(&us).await != StatusCode::OK {
        assert!(Instant::now() < deadline, "gateways not ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Earlier versions (joins, identity keys) are promoted after the bake time as well.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, status) = call(app, session, "GET", "/api/v1/rollout", None).await;
        if status["candidate_version"].is_null() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "earlier versions not promoted: {status}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"], "access": { "public": true } });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    let (status, _) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED);

    eventually_ok(&eu, "/orders/1").await;
    assert_eq!(
        get(&us, "/orders/1").await.0,
        StatusCode::NOT_FOUND,
        "us waits for the canary"
    );
    let (_, status) = call(app, session, "GET", "/api/v1/rollout", None).await;
    assert!(status["candidate_version"].is_u64(), "{status}");
    assert_eq!(status["canary_regions"], json!(["eu"]));
    eventually_ok(&us, "/orders/1").await;
    let (_, status) = call(app, session, "GET", "/api/v1/rollout", None).await;
    assert!(status["candidate_version"].is_null(), "{status}");
    let (status, _) = call(app, session, "POST", "/api/v1/rollout/promote", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "nothing waiting");
}

/// M7: API versions – default path to the stable version, selection by path and header,
/// `Deprecation`/`Sunset`/`Link` for deprecated versions and 410 for retired ones.
#[tokio::test]
async fn api_versions_have_a_lifecycle() {
    let dir = temp_dir("versions");
    let (one, two) = (upstream("one").await, upstream("two").await);
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-v", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "users" })),
    )
    .await;
    let api = api_obj["id"].as_str().unwrap();
    let versions = format!("{base}/apis/{api}/versions");
    let (status, created) = call(
        app,
        session,
        "POST",
        &versions,
        Some(json!({ "name": "1", "status": "stable" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    call(
        app,
        session,
        "POST",
        &versions,
        Some(json!({ "name": "2", "status": "beta" })),
    )
    .await;
    let (status, _) = call(
        app,
        session,
        "POST",
        &versions,
        Some(json!({ "name": "V 3" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let pools = format!("{base}/pools");
    let (_, p1) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "one", "targets": [one.to_string()] })),
    )
    .await;
    let (_, p2) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "two", "targets": [two.to_string()] })),
    )
    .await;
    for (version, p) in [("1", &p1), ("2", &p2)] {
        let route = json!({ "api_id": api, "prefix": "/users", "pool_id": p["id"], "version": version,
            "access": { "public": true } });
        let (status, body) =
            call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({ "api_id": api,
        "prefix": "/x", "pool_id": p1["id"], "version": "9", "access": { "public": true } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown version");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    assert!(
        eventually_ok(&gw, "/users/7")
            .await
            .starts_with("one /users/7")
    );
    let (_, body) = get(&gw, "/v2/users/7").await;
    assert!(body.starts_with("two /users/7"), "{body}");
    let (_, headers, body) =
        send_gw(&gw, "GET", "/users/7", &[("api-version", "2")], Vec::new()).await;
    assert!(body.starts_with("two "), "{body}");
    assert_eq!(headers["api-version"], "2");

    // Version 2 becomes stable: the default path moves, version 1 is deprecated with a sunset.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{versions}/2"),
        Some(json!({ "status": "stable" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(
        app,
        session,
        "PUT",
        &format!("{versions}/1"),
        Some(json!({ "status": "deprecated",
        "sunset_at": "2030-01-01T00:00:00Z", "link": "https://docs.example.com/v2" })),
    )
    .await;
    let (_, api_now) = call(app, session, "GET", &format!("{base}/apis"), None).await;
    assert_eq!(api_now[0]["versions"][0]["status"], "deprecated");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !get(&gw, "/users/8").await.1.starts_with("two ") {
        assert!(Instant::now() < deadline, "default path still on version 1");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, headers, body) = send_gw(&gw, "GET", "/v1/users/8", &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("one /users/8"), "{body}");
    assert!(headers["deprecation"].to_str().unwrap().starts_with('@'));
    assert_eq!(headers["sunset"], "Tue, 01 Jan 2030 00:00:00 GMT");
    assert_eq!(
        headers["link"],
        "<https://docs.example.com/v2>; rel=\"deprecation\"; type=\"text/html\""
    );

    // Retired: 410 Gone; routes keep the version from being deleted.
    call(
        app,
        session,
        "PUT",
        &format!("{versions}/1"),
        Some(json!({ "status": "retired" })),
    )
    .await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = get(&gw, "/v1/users/9").await;
        if status == StatusCode::GONE {
            assert!(body.contains("version_retired"), "{body}");
            break;
        }
        assert!(Instant::now() < deadline, "retired version still served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, _) = call(app, session, "DELETE", &format!("{versions}/1"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Usage per version and caller reaches the control plane with the gateway's usage reports.
    let (_, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/api-keys"),
        Some(json!({ "name": "billing" })),
    )
    .await;
    let key = created["key"].as_str().unwrap();
    let key_id = created["api_key"]["id"].as_str().unwrap();
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(
            json!({ "api_id": api, "prefix": "/orders", "pool_id": p2["id"], "version": "2",
            "access": { "api_key": { "scopes": [] } } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while send_gw(
        &gw,
        "GET",
        "/v2/orders/1",
        &[("x-api-key", key)],
        Vec::new(),
    )
    .await
    .0 != StatusCode::OK
    {
        assert!(Instant::now() < deadline, "keyed route not deployed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let usage = format!("{base}/apis/{api}/usage?days=7");
    let deadline = Instant::now() + Duration::from_secs(10);
    let report = loop {
        let (status, report) = call(app, session, "GET", &usage, None).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        let keyed = report["versions"][1]["callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "api_key");
        if keyed {
            break report;
        }
        assert!(Instant::now() < deadline, "usage not reported: {report}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let (v1, v2) = (&report["versions"][0], &report["versions"][1]);
    assert_eq!(v1["version"], "1");
    assert!(v1["requests"].as_u64().unwrap() >= 3, "{v1}");
    assert_eq!(v1["callers"][0]["kind"], "anonymous", "public routes");
    let caller = v2["callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "api_key")
        .unwrap();
    assert_eq!(caller["id"], key_id);
    assert_eq!(caller["name"], "billing");
    assert_eq!(v2["daily"].as_array().unwrap().len(), 1);
    let (status, _) = call(
        app,
        session,
        "GET",
        &usage.replace("days=7", "days=91"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "at most 90 days");
}

/// The version segment is not part of the path rules and WAF exceptions see: `/v2/admin` is the same
/// endpoint as `/admin` with `Api-Version: 2` and must not get around a rule for it.
#[tokio::test]
async fn firewall_paths_do_not_depend_on_the_version_segment() {
    let dir = temp_dir("rule-path");
    let target = upstream("shop").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-rule-path", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let routes = ["1", "2"].map(|version| {
        json!({ "api": "Shop", "version": version, "prefix": "/shop", "pool": "shop",
            "access": { "public": true } })
    });
    let config = json!({
        "format": 1,
        "pools": [{ "name": "shop", "targets": [target.to_string()] }],
        "apis": [{ "name": "Shop", "versions": [
            { "name": "1", "status": "stable" }, { "name": "2", "status": "beta" }] }],
        "routes": routes,
        "rules": [
            { "description": "admin", "expression": r#"http.path starts_with "/shop/admin""#,
              "action": { "type": "block", "status": 403 } },
            { "description": "uri", "expression": r#"http.uri == "/shop/uri?a=1""#,
              "action": { "type": "block", "status": 403 } },
            { "description": "version", "expression": r#"api.version == "2" and http.path == "/shop/only""#,
              "action": { "type": "block", "status": 451 } }],
        "waf": { "mode": "block",
            "exceptions": [{ "rule": "sqli", "path_prefix": "/shop/search" }] },
    });
    let (status, body) = call(app, session, "PUT", &format!("{base}/config"), Some(config)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/shop/open").await, "shop /shop/open");
    assert_eq!(get(&gw, "/v2/shop/open").await.1, "shop /shop/open");

    for path in [
        "/shop/admin",
        "/v1/shop/admin",
        "/v2/shop/admin/users",
        "/v2/shop/uri?a=1",
    ] {
        assert_eq!(get(&gw, path).await.0.as_u16(), 403, "{path}");
    }
    // The selected version is a field of its own, however it was selected.
    assert_eq!(get(&gw, "/shop/only").await.0.as_u16(), 200);
    assert_eq!(get(&gw, "/v1/shop/only").await.0.as_u16(), 200);
    assert_eq!(get(&gw, "/v2/shop/only").await.0.as_u16(), 451);
    let header = [("api-version", "2")];
    assert_eq!(get_with(&gw, "/shop/only", &header).await.0.as_u16(), 451);
    // Exceptions of the managed ruleset hold for every version.
    let attack = "q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    for (path, status) in [
        ("/shop/list", 403),
        ("/v2/shop/list", 403),
        ("/shop/search", 200),
        ("/v2/shop/search", 200),
    ] {
        assert_eq!(
            get(&gw, &format!("{path}?{attack}")).await.0.as_u16(),
            status,
            "{path}"
        );
    }
}

/// Tokens of a user directory (ADR-0048): gateways know its keys from the snapshot, targets see the
/// issuer, and its domain leads to the sign-in application alone.
#[tokio::test]
async fn user_directories_at_the_gateway() {
    let dir = temp_dir("realm");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let login = api::login::router(Arc::clone(&control.state));
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-realm", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    // A target that answers with the identity it got.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let echo = axum::Router::new().fallback(|headers: hyper::HeaderMap| async move {
        headers["x-opngw-identity"].to_str().unwrap().to_owned()
    });
    tokio::spawn(axum::serve(listener, echo).into_future());

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let realms = format!("{base}/realms");
    let input =
        json!({ "name": "Customers", "domain": "id.example.com", "audience": "api://shop" });
    let (status, realm) = call(app, session, "POST", &realms, Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{realm}");
    let id = realm["id"].as_str().unwrap();
    control.dns.set(
        realm["record_name"].as_str().unwrap(),
        &[realm["record_value"].as_str().unwrap()],
    );
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{realms}/{id}/verify-domain"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, client) = call(
        app,
        session,
        "POST",
        &format!("{realms}/{id}/clients"),
        Some(json!({ "name": "Worker", "kind": "service", "scopes": ["orders:read"] })),
    )
    .await;
    let client_id = client["client"]["id"].as_str().unwrap();

    // Routes name the directory like any token issuer.
    let config = json!({
        "format": 1,
        "pools": [{ "name": "shop", "targets": [target.to_string()] }],
        "apis": [{ "name": "Shop" }],
        "routes": [
            { "api": "Shop", "prefix": "/orders", "pool": "shop",
              "access": { "oauth": { "directory": "Customers", "scopes": ["orders:read"] } } },
            { "api": "Shop", "prefix": "/admin", "pool": "shop",
              "access": { "oauth": { "directory": "Customers", "scopes": ["admin"] } } },
            { "api": "Shop", "prefix": "/invoices", "pool": "shop",
              "access": { "oauth": { "directory": "Customers", "permissions": ["invoices:read"] } } },
            { "api": "Shop", "prefix": "/team", "pool": "shop",
              "access": { "oauth": { "directory": "Customers", "organization": true } } }],
    });
    let (status, body) = call(app, session, "PUT", &format!("{base}/config"), Some(config)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = || async {
        let form = format!(
            "grant_type=client_credentials&client_id={client_id}&client_secret={}",
            client["secret"].as_str().unwrap()
        );
        let request = Request::builder()
            .method("POST")
            .uri("/oauth2/token")
            .header("host", "id.example.com")
            .body(Body::from(form))
            .unwrap();
        let response = login.clone().oneshot(request).await.unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        body["access_token"].as_str().unwrap().to_owned()
    };
    let first = token().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let identity = loop {
        let (status, body) = get_auth(&gw, "/orders/1", Some(&first)).await;
        if status == StatusCode::OK {
            break body;
        }
        assert!(Instant::now() < deadline, "{status}: {body}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let decoded = opngw_identity::jwt::decode(&identity).unwrap();
    assert_eq!(decoded.claims()["issuer"], "https://id.example.com");
    assert_eq!(decoded.claims()["sub"], json!(client_id));
    assert_eq!(
        get_auth(&gw, "/admin", Some(&first)).await.0,
        StatusCode::FORBIDDEN
    );
    for (path, error) in [
        ("/invoices", "insufficient_permission"),
        ("/team", "organization_required"),
    ] {
        let (status, body) = get_auth(&gw, path, Some(&first)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains(error), "{body}");
    }
    assert_eq!(
        get_auth(&gw, "/orders/1", Some("a.b.c")).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A new key signs at once and reaches the gateways with the snapshot; the old one stays valid.
    call(
        app,
        session,
        "POST",
        &format!("{realms}/{id}/rotate-key"),
        None,
    )
    .await;
    let second = token().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while get_auth(&gw, "/orders/1", Some(&second)).await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "new key not distributed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        get_auth(&gw, "/orders/1", Some(&first)).await.0,
        StatusCode::OK
    );

    // The domain leads to the sign-in application (here: nothing listens), other hosts do not.
    let sign_in = get_host(&gw, "id.example.com", "/sign-in").await;
    assert!(
        matches!(
            sign_in,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE
        ),
        "{sign_in}"
    );
    assert_eq!(
        get_host(&gw, "other.example.com", "/sign-in").await,
        StatusCode::NOT_FOUND
    );
    // Nobody can put routes on it, and a directory in use cannot be deleted.
    let (_, routes) = call(app, session, "GET", &format!("{base}/routes"), None).await;
    let mut route = json!({ "api_id": routes[0]["api_id"], "pool_id": routes[0]["pool_id"],
        "host": "id.example.com", "prefix": "/sign-in", "access": { "public": true } });
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(route.take()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert!(status.is_client_error(), "{status}");
    assert!(
        body["message"].as_str().unwrap().contains("sign-in pages"),
        "{body}"
    );
    let (status, _) = call(app, session, "DELETE", &format!("{realms}/{id}"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Status of a GET with another host name.
async fn get_host(gw: &Gateway, host: &str, path: &str) -> StatusCode {
    get_with(gw, path, &[("host", host)]).await.0
}

/// A browser on the sign-in pages of a user directory (cookies per name).
struct SignInBrowser {
    login: axum::Router,
    host: String,
    cookies: std::collections::HashMap<String, String>,
}

impl SignInBrowser {
    /// Status, `Location` and JSON body of a request to the sign-in API.
    async fn send(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, String, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", &self.host);
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header("cookie", cookies.join("; "));
        }
        let body = match body {
            Some(b) => {
                request = request.header("content-type", "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .login
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        for cookie in headers.get_all("set-cookie") {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.cookies.insert(name.to_owned(), value.to_owned());
        }
        let location = headers
            .get("location")
            .map_or_else(String::new, |l| l.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            location,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

/// The value of a cookie in `Set-Cookie` headers.
fn set_cookie(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    headers.get_all("set-cookie").iter().find_map(|value| {
        let text = value.to_str().unwrap();
        let (n, v) = text.split(';').next()?.split_once('=')?;
        (n == name).then(|| v.to_owned())
    })
}

/// Zero Trust routes on a user directory (ADR-0112): the gateway signs people in with the
/// authorization code flow and PKCE at the directory, exchanges the code itself, checks `state`,
/// `nonce` and the ID token, sets the session cookie, and ends the session when the person is
/// disabled.
#[tokio::test]
async fn zero_trust_signs_people_in_through_their_user_directory() {
    let dir = temp_dir("zt-oidc");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    // The sign-in API listens like the sign-in application would forward to it; the directory
    // lives on localhost (http), so the gateway reaches its token endpoint directly.
    let login = api::login::router(Arc::clone(&control.state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let domain = format!("localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(axum::serve(listener, login.clone()).into_future());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-zt", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let echo = axum::Router::new().fallback(|headers: hyper::HeaderMap| async move {
        headers["x-opngw-identity"].to_str().unwrap().to_owned()
    });
    tokio::spawn(axum::serve(listener, echo).into_future());

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let realms = format!("{base}/realms");
    let (status, realm) = call(
        app,
        session,
        "POST",
        &realms,
        Some(json!({ "name": "Staff", "domain": domain })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{realm}");
    let realm_id = realm["id"].as_str().unwrap().to_owned();
    let issuer = format!("http://{domain}");
    let config = json!({
        "format": 1,
        "pools": [{ "name": "app", "targets": [target.to_string()] }],
        "apis": [{ "name": "App" }],
        "routes": [{ "api": "App", "host": "app.test", "prefix": "/", "pool": "app",
            "access": { "zero_trust": { "directory": "Staff", "email_domains": ["acme.test"] } } }],
    });
    let (status, body) = call(app, session, "PUT", &format!("{base}/config"), Some(config)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // People join with a password; the browser that joined keeps its directory session.
    let join = |email: &'static str| {
        let (login, domain, realms, realm_id) = (
            login.clone(),
            domain.clone(),
            realms.clone(),
            realm_id.clone(),
        );
        async move {
            let (status, invite) = call(
                app,
                session,
                "POST",
                &format!("{realms}/{realm_id}/invitations"),
                Some(json!({ "email": email, "mail": false })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{invite}");
            let link = url::Url::parse(invite["link"].as_str().unwrap()).unwrap();
            let token = link.query_pairs().next().unwrap().1.into_owned();
            let mut browser = SignInBrowser {
                login,
                host: domain,
                cookies: std::collections::HashMap::new(),
            };
            let (status, _, body) = browser
                .send(
                    "POST",
                    "/login/v1/invitation/password",
                    Some(json!({ "token": token, "name": "Person", "password": "correct horse battery" })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            browser
        }
    };
    join("ada@acme.test").await;
    let mut bob = join("bob@other.test").await;

    // 1. A browser without a session is sent to the directory: code flow with PKCE, the state
    // bound to a short-lived cookie for the callback only.
    let html = [("host", "app.test"), ("accept", "text/html")];
    let deadline = Instant::now() + Duration::from_secs(10);
    let (headers, location) = loop {
        let (status, headers, body) = send_gw(&gw, "GET", "/dash?tab=1", &html, Vec::new()).await;
        if status == StatusCode::FOUND {
            let location = headers["location"].to_str().unwrap().to_owned();
            break (headers, location);
        }
        assert!(Instant::now() < deadline, "{status}: {body}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let authorize = url::Url::parse(&location).unwrap();
    assert_eq!(
        format!(
            "{}{}",
            authorize.origin().ascii_serialization(),
            authorize.path()
        ),
        format!("{issuer}/oauth2/authorize")
    );
    let p: std::collections::HashMap<String, String> =
        authorize.query_pairs().into_owned().collect();
    let callback = "https://app.test/.well-known/opngw/zt/callback";
    assert_eq!(p["response_type"], "code");
    assert_eq!(p["redirect_uri"], callback);
    assert_eq!(p["code_challenge_method"], "S256");
    assert_eq!(p["code_challenge"].len(), 43);
    assert!(p["scope"].split(' ').any(|s| s == "openid"));
    assert!(p["state"].len() >= 32 && p["nonce"].len() >= 32);
    let flow_header = headers["set-cookie"].to_str().unwrap();
    assert!(
        flow_header.contains("Path=/.well-known/opngw/zt/callback; HttpOnly; Secure; SameSite=Lax"),
        "{flow_header}"
    );
    let flow = set_cookie(&headers, "opngw_zt_flow").unwrap();
    // API clients are not redirected.
    let (status, _, _) = send_gw(&gw, "GET", "/dash", &[("host", "app.test")], Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The directory refuses its Zero Trust client for hosts without such a route.
    let mut ada = SignInBrowser {
        login: login.clone(),
        host: domain.clone(),
        cookies: std::collections::HashMap::new(),
    };
    let evil = location.replace("app.test", "evil.test");
    let (_, place, _) = ada.send("GET", &evil[issuer.len()..], None).await;
    assert_eq!(place, "/error?code=redirect_uri");

    // 2. Ada signs in at the directory and comes back with a code.
    let (status, place, _) = ada.send("GET", &location[issuer.len()..], None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let request = place.strip_prefix("/sign-in?request=").unwrap().to_owned();
    let (status, _, body) = ada
        .send(
            "POST",
            "/login/v1/password",
            Some(json!({ "request": request, "email": "ada@acme.test",
                "password": "correct horse battery" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let back = url::Url::parse(body["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(
        format!("{}{}", back.origin().ascii_serialization(), back.path()),
        callback
    );
    let back_path = format!("{}?{}", back.path(), back.query().unwrap());
    let back_params: std::collections::HashMap<String, String> =
        back.query_pairs().into_owned().collect();
    assert_eq!(back_params["state"], p["state"]);
    assert_eq!(back_params["iss"], issuer);
    let flow_cookie = format!("opngw_zt_flow={flow}");

    // 3. The callback needs the browser's flow cookie and its state; a wrong one does not use up
    // the code.
    let forged = back_path.replace(&p["state"], "forged-state");
    let (status, _, body) = send_gw(
        &gw,
        "GET",
        &forged,
        &[("host", "app.test"), ("cookie", &flow_cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("state_mismatch"), "{body}");
    let (status, _, body) =
        send_gw(&gw, "GET", &back_path, &[("host", "app.test")], Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("sign_in_expired"), "{body}");
    let (status, headers, body) = send_gw(
        &gw,
        "GET",
        &back_path,
        &[("host", "app.test"), ("cookie", &flow_cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(headers["location"], "/dash?tab=1");
    let zt = set_cookie(&headers, "opngw_zt").unwrap();
    assert_eq!(set_cookie(&headers, "opngw_zt_flow").as_deref(), Some(""));
    // The code works once.
    let (status, _, _) = send_gw(
        &gw,
        "GET",
        &back_path,
        &[("host", "app.test"), ("cookie", &flow_cookie)],
        Vec::new(),
    )
    .await;
    assert_ne!(status, StatusCode::SEE_OTHER);

    // 4. With the session the application sees the person in the identity header.
    let session_cookie = format!("opngw_zt={zt}");
    let with_session = [("host", "app.test"), ("cookie", session_cookie.as_str())];
    let (status, _, identity) = send_gw(&gw, "GET", "/dash", &with_session, Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let claims = opngw_identity::jwt::decode(&identity)
        .unwrap()
        .claims()
        .clone();
    assert_eq!(claims["auth_method"], "zero_trust");
    assert_eq!(claims["issuer"], issuer);
    let ada_id = claims["sub"].as_str().unwrap().to_owned();

    // 5. Bob's directory session answers at once, but the policy wants another email domain.
    let (status, headers, _) = send_gw(&gw, "GET", "/", &html, Vec::new()).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers["location"].to_str().unwrap().to_owned();
    let bob_flow = format!(
        "opngw_zt_flow={}",
        set_cookie(&headers, "opngw_zt_flow").unwrap()
    );
    let (status, place, _) = bob.send("GET", &location[issuer.len()..], None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let back = url::Url::parse(&place).unwrap();
    let back_path = format!("{}?{}", back.path(), back.query().unwrap());
    let (status, _, body) = send_gw(
        &gw,
        "GET",
        &back_path,
        &[("host", "app.test"), ("cookie", &bob_flow)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("email_denied"), "{body}");

    // 6. Disabling Ada ends her Zero Trust session with the next published version.
    let (status, body) = call(
        app,
        session,
        "PUT",
        &format!("{realms}/{realm_id}/users/{ada_id}"),
        Some(json!({ "display_name": "Person", "disabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, _) = send_gw(&gw, "GET", "/dash", &with_session, Vec::new()).await;
        if status == StatusCode::UNAUTHORIZED {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "session still accepted: {status}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// M7 outcome: two versions of an API run side by side; the old one is deprecated with a sunset,
/// the usage shows which API key still calls it, and it answers 410 once the sunset has passed –
/// without another deployment.
#[tokio::test]
async fn m7_outcome_versions_run_in_parallel_and_retire_on_plan() {
    let dir = temp_dir("m7");
    let (one, two) = (upstream("one").await, upstream("two").await);
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-m7", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let api = api["id"].as_str().unwrap();
    let versions = format!("{base}/apis/{api}/versions");
    let mut keys = Vec::new();
    for name in ["legacy app", "new app"] {
        let (_, created) = call(
            app,
            session,
            "POST",
            &format!("{base}/api-keys"),
            Some(json!({ "name": name })),
        )
        .await;
        keys.push(created["key"].as_str().unwrap().to_owned());
    }
    let (legacy, current) = (keys[0].as_str(), keys[1].as_str());
    for (version, status, target) in [("1", "stable", one), ("2", "beta", two)] {
        call(
            app,
            session,
            "POST",
            &versions,
            Some(json!({ "name": version, "status": status })),
        )
        .await;
        let (_, pool) = call(
            app,
            session,
            "POST",
            &format!("{base}/pools"),
            Some(json!({ "name": format!("orders-v{version}"), "targets": [target.to_string()] })),
        )
        .await;
        let (status, body) = call(
            app,
            session,
            "POST",
            &format!("{base}/routes"),
            Some(
                json!({ "api_id": api, "prefix": "/orders", "pool_id": pool["id"],
                "version": version, "access": { "api_key": { "scopes": [] } } }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Both versions in parallel: the default path serves the stable v1, v2 is selected explicitly.
    let request = |path: &'static str, key: &str| {
        let key = key.to_owned();
        let gw = &gw;
        async move { send_gw(gw, "GET", path, &[("x-api-key", key.as_str())], Vec::new()).await }
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while request("/orders/1", legacy).await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "orders not deployed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(request("/orders/1", legacy).await.2.starts_with("one "));
    assert!(request("/v2/orders/1", current).await.2.starts_with("two "));

    // v2 becomes stable, v1 is deprecated with a sunset a few seconds ahead and a migration guide.
    call(
        app,
        session,
        "PUT",
        &format!("{versions}/2"),
        Some(json!({ "status": "stable" })),
    )
    .await;
    let sunset = clock::format(clock::now() + Duration::from_secs(4));
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{versions}/1"),
        Some(json!({ "status": "deprecated", "sunset_at": sunset,
            "link": "https://docs.example.com/orders-v2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !request("/orders/2", current).await.2.starts_with("two ") {
        assert!(Instant::now() < deadline, "default path still on v1");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, headers, body) = request("/v1/orders/2", legacy).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(headers.contains_key("sunset"));
    assert!(headers.contains_key("deprecation"));

    // The usage names the API key that still calls v1 (the new app may show up there too: it
    // polled the default path while the deployment moved it to v2).
    let usage = format!("{base}/apis/{api}/usage?days=1");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, report) = call(app, session, "GET", &usage, None).await;
        let v1 = report["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["version"] == "1")
            .cloned()
            .unwrap();
        let names: Vec<_> = v1["callers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        if names.contains(&"legacy app") {
            break;
        }
        assert!(Instant::now() < deadline, "v1 callers: {v1}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // At the sunset v1 answers 410 on its own; v2 keeps serving.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, body) = request("/v1/orders/3", legacy).await;
        if status == StatusCode::GONE {
            assert!(body.contains("version_retired"), "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "v1 still served after its sunset"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(request("/orders/3", current).await.2.starts_with("two "));
}

/// M8 traffic log: every routed request reaches the control plane with its request id, status and
/// pseudonymized client network – no path, no full address.
#[tokio::test]
async fn traffic_log_is_reported_with_pseudonymized_clients() {
    let dir = temp_dir("traffic");
    let target = upstream("shop").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-t", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(
            json!({ "api_id": api["id"], "prefix": "/shop", "pool_id": pool["id"],
            "access": { "public": true } }),
        ),
    )
    .await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    eventually_ok(&gw, "/shop/items/secret-name").await;
    let (_, headers, _) = send_gw(&gw, "GET", "/shop/items/7?token=x", &[], Vec::new()).await;
    let request_id = headers["x-request-id"].to_str().unwrap().to_owned();

    let traffic = format!("{base}/traffic");
    let deadline = Instant::now() + Duration::from_secs(10);
    let entry = loop {
        let (status, list) = call(
            app,
            session,
            "GET",
            &format!("{traffic}?request_id={request_id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        if let Some(entry) = list.as_array().unwrap().first() {
            break entry.clone();
        }
        assert!(Instant::now() < deadline, "traffic record not reported");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(entry["status"], 200);
    assert_eq!(entry["method"], "GET");
    assert_eq!(entry["client"], "127.0.0.0/24", "pseudonymized");
    assert_eq!(entry["upstream"], target.to_string());
    let text = entry.to_string();
    assert!(
        !text.contains("items") && !text.contains("token"),
        "no path or query: {text}"
    );
    let (_, ok) = call(app, session, "GET", &format!("{traffic}?status=2xx"), None).await;
    assert!(ok.as_array().unwrap().len() >= 2);
    let (_, errors) = call(app, session, "GET", &format!("{traffic}?status=5xx"), None).await;
    assert_eq!(errors, json!([]));
    let (status, _) = call(app, session, "GET", &format!("{traffic}?status=7xx"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Live metrics from the same records: per route and per gateway (by name).
    let (status, live) = call(app, session, "GET", &format!("{base}/live?window=60"), None).await;
    assert_eq!(status, StatusCode::OK, "{live}");
    assert!(live["rps"].as_f64().unwrap() > 0.0, "{live}");
    assert_eq!(live["series"].as_array().unwrap().len(), 60);
    assert!(
        live["routes"][0]["key"]
            .as_str()
            .unwrap()
            .ends_with("/shop")
    );
    assert_eq!(live["nodes"][0]["key"], "gw-t");

    // The same over a WebSocket; upgrades from another origin are rejected.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = listener.local_addr().unwrap();
    let router = control.app.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let url = format!("ws://{api}{base}/live/ws?window=30");
    let request = |origin: &str| {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut request = url.as_str().into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert(
            "cookie",
            format!("{SESSION_COOKIE}={session}").parse().unwrap(),
        );
        headers.insert("origin", origin.parse().unwrap());
        request
    };
    let (mut socket, _) = tokio_tungstenite::connect_async(request(ORIGIN))
        .await
        .unwrap();
    let message = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_stream::StreamExt::next(&mut socket),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let pushed: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
    assert_eq!(pushed["window"], 30);
    assert!(pushed["rps"].as_f64().unwrap() > 0.0);
    let rejected = tokio_tungstenite::connect_async(request("https://evil.example")).await;
    assert!(rejected.is_err(), "cross-origin upgrade accepted");
}

/// Requests received by a local HTTP collector: `(path, authorization, signature, body)`.
type Received = Arc<Mutex<Vec<(String, String, String, String)>>>;

/// A local HTTP collector for webhooks and OTLP.
async fn http_collector() -> (SocketAddr, Received) {
    let received: Received = Arc::default();
    let store = Arc::clone(&received);
    let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let store = Arc::clone(&store);
        async move {
            let (parts, body) = request.into_parts();
            let header = |name: &str| {
                parts
                    .headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            let entry = (
                parts.uri.path().to_owned(),
                header("authorization"),
                header("x-opngw-signature"),
            );
            let body = body.collect().await.unwrap().to_bytes();
            store.lock().unwrap().push((
                entry.0,
                entry.1,
                entry.2,
                String::from_utf8_lossy(&body).into_owned(),
            ));
            axum::http::StatusCode::OK
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, received)
}

/// M8 log export: traffic and audit records reach a webhook (HMAC-signed), a syslog server
/// (RFC 5424) and an OTLP collector; a failing destination reports its error.
#[tokio::test]
async fn logs_are_exported_to_webhook_syslog_and_otlp() {
    use tokio::io::AsyncReadExt;
    let dir = temp_dir("export");
    let target = upstream("shop").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-x", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(
            json!({ "api_id": api["id"], "prefix": "/shop", "pool_id": pool["id"],
            "access": { "public": true } }),
        ),
    )
    .await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    eventually_ok(&gw, "/shop/warmup").await;

    // Collectors.
    let (http, received) = http_collector().await;
    let syslog = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let syslog_addr = syslog.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&lines);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = syslog.accept().await.unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).await.unwrap();
            sink.lock().unwrap().push_str(&text);
        }
    });

    let exports = format!("{base}/log-exports");
    let (status, webhook) = call(
        app,
        session,
        "POST",
        &exports,
        Some(
            json!({ "name": "siem", "kind": "webhook", "endpoint": format!("http://{http}/hook"),
            "streams": ["traffic", "audit"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{webhook}");
    let secret = webhook["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_whsec_"));
    for body in [
        json!({ "name": "syslog", "kind": "syslog", "endpoint": format!("tcp://{syslog_addr}"),
            "streams": ["traffic"] }),
        json!({ "name": "otel", "kind": "otlp", "endpoint": format!("http://{http}/v1/logs"),
            "streams": ["traffic"], "token": "t0k" }),
        json!({ "name": "down", "kind": "webhook", "endpoint": "http://127.0.0.1:9/gone",
            "streams": ["traffic"] }),
    ] {
        let (status, created) = call(app, session, "POST", &exports, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    let (status, _) = call(
        app,
        session,
        "POST",
        &exports,
        Some(
            json!({ "name": "x", "kind": "webhook", "endpoint": "http://logs.example.com/in",
            "streams": ["traffic"] }),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "plain http only to loopback"
    );

    // New traffic after the destinations were created.
    for i in 0..3 {
        get(&gw, &format!("/shop/items/{i}")).await;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, list) = call(app, session, "GET", &format!("{base}/traffic"), None).await;
        if list.as_array().unwrap().len() >= 4 {
            break;
        }
        assert!(Instant::now() < deadline, "traffic not reported");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sender = opngw_control::export::Sender::default();
    let mut backoff = opngw_control::export::Backoff::default();
    opngw_control::export::run_once(&control.state, &sender, &mut backoff).await;

    let received = received.lock().unwrap().clone();
    let hook: Vec<_> = received.iter().filter(|r| r.0 == "/hook").collect();
    let traffic = hook
        .iter()
        .find(|r| r.3.contains(r#""stream":"traffic""#))
        .expect("traffic batch at the webhook");
    let records: Value = serde_json::from_str(&traffic.3).unwrap();
    // The three requests (and the warm-up, if it was reported after the destinations were added).
    assert!(records["records"].as_array().unwrap().len() >= 3);
    assert_eq!(records["records"][0]["client"], "127.0.0.0/24");
    // The signature is HMAC-SHA-256 over "<t>.<body>" with the secret shown once.
    let (t, v1) = traffic.2.split_once(",v1=").unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let mut signed = format!("{}.", t.trim_start_matches("t=")).into_bytes();
    signed.extend_from_slice(traffic.3.as_bytes());
    assert_eq!(
        opngw_core::audit::hex(ring::hmac::sign(&key, &signed).as_ref()),
        v1
    );
    assert!(
        hook.iter()
            .any(|r| r.3.contains(r#""stream":"audit""#) && r.3.contains("log_export.create")),
        "audit records of the tenant"
    );
    let otlp = received
        .iter()
        .find(|r| r.0 == "/v1/logs")
        .expect("OTLP batch");
    assert_eq!(otlp.1, "Bearer t0k");
    let otlp: Value = serde_json::from_str(&otlp.3).unwrap();
    assert!(
        otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap()
            .len()
            >= 3
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while lines.lock().unwrap().matches(" opngw - traffic - ").count() < 3 {
        assert!(
            Instant::now() < deadline,
            "syslog: {}",
            lines.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Status per destination; a second run sends nothing new.
    let (_, list) = call(app, session, "GET", &exports, None).await;
    for export in list.as_array().unwrap() {
        if export["name"] == "down" {
            assert!(export["last_error"].as_str().is_some(), "{export}");
        } else {
            assert_eq!(export["last_error"], Value::Null, "{export}");
            assert!(export["last_success_at"].as_str().is_some(), "{export}");
        }
    }
    let before = control
        .state
        .config
        .log_exports(control.tenant)
        .await
        .unwrap();
    opngw_control::export::run_once(&control.state, &sender, &mut backoff).await;
    let after = control
        .state
        .config
        .log_exports(control.tenant)
        .await
        .unwrap();
    assert_eq!(before, after);
}

/// A target that answers `status` after `delay` and counts its requests.
async fn counting_upstream(status: u16, delay: Duration) -> (SocketAddr, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |_req: Request<Incoming>| {
                    let counter = Arc::clone(&counter);
                    async move {
                        *counter.lock().unwrap() += 1;
                        tokio::time::sleep(delay).await;
                        let mut response = Response::new(Full::new(Bytes::from("counted")));
                        *response.status_mut() = StatusCode::from_u16(status).unwrap();
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, hits)
}

/// The value of a metric line starting with `prefix`, if present.
fn metric(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
}

#[tokio::test]
async fn timeouts_retries_and_circuit_breakers() {
    let dir = temp_dir("resilience");
    let good = upstream("good").await;
    // A port nobody listens on: connections are refused.
    let dead = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (flaky, flaky_hits) = counting_upstream(503, Duration::ZERO).await;
    let (slow, _) = counting_upstream(200, Duration::from_secs(3)).await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-r", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "r" })),
    )
    .await;
    let api = api_obj["id"].as_str().unwrap();
    let pools = format!("{base}/pools");
    let (status, _) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "bad", "targets": [good.to_string()],
            "circuit_breaker": { "open_ms": 10 } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "open time too short");
    let (status, _) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "bad", "targets": [good.to_string()], "slow_start_ms": 50 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "slow start too short");
    let (status, mixed) = call(
        app,
        session,
        "POST",
        &pools,
        Some(
            json!({ "name": "mixed", "targets": [dead.to_string(), good.to_string()],
            "circuit_breaker": { "consecutive_failures": 2, "open_ms": 60000 },
            "slow_start_ms": 20000 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mixed}");
    assert_eq!(mixed["circuit_breaker"]["consecutive_failures"], 2);
    assert_eq!(mixed["slow_start_ms"], 20000);
    let (_, flaky_pool) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "flaky", "targets": [flaky.to_string()] })),
    )
    .await;
    let (_, slow_pool) = call(
        app,
        session,
        "POST",
        &pools,
        Some(json!({ "name": "slow", "targets": [slow.to_string()] })),
    )
    .await;
    let routes = format!("{base}/routes");
    for invalid in [
        json!({ "timeout_ms": 0 }),
        json!({ "retries": { "attempts": 9 } }),
        json!({ "retries": { "on": [404] } }),
        json!({ "timeout_ms": 500, "retries": { "per_try_timeout_ms": 1000 } }),
    ] {
        let mut route = json!({ "api_id": api, "prefix": "/x", "pool_id": mixed["id"],
            "access": { "public": true } });
        route
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        let (status, body) = call(app, session, "POST", &routes, Some(route)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}: {body}");
    }
    for (prefix, pool, extra) in [
        ("/mixed", &mixed, json!({ "retries": { "attempts": 1 } })),
        (
            "/flaky",
            &flaky_pool,
            json!({ "retries": { "attempts": 2, "on": [503] } }),
        ),
        ("/slow", &slow_pool, json!({ "timeout_ms": 300 })),
    ] {
        let mut route = json!({ "api_id": api, "prefix": prefix, "pool_id": pool["id"],
            "access": { "public": true } });
        route
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, body) = call(app, session, "POST", &routes, Some(route)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (_, listed) = call(app, session, "GET", &routes, None).await;
    let flaky_route = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["prefix"] == "/flaky")
        .unwrap();
    assert_eq!(flaky_route["retries"]["on"], json!([503]));
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Refused connections are retried on the other target; after two failures the circuit of
    // the dead target opens and it gets no more requests.
    eventually_ok(&gw, "/mixed/a").await;
    for i in 0..10 {
        let (status, body) = get(&gw, &format!("/mixed/{i}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.starts_with("good "), "{body}");
    }
    let (_, metrics) = admin_get(gw.admin, "/metrics").await;
    let pool_id = mixed["id"].as_str().unwrap();
    assert_eq!(
        metric(
            &metrics,
            &format!("opngw_circuit_open{{pool=\"{pool_id}\",target=\"{dead}\"}}")
        ),
        Some(1.0),
        "{metrics}"
    );
    assert!(metric(&metrics, "opngw_upstream_retries_total{route=\"*/mixed\"}").unwrap() >= 1.0);

    // Idempotent requests are retried on the listed statuses; requests with a body are not.
    let (status, _) = get(&gw, "/flaky/a").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        *flaky_hits.lock().unwrap(),
        3,
        "first attempt and two retries"
    );
    let (status, _, _) = send_gw(
        &gw,
        "PUT",
        "/flaky/a",
        &[("content-type", "text/plain")],
        b"data".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(*flaky_hits.lock().unwrap(), 4, "a body is not replayed");

    // The route timeout answers 504 long before the slow target.
    let started = Instant::now();
    let (status, _) = get(&gw, "/slow/a").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn rewrites_and_cors() {
    let dir = temp_dir("rewrite");
    let target = upstream("app").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-c", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "web" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "app", "targets": [target.to_string()] })),
    )
    .await;
    let routes = format!("{base}/routes");
    let route = |prefix: &str, extra: Value| {
        let mut route = json!({ "api_id": api_obj["id"], "prefix": prefix, "pool_id": pool["id"],
            "access": { "public": true } });
        route
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        route
    };
    for invalid in [
        json!({ "strip_prefix": true, "rewrite": { "prefix": "/v2" } }),
        json!({ "rewrite": { "request_headers": { "set": { "X-Opngw-Identity": "forged" } } } }),
        json!({ "cors": { "origins": ["*"], "credentials": true } }),
        json!({ "cors": { "origins": ["https://app.example.com/"] } }),
    ] {
        let (status, body) = call(
            app,
            session,
            "POST",
            &routes,
            Some(route("/bad", invalid.clone())),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}: {body}");
    }
    let cors = json!({ "origins": ["https://app.example.com", "https://*.example.org"],
        "headers": ["x-api-key"], "expose_headers": ["x-tier"], "credentials": true,
        "max_age_seconds": 300 });
    for body in [
        route(
            "/legacy",
            json!({ "rewrite": { "prefix": "/v2",
                "request_headers": { "set": { "x-tier": "gold" } },
                "response_headers": { "set": { "x-served-by": "opngw" } } } }),
        ),
        route(
            "/strip",
            json!({ "rewrite": { "request_headers": { "remove": ["x-tier"] } } }),
        ),
        route("/open", json!({ "cors": cors })),
        {
            let mut keyed = route("/keyed", json!({ "cors": cors }));
            keyed["access"] = json!({ "api_key": { "scopes": [] } });
            keyed
        },
    ] {
        let (status, created) = call(app, session, "POST", &routes, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Prefix and header rewrites.
    let body = eventually_ok(&gw, "/legacy/items?x=1").await;
    assert_eq!(body, "app /v2/items tier=gold");
    let (_, headers, _) = send_gw(&gw, "GET", "/legacy/items", &[], Vec::new()).await;
    assert_eq!(headers["x-served-by"], "opngw");
    let (_, _, body) = send_gw(&gw, "GET", "/strip/a", &[("x-tier", "spoofed")], Vec::new()).await;
    assert_eq!(body, "app /strip/a", "header removed before forwarding");

    // Preflight answered by the gateway, also for a route that needs an API key.
    for path in ["/open/a", "/keyed/a"] {
        let (status, headers, _) = send_gw(
            &gw,
            "OPTIONS",
            path,
            &[
                ("origin", "https://shop.example.org"),
                ("access-control-request-method", "POST"),
                ("access-control-request-headers", "x-api-key, content-type"),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(
            headers["access-control-allow-origin"],
            "https://shop.example.org"
        );
        assert_eq!(headers["access-control-allow-headers"], "x-api-key");
        assert_eq!(headers["access-control-allow-credentials"], "true");
        assert_eq!(headers["access-control-max-age"], "300");
    }
    let (_, headers, _) = send_gw(
        &gw,
        "OPTIONS",
        "/open/a",
        &[
            ("origin", "https://evil.example.com"),
            ("access-control-request-method", "GET"),
        ],
        Vec::new(),
    )
    .await;
    assert!(!headers.contains_key("access-control-allow-origin"));

    // Actual requests: allowed origins are echoed, also on the gateway's own 401.
    let (status, headers, _) = send_gw(
        &gw,
        "GET",
        "/open/a",
        &[("origin", "https://app.example.com")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(headers["access-control-expose-headers"], "x-tier");
    assert_eq!(headers["vary"], "Origin");
    let (status, headers, _) = send_gw(
        &gw,
        "GET",
        "/keyed/a",
        &[("origin", "https://app.example.com")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers["access-control-allow-origin"],
        "https://app.example.com"
    );
    let (_, headers, _) = send_gw(
        &gw,
        "GET",
        "/open/a",
        &[("origin", "https://evil.example.com")],
        Vec::new(),
    )
    .await;
    assert!(!headers.contains_key("access-control-allow-origin"));
}

/// A WebSocket target: completes a handshake and echoes the bytes; other requests learn whether
/// an `Upgrade` header arrived.
async fn websocket_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|mut req: Request<Incoming>| async move {
                    let Some(upgrade) = req.headers().get("upgrade").cloned() else {
                        return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            "upgrade=none",
                        ))));
                    };
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let mut io = TokioIo::new(on_upgrade.await.unwrap());
                        let (mut read, mut write) = tokio::io::split(&mut io);
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                    let mut response = Response::new(Full::new(Bytes::new()));
                    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    response
                        .headers_mut()
                        .insert("connection", "upgrade".parse().unwrap());
                    response.headers_mut().insert("upgrade", upgrade);
                    Ok(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

/// A gRPC target over h2c: echoes the request body with `grpc-status: 0` as trailer and the
/// request's `TE` header as `x-te`.
async fn grpc_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let te = req.headers().get("te").cloned();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert("grpc-status", "0".parse().unwrap());
                    let body = Full::new(body).with_trailers(async move { Some(Ok(trailers)) });
                    let mut response = Response::new(body);
                    response
                        .headers_mut()
                        .insert("content-type", "application/grpc".parse().unwrap());
                    if let Some(te) = te {
                        response.headers_mut().insert("x-te", te);
                    }
                    Ok::<_, Infallible>(response)
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
            });
        }
    });
    addr
}

fn client_tls(root: &CertificateDer<'static>, alpn: &[u8]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// Opens a WebSocket through `gw`; the handshake's status on failure.
async fn websocket(
    gw: &Gateway,
    path: &str,
    origin: Option<&str>,
) -> Result<TokioIo<hyper::upgrade::Upgraded>, StatusCode> {
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = client_tls(&gw.root, b"http/1.1")
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn.with_upgrades());
    let mut request = Request::get(path)
        .header("host", "localhost")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        // The sample nonce of RFC 6455 §1.3, not a secret.
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="); // gitleaks:allow
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let response = sender
        .send_request(request.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(response.status());
    }
    assert_eq!(response.headers()["upgrade"], "websocket");
    Ok(TokioIo::new(hyper::upgrade::on(response).await.unwrap()))
}

async fn echo(io: &mut TokioIo<hyper::upgrade::Upgraded>, message: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    io.write_all(message).await.unwrap();
    let mut back = vec![0; message.len()];
    tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    back
}

/// A gRPC call over HTTP/2: status, headers, body and trailers.
async fn grpc(
    gw: &Gateway,
    path: &str,
    message: &'static [u8],
) -> (
    StatusCode,
    hyper::HeaderMap,
    Bytes,
    Option<hyper::HeaderMap>,
) {
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = client_tls(&gw.root, b"h2")
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tls),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let request = Request::post(format!("https://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(message)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let collected = response.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    (status, headers, collected.to_bytes(), trailers)
}

/// M7: WebSocket connections are tunneled for routes that allow them (with CORS only from allowed origins)
/// and gRPC reaches HTTP/2 targets with trailers; both also through an edge node.
#[tokio::test]
async fn websockets_and_grpc() {
    let dir = temp_dir("ws-grpc");
    let ws_target = websocket_upstream().await;
    let grpc_target = grpc_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "live" })),
    )
    .await;
    let (status, bad) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "x", "targets": ["127.0.0.1:1"], "protocol": "http3" })),
    )
    .await;
    assert!(status.is_client_error(), "{bad}");
    let (_, ws_pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "ws", "targets": [ws_target.to_string()] })),
    )
    .await;
    let (status, grpc_pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "grpc", "targets": [grpc_target.to_string()], "protocol": "http2" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{grpc_pool}");
    assert_eq!(grpc_pool["protocol"], "http2");
    let route = |prefix: &str, pool: &Value, extra: Value| {
        let mut route = json!({ "api_id": api_obj["id"], "prefix": prefix, "pool_id": pool["id"],
            "access": { "public": true } });
        route
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        route
    };
    for body in [
        route("/ws", &ws_pool, json!({ "websockets": true })),
        route("/plain", &ws_pool, json!({})),
        route(
            "/app-ws",
            &ws_pool,
            json!({ "websockets": true, "cors": { "origins": ["https://app.example.com"] } }),
        ),
        // Host-specific: the edge's HTTP/2 hop keeps the client's host.
        route("/echo.Echo", &grpc_pool, json!({ "host": "localhost" })),
        route(
            "/secret.Echo",
            &grpc_pool,
            json!({ "access": { "api_key": { "scopes": [] } } }),
        ),
    ] {
        let (status, created) =
            call(app, session, "POST", &format!("{base}/routes"), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    let (_, routes) = call(app, session, "GET", &format!("{base}/routes"), None).await;
    assert!(
        routes
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["websockets"] == true)
    );
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let sub = dir.join("gw");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
    let key = setup_key(&control, "gateway", "eu").await;
    let gw = joining_node(
        &sub,
        &control,
        &key,
        "gw-eu",
        r#"edge_address = "0.0.0.0:0""#,
    )
    .await;
    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "eu").await,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "edge has no healthy gateway");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    for node in [&gw, &edge] {
        // Without `websockets` the target sees a plain request.
        assert_eq!(eventually_ok(node, "/plain").await, "upgrade=none");
        let mut io = websocket(node, "/ws", None).await.unwrap();
        assert_eq!(echo(&mut io, b"ping").await, b"ping");
        assert_eq!(echo(&mut io, b"second frame").await, b"second frame");
        // Origins outside the route's CORS list cannot open a WebSocket.
        assert_eq!(
            websocket(node, "/app-ws", Some("https://evil.example.com"))
                .await
                .err(),
            Some(StatusCode::FORBIDDEN)
        );
        let mut allowed = websocket(node, "/app-ws", Some("https://app.example.com"))
            .await
            .unwrap();
        assert_eq!(echo(&mut allowed, b"hi").await, b"hi");

        let (status, headers, body, trailers) =
            grpc(node, "/echo.Echo/Say", b"\0\0\0\0\x02hi").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "application/grpc");
        assert_eq!(
            headers["x-te"], "trailers",
            "TE: trailers reaches the target"
        );
        assert_eq!(&body[..], b"\0\0\0\0\x02hi");
        assert_eq!(trailers.expect("trailers")["grpc-status"], "0");

        // Gateway rejections are gRPC statuses (UNAUTHENTICATED, UNIMPLEMENTED).
        let (status, headers, _, _) = grpc(node, "/secret.Echo/Say", b"").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["grpc-status"], "16");
        let (_, headers, _, _) = grpc(node, "/nothing.Here/Say", b"").await;
        assert_eq!(headers["grpc-status"], "12");
        drop((io, allowed));
    }
    let metrics = admin_get(gw.admin, "/metrics").await.1;
    assert!(
        metrics.contains("opngw_websocket_connections{route=\"*/ws\"}"),
        "{metrics}"
    );
}

/// M11 rule simulation against live sampled traffic: real gateway traffic is captured in the
/// bounded in-memory sampler (sanitized, no Authorization/Cookie headers), queried on demand over
/// the Sync Queries stream, and replayed against undeployed draft custom + CRS rules before deploy.
#[tokio::test]
async fn firewall_simulation_replays_live_gateway_traffic_samples() {
    let dir = temp_dir("simulate-live");
    let target = upstream("orders-ok").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-sim", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let (status, route) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/orders",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let route_id = route["id"].as_str().unwrap();
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(
        eventually_ok(&gw, "/orders/warm").await,
        "orders-ok /orders/warm"
    );

    // Send live requests through the gateway: one normal (with sensitive headers that must be
    // stripped), one targeting /orders/admin, and one with an empty User-Agent header.
    let (status, _) = get_with(
        &gw,
        "/orders/list",
        &[
            ("user-agent", "opngw-test/1.0"),
            ("authorization", "Bearer live-secret-token"),
            ("cookie", "session=live-secret-cookie"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get_with(
        &gw,
        "/orders/admin/delete",
        &[("user-agent", "opngw-test/1.0")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get_with(&gw, "/orders/empty-ua", &[("user-agent", "")]).await;
    assert_eq!(status, StatusCode::OK);

    // A new custom block rule goes live at once (ADR-0082); the route's CRS block rule stays a
    // draft.
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/rules"),
        Some(json!({
            "description": "Block admin path",
            "expression": "http.path starts_with \"/orders/admin\"",
            "action": { "type": "block", "status": 403 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let crs_rule = r#"SecRule REQUEST_HEADERS:User-Agent "@streq " "id:920330,phase:1,severity:'NOTICE',tag:'paranoia-level/1'""#;
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/routes/{route_id}/crs"),
        Some(json!({
            "rules": crs_rule,
            "mode": "block",
            "paranoia": 1,
            "threshold": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Wait briefly until the gateway's Queries stream is registered, then simulate using live
    // samples (no `samples` field supplied).
    let deadline = Instant::now() + Duration::from_secs(10);
    let sim = loop {
        let (status, body) = call(
            app,
            session,
            "POST",
            &format!("{base}/firewall/simulate"),
            Some(json!({
                "route_id": route_id,
                "compare_with_deployed": true,
                "limit": 50
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if body["candidate"]["total"].as_u64().unwrap_or(0) >= 4 {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "gateway did not return live samples: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    assert_eq!(sim["sample_source"], "live");
    assert_eq!(sim["partial_gateways"], 0);
    // The admin rule is already deployed; only the CRS block is new.
    assert_eq!(sim["baseline"]["blocked"], 1, "{sim}");
    assert_eq!(sim["candidate"]["blocked"], 2, "{sim}");
    assert_eq!(sim["diff"]["newly_blocked"], 1, "{sim}");

    // Confirm sensitive headers were never captured into the gateway sampler.
    let (status, secret_sim) = call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/simulate"),
        Some(json!({
            "rules": [{
                "expression": "http.header[\"authorization\"] contains \"live-secret\" or http.header[\"cookie\"] contains \"live-secret\"",
                "action": { "type": "block" }
            }],
            "compare_with_deployed": false,
            "limit": 50
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{secret_sim}");
    assert!(secret_sim["candidate"]["total"].as_u64().unwrap() >= 4);
    assert_eq!(secret_sim["candidate"]["blocked"], 0);

    // The admin rule is live (ADR-0082); the route's CRS block is still a draft.
    synced(&control, &gw).await;
    assert_eq!(
        get_with(
            &gw,
            "/orders/admin/now-closed",
            &[("user-agent", "Mozilla/5.0")]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_with(&gw, "/orders/still-open", &[("user-agent", "")])
            .await
            .0,
        StatusCode::OK
    );
}

async fn leaky_upstream(card: String, iban: String, jwt: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (card, iban, jwt) = (card.clone(), iban.clone(), jwt.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (card, iban, jwt) = (card.clone(), iban.clone(), jwt.clone());
                    async move {
                        let (ct, body) = match req.uri().path() {
                            "/api/oauth/token" => (
                                "application/json",
                                format!(r#"{{"token":"{jwt}","card":"{card}"}}"#),
                            ),
                            "/api/binary" => ("application/octet-stream", format!("raw:{card}")),
                            _ => (
                                "application/json",
                                format!(
                                    r#"{{"card":"{card}","iban":"{iban}","db":"postgres://app:s3cr3tP4ss!@db:5432/app"}}"#
                                ),
                            ),
                        };
                        let resp = Response::builder()
                            .header("content-type", ct)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// M11 response inspection end-to-end: deploys `mask` (with a path exception for `response.jwt`),
/// verifies redaction in JSON + valid JSON output + binary bypass + security event reporting
/// without secret values, then switches to `block` and verifies 502 without leaking the body.
#[tokio::test]
async fn response_inspection_masks_and_blocks_sensitive_data_end_to_end() {
    let dir = temp_dir("response-inspection");
    let card = ["4532", "0151", "1283", "0366"].join("-");
    let iban = "DE89 3704 0044 0532 0130 00".to_owned();
    let jwt = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]
    .join(".");
    let target = leaky_upstream(card.clone(), iban.clone(), jwt.clone()).await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-dlp", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "api" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "api", "targets": [target.to_string()] })),
    )
    .await;
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/api",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 1. Deploy response inspection in `mask` mode with a JWT exception on /api/oauth/token.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "exceptions": [{ "rule": "response.jwt", "path_prefix": "/api/oauth/token", "location": "body" }],
            "response": { "mode": "mask" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let masked = eventually_ok(&gw, "/api/account").await;
    assert!(!masked.contains(&card), "card must be masked: {masked}");
    assert!(!masked.contains(&iban), "iban must be masked: {masked}");
    assert!(
        !masked.contains("s3cr3tP4ss!"),
        "db password must be masked: {masked}"
    );
    assert!(masked.contains("[REDACTED]"), "{masked}");
    assert!(
        serde_json::from_str::<Value>(&masked).is_ok(),
        "masked JSON stays valid: {masked}"
    );

    // Exception lets JWT through on /api/oauth/token while still masking the card.
    let (status, token_body) = get(&gw, "/api/oauth/token").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        token_body.contains(&jwt),
        "exempted jwt should pass: {token_body}"
    );
    assert!(
        !token_body.contains(&card),
        "card still masked: {token_body}"
    );

    // Binary content-type is streamed untouched.
    let (status, bin_body) = get(&gw, "/api/binary").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        bin_body.contains(&card),
        "binary response must not be mutated"
    );

    // 2. Switch to `block` mode and deploy: gateway answers 502 and never leaks the upstream body.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "response": { "mode": "block" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = get(&gw, "/api/account").await;
        if status == StatusCode::BAD_GATEWAY {
            assert!(
                !body.contains(&card),
                "blocked response must not leak card: {body}"
            );
            assert!(body.contains(r#""error":"blocked""#), "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "gateway did not switch to block mode: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn login_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        let leaked = req
                            .headers()
                            .get("x-opngw-leaked-credential")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none");
                        let text = format!("leaked={leaked}");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// M11 leaked-credential checks end-to-end: gateway loads a local SHA-1 (HIBP) + SHA-256 hash
/// list without external calls, flags leaked sign-in submissions with `X-Opngw-Leaked-Credential: 1`
/// in `flag` mode (only on configured paths), and rejects them with 403 in `block` mode.
#[tokio::test]
async fn leaked_credentials_flags_and_blocks_sign_in_against_local_hash_list() {
    let dir = temp_dir("leaked-creds");
    let hash_file = dir.join("pwned.txt");
    // SHA-1("password") and SHA-256("hunter2").
    std::fs::write(
        &hash_file,
        "# local hash list\n\
         5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\n\
         f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7\n",
    )
    .unwrap();

    let target = login_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-leaked", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let prelude = format!(
        "[leaked_credentials]\nlists = [\"{}\"]\n",
        hash_file.display()
    );
    let gw = gateway_with_prelude(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        &prelude,
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "auth" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "auth", "targets": [target.to_string()] })),
    )
    .await;
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/auth",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 1. Deploy `flag` mode on /auth/login.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "leaked_credentials": { "mode": "flag", "paths": ["/auth/login"] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/auth/health").await, "leaked=none");

    // SHA-1 match in JSON body -> flagged.
    let (status, body) = post_gw(
        &gw,
        "/auth/login",
        "application/json",
        br#"{"email":"alice@example.com","password":"password"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "leaked=1");

    // SHA-256 match in form body -> flagged.
    let (status, body) = post_gw(
        &gw,
        "/auth/login",
        "application/x-www-form-urlencoded",
        b"user=alice&password=hunter2".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "leaked=1");

    // Non-leaked password -> not flagged.
    let (status, body) = post_gw(
        &gw,
        "/auth/login",
        "application/json",
        br#"{"email":"alice@example.com","password":"unique-strong-password-99"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "leaked=none");

    // Unconfigured path -> not checked.
    let (status, body) = post_gw(
        &gw,
        "/auth/other",
        "application/json",
        br#"{"password":"password"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "leaked=none");

    // 2. Switch to `block` mode -> 403 on leaked password, 200 on safe password.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "leaked_credentials": { "mode": "block", "paths": ["/auth/login"] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = post_gw(
            &gw,
            "/auth/login",
            "application/json",
            br#"{"email":"alice@example.com","password":"password"}"#.to_vec(),
        )
        .await;
        if status == StatusCode::FORBIDDEN {
            assert!(body.contains(r#""error":"blocked""#), "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "gateway did not switch to leaked block mode: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (status, body) = post_gw(
        &gw,
        "/auth/login",
        "application/json",
        br#"{"email":"alice@example.com","password":"unique-strong-password-99"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "leaked=none");
}

async fn discovery_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        let (status, body) = if req.uri().path() == "/orders/login" {
                            (StatusCode::UNAUTHORIZED, "denied")
                        } else {
                            (StatusCode::OK, "ok")
                        };
                        let resp = Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// M11 API discovery, schema learning, and abuse sequence detection end-to-end:
/// 1. Real gateway traffic is normalized into OpenAPI path templates (`/orders/{id}`), learns
///    JSON request schemas and query parameter types, exports a compilable OpenAPI 3.1.0 document,
///    and flips `documented` from `false` to `true` once imported onto the API.
/// 2. Deploying a multi-step abuse sequence (`POST /orders/login` 401 x2 -> `GET /orders/export`)
///    blocks the triggering export with 403 while allowing clean requests beforehand.
#[tokio::test]
async fn api_discovery_learns_schema_and_detects_abuse_sequences() {
    let dir = temp_dir("discovery-seq");
    let target = discovery_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-disc", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let api_id = api_obj["id"].as_str().unwrap();
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_id,
            "prefix": "/orders",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/orders/export").await, "ok");

    // Send dynamic JSON POSTs so discovery learns `/orders/{id}`, query types, and JSON schema.
    for (id, payload) in [
        ("42", br#"{"email":"a@example.com","amount":10}"#.as_slice()),
        (
            "99",
            br#"{"email":"b@example.com","amount":19.5,"note":"vip"}"#.as_slice(),
        ),
    ] {
        let (status, _) = post_gw(
            &gw,
            &format!("/orders/{id}?dry_run=true"),
            "application/json",
            payload.to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Query live discovery via Sync `Queries` RPC.
    let deadline = Instant::now() + Duration::from_secs(10);
    let discovered = loop {
        let (status, body) =
            call(app, session, "GET", &format!("{base}/apis/discovery"), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if body["endpoints"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["path_template"] == "/orders/{id}"))
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "discovery missing /orders/{{id}}: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let ep = discovered["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path_template"] == "/orders/{id}" && e["method"] == "POST")
        .unwrap();
    assert_eq!(ep["hits"], 2);
    assert_eq!(ep["documented"], false);
    assert_eq!(
        ep["request_schema"]["properties"]["email"]["format"],
        "email"
    );
    assert_eq!(
        ep["request_schema"]["properties"]["amount"]["type"],
        "number"
    );

    // Export learned OpenAPI 3.1.0 schema and import it onto the API.
    let (status, learned) = call(
        app,
        session,
        "GET",
        &format!("{base}/apis/discovery/schema"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{learned}");
    assert_eq!(learned["openapi"]["openapi"], "3.1.0");
    let (status, imported) = call(
        app,
        session,
        "PUT",
        &format!("{base}/apis/{api_id}/schema"),
        Some(json!({ "mode": "monitor", "document": learned["openapi"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    // Re-querying discovery now marks `/orders/{id}` as documented!
    let (status, after_import) =
        call(app, session, "GET", &format!("{base}/apis/discovery"), None).await;
    assert_eq!(status, StatusCode::OK, "{after_import}");
    let ep_after = after_import["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path_template"] == "/orders/{id}" && e["method"] == "POST")
        .unwrap();
    assert_eq!(ep_after["documented"], true);

    // 2. Deploy an abuse sequence rule: 2x failed POST /orders/login (401) -> GET /orders/export -> block.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "sequences": [{
                "id": "login-fail-then-export",
                "steps": [
                    { "method": "POST", "path_prefix": "/orders/login", "status": 401 },
                    { "method": "POST", "path_prefix": "/orders/login", "status": 401 },
                    { "method": "GET", "path_prefix": "/orders/export" }
                ],
                "window_seconds": 60,
                "action": "block"
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Wait for sequence rule to take effect, then send 2x 401 logins and verify /orders/export blocks.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (s1, _) = post_gw(&gw, "/orders/login", "application/json", b"{}".to_vec()).await;
        let (s2, _) = post_gw(&gw, "/orders/login", "application/json", b"{}".to_vec()).await;
        assert_eq!(
            (s1, s2),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
        );
        let (status, body) = get(&gw, "/orders/export").await;
        if status == StatusCode::FORBIDDEN {
            assert!(body.contains(r#""error":"blocked""#), "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sequence rule did not block /orders/export: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn identity_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        let identity = req
                            .headers()
                            .get("x-opngw-identity")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_owned();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(identity))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

async fn get_with_client_cert(
    gw: &Gateway,
    path: &str,
    chain_pem: &str,
    key_pem: &str,
) -> (StatusCode, String) {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// M11 consumer mTLS end-to-end: PKI issues client certificates for API consumers, public routes
/// stay reachable without a client certificate, mTLS routes enforce certificate presence +
/// subject allowlist + signed `X-Opngw-Identity` (`auth_method = "mtls"`), and revoking a
/// certificate takes effect live across gateways.
#[tokio::test]
async fn consumer_mtls_authenticates_enforces_subjects_and_revokes_live() {
    let dir = temp_dir("consumer-mtls");
    let target = identity_echo_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, pki) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED, "{pki}");

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-cmtls", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "partners" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "partners", "targets": [target.to_string()] })),
    )
    .await;
    for (prefix, access) in [
        ("/public", json!({ "public": true })),
        (
            "/partner",
            json!({ "mtls": { "subjects": ["partner-a.example"] } }),
        ),
    ] {
        let (status, body) = call(
            app,
            session,
            "POST",
            &format!("{base}/routes"),
            Some(json!({
                "api_id": api_obj["id"],
                "prefix": prefix,
                "pool_id": pool["id"],
                "access": access
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(eventually_ok(&gw, "/public/ping").await, "none");

    // Issue two client certificates from the tenant PKI CA (triggers live snapshot publish).
    let (status, cert_a) = call(
        app,
        session,
        "POST",
        &format!("{base}/certificates"),
        Some(json!({ "profile": "client", "common_name": "partner-a.example", "names": ["partner-a.example"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cert_a}");
    let (status, cert_b) = call(
        app,
        session,
        "POST",
        &format!("{base}/certificates"),
        Some(json!({ "profile": "client", "common_name": "partner-b.example", "names": ["partner-b.example"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cert_b}");

    let (chain_a, key_a, serial_a) = (
        cert_a["chain_pem"].as_str().unwrap(),
        cert_a["private_key_pem"].as_str().unwrap(),
        cert_a["certificate"]["serial"].as_str().unwrap(),
    );
    let (chain_b, key_b) = (
        cert_b["chain_pem"].as_str().unwrap(),
        cert_b["private_key_pem"].as_str().unwrap(),
    );

    // Wait for the gateway to receive the updated client_trust snapshot and accept cert_a.
    let deadline = Instant::now() + Duration::from_secs(10);
    let identity_jws = loop {
        let (status, body) = get_with_client_cert(&gw, "/partner/orders", chain_a, key_a).await;
        if status == StatusCode::OK {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "gateway did not accept consumer client cert: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let payload_b64 = identity_jws.split('.').nth(1).expect("JWS payload");
    let claims: Value = serde_json::from_slice(&decode_base64url(payload_b64)).unwrap();
    assert_eq!(claims["auth_method"], "mtls", "{claims}");
    assert_eq!(claims["sub"], "cert:partner-a.example", "{claims}");

    // Public route stays reachable without a client cert; mTLS route rejects missing or wrong-subject cert.
    assert_eq!(get(&gw, "/public/ping").await.0, StatusCode::OK);
    assert_eq!(
        get(&gw, "/partner/orders").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_client_cert(&gw, "/partner/orders", chain_b, key_b)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Revoke cert_a -> gateway rejects it live on the next mTLS connection!
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/certificates/{serial_a}/revoke"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _) = get_with_client_cert(&gw, "/partner/orders", chain_a, key_a).await;
        if status == StatusCode::UNAUTHORIZED {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "revoked client cert was still accepted: {status}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn decode_base64url(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

async fn html_app_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |_req: Request<hyper::body::Incoming>| async move {
                        let html = r#"<!doctype html><html><head>
                            <script src="https://cdn.example.com/app.js?v=1" integrity="sha384-valid"></script>
                            <script src="https://evil.example/skimmer.js?tok=secret"></script>
                        </head><body>ok</body></html>"#;
                        let resp = Response::builder()
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from(html)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// M11 client-side script monitoring end-to-end: gateway injects `Content-Security-Policy-Report-Only`
/// on HTML responses, passively extracts `<script>` tags with SRI into the script inventory,
/// collects legacy + Reporting API CSP violation reports at `/.well-known/opngw/csp-report`, and
/// serves the merged inventory via `GET /api/v1/tenants/{tenant}/security/scripts`.
#[tokio::test]
async fn script_monitoring_injects_csp_collects_reports_and_builds_inventory() {
    let dir = temp_dir("script-monitor");
    let target = html_app_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-scripts", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/shop",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "script_monitoring": {
                "mode": "report_only",
                "allowed_sources": ["self", "https://cdn.example.com"]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // 1. Fetch HTML page and confirm CSP-Report-Only header is injected.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let deadline = Instant::now() + Duration::from_secs(10);
    let csp_header = loop {
        let tcp = TcpStream::connect(gw.addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg.clone()))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        let req = Request::get("/shop/checkout")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let csp = resp
            .headers()
            .get("content-security-policy-report-only")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let _ = resp.into_body().collect().await;
        if status == StatusCode::OK
            && let Some(csp) = csp
        {
            break csp;
        }
        assert!(
            Instant::now() < deadline,
            "CSP-Report-Only header not injected"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        csp_header.contains(
            "script-src 'self' https://cdn.example.com; report-uri /.well-known/opngw/csp-report"
        ),
        "{csp_header}"
    );

    // 2. Browser posts both a legacy CSP report and a modern Reporting API report.
    let legacy = br#"{"csp-report":{"document-uri":"https://localhost/shop/checkout?sid=1","effective-directive":"script-src-elem","blocked-uri":"https://evil.example/skimmer.js?tok=secret","source-file":"https://localhost/shop/checkout","line-number":3}}"#;
    let (status, _) = post_gw(
        &gw,
        "/.well-known/opngw/csp-report",
        "application/csp-report",
        legacy.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let modern = br#"[{"type":"csp-violation","url":"https://localhost/shop/checkout?sid=2","body":{"effectiveDirective":"script-src","blockedURL":"https://rogue.cdn/inject.js?x=9","sourceFile":"https://localhost/shop/checkout","lineNumber":8}}]"#;
    let (status, _) = post_gw(
        &gw,
        "/.well-known/opngw/csp-report",
        "application/reports+json",
        modern.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 3. Query script inventory from the control plane over Sync `Queries` RPC.
    let deadline = Instant::now() + Duration::from_secs(10);
    let inv = loop {
        let (status, body) = call(
            app,
            session,
            "GET",
            &format!("{base}/security/scripts"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if body["violations"].as_array().is_some_and(|v| v.len() >= 2)
            && body["scripts"].as_array().is_some_and(|s| s.len() >= 3)
        {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "incomplete script inventory: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let scripts = inv["scripts"].as_array().unwrap();
    // Unapproved scripts come first; query parameters were stripped.
    assert_eq!(scripts[0]["approved"], false);
    assert!(scripts.iter().any(|s| {
        s["url"] == "https://evil.example/skimmer.js" && s["approved"] == false && s["hits"] == 2
    }));
    assert!(scripts.iter().any(|s| {
        s["url"] == "https://cdn.example.com/app.js"
            && s["approved"] == true
            && s["integrity"] == json!(["sha384-valid"])
    }));
    assert!(
        scripts
            .iter()
            .any(|s| { s["url"] == "https://rogue.cdn/inject.js" && s["approved"] == false })
    );

    // Unapproved-only filter excludes cdn.example.com.
    let (status, only_bad) = call(
        app,
        session,
        "GET",
        &format!("{base}/security/scripts?unapproved_only=true"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{only_bad}");
    assert!(
        only_bad["scripts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["approved"] == false)
    );
}

async fn https_request(
    gw: &Gateway,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(gw.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        resp_headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let marker = format!(r#"name="{name}" value=""#);
    let rest = html.split_once(&marker)?.1;
    Some(rest.split_once('"')?.0.to_owned())
}

/// M12: accessible no-JavaScript challenge fallback enforces honeypot, dwell time, single-use
/// replay protection, and grants a cluster-verifiable clearance cookie without third-party CAPTCHAs.
#[tokio::test]
async fn m12_accessible_challenge_fallback_grants_clearance() {
    let dir = temp_dir("m12-challenge");
    let target = upstream("portal").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-chal", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "portal" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "portal", "targets": [target.to_string()] })),
    )
    .await;
    call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({ "api_id": api_obj["id"], "prefix": "/portal", "pool_id": pool["id"], "access": { "public": true } })),
    )
    .await;
    call(
        app,
        session,
        "POST",
        &format!("{base}/firewall/rules"),
        Some(json!({ "description": "challenge bots", "expression": "bot.score < 50", "action": { "type": "challenge" } })),
    )
    .await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    let html = loop {
        let (status, _, body) = https_request(
            &gw,
            "GET",
            "/portal",
            &[("accept", "text/html"), ("user-agent", "curl/8.7.1")],
            Vec::new(),
        )
        .await;
        if status == StatusCode::FORBIDDEN && body.contains("Accessible verification") {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "challenge page not served: {status}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let token = extract_hidden_input(&html, "challenge").expect("challenge token");
    let (a, b) = opngw_proxy::challenge::accessible_prompt(&token).expect("accessible prompt");
    let answer = a + b;
    let form = format!("mode=accessible&challenge={token}&answer={answer}&to=%2Fportal");
    let form_hdr = [("content-type", "application/x-www-form-urlencoded")];

    // Immediate submission (< 2 s dwell time) does not earn clearance.
    let (st, hdrs, _) = https_request(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_hdr,
        form.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(hdrs.get("set-cookie").is_none());

    tokio::time::sleep(Duration::from_secs(
        opngw_proxy::challenge::ACCESSIBLE_MIN_WAIT_SECS + 1,
    ))
    .await;

    // Filled honeypot is rejected even after dwell time.
    let hp_form = format!("{form}&website=bot.example");
    let (_, hdrs, _) = https_request(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_hdr,
        hp_form.into_bytes(),
    )
    .await;
    assert!(hdrs.get("set-cookie").is_none());

    // Valid accessible answer grants a clearance cookie.
    let (st, hdrs, _) = https_request(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_hdr,
        form.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let cookie = hdrs
        .get("set-cookie")
        .expect("clearance cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Replaying the same accessible challenge seed is rejected.
    let (_, hdrs, _) = https_request(
        &gw,
        "POST",
        "/.well-known/opngw/challenge",
        &form_hdr,
        form.into_bytes(),
    )
    .await;
    assert!(hdrs.get("set-cookie").is_none());

    // Clearance cookie unlocks the route.
    let (st, _, _) = https_request(
        &gw,
        "GET",
        "/portal",
        &[
            ("accept", "text/html"),
            ("user-agent", "curl/8.7.1"),
            ("cookie", &cookie),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

/// M12: adaptive L7 `DDoS` mitigation absorbs floods at both `opngw-edge` and `opngw-gateway`.
#[tokio::test]
async fn m12_adaptive_ddos_mitigates_at_edge_and_gateway() {
    let dir = temp_dir("m12-ddos");
    let target = upstream("shop").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    assert_eq!(
        call(app, session, "POST", "/api/v1/pki/setup", None)
            .await
            .0,
        StatusCode::CREATED
    );

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "shop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "shop", "targets": [target.to_string()] })),
    )
    .await;
    call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({ "api_id": api_obj["id"], "prefix": "/shop", "pool_id": pool["id"], "access": { "public": true } })),
    )
    .await;
    let (st, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(json!({
            "mode": "monitor",
            "ddos": { "mode": "mitigate", "sensitivity": 2, "trigger_requests": 5, "client_burst_limit": 2, "action": "block" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let gw_dir = dir.join("gw");
    std::fs::create_dir_all(&gw_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), gw_dir.join("sync-ca.pem")).unwrap();
    let gw = joining_node(
        &gw_dir,
        &control,
        &setup_key(&control, "gateway", "eu").await,
        "gw-ddos",
        r#"edge_address = "0.0.0.0:0""#,
    )
    .await;

    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "eu").await,
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "edge not ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Flood through the edge: absorbed at the edge once the surge window hits 5 requests.
    let mut edge_blocked = false;
    for _ in 0..8 {
        let (st, hdrs, body) = https_request(
            &edge,
            "GET",
            "/shop",
            &[("user-agent", "curl/8.7.1")],
            Vec::new(),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            assert!(body.contains("ddos_mitigated"), "{body}");
            assert!(hdrs.contains_key("retry-after"));
            edge_blocked = true;
            break;
        }
    }
    assert!(edge_blocked, "edge did not mitigate L7 surge");
    let edge_metrics = admin_get(edge.admin, "/metrics").await.1;
    assert!(
        edge_metrics.contains(r#"opngw_ddos_mitigations_total{tier="edge",action="block"}"#),
        "{edge_metrics}"
    );

    // Direct surge against the gateway: mitigated at the gateway tier.
    let mut gw_blocked = false;
    for _ in 0..8 {
        let (st, hdrs, _) = https_request(
            &gw,
            "GET",
            "/shop",
            &[("user-agent", "curl/8.7.1")],
            Vec::new(),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            assert!(hdrs.contains_key("retry-after"));
            gw_blocked = true;
            break;
        }
    }
    assert!(gw_blocked, "gateway did not mitigate L7 surge");
    let gw_metrics = admin_get(gw.admin, "/metrics").await.1;
    assert!(
        gw_metrics.contains(r#"opngw_ddos_mitigations_total{tier="gateway",action="block"}"#),
        "{gw_metrics}"
    );
}

/// M12: route waiting room bounds concurrent active users, queues excess visitors in FIFO order
/// with signed `opngw_wr` cookies, and serves auto-refreshing HTML or JSON status.
#[tokio::test]
async fn m12_waiting_room_queues_peaks_and_preserves_active_sessions() {
    let dir = temp_dir("m12-waiting-room");
    let target = upstream("drop").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-wr", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "drop" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "drop", "targets": [target.to_string()] })),
    )
    .await;
    let (st, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/drop",
            "pool_id": pool["id"],
            "access": { "public": true },
            "waiting_room": {
                "enabled": true,
                "max_active_users": 1,
                "new_users_per_minute": 10,
                "session_ttl_seconds": 120,
                "title": "Launch Queue",
                "message": "Please wait in line."
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Visitor 1 takes the single active slot and receives an `opngw_wr` cookie.
    let deadline = Instant::now() + Duration::from_secs(10);
    let active_cookie = loop {
        let (st, hdrs, _) =
            https_request(&gw, "GET", "/drop", &[("accept", "text/html")], Vec::new()).await;
        if st == StatusCode::OK
            && let Some(c) = hdrs.get("set-cookie").and_then(|v| v.to_str().ok())
            && c.starts_with("opngw_wr=")
        {
            break c.split(';').next().unwrap().to_owned();
        }
        assert!(Instant::now() < deadline, "waiting room did not activate");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // Visitor 2 (browser) gets 503 auto-refreshing waiting room HTML at position #1.
    let (st, hdrs, html) =
        https_request(&gw, "GET", "/drop", &[("accept", "text/html")], Vec::new()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(hdrs.contains_key("retry-after"));
    assert!(hdrs.get("set-cookie").is_some());
    assert!(
        html.contains("Launch Queue")
            && html.contains("#1")
            && html.contains(r#"http-equiv="refresh""#),
        "{html}"
    );

    // Visitor 3 (API client) gets 503 JSON at position #2.
    let (st, _, json_body) = https_request(
        &gw,
        "GET",
        "/drop",
        &[("accept", "application/json")],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let parsed: Value = serde_json::from_str(&json_body).unwrap();
    assert_eq!(parsed["error"], "waiting_room");
    assert_eq!(parsed["position"], 2);

    // Visitor 1 presenting its active pass cookie continues reaching the target.
    let (st, _, _) = https_request(
        &gw,
        "GET",
        "/drop",
        &[("cookie", &active_cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let metrics = admin_get(gw.admin, "/metrics").await.1;
    assert!(
        metrics.contains(r#"opngw_waiting_room_active{route="*/drop"} 1"#),
        "{metrics}"
    );
    assert!(
        metrics.contains(r#"opngw_waiting_room_queued{route="*/drop"} 2"#),
        "{metrics}"
    );
}

async fn counting_cache_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        async move {
                            let body = format!("origin-v{n}");
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("cache-control", "public, max-age=120")
                                    .header("cache-tag", "catalog")
                                    .header("etag", format!("\"v{n}\""))
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, hits)
}

/// M13: two-tier tenant-isolated response caching (L1 `opngw-edge` + L2 `opngw-gateway`) and
/// cluster-wide cache purge API over the Sync `Queries` stream.
#[tokio::test]
async fn m13_tiered_cache_serves_l1_l2_and_purges_across_edge_and_gateway() {
    use std::sync::atomic::Ordering;
    let dir = temp_dir("m13-tiered-cache");
    let (target, origin_hits) = counting_cache_upstream().await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    assert_eq!(
        call(app, session, "POST", "/api/v1/pki/setup", None)
            .await
            .0,
        StatusCode::CREATED
    );

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "cdn" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "cdn", "targets": [target.to_string()] })),
    )
    .await;
    let (st, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/catalog",
            "pool_id": pool["id"],
            "access": { "public": true },
            "cache": { "enabled": true, "default_ttl_seconds": 60, "max_ttl_seconds": 300, "tiered": true }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let gw_dir = dir.join("gw");
    std::fs::create_dir_all(&gw_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), gw_dir.join("sync-ca.pem")).unwrap();
    let gw = joining_node(
        &gw_dir,
        &control,
        &setup_key(&control, "gateway", "eu").await,
        "gw-cache",
        r#"edge_address = "0.0.0.0:0""#,
    )
    .await;

    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "eu").await,
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK {
        assert!(Instant::now() < deadline, "edge not ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 1. First request through edge populates L2 (gateway) and L1 (edge) from origin (`origin-v1`).
    let (st, hdrs, body) = https_request(&edge, "GET", "/catalog/items", &[], Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "origin-v1");
    assert_eq!(hdrs.get("x-opngw-cache").unwrap(), "MISS");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 2. Second request through edge is served directly from L1 (`EDGE-HIT`) without touching gateway/origin.
    let (st, hdrs, body) = https_request(&edge, "GET", "/catalog/items", &[], Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "origin-v1");
    assert_eq!(hdrs.get("x-opngw-cache").unwrap(), "EDGE-HIT");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 3. Direct request to gateway is served from L2 (`HIT`) without touching origin.
    let (st, hdrs, body) = https_request(&gw, "GET", "/catalog/items", &[], Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "origin-v1");
    assert_eq!(hdrs.get("x-opngw-cache").unwrap(), "HIT");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 4. Purge by cache tag removes BOTH L1 (edge) and L2 (gateway) entries atomically.
    let deadline = Instant::now() + Duration::from_secs(10);
    let purged = loop {
        let (st, res) = call(
            app,
            session,
            "POST",
            &format!("{base}/cache/purge"),
            Some(json!({ "tags": ["catalog"] })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{res}");
        if res["nodes_reached"].as_u64().unwrap_or(0) >= 2 {
            break res;
        }
        assert!(
            Instant::now() < deadline,
            "both edge and gateway did not connect query streams: {res}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        purged["purged_entries"].as_u64().unwrap_or(0) >= 2,
        "{purged}"
    );

    // 5. After purge, next request through edge fetches fresh `origin-v2`.
    let (st, hdrs, body) = https_request(&edge, "GET", "/catalog/items", &[], Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "origin-v2");
    assert_eq!(hdrs.get("x-opngw-cache").unwrap(), "MISS");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
}

/// M13 usage metering + developer portal self-service API key end-to-end:
/// self-service key minted via `/portal/keys` authenticates against a live gateway route,
/// and unversioned route traffic is metered into `/usage` and `/usage/export`.
#[tokio::test]
async fn m13_usage_metering_and_portal_self_service_key_end_to_end() {
    let dir = temp_dir("m13-metering-portal");
    let target = upstream("orders").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-meter", "role": "gateway" })),
    )
    .await;
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "Orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let (st, _) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/orders",
            "pool_id": pool["id"],
            "access": { "api_key": { "scopes": ["orders:read"] } }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    // Enable developer portal with self-service keys and mint a key through `/portal/keys`.
    let (st, _) = call(
        app,
        session,
        "PUT",
        &format!("{base}/portal"),
        Some(json!({
            "enabled": true,
            "title": "Orders Portal",
            "public_docs": true,
            "self_service_keys": true,
            "allowed_scopes": ["orders:read"],
            "max_keys_per_user": 3,
            "default_key_ttl_days": 30
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, minted) = call(
        app,
        session,
        "POST",
        &format!("{base}/portal/keys"),
        Some(json!({ "name": "portal-sdk", "scopes": ["orders:read"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{minted}");
    let api_key = minted["key"].as_str().unwrap();
    let api_key_id = minted["api_key"]["id"].as_str().unwrap();

    // Wait for the republished key to become active on the live gateway, then send 2 requests.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, body) = send_gw(
            &gw,
            "GET",
            "/orders/42",
            &[("x-api-key", api_key)],
            Vec::new(),
        )
        .await;
        if status == StatusCode::OK {
            assert!(body.starts_with("orders /orders/42"), "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "self-service key not active: {status}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, _, _) = send_gw(
        &gw,
        "GET",
        "/orders/43",
        &[("x-api-key", api_key)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Wait for the gateway's usage reporter to flush unversioned route usage to the control plane.
    let deadline = Instant::now() + Duration::from_secs(10);
    let summary = loop {
        let (st, body) = call(app, session, "GET", &format!("{base}/usage?days=7"), None).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        if body["total_requests"].as_u64().unwrap_or(0) >= 2 {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "unversioned usage not metered: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(summary["by_api"][0]["api_name"], "Orders");
    assert_eq!(summary["by_caller"][0]["id"], api_key_id);
    assert_eq!(summary["by_caller"][0]["name"], "portal-sdk");

    // Verify JSON billing export contains the same metered record.
    let (st, exported) = call(
        app,
        session,
        "GET",
        &format!("{base}/usage/export?days=7&format=json"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{exported}");
    assert!(exported["total_requests"].as_u64().unwrap_or(0) >= 2);
    // Records come in no fixed order (other metered requests may share the export).
    assert!(
        exported["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["caller_name"] == "portal-sdk"),
        "{exported}"
    );
}

/// M13 `proxy-wasm` plugin deployed through the control plane executes on live gateway traffic
/// (mutating request/response headers) alongside HTTP/3 `Alt-Svc` advertisement.
#[tokio::test]
async fn m13_wasm_plugin_and_http3_alt_svc_live_gateway() {
    use base64::Engine as _;

    let dir = temp_dir("m13-wasm-h3");
    // Echo upstream returns the value of `x-wasm-tag` received from the gateway.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let echo = axum::Router::new().fallback(|headers: hyper::HeaderMap| async move {
        headers
            .get("x-wasm-tag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("missing")
            .to_owned()
    });
    tokio::spawn(axum::serve(listener, echo).into_future());

    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-wasm", "role": "gateway" })),
    )
    .await;
    let gw = gateway_with(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        "http3 = true",
    )
    .await;

    // Minimal valid proxy-wasm binary that sets `x-wasm-tag: from-wasm` on request headers and
    // `x-wasm-resp: ok` on response headers.
    let wasm_bytes = wat::parse_str(
        r#"
        (module
          (import "env" "proxy_replace_header_map_value" (func $set (param i32 i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "x-wasm-tag")
          (data (i32.const 16) "from-wasm")
          (data (i32.const 32) "x-wasm-resp")
          (data (i32.const 48) "ok")
          (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
            (drop (call $set (i32.const 0) (i32.const 0) (i32.const 10) (i32.const 16) (i32.const 9)))
            (i32.const 0))
          (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
            (drop (call $set (i32.const 2) (i32.const 32) (i32.const 11) (i32.const 48) (i32.const 2)))
            (i32.const 0))
        )
        "#,
    )
    .unwrap();
    let wasm_b64 = base64::engine::general_purpose::STANDARD.encode(&wasm_bytes);

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "wasm-demo" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "wasm-demo", "targets": [target.to_string()] })),
    )
    .await;
    let (st, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/wasm",
            "pool_id": pool["id"],
            "access": { "public": true },
            "wasm_plugins": [{
                "name": "tagger",
                "wasm_base64": wasm_b64,
                "max_fuel": 100_000
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    let (headers, body) = loop {
        let (st, hdrs, body) = send_gw(&gw, "GET", "/wasm/test", &[], Vec::new()).await;
        if st == StatusCode::OK {
            break (hdrs, body);
        }
        assert!(
            Instant::now() < deadline,
            "wasm route not ready: {st} {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(body, "from-wasm");
    assert_eq!(headers.get("x-wasm-resp").unwrap(), "ok");
    let alt_svc = headers
        .get("alt-svc")
        .expect("Alt-Svc advertised when http3 = true")
        .to_str()
        .unwrap();
    assert!(alt_svc.starts_with("h3=\":"), "{alt_svc}");
}

/// M14: Identity-aware Zero Trust IAP (browser 302 redirect, policy enforcement on MFA/email/group,
/// signed `opngw_zt` cookie exchange & stripping, `X-Opngw-Identity` with `auth_method = zero_trust`,
/// and logout) + live authoritative DNS over UDP with `DNSSEC` (`ECDSAP256SHA256`) and health-based
/// `A` record filtering.
#[tokio::test]
async fn m14_zero_trust_iap_and_authoritative_dnssec_live_gateway() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::signature::KeyPair;

    let dir = temp_dir("m14-zt-dns");

    // 1. Upstream internal app echoes the received `x-opngw-identity` and `cookie` headers.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let app_echo = axum::Router::new().fallback(|headers: hyper::HeaderMap| async move {
        let id = headers
            .get("x-opngw-identity")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let cookie = headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        axum::Json(json!({ "identity": id, "cookie": cookie }))
    });
    tokio::spawn(axum::serve(listener, app_echo).into_future());

    // 2. Local HTTPS JWKS server with an Ed25519 signing key for the directory.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let idp_key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let jwks_body = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "zt-kid-1",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(idp_key.public_key().as_ref())
        }]
    })
    .to_string();

    let idp_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("idp-ca.pem"), idp_cert.cert.pem()).unwrap();
    let idp_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![idp_cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(idp_cert.signing_key.serialize_der().into()),
        )
        .unwrap(),
    );
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(idp_tls);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = idp_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let body = jwks_body.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |_req| {
                    let body = body.clone();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let sign_idp_jwt = |claims: &Value| -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"zt-kid-1","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(idp_key.sign(input.as_bytes()).as_ref());
        format!("{input}.{sig}")
    };

    // 3. Start control plane + gateway with `idp_ca` and `[dns] address = "127.0.0.1:0"`.
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-m14", "role": "gateway" })),
    )
    .await;
    let prelude = format!("idp_ca = \"{}/idp-ca.pem\"", dir.display());
    let extra = "\n[dns]\naddress = \"127.0.0.1:0\"\n";
    let gw = gateway_config(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
        &prelude,
        extra,
    )
    .await;
    let dns_addr = gw.dns.expect("DNS server bound");

    // 4. Configure directory, pool, API, Zero Trust route, and deploy.
    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (st, dir_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/directories"),
        Some(json!({
            "name": "corp",
            "issuer": "https://idp.acme.test",
            "jwks_uri": format!("https://localhost:{}/jwks", idp_addr.port()),
            "audiences": ["internal-grafana"],
            "algorithms": ["EdDSA"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dir_obj}");
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "grafana" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "grafana-pool", "targets": [target.to_string()] })),
    )
    .await;
    let (st, created) = call(
        app,
        session,
        "POST",
        &format!("{base}/routes"),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/internal",
            "pool_id": pool["id"],
            "access": {
                "zero_trust": {
                    "directory": dir_obj["id"],
                    "email_domains": ["acme.test"],
                    "groups": ["sre"],
                    "require_mfa": true,
                    "session_ttl_seconds": 3600,
                    "login_url": "https://idp.acme.test/login"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let (st, dep) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(st, StatusCode::CREATED, "{dep}");

    // 5. Wait for Zero Trust route activation: API client gets 401, browser HTML gets 302.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, _, _) = send_gw(&gw, "GET", "/internal/dash", &[], Vec::new()).await;
        if st == StatusCode::UNAUTHORIZED {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "zero_trust route not active: {st}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st, hdrs, _) = send_gw(
        &gw,
        "GET",
        "/internal/dash?view=1",
        &[("accept", "text/html")],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        hdrs.get("location").unwrap().to_str().unwrap(),
        "https://idp.acme.test/login?redirect_uri=%2Finternal%2Fdash%3Fview%3D1"
    );

    // 6. Token without MFA is denied with 403 (`mfa_required`).
    let now = clock::now().unix_timestamp();
    let no_mfa_jwt = sign_idp_jwt(&json!({
        "iss": "https://idp.acme.test",
        "aud": "internal-grafana",
        "sub": "alice",
        "email": "alice@acme.test",
        "groups": ["sre"],
        "exp": now + 300
    }));
    let (st, _, body) = send_gw(
        &gw,
        "POST",
        "/.well-known/opngw/zt/session",
        &[("authorization", &format!("Bearer {no_mfa_jwt}"))],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("mfa_required"), "{body}");

    // 7. Token with MFA + domain + group exchanges for signed `opngw_zt` cookie.
    let good_jwt = sign_idp_jwt(&json!({
        "iss": "https://idp.acme.test",
        "aud": "internal-grafana",
        "sub": "alice",
        "email": "alice@acme.test",
        "groups": ["sre"],
        "amr": ["pwd", "webauthn"],
        "exp": now + 300
    }));
    let (st, hdrs, body) = send_gw(
        &gw,
        "POST",
        "/.well-known/opngw/zt/session",
        &[("authorization", &format!("Bearer {good_jwt}"))],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let set_cookie = hdrs
        .get("set-cookie")
        .expect("opngw_zt cookie issued")
        .to_str()
        .unwrap();
    let zt_pair = set_cookie.split(';').next().unwrap();
    assert!(zt_pair.starts_with("opngw_zt="), "{set_cookie}");

    // 8. Access internal app using the `opngw_zt` cookie: upstream gets signed `X-Opngw-Identity`
    // (`auth_method = zero_trust`) and does NOT see `opngw_zt` in `Cookie`.
    let cookie_hdr = format!("{zt_pair}; app_pref=dark");
    let (st, _, body) = send_gw(
        &gw,
        "GET",
        "/internal/dash",
        &[("cookie", &cookie_hdr)],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let echoed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(echoed["cookie"], "app_pref=dark");
    let id_jwt = echoed["identity"].as_str().unwrap();
    let decoded = opngw_identity::jwt::decode(id_jwt).unwrap();
    assert_eq!(decoded.claims()["auth_method"], "zero_trust");
    assert_eq!(decoded.claims()["sub"], "alice");

    // 9. Logout clears `opngw_zt` and redirects.
    let (st, hdrs, _) = send_gw(
        &gw,
        "GET",
        "/.well-known/opngw/zt/logout?to=/bye",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get("location").unwrap(), "/bye");
    assert!(
        hdrs.get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // 10. Authoritative DNS with DNSSEC and health-based A record filtering via live UDP.
    let (st, zone) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns/zones"),
        Some(json!({ "name": "corp.internal", "ttl": 300, "dnssec": true })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{zone}");
    let zone_id = zone["id"].as_str().unwrap();
    let zone_pub_key = zone["dnssec"]["public_key"].as_str().unwrap().to_owned();
    let (st, rec) = call(
        app,
        session,
        "POST",
        &format!("{base}/dns/zones/{zone_id}/records"),
        Some(json!({
            "name": "grafana",
            "rtype": "A",
            "ttl": 60,
            "values": ["127.0.0.1", "198.51.100.99"],
            "health_pool": "grafana-pool"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rec}");

    // Poll live UDP DNS listener until snapshot arrives with the new zone & signed A answer.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = opngw_proxy::dns::build_query_packet(0x4242, "grafana.corp.internal", 1, true);
    let dns_deadline = Instant::now() + Duration::from_secs(10);
    let parsed = loop {
        sock.send_to(&query, dns_addr).await.unwrap();
        let mut buf = [0_u8; 2048];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), sock.recv_from(&mut buf)).await
            && let Some(resp) = opngw_proxy::dns::parse_response_packet(&buf[..n])
            && resp.rcode == 0
            && !resp.answers.is_empty()
        {
            break resp;
        }
        assert!(
            Instant::now() < dns_deadline,
            "DNS zone not synced to gateway"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(parsed.aa);
    let a_rrs: Vec<_> = parsed
        .answers
        .iter()
        .filter(|r| r.rtype == 1)
        .cloned()
        .collect();
    let rrsigs: Vec<_> = parsed
        .answers
        .iter()
        .filter(|r| r.rtype == 46)
        .cloned()
        .collect();
    // Only healthy target IP 127.0.0.1 is returned (198.51.100.99 is filtered out by health_pool)!
    assert_eq!(a_rrs.len(), 1);
    assert_eq!(a_rrs[0].rdata, vec![127, 0, 0, 1]);
    assert_eq!(rrsigs.len(), 1);
    assert!(opngw_proxy::dns::verify_rrsig_p256(
        &a_rrs,
        &rrsigs[0],
        &zone_pub_key
    ));
}

/// M10 chaos test: a multi-region cluster survives a single gateway failure within a region,
/// a full region outage (failover across regions), and a complete control plane outage while
/// continuing to serve traffic end to end.
#[tokio::test]
async fn chaos_survives_node_region_and_control_plane_failures() {
    let dir = temp_dir("chaos");
    let target = upstream("chaos-ok").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, _) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED);

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({ "name": "orders", "targets": [target.to_string()] })),
    )
    .await;
    let route = json!({
        "api_id": api_obj["id"],
        "prefix": "/orders",
        "pool_id": pool["id"],
        "access": { "public": true }
    });
    call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    call(app, session, "POST", &format!("{base}/deployments"), None).await;

    let start_gw = |sub: &'static str, key: String, name: &'static str| {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::copy(dir.join("sync-ca.pem"), sub.join("sync-ca.pem")).unwrap();
        let control = &control;
        async move { joining_node(&sub, control, &key, name, r#"edge_address = "0.0.0.0:0""#).await }
    };

    let eu1 = start_gw("eu1", setup_key(&control, "gateway", "eu").await, "gw-eu-1").await;
    let eu2 = start_gw("eu2", setup_key(&control, "gateway", "eu").await, "gw-eu-2").await;
    let us1 = start_gw("us1", setup_key(&control, "gateway", "us").await, "gw-us-1").await;

    let edge_dir = dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::copy(dir.join("sync-ca.pem"), edge_dir.join("sync-ca.pem")).unwrap();
    let edge = edge_node(
        &edge_dir,
        &control,
        &setup_key(&control, "edge", "eu").await,
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(20);
    while admin_get(edge.admin, "/readyz").await.0 != StatusCode::OK
        || edge.routing.gateways().members().len() < 3
    {
        assert!(Instant::now() < deadline, "cluster did not converge");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 1. Baseline: edge serves from region eu; us stays idle.
    for i in 0..6 {
        let body = eventually_ok(&edge, &format!("/orders/base-{i}")).await;
        assert!(body.starts_with("chaos-ok /orders/base-"), "{body}");
    }
    assert!(served(&eu1).await || served(&eu2).await);
    assert!(
        !served(&us1).await,
        "us gateway must stay idle while eu is healthy"
    );

    // 2. Node failure inside region eu: kill gw-eu-1, traffic shifts to gw-eu-2, us stays idle.
    drop(eu1);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = get(&edge, "/orders/node-fail").await;
        if status == StatusCode::OK && body == "chaos-ok /orders/node-fail" && served(&eu2).await {
            break;
        }
        assert!(Instant::now() < deadline, "did not fail over to gw-eu-2");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        !served(&us1).await,
        "us gateway should stay idle while eu still has a healthy gateway"
    );

    // 3. Full region failure: kill gw-eu-2 so all of eu is down; edge fails over to region us.
    drop(eu2);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = get(&edge, "/orders/region-fail").await;
        if status == StatusCode::OK && body == "chaos-ok /orders/region-fail" && served(&us1).await
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not fail over across regions to gw-us-1"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // 4. Control plane outage: stop control plane completely; edge + surviving gateway keep serving.
    control.stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..4 {
        let (status, body) = get(&edge, &format!("/orders/cp-down-{i}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("chaos-ok /orders/cp-down-{i}"));
    }
}

/// M10 load test: concurrent HTTPS traffic across multiple workers balances across healthy
/// targets, absorbs a mid-burst upstream failure via retries, and drains cleanly without
/// leaking active connections.
#[tokio::test]
async fn load_handles_concurrent_burst_and_upstream_failover() {
    let dir = temp_dir("load");
    let up_a = upstream("target-a").await;
    let up_b = upstream("target-b").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());

    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-load", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let gw = Arc::new(
        gateway(
            &dir,
            &control,
            node["signing_key"].as_str().unwrap(),
            node["token"].as_str().unwrap(),
        )
        .await,
    );

    let base = format!("/api/v1/tenants/{}", control.tenant);
    let (_, api_obj) = call(
        app,
        session,
        "POST",
        &format!("{base}/apis"),
        Some(json!({ "name": "load" })),
    )
    .await;
    let (_, pool) = call(
        app,
        session,
        "POST",
        &format!("{base}/pools"),
        Some(json!({
            "name": "load",
            "targets": [up_a.to_string(), up_b.to_string()]
        })),
    )
    .await;
    let route = json!({
        "api_id": api_obj["id"],
        "prefix": "/load",
        "pool_id": pool["id"],
        "access": { "public": true },
        "retries": { "attempts": 2, "on": [502, 503, 504] }
    });
    let (status, body) = call(app, session, "POST", &format!("{base}/routes"), Some(route)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(app, session, "POST", &format!("{base}/deployments"), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        eventually_ok(&gw, "/load/warm")
            .await
            .starts_with("target-")
    );

    // Drive 120 concurrent HTTPS requests across 12 workers.
    let mut tasks = Vec::new();
    for worker in 0..12usize {
        let gw = Arc::clone(&gw);
        tasks.push(tokio::spawn(async move {
            let mut seen_a = 0usize;
            let mut seen_b = 0usize;
            for i in 0..10usize {
                let (status, body) = get(&gw, &format!("/load/{worker}-{i}")).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "request {worker}-{i} failed: {body}"
                );
                if body.starts_with("target-a ") {
                    seen_a += 1;
                } else if body.starts_with("target-b ") {
                    seen_b += 1;
                } else {
                    panic!("unexpected upstream body: {body}");
                }
            }
            (seen_a, seen_b)
        }));
    }

    let (mut total_a, mut total_b) = (0usize, 0usize);
    for task in tasks {
        let (a, b) = task.await.unwrap();
        total_a += a;
        total_b += b;
    }
    assert_eq!(total_a + total_b, 120);
    assert!(
        total_a > 0 && total_b > 0,
        "expected load across both targets: a={total_a}, b={total_b}"
    );

    // Verify active connection gauge returns to 0 after burst drains.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let metrics = admin_get(gw.admin, "/metrics").await.1;
        if metrics.contains("opngw_connections 0") {
            break;
        }
        assert!(Instant::now() < deadline, "leaked connections: {metrics}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// ADR-0085: an environment with scale to zero stops its routed component after its idle period;
/// the gateway holds the next request, wakes it through the control plane and serves it once the
/// runner reports the container ready.
#[tokio::test]
async fn idle_environments_sleep_and_wake_on_the_next_request() {
    let dir = temp_dir("scale-to-zero");
    let target = upstream("awake").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-s2z", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let mut runner = FakeRunner::join(&dir, &control).await;

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    image: ghcr.io/acme/web@sha256:{}\n    port: 8080\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\nenvironments:\n  production:\n    scale_to_zero: {{ idle: 1m }}\n",
        "c".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    runner
        .report_at(&services, "running", &target.to_string())
        .await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let shop = [("host", "shop.example.com")];
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (status, body) = get_with(&gw, "/", &shop).await;
        if status == StatusCode::OK {
            assert_eq!(body, "awake /");
            break;
        }
        assert!(Instant::now() < deadline, "not routed: {status} {body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The idle period ends (moved back in time instead of waiting a minute): the pool empties,
    // then the runner loses the workload.
    let runners = &control.state.runners;
    let scaled = runners.scaled_environments().await.unwrap();
    assert_eq!(scaled.len(), 1);
    assert_eq!(scaled[0].config.participants, ["web"]);
    assert_eq!(scaled[0].config.idle_seconds, 60);
    let past = clock::now() - time::Duration::minutes(5);
    assert!(
        runners
            .transition_scale(
                application,
                "production",
                opngw_control::store::ScaleState::Running,
                opngw_control::store::ScaleState::Stopping,
                past,
            )
            .await
            .unwrap()
    );
    let asleep = runner.next().await;
    assert!(asleep.is_empty(), "{asleep:?}");
    runner.report(&[], "running").await;
    let scaled = runners.scaled_environments().await.unwrap();
    assert_eq!(scaled[0].state, opngw_control::store::ScaleState::Idle);
    // The gateway keeps the route with an empty pool it may hold requests for.
    let pool = opngw_control::hosting::pool_name(application, "production", "web");
    let deadline = Instant::now() + Duration::from_secs(10);
    while gw
        .routing
        .pool(&pool)
        .is_none_or(|p| !p.wake() || !p.targets().is_empty())
    {
        assert!(Instant::now() < deadline, "pool not emptied");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A request now waits while the environment starts.
    let wake = async {
        let woken = runner.next().await;
        assert_eq!(woken.len(), 1, "the participant is assigned again");
        runner
            .report_at(&woken, "running", &target.to_string())
            .await;
        Instant::now()
    };
    let ((status, body), reported) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(get_with(&gw, "/held", &shop), wake)
    })
    .await
    .expect("held request answered");
    assert_eq!((status, body.as_str()), (StatusCode::OK, "awake /held"));
    assert!(reported.elapsed() < Duration::from_secs(10));
    let metrics = admin_get(gw.admin, "/metrics").await.1;
    assert!(
        metrics.contains(&format!(
            "opngw_cold_start_requests_total{{pool=\"{pool}\",outcome=\"ready\"}} 1"
        )),
        "{metrics}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let scaled = runners.scaled_environments().await.unwrap();
        if scaled[0].state == opngw_control::store::ScaleState::Running {
            assert_eq!(scaled[0].cold_starts, 1);
            assert!(scaled[0].last_cold_start_ms.is_some());
            break;
        }
        assert!(Instant::now() < deadline, "{:?}", scaled[0].state);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (status, listed) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/scale?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed[0]["environment"], "production");
    assert_eq!(listed[0]["state"], "running");
    assert_eq!(listed[0]["components"], json!(["web"]));
    assert_eq!(listed[0]["cold_starts"], 1);
}

/// ADR-0086, warm isolate hosts: a sleeping environment's isolate stays assigned (asleep) and
/// reported ready by its warm host; the gateway's pool is empty until a request wakes the
/// environment, which then routes to the loaded isolate without waiting for the runner.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sleeping_isolates_stay_loaded_and_wake_without_the_runner() {
    let dir = temp_dir("warm-isolates");
    let target = upstream("isolate").await;
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-warm", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.5").await;

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: edge\ncomponents:\n  edge:\n    kind: isolate\n    image: ghcr.io/acme/edge@sha256:{}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n    routes:\n      - {{ host: edge.example.com, access: {{ public: true }} }}\nenvironments:\n  production:\n    scale_to_zero: {{ idle: 1m }}\n",
        "e".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    assert!(services[0].isolate.is_some() && !services[0].asleep);
    runner
        .report_at(&services, "healthy", &target.to_string())
        .await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let edge = [("host", "edge.example.com")];
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (status, body) = get_with(&gw, "/", &edge).await;
        if status == StatusCode::OK {
            assert_eq!(body, "isolate /");
            break;
        }
        assert!(Instant::now() < deadline, "not routed: {status} {body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Asleep: the isolate stays in the assignment, marked asleep, with the same fingerprint, and
    // the runner keeps reporting it ready; the gateway's pool is empty all the same.
    let runners = &control.state.runners;
    let past = clock::now() - time::Duration::minutes(5);
    assert!(
        runners
            .transition_scale(
                application,
                "production",
                opngw_control::store::ScaleState::Running,
                opngw_control::store::ScaleState::Stopping,
                past,
            )
            .await
            .unwrap()
    );
    let asleep = runner.next().await;
    assert_eq!(asleep.len(), 1, "{asleep:?}");
    assert!(asleep[0].asleep);
    assert_eq!(asleep[0].fingerprint(), services[0].fingerprint());
    runner
        .report_at(&asleep, "healthy", &target.to_string())
        .await;
    let scaled = runners.scaled_environments().await.unwrap();
    assert_eq!(scaled[0].state, opngw_control::store::ScaleState::Idle);
    let pool = opngw_control::hosting::pool_name(application, "production", "edge");
    let deadline = Instant::now() + Duration::from_secs(10);
    while gw
        .routing
        .pool(&pool)
        .is_none_or(|p| !p.wake() || !p.targets().is_empty())
    {
        assert!(Instant::now() < deadline, "pool not emptied");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A request wakes it and is answered before the runner says anything new: the hosting loop
    // runs at once instead of after its tick (2 s).
    let started = Instant::now();
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(10), get_with(&gw, "/held", &edge))
            .await
            .expect("held request answered");
    assert_eq!((status, body.as_str()), (StatusCode::OK, "isolate /held"));
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(1500), "waited {waited:?}");
    let woken = runner.next().await;
    assert_eq!(woken.len(), 1);
    assert!(!woken[0].asleep);
    assert_eq!(woken[0].fingerprint(), services[0].fingerprint());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let scaled = runners.scaled_environments().await.unwrap();
        if scaled[0].state == opngw_control::store::ScaleState::Running {
            assert_eq!(scaled[0].cold_starts, 1);
            break;
        }
        assert!(Instant::now() < deadline, "{:?}", scaled[0].state);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// ADR-0158: the gateway counts requests per application component and minute (status classes,
/// latency buckets) and reports them with its usage; the control plane adds them up and the
/// application's metrics show them per component, as a series and with percentiles.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn applications_report_request_metrics_per_component() {
    let dir = temp_dir("app-requests");
    let target = upstream("api").await;
    // A port nobody listens on: the web component's requests fail (502 or 503).
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-metrics", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let mut runner = FakeRunner::join(&dir, &control).await;

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api@sha256:{}\n    port: 8080\n    routes:\n      - {{ host: api.example.com, access: {{ public: true }}, max_body: 1Ki }}\n  web:\n    kind: application\n    image: ghcr.io/acme/web@sha256:{}\n    port: 3000\n    routes:\n      - {{ host: web.example.com, access: {{ public: true }} }}\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 2, "{services:?}");
    let containers = services
        .iter()
        .map(|w| opngw_proto::runner::Container {
            workload: w.id.clone(),
            replica: 0,
            state: "healthy".into(),
            fingerprint: w.fingerprint(),
            address: [target, closed][usize::from(w.component != "api")].to_string(),
            exit_code: None,
            message: String::new(),
            restarted_at: None,
            restart_reason: String::new(),
            restarts: 0,
            isolate_host: String::new(),
            restart_exit_code: None,
            heap_used_peak_bytes: 0,
            heap_limit_bytes: 0,
        })
        .collect();
    runner
        .client
        .report(bearer(
            opngw_proto::runner::RunnerReport {
                containers,
                ..opngw_proto::runner::RunnerReport::default()
            },
            &runner.token,
        ))
        .await
        .unwrap();
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    // Requests before a route exists never reach a component and are not counted.
    let (mut ok, mut failed) = (0_u64, 0_u64);
    let deadline = Instant::now() + Duration::from_secs(15);
    while ok == 0 || failed == 0 {
        assert!(
            Instant::now() < deadline,
            "not routed: ok {ok}, failed {failed}"
        );
        if ok == 0 {
            let (status, body) = get_with(&gw, "/", &[("host", "api.example.com")]).await;
            if status == StatusCode::OK {
                assert_eq!(body, "api /");
                ok += 1;
            }
        }
        // 502 (refused), or 503 once the gateway stops trying the target.
        if failed == 0
            && get_with(&gw, "/", &[("host", "web.example.com")])
                .await
                .0
                .is_server_error()
        {
            failed += 1;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for _ in 0..2 {
        assert_eq!(
            get_with(&gw, "/x", &[("host", "api.example.com")]).await.0,
            StatusCode::OK
        );
        ok += 1;
    }
    assert!(
        get_with(&gw, "/", &[("host", "web.example.com")])
            .await
            .0
            .is_server_error()
    );
    failed += 1;
    let (status, _, _) = send_gw(
        &gw,
        "POST",
        "/upload",
        &[
            ("host", "api.example.com"),
            ("content-type", "application/octet-stream"),
        ],
        vec![0; 2048],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // The gateway reports every 2 s; the control plane adds the counts up.
    let metrics = format!("{base}/{id}/metrics?api-version=1&environment=production");
    let deadline = Instant::now() + Duration::from_secs(20);
    let view = loop {
        let (status, view) = call(app, session, "GET", &metrics, None).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        if view["requests"]["total"]["requests"] == ok + failed + 1 {
            break view;
        }
        assert!(
            Instant::now() < deadline,
            "not counted: {}",
            view["requests"]
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let requests = &view["requests"];
    assert_eq!(requests["resolution"], 60);
    assert_eq!(requests["total"]["status_2xx"], ok);
    assert_eq!(requests["total"]["status_4xx"], 1);
    assert_eq!(requests["total"]["status_5xx"], failed);
    assert!(requests["total"]["p50_ms"].as_f64().is_some(), "{requests}");
    assert!(requests["total"]["p99_ms"].as_f64() >= requests["total"]["p50_ms"].as_f64());
    let component = |name: &str| {
        requests["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["component"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(component("api")["requests"], ok + 1);
    assert_eq!(component("api")["status_4xx"], 1);
    assert_eq!(component("web")["requests"], failed);
    assert_eq!(component("web")["status_5xx"], failed);
    let points = requests["points"].as_array().unwrap();
    assert!(points.len() >= 60, "{}", points.len());
    let summed: u64 = points.iter().map(|p| p["requests"].as_u64().unwrap()).sum();
    assert_eq!(summed, ok + failed + 1);

    // One component, a range in steps of 5 minutes; wrong steps and components are refused.
    let (status, only) = call(
        app,
        session,
        "GET",
        &format!("{metrics}&component=web&step=5m"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{only}");
    assert_eq!(only["requests"]["step"], 300);
    assert_eq!(only["requests"]["total"]["requests"], failed);
    assert_eq!(only["requests"]["components"].as_array().unwrap().len(), 1);
    let (status, _) = call(app, session, "GET", &format!("{metrics}&step=fast"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{metrics}&from=2026-01-01T00:00:00Z&to=2026-03-01T00:00:00Z"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{metrics}&component=nope"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// ADR-0087: a workflow component runs only while the engine has work for it. The control plane
/// leaves it out of the runner's assignment after the rollout, assigns it again for an instance,
/// calls it through the runner's `Invocations` stream (step outputs replayed, a step retried, an
/// event awaited) and lets it go once its demand has passed.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn workflows_run_on_demand_through_the_runner() {
    use opngw_proto::runner::{InvocationAnswer, InvocationsRequest};

    let dir = temp_dir("workflows");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;
    let mut calls = runner
        .client
        .invocations(bearer(InvocationsRequest {}, &runner.token))
        .await
        .unwrap()
        .into_inner();

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  checkout:\n    kind: workflow\n    image: ghcr.io/acme/checkout@sha256:{}\n    port: 8080\n    workflow: {{ api: true, retries: 1 }}\n    triggers:\n      cron: ['0 0 29 2 *']\n",
        "d".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    // The rollout runs the workflow once (it proves the version starts).
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    assert!(services[0].publish, "the runner calls it on its port");
    assert!(services[0].secrets.contains_key("OPNGW_INVOCATION_TOKEN"));
    runner.report(&services, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    // Then it runs only on demand.
    let idle = runner.next().await;
    assert!(idle.is_empty(), "{idle:?}");
    runner.report(&[], "running").await;

    let workflows = format!("{base}/{id}/environments/production/workflows/checkout/instances");
    let (status, instance) = call(
        app,
        session,
        "POST",
        &format!("{workflows}?api-version=1"),
        Some(json!({ "params": { "order": 7 } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{instance}");
    let instance_id = instance["id"].as_str().unwrap().to_owned();
    // The engine asks for the workflow: the runner gets it again.
    let woken = runner.next().await;
    assert_eq!(woken.len(), 1);
    runner.report(&woken, "running").await;

    let mut next_call = async || {
        let invocation = tokio::time::timeout(Duration::from_secs(20), calls.message())
            .await
            .expect("a call in time")
            .unwrap()
            .unwrap();
        assert_eq!(invocation.path, "/.opngw/v1/workflow");
        assert_eq!(invocation.workload, woken[0].id);
        assert_eq!(invocation.token.len(), 64);
        let body: Value = serde_json::from_slice(&invocation.body).unwrap();
        (invocation.id, body)
    };
    let mut answer = async |id: String, reply: Value| {
        runner
            .client
            .invocation_result(bearer(
                InvocationAnswer {
                    id,
                    status: 200,
                    body: reply.to_string().into_bytes(),
                    error: String::new(),
                    duration_ms: 1.0,
                },
                &runner.token,
            ))
            .await
            .unwrap();
    };
    // 1: nothing recorded yet; one step done, the next one throws.
    let (call_id, body) = next_call().await;
    assert_eq!(body["instance"]["params"]["order"], 7);
    assert_eq!(body["steps"], json!({}));
    answer(
        call_id,
        json!({
            "steps": [{ "name": "reserve", "output": { "id": 1 } }],
            "next": { "kind": "retry", "name": "pay", "error": "card declined",
                      "retries": { "limit": 2, "delay_ms": 10, "backoff": "constant" } }
        }),
    )
    .await;
    // 2: the finished step is replayed, the failed one runs again; then it waits for an event.
    let (call_id, body) = next_call().await;
    assert_eq!(body["steps"]["reserve"]["output"]["id"], 1);
    assert_eq!(body["steps"]["pay"], json!({ "attempts": 1 }));
    answer(
        call_id,
        json!({
            "steps": [{ "name": "pay", "output": "paid" }],
            "next": { "kind": "wait", "name": "approval", "event": "approved", "timeout_ms": 60000 }
        }),
    )
    .await;
    let instance_url = format!("{workflows}/{instance_id}?api-version=1");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, read) = call(app, session, "GET", &instance_url, None).await;
        if read["status"] == "waiting" {
            assert_eq!(read["waiting_for"], "approved");
            break;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, _) = call(
        app,
        session,
        "POST",
        &format!("{workflows}/{instance_id}/events?api-version=1"),
        Some(json!({ "type": "approved", "payload": { "by": "ann" } })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // 3: the event is the waiting step's output; the workflow completes.
    let (call_id, body) = next_call().await;
    assert_eq!(body["steps"]["approval"]["output"]["by"], "ann");
    assert_eq!(body["steps"]["pay"]["output"], "paid");
    answer(
        call_id,
        json!({ "next": { "kind": "complete", "output": { "done": true } } }),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let read = loop {
        let (_, read) = call(app, session, "GET", &instance_url, None).await;
        if read["status"] == "complete" {
            break read;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(read["output"], json!({ "done": true }));
    let steps: Vec<(&str, &str, u64)> = read["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap(),
                s["status"].as_str().unwrap(),
                s["attempts"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("reserve", "complete", 1),
            ("pay", "complete", 2),
            ("approval", "complete", 1)
        ]
    );
    let (_, page) = call(
        app,
        session,
        "GET",
        &format!("{workflows}?status=complete&api-version=1"),
        None,
    )
    .await;
    assert_eq!(page["total"], 1);

    // Its history, a page at a time (ADR-0087 addendum).
    let history = format!("{workflows}/{instance_id}/history");
    let (_, first_page) = call(
        app,
        session,
        "GET",
        &format!("{history}?limit=5&api-version=1"),
        None,
    )
    .await;
    let cursor = first_page["cursor"].as_str().unwrap().to_owned();
    let (_, rest) = call(
        app,
        session,
        "GET",
        &format!("{history}?cursor={cursor}&api-version=1"),
        None,
    )
    .await;
    assert_eq!(rest["cursor"], Value::Null);
    let entries: Vec<Value> = first_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .chain(rest["events"].as_array().unwrap())
        .cloned()
        .collect();
    let kinds: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{}{}",
                e["type"].as_str().unwrap(),
                e["step"]
                    .as_str()
                    .map_or_else(String::new, |s| format!(":{s}"))
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "created",
            "call",
            "step:reserve",
            "step:pay",
            "retrying:pay",
            "call",
            "step:pay",
            "step:approval",
            "waiting:approval",
            "event",
            "step:approval",
            "call",
            "complete"
        ],
        "{entries:?}"
    );
    assert_eq!(entries[1]["detail"]["http_status"], 200);
    assert_eq!(
        entries[3]["detail"],
        json!({ "status": "failed", "attempts": 1 })
    );
    // The step asked for 10 ms; a retry waits at least a second (ADR-0087 addendum).
    assert_eq!(entries[4]["detail"]["attempts"], 1);
    assert_eq!(entries[4]["detail"]["limit"], 2);
    assert_eq!(entries[4]["detail"]["delay_ms"], 1000);
    assert_eq!(entries[9]["detail"]["type"], "approved");
    // Only an errored instance is retried.
    let (status, refused) = call(
        app,
        session,
        "POST",
        &format!("{workflows}/{instance_id}/retry?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "not_errored");

    // A step that fails for good and the workflow fails: a retry keeps the finished step and runs
    // the failed one again with fresh attempts.
    let (_, second) = call(
        app,
        session,
        "POST",
        &format!("{workflows}?api-version=1"),
        Some(json!({ "params": { "order": 8 } })),
    )
    .await;
    let second_id = second["id"].as_str().unwrap().to_owned();
    let (call_id, _) = next_call().await;
    answer(
        call_id,
        json!({
            "steps": [{ "name": "reserve", "output": { "id": 2 } }],
            "next": { "kind": "retry", "name": "pay", "error": "card declined",
                      "retries": { "limit": 0 } }
        }),
    )
    .await;
    let (call_id, body) = next_call().await;
    assert_eq!(body["steps"]["pay"]["error"], "card declined");
    answer(
        call_id,
        json!({ "next": { "kind": "fail", "error": "card declined" } }),
    )
    .await;
    let second_url = format!("{workflows}/{second_id}?api-version=1");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, read) = call(app, session, "GET", &second_url, None).await;
        if read["status"] == "errored" {
            break;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, retried) = call(
        app,
        session,
        "POST",
        &format!("{workflows}/{second_id}/retry?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    assert_eq!(retried["error"], Value::Null);
    let (call_id, body) = next_call().await;
    assert_eq!(body["instance"]["params"]["order"], 8);
    assert_eq!(
        body["steps"],
        json!({ "reserve": { "output": { "id": 2 } } })
    );
    answer(call_id, json!({ "next": { "kind": "complete" } })).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, read) = call(app, session, "GET", &second_url, None).await;
        if read["status"] == "complete" {
            break;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, second_history) = call(
        app,
        session,
        "GET",
        &format!("{workflows}/{second_id}/history?api-version=1"),
        None,
    )
    .await;
    let retried_entry = second_history["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["type"] == "retried")
        .cloned()
        .unwrap();
    assert_eq!(retried_entry["detail"]["dropped_steps"], 1);

    // A component that answers retry again for a step whose retries are used up (instead of
    // throwing the recorded error) ends the instance: never an endless loop of calls.
    let (_, third) = call(
        app,
        session,
        "POST",
        &format!("{workflows}?api-version=1"),
        Some(json!({ "params": { "order": 9 } })),
    )
    .await;
    let third_url = format!(
        "{workflows}/{}?api-version=1",
        third["id"].as_str().unwrap()
    );
    let retry_pay = json!({
        "next": { "kind": "retry", "name": "pay", "error": "card declined",
                  "retries": { "limit": 0 } }
    });
    let (call_id, _) = next_call().await;
    answer(call_id, retry_pay.clone()).await;
    let (call_id, body) = next_call().await;
    assert_eq!(body["steps"]["pay"]["error"], "card declined");
    answer(call_id, retry_pay).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let read = loop {
        let (_, read) = call(app, session, "GET", &third_url, None).await;
        if read["status"] == "errored" {
            break read;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        read["error"]
            .as_str()
            .unwrap()
            .starts_with("retries_exhausted: step \"pay\""),
        "{read}"
    );
    assert_eq!(read["calls"], 2);

    // The environment's cron triggers with their next fire.
    let (status, cron) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/environments/production/cron?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cron}");
    assert_eq!(
        cron["triggers"],
        json!([{ "component": "checkout", "cron": "0 0 29 2 *", "workflow": true,
                 "next_at": "2028-02-29T00:00:00.000Z", "last_run": null }])
    );

    // Once its demand has passed (moved back instead of waiting out the linger), the workflow
    // leaves the runner again.
    control
        .state
        .runners
        .release_demand(
            (application, "production", "checkout"),
            clock::now() - time::Duration::seconds(1),
        )
        .await
        .unwrap();
    let gone = runner.next().await;
    assert!(gone.is_empty(), "{gone:?}");
    let (status, runs) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/triggers?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{runs}");
    assert_eq!(runs["total"], 0);
}

/// ADR-0091: a Durable Object namespace reaches the environment's isolates in `OPNGW_BINDINGS`
/// (the runner builds the namespace from it), and the environment stays on the runner that holds
/// its objects: the first deployment records it, later ones go there, and a deployment after that
/// runner was removed is refused instead of starting with empty storage elsewhere.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn durable_objects_keep_their_environment_on_one_runner() {
    let dir = temp_dir("durable-objects");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.5").await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: ghcr.io/acme/chat@sha256:{0}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n  digest:\n    kind: workflow\n    image: ghcr.io/acme/chat@sha256:{0}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n    workflow: {{ api: true }}\nresources:\n  rooms: {{ kind: durable_object, class_name: ChatRoom, component: chat }}\n",
        "c".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let deploy = async || {
        call(
            app,
            session,
            "POST",
            &format!("{base}/{id}/deployments?api-version=1"),
            Some(json!({ "environment": "production" })),
        )
        .await
    };
    let (status, first) = deploy().await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 2);
    let chat = services.iter().find(|w| w.component == "chat").unwrap();
    let described: Value = serde_json::from_str(&chat.env["OPNGW_BINDINGS"]).unwrap();
    assert_eq!(
        described["rooms"],
        json!({
            "kind": "durable_object",
            "class_name": "ChatRoom",
            "component": "chat",
            "runtime": "isolate",
            "unique_key": format!("{application}-production-ChatRoom"),
        })
    );
    // A workflow runs on demand and stays out of the environment's object host.
    let digest = services.iter().find(|w| w.component == "digest").unwrap();
    assert!(
        digest
            .env
            .get("OPNGW_BINDINGS")
            .is_none_or(|b| !b.contains("durable_object")),
        "{digest:?}"
    );
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let hosting = &control.state.hosting;
    let live = hosting
        .live_app_deployment(application, "production")
        .await
        .unwrap()
        .unwrap();
    let pinned = hosting
        .object_storage(application, "production")
        .await
        .unwrap();
    assert_eq!(pinned, Some(live.node_id));
    // The environments view names the runner and the directory of the objects.
    let environments = async || {
        let (status, views) = call(
            app,
            session,
            "GET",
            &format!("{base}/{id}/environments?api-version=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{views}");
        views[0]["object_storage"].clone()
    };
    let nodes = control.state.config.nodes().await.unwrap();
    let held_by = nodes.iter().find(|n| n.id == live.node_id).unwrap();
    assert_eq!(
        environments().await,
        json!({
            "runner": live.node_id,
            "runner_name": held_by.name,
            "available": true,
            "directory": format!("{}/{application}/production", control.tenant),
        })
    );
    // The application view: the namespace's class and who reaches it (every component but the
    // workflow, ADR-0121).
    let (_, view) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}?api-version=1"),
        None,
    )
    .await;
    let rooms = &view["resources"][0];
    assert_eq!(rooms["class_name"], "ChatRoom", "{view}");
    assert_eq!(rooms["component"], "chat");
    assert_eq!(rooms["reach"], "environment");
    assert_eq!(rooms["runtime"], "isolate");
    assert_eq!(rooms["language"], "javascript");
    assert_eq!(rooms["reachable_by"], json!(["chat"]));
    assert_eq!(rooms["used_by"], json!([]));
    let reaches = |name: &str| {
        view["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()["reaches"]
            .clone()
    };
    assert_eq!(reaches("chat"), json!(["rooms"]));
    assert_eq!(reaches("digest"), json!([]));
    // Without [hosting.bindings] nothing is a binding of the proxy (ADR-0121's routes: see
    // durable_object_classes_of_container_components).
    let routes = control.state.databases.binding_routes().await.unwrap();
    assert!(routes.iter().all(|r| r.name != "rooms"), "{routes:?}");

    // The runner that holds the objects is gone: the environment does not move elsewhere.
    control
        .state
        .config
        .delete_node(live.node_id, AuditEntry::new(None, "node.delete", "test"))
        .await
        .unwrap();
    let _other = FakeRunner::join_as(&dir, &control, "0.1.5").await;
    let (status, refused) = deploy().await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "object_storage_unavailable");
    let gone = environments().await;
    assert_eq!(gone["available"], false, "{gone}");
    assert_eq!(gone["runner_name"], Value::Null);
}

/// ADR-0121: a container component with an HTTP port defines classes (its class host); its
/// namespaces carry their runtime and unique key, the component gets the invocation token, the
/// proxy gets the namespaces as bindings, a runner before agent 0.1.6 is refused, and the hosts
/// the runner reports show in the API.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn durable_object_classes_of_container_components() {
    let dir = temp_dir("class-hosts");
    let control = control_full(
        &dir,
        None,
        "http://127.0.0.1:9",
        Some(opngw_control::config::BindingsConfig {
            address: "127.0.0.1:9".into(),
            storage: "127.0.0.1:9".into(),
            database: "127.0.0.1:9".into(),
            control: None,
            control_listen: None,
        }),
    )
    .await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.5").await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: rooms\ncomponents:\n  chat:\n    kind: isolate\n    image: ghcr.io/acme/chat@sha256:{0}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n  api:\n    kind: api\n    image: ghcr.io/acme/api@sha256:{0}\n    port: 8080\nresources:\n  rooms: {{ kind: durable_object, class_name: ChatRoom, component: chat }}\n  counters: {{ kind: durable_object, class_name: Counter, component: api }}\n",
        "d".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let deploy = async || {
        call(
            app,
            session,
            "POST",
            &format!("{base}/{id}/deployments?api-version=1"),
            Some(json!({ "environment": "production" })),
        )
        .await
    };
    // A runner before 0.1.6 has no class hosts.
    let (status, refused) = deploy().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|m| m.contains("need agent 0.1.6")),
        "{refused}"
    );
    // The runner is updated (its Watch reports the new version) and takes the deployment.
    runner.stream = runner
        .client
        .watch(bearer(
            opngw_proto::runner::WatchRequest {
                known_version: 0,
                software_version: "0.1.6".into(),
            },
            &runner.token,
        ))
        .await
        .unwrap()
        .into_inner();
    let (status, first) = deploy().await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    let api = services.iter().find(|w| w.component == "api").unwrap();
    let described: Value = serde_json::from_str(&api.env["OPNGW_BINDINGS"]).unwrap();
    assert_eq!(
        described["counters"],
        json!({
            "kind": "durable_object",
            "class_name": "Counter",
            "component": "api",
            "runtime": "container",
            "unique_key": format!("{application}-production-Counter"),
        })
    );
    assert_eq!(described["rooms"]["runtime"], "isolate");
    // The class host answers events with the invocation token, as the isolate does.
    for w in &services {
        assert_eq!(
            w.secrets.get("OPNGW_INVOCATION_TOKEN").map(String::as_str),
            Some("opngw-invocation-token"),
            "{}",
            w.component
        );
    }
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    // Both namespaces are bindings of the proxy; only the isolate's is routed by the gateways.
    let routes = control.state.databases.binding_routes().await.unwrap();
    let route = |name: &str| routes.iter().find(|r| r.name == name).unwrap().clone();
    assert_eq!(route("rooms").targets, vec!["127.0.0.1:9".to_owned()]);
    assert_eq!(route("counters").kind, "durable_object");
    assert!(route("counters").targets.is_empty(), "{routes:?}");

    // The runner reports its object hosts.
    let host = |component: &str, runtime: &str, state: &str, language: &str| {
        opngw_proto::runner::ObjectHostReport {
            application: id.clone(),
            environment: "production".into(),
            component: component.into(),
            runtime: runtime.into(),
            state: state.into(),
            language: language.into(),
            sdk_version: if component.is_empty() {
                String::new()
            } else {
                "0.3.0".into()
            },
            classes: vec![
                if component.is_empty() {
                    "ChatRoom"
                } else {
                    "Counter"
                }
                .into(),
            ],
            message: String::new(),
        }
    };
    runner
        .client
        .report(bearer(
            opngw_proto::runner::RunnerReport {
                object_hosts: vec![
                    host("", "isolate", "running", "javascript"),
                    host("api", "container", "running", "go"),
                ],
                ..Default::default()
            },
            &runner.token,
        ))
        .await
        .unwrap();
    let (status, hosts) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}/environments/production/objects/hosts?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hosts}");
    let hosts = hosts["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 2, "{hosts:?}");
    assert_eq!(hosts[0]["runtime"], "isolate");
    assert_eq!(hosts[0]["component"], Value::Null);
    assert_eq!(hosts[0]["sdk_version"], Value::Null);
    assert_eq!(hosts[0]["message"], Value::Null);
    assert_eq!(hosts[1]["runtime"], "container");
    assert_eq!(hosts[1]["component"], "api");
    assert_eq!(hosts[1]["language"], "go");
    assert_eq!(hosts[1]["sdk_version"], "0.3.0");
    assert_eq!(hosts[1]["classes"], json!(["Counter"]));
    assert_eq!(hosts[1]["state"], "running");
    assert_eq!(hosts[1]["runner"]["available"], true);
    // A report with an unknown state is refused.
    let bad = runner
        .client
        .report(bearer(
            opngw_proto::runner::RunnerReport {
                object_hosts: vec![host("api", "container", "dancing", "go")],
                ..Default::default()
            },
            &runner.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);

    // The application view: runtime and language per namespace, reached by every component.
    let (_, view) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}?api-version=1"),
        None,
    )
    .await;
    let resource = |name: &str| {
        view["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(resource("counters")["runtime"], "container", "{view}");
    assert_eq!(resource("counters")["language"], "go");
    assert_eq!(resource("counters")["reach"], "environment");
    assert_eq!(resource("counters")["reachable_by"], json!(["api", "chat"]));
    assert_eq!(resource("rooms")["language"], "javascript");
}

/// ADR-0092: the control plane schedules backups of an environment's Durable Objects on the
/// runner that holds them, records what it reports, takes requests through the API, and moves the
/// environment onto another runner with a restore once that runner is gone.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn durable_object_backups_are_scheduled_and_restored_onto_another_runner() {
    use opngw_proto::runner::{ObjectBackupReport, ObjectBackupsRequest, ObjectRestoreReport};

    let dir = temp_dir("object-backups");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.5").await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: ghcr.io/acme/chat@sha256:{0}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n  digest:\n    kind: workflow\n    image: ghcr.io/acme/chat@sha256:{0}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n    workflow: {{ api: true }}\nresources:\n  rooms: {{ kind: durable_object, class_name: ChatRoom, component: chat }}\n",
        "c".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let objects = format!("{base}/{id}/environments/production/objects");
    // No Durable Objects deployed yet: nothing to show.
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{objects}?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    let report = |request: &str, backup: &str, removed: &[&str]| ObjectBackupReport {
        application: id.clone(),
        environment: "production".into(),
        request: request.into(),
        backup: backup.into(),
        files: 3,
        bytes: 12_288,
        uploaded_bytes: if backup.is_empty() { 0 } else { 8192 },
        error: String::new(),
        removed: removed.iter().map(|r| (*r).to_owned()).collect(),
    };
    let ask = async |runner: &mut FakeRunner, reports: Vec<ObjectBackupReport>| {
        runner
            .client
            .object_backups(bearer(
                ObjectBackupsRequest {
                    reports,
                    restores: Vec::new(),
                },
                &runner.token,
            ))
            .await
            .unwrap()
            .into_inner()
            .due
    };
    // Never backed up: due at once, with where its files go.
    let due = ask(&mut runner, Vec::new()).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(
        (
            due[0].tenant.as_str(),
            due[0].application.as_str(),
            due[0].environment.as_str(),
            due[0].request.as_str()
        ),
        (
            control.tenant.to_string().as_str(),
            id.as_str(),
            "production",
            ""
        )
    );
    // Answered with a backup: the next one is an interval (15 minutes) away.
    let due = ask(&mut runner, vec![report("", "1796000000000", &[])]).await;
    assert!(due.is_empty(), "{due:?}");
    let (status, view) = call(
        app,
        session,
        "GET",
        &format!("{objects}?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["runner"]["available"], true, "{view}");
    assert_eq!(view["backup_minutes"], 15);
    assert!(view["last_check_at"].is_string(), "{view}");
    let (status, list) = call(
        app,
        session,
        "GET",
        &format!("{objects}/backups?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["backups"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["backups"][0]["id"], "1796000000000");
    assert_eq!(list["backups"][0]["taken_at"], "2026-11-30T00:53:20.000Z");
    assert_eq!(list["backups"][0]["uploaded_bytes"], 8192);

    // A backup on request: due before the interval; answered (nothing changed), it is cleared.
    let (status, requested) = call(
        app,
        session,
        "POST",
        &format!("{objects}/backups?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{requested}");
    let request = requested["id"].as_str().unwrap().to_owned();
    let due = ask(&mut runner, Vec::new()).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(due[0].request, request);
    let due = ask(&mut runner, vec![report(&request, "", &[])]).await;
    assert!(due.is_empty(), "{due:?}");
    let (_, view) = call(
        app,
        session,
        "GET",
        &format!("{objects}?api-version=1"),
        None,
    )
    .await;
    assert!(view["backup_requested_at"].is_null(), "{view}");
    // Another request, answered with a backup that names it; retention removes the first.
    let (_, requested) = call(
        app,
        session,
        "POST",
        &format!("{objects}/backups?api-version=1"),
        None,
    )
    .await;
    let request = requested["id"].as_str().unwrap().to_owned();
    ask(
        &mut runner,
        vec![report(&request, "1796000900000", &["1796000000000"])],
    )
    .await;
    let (_, list) = call(
        app,
        session,
        "GET",
        &format!("{objects}/backups?api-version=1"),
        None,
    )
    .await;
    assert_eq!(list["backups"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["backups"][0]["id"], "1796000900000");
    assert_eq!(list["backups"][0]["request"], request.as_str());

    // While the runner is there, the objects cannot move to another one.
    let mut other = FakeRunner::join_as(&dir, &control, "0.1.5").await;
    let other_id = control
        .state
        .config
        .nodes()
        .await
        .unwrap()
        .into_iter()
        .filter(|n| n.role == opngw_core::NodeRole::Runner)
        .map(|n| n.id)
        .max()
        .unwrap();
    let held = control
        .state
        .runners
        .object_storage_info(id.parse().unwrap(), "production")
        .await
        .unwrap()
        .unwrap()
        .node;
    assert_ne!(held, other_id);
    let restore = |body: Value| {
        let path = format!("{objects}/restore?api-version=1");
        async move { call(app, session, "POST", &path, Some(body)).await }
    };
    let (status, refused) = restore(json!({ "runner": other_id })).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "object_storage_available");
    let (status, refused) = restore(json!({ "backup": "none" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    // Reports of a runner that does not hold the environment change nothing; nothing is due
    // for it.
    let due = ask(&mut other, vec![report("", "1796001800000", &[])]).await;
    assert!(due.is_empty(), "{due:?}");
    let (_, list) = call(
        app,
        session,
        "GET",
        &format!("{objects}/backups?api-version=1"),
        None,
    )
    .await;
    assert_eq!(list["backups"].as_array().unwrap().len(), 1, "{list}");

    // The runner is gone: deployments fail until a restore moves the objects.
    control
        .state
        .config
        .delete_node(held, AuditEntry::new(None, "node.delete", "test"))
        .await
        .unwrap();
    let (status, view) = call(
        app,
        session,
        "GET",
        &format!("{objects}?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["runner"]["available"], false, "{view}");
    let (status, refused) = restore(json!({ "backup": "1" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["error"], "backup_not_found");
    let (status, restored) = restore(json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{restored}");
    let services = loop {
        let next = other.next().await;
        if !next.is_empty() {
            break next;
        }
    };
    let chat = services.iter().find(|w| w.component == "chat").unwrap();
    let carried: Value = serde_json::from_str(&chat.env["OPNGW_OBJECTS_RESTORE"]).unwrap();
    assert_eq!(carried["backup"], "1796000900000", "{carried}");
    assert!(carried["id"].is_string(), "{carried}");
    // A workflow component is not in the object host: no restore for it.
    let digest = services.iter().find(|w| w.component == "digest").unwrap();
    assert!(!digest.env.contains_key("OPNGW_OBJECTS_RESTORE"));
    other.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            restored["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let (_, view) = call(
        app,
        session,
        "GET",
        &format!("{objects}?api-version=1"),
        None,
    )
    .await;
    assert_eq!(view["runner"]["id"], other_id.to_string(), "{view}");
    assert_eq!(view["runner"]["available"], true, "{view}");
    assert_eq!(view["restore"]["backup"], "1796000900000", "{view}");
    assert_eq!(view["restore"]["state"], "pending", "{view}");
    assert!(view["restore"]["finished_at"].is_null(), "{view}");
    // The new runner backs the environment up from now on (due at once after the move).
    let due = ask(&mut other, Vec::new()).await;
    assert_eq!(due.len(), 1, "{due:?}");

    // ADR-0092 addendum: the runner reports the restore applied; it stays as the last restore and
    // no later deployment carries it.
    let tell = async |runner: &mut FakeRunner, restores: Vec<ObjectRestoreReport>| {
        runner
            .client
            .object_backups(bearer(
                ObjectBackupsRequest {
                    reports: Vec::new(),
                    restores,
                },
                &runner.token,
            ))
            .await
            .unwrap();
    };
    let outcome = |restore: &str, error: &str| ObjectRestoreReport {
        application: id.clone(),
        environment: "production".into(),
        id: restore.into(),
        error: error.into(),
        files: if error.is_empty() { 3 } else { 0 },
    };
    let applied = carried["id"].as_str().unwrap().to_owned();
    tell(&mut other, vec![outcome(&applied, "")]).await;
    let view = async || {
        let (status, view) = call(
            app,
            session,
            "GET",
            &format!("{objects}?api-version=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        view
    };
    let first_view = view().await;
    assert_eq!(first_view["restore"]["state"], "applied", "{first_view}");
    assert!(first_view["restore"]["error"].is_null(), "{first_view}");
    let finished = first_view["restore"]["finished_at"].clone();
    assert!(finished.is_string(), "{first_view}");
    // Told again (a runner restarted): nothing changes.
    tell(&mut other, vec![outcome(&applied, "")]).await;
    assert_eq!(view().await["restore"]["finished_at"], finished);
    let (status, next) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{next}");
    let services = loop {
        let next = other.next().await;
        if next
            .iter()
            .any(|w| w.component == "chat" && !w.env.contains_key("OPNGW_OBJECTS_RESTORE"))
        {
            break next;
        }
    };
    other.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            next["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    // A restore in place that the runner cannot apply: the deployment fails at once with the
    // runner's reason (not after the rollout's timeout), and the environment goes back to its
    // live version, without the restore.
    let (status, restored) = restore(json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{restored}");
    let carried = loop {
        let next = other.next().await;
        if let Some(carried) = next
            .iter()
            .find(|w| w.component == "chat")
            .and_then(|w| w.env.get("OPNGW_OBJECTS_RESTORE"))
        {
            break serde_json::from_str::<Value>(carried).unwrap();
        }
    };
    let failed = carried["id"].as_str().unwrap().to_owned();
    assert_ne!(failed, applied);
    // A report of another restore changes nothing.
    tell(&mut other, vec![outcome(&applied, "late")]).await;
    assert_eq!(view().await["restore"]["state"], "pending");
    tell(
        &mut other,
        vec![outcome(
            &failed,
            "restore of Durable Objects: backup 1796000900000: rooms/a.sqlite is damaged",
        )],
    )
    .await;
    let done = deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            restored["id"].as_str().unwrap()
        ),
        "failed",
    )
    .await;
    assert_eq!(
        done["message"],
        "the restore of Durable Objects failed on the runner: backup 1796000900000: rooms/a.sqlite is damaged",
        "{done}"
    );
    let failed_view = view().await;
    assert_eq!(
        failed_view["restore"]["id"],
        failed.as_str(),
        "{failed_view}"
    );
    assert_eq!(failed_view["restore"]["state"], "failed", "{failed_view}");
    assert_eq!(
        failed_view["restore"]["error"],
        "restore of Durable Objects: backup 1796000900000: rooms/a.sqlite is damaged"
    );
    let services = loop {
        let next = other.next().await;
        if !next.is_empty() {
            break next;
        }
    };
    assert!(
        services
            .iter()
            .all(|w| !w.env.contains_key("OPNGW_OBJECTS_RESTORE")),
        "{services:?}"
    );
}

/// ADR-0091: a workflow binding starts and steers instances from code. The bindings API (what the
/// proxy reaches through the gateways) takes the environment's workflows token, creates an
/// instance with the id code gave it, reports Cloudflare's statuses, pauses, resumes, takes
/// events and restarts; the engine calls the workflow with that id.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn workflow_bindings_start_and_steer_instances_from_code() {
    use opngw_proto::runner::{InvocationAnswer, InvocationsRequest};

    let dir = temp_dir("workflow-bindings");
    let control = control_full(
        &dir,
        None,
        "http://127.0.0.1:9",
        Some(opngw_control::config::BindingsConfig {
            address: "127.0.0.1:9".into(),
            storage: "127.0.0.1:9".into(),
            database: "127.0.0.1:9".into(),
            control: Some("control:8447".into()),
            control_listen: None,
        }),
    )
    .await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;
    let mut calls = runner
        .client
        .invocations(bearer(InvocationsRequest {}, &runner.token))
        .await
        .unwrap()
        .into_inner();

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let image = |c: char| format!("ghcr.io/acme/x@sha256:{}", c.to_string().repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: {}\n    port: 8080\n  checkout:\n    kind: workflow\n    image: {}\n    port: 8080\nresources:\n  flow: {{ kind: workflow, workflow: checkout }}\n",
        image('a'),
        image('d')
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 2);
    let api = services.iter().find(|w| w.component == "api").unwrap();
    let described: Value = serde_json::from_str(&api.env["OPNGW_BINDINGS"]).unwrap();
    assert_eq!(
        described["flow"],
        json!({ "kind": "workflow", "workflow": "checkout" })
    );
    // The application view says what the runtime does: every component gets the binding.
    let (_, view) = call(
        app,
        session,
        "GET",
        &format!("{base}/{id}?api-version=1"),
        None,
    )
    .await;
    let flow = &view["resources"][0];
    assert_eq!(flow["workflow"], "checkout", "{view}");
    assert_eq!(flow["reach"], "environment");
    assert_eq!(flow["reachable_by"], json!(["api", "checkout"]));
    assert!(flow.get("class_name").is_none());
    for component in view["components"].as_array().unwrap() {
        assert_eq!(component["reaches"], json!(["flow"]), "{component}");
        let workload = services
            .iter()
            .find(|w| w.component == component["name"])
            .unwrap();
        assert!(workload.env["OPNGW_BINDINGS"].contains("\"flow\""));
    }
    runner.report(&services, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let idle = runner.next().await;
    assert_eq!(idle.len(), 1, "{idle:?}");
    runner.report(&idle, "running").await;

    // The gateways route the binding to the control plane's bindings API.
    let routes = control.state.databases.binding_routes().await.unwrap();
    let route = routes.iter().find(|r| r.name == "flow").unwrap();
    assert_eq!(
        (route.kind.as_str(), route.targets.clone()),
        ("workflow", vec!["control:8447".to_owned()])
    );
    // Only the proxy holds the token: no component gets it.
    assert!(
        services
            .iter()
            .all(|w| !w.secrets.values().any(|s| s == "opngw-workflows-token"))
    );
    let (sealed, _) = control
        .state
        .hosting
        .app_secret_value(application, "production", "opngw-workflows-token")
        .await
        .unwrap()
        .expect("generated at deployment");
    let token = String::from_utf8(
        opngw_control::hosting::open_secret(
            control.state.vault.as_ref().unwrap(),
            application,
            "production",
            "opngw-workflows-token",
            &sealed,
        )
        .unwrap(),
    )
    .unwrap();

    let bindings = opngw_control::api::workflow_bindings::router(Arc::clone(&control.state));
    let rpc = async |method: &str, path: &str, token: &str, body: Option<Value>| {
        let request = Request::builder()
            .method(method)
            .uri(format!(
                "/v1/environments/{application}/production/workflows/{path}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let response = bindings.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let code = response
            .headers()
            .get("x-opngw-error")
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, code, value)
    };

    let (status, code, _) = rpc("POST", "flow/instances", "wrong", Some(json!({}))).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::UNAUTHORIZED, Some("denied"))
    );
    let (status, code, _) = rpc("POST", "nope/instances", &token, Some(json!({}))).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::NOT_FOUND, Some("workflow_not_found"))
    );
    let (status, code, _) = rpc(
        "POST",
        "flow/instances",
        &token,
        Some(json!({ "id": "-bad" })),
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid"))
    );
    let (status, _, created) = rpc(
        "POST",
        "flow/instances",
        &token,
        Some(json!({ "id": "order-7", "params": { "order": 7 } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created, json!({ "id": "order-7", "status": "queued" }));
    let (status, code, _) = rpc(
        "POST",
        "flow/instances",
        &token,
        Some(json!({ "id": "order-7" })),
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::CONFLICT, Some("instance_exists"))
    );

    // The engine calls the workflow with the id code gave it; it waits for an event.
    let woken = runner.next().await;
    runner.report(&woken, "running").await;
    let mut maybe_call = async |limit: Duration| {
        let invocation = tokio::time::timeout(limit, calls.message())
            .await
            .ok()?
            .unwrap()
            .unwrap();
        let body: Value = serde_json::from_slice(&invocation.body).unwrap();
        Some((invocation.id, body))
    };
    let mut answer = async |id: String, reply: Value| {
        runner
            .client
            .invocation_result(bearer(
                InvocationAnswer {
                    id,
                    status: 200,
                    body: reply.to_string().into_bytes(),
                    error: String::new(),
                    duration_ms: 1.0,
                },
                &runner.token,
            ))
            .await
            .unwrap();
    };
    let (call_id, body) = maybe_call(Duration::from_secs(20))
        .await
        .expect("a call in time");
    assert_eq!(body["instance"]["id"], "order-7");
    assert_eq!(body["instance"]["params"]["order"], 7);
    answer(
        call_id,
        json!({ "next": { "kind": "wait", "name": "approval", "event": "approved" } }),
    )
    .await;
    let status_of = async || rpc("GET", "flow/instances/order-7", &token, None).await.2;
    let deadline = Instant::now() + Duration::from_secs(10);
    while status_of().await["status"] != "waiting" {
        assert!(Instant::now() < deadline, "not waiting");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Paused, an event does not make the engine call it; resumed, it goes on.
    let (status, _, paused) = rpc("POST", "flow/instances/order-7/pause", &token, None).await;
    assert_eq!(
        (status, paused["status"].as_str()),
        (StatusCode::OK, Some("paused"))
    );
    let (status, _, _) = rpc(
        "POST",
        "flow/instances/order-7/events",
        &token,
        Some(json!({ "type": "approved", "payload": { "by": "ann" } })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        maybe_call(Duration::from_secs(3)).await.is_none(),
        "a paused instance was called"
    );
    let (_, _, resumed) = rpc("POST", "flow/instances/order-7/resume", &token, None).await;
    assert_eq!(resumed["status"], "waiting");
    let (call_id, body) = maybe_call(Duration::from_secs(20))
        .await
        .expect("a call in time");
    assert_eq!(body["steps"]["approval"]["output"]["by"], "ann");
    answer(
        call_id,
        json!({ "next": { "kind": "complete", "output": { "done": true } } }),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let done = loop {
        let read = status_of().await;
        if read["status"] == "complete" {
            break read;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(done["output"], json!({ "done": true }));
    let (status, code, _) = rpc("POST", "flow/instances/order-7/pause", &token, None).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::CONFLICT, Some("instance_finished"))
    );

    // Restarted, it runs from its first step again and fails for good this time.
    let (_, _, restarted) = rpc("POST", "flow/instances/order-7/restart", &token, None).await;
    assert_eq!(restarted, json!({ "id": "order-7", "status": "queued" }));
    let (call_id, body) = maybe_call(Duration::from_secs(20))
        .await
        .expect("a call in time");
    assert_eq!(body["steps"], json!({}));
    answer(
        call_id,
        json!({ "next": { "kind": "fail", "error": "out of stock" } }),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let failed = loop {
        let read = status_of().await;
        if read["status"] == "errored" {
            break read;
        }
        assert!(Instant::now() < deadline, "{read}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(failed["error"]["message"], "out of stock");
    let (status, code, _) = rpc("GET", "flow/instances/order-8", &token, None).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::NOT_FOUND, Some("instance_not_found"))
    );
    // The management API finds the instance by the same id and shows both.
    let (status, read) = call(
        app,
        session,
        "GET",
        &format!(
            "{base}/{id}/environments/production/workflows/checkout/instances/order-7?api-version=1"
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        (read["name"].as_str(), read["state"].as_str()),
        (Some("order-7"), Some("errored"))
    );
    // A redeployment runs the workflow again although it had let go of the runner: its rollout
    // must not wait for a workload the assignment leaves out.
    let (status, second) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let deadline = Instant::now() + Duration::from_secs(20);
    let rollout = loop {
        let assigned = runner.next().await;
        if assigned.iter().any(|w| w.component == "checkout") {
            break assigned;
        }
        runner.report(&assigned, "running").await;
        assert!(Instant::now() < deadline, "the workflow was never assigned");
    };
    runner.report(&rollout, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            second["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
}

/// ADR-0090: queues deliver batches to their consumer through the runner's invocations, with
/// acknowledgements, retries and a dead-letter queue; KV namespaces and queues are browsed and
/// changed through the API. A real database engine serves the queue and KV databases.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn queues_deliver_batches_to_consumers_through_the_runner() {
    use opngw_control::store::AppDatabase;
    use opngw_proto::runner::{InvocationAnswer, InvocationsRequest, QueueSentRequest};

    let dir = temp_dir("queues");
    // The database node: a real engine; its databases are synced by hand below.
    let engine =
        opngw_database::Databases::open(&dir.join("databases"), opngw_database::Limits::default())
            .await
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let database = listener.local_addr().unwrap();
    let served = engine.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_database::router(served)).await;
    });
    let control = control_full(
        &dir,
        None,
        "http://127.0.0.1:9",
        Some(opngw_control::config::BindingsConfig {
            address: "127.0.0.1:9".into(),
            storage: "127.0.0.1:9".into(),
            database: database.to_string(),
            control: None,
            control_listen: None,
        }),
    )
    .await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;
    let mut calls = runner
        .client
        .invocations(bearer(InvocationsRequest {}, &runner.token))
        .await
        .unwrap()
        .into_inner();

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  worker:\n    kind: api\n    image: ghcr.io/acme/worker@sha256:{}\n    port: 8080\n    triggers:\n      queues:\n        - {{ queue: jobs, batch_size: 2, max_wait: 3s, retries: 1, dead_letter: dlq }}\nresources:\n  jobs: {{ kind: queue }}\n  dlq: {{ kind: queue }}\n  config: {{ kind: kv }}\n",
        "d".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    assert!(services[0].secrets.contains_key("OPNGW_INVOCATION_TOKEN"));
    let bindings: Value = serde_json::from_str(&services[0].env["OPNGW_BINDINGS"]).unwrap();
    assert_eq!(
        bindings,
        json!({ "config": { "kind": "kv" }, "dlq": { "kind": "queue" }, "jobs": { "kind": "queue" } })
    );
    runner.report(&services, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    // The database node learns the databases with the control plane's editor token.
    let vault = control.state.vault.clone().unwrap();
    let mut specs = Vec::new();
    for link in ["opngw-queues", "opngw-kv-config"] {
        let linked: AppDatabase = control
            .state
            .databases
            .app_database(application, "production", link)
            .await
            .unwrap()
            .unwrap();
        let token = opngw_control::storage::editor_token(
            control.state.storage.as_ref(),
            &vault,
            linked.database_id,
        )
        .await
        .unwrap();
        specs.push(opngw_database::DatabaseSpec {
            id: linked.database_id,
            tenant: control.tenant,
            token_hashes: vec![opngw_database::token_hash(&token)],
            max_bytes: 16 << 20,
            restore: None,
        });
    }
    engine.sync(specs).await;

    // Three messages: a full batch of two at once (max_wait is 3 s), then the rest.
    let queue = format!("{base}/{id}/environments/production/queues");
    for body in [json!({ "n": 1 }), json!({ "n": 2 }), json!({ "n": 3 })] {
        let (status, sent) = call(
            app,
            session,
            "POST",
            &format!("{queue}/jobs/messages?api-version=1"),
            Some(json!({ "body": body })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{sent}");
    }
    let (mut signals, signal_token) = (runner.client.clone(), runner.token.clone());
    let mut next_call = async || {
        let invocation = tokio::time::timeout(Duration::from_secs(20), calls.message())
            .await
            .expect("a batch in time")
            .unwrap()
            .unwrap();
        assert_eq!(invocation.path, "/.opngw/v1/queue");
        assert_eq!(invocation.workload, services[0].id);
        let body: Value = serde_json::from_slice(&invocation.body).unwrap();
        (invocation.id, body)
    };
    let mut answer = async |id: String, status: u32, reply: Value| {
        runner
            .client
            .invocation_result(bearer(
                InvocationAnswer {
                    id,
                    status,
                    body: reply.to_string().into_bytes(),
                    error: String::new(),
                    duration_ms: 1.0,
                },
                &runner.token,
            ))
            .await
            .unwrap();
    };
    let ns = |body: &Value| -> Vec<i64> {
        body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["body"]["n"].as_i64().unwrap())
            .collect()
    };
    let (call_id, batch) = next_call().await;
    assert_eq!(batch["queue"], "jobs");
    assert_eq!(ns(&batch), [1, 2]);
    assert_eq!(batch["messages"][0]["attempts"], 1);
    assert_eq!(batch["messages"][0]["content_type"], "json");
    // 1 is acknowledged (by not being retried), 2 is retried at once.
    let retried = batch["messages"][1]["id"].clone();
    answer(
        call_id,
        200,
        json!({ "ack": [], "retry": [{ "id": retried, "delay_seconds": 0 }] }),
    )
    .await;
    // Then 3 and the retried 2; the consumer fails: both are retried, 2 has no attempt left.
    let (call_id, batch) = next_call().await;
    let mut seen = ns(&batch);
    seen.sort_unstable();
    assert_eq!(seen, [2, 3], "{batch}");
    answer(call_id, 500, json!({ "error": "down" })).await;
    let (call_id, batch) = next_call().await;
    assert_eq!(ns(&batch), [3], "{batch}");
    assert_eq!(batch["messages"][0]["attempts"], 2);
    answer(call_id, 200, json!({})).await;

    // 2 is in the dead-letter queue; jobs is empty; the deliveries are recorded.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, list) =
            call(app, session, "GET", &format!("{queue}?api-version=1"), None).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let of = |name: &str| {
            list["queues"]
                .as_array()
                .unwrap()
                .iter()
                .find(|q| q["name"] == name)
                .cloned()
                .unwrap()
        };
        if of("jobs")["total"] == 0 && of("dlq")["total"] == 1 {
            assert_eq!(of("jobs")["consumer"]["component"], "worker");
            assert_eq!(of("jobs")["dead_lettered"], 1);
            assert_eq!(of("jobs")["failed_deliveries"], 1);
            assert_eq!(of("dlq")["consumer"], Value::Null);
            break;
        }
        assert!(Instant::now() < deadline, "{list}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, dead) = call(
        app,
        session,
        "GET",
        &format!("{queue}/dlq/messages?api-version=1"),
        None,
    )
    .await;
    assert_eq!(dead["messages"][0]["body"]["n"], 2, "{dead}");
    assert_eq!(dead["messages"][0]["attempts"], 0);
    let (_, deliveries) = call(
        app,
        session,
        "GET",
        &format!("{queue}/jobs/deliveries?api-version=1"),
        None,
    )
    .await;
    let deliveries = deliveries["deliveries"].as_array().unwrap().clone();
    assert_eq!(deliveries.len(), 3, "{deliveries:?}");
    assert_eq!(deliveries[1]["http_status"], 500);
    assert_eq!(deliveries[1]["retried"], 2);
    assert_eq!(deliveries[1]["dead_lettered"], 1);
    assert_eq!(deliveries[2]["acked"], 1);
    assert_eq!(deliveries[2]["retried"], 1);
    // Deliveries a page at a time.
    let (_, page) = call(
        app,
        session,
        "GET",
        &format!("{queue}/jobs/deliveries?limit=2&api-version=1"),
        None,
    )
    .await;
    assert_eq!(page["deliveries"].as_array().unwrap().len(), 2, "{page}");
    assert_eq!(page["deliveries"][1]["http_status"], 500);
    let cursor = page["cursor"].as_str().unwrap().to_owned();
    let (_, page) = call(
        app,
        session,
        "GET",
        &format!("{queue}/jobs/deliveries?limit=2&cursor={cursor}&api-version=1"),
        None,
    )
    .await;
    assert_eq!(page["deliveries"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["deliveries"][0]["retried"], 1);
    assert_eq!(page["cursor"], Value::Null);

    // One queue on its own; a queue without a dead-letter queue has nothing to redrive.
    let (status, jobs) = call(
        app,
        session,
        "GET",
        &format!("{queue}/jobs?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{jobs}");
    assert_eq!(jobs["consumer"]["dead_letter"], "dlq");
    assert_eq!(jobs["dead_lettered"], 1);
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{queue}/config?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, refused) = call(
        app,
        session,
        "POST",
        &format!("{queue}/dlq/redrive?api-version=1"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    // Two more dead letters; messages a page at a time.
    for n in [4, 5] {
        let (status, _) = call(
            app,
            session,
            "POST",
            &format!("{queue}/dlq/messages?api-version=1"),
            Some(json!({ "body": { "n": n } })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (_, page) = call(
        app,
        session,
        "GET",
        &format!("{queue}/dlq/messages?limit=2&api-version=1"),
        None,
    )
    .await;
    assert_eq!(ns(&page), [2, 4], "{page}");
    let cursor = page["cursor"].as_str().unwrap().to_owned();
    let (_, rest) = call(
        app,
        session,
        "GET",
        &format!("{queue}/dlq/messages?limit=2&cursor={cursor}&api-version=1"),
        None,
    )
    .await;
    assert_eq!(ns(&rest), [5], "{rest}");
    assert_eq!(rest["cursor"], Value::Null);
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{queue}/dlq/messages?cursor=x&api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The first dead letter goes back to jobs and is delivered again with fresh attempts.
    let (status, redriven) = call(
        app,
        session,
        "POST",
        &format!("{queue}/jobs/redrive?api-version=1"),
        Some(json!({ "ids": [page["messages"][0]["id"]] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redriven}");
    assert_eq!(redriven, json!({ "dead_letter": "dlq", "moved": 1 }));
    let (call_id, batch) = next_call().await;
    assert_eq!(ns(&batch), [2], "{batch}");
    assert_eq!(batch["messages"][0]["attempts"], 1);
    answer(call_id, 200, json!({})).await;
    let (status, purged) = call(
        app,
        session,
        "POST",
        &format!("{queue}/dlq/purge?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{purged}");
    assert_eq!(purged["deleted"], 2);
    let (_, redriven) = call(
        app,
        session,
        "POST",
        &format!("{queue}/jobs/redrive?api-version=1"),
        Some(json!({})),
    )
    .await;
    assert_eq!(redriven["moved"], 0, "{redriven}");

    // A runner's signal (its bindings proxy sent a message) makes the dispatcher look at once;
    // the batch that waits for max_wait (3 s) goes out when it ends, not at a later pass.
    let refused = signals
        .queue_sent(bearer(
            QueueSentRequest {
                application: "nope".into(),
                environment: "production".into(),
                queues: vec!["jobs".into()],
            },
            &signal_token,
        ))
        .await;
    assert_eq!(refused.unwrap_err().code(), tonic::Code::InvalidArgument);
    let queues_db: AppDatabase = control
        .state
        .databases
        .app_database(application, "production", "opngw-queues")
        .await
        .unwrap()
        .unwrap();
    opngw_control::queues::send(
        &control.state,
        queues_db.database_id,
        "jobs",
        &[json!({ "id": "signalled", "body": "7b226e223a397d", "content_type": "json" })],
    )
    .await
    .unwrap();
    let sent = Instant::now();
    signals
        .queue_sent(bearer(
            QueueSentRequest {
                application: id.clone(),
                environment: "production".into(),
                queues: vec!["jobs".into()],
            },
            &signal_token,
        ))
        .await
        .unwrap();
    let (call_id, batch) = next_call().await;
    let waited = sent.elapsed();
    assert_eq!(ns(&batch), [9], "{batch}");
    assert!(
        waited >= Duration::from_millis(2_800) && waited < Duration::from_millis(3_800),
        "{waited:?}"
    );
    answer(call_id, 200, json!({})).await;

    // KV through the API: put, read, list by prefix, delete.
    let kv = format!("{base}/{id}/environments/production/kv");
    let (_, namespaces) = call(app, session, "GET", &format!("{kv}?api-version=1"), None).await;
    assert_eq!(namespaces["namespaces"][0]["name"], "config");
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{kv}/config/values/flags/beta?api-version=1"),
        Some(json!({ "text": "on", "metadata": { "by": "ann" }, "expiration_ttl": 3600 })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, value) = call(
        app,
        session,
        "GET",
        &format!("{kv}/config/values/flags/beta?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["text"], "on");
    assert_eq!(value["metadata"]["by"], "ann");
    let (_, keys) = call(
        app,
        session,
        "GET",
        &format!("{kv}/config/keys?prefix=flags/&api-version=1"),
        None,
    )
    .await;
    assert_eq!(keys["keys"][0]["name"], "flags/beta", "{keys}");
    assert_eq!(keys["list_complete"], true);
    // An absolute expiration (seconds since the epoch), as Workers KV takes it.
    let at = time::OffsetDateTime::now_utc().unix_timestamp() + 7200;
    let (status, _) = call(
        app,
        session,
        "PUT",
        &format!("{kv}/config/values/flags/until?api-version=1"),
        Some(json!({ "text": "on", "expiration": at })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, value) = call(
        app,
        session,
        "GET",
        &format!("{kv}/config/values/flags/until?api-version=1"),
        None,
    )
    .await;
    assert_eq!(value["expiration"], at, "{value}");
    for refused in [
        json!({ "text": "on", "expiration": at, "expiration_ttl": 3600 }),
        json!({ "text": "on", "expiration": at - 7170 }),
    ] {
        let (status, _) = call(
            app,
            session,
            "PUT",
            &format!("{kv}/config/values/flags/until?api-version=1"),
            Some(refused),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{kv}/config/values/flags/beta?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        app,
        session,
        "GET",
        &format!("{kv}/config/values/flags/beta?api-version=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// What a database node of agent 0.1.6 does with a received state (ADR-0120), by hand: a branch
/// without a file starts as a copy of its base (the base's file and WAL; nothing writes while
/// the test copies), then every database is served with the control plane's editor token.
async fn serve_databases(control: &Control, engine: &opngw_database::Databases, dir: &Path) {
    let state = control.state.databases.database_state().await.unwrap();
    let vault = control.state.vault.clone().unwrap();
    let file = |id: Uuid, suffix: &str| dir.join(format!("{}.db{suffix}", id.simple()));
    for (branch, base) in &state.branches {
        if !file(*branch, "").exists() && file(*base, "").exists() {
            for suffix in ["", "-wal"] {
                if file(*base, suffix).exists() {
                    std::fs::copy(file(*base, suffix), file(*branch, suffix)).unwrap();
                }
            }
        }
    }
    let mut specs = Vec::new();
    for (database, _) in &state.databases {
        let token = opngw_control::storage::editor_token(
            control.state.storage.as_ref(),
            &vault,
            database.id,
        )
        .await
        .unwrap();
        specs.push(opngw_database::DatabaseSpec {
            id: database.id,
            tenant: control.tenant,
            token_hashes: vec![opngw_database::token_hash(&token)],
            max_bytes: 16 << 20,
            restore: None,
        });
    }
    engine.sync(specs).await;
}

/// Runs SQL on a database as the control plane's editor; the rows of the last statement.
async fn sql(control: &Control, engine: &opngw_database::Databases, id: Uuid, sql: &str) -> Value {
    let vault = control.state.vault.clone().unwrap();
    let token = opngw_control::storage::editor_token(control.state.storage.as_ref(), &vault, id)
        .await
        .unwrap();
    let statements = sql
        .split(";\n")
        .filter(|s| !s.trim().is_empty())
        .map(|s| opngw_database::Statement {
            sql: s.to_owned(),
            params: Vec::new(),
        })
        .collect();
    let outcomes = engine.query(id, &token, statements).await.unwrap();
    json!(outcomes.last().unwrap().rows)
}

/// ADR-0120: a preview of an application with SQLite databases gets branches of the base
/// environment's databases (a copy, and by default the schema with the migration history); its
/// deployment waits for them; writes in the preview leave the base alone; the branches go with
/// the preview.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn previews_branch_their_sqlite_databases() {
    use opngw_control::store::AppDatabase;

    let dir = temp_dir("branches-sqlite");
    let files = dir.join("databases");
    let engine = opngw_database::Databases::open(&files, opngw_database::Limits::default())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let database = listener.local_addr().unwrap();
    let served = engine.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_database::router(served)).await;
    });
    let control = control_full(
        &dir,
        None,
        "http://127.0.0.1:9",
        Some(opngw_control::config::BindingsConfig {
            address: "127.0.0.1:9".into(),
            storage: "127.0.0.1:9".into(),
            database: database.to_string(),
            control: None,
            control_listen: None,
        }),
    )
    .await;
    let (app, session) = (&control.app, control.session.as_str());
    // The node that serves the copies runs an agent that makes them (agent 0.1.6 on).
    let node = data_node(app, session, "database").await;
    control.state.config.node_seen(node, "0.1.6").await.unwrap();
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  production: {{}}\n  preview:\n    pull_requests: true\nresources:\n  cache: {{ kind: sqlite, branch: copy }}\n  notes: {{ kind: sqlite }}\ncomponents:\n  worker:\n    kind: worker\n    image: ghcr.io/acme/shop@sha256:{}\n    env:\n      CACHE_URL: \"${{cache-url}}\"\n",
        "a".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application = Uuid::parse_str(&id).unwrap();
    let (status, body) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let workloads = runner.next().await;
    runner.report(&workloads, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            body["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let linked = |environment: &'static str, resource: &'static str| {
        let state = Arc::clone(&control.state);
        async move {
            let found: Option<AppDatabase> = state
                .databases
                .app_database(application, environment, resource)
                .await
                .unwrap();
            found.map(|d| d.database_id)
        }
    };
    let (cache, notes) = (
        linked("production", "cache").await.unwrap(),
        linked("production", "notes").await.unwrap(),
    );
    serve_databases(&control, &engine, &files).await;
    sql(
        &control,
        &engine,
        cache,
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);\n\
         INSERT INTO users (email) VALUES ('a@example.com'), ('b@example.com')",
    )
    .await;
    sql(
        &control,
        &engine,
        notes,
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);\n\
         CREATE INDEX notes_body ON notes (body);\n\
         CREATE VIEW short AS SELECT id FROM notes WHERE length(body) < 10;\n\
         CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY, name TEXT, applied_at TEXT);\n\
         INSERT INTO notes (body) VALUES ('personal data');\n\
         INSERT INTO d1_migrations (name, applied_at) VALUES ('0001_notes.sql', '2026-12-01')",
    )
    .await;

    // The preview, opened by hand: its deployment waits for the branches.
    let previews = format!("{base}/{id}/previews/7?api-version=1");
    let (status, preview) = call(
        app,
        session,
        "PUT",
        &previews,
        Some(json!({ "branch": "feature", "title": "Feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{preview}");
    assert_eq!(preview["environment"], "preview-pr-7");
    let preview_path = format!(
        "{base}/{id}/deployments/{}?api-version=1",
        preview["id"].as_str().unwrap()
    );
    let environments = format!("{base}/{id}/environments?api-version=1");
    let (_, listed) = call(app, session, "GET", &environments, None).await;
    let view = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "preview-pr-7")
        .unwrap()
        .clone();
    assert_eq!(view["kind"], "preview");
    let branches = view["databases"].as_array().unwrap();
    assert_eq!(branches.len(), 2, "{view}");
    assert_eq!(branches[0]["resource"], "cache");
    assert_eq!(branches[0]["mode"], "copy");
    assert_eq!(branches[0]["source_environment"], "production");
    assert_eq!(branches[1]["mode"], "schema");
    assert!(branches.iter().all(|b| b["status"] == "pending"), "{view}");
    let (branch_cache, branch_notes) = (
        linked("preview-pr-7", "cache").await.unwrap(),
        linked("preview-pr-7", "notes").await.unwrap(),
    );
    assert_ne!(branch_cache, cache);
    // The nodes learn which database a branch copies; a schema branch starts empty.
    let state = control.state.databases.database_state().await.unwrap();
    assert_eq!(state.branches.get(&branch_cache), Some(&cache));
    assert!(!state.branches.contains_key(&branch_notes));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, waiting) = call(app, session, "GET", &preview_path, None).await;
    assert_eq!(waiting["status"], "pending", "{waiting}");

    // Once the node serves them, the schema is copied and the deployment goes on.
    serve_databases(&control, &engine, &files).await;
    let workloads = loop {
        let workloads = runner.next().await;
        if workloads
            .iter()
            .any(|w| w.env["CACHE_URL"].contains(&branch_cache.to_string()))
        {
            break workloads;
        }
    };
    runner.report(&workloads, "running").await;
    deployment_status(&control, &preview_path, "succeeded").await;
    let (_, listed) = call(app, session, "GET", &environments, None).await;
    let view = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "preview-pr-7")
        .unwrap()
        .clone();
    assert!(
        view["databases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["status"] == "ready" && b["branched_at"].is_string()),
        "{view}"
    );
    assert_eq!(
        sql(
            &control,
            &engine,
            branch_cache,
            "SELECT email FROM users ORDER BY id"
        )
        .await,
        json!([["a@example.com"], ["b@example.com"]])
    );
    // Schema: tables, index and view, the migration history, no other rows.
    assert_eq!(
        sql(
            &control,
            &engine,
            branch_notes,
            "SELECT count(*) FROM notes"
        )
        .await,
        json!([[0]])
    );
    assert_eq!(
        sql(
            &control,
            &engine,
            branch_notes,
            "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        .await,
        json!([
            ["table", "d1_migrations"],
            ["table", "notes"],
            ["index", "notes_body"],
            ["view", "short"]
        ])
    );
    assert_eq!(
        sql(
            &control,
            &engine,
            branch_notes,
            "SELECT name, applied_at FROM d1_migrations"
        )
        .await,
        json!([["0001_notes.sql", "2026-12-01"]])
    );

    // Writes in the preview leave the base alone.
    sql(
        &control,
        &engine,
        branch_cache,
        "INSERT INTO users (email) VALUES ('preview@example.com');\nDELETE FROM users WHERE id = 1",
    )
    .await;
    assert_eq!(
        sql(
            &control,
            &engine,
            cache,
            "SELECT email FROM users ORDER BY id"
        )
        .await,
        json!([["a@example.com"], ["b@example.com"]])
    );

    // Removing the preview removes its databases; the base's stay.
    let (status, _) = call(app, session, "DELETE", &previews, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(linked("preview-pr-7", "cache").await.is_none());
    assert!(linked("preview-pr-7", "notes").await.is_none());
    let state = control.state.databases.database_state().await.unwrap();
    let ids: Vec<Uuid> = state.databases.iter().map(|(d, _)| d.id).collect();
    assert!(ids.contains(&cache) && ids.contains(&notes));
    assert!(!ids.contains(&branch_cache) && !ids.contains(&branch_notes));
    assert!(state.branches.is_empty());
    serve_databases(&control, &engine, &files).await;
    assert!(!files.join(format!("{}.db", branch_cache.simple())).exists());
    assert!(files.join(format!("{}.db", cache.simple())).exists());
    let (_, listed) = call(app, session, "GET", &environments, None).await;
    assert!(
        !listed
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "preview-pr-7")
    );
}

/// ADR-0127: a bucket's managed URL and a custom domain serve `GET` and `HEAD` of its objects
/// through the gateway, signed with the bucket's read key; nothing else reaches the bucket.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn public_buckets_serve_objects_through_the_gateway() {
    use opngw_database::backup::ObjectStore as _;

    let dir = temp_dir("public-buckets");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage_addr = listener.local_addr().unwrap();
    let control = control_full(
        &dir,
        None,
        "http://127.0.0.1:9",
        Some(opngw_control::config::BindingsConfig {
            address: "127.0.0.1:9".into(),
            storage: storage_addr.to_string(),
            database: "127.0.0.1:9".into(),
            control: None,
            control_listen: None,
        }),
    )
    .await;
    let (app, session) = (&control.app, control.session.as_str());

    // A storage node that takes the installation's buckets and keys every 100 ms.
    let storage = opngw_storage::Storage::open(&dir.join("storage"))
        .await
        .unwrap();
    let synced = storage.clone();
    let state = Arc::clone(&control.state);
    tokio::spawn(async move {
        let vault = state.vault.clone().unwrap();
        loop {
            if let Ok(opened) =
                opngw_control::storage::opened(state.storage.as_ref(), &vault, None).await
            {
                let buckets = opened
                    .buckets
                    .into_iter()
                    .map(|b| opngw_storage::Bucket {
                        id: Uuid::parse_str(&b.id).unwrap(),
                        tenant: Uuid::parse_str(&b.tenant).unwrap(),
                        key: b.data_key.as_slice().try_into().unwrap(),
                        chunk_key: b.chunk_key.as_slice().try_into().unwrap(),
                        chunks: b.chunks,
                        name: b.name,
                    })
                    .collect();
                let keys = opened
                    .keys
                    .into_iter()
                    .map(|k| opngw_storage::AccessKey {
                        tenant: Uuid::parse_str(&k.tenant).unwrap(),
                        buckets: if k.all_buckets { Vec::new() } else { k.buckets },
                        write: k.write,
                        id: k.id,
                        secret: k.secret,
                    })
                    .collect();
                let _ = synced.sync(buckets, keys).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, opngw_storage::s3::router(storage)).await;
    });

    // A bucket with one object, written with an ordinary access key.
    let base = format!("/api/v1/tenants/{}/storage", control.tenant);
    let (status, bucket) = call(
        app,
        session,
        "POST",
        &format!("{base}/buckets"),
        Some(json!({ "name": "site" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bucket}");
    let bucket_id = Uuid::parse_str(bucket["id"].as_str().unwrap()).unwrap();
    let (status, key) = call(
        app,
        session,
        "POST",
        &format!("{base}/keys"),
        Some(json!({ "name": "writer", "write": true, "buckets": ["site"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let writer = opngw_database::s3::S3Store::new(opngw_database::s3::S3Config {
        endpoint: format!("http://{storage_addr}"),
        bucket: "site".into(),
        region: "auto".into(),
        access_key_id: key["id"].as_str().unwrap().into(),
        secret_access_key: key["secret"].as_str().unwrap().into(),
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match writer
            .put("docs/hello world.txt", b"hello public".to_vec())
            .await
        {
            Ok(()) => break,
            Err(err) => {
                assert!(Instant::now() < deadline, "upload failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    // Private until the managed URL is on: no read key for anyone.
    let managed = format!("{base}/buckets/site/domains/managed");
    let (status, view) = call(app, session, "GET", &managed, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["enabled"], false);
    assert!(view["url"].is_null());
    let host = format!("{}.pub.example.com", bucket_id.simple());
    assert_eq!(view["domain"], host.as_str());
    let public_key = opngw_control::storage::public_key_id(bucket_id);
    let keys = |state: &opngw_control::store::StorageState| state.public.clone();
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(keys(&state), Vec::<Uuid>::new());

    // The gateway.
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": "gw-1", "role": "gateway" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let gw = gateway(
        &dir,
        &control,
        node["signing_key"].as_str().unwrap(),
        node["token"].as_str().unwrap(),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while ready(&gw).await != StatusCode::OK {
        assert!(Instant::now() < deadline, "gateway not ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let at = |host: String, method: &'static str, path: &'static str| {
        let gw = &gw;
        async move { send_gw(gw, method, path, &[("host", host.as_str())], Vec::new()).await }
    };
    assert_eq!(
        at(host.clone(), "GET", "/docs/hello%20world.txt").await.0,
        StatusCode::NOT_FOUND,
        "no route while private"
    );

    let (status, view) = call(
        app,
        session,
        "PUT",
        &managed,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["url"], format!("https://{host}").as_str());
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(keys(&state), [bucket_id]);
    let opened = opngw_control::storage::opened(
        control.state.storage.as_ref(),
        control.state.vault.as_deref().unwrap(),
        None,
    )
    .await
    .unwrap();
    let read_key = opened.keys.iter().find(|k| k.id == public_key).unwrap();
    assert!(!read_key.write && !read_key.all_buckets);
    assert_eq!(read_key.buckets, ["site"]);

    // Reads of objects pass (the gateway fetched the key's secret over the sync API).
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, body) = at(host.clone(), "GET", "/docs/hello%20world.txt").await;
        if status == StatusCode::OK {
            assert_eq!(body, "hello public");
            break;
        }
        assert!(Instant::now() < deadline, "not served: {status} {body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (status, headers, body) = at(host.clone(), "HEAD", "/docs/hello%20world.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "");
    assert_eq!(headers["content-length"], "12");
    let (status, _, body) = send_gw(
        &gw,
        "GET",
        "/docs/hello%20world.txt",
        &[("host", host.as_str()), ("range", "bytes=0-4")],
        Vec::new(),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::PARTIAL_CONTENT, "hello")
    );
    // S3 sub-resources are dropped with the query: still the object, never a listing.
    let (status, _, body) = at(host.clone(), "GET", "/docs/hello%20world.txt?list-type=2").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "hello public"));
    // Client credentials are replaced, not forwarded.
    let (status, _, _) = send_gw(
        &gw,
        "GET",
        "/docs/hello%20world.txt",
        &[
            ("host", host.as_str()),
            ("authorization", "AWS4-HMAC-SHA256 bogus"),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        at(host.clone(), "GET", "/docs/missing.txt").await.0,
        StatusCode::NOT_FOUND
    );

    // No listing, no writes.
    let (status, _, body) = at(host.clone(), "GET", "/").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("not_found"), "{body}");
    let (status, _, body) = at(host.clone(), "GET", "/?list-type=2").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    for method in ["PUT", "POST", "DELETE"] {
        let (status, headers, _) = send_gw(
            &gw,
            method,
            "/docs/hello%20world.txt",
            &[("host", host.as_str())],
            b"overwrite".to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(headers["allow"], "GET, HEAD");
    }
    assert_eq!(
        writer.get("docs/hello world.txt").await.unwrap().unwrap(),
        b"hello public"
    );

    // A custom domain: pending until its TXT record is found, then served with its own settings.
    let custom = format!("{base}/buckets/site/domains/custom");
    let (status, domain) = call(
        app,
        session,
        "POST",
        &custom,
        Some(json!({ "domain": "Assets.Example.ORG", "min_tls": "1.3",
                     "cache": { "enabled": true, "default_ttl_seconds": 60 } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert_eq!(domain["domain"], "assets.example.org");
    assert_eq!(domain["status"], "pending");
    let record = domain["verification"]["record_name"].as_str().unwrap();
    assert_eq!(record, "_opngw-verification.assets.example.org");
    for (input, refused) in [
        (
            json!({ "domain": "*.example.org" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "domain": "assets.example.org" }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "domain": "x.pub.example.com" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "domain": "b.example.org", "min_tls": "1.0" }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            call(app, session, "POST", &custom, Some(input)).await.0,
            refused
        );
    }
    let verify = format!("{custom}/assets.example.org/verify");
    assert_eq!(
        call(app, session, "POST", &verify, None).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    control.dns.set(
        record,
        &[domain["verification"]["record_value"].as_str().unwrap()],
    );
    let (status, domain) = call(app, session, "POST", &verify, None).await;
    assert_eq!(status, StatusCode::OK, "{domain}");
    assert_eq!(domain["status"], "active");
    assert!(domain["verification"].is_null());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, body) = at(
            "assets.example.org".into(),
            "GET",
            "/docs/hello%20world.txt",
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(body, "hello public", "TLS 1.3 meets the minimum");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "custom domain not served: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (status, list) = call(app, session, "GET", &custom, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["domains"][0]["cache"]["enabled"], true);

    // Off again: the managed URL is gone, the domain keeps the bucket public; without the domain
    // the read key is gone as well.
    let (status, _) = call(
        app,
        session,
        "PUT",
        &managed,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deadline = Instant::now() + Duration::from_secs(10);
    while at(host.clone(), "GET", "/docs/hello%20world.txt").await.0 != StatusCode::NOT_FOUND {
        assert!(Instant::now() < deadline, "managed URL still served");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(keys(&state), [bucket_id]);
    let (status, _) = call(
        app,
        session,
        "DELETE",
        &format!("{custom}/assets.example.org"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let state = control.state.storage.storage_state().await.unwrap();
    assert_eq!(keys(&state), Vec::<Uuid>::new());
    assert!(
        opngw_control::public_buckets::gateway_secret(
            &control.state,
            &opngw_control::storage::public_secret_id(bucket_id)
        )
        .await
        .unwrap()
        .is_none(),
        "private buckets hand out no read key"
    );
}

/// ADR-0134 §2: a Durable Object class moved from another application keeps that application's
/// unique key; the first deployment waits until the source no longer runs the class and has a
/// backup taken after that, then carries the import until the runner reports it.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn durable_object_classes_move_between_applications() {
    use opngw_proto::runner::{ObjectBackupReport, ObjectBackupsRequest, ObjectRestoreReport};

    let dir = temp_dir("object-transfers");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join_as(&dir, &control, "0.1.6").await;
    let base = format!("/api/tenants/{}/applications", control.tenant);
    let image = format!("ghcr.io/acme/chat@sha256:{}", "c".repeat(64));
    let manifest = |name: &str, resources: &str| {
        format!(
            "version: 1\nname: {name}\ncomponents:\n  chat:\n    kind: isolate\n    image: {image}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n{resources}"
        )
    };
    let create = async |text: String| {
        let (status, created) = call(
            app,
            session,
            "POST",
            &format!("{base}?api-version=1"),
            Some(json!({ "manifest": text })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["id"].as_str().unwrap().to_owned()
    };
    let deploy = async |id: &str| {
        call(
            app,
            session,
            "POST",
            &format!("{base}/{id}/deployments?api-version=1"),
            Some(json!({ "environment": "production" })),
        )
        .await
    };
    let old = create(manifest(
        "old-chat",
        "resources:\n  rooms: { kind: durable_object, class_name: ChatRoom, component: chat }\n",
    ))
    .await;
    let (status, first) = deploy(&old).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{old}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    let chat = create(manifest(
        "chat",
        "resources:\n  rooms: { kind: durable_object, class_name: Room, component: chat, application: old-chat, storage_class: ChatRoom }\n",
    ))
    .await;
    // The source still runs the class.
    let (status, refused) = deploy(&chat).await;
    assert_ne!(status, StatusCode::CREATED);
    assert!(
        refused.to_string().contains("still runs class ChatRoom"),
        "{refused}"
    );

    // The source without the class: a backup of it is requested first.
    let (status, updated) = call(
        app,
        session,
        "PUT",
        &format!("{base}/{old}?api-version=1"),
        Some(json!({ "manifest": manifest("old-chat", "") })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    let (status, second) = deploy(&old).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let services = runner.next().await;
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{old}/deployments/{}?api-version=1",
            second["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    let (status, waiting) = deploy(&chat).await;
    assert_ne!(status, StatusCode::CREATED);
    assert!(
        waiting.to_string().contains("waiting for a backup"),
        "{waiting}"
    );
    let backups = async |runner: &mut FakeRunner,
                         reports: Vec<ObjectBackupReport>,
                         restores: Vec<ObjectRestoreReport>| {
        runner
            .client
            .object_backups(bearer(
                ObjectBackupsRequest { reports, restores },
                &runner.token,
            ))
            .await
            .unwrap()
            .into_inner()
            .due
    };
    let due = backups(&mut runner, Vec::new(), Vec::new()).await;
    let asked = due.iter().find(|d| d.application == old).unwrap();
    assert_ne!(asked.request, "");
    let taken = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 60_000;
    backups(
        &mut runner,
        vec![ObjectBackupReport {
            application: old.clone(),
            environment: "production".into(),
            request: asked.request.clone(),
            backup: taken.to_string(),
            files: 2,
            bytes: 8192,
            uploaded_bytes: 8192,
            error: String::new(),
            removed: Vec::new(),
        }],
        Vec::new(),
    )
    .await;

    // Now the import is carried, under the source's key.
    let (status, third) = deploy(&chat).await;
    assert_eq!(status, StatusCode::CREATED, "{third}");
    let services = runner.next().await;
    let key = format!("{old}-production-ChatRoom");
    let host = services
        .iter()
        .find(|w| w.application == chat && w.component == "chat")
        .unwrap();
    let imports: serde_json::Value =
        serde_json::from_str(&host.env["OPNGW_OBJECTS_IMPORT"]).unwrap();
    assert_eq!(imports[0]["key"], key.as_str());
    assert_eq!(imports[0]["backup"], taken.to_string().as_str());
    assert_eq!(
        imports[0]["source"],
        format!("{}/{old}/production", control.tenant).as_str()
    );
    assert!(host.env["OPNGW_BINDINGS"].contains(&format!("\"unique_key\":\"{key}\"")));
    runner.report_at(&services, "healthy", "127.0.0.1:9").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{chat}/deployments/{}?api-version=1",
            third["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;
    // Applied: later deployments no longer carry it.
    backups(
        &mut runner,
        Vec::new(),
        vec![ObjectRestoreReport {
            application: chat.clone(),
            environment: "production".into(),
            id: imports[0]["id"].as_str().unwrap().to_owned(),
            error: String::new(),
            files: 2,
        }],
    )
    .await;
    let (status, fourth) = deploy(&chat).await;
    assert_eq!(status, StatusCode::CREATED, "{fourth}");
    let services = runner.next().await;
    let host = services
        .iter()
        .find(|w| w.application == chat && w.component == "chat")
        .unwrap();
    assert!(!host.env.contains_key("OPNGW_OBJECTS_IMPORT"));
    assert!(host.env["OPNGW_BINDINGS"].contains(&format!("\"unique_key\":\"{key}\"")));
}

/// ADR-0124 §10: `opngw dev --remote` sends binding calls to
/// `…/environments/{env}/bindings/v1/{rest}`; the control plane checks the deploy permission and
/// `production`'s explicit name, relays each call over the runner's `BindingCalls` stream to the
/// runner of the live deployment and passes its proxy's answer back (status, headers, body), every
/// error with its code in `x-opngw-error`, every call audited.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dev_remote_binding_calls_reach_the_environments_runner() {
    use opngw_proto::runner::{BindingCallAnswer, BindingCallsRequest, BindingHeader};

    let dir = temp_dir("devremote");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  staging: {{ branch: staging }}\n  production: {{}}\ncomponents:\n  web:\n    kind: worker\n    image: ghcr.io/acme/web@sha256:{}\n",
        "e".repeat(64)
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, first) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "staging" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let services = runner.next().await;
    assert_eq!(services.len(), 1);
    runner.report(&services, "running").await;
    deployment_status(
        &control,
        &format!(
            "{base}/{id}/deployments/{}?api-version=1",
            first["id"].as_str().unwrap()
        ),
        "succeeded",
    )
    .await;

    // The CLI's request: `/api/v1/…/bindings/v1/{rest}`, its own headers and body.
    let relay = format!(
        "/api/v1/tenants/{}/applications/{id}/environments",
        control.tenant
    );
    let send = |method: &'static str,
                path: String,
                headers: Vec<(&'static str, &'static str)>,
                body: Vec<u8>| {
        let app = app.clone();
        let session = session.to_owned();
        async move {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("cookie", format!("{SESSION_COOKIE}={session}"))
                .header("origin", ORIGIN);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            let response = app
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, bytes)
        }
    };
    let code = |headers: &hyper::HeaderMap| {
        headers
            .get("x-opngw-error")
            .map(|v| v.to_str().unwrap().to_owned())
    };

    // No runner stream yet: 503 with a code, never a bare 404.
    let (status, headers, _) = send(
        "GET",
        format!("{relay}/staging/bindings/v1/bindings"),
        vec![],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code(&headers).as_deref(), Some("runner_unavailable"));

    let mut calls = runner
        .client
        .binding_calls(bearer(BindingCallsRequest {}, &runner.token))
        .await
        .unwrap()
        .into_inner();
    let mut next_call = async || {
        tokio::time::timeout(Duration::from_secs(10), calls.message())
            .await
            .expect("a call in time")
            .unwrap()
            .unwrap()
    };

    // A call goes to the runner with method, path, query (without api-version), headers and
    // body; the proxy's status, headers and body come back.
    let pending = tokio::spawn(send(
        "PUT",
        format!(
            "/api/tenants/{}/applications/{id}/environments/staging/bindings/v1/kv/cache/values/a?api-version=1&expiration_ttl=60",
            control.tenant
        ),
        vec![
            ("content-type", "application/octet-stream"),
            ("x-opngw-session", "s1"),
        ],
        b"hello".to_vec(),
    ));
    let relayed = next_call().await;
    assert_eq!(relayed.application, application.to_string());
    assert_eq!(relayed.environment, "staging");
    assert_eq!(relayed.method, "PUT");
    assert_eq!(relayed.path, "/v1/kv/cache/values/a?expiration_ttl=60");
    assert_eq!(relayed.body, b"hello");
    assert!(relayed.timeout_ms >= 30_000);
    let names: Vec<&str> = relayed.headers.iter().map(|h| h.name.as_str()).collect();
    assert!(names.contains(&"content-type"), "{names:?}");
    assert!(names.contains(&"x-opngw-session"), "{names:?}");
    assert!(!names.contains(&"cookie"), "{names:?}");
    assert!(!names.contains(&"origin"), "{names:?}");
    runner
        .client
        .binding_call_result(bearer(
            BindingCallAnswer {
                id: relayed.id.clone(),
                status: 201,
                headers: vec![
                    BindingHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    },
                    BindingHeader {
                        name: "etag".into(),
                        value: "\"v1\"".into(),
                    },
                ],
                body: br#"{"ok":true}"#.to_vec(),
                error: String::new(),
                duration_ms: 1.0,
            },
            &runner.token,
        ))
        .await
        .unwrap();
    let (status, headers, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(headers["etag"], "\"v1\"");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(&body[..], br#"{"ok":true}"#);

    // The runner's errors keep their codes.
    let pending = tokio::spawn(send(
        "GET",
        format!("{relay}/staging/bindings/v1/bindings"),
        vec![],
        vec![],
    ));
    let relayed = next_call().await;
    assert_eq!(relayed.path, "/v1/bindings");
    runner
        .client
        .binding_call_result(bearer(
            BindingCallAnswer {
                id: relayed.id,
                error: "not_bound".into(),
                ..BindingCallAnswer::default()
            },
            &runner.token,
        ))
        .await
        .unwrap();
    let (status, headers, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(code(&headers).as_deref(), Some("not_bound"));

    // Durable Objects, containers and the PostgreSQL accessor stay local; bodies have 4 MiB.
    for rest in ["objects/ROOMS/x", "containers/x", "postgres/db"] {
        let (status, headers, _) = send(
            "GET",
            format!("{relay}/staging/bindings/v1/{rest}"),
            vec![],
            vec![],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{rest}");
        assert_eq!(code(&headers).as_deref(), Some("not_supported"));
    }
    let (status, headers, _) = send(
        "POST",
        format!("{relay}/staging/bindings/v1/queue/jobs/messages"),
        vec![],
        vec![0; (4 << 20) + 1],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(code(&headers).as_deref(), Some("too_large"));

    // production only when named; an environment without a live deployment is a conflict; an
    // unknown application a 404 with a code.
    let (status, headers, _) = send(
        "GET",
        format!("{relay}/production/bindings/v1/bindings"),
        vec![],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&headers).as_deref(), Some("production_not_named"));
    let (status, headers, _) = send(
        "GET",
        format!("{relay}/production/bindings/v1/bindings"),
        vec![("x-opngw-allow-production", "1")],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(code(&headers).as_deref(), Some("not_deployed"));
    let (status, headers, _) = send(
        "GET",
        format!(
            "/api/v1/tenants/{}/applications/{}/environments/staging/bindings/v1/bindings",
            control.tenant,
            Uuid::new_v4()
        ),
        vec![],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(code(&headers).as_deref(), Some("not_found"));
    // A console session only from the console's origin, even for GET.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{relay}/staging/bindings/v1/bindings"))
                .header("cookie", format!("{SESSION_COOKIE}={session}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(code(response.headers()).as_deref(), Some("csrf"));

    // Audited by binding, with the outcome.
    let (_, audit) = call(
        app,
        session,
        "GET",
        &format!("/api/v1/tenants/{}/audit", control.tenant),
        None,
    )
    .await;
    let audit = audit.to_string();
    assert!(audit.contains("application.binding_call"), "{audit}");
    assert!(
        audit.contains(&format!("application:{id}/staging/bindings/kv/cache")),
        "{audit}"
    );
    assert!(!audit.contains("hello"), "{audit}");
}

/// An approved storage or database node, which the deployment preflight asks for (ADR-0166 §4).
async fn data_node(app: &axum::Router, session: &str, role: &str) -> Uuid {
    let (status, node) = call(
        app,
        session,
        "POST",
        "/api/v1/nodes",
        Some(json!({ "name": format!("{role}-1"), "role": role })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    Uuid::parse_str(node["node"]["id"].as_str().unwrap()).unwrap()
}

/// Lets `instant-acme` talk to the router directly; the host in ACME URLs is ignored.
struct RouterClient(axum::Router);

impl instant_acme::HttpClient for RouterClient {
    fn request(
        &self,
        request: Request<instant_acme::BodyWrapper<bytes::Bytes>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<instant_acme::BytesResponse, instant_acme::Error>,
                > + Send,
        >,
    > {
        let app = self.0.clone();
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            parts.uri = parts
                .uri
                .path_and_query()
                .unwrap()
                .as_str()
                .parse()
                .unwrap();
            let response = app
                .oneshot(Request::from_parts(parts, Body::new(body)))
                .await
                .unwrap();
            Ok(instant_acme::BytesResponse::from(response))
        })
    }
}

fn acme_account(app: &axum::Router) -> instant_acme::AccountBuilder {
    instant_acme::Account::builder_with_http(Box::new(RouterClient(app.clone())))
}

const NEW_ACCOUNT: instant_acme::NewAccount<'static> = instant_acme::NewAccount {
    contact: &[],
    terms_of_service_agreed: true,
    only_return_existing: false,
};

/// The production environment's ACME key, from its sealed secret.
async fn acme_hmac(state: &AppState, application: Uuid) -> Vec<u8> {
    let (sealed, _) = state
        .hosting
        .app_secret_value(application, "production", "opngw-acme-eab-hmac")
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("generated at deployment"));
    let text = opngw_control::hosting::open_secret(
        state.vault.as_ref().unwrap(),
        application,
        "production",
        "opngw-acme-eab-hmac",
        &sealed,
    )
    .unwrap();
    base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, text).unwrap()
}

/// `acme: true` (ADR-0162 §3): one key per environment, passed only to the components that ask,
/// its HMAC never shown; orders only for the environment's own `.internal` names, issued by the
/// workload CA; rotation keeps the old key for its grace, revocation ends it at once.
#[tokio::test]
async fn environment_acme_keys_issue_only_the_environments_internal_names() {
    use instant_acme::{ExternalAccountKey, Identifier, NewOrder, OrderStatus, RetryPolicy};

    let dir = temp_dir("acme-environment");
    let control = control(&dir).await;
    let (app, session) = (&control.app, control.session.as_str());
    let (status, pki) = call(app, session, "POST", "/api/v1/pki/setup", None).await;
    assert_eq!(status, StatusCode::CREATED, "{pki}");
    let (_stop, stop_rx) = watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(
        Arc::clone(&control.state),
        stop_rx,
    ));
    let mut runner = FakeRunner::join(&dir, &control).await;

    let base = format!("/api/tenants/{}/applications", control.tenant);
    let image = |c: char| format!("ghcr.io/acme/x@sha256:{}", c.to_string().repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: {}\n    port: 8080\n    acme: true\n  web:\n    kind: api\n    image: {}\n    port: 3000\nenvironments:\n  production: {{}}\n  staging: {{ branch: staging }}\n",
        image('a'),
        image('b')
    );
    let (status, created) = call(
        app,
        session,
        "POST",
        &format!("{base}?api-version=1"),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let application: Uuid = id.parse().unwrap();
    let (status, deployed) = call(
        app,
        session,
        "POST",
        &format!("{base}/{id}/deployments?api-version=1"),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");
    let services = runner.next().await;
    let api = services.iter().find(|w| w.component == "api").unwrap();
    let web = services.iter().find(|w| w.component == "web").unwrap();
    // Only the component that asks gets the key; the HMAC is a secret, never a variable.
    let directory = api.env["OPNGW_ACME_DIRECTORY"].clone();
    assert_eq!(
        directory,
        format!("https://control.example/acme/{}/directory", control.tenant)
    );
    let kid = api.env["OPNGW_ACME_EAB_KID"].clone();
    assert_eq!(api.secrets["OPNGW_ACME_EAB_HMAC"], "opngw-acme-eab-hmac");
    for key in ["OPNGW_ACME_DIRECTORY", "OPNGW_ACME_EAB_KID"] {
        assert!(!web.env.contains_key(key), "{key}");
    }
    assert!(!web.secrets.contains_key("OPNGW_ACME_EAB_HMAC"));

    // The key's view names it, never its HMAC.
    let key_path = format!(
        "/api/v1/tenants/{}/applications/{id}/environments/production/acme-key",
        control.tenant
    );
    let (status, view) = call(app, session, "GET", &key_path, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["keys"][0]["id"], kid.as_str());
    assert_eq!(view["keys"][0]["environment"], "production");
    assert!(!view.to_string().contains("hmac"), "{view}");

    let secret = acme_hmac(&control.state, application).await;
    let encoded =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &secret);
    for workload in [api, web] {
        assert!(
            !workload.env.values().any(|v| v.contains(&encoded)),
            "the HMAC is no variable"
        );
    }
    let acme = opngw_control::acme_server::router().with_state(Arc::clone(&control.state));
    let (account, _) = acme_account(&acme)
        .create(
            &NEW_ACCOUNT,
            directory.clone(),
            Some(&ExternalAccountKey::new(kid.clone(), &secret)),
        )
        .await
        .unwrap();
    // Neither another environment's names, nor the short forms, nor the tenant's targets.
    for name in [
        "api.staging.shop.internal",
        "api.shop.internal",
        "api",
        "web.production.other.internal",
    ] {
        let refused = account
            .new_order(&NewOrder::new(&[Identifier::Dns(name.into())]))
            .await;
        assert!(refused.is_err(), "{name}");
    }
    let names = [
        Identifier::Dns("api.production.shop.internal".into()),
        Identifier::Dns("web.production.shop.internal".into()),
    ];
    let mut order = account.new_order(&NewOrder::new(&names)).await.unwrap();
    let retries = RetryPolicy::new().timeout(Duration::from_secs(5));
    assert_eq!(
        order.poll_ready(&retries).await.unwrap(),
        OrderStatus::Ready
    );
    order.finalize().await.unwrap();
    let chain_pem = order.poll_certificate(&retries).await.unwrap();
    let chain: Vec<_> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let (_, ca) = x509_parser::parse_x509_certificate(&chain[1]).unwrap();
    assert!(
        ca.subject().to_string().contains("opngw workload CA"),
        "issued by the workload CA: {}",
        ca.subject()
    );

    // Rotation: a new key; the old one keeps working through its grace, then it is gone.
    let (status, rotated) = call(
        app,
        session,
        "POST",
        &format!("{key_path}/rotate"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let new_kid = rotated["key"]["id"].as_str().unwrap().to_owned();
    assert_ne!(new_kid, kid);
    assert!(!rotated.to_string().contains("hmac"), "{rotated}");
    let (_, view) = call(app, session, "GET", &key_path, None).await;
    assert_eq!(view["keys"][0]["id"], new_kid.as_str());
    assert_eq!(view["keys"][1]["id"], kid.as_str());
    assert!(view["keys"][1]["retire_at"].is_string());
    let one = [Identifier::Dns("api.production.shop.internal".into())];
    assert!(account.new_order(&NewOrder::new(&one)).await.is_ok());
    let (renewed, _) = acme_account(&acme)
        .create(
            &NEW_ACCOUNT,
            directory.clone(),
            Some(&ExternalAccountKey::new(
                new_kid.clone(),
                &acme_hmac(&control.state, application).await,
            )),
        )
        .await
        .unwrap();
    assert!(renewed.new_order(&NewOrder::new(&one)).await.is_ok());
    let purged = control
        .state
        .acme_server
        .purge_retired_eab_keys(clock::now() + time::Duration::hours(25))
        .await
        .unwrap();
    assert_eq!(purged, 1);
    assert!(account.new_order(&NewOrder::new(&one)).await.is_err());
    assert!(renewed.new_order(&NewOrder::new(&one)).await.is_ok());

    // Revocation ends the key at once and removes its secret.
    let (status, _) = call(app, session, "DELETE", &key_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(renewed.new_order(&NewOrder::new(&one)).await.is_err());
    let (_, view) = call(app, session, "GET", &key_path, None).await;
    assert_eq!(view["keys"], json!([]));
    assert!(
        control
            .state
            .hosting
            .app_secret_value(application, "production", "opngw-acme-eab-hmac")
            .await
            .unwrap()
            .is_none()
    );
    let (status, _) = call(app, session, "DELETE", &key_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
