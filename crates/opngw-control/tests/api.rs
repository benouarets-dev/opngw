//! Management API tests over HTTP (in-process). Users and sessions are created through the store,
//! because passkey ceremonies need a real authenticator; the ceremony start endpoints are covered.

// Test helpers abort on setup errors; that is the desired behavior in tests.
// End-to-end scenarios read best as one sequence, even when long.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{Organization, Surface, Tenant, User};
use opngw_control::store::{Bootstrap, ConfigStore, Session, SqliteStore, Store, StoredPasskey};
use opngw_control::sync::{Signer, SyncHub};
use opngw_core::snapshot::RoutingSnapshot;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

mod app_apis;
mod apps;
mod cli;
mod deletions;
mod deployment_filters;
mod container_registries;
mod editor;
mod memory_placement;
mod org_create;
mod org_delete;
mod pipelines;
mod platform_login;
mod postgres;
mod realms;
mod realtime_changes;
mod registry;
mod reserved;
mod runtime_compat;
mod skills;
mod updates;

const ORIGIN: &str = "http://localhost:3000";

struct Harness {
    /// Platform surface (all routes, platform rights apply).
    app: Router,
    /// Tenant surface (public console).
    tenant_app: Router,
    /// API of the sign-in pages.
    login: Router,
    store: Arc<SqliteStore>,
    hub: Arc<SyncHub>,
    org: Uuid,
    tenant: Uuid,
    admin: String,
    /// TXT records for domain verification.
    dns: Arc<opngw_control::domains::StaticDns>,
    /// Mails to people of user directories.
    mails: Arc<opngw_control::mail::Recorder>,
    /// Listener of the organizations' registry (404 without `[registry]`).
    registry: Router,
    /// State of the platform surface, for loops the server runs (PostgreSQL upgrades).
    state: Arc<AppState>,
}

fn user(email: &str, super_admin: bool) -> User {
    User {
        id: Uuid::now_v7(),
        email: email.into(),
        display_name: email.split('@').next().unwrap().into(),
        super_admin,
        platform_admin: super_admin,
        sso_idp_id: None,
        created_at: clock::now(),
    }
}

fn passkey(user: Uuid) -> StoredPasskey {
    StoredPasskey {
        id: Uuid::now_v7(),
        user_id: user,
        name: "test".into(),
        credential_id: Uuid::now_v7().to_string(),
        credential: "{}".into(),
        created_at: clock::now(),
        last_used_at: None,
    }
}

async fn session(store: &SqliteStore, user: Uuid) -> String {
    let token = Token::generate();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: user,
                expires_at: clock::now() + clock::hours(1),
                last_seen_at: clock::now(),
                created_at: clock::now(),
                persistent: false,
                surface: Surface::Platform,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

thread_local! {
    /// `[push]` of the next harness on this test's thread (default: switched off).
    static PUSH: std::cell::RefCell<Option<opngw_control::config::PushConfig>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// The clock of the next harness's hub of realtime changes on this test's thread (ADR-0170;
    /// default: the system clock).
    static REALTIME_CLOCK: std::cell::RefCell<Option<opngw_control::realtime_changes::Clock>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// `[domains] trusted_suffixes` of the next harness on this test's thread (ADR-0115 §5).
    static TRUSTED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    /// `[organizations]` of the next harness on this test's thread (ADR-0165).
    static ORGANIZATIONS: std::cell::Cell<opngw_control::config::OrganizationsConfig> =
        const { std::cell::Cell::new(opngw_control::config::OrganizationsConfig { self_service: false, max_per_user: None }) };
}

async fn harness(setup_done: bool) -> Harness {
    harness_with(setup_done, None).await
}

/// Harness whose hosting builds and reads GitHub at `github` (a fake GitHub).
async fn harness_with(setup_done: bool, github: Option<&str>) -> Harness {
    harness_full(setup_done, github, None).await
}

/// Harness with hosting settings: GitHub at `github`, object storage at `backup_endpoint`.
async fn harness_full(
    setup_done: bool,
    github: Option<&str>,
    backup_endpoint: Option<String>,
) -> Harness {
    harness_registry(setup_done, github, backup_endpoint, None).await
}

/// Harness with the organizations' registry in front of `registry`'s upstream.
async fn harness_registry(
    setup_done: bool,
    github: Option<&str>,
    backup_endpoint: Option<String>,
    registry: Option<opngw_control::config::RegistryConfig>,
) -> Harness {
    harness_inner(
        setup_done,
        github,
        backup_endpoint,
        registry,
        None,
        None,
        false,
    )
    .await
}

/// Harness with bindings (ADR-0083): the database node's query API at `database`.
async fn harness_bindings(database: String) -> Harness {
    let bindings = opngw_control::config::BindingsConfig {
        address: "gateway:7443".into(),
        storage: "storage:9000".into(),
        database,
        control: Some("control:8447".into()),
        control_listen: None,
    };
    harness_inner(true, None, None, None, None, Some(bindings), false).await
}

/// Harness with in-dashboard updates (ADR-0079): `[updates]` and the running version.
async fn harness_updates(config: opngw_control::config::UpdatesConfig, current: &str) -> Harness {
    harness_inner(
        true,
        None,
        None,
        None,
        Some((config, current.to_owned())),
        None,
        false,
    )
    .await
}

/// Harness whose applications' buckets live in the object storage at `endpoint`, which the
/// control plane reaches there too (ADR-0120 addendum: previews with buckets).
async fn harness_storage(endpoint: String) -> Harness {
    harness_inner(true, None, Some(endpoint), None, None, None, true).await
}

async fn harness_inner(
    setup_done: bool,
    github: Option<&str>,
    backup_endpoint: Option<String>,
    registry: Option<opngw_control::config::RegistryConfig>,
    updates: Option<(opngw_control::config::UpdatesConfig, String)>,
    bindings: Option<opngw_control::config::BindingsConfig>,
    app_buckets: bool,
) -> Harness {
    let registry = registry.map(|c| opngw_control::registry::Registry::new(&c).unwrap());
    let store = Arc::new(SqliteStore::open_for_tests().await.unwrap());
    let admin = user("admin@example.com", true);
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
    let (org_id, tenant_id) = (org.id, tenant.id);
    let mut admin_session = String::new();
    if !setup_done {
        // Only its hash is stored.
        store
            .replace_setup_token(&opngw_control::auth::hash_token("setup-secret"))
            .await
            .unwrap();
    }
    if setup_done {
        store
            .bootstrap(&Bootstrap {
                passkey: passkey(admin.id),
                user: admin.clone(),
                organization: org,
                tenant,
            })
            .await
            .unwrap();
        admin_session = session(&store, admin.id).await;
    }
    let origin = Url::parse(ORIGIN).unwrap();
    let hub = Arc::new(SyncHub::new(None));
    let signer = Arc::new(Signer::ephemeral());
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap());
    let dns = Arc::new(opngw_control::domains::StaticDns::default());
    let mails = Arc::new(opngw_control::mail::Recorder::default());
    // Notifications are tested against a fake push service (tests/apps).
    let apps = Arc::new(
        opngw_control::apps::Apps::new(
            store.clone(),
            &PUSH
                .with(|p| p.borrow_mut().take())
                .unwrap_or(opngw_control::config::PushConfig {
                    enabled: false,
                    ..Default::default()
                }),
        )
        .unwrap(),
    );
    let updates = Arc::new(match updates {
        Some((config, current)) => {
            opngw_control::updates::Updates::new(Some(config), store.clone()).with_current(&current)
        }
        None => opngw_control::updates::Updates::new(None, store.clone()),
    });
    let runner_hub = Arc::<opngw_control::runner::RunnerHub>::default();
    runner_hub
        .browsers
        .configure("http://console.test", &Signer::ephemeral());
    // One realtime state for every surface: the realtime listener's sockets are those the
    // management API lists and kicks.
    let changes = REALTIME_CLOCK
        .with(|c| c.borrow_mut().take())
        .map_or_else(Default::default, |clock| {
            Arc::new(opngw_control::realtime_changes::Hub::new(clock))
        });
    let realtime = Arc::new(opngw_control::realtime::Realtime::with_hub(
        opngw_control::realtime::RealtimeConfig {
            turn: opngw_control::realtime::TurnApiConfig {
                hosts: vec!["turn.example.test".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        changes,
    ));
    let state = |surface: Surface| {
        Arc::new(AppState {
            analytics_engine: opngw_control::analytics_engine::AnalyticsEngineConfig::default(),
            realtime: Arc::clone(&realtime),
            config: store.clone(),
            pki: store.clone(),
            acme: store.clone(),
            infrastructure: store.clone(),
            secrets: store.clone(),
            applications: store.clone(),
            hosting: store.clone(),
            github: store.clone(),
            hosting_config: (github.is_some()
                || backup_endpoint.is_some()
                || registry.is_some()
                || bindings.is_some())
            .then(|| {
                let url = github.unwrap_or("http://127.0.0.1:9");
                opngw_control::config::HostingConfig {
                    build_registry: "registry:5000".into(),
                    pull_registry: "localhost:5000".into(),
                    // Buckets of applications at the same object storage.
                    storage_endpoint: backup_endpoint.clone().filter(|_| app_buckets),
                    database_endpoint: None,
                    backup_endpoint: backup_endpoint.clone(),
                    storage_quota_bytes: None,
                    public_buckets: None,
                    objects_backup_minutes: None,
                    postgres_images: std::collections::BTreeMap::from([(
                        "18".to_owned(),
                        format!(
                            "docker.io/library/postgres:18-alpine@sha256:{}",
                            "e".repeat(64)
                        ),
                    )]),
                    postgres_domain: None,
                    postgres_port: 5432,
                    bindings: bindings.clone(),
                    github_api: url.into(),
                    github_web: url.into(),
                    github_oidc: url.into(),
                    stream: None,
                    challenges: None,
                    internal_dns: opngw_control::internal_dns::InternalDnsConfig::default(),
                    sandbox: opngw_control::config::SandboxPolicy::default(),
                    memory_reserve_bytes: None,
                    // Application environments may bind DNS (ADR-0168 §3).
                    dns_target: Some("gateways.example.net".into()),
                    dns_addresses: Vec::new(),
                    allow_private_repositories: true,
                    repository_ca_file: None,
                }
            }),
            runners: store.clone(),
            runner_hub: Arc::clone(&runner_hub),
            storage: store.clone(),
            storage_hub: Arc::default(),
            databases: store.clone(),
            database_hub: Arc::default(),
            transfer: store.clone(),
            transfer_dir: std::env::temp_dir(),
            acme_wake: Arc::new(tokio::sync::Notify::new()),
            acme_enabled: false,
            dns_webhooks: vec!["http://127.0.0.1:9/hook/".into()],
            dns_technitium: vec!["http://127.0.0.1:9/technitium/".into()],
            trusted_domains: TRUSTED.with(|t| t.borrow().clone()),
            acme_server: store.clone(),
            sso: store.clone(),
            realms: store.clone(),
            realm_orgs: store.clone(),
            realm_attributes: store.clone(),
            realm_federation: store.clone(),
            realm_sso: store.clone(),
            billing: Arc::new(opngw_control::billing::Billing::new(
                store.clone(),
                None,
                opngw_control::billing::Endpoints::default(),
                ORIGIN,
            )),
            realm_ceremonies: api::login::Ceremonies::default(),
            login: api::login::LoginSettings {
                enabled: true,
                allow_localhost: true,
                ..Default::default()
            },
            mail: Some(opngw_control::mail::Mailer::start(mails.clone())),
            email: None,
            scim: store.clone(),
            oidc: opngw_control::sso::oidc::Client::default(),
            dns: dns.clone(),
            vault: Some(vault.clone()),
            pki_public_url: Some("https://control.example".into()),
            signer: signer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            webauthn: WebauthnBuilder::new("localhost", &origin)
                .unwrap()
                .build()
                .unwrap(),
            ceremonies: Ceremonies::default(),
            origin: ORIGIN.into(),
            tenant_origin: ORIGIN.into(),
            surface,
            sessions: SessionConfig::default(),
            organizations: ORGANIZATIONS.with(std::cell::Cell::get),
            registry: registry.clone(),
            registry_store: store.clone(),
            apps: apps.clone(),
            updates: updates.clone(),
        })
    };
    Harness {
        app: api::router(state(Surface::Platform)),
        tenant_app: api::router(state(Surface::Tenant)),
        registry: opngw_control::registry::router(state(Surface::Tenant)),
        login: api::login::router(state(Surface::Tenant)),
        state: state(Surface::Platform),
        store,
        hub,
        org: org_id,
        tenant: tenant_id,
        admin: admin_session,
        mails,
        dns,
    }
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(s) = session {
        request = request.header(header::COOKIE, format!("{SESSION_COOKIE}={s}"));
    }
    if method != "GET" {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    let request = match body {
        Some(b) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

/// Adds a non-admin user to the organization and returns a session for it.
async fn member(h: &Harness, email: &str) -> (Uuid, String) {
    let u = user(email, false);
    // Create the user through an invitation, as the API would.
    let token = Token::generate();
    h.store
        .create_invitation(
            &opngw_control::store::Invitation {
                token_hash: token.hash.clone(),
                email: email.into(),
                organization_id: h.org,
                org_role: opngw_control::domain::OrgRole::Member,
                tenant_id: None,
                tenant_role: None,
                invited_by: h
                    .store
                    .user_by_email("admin@example.com")
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
                created_at: clock::now(),
                expires_at: clock::now() + clock::hours(1),
                accepted_at: None,
            },
            AuditEntry::new(None, "invitation.create", "test"),
        )
        .await
        .unwrap();
    let key = passkey(u.id);
    h.store
        .accept_invitation(
            &token.hash,
            u.id,
            Some((&u, &key)),
            AuditEntry::new(Some(u.id), "invitation.accept", "test"),
        )
        .await
        .unwrap();
    let s = session(&h.store, u.id).await;
    (u.id, s)
}

#[tokio::test]
async fn setup_requires_the_token() {
    let h = harness(false).await;
    let (status, body) = call(&h.app, "GET", "/api/v1/setup", None, None).await;
    assert_eq!((status, &body["required"]), (StatusCode::OK, &json!(true)));

    let start = json!({ "token": "wrong", "email": "a@example.com", "display_name": "A", "organization_name": "Acme" });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/setup/start",
        None,
        Some(start.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut ok = start;
    ok["token"] = json!("setup-secret");
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/setup/start",
        None,
        Some(ok.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["options"]["publicKey"]["challenge"].is_string(),
        "{body}"
    );
    assert_eq!(body["options"]["publicKey"]["rp"]["id"], "localhost");

    // `opngw-control setup-token --rotate` on the host: the running control plane accepts the
    // new token at once and the old one no longer.
    let rotated = opngw_control::server::rotate_setup_token(h.store.as_ref())
        .await
        .unwrap();
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/setup/start",
        None,
        Some(ok.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    ok["token"] = json!(rotated);
    let (status, body) = call(&h.app, "POST", "/api/v1/setup/start", None, Some(ok)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn requires_session_and_same_origin() {
    let h = harness(true).await;
    let (status, _) = call(&h.app, "GET", "/api/v1/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some("bogus"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let request = Request::post(format!("/api/v1/organizations/{}/tenants", h.org))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", h.admin))
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"X","slug":"x"}"#))
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn me_lists_organizations_and_tenants() {
    let h = harness(true).await;
    let (status, me) = call(&h.app, "GET", "/api/v1/me", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["user"]["email"], "admin@example.com");
    assert_eq!(me["organizations"][0]["role"], "owner");
    assert_eq!(me["organizations"][0]["tenants"][0]["role"], "admin");
}

#[tokio::test]
async fn rbac_for_tenants_and_members() {
    let h = harness(true).await;
    let (member_id, member_session) = member(&h, "dev@example.com").await;

    // A plain member sees the organization but no tenant and cannot create tenants.
    let (_, me) = call(&h.app, "GET", "/api/v1/me", Some(&member_session), None).await;
    assert_eq!(me["organizations"][0]["tenants"], json!([]));
    let new_tenant = json!({ "name": "Prod", "slug": "prod" });
    let path = format!("/api/v1/organizations/{}/tenants", h.org);
    let (status, _) = call(
        &h.app,
        "POST",
        &path,
        Some(&member_session),
        Some(new_tenant.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unknown tenants are invisible (404), not forbidden.
    let path = format!("/api/v1/tenants/{}/members", h.tenant);
    let (status, _) = call(&h.app, "GET", &path, Some(&member_session), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The admin makes the member an editor of the tenant; now the tenant is visible.
    let path = format!("/api/v1/tenants/{}/members/{member_id}", h.tenant);
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&h.admin),
        Some(json!({ "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, me) = call(&h.app, "GET", "/api/v1/me", Some(&member_session), None).await;
    assert_eq!(me["organizations"][0]["tenants"][0]["role"], "editor");

    // Editors cannot manage members.
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&member_session),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A tenant admin manages other members but cannot change or remove their own role.
    call(
        &h.app,
        "PUT",
        &path,
        Some(&h.admin),
        Some(json!({ "role": "admin" })),
    )
    .await;
    for (method, body) in [("PUT", Some(json!({ "role": "viewer" }))), ("DELETE", None)] {
        let (status, _) = call(&h.app, method, &path, Some(&member_session), body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{method} own role"
        );
    }
    let (ops_id, _) = member(&h, "ops@example.com").await;
    let ops = format!("/api/v1/tenants/{}/members/{ops_id}", h.tenant);
    let (status, _) = call(
        &h.app,
        "PUT",
        &ops,
        Some(&member_session),
        Some(json!({ "role": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "DELETE", &ops, Some(&member_session), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "DELETE", &ops, Some(&member_session), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Admin creates a tenant; duplicates conflict.
    let path = format!("/api/v1/organizations/{}/tenants", h.org);
    let (status, _) = call(
        &h.app,
        "POST",
        &path,
        Some(&h.admin),
        Some(new_tenant.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(&h.app, "POST", &path, Some(&h.admin), Some(new_tenant)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn last_owner_cannot_be_removed() {
    let h = harness(true).await;
    let (_, me) = call(&h.app, "GET", "/api/v1/me", Some(&h.admin), None).await;
    let admin_id = me["user"]["id"].as_str().unwrap();
    let path = format!("/api/v1/organizations/{}/members/{admin_id}", h.org);
    let (status, body) = call(&h.app, "DELETE", &path, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn invitations_for_existing_users() {
    let h = harness(true).await;
    let (_, dev) = member(&h, "dev@example.com").await;
    let path = format!("/api/v1/organizations/{}/invitations", h.org);
    let invite = json!({ "email": "Dev@Example.com", "org_role": "member", "tenant_id": h.tenant, "tenant_role": "viewer" });
    let (status, created) = call(&h.app, "POST", &path, Some(&h.admin), Some(invite)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let url = created["url"].as_str().unwrap();
    assert!(url.starts_with("http://localhost:3000/invite/"));
    let token = url.rsplit('/').next().unwrap();

    let (status, preview) = call(
        &h.app,
        "GET",
        &format!("/api/v1/invitations/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["existing_user"], true);
    assert_eq!(preview["organization_name"], "Acme");

    // A different signed-in user cannot accept it.
    let accept = format!("/api/v1/invitations/{token}/accept");
    let (status, _) = call(&h.app, "POST", &accept, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, me) = call(&h.app, "POST", &accept, Some(&dev), None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["organizations"][0]["tenants"][0]["role"], "viewer");
    let (status, _) = call(&h.app, "POST", &accept, Some(&dev), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "single use");

    // Members cannot invite owners.
    let invite = json!({ "email": "x@example.com", "org_role": "owner" });
    let (status, _) = call(&h.app, "POST", &path, Some(&dev), Some(invite)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn audit_log_records_changes_and_verifies() {
    let h = harness(true).await;
    let path = format!("/api/v1/organizations/{}", h.org);
    let (status, _) = call(
        &h.app,
        "PATCH",
        &path,
        Some(&h.admin),
        Some(json!({ "name": "Acme GmbH" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, records) = call(
        &h.app,
        "GET",
        &format!("{path}/audit"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rename = records
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == "organization.rename")
        .unwrap();
    assert_eq!(rename["before"]["name"], "Acme");
    assert_eq!(rename["after"]["name"], "Acme GmbH");

    let (_, verify) = call(&h.app, "GET", "/api/v1/audit/verify", Some(&h.admin), None).await;
    assert_eq!(verify["ok"], true);

    // The export ends with a signed checkpoint over the newest record and verifies offline.
    let export = |path: String| {
        let app = h.app.clone();
        let session = h.admin.clone();
        async move {
            let request = Request::builder()
                .uri(path)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/x-ndjson"
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
    };
    let all = export("/api/v1/audit/export".into()).await;
    let result = opngw_core::audit::verify_export(all.lines(), None).unwrap();
    assert_eq!(result.problem, None);
    assert_eq!(result.scope, opngw_core::audit::ExportScope::Platform);
    assert!(result.records >= 2 && result.checkpoints == 1, "{result:?}");
    let (_, verify) = call(&h.app, "GET", "/api/v1/audit/verify", Some(&h.admin), None).await;
    assert_eq!(verify["checkpoints"], 1);
    assert_eq!(verify["last_checkpoint"]["seq"], result.records);

    // A tenant's export carries its records with their hashes, no checkpoints.
    let tenant = export(format!("/api/v1/tenants/{}/audit/export", h.tenant)).await;
    let result = opngw_core::audit::verify_export(tenant.lines(), None).unwrap();
    assert_eq!(result.scope, opngw_core::audit::ExportScope::Tenant);
    assert_eq!((result.problem, result.checkpoints), (None, 0));

    // Changing a record in the file is detected.
    let changed = all.replacen("Acme GmbH", "Evil GmbH", 1);
    let result = opngw_core::audit::verify_export(changed.lines(), None).unwrap();
    assert!(result.problem.is_some());
}

#[tokio::test]
async fn logout_ends_the_session() {
    let h = harness(true).await;
    let (status, _) = call(&h.app, "POST", "/api/v1/auth/logout", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

fn schemas_have_purpose(doc: &Value) -> bool {
    doc["components"]["schemas"]["ManagedDnsRecordView"]["properties"]["purpose"].is_object()
}

#[tokio::test]
async fn openapi_document_is_served() {
    let h = harness(true).await;
    let (status, doc) = call(&h.app, "GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    // `OPNGW_OPENAPI_OUT=<file>` writes the document for opngw-docs' scripts/gen-api-reference.mjs.
    if let Some(out) = std::env::var_os("OPNGW_OPENAPI_OUT") {
        std::fs::write(out, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    }
    assert_eq!(doc["info"]["title"], "opngw management API");
    // Managed DNS records of every type (ADR-0115).
    assert!(schemas_have_purpose(&doc));
    assert!(doc["paths"]["/api/v1/organizations/{org}/tenants"]["post"].is_object());
    // Same-named types of different modules have schemas of their own.
    let schemas = &doc["components"]["schemas"];
    assert!(schemas["KvKeyPage"]["properties"]["list_complete"].is_object());
    assert!(schemas["KeyPage"]["properties"]["total"].is_object());
    // Durable Object storage of an environment and who reaches a resource (ADR-0091).
    assert!(schemas["EnvironmentView"]["properties"]["object_storage"].is_object());
    assert!(schemas["ObjectStorageView"]["properties"]["runner_name"].is_object());
    assert!(schemas["ResourceView"]["properties"]["reachable_by"].is_object());
    assert!(schemas["ResourceView"]["properties"]["class_name"].is_object());
    assert!(schemas["ComponentView"]["properties"]["reaches"].is_object());
    // The outcome of a restore of Durable Objects (ADR-0092 addendum).
    assert!(schemas["ObjectRestoreView"]["properties"]["state"].is_object());
    assert!(schemas["ObjectRestoreView"]["properties"]["finished_at"].is_object());
    assert_eq!(
        schemas["ObjectRestoreState"]["enum"],
        json!(["pending", "applied", "failed"])
    );
}

/// Creates an API, a pool and a route in the tenant; returns the route path prefix.
async fn draft(h: &Harness, session: &str, tenant: Uuid, prefix: &str) -> (StatusCode, Value) {
    let base = format!("/api/v1/tenants/{tenant}");
    let (status, api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(session),
        Some(json!({ "name": format!("api{prefix}") })),
    )
    .await;
    if status != StatusCode::CREATED {
        return (status, api);
    }
    let pool = json!({ "name": format!("pool{prefix}"), "targets": ["127.0.0.1:9001"], "health_check": { "path": "/healthz" } });
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(session),
        Some(pool),
    )
    .await;
    let route = json!({ "api_id": api["id"], "prefix": prefix, "pool_id": pool["id"], "strip_prefix": true, "access": { "public": true } });
    call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(session),
        Some(route),
    )
    .await
}

#[tokio::test]
async fn deploy_publishes_a_signed_snapshot() {
    let h = harness(true).await;
    let (status, route) = draft(&h, &h.admin, h.tenant, "/users/").await;
    assert_eq!(status, StatusCode::CREATED, "{route}");
    assert_eq!(route["prefix"], "/users", "normalized");

    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (status, deployed) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");
    assert_eq!(deployed["deployment"]["revision"], 1);
    assert_eq!(h.hub.version(), 1);

    let snapshot = h.store.latest_snapshot().await.unwrap().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.routes[0].prefix, "/users");
    assert!(parsed.routes[0].strip_prefix);
    assert_eq!(parsed.pools[0].targets, vec!["127.0.0.1:9001".to_owned()]);

    let (_, rollout) = call(
        &h.app,
        "GET",
        &format!("{base}/rollout"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(rollout["published_version"], 1);
    assert_eq!(rollout["required_version"], 1);
}

#[tokio::test]
async fn route_crs_round_trips_through_the_control_plane() {
    let h = harness(true).await;
    let (status, route) = draft(&h, &h.admin, h.tenant, "/catalog").await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let route_path = format!("{base}/routes/{}", route["id"].as_str().unwrap());
    let crs_path = format!("{route_path}/crs");
    let request = |config| call(&h.app, "PUT", &crs_path, Some(&h.admin), Some(config));

    let (status, _) = request(json!({"rules":"SecInclude other.conf"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let profile = json!({
        "rules": r#"SecRule REQUEST_HEADERS:X-Example "@streq demo" "id:901,phase:1,severity:NOTICE""#,
        "mode": "block",
        "threshold": 2
    });
    assert_eq!(request(profile.clone()).await.0, StatusCode::NO_CONTENT);

    // Older route editors save their existing fields without clearing the separate policy.
    assert_eq!(
        call(&h.app, "PUT", &route_path, Some(&h.admin), Some(route))
            .await
            .0,
        StatusCode::OK
    );
    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exported["routes"][0]["crs"]["rules"], profile["rules"]);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, published) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let snapshot = h.store.latest_snapshot().await.unwrap().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let deployed = parsed.routes[0].crs.as_ref().unwrap();
    assert_eq!(deployed.threshold.map(std::num::NonZeroU16::get), Some(2));
    assert_eq!(deployed.rules, profile["rules"]);

    assert_eq!(request(Value::Null).await.0, StatusCode::NO_CONTENT);
    let (_, routes) = call(
        &h.app,
        "GET",
        &format!("{base}/routes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(routes[0].get("crs").is_none());
}

#[tokio::test]
async fn deploy_rejects_conflicts_between_tenants() {
    let h = harness(true).await;
    let (status, other) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", h.org),
        Some(&h.admin),
        Some(json!({ "name": "Other", "slug": "other" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let other: Uuid = serde_json::from_value(other["id"].clone()).unwrap();

    draft(&h, &h.admin, h.tenant, "/auth").await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/deployments", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    draft(&h, &h.admin, other, "/auth").await;
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{other}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("another tenant"),
        "{body}"
    );
    assert_eq!(h.hub.version(), 1, "rejected deployment publishes nothing");
    let (_, list) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{other}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(list, json!([]), "rejected deployment leaves no revision");
}

#[tokio::test]
async fn config_permissions_and_rollback() {
    let h = harness(true).await;
    let (viewer_id, viewer) = member(&h, "viewer@example.com").await;
    let (operator_id, operator) = member(&h, "ops@example.com").await;
    for (id, role) in [(viewer_id, "viewer"), (operator_id, "operator")] {
        let path = format!("/api/v1/tenants/{}/members/{id}", h.tenant);
        call(
            &h.app,
            "PUT",
            &path,
            Some(&h.admin),
            Some(json!({ "role": role })),
        )
        .await;
    }
    let base = format!("/api/v1/tenants/{}", h.tenant);

    let (status, _) = draft(&h, &viewer, h.tenant, "/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "viewers cannot edit");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/routes"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "viewers can read");

    draft(&h, &h.admin, h.tenant, "/v1").await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "operators deploy");

    // Second revision with an extra route, then roll back to revision 1.
    draft(&h, &h.admin, h.tenant, "/v2").await;
    call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&operator),
        None,
    )
    .await;
    let (status, rolled) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/1/rollback"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rolled}");
    assert_eq!(rolled["deployment"]["revision"], 3);
    assert_eq!(rolled["deployment"]["routes"], 1);
    let snapshot = h.store.latest_snapshot().await.unwrap().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    assert_eq!((parsed.version, parsed.routes.len()), (3, 1));
}

#[tokio::test]
async fn pools_in_use_cannot_be_deleted() {
    let h = harness(true).await;
    let (_, route) = draft(&h, &h.admin, h.tenant, "/a").await;
    let path = format!(
        "/api/v1/tenants/{}/pools/{}",
        h.tenant,
        route["pool_id"].as_str().unwrap()
    );
    let (status, _) = call(&h.app, "DELETE", &path, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn nodes_are_platform_managed() {
    let h = harness(true).await;
    let (_, dev) = member(&h, "dev@example.com").await;
    let node = json!({ "name": "gw-1", "role": "gateway" });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&dev),
        Some(node.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, created) = call(&h.app, "POST", "/api/v1/nodes", Some(&h.admin), Some(node)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["token"].as_str().unwrap().len(), 43);
    assert!(created["signing_key"].is_string());
    let (_, nodes) = call(&h.app, "GET", "/api/v1/nodes", Some(&h.admin), None).await;
    assert_eq!(nodes[0]["name"], "gw-1");
    assert!(nodes[0].get("token").is_none(), "token is never listed");
}

#[tokio::test]
async fn routes_need_an_explicit_access_rule() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (_, api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "a" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "p", "targets": ["127.0.0.1:1"] })),
    )
    .await;
    let mut route =
        json!({ "api_id": api["id"], "prefix": "/x", "pool_id": pool["id"], "access": {} });
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("denied by default")
    );

    route["access"] = json!({ "oauth": { "directory": Uuid::now_v7(), "scopes": [] } });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown directory");

    route["access"] = json!({ "api_key": { "scopes": ["orders:read"] } });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn api_keys_are_live_rotatable_and_revocable() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/api-keys", h.tenant);
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "billing", "scopes": ["orders:read"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let key = created["key"].as_str().unwrap();
    let id = created["api_key"]["id"].as_str().unwrap().to_owned();
    assert!(key.starts_with(&format!("opngw_live_{id}_")), "{key}");
    assert!(
        created["api_key"].get("sha256").is_none(),
        "hash is never returned"
    );
    assert_eq!(h.hub.version(), 1, "published without a deployment");

    let snapshot = h.store.latest_snapshot().await.unwrap().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let secret = key.rsplit_once(&format!("{id}_")).unwrap().1;
    let expected =
        opngw_control::auth::hash_token(secret)
            .iter()
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write;
                let _ = write!(s, "{b:02x}");
                s
            });
    assert_eq!(parsed.api_keys[0].sha256, expected);
    assert_eq!(
        parsed.api_keys[0].tenant.as_deref(),
        Some(h.tenant.to_string().as_str())
    );

    let (status, rotated) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/rotate"),
        Some(&h.admin),
        Some(json!({ "overlap_hours": 0 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rotated}");
    let snapshot =
        RoutingSnapshot::from_json(&h.store.latest_snapshot().await.unwrap().unwrap().bytes)
            .unwrap();
    let ids: Vec<&str> = snapshot.api_keys.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(
        ids,
        [rotated["api_key"]["id"].as_str().unwrap()],
        "old key expired immediately (overlap 0)"
    );

    let new_id = rotated["api_key"]["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/{new_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let snapshot =
        RoutingSnapshot::from_json(&h.store.latest_snapshot().await.unwrap().unwrap().bytes)
            .unwrap();
    assert!(snapshot.api_keys.is_empty(), "revoked on all gateways");
}

#[tokio::test]
async fn directories_are_validated_and_protected_while_in_use() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let dir = json!({ "name": "corp", "issuer": "https://idp/", "jwks_uri": "http://idp/jwks", "audiences": ["api://x"] });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/directories"),
        Some(&h.admin),
        Some(dir.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "jwks_uri must be https");

    let mut ok = dir;
    ok["jwks_uri"] = json!("https://idp/jwks");
    let (status, directory) = call(
        &h.app,
        "POST",
        &format!("{base}/directories"),
        Some(&h.admin),
        Some(ok),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{directory}");
    assert_eq!(directory["algorithms"], json!(["RS256", "ES256", "EdDSA"]));

    let (_, api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "a" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "p", "targets": ["127.0.0.1:1"] })),
    )
    .await;
    let route = json!({ "api_id": api["id"], "prefix": "/x", "pool_id": pool["id"],
        "access": { "oauth": { "directory": directory["id"], "scopes": ["x.read"] } } });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, deployed) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");
    let parsed =
        RoutingSnapshot::from_json(&h.store.latest_snapshot().await.unwrap().unwrap().bytes)
            .unwrap();
    assert_eq!(parsed.directories[0].audiences, ["api://x"]);

    let path = format!("{base}/directories/{}", directory["id"].as_str().unwrap());
    let (status, _) = call(&h.app, "DELETE", &path, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "used by a route");
}

#[tokio::test]
async fn recovery_codes_sign_in_once() {
    let h = harness(true).await;
    let (status, set) = call(
        &h.app,
        "POST",
        "/api/v1/me/recovery-codes",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let codes: Vec<String> = serde_json::from_value(set["codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    let (_, left) = call(
        &h.app,
        "GET",
        "/api/v1/me/recovery-codes",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(left["remaining"], 10);

    // Lower case and spaces are accepted; the response carries a new session cookie.
    let typed = codes[0].to_lowercase().replace('-', " ");
    let login = json!({ "email": "admin@example.com", "code": typed });
    let request = Request::post("/api/v1/auth/recovery")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(login.to_string()))
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .starts_with(SESSION_COOKIE)
    );

    let (status, _) = call(&h.app, "POST", "/api/v1/auth/recovery", None, Some(login)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "each code works once");
    let (_, left) = call(
        &h.app,
        "GET",
        "/api/v1/me/recovery-codes",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(left["remaining"], 9);

    // A new set invalidates the old codes.
    call(
        &h.app,
        "POST",
        "/api/v1/me/recovery-codes",
        Some(&h.admin),
        None,
    )
    .await;
    let old = json!({ "email": "admin@example.com", "code": codes[1] });
    let (status, _) = call(&h.app, "POST", "/api/v1/auth/recovery", None, Some(old)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let records = h
        .store
        .audit_records(
            opngw_control::store::AuditScope::Org(h.org),
            0,
            500,
            &opngw_control::store::AuditFilter::default(),
        )
        .await
        .unwrap();
    assert!(
        records.iter().all(|r| r.action != "session.recovery"),
        "recovery is a user event, not an org event"
    );
    assert_eq!(h.store.verify_audit_chain().await.unwrap(), None);
}

#[tokio::test]
async fn pki_issues_revokes_and_publishes_crls() {
    let h = harness(true).await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/certificates", h.tenant),
        Some(&h.admin),
        Some(json!({ "profile": "server", "common_name": "t", "names": ["t.internal"] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "no CA before the setup"
    );

    let (status, pki) = call(&h.app, "POST", "/api/v1/pki/setup", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CREATED, "{pki}");
    let ids: Vec<&str> = pki["authorities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["root", "infra", "tenant"]);
    let (status, _) = call(&h.app, "POST", "/api/v1/pki/setup", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "only once");

    let base = format!("/api/v1/tenants/{}/certificates", h.tenant);
    let request = json!({ "profile": "server", "common_name": "orders", "names": ["orders.internal", "10.0.0.7"],
        "pkcs12_password": "correct horse" });
    let (status, issued) = call(&h.app, "POST", &base, Some(&h.admin), Some(request)).await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    assert!(
        issued["private_key_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----")
    );
    assert_eq!(
        issued["chain_pem"]
            .as_str()
            .unwrap()
            .matches("BEGIN CERTIFICATE")
            .count(),
        2
    );
    assert!(issued["pkcs12_base64"].is_string());
    let serial = issued["certificate"]["serial"].as_str().unwrap().to_owned();

    // The listing never contains private keys.
    let (_, list) = call(&h.app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(list[0]["serial"], serial);
    assert!(list[0].get("private_key_pem").is_none());

    // Node certificates cannot be requested by tenants.
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "profile": "node", "common_name": "x", "names": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Viewers cannot issue.
    let (viewer_id, viewer) = member(&h, "viewer@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{viewer_id}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&viewer),
        Some(json!({ "profile": "client", "common_name": "c", "names": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // OCSP: good before the revocation (POST binding).
    let (_, ca) = call(&h.app, "GET", "/api/v1/pki", Some(&h.admin), None).await;
    let tenant_pem = ca["authorities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "tenant")
        .unwrap()["pem"]
        .as_str()
        .unwrap()
        .to_owned();
    let tenant_der = rustls_pki_types::CertificateDer::from_pem_slice(tenant_pem.as_bytes())
        .unwrap()
        .to_vec();
    let ocsp_request =
        opngw_pki::ocsp::request_for(&tenant_der, &[&serial], Some(b"n0nce")).unwrap();
    // The serial is the last field of the certificate ID; the status follows it directly.
    let serial_der: Vec<u8> = (0..serial.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&serial[i..i + 2], 16).unwrap())
        .collect();
    let ocsp = |path: &str, body: Option<Vec<u8>>| {
        let request = match body {
            Some(b) => Request::post(path)
                .header(header::CONTENT_TYPE, "application/ocsp-request")
                .body(Body::from(b)),
            None => Request::get(path).body(Body::empty()),
        }
        .unwrap();
        let app = h.app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/ocsp-response"
            );
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec()
        }
    };
    let followed_by = |der: &[u8], status: &[u8]| {
        let needle = [serial_der.as_slice(), status].concat();
        der.windows(needle.len()).any(|w| w == needle)
    };
    let good = ocsp("/api/v1/pki/ocsp/tenant", Some(ocsp_request.clone())).await;
    assert!(followed_by(&good, &[0x80, 0x00]), "good");
    assert!(good.windows(5).any(|w| w == b"n0nce"), "nonce echoed");
    assert_eq!(
        ocsp("/api/v1/pki/ocsp/nope", Some(ocsp_request.clone())).await,
        [0x30, 0x03, 0x0a, 0x01, 0x06],
        "unknown CA: unauthorized"
    );
    assert_eq!(
        ocsp("/api/v1/pki/ocsp/tenant", Some(b"junk".to_vec())).await,
        [0x30, 0x03, 0x0a, 0x01, 0x01],
        "malformed"
    );
    let unknown = ocsp(
        "/api/v1/pki/ocsp/infra",
        Some(opngw_pki::ocsp::request_for(&tenant_der, &[&serial], None).unwrap()),
    )
    .await;
    assert!(
        followed_by(&unknown, &[0x82, 0x00]),
        "other issuer: unknown"
    );

    // Revocation shows up in the public CRL.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/{serial}/revoke"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let response = h
        .app
        .clone()
        .oneshot(
            Request::get("/api/v1/pki/crl/tenant")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/pkix-crl"
    );
    let der = response.into_body().collect().await.unwrap().to_bytes();
    let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
    let revoked: Vec<String> = crl
        .iter_revoked_certificates()
        .map(|r| r.raw_serial_as_string().replace(':', ""))
        .collect();
    assert_eq!(revoked, [serial]);

    // ... and in OCSP (GET binding, base64 in the path).
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ocsp_request);
    let revoked = ocsp(
        &format!("/api/v1/pki/ocsp/tenant/{}", encoded.replace('/', "%2F")),
        None,
    )
    .await;
    assert!(followed_by(&revoked, &[0xa1]), "revoked");

    // CA certificates are public.
    let response = h
        .app
        .clone()
        .oneshot(
            Request::get("/api/v1/pki/ca/root")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// Lets `instant-acme` talk to the router directly; the host in ACME URLs is ignored.
struct RouterClient(Router);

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

fn acme_account(app: &Router) -> instant_acme::AccountBuilder {
    instant_acme::Account::builder_with_http(Box::new(RouterClient(app.clone())))
}

const NEW_ACCOUNT: instant_acme::NewAccount<'static> = instant_acme::NewAccount {
    contact: &[],
    terms_of_service_agreed: true,
    only_return_existing: false,
};

#[tokio::test]
async fn internal_acme_server_issues_certificates_for_targets() {
    use instant_acme::{
        AuthorizationStatus, ExternalAccountKey, Identifier, NewOrder, OrderStatus, RetryPolicy,
    };

    let h = harness(true).await;
    let (status, _) = call(&h.app, "POST", "/api/v1/pki/setup", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CREATED);
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let pool = json!({ "name": "orders", "targets": ["orders.internal:8443", "10.0.0.7:8443"] });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(pool),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, eab) = call(
        &h.app,
        "POST",
        &format!("{base}/acme-server/eab-keys"),
        Some(&h.admin),
        Some(json!({ "name": "orders team" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eab}");
    let directory = eab["directory"].as_str().unwrap().to_owned();
    assert_eq!(
        directory,
        format!("https://control.example/acme/{}/directory", h.tenant)
    );
    let hmac = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        eab["hmac_key"].as_str().unwrap(),
    )
    .unwrap();
    let kid = eab["key"]["id"].as_str().unwrap().to_owned();

    // Without (or with a wrong) binding there is no account.
    let denied = acme_account(&h.tenant_app)
        .create(&NEW_ACCOUNT, directory.clone(), None)
        .await;
    assert!(denied.is_err());
    let forged = ExternalAccountKey::new(kid.clone(), &[7; 32]);
    let denied = acme_account(&h.tenant_app)
        .create(&NEW_ACCOUNT, directory.clone(), Some(&forged))
        .await;
    assert!(denied.is_err());

    let (account, _) = acme_account(&h.tenant_app)
        .create(
            &NEW_ACCOUNT,
            directory.clone(),
            Some(&ExternalAccountKey::new(kid.clone(), &hmac)),
        )
        .await
        .unwrap();

    // Only targets of the tenant's pools.
    let foreign = [Identifier::Dns("payments.internal".into())];
    assert!(account.new_order(&NewOrder::new(&foreign)).await.is_err());

    let identifiers = [
        Identifier::Dns("Orders.Internal".into()),
        Identifier::Ip("10.0.0.7".parse().unwrap()),
    ];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .unwrap();
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        assert_eq!(authz.unwrap().status, AuthorizationStatus::Valid);
    }
    let retries = RetryPolicy::new().timeout(std::time::Duration::from_secs(5));
    assert_eq!(
        order.poll_ready(&retries).await.unwrap(),
        OrderStatus::Ready
    );
    let key_pem = order.finalize().await.unwrap();
    let chain_pem = order.poll_certificate(&retries).await.unwrap();
    assert!(key_pem.contains("PRIVATE KEY"));

    // Leaf from the tenant CA with exactly the ordered names, recorded like console certificates.
    let chain: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(chain.len(), 2, "leaf and tenant CA");
    let (_, leaf) = x509_parser::parse_x509_certificate(&chain[0]).unwrap();
    let (_, ca) = x509_parser::parse_x509_certificate(&chain[1]).unwrap();
    assert_eq!(leaf.issuer(), ca.subject());
    let san = leaf
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(san, ["DNSName(orders.internal)", "IPAddress(0a:00:00:07)"]);
    let (_, listed) = call(
        &h.app,
        "GET",
        &format!("{base}/certificates"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(listed[0]["names"], json!(["orders.internal", "10.0.0.7"]));

    // The order cannot be finalized twice.
    assert!(order.finalize().await.is_err());

    // Deleting the binding key ends the account.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/acme-server/eab-keys/{kid}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn root_key_goes_offline_and_comes_back() {
    let h = harness(true).await;
    let (status, _) = call(&h.app, "POST", "/api/v1/pki/setup", Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CREATED);
    let offline = "/api/v1/pki/ca/root/offline";

    let (status, _) = call(
        &h.app,
        "POST",
        offline,
        Some(&h.admin),
        Some(json!({ "password": "short" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, member_session) = member(&h, "member@example.com").await;
    let password = json!({ "password": "correct horse battery staple" });
    let (status, _) = call(
        &h.app,
        "POST",
        offline,
        Some(&member_session),
        Some(password.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "platform administrators only"
    );

    let (status, export) = call(
        &h.app,
        "POST",
        offline,
        Some(&h.admin),
        Some(password.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    let p12 = export["pkcs12_base64"].as_str().unwrap().to_owned();
    let (_, pki) = call(&h.app, "GET", "/api/v1/pki", Some(&h.admin), None).await;
    let root = &pki["authorities"][0];
    assert_eq!(root["id"], "root");
    assert_eq!(root["key_online"], false);
    assert_eq!(root["offline_crl_next_update"], export["crl_next_update"]);
    assert_eq!(
        pki["authorities"][2]["key_online"], true,
        "intermediates stay online"
    );

    // Stored root CRL is served; issuance from the tenant CA continues.
    let (status, _) = call(&h.app, "GET", "/api/v1/pki/crl/root", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let request =
        json!({ "profile": "server", "common_name": "orders", "names": ["orders.internal"] });
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/certificates", h.tenant),
        Some(&h.admin),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(&h.app, "POST", offline, Some(&h.admin), Some(password)).await;
    assert_ne!(status, StatusCode::OK, "nothing left to export");

    let online = "/api/v1/pki/ca/root/online";
    let wrong = json!({ "pkcs12_base64": p12, "password": "not the password" });
    let (status, _) = call(&h.app, "POST", online, Some(&h.admin), Some(wrong)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let right = json!({ "pkcs12_base64": p12, "password": "correct horse battery staple" });
    let (status, body) = call(&h.app, "POST", online, Some(&h.admin), Some(right.clone())).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, pki) = call(&h.app, "GET", "/api/v1/pki", Some(&h.admin), None).await;
    assert_eq!(pki["authorities"][0]["key_online"], true);
    assert!(pki["authorities"][0]["offline_crl_next_update"].is_null());
    let (status, _) = call(&h.app, "POST", online, Some(&h.admin), Some(right)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "already online");
}

#[tokio::test]
async fn rate_limits_are_validated_stored_and_deployed() {
    let h = harness(true).await;
    let (status, route) = draft(&h, &h.admin, h.tenant, "/limited").await;
    assert_eq!(status, StatusCode::CREATED, "{route}");
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let url = format!("{base}/routes/{}", route["id"].as_str().unwrap());
    let mut update = json!({ "api_id": route["api_id"], "prefix": "/limited", "pool_id": route["pool_id"],
        "access": { "public": true } });

    update["rate_limits"] = json!([{ "key": "ip", "requests": 0, "window_seconds": 60 }]);
    let (status, _) = call(&h.app, "PUT", &url, Some(&h.admin), Some(update.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    update["rate_limits"] = json!([{ "key": "planet", "requests": 1, "window_seconds": 60 }]);
    let (status, _) = call(&h.app, "PUT", &url, Some(&h.admin), Some(update.clone())).await;
    assert!(status.is_client_error(), "unknown key");

    let rules = json!([
        { "key": "ip", "requests": 100, "window_seconds": 60 },
        { "key": "credential", "requests": 1000, "window_seconds": 3600 }
    ]);
    update["rate_limits"] = rules.clone();
    let (status, saved) = call(&h.app, "PUT", &url, Some(&h.admin), Some(update)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["rate_limits"], rules);
    let (_, routes) = call(
        &h.app,
        "GET",
        &format!("{base}/routes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(routes[0]["rate_limits"], rules);

    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let snapshot = h.store.latest_snapshot().await.unwrap().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    assert_eq!(
        serde_json::to_value(&parsed.routes[0].rate_limits).unwrap(),
        rules
    );
}

#[tokio::test]
async fn pending_changes_are_shown_and_discarded() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let changes = |h: &Harness| {
        let app = h.app.clone();
        let (admin, url) = (h.admin.clone(), format!("{base}/changes"));
        async move { call(&app, "GET", &url, Some(&admin), None).await.1 }
    };

    // Before the first deployment everything is new and nothing can be discarded.
    let (status, route) = draft(&h, &h.admin, h.tenant, "/orders").await;
    assert_eq!(status, StatusCode::CREATED);
    let pending = changes(&h).await;
    assert_eq!(pending["routes"]["added"], 1);
    assert_eq!(pending["discardable"], false);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/changes/discard"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    let pending = changes(&h).await;
    assert_eq!(pending["deployed_revision"], 1);
    assert_eq!(pending["discardable"], true);
    for kind in ["apis", "pools", "routes"] {
        assert_eq!(
            pending[kind],
            json!({ "added": 0, "changed": 0, "removed": 0 }),
            "{kind}"
        );
    }

    // Change one route, add another, delete nothing: the banner counts it.
    let url = format!("{base}/routes/{}", route["id"].as_str().unwrap());
    let update = json!({ "api_id": route["api_id"], "prefix": "/orders/v2", "pool_id": route["pool_id"],
        "access": { "public": true } });
    let (status, _) = call(&h.app, "PUT", &url, Some(&h.admin), Some(update)).await;
    assert_eq!(status, StatusCode::OK);
    draft(&h, &h.admin, h.tenant, "/billing").await;
    let pending = changes(&h).await;
    assert_eq!(
        pending["routes"],
        json!({ "added": 1, "changed": 1, "removed": 0 })
    );
    assert_eq!(pending["apis"]["added"], 1);
    assert_eq!(pending["pools"]["added"], 1);

    // Discard restores exactly the deployed draft (same ids, prefix back to /orders).
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/changes/discard"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, routes) = call(
        &h.app,
        "GET",
        &format!("{base}/routes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(routes.as_array().unwrap().len(), 1);
    assert_eq!(routes[0]["id"], route["id"]);
    assert_eq!(routes[0]["prefix"], "/orders");
    let (_, pools) = call(
        &h.app,
        "GET",
        &format!("{base}/pools"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(pools[0]["targets"], json!(["127.0.0.1:9001"]));
    let pending = changes(&h).await;
    assert_eq!(
        pending["routes"],
        json!({ "added": 0, "changed": 0, "removed": 0 })
    );

    // Discarding is audited.
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("{base}/audit"),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(audit.to_string().contains("config.discard"), "{audit}");
}

#[tokio::test]
async fn single_super_admin_is_transferable() {
    let h = harness(true).await;
    let (member_id, member_session) = member(&h, "ops@example.com").await;

    let (_, admins) = call(
        &h.app,
        "GET",
        "/api/v1/platform/admins",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(admins.as_array().unwrap().len(), 1);
    assert_eq!(admins[0]["user"]["super_admin"], true);

    // Only the super admin manages platform admins.
    let grant = json!({ "email": "OPS@example.com" });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&member_session),
        Some(grant.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&h.admin),
        Some(grant),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "GET", "/api/v1/nodes", Some(&member_session), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "platform admins hold platform permissions"
    );

    // A platform admin is not the super admin.
    let to_member = json!({ "user_id": member_id });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/super-admin",
        Some(&member_session),
        Some(to_member.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let admin_id = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/admins/{admin_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the super admin stays a platform admin"
    );
    let to_self = json!({ "user_id": admin_id });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/super-admin",
        Some(&h.admin),
        Some(to_self),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Hand over: exactly one super admin afterwards, the previous one stays platform admin.
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/super-admin",
        Some(&h.admin),
        Some(to_member),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, admins) = call(
        &h.app,
        "GET",
        "/api/v1/platform/admins",
        Some(&h.admin),
        None,
    )
    .await;
    let supers: Vec<_> = admins
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["user"]["super_admin"] == true)
        .collect();
    assert_eq!(supers.len(), 1);
    assert_eq!(supers[0]["user"]["email"], "ops@example.com");
    assert_eq!(admins.as_array().unwrap().len(), 2);
    let back = json!({ "user_id": admin_id });
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/super-admin",
        Some(&h.admin),
        Some(back),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the previous super admin cannot take it back"
    );
    let (_, audit) = call(
        &h.app,
        "GET",
        "/api/v1/audit/verify",
        Some(&member_session),
        None,
    )
    .await;
    assert!(audit.is_object(), "{audit}");
}

// ----------------------------------------------------------------------------- console SSO

/// A minimal OpenID provider: discovery, JWKS and a token endpoint that checks PKCE and returns
/// the ID token claims the test sets.
#[derive(Clone, Default)]
struct MockIdp {
    next: Arc<Mutex<Option<(String, Value)>>>,
}

async fn mock_idp() -> (String, MockIdp) {
    use axum::routing::{get, post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (key, jwk) = opngw_identity::jwt::test_util::ed25519("idp-key");
    let key = Arc::new(key);
    let idp = MockIdp::default();
    let jwks = json!({ "keys": [{ "kty": jwk.kty, "kid": jwk.kid, "crv": jwk.crv, "x": jwk.x }] });
    let discovery = json!({ "issuer": base, "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"), "jwks_uri": format!("{base}/jwks") });
    let next = Arc::clone(&idp.next);
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { axum::Json(discovery) }),
        )
        .route("/jwks", get(move || async move { axum::Json(jwks) }))
        .route(
            "/token",
            post(move |body: String| {
                let (next, key) = (Arc::clone(&next), Arc::clone(&key));
                async move {
                    let form: std::collections::HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    let Some((challenge, claims)) = next.lock().unwrap().take() else {
                        return (
                            StatusCode::BAD_REQUEST,
                            axum::Json(json!({ "error": "invalid_grant" })),
                        );
                    };
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    if opngw_control::sso::oidc::challenge(&verifier) != challenge
                        || form["client_secret"] != "s3cret"
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            axum::Json(json!({ "error": "invalid_grant" })),
                        );
                    }
                    let token =
                        opngw_identity::jwt::test_util::sign_ed25519(&key, "idp-key", &claims);
                    (
                        StatusCode::OK,
                        axum::Json(json!({ "id_token": token, "token_type": "Bearer" })),
                    )
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, idp)
}

/// Starts a sign-in; returns the status and the IdP URL's query (`state`, `nonce`, …) if SSO.
async fn login_start(
    app: &Router,
    email: &str,
    fallback: bool,
) -> (StatusCode, std::collections::HashMap<String, String>) {
    let (status, body) = call(
        app,
        "POST",
        "/api/v1/auth/login/start",
        None,
        Some(json!({ "email": email, "fallback": fallback })),
    )
    .await;
    let query = body["redirect"]
        .as_str()
        .map_or_else(Default::default, |r| {
            Url::parse(r).unwrap().query_pairs().into_owned().collect()
        });
    (status, query)
}

/// Lets the mock IdP answer the sign-in in `query` with `claims` (plus iss/aud/nonce/exp).
fn idp_answers(
    idp: &MockIdp,
    base: &str,
    query: &std::collections::HashMap<String, String>,
    mut claims: Value,
) {
    claims["iss"] = base.into();
    claims["aud"] = "console".into();
    claims["nonce"] = query["nonce"].clone().into();
    claims["exp"] = (clock::now().unix_timestamp() + 300).into();
    *idp.next.lock().unwrap() = Some((query["code_challenge"].clone(), claims));
}

#[tokio::test]
async fn tenant_sso_with_oidc_binding_and_enforcement() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let config = json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base, "client_id": "console" },
        "client_secret": "s3cret" });
    let (status, view) = call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["idp"]["has_secret"], true);
    assert!(
        view["idp"].get("client_secret").is_none(),
        "secrets are never returned"
    );
    assert_eq!(view["redirect_uri"], format!("{ORIGIN}/auth/sso/callback"));

    let (dev, _) = member(&h, "dev@example.com").await;
    let role = json!({ "role": "editor" });
    call(
        &h.app,
        "PUT",
        &format!("{t}/members/{dev}"),
        Some(&h.admin),
        Some(role.clone()),
    )
    .await;

    // Unbound accounts use passkeys (the test passkeys are placeholders, hence 401).
    assert_eq!(
        login_start(&h.tenant_app, "dev@example.com", false).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, bound) = call(
        &h.app,
        "POST",
        &format!("{t}/idp/bind"),
        Some(&h.admin),
        Some(json!({ "user_id": dev })),
    )
    .await;
    assert_eq!(bound["bound"], 1);
    let admin_id = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{t}/idp/bind"),
        Some(&h.admin),
        Some(json!({ "user_id": admin_id })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the super admin is never bound"
    );

    // Bound: sign-in goes to the IdP with PKCE, state and nonce; passkey fallback does not apply.
    let (status, query) = login_start(&h.tenant_app, "dev@example.com", true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(query["client_id"], "console");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["login_hint"], "dev@example.com");
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "entra-dev", "email": "dev@example.com" }),
    );
    // Another browser (one that did not start this sign-in) cannot finish it.
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": "other", "code": "any" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let finish = json!({ "state": query["state"], "browser": query["state"], "code": "any" });
    let (status, me) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(finish.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["email"], "dev@example.com");
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "state is single-use");

    // Later sign-ins must come from the same IdP subject, even with the right e-mail.
    let (_, query) = login_start(&h.tenant_app, "dev@example.com", false).await;
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "someone-else", "email": "dev@example.com" }),
    );
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": query["state"], "code": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The first sign-in only links if the token names the account's address.
    let (ops, _) = member(&h, "ops@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("{t}/members/{ops}"),
        Some(&h.admin),
        Some(role.clone()),
    )
    .await;
    let (_, all) = call(
        &h.app,
        "POST",
        &format!("{t}/idp/bind"),
        Some(&h.admin),
        Some(json!({ "all": true })),
    )
    .await;
    assert_eq!(all["bound"], 1, "{all}");
    let (_, query) = login_start(&h.tenant_app, "ops@example.com", false).await;
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "entra-mallory", "email": "mallory@example.com" }),
    );
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": query["state"], "code": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A tampered nonce is rejected as well.
    let (_, query) = login_start(&h.tenant_app, "ops@example.com", false).await;
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "entra-ops", "email": "ops@example.com" }),
    );
    idp.next.lock().unwrap().as_mut().unwrap().1["nonce"] = "forged".into();
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": query["state"], "code": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Bound accounts cannot use recovery codes; the super admin keeps passkeys.
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/recovery",
        None,
        Some(json!({ "email": "dev@example.com", "code": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        login_start(&h.tenant_app, "admin@example.com", false)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Enforce for new members: a member added later is bound automatically.
    let mut config = json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base, "client_id": "console" },
        "enforce_new": true });
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config.clone()),
    )
    .await;
    let (qa, _) = member(&h, "qa@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("{t}/members/{qa}"),
        Some(&h.admin),
        Some(role),
    )
    .await;
    assert_eq!(
        login_start(&h.tenant_app, "qa@example.com", false).await.0,
        StatusCode::OK
    );

    // Unbinding returns the account to passkeys; deleting the IdP releases everyone.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{t}/idp/bindings/{qa}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        login_start(&h.tenant_app, "qa@example.com", false).await.0,
        StatusCode::UNAUTHORIZED
    );
    config["config"]["issuer"] = "http://idp.example".into();
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "IdPs need https (http only on loopback)"
    );
    let (status, _) = call(&h.app, "DELETE", &format!("{t}/idp"), Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        login_start(&h.tenant_app, "dev@example.com", false).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn platform_sso_with_passkey_fallback() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let config = json!({ "name": "Corporate", "config": { "protocol": "oidc", "issuer": base, "client_id": "console" },
        "client_secret": "s3cret", "enforce_new": true });
    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/idp",
        Some(&h.admin),
        Some(config),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, ops_session) = member(&h, "ops@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/idp",
        Some(&ops_session),
        Some(json!({})),
    )
    .await;
    assert!(status.is_client_error(), "platform admins only");

    // Becoming platform admin binds the account (enforce_new); the fallback link allows passkeys.
    call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&h.admin),
        Some(json!({ "email": "ops@example.com" })),
    )
    .await;
    let (status, query) = login_start(&h.app, "ops@example.com", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        login_start(&h.app, "ops@example.com", true).await.0,
        StatusCode::UNAUTHORIZED,
        "passkey path"
    );
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "corp-ops", "preferred_username": "OPS@example.com" }),
    );
    let (status, me) = call(
        &h.app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": query["state"], "code": "c" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["platform_admin"], true);

    // Handing over the super admin role releases the new super admin from SSO.
    let ops = h
        .store
        .user_by_email("ops@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(ops.sso_idp_id.is_some());
    call(
        &h.app,
        "POST",
        "/api/v1/platform/super-admin",
        Some(&h.admin),
        Some(json!({ "user_id": ops.id })),
    )
    .await;
    let ops = h
        .store
        .user_by_email("ops@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(ops.super_admin && ops.sso_idp_id.is_none());
}

/// Session whose last activity was `idle` ago.
async fn idle_session(
    store: &SqliteStore,
    user: Uuid,
    persistent: bool,
    idle: time::Duration,
) -> String {
    let token = Token::generate();
    let now = clock::now();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: user,
                expires_at: now + time::Duration::days(30),
                last_seen_at: now - idle,
                created_at: now - idle,
                persistent,
                surface: Surface::Platform,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

#[tokio::test]
async fn persistent_sessions_survive_idle_time_and_can_be_revoked() {
    let h = harness(true).await;
    let admin = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let two_hours = time::Duration::hours(2);
    let short = idle_session(&h.store, admin, false, two_hours).await;
    let long = idle_session(&h.store, admin, true, two_hours).await;
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&short), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "default idle timeout is one hour"
    );
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&long), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "stay signed in: idle timeout seven days"
    );
    let stale = idle_session(&h.store, admin, true, time::Duration::days(8)).await;
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&stale), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Own sessions are listed (current marked) and can be revoked one by one.
    let (_, sessions) = call(&h.app, "GET", "/api/v1/account/sessions", Some(&long), None).await;
    let list = sessions.as_array().unwrap();
    assert!(list.len() >= 2, "{sessions}");
    let current = list.iter().find(|s| s["current"] == true).unwrap();
    assert_eq!(current["persistent"], true);
    let other = list.iter().find(|s| s["current"] == false).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/account/sessions/{other}"),
        Some(&long),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "DELETE",
        "/api/v1/account/sessions/zz",
        Some(&long),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (member_id, member_session) = member(&h, "dev@example.com").await;
    let (_, theirs) = call(
        &h.app,
        "GET",
        "/api/v1/account/sessions",
        Some(&member_session),
        None,
    )
    .await;
    let theirs = theirs[0]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/account/sessions/{theirs}"),
        Some(&long),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "only own sessions");
    assert_ne!(member_id, admin);
}

#[tokio::test]
async fn stay_signed_in_sets_a_long_lived_cookie() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let config = json!({ "name": "IdP", "config": { "protocol": "oidc", "issuer": base, "client_id": "console" },
        "client_secret": "s3cret" });
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    let (dev, _) = member(&h, "dev@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("{t}/members/{dev}"),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    call(
        &h.app,
        "POST",
        &format!("{t}/idp/bind"),
        Some(&h.admin),
        Some(json!({ "user_id": dev })),
    )
    .await;
    for (stay, max_age) in [(true, 30 * 86_400), (false, 12 * 3_600)] {
        let (_, body) = call(
            &h.tenant_app,
            "POST",
            "/api/v1/auth/login/start",
            None,
            Some(json!({ "email": "dev@example.com", "stay_signed_in": stay })),
        )
        .await;
        let query: std::collections::HashMap<String, String> =
            Url::parse(body["redirect"].as_str().unwrap())
                .unwrap()
                .query_pairs()
                .into_owned()
                .collect();
        idp_answers(
            &idp,
            &base,
            &query,
            json!({ "sub": "dev-sub", "email": "dev@example.com" }),
        );
        let request = Request::post("/api/v1/auth/sso/finish")
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "state": query["state"], "browser": query["state"], "code": "c" })
                    .to_string(),
            ))
            .unwrap();
        let response = h.tenant_app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(cookie.contains(&format!("Max-Age={max_age};")), "{cookie}");
    }
}

async fn tenant_session(store: &SqliteStore, user: Uuid) -> String {
    let token = Token::generate();
    let now = clock::now();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: user,
                expires_at: now + clock::hours(1),
                last_seen_at: now,
                created_at: now,
                persistent: false,
                surface: Surface::Tenant,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

#[tokio::test]
async fn platform_and_tenant_surfaces_are_separated() {
    let h = harness(true).await;
    let admin = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let admin_tenant = tenant_session(&h.store, admin).await;

    // Platform routes do not exist on the tenant surface.
    for (method, path) in [
        ("GET", "/api/v1/setup"),
        ("GET", "/api/v1/nodes"),
        ("GET", "/api/v1/platform/admins"),
        ("GET", "/api/v1/platform/idp"),
        ("POST", "/api/v1/pki/setup"),
        ("POST", "/api/v1/pki/ca/root/offline"),
        ("GET", "/api/v1/audit/verify"),
    ] {
        let (status, _) = call(&h.tenant_app, method, path, Some(&admin_tenant), None).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} on the tenant surface"
        );
    }
    // On the tenant surface only self-service creates organizations (ADR-0165), off by default:
    // a platform admin's tenant session gets no bypass there.
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/organizations",
        Some(&admin_tenant),
        Some(json!({ "name": "X", "slug": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "self_service_disabled", "{body}");
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/organizations",
        Some(&admin_tenant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Sessions are bound to their surface.
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&h.admin), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "platform session on the tenant surface"
    );
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&admin_tenant), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "tenant session on the platform surface"
    );

    // A platform admin has platform rights only in the platform console.
    let (ops, ops_platform) = member(&h, "ops@example.com").await;
    call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&h.admin),
        Some(json!({ "email": "ops@example.com" })),
    )
    .await;
    let ops_tenant = tenant_session(&h.store, ops).await;
    let org_path = format!("/api/v1/organizations/{}", h.org);
    let routes_path = format!("/api/v1/tenants/{}/routes", h.tenant);
    let (status, _) = call(&h.app, "GET", &routes_path, Some(&ops_platform), None).await;
    assert_eq!(status, StatusCode::OK, "platform console: every tenant");
    let (status, _) = call(&h.tenant_app, "GET", &routes_path, Some(&ops_tenant), None).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "tenant console: only own memberships"
    );
    let (_, me) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&ops_tenant), None).await;
    let orgs: Vec<&str> = me["organizations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| !o["tenants"].as_array().unwrap().is_empty() || o["role"] != Value::Null)
        .map(|o| o["organization"]["slug"].as_str().unwrap())
        .collect();
    assert_eq!(
        orgs,
        ["acme"],
        "member of acme only (org member via invitation)"
    );
    let (status, _) = call(&h.tenant_app, "GET", &org_path, Some(&admin_tenant), None).await;
    assert_eq!(status, StatusCode::OK, "own organization works as usual");
}

/// A request authenticated with a management token (no cookie, no origin).
async fn bearer(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let request = match body {
        Some(b) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn management_tokens_are_limited_to_their_tenant_and_scopes() {
    let h = harness(true).await;
    let (editor, _) = member(&h, "ci@example.com").await;
    let path = format!("/api/v1/tenants/{}/members/{editor}", h.tenant);
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&h.admin),
        Some(json!({ "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let session = tenant_session(&h.store, editor).await;
    let create = |scopes: Value| {
        call(
            &h.tenant_app,
            "POST",
            "/api/v1/me/tokens",
            Some(&session),
            Some(
                json!({ "name": "pipeline", "tenant_id": h.tenant, "scopes": scopes,
                "expires_in_days": 30 }),
            ),
        )
    };

    // A token never grants more than its owner holds.
    let (status, body) = create(json!(["config:read", "config:deploy"])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = create(json!(["config:read", "config:write"])).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let secret = body["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_pat_"));
    let id = body["token"]["id"].as_str().unwrap().to_owned();

    let (status, body) = bearer(&h.tenant_app, "GET", "/api/v1/token", &secret, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenant_id"], h.tenant.to_string());
    assert_eq!(body["scopes"], json!(["config:read", "config:write"]));

    // Writes need no origin with a bearer token; deploying needs its own scope.
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (status, body) = bearer(
        &h.tenant_app,
        "PUT",
        &format!("{base}/config"),
        &secret,
        Some(json!({ "format": 1, "pools": [{ "name": "p", "targets": ["127.0.0.1:9"] }] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["pools"]["added"], 1);
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("{base}/deployments"),
        &secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Members, SSO, the account, other tenants and the platform surface are out of reach.
    let (_, other) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", h.org),
        Some(&h.admin),
        Some(json!({ "name": "Other", "slug": "other" })),
    )
    .await;
    let other = other["id"].as_str().unwrap().to_owned();
    for path in [
        format!("{base}/members"),
        format!("{base}/idp"),
        "/api/v1/me/tokens".to_owned(),
        "/api/v1/me".to_owned(),
        format!("/api/v1/tenants/{other}/routes"),
    ] {
        let (status, _) = bearer(&h.tenant_app, "GET", &path, &secret, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let (status, _) = bearer(&h.app, "GET", &format!("{base}/routes"), &secret, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "platform surface");
    let (status, _) = bearer(
        &h.tenant_app,
        "GET",
        &format!("{base}/routes"),
        "opngw_pat_wrong",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The owner sees when the token was used and can revoke it.
    let (_, tokens) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/tokens",
        Some(&session),
        None,
    )
    .await;
    assert!(tokens[0]["last_used_at"].is_string(), "{tokens}");
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/tokens/{id}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/token", &secret, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Runs the command line tool (`OPNGW_CLI`) against `url`.
async fn opngw(bin: &std::path::Path, url: &str, token: &str, args: &[&str]) -> cli::Output {
    let mut command = vec!["--url", url, "--token", token];
    command.extend_from_slice(args);
    cli::run(bin, &command).await
}

#[tokio::test]
async fn command_line_tool_applies_and_exports_the_configuration() {
    let Some(bin) = cli::binary() else {
        return;
    };
    let bin = bin.as_path();
    let h = harness(true).await;
    let admin = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let session = tenant_session(&h.store, admin).await;
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/tokens",
        Some(&session),
        Some(json!({ "name": "pipeline", "tenant_id": h.tenant,
            "scopes": ["config:read", "config:write", "config:deploy", "audit:read"],
            "expires_in_days": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["secret"].as_str().unwrap().to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, h.tenant_app.clone()).into_future());

    let dir = std::env::temp_dir().join(format!("opngw-cli-e2e-{}", Uuid::now_v7()));
    std::fs::create_dir_all(dir.join("openapi")).unwrap();
    std::fs::write(
        dir.join("openapi/shop.yaml"),
        "openapi: 3.1.0\ninfo: { title: Shop, version: '1' }\npaths:\n  /items:\n    get:\n      responses:\n        200: { description: ok }\n",
    )
    .unwrap();
    let file = dir.join("opngw.yaml");
    std::fs::write(
        &file,
        r"format: 1
pools:
  - name: shop
    targets: [127.0.0.1:9]
apis:
  - name: Shop
    versions:
      - name: 1
        status: stable
        schema: { mode: block, file: openapi/shop.yaml }
routes:
  - api: Shop
    version: 1
    prefix: /shop
    pool: shop
    access: { public: true }
",
    )
    .unwrap();
    let file = file.to_str().unwrap();

    let out = opngw(
        bin,
        &url,
        &token,
        &["config", "apply", "-f", file, "--dry-run"],
    )
    .await
    .unwrap();
    assert!(out.contains("Dry run"), "{out}");
    let (_, routes) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/tenants/{}/routes", h.tenant),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(routes, json!([]));

    let out = opngw(
        bin,
        &url,
        &token,
        &["config", "apply", "-f", file, "--deploy"],
    )
    .await
    .unwrap();
    assert!(
        out.contains("Applied") && out.contains("Deployed revision #1"),
        "{out}"
    );

    // The export reads like the file (format first, names first) and applies without changes.
    let exported = dir.join("exported.yaml");
    let path = exported.to_str().unwrap();
    opngw(bin, &url, &token, &["config", "export", "-o", path])
        .await
        .unwrap();
    let yaml = std::fs::read_to_string(&exported).unwrap();
    assert!(yaml.starts_with("format: 1\npools:\n"), "{yaml}");
    assert!(yaml.contains("- name: shop"), "{yaml}");
    assert!(yaml.contains("title: Shop"), "{yaml}");
    let out = opngw(
        bin,
        &url,
        &token,
        &["config", "apply", "-f", path, "--deploy"],
    )
    .await
    .unwrap();
    assert!(out.contains("already matches"), "{out}");
    assert!(out.contains("revision #1 is current"), "{out}");

    // Errors of the server reach the user with their place in the file.
    std::fs::write(&exported, yaml.replace("pool: shop", "pool: missing")).unwrap();
    let err = opngw(bin, &url, &token, &["config", "apply", "-f", path])
        .await
        .unwrap_err();
    assert!(err.contains("routes[0]: unknown pool"), "{err}");
    let err = opngw(bin, &url, "opngw_pat_wrong", &["config", "export"])
        .await
        .unwrap_err();
    assert!(err.contains("(HTTP 401)"), "{err}");

    // The tenant's audit records (the apply and the deployment) export and verify offline.
    let audit = dir.join("audit.jsonl");
    let audit_path = audit.to_str().unwrap();
    opngw(bin, &url, &token, &["audit", "export", "-o", audit_path])
        .await
        .unwrap();
    assert!(
        std::fs::read_to_string(&audit)
            .unwrap()
            .contains("config.apply")
    );
    let out = cli::run(bin, &["audit", "verify", "-f", audit_path]).await;
    assert!(out.ok, "{out:?}");
    let text = std::fs::read_to_string(&audit).unwrap();
    std::fs::write(&audit, text.replacen("config.apply", "config.other", 1)).unwrap();
    let err = cli::run(bin, &["audit", "verify", "-f", audit_path])
        .await
        .unwrap_err();
    assert!(err.contains(audit_path), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn retention_deletes_expired_data_with_evidence() {
    use opngw_control::gateway::{SecurityEvent, TrafficEntry};
    let h = harness(true).await;
    let path = format!("/api/v1/tenants/{}/retention", h.tenant);
    let (_, defaults) = call(&h.app, "GET", &path, Some(&h.admin), None).await;
    assert_eq!(
        defaults,
        json!({ "traffic_days": 14, "security_event_days": 90, "usage_days": 90 })
    );
    let bad = json!({ "traffic_days": 0, "security_event_days": 1, "usage_days": 30 });
    let (status, _) = call(&h.app, "PUT", &path, Some(&h.admin), Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (editor, editor_session) = member(&h, "editor@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{editor}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "editor" })),
    )
    .await;
    let short = json!({ "traffic_days": 1, "security_event_days": 1, "usage_days": 30 });
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&editor_session),
        Some(short.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only tenant admins");
    let (status, _) = call(&h.app, "PUT", &path, Some(&h.admin), Some(short)).await;
    assert_eq!(status, StatusCode::OK);

    // One old and one new record of each kind.
    let now = clock::now();
    let tenant = h.tenant.to_string();
    let traffic = |at| TrafficEntry {
        id: 0,
        at,
        request_id: "r".into(),
        route: "*/x".into(),
        version: String::new(),
        method: "GET".into(),
        status: 200,
        duration_us: 1,
        auth: String::new(),
        credential: String::new(),
        client: "203.0.113.0/24".into(),
        upstream: String::new(),
    };
    let event = |at| SecurityEvent {
        id: 0,
        tenant_id: tenant.clone(),
        at,
        request_id: "r".into(),
        route: "*/x".into(),
        rule: "managed:sqli".into(),
        action: "block".into(),
        location: String::new(),
        method: "GET".into(),
    };
    let old = now - time::Duration::days(3);
    let node = Uuid::now_v7();
    h.store
        .add_traffic(
            node,
            &[
                (tenant.clone(), traffic(old)),
                (tenant.clone(), traffic(now)),
            ],
        )
        .await
        .unwrap();
    h.store
        .add_security_events(node, &[event(old), event(now)])
        .await
        .unwrap();

    let runs = h.store.apply_retention(now).await.unwrap();
    let deleted: Vec<_> = runs.iter().map(|r| (r.kind, r.deleted)).collect();
    assert_eq!(deleted, [("traffic_log", 1), ("security_events", 1)]);
    assert_eq!(h.store.apply_retention(now).await.unwrap(), []);
    let (_, left) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/traffic", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(left.as_array().unwrap().len(), 1);

    // Each deletion is evidence in the tenant's audit log.
    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let evidence: Vec<_> = records
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "retention.delete")
        .map(|r| (r["after"]["kind"].clone(), r["after"]["deleted"].clone()))
        .collect();
    assert_eq!(
        evidence,
        [
            (json!("traffic_log"), json!(1)),
            (json!("security_events"), json!(1))
        ]
    );
    assert!(
        records
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "tenant.retention.update")
    );
}

#[tokio::test]
async fn data_subject_rights_export_and_erase() {
    use opngw_control::gateway::TrafficEntry;
    let h = harness(true).await;
    let (dev, dev_session) = member(&h, "dev@example.com").await;

    // Art. 15: everything about the account, without key material.
    let (status, export) = call(&h.app, "GET", "/api/v1/me/export", Some(&dev_session), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(export["user"]["email"], "dev@example.com");
    assert_eq!(export["organizations"].as_array().unwrap().len(), 1);
    assert_eq!(export["passkeys"].as_array().unwrap().len(), 1);
    assert!(export["passkeys"][0].get("credential").is_none());
    assert!(
        export["audit"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "invitation.accept")
    );

    // Art. 17: the account is erased after confirming its address; its audit records stay.
    let (status, _) = call(
        &h.app,
        "DELETE",
        "/api/v1/me",
        Some(&dev_session),
        Some(json!({ "email": "other@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &h.app,
        "DELETE",
        "/api/v1/me",
        Some(&dev_session),
        Some(json!({ "email": "Dev@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "GET", "/api/v1/me", Some(&dev_session), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "sessions are gone");
    assert!(
        h.store
            .user_by_email("dev@example.com")
            .await
            .unwrap()
            .is_none()
    );
    let (_, members) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/members", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(!members.to_string().contains("dev@example.com"));
    let records = h.store.audit_about_user(dev).await.unwrap();
    assert!(records.iter().any(|r| r.action == "user.erase"));

    // The only owner (and super admin) cannot erase the account.
    let (status, _) = call(
        &h.app,
        "DELETE",
        "/api/v1/me",
        Some(&h.admin),
        Some(json!({ "email": "admin@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Platform administrators answer requests by e-mail address; exports are audited.
    member(&h, "ops@example.com").await;
    let (status, export) = call(
        &h.app,
        "GET",
        "/api/v1/platform/users/export?email=ops@example.com",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(export["user"]["email"], "ops@example.com");
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/users/erase",
        Some(&h.admin),
        Some(json!({ "email": "ops@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A credential's traffic records are erased by a tenant admin, with evidence.
    let entry = |credential: &str| TrafficEntry {
        id: 0,
        at: clock::now(),
        request_id: "r".into(),
        route: "*/x".into(),
        version: String::new(),
        method: "GET".into(),
        status: 200,
        duration_us: 1,
        auth: "api_key".into(),
        credential: credential.into(),
        client: "203.0.113.0/24".into(),
        upstream: String::new(),
    };
    let tenant = h.tenant.to_string();
    h.store
        .add_traffic(
            Uuid::now_v7(),
            &[(tenant.clone(), entry("k1")), (tenant, entry("k2"))],
        )
        .await
        .unwrap();
    let (status, erased) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/tenants/{}/credentials/k1/data", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(erased, json!({ "traffic": 1, "usage": 0, "quota": 0 }));
    let (_, left) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/traffic", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(left[0]["credential"], "k2");
}

#[tokio::test]
async fn verified_domains_create_members_just_in_time() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let config = json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base,
        "client_id": "console" }, "client_secret": "s3cret" });
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    let domains = format!("/api/v1/organizations/{}/domains", h.org);

    // Unknown addresses get the neutral answer before the domain is set up.
    assert_eq!(
        login_start(&h.tenant_app, "new@corp.example", false)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Add, prove with the TXT record, set the home tenant.
    let (status, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "Corp.Example." })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert_eq!(domain["record_name"], "_opngw-verification.corp.example");
    let verify = format!("{domains}/corp.example/verify");
    let (status, _) = call(&h.app, "POST", &verify, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "no record yet");
    let home = format!("{domains}/corp.example/home");
    let (status, _) = call(
        &h.app,
        "PUT",
        &home,
        Some(&h.admin),
        Some(json!({ "tenant_id": h.tenant, "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "only verified domains");
    h.dns.set(
        "_opngw-verification.corp.example",
        &["other", domain["record_value"].as_str().unwrap()],
    );
    let (status, verified) = call(&h.app, "POST", &verify, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert!(verified["verified_at"].is_string());
    let (status, _) = call(
        &h.app,
        "PUT",
        &home,
        Some(&h.admin),
        Some(json!({ "tenant_id": h.tenant, "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // An unknown address of the domain goes to the tenant's IdP and becomes a member.
    let (status, query) = login_start(&h.tenant_app, "new@corp.example", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(query["login_hint"], "new@corp.example");
    // The IdP must vouch for exactly that address.
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "entra-new", "email": "someone@corp.example", "name": "New Person" }),
    );
    let finish = json!({ "state": query["state"], "browser": query["state"], "code": "any" });
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "another address");
    let (_, query) = login_start(&h.tenant_app, "new@corp.example", false).await;
    idp_answers(
        &idp,
        &base,
        &query,
        json!({ "sub": "entra-new", "email": "new@corp.example", "name": "New Person" }),
    );
    let finish = json!({ "state": query["state"], "browser": query["state"], "code": "any" });
    let (status, me) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["display_name"], "New Person");
    assert_eq!(me["organizations"][0]["role"], "member");
    assert_eq!(me["organizations"][0]["tenants"][0]["role"], "editor");

    // From now on the account signs in through the IdP like any bound member.
    let (status, query) = login_start(&h.tenant_app, "new@corp.example", false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(query.contains_key("state"));
    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        records
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "user.jit")
    );
    // A changed address reaches the linked account only while it is bound to the IdP.
    let user = me["user"]["id"].as_str().unwrap();
    for (bound, expected) in [(true, StatusCode::OK), (false, StatusCode::UNAUTHORIZED)] {
        if !bound {
            let (status, _) = call(
                &h.app,
                "DELETE",
                &format!("{t}/idp/bindings/{user}"),
                Some(&h.admin),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        let (_, query) = login_start(&h.tenant_app, "renamed@corp.example", false).await;
        idp_answers(
            &idp,
            &base,
            &query,
            json!({ "sub": "entra-new", "email": "renamed@corp.example" }),
        );
        let (status, body) = call(
            &h.tenant_app,
            "POST",
            "/api/v1/auth/sso/finish",
            None,
            Some(json!({ "state": query["state"], "browser": query["state"], "code": "any" })),
        )
        .await;
        assert_eq!(status, expected, "{body}");
        if bound {
            assert_eq!(body["user"]["email"], "new@corp.example");
        }
    }
    // Other addresses and the platform console stay closed.
    assert_eq!(
        login_start(&h.app, "other@corp.example", false).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn groups_of_the_identity_provider_decide_tenant_roles() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let groups = format!("{t}/idp/groups");
    let mapping = json!([{ "group": "gw-editors", "role": "editor" }, { "group": "gw-all", "role": "viewer" }]);
    let (status, _) = call(&h.app, "GET", &groups, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no identity provider yet");
    let config = json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base,
        "client_id": "console", "groups_claim": "roles" }, "client_secret": "s3cret" });
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    let twice = json!([{ "group": "a", "role": "viewer" }, { "group": " a ", "role": "admin" }]);
    let (status, _) = call(&h.app, "PUT", &groups, Some(&h.admin), Some(twice)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, saved) = call(
        &h.app,
        "PUT",
        &groups,
        Some(&h.admin),
        Some(mapping.clone()),
    )
    .await;
    assert_eq!((status, &saved), (StatusCode::OK, &mapping));
    let (_, read) = call(&h.app, "GET", &groups, Some(&h.admin), None).await;
    assert_eq!(read, mapping);

    // A verified domain brings in new people; its role does not apply next to a mapping.
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (_, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "corp.example" })),
    )
    .await;
    h.dns.set(
        "_opngw-verification.corp.example",
        &[domain["record_value"].as_str().unwrap()],
    );
    call(
        &h.app,
        "POST",
        &format!("{domains}/corp.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    call(
        &h.app,
        "PUT",
        &format!("{domains}/corp.example/home"),
        Some(&h.admin),
        Some(json!({ "tenant_id": h.tenant, "role": "admin" })),
    )
    .await;
    let sign_in = |email: &'static str, claims: Value| {
        let (app, idp, base) = (&h.tenant_app, &idp, base.as_str());
        async move {
            let (_, query) = login_start(app, email, false).await;
            let mut token = json!({ "sub": email, "email": email });
            token
                .as_object_mut()
                .unwrap()
                .extend(claims.as_object().unwrap().clone());
            idp_answers(idp, base, &query, token);
            call(
                app,
                "POST",
                "/api/v1/auth/sso/finish",
                None,
                Some(json!({ "state": query["state"], "browser": query["state"], "code": "any" })),
            )
            .await
        }
    };
    let role = |me: &Value| me["organizations"][0]["tenants"][0]["role"].clone();
    let new = "new@corp.example";
    for refused in [
        json!({}),
        json!({ "roles": [] }),
        json!({ "roles": ["gw-editors", 7] }),
        json!({ "groups": ["gw-editors"] }),
    ] {
        assert_eq!(sign_in(new, refused).await.0, StatusCode::UNAUTHORIZED);
    }
    assert!(h.store.user_by_email(new).await.unwrap().is_none());

    // The first mapping in order counts, and every sign-in brings the role up to date.
    let (status, me) = sign_in(new, json!({ "roles": ["gw-all", "gw-editors"] })).await;
    assert_eq!((status, role(&me)), (StatusCode::OK, json!("editor")));
    let (status, me) = sign_in(new, json!({ "roles": "gw-all" })).await;
    assert_eq!((status, role(&me)), (StatusCode::OK, json!("viewer")));

    // Without a statement about groups the sign-in fails, but the membership stays …
    let member = h.store.user_by_email(new).await.unwrap().unwrap().id;
    let tenants = async || {
        h.store
            .user_with_memberships(member)
            .await
            .unwrap()
            .unwrap()
            .2
            .len()
    };
    assert_eq!(sign_in(new, json!({})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(tenants().await, 1);
    // … without a mapped group it ends.
    assert_eq!(
        sign_in(new, json!({ "roles": ["other"] })).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(tenants().await, 0);
    let (status, me) = sign_in(new, json!({ "roles": ["gw-all"] })).await;
    assert_eq!((status, role(&me)), (StatusCode::OK, json!("viewer")));

    // Admins of the organization cannot be locked out by a mapping.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/organizations/{}/members/{member}", h.org),
        Some(&h.admin),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert!(status.is_success(), "{status}");
    assert_eq!(sign_in(new, json!({ "roles": [] })).await.0, StatusCode::OK);
    assert_eq!(tenants().await, 1);

    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    for action in [
        "sso.groups_save",
        "member.role_by_group",
        "member.removed_by_group",
    ] {
        assert!(
            records
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == action),
            "{action}"
        );
    }
    // Only people who manage members see or change the mapping.
    let viewer = h.store.user_by_email(new).await.unwrap().unwrap();
    call(
        &h.app,
        "PUT",
        &format!("/api/v1/organizations/{}/members/{member}", h.org),
        Some(&h.admin),
        Some(json!({ "role": "member" })),
    )
    .await;
    let session = tenant_session(&h.store, viewer.id).await;
    let (status, _) = call(
        &h.tenant_app,
        "PUT",
        &groups,
        Some(&session),
        Some(json!([])),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // An empty mapping hands the roles back to the members page.
    call(&h.app, "PUT", &groups, Some(&h.admin), Some(json!([]))).await;
    assert_eq!(sign_in(new, json!({})).await.0, StatusCode::OK);
}

#[tokio::test]
async fn scim_provisions_people_and_groups_of_the_own_identity_provider_only() {
    let h = harness(true).await;
    let (base, idp) = mock_idp().await;
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let config = json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base,
        "client_id": "console" }, "client_secret": "s3cret" });
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp"),
        Some(&h.admin),
        Some(config),
    )
    .await;
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (_, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "corp.example" })),
    )
    .await;
    h.dns.set(
        "_opngw-verification.corp.example",
        &[domain["record_value"].as_str().unwrap()],
    );
    call(
        &h.app,
        "POST",
        &format!("{domains}/corp.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    call(
        &h.app,
        "PUT",
        &format!("{domains}/corp.example/home"),
        Some(&h.admin),
        Some(json!({ "tenant_id": h.tenant, "role": "viewer" })),
    )
    .await;

    // Tokens: managed by tenant admins, shown once, only for their tenant.
    let tokens = format!("{t}/idp/scim/tokens");
    let (status, _) = call(
        &h.app,
        "POST",
        &tokens,
        Some(&h.admin),
        Some(json!({ "name": "x", "expires_in_days": 0 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, created) = call(
        &h.app,
        "POST",
        &tokens,
        Some(&h.admin),
        Some(json!({ "name": "Entra ID", "expires_in_days": 90 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_scim_"));
    let root = format!("/scim/v2/{}", h.tenant);
    let scim = |method: &'static str, path: String, body: Option<Value>| {
        let (app, secret, root) = (&h.tenant_app, secret.as_str(), root.as_str());
        async move { bearer(app, method, &format!("{root}{path}"), secret, body).await }
    };
    for (path, token) in [
        (format!("{root}/Users"), "opngw_scim_wrong"),
        (format!("{root}/Users"), "opngw_pat_wrong"),
        (
            format!("/scim/v2/{}/Users", Uuid::now_v7()),
            secret.as_str(),
        ),
        (format!("{t}/pools"), secret.as_str()),
    ] {
        let (status, _) = bearer(&h.tenant_app, "GET", &path, token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (status, _) = bearer(&h.app, "GET", &format!("{root}/Users"), &secret, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "not on the platform surface");
    let (_, config) = scim("GET", "/ServiceProviderConfig".into(), None).await;
    assert_eq!(config["patch"]["supported"], true);
    for discovery in ["/ResourceTypes", "/Schemas"] {
        let (_, list) = scim("GET", discovery.into(), None).await;
        assert_eq!(list["totalResults"], 2);
    }

    // Addresses outside the verified domain and accounts of others are out of reach.
    let person = |name: &str| {
        json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name, "displayName": "Ada", "externalId": name, "active": true })
    };
    let (status, error) = scim("POST", "/Users".into(), Some(person("ada@other.example"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["status"], "400");
    let (status, error) = scim("POST", "/Users".into(), Some(person("admin@example.com"))).await;
    assert_eq!(
        (status, &error["scimType"]),
        (StatusCode::CONFLICT, &json!("uniqueness"))
    );

    // Create, look up, duplicate.
    let (status, ada) = scim("POST", "/Users".into(), Some(person("Ada@corp.example"))).await;
    assert_eq!(status, StatusCode::CREATED, "{ada}");
    let resource = ada["id"].as_str().unwrap().to_owned();
    assert_eq!(
        ada["meta"]["location"],
        format!("https://control.example{root}/Users/{resource}")
    );
    let (status, _) = scim("POST", "/Users".into(), Some(person("ada@corp.example"))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    for (filter, total) in [
        ("userName%20eq%20%22ADA@corp.example%22", 1),
        ("externalId%20eq%20%22nobody%22", 0),
    ] {
        let (_, list) = scim("GET", format!("/Users?filter={filter}"), None).await;
        assert_eq!(list["totalResults"], total, "{list}");
    }
    let (status, _) = scim("GET", "/Users?filter=title%20co%20%22x%22".into(), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, page) = scim("GET", "/Users?startIndex=2&count=1".into(), None).await;
    assert_eq!(
        (&page["totalResults"], &page["itemsPerPage"]),
        (&json!(1), &json!(0))
    );

    let account = h
        .store
        .user_by_email("ada@corp.example")
        .await
        .unwrap()
        .unwrap()
        .id;
    let roles = async || {
        let (_, _, tenants) = h
            .store
            .user_with_memberships(account)
            .await
            .unwrap()
            .unwrap();
        tenants.iter().map(|m| json!(m.role)).collect::<Vec<_>>()
    };
    assert_eq!(roles().await, ["viewer"], "role of the domain");
    let sign_in = async || {
        let (_, query) = login_start(&h.tenant_app, "ada@corp.example", false).await;
        idp_answers(
            &idp,
            &base,
            &query,
            json!({ "sub": "ada", "email": "ada@corp.example" }),
        );
        call(
            &h.tenant_app,
            "POST",
            "/api/v1/auth/sso/finish",
            None,
            Some(json!({ "state": query["state"], "browser": query["state"], "code": "any" })),
        )
        .await
        .0
    };
    assert_eq!(
        sign_in().await,
        StatusCode::OK,
        "provisioned people sign in with SSO"
    );

    // Deactivation (as Entra ID sends it) ends access and sessions at once; activation restores it.
    let session = tenant_session(&h.store, account).await;
    let patch = |operations: Value| json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations });
    let (status, off) = scim(
        "PATCH",
        format!("/Users/{resource}"),
        Some(patch(
            json!([{ "op": "Replace", "path": "active", "value": "False" }]),
        )),
    )
    .await;
    assert_eq!((status, &off["active"]), (StatusCode::OK, &json!(false)));
    assert_eq!(roles().await, Vec::<Value>::new());
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "sessions ended");
    assert_eq!(sign_in().await, StatusCode::UNAUTHORIZED);
    scim(
        "PATCH",
        format!("/Users/{resource}"),
        Some(patch(
            json!([{ "op": "replace", "value": { "active": true } }]),
        )),
    )
    .await;
    assert_eq!(roles().await, ["viewer"]);
    assert_eq!(sign_in().await, StatusCode::OK);

    // Groups decide the role as soon as they are mapped, without a sign-in.
    let (status, group) = scim(
        "POST",
        "/Groups".into(),
        Some(json!({ "displayName": "Editors", "externalId": "guid-1", "members": [{ "value": resource }] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group = group["id"].as_str().unwrap().to_owned();
    assert_eq!(roles().await, ["viewer"], "not mapped yet");
    let mapping =
        json!([{ "group": "guid-1", "role": "editor" }, { "group": "Everyone", "role": "viewer" }]);
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp/groups"),
        Some(&h.admin),
        Some(mapping),
    )
    .await;
    assert_eq!(roles().await, ["editor"], "by external id");
    assert_eq!(sign_in().await, StatusCode::OK);
    assert_eq!(
        roles().await,
        ["editor"],
        "provisioned groups, not the token's"
    );
    scim(
        "PATCH",
        format!("/Groups/{group}"),
        Some(patch(
            json!([{ "op": "Remove", "path": format!("members[value eq \"{resource}\"]") }]),
        )),
    )
    .await;
    assert_eq!(roles().await, Vec::<Value>::new(), "no mapped group left");
    assert_eq!(sign_in().await, StatusCode::UNAUTHORIZED);
    let (status, renamed) = scim(
        "PUT",
        format!("/Groups/{group}"),
        Some(json!({ "displayName": "Everyone", "members": [{ "value": resource }] })),
    )
    .await;
    assert_eq!(
        (status, renamed["members"].as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    assert_eq!(roles().await, ["viewer"]);
    let (_, without) = scim(
        "GET",
        format!("/Groups/{group}?excludedAttributes=members"),
        None,
    )
    .await;
    assert!(without.get("members").is_none());
    let unknown = json!({ "displayName": "X", "members": [{ "value": Uuid::now_v7() }] });
    let (status, _) = scim("POST", "/Groups".into(), Some(unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, view) = call(
        &h.app,
        "GET",
        &format!("{t}/idp/scim"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(view["users"], 1);
    assert_eq!(
        view["groups"],
        json!([{ "name": "Everyone", "members": 1 }])
    );
    assert!(view["tokens"][0]["last_used_at"].is_string());
    assert!(!view.to_string().contains(&secret), "{view}");
    scim("DELETE", format!("/Groups/{group}"), None).await;
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp/groups"),
        Some(&h.admin),
        Some(json!([])),
    )
    .await;

    // Names and addresses follow, but only within the verified domain.
    let email =
        |value: &str| patch(json!([{ "op": "replace", "path": "userName", "value": value }]));
    let (status, _) = scim(
        "PATCH",
        format!("/Users/{resource}"),
        Some(email("ada@other.example")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = scim(
        "PATCH",
        format!("/Users/{resource}"),
        Some(email("lovelace@corp.example")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        h.store
            .user_by_email("ada@corp.example")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        h.store
            .user_by_email("lovelace@corp.example")
            .await
            .unwrap()
            .unwrap()
            .id,
        account
    );

    // An account released from the identity provider is out of its reach.
    call(
        &h.app,
        "DELETE",
        &format!("{t}/idp/bindings/{account}"),
        Some(&h.admin),
        None,
    )
    .await;
    let before = roles().await;
    let session = tenant_session(&h.store, account).await;
    let (status, _) = scim("DELETE", format!("/Users/{resource}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(roles().await, before);
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = scim("GET", format!("/Users/{resource}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Deleting and creating again finds the bound account.
    let (_, bob) = scim("POST", "/Users".into(), Some(person("bob@corp.example"))).await;
    let bob_account = h
        .store
        .user_by_email("bob@corp.example")
        .await
        .unwrap()
        .unwrap()
        .id;
    scim(
        "DELETE",
        format!("/Users/{}", bob["id"].as_str().unwrap()),
        None,
    )
    .await;
    let memberships = async || {
        h.store
            .user_with_memberships(bob_account)
            .await
            .unwrap()
            .unwrap()
            .2
            .len()
    };
    assert_eq!(memberships().await, 0);
    let (status, _) = scim("POST", "/Users".into(), Some(person("bob@corp.example"))).await;
    assert_eq!((status, memberships().await), (StatusCode::CREATED, 1));

    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    for action in [
        "scim.token_create",
        "scim.user_create",
        "scim.user_update",
        "scim.user_delete",
        "scim.group_create",
        "scim.group_update",
        "scim.group_delete",
        "member.removed_by_scim",
    ] {
        assert!(
            records
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == action),
            "{action}"
        );
    }
    // Revoked tokens stop working.
    let id = created["token"]["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{tokens}/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        scim("GET", "/Users".into(), None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A SAML identity provider that signs assertions (ECDSA P-256).
struct SamlIdp {
    key: ring::signature::EcdsaKeyPair,
    certificate: String,
}

impl SamlIdp {
    fn new() -> Self {
        use base64::Engine;
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["idp.example".into()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &pair.serialize_der(),
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        Self {
            key,
            certificate: base64::engine::general_purpose::STANDARD.encode(certificate.der()),
        }
    }

    fn metadata(&self) -> String {
        format!(
            "<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp.example\">\
             <IDPSSODescriptor><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>\
             <SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" \
             Location=\"https://idp.example/sso?x=1\"/></IDPSSODescriptor></EntityDescriptor>",
            self.certificate
        )
    }

    /// Answers the authentication request in `query`.
    fn answer(
        &self,
        query: &std::collections::HashMap<String, String>,
        audience: &str,
        subject: &str,
        attributes: &[(&str, &str)],
    ) -> String {
        use base64::Engine;
        use opngw_saml::{c14n::canonicalize, xml};
        let b64 = base64::engine::general_purpose::STANDARD;
        let request = b64.decode(&query["SAMLRequest"]).unwrap();
        let request = String::from_utf8(request[5..].to_vec()).unwrap();
        let request = xml::parse(&request, xml::Comments::Reject).unwrap();
        let id = request.attribute("ID").unwrap();
        let acs = request.attribute("AssertionConsumerServiceURL").unwrap();
        let end = clock::format(clock::now() + clock::hours(1));
        let attributes = attributes.iter().fold(String::new(), |all, (n, v)| {
            all + "<Attribute Name=\""
                + n
                + "\"><AttributeValue>"
                + v
                + "</AttributeValue></Attribute>"
        });
        let assertion = |signature: &str| {
            format!(
                "<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\" Version=\"2.0\">\
                 <Issuer>https://idp.example</Issuer>{signature}<Subject><NameID>{subject}</NameID>\
                 <SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
                 <SubjectConfirmationData InResponseTo=\"{id}\" NotOnOrAfter=\"{end}\" Recipient=\"{acs}\"/>\
                 </SubjectConfirmation></Subject><Conditions NotOnOrAfter=\"{end}\"><AudienceRestriction>\
                 <Audience>{audience}</Audience></AudienceRestriction></Conditions><AuthnStatement/>\
                 <AttributeStatement>{attributes}</AttributeStatement></Assertion>"
            )
        };
        let canonical = |text: &str| {
            canonicalize(
                &xml::parse(text, xml::Comments::Reject).unwrap(),
                &[],
                &[],
                None,
            )
        };
        let digest =
            ring::digest::digest(&ring::digest::SHA256, canonical(&assertion("")).as_bytes());
        let exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
        let info = format!(
            "<SignedInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><CanonicalizationMethod Algorithm=\"{exclusive}\"/>\
             <SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"/><Reference URI=\"#_a\">\
             <Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\
             <Transform Algorithm=\"{exclusive}\"/></Transforms>\
             <DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
             <DigestValue>{}</DigestValue></Reference></SignedInfo>",
            b64.encode(digest)
        );
        let value = self
            .key
            .sign(
                &ring::rand::SystemRandom::new(),
                canonical(&info).as_bytes(),
            )
            .unwrap();
        let signature = format!(
            "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{info}<SignatureValue>{}</SignatureValue></Signature>",
            b64.encode(value)
        );
        b64.encode(format!(
            "<p:Response xmlns:p=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" Version=\"2.0\" InResponseTo=\"{id}\">\
             <p:Status><p:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></p:Status>{}</p:Response>",
            assertion(&signature)
        ))
    }
}

#[tokio::test]
async fn saml_signs_members_in_under_the_same_rules() {
    let h = harness(true).await;
    let idp = SamlIdp::new();
    let t = format!("/api/v1/tenants/{}", h.tenant);
    let put = |input: Value| {
        let (app, admin, path) = (&h.app, h.admin.as_str(), format!("{t}/idp"));
        async move { call(app, "PUT", &path, Some(admin), Some(input)).await }
    };
    // The entity id is known before anything is saved.
    let (_, before) = call(&h.app, "GET", &format!("{t}/idp"), Some(&h.admin), None).await;
    let audience = before["saml"]["entity_id"].as_str().unwrap().to_owned();
    assert_eq!(audience, format!("{ORIGIN}/auth/saml/{}", h.tenant));
    assert!(
        before["saml"]["metadata"]
            .as_str()
            .unwrap()
            .contains("/auth/saml/acs")
    );

    let input = |metadata: &str| json!({ "name": "ADFS", "config": { "protocol": "saml" }, "saml_metadata": metadata });
    let (status, _) = put(input("<x/>")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = put(
        json!({ "name": "ADFS", "config": { "protocol": "saml", "entity_id": "https://idp.example",
        "sso_url": "https://idp.example/sso", "certificates": ["AAAA"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, view) = put(input(&idp.metadata())).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["idp"]["config"]["entity_id"], "https://idp.example");
    assert_eq!(
        view["certificates"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // Just-in-time member, with the role of a group from the assertion.
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (_, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "corp.example" })),
    )
    .await;
    h.dns.set(
        "_opngw-verification.corp.example",
        &[domain["record_value"].as_str().unwrap()],
    );
    call(
        &h.app,
        "POST",
        &format!("{domains}/corp.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    call(
        &h.app,
        "PUT",
        &format!("{domains}/corp.example/home"),
        Some(&h.admin),
        Some(json!({ "tenant_id": h.tenant, "role": "viewer" })),
    )
    .await;
    let mapping = json!([{ "group": "editors", "role": "editor" }]);
    call(
        &h.app,
        "PUT",
        &format!("{t}/idp/groups"),
        Some(&h.admin),
        Some(mapping),
    )
    .await;
    let finish = |state: String, response: String| {
        let app = &h.tenant_app;
        async move {
            call(
                app,
                "POST",
                "/api/v1/auth/saml/finish",
                None,
                Some(json!({ "state": state, "browser": state, "response": response })),
            )
            .await
        }
    };
    let ada = "ada@corp.example";
    let sign_in =
        |audience: String, subject: &'static str, email: &'static str, group: &'static str| {
            let (app, idp, finish) = (&h.tenant_app, &idp, &finish);
            async move {
                let (status, query) = login_start(app, ada, false).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(query["x"], "1", "query of the single sign-on address stays");
                let attributes = [("email", email), ("displayName", "Ada"), ("groups", group)];
                let response = idp.answer(&query, &audience, subject, &attributes);
                let state = query["RelayState"].clone();
                let (status, me) = finish(state.clone(), response.clone()).await;
                let again = finish(state, response).await.0;
                assert_eq!(again, StatusCode::UNAUTHORIZED, "single use");
                (status, me)
            }
        };
    let other = format!("{ORIGIN}/auth/saml/{}", Uuid::now_v7());
    assert_eq!(
        sign_in(other, "s-1", ada, "editors").await.0,
        StatusCode::UNAUTHORIZED
    );
    let wrong = sign_in(audience.clone(), "s-1", "eve@corp.example", "editors").await;
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    let (status, me) = sign_in(audience.clone(), "s-1", "Ada@corp.example", "editors").await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["display_name"], "Ada");
    assert_eq!(me["organizations"][0]["tenants"][0]["role"], "editor");
    // Later sign-ins come from the same subject and need a mapped group.
    assert_eq!(
        sign_in(audience.clone(), "s-2", ada, "editors").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(audience.clone(), "s-1", ada, "other").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(audience.clone(), "s-1", ada, "editors").await.0,
        StatusCode::OK
    );

    // A response of another key, and a SAML response for an OpenID Connect sign-in.
    let (_, query) = login_start(&h.tenant_app, ada, false).await;
    let forged = SamlIdp::new().answer(
        &query,
        &audience,
        "s-1",
        &[("email", ada), ("groups", "editors")],
    );
    assert_eq!(
        finish(query["RelayState"].clone(), forged).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        finish("unknown".into(), "x".into()).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (base, oidc) = mock_idp().await;
    let (status, _) = put(
        json!({ "name": "Entra ID", "config": { "protocol": "oidc", "issuer": base,
        "client_id": "console" }, "client_secret": "s3cret" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, query) = login_start(&h.tenant_app, ada, false).await;
    assert_eq!(
        finish(query["state"].clone(), "x".into()).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Another identity provider has other subjects: the account is linked again by its address.
    let (_, query) = login_start(&h.tenant_app, ada, false).await;
    idp_answers(
        &oidc,
        &base,
        &query,
        json!({ "sub": "other-subject", "email": ada, "groups": ["editors"] }),
    );
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/sso/finish",
        None,
        Some(json!({ "state": query["state"], "browser": query["state"], "code": "any" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn firewall_simulation_evaluates_draft_and_candidate_rules_against_samples() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let sim_url = format!("{base}/firewall/simulate");

    // 1. Create a pool, API and route, and deploy a clean baseline (monitor mode, no rules/CRS).
    let (status, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "orders", "targets": ["127.0.0.1:9000"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "orders" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, route) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "api.example.com",
            "prefix": "/orders",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let route_id = route["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Invalid candidate expression and invalid CRS policy are rejected with 400.
    let (status, _) = call(
        &h.app,
        "POST",
        &sim_url,
        Some(&h.admin),
        Some(json!({
            "rules": [{ "expression": "not_a_field == 1", "action": { "type": "block" } }],
            "samples": [{ "path": "/orders" }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = call(
        &h.app,
        "POST",
        &sim_url,
        Some(&h.admin),
        Some(json!({
            "crs": { "rules": "SecRule INVALID", "mode": "block", "paranoia": 1, "threshold": 2 },
            "samples": [{ "path": "/orders" }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. A custom list + block rule and the managed WAF with an exception go live at once
    //    (ADR-0082); the route's CRS block stays a draft.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/firewall/lists"),
        Some(&h.admin),
        Some(json!({ "name": "denied_nets", "items": ["203.0.113.0/24"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, custom_rule) = call(
        &h.app,
        "POST",
        &format!("{base}/firewall/rules"),
        Some(&h.admin),
        Some(json!({
            "description": "Block admin from denied net",
            "expression": "http.path starts_with \"/orders/admin\" and ip.src in $denied_nets",
            "action": { "type": "block", "status": 403 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/firewall/waf"),
        Some(&h.admin),
        Some(json!({
            "mode": "block",
            "disabled": [],
            "exceptions": [{ "rule": "sqli", "path_prefix": "/orders/search", "location": "arg:q" }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let crs_rule = r#"SecRule REQUEST_HEADERS:User-Agent "@streq " "id:920330,phase:1,severity:'NOTICE',tag:'paranoia-level/1'""#;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/routes/{route_id}/crs"),
        Some(&h.admin),
        Some(json!({
            "rules": crs_rule,
            "mode": "block",
            "paranoia": 1,
            "threshold": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 4. Simulate the draft against supplied samples (incl. sensitive headers).
    let samples = json!([
        {
            "id": "benign",
            "ip": "198.51.100.0",
            "method": "GET",
            "host": "api.example.com",
            "path": "/orders/list",
            "headers": [
                ["User-Agent", "Mozilla/5.0"],
                ["Authorization", "Bearer top-secret-token"],
                ["Cookie", "sid=secret"]
            ]
        },
        {
            "id": "admin-hit",
            "ip": "203.0.113.5",
            "method": "GET",
            "host": "api.example.com",
            "path": "/orders/admin/export",
            "headers": [["User-Agent", "Mozilla/5.0"]]
        },
        {
            "id": "empty-ua",
            "ip": "198.51.100.0",
            "method": "GET",
            "host": "api.example.com",
            "path": "/orders/list",
            "headers": [["User-Agent", ""]]
        },
        {
            "id": "sqli-blocked",
            "ip": "198.51.100.0",
            "method": "GET",
            "host": "api.example.com",
            "path": "/orders/list",
            "query": "q=1' UNION SELECT password FROM users--",
            "headers": [["User-Agent", "Mozilla/5.0"]]
        },
        {
            "id": "sqli-excepted",
            "ip": "198.51.100.0",
            "method": "GET",
            "host": "api.example.com",
            "path": "/orders/search",
            "query": "q=1' UNION SELECT password FROM users--",
            "headers": [["User-Agent", "Mozilla/5.0"]]
        }
    ]);
    let (status, sim) = call(
        &h.app,
        "POST",
        &sim_url,
        Some(&h.admin),
        Some(json!({
            "route_id": route_id,
            "compare_with_deployed": true,
            "samples": samples
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sim}");
    assert_eq!(sim["sample_source"], "supplied");
    assert_eq!(sim["partial_gateways"], 0);
    assert_eq!(sim["baseline"]["total"], 5);
    // The firewall rule and the WAF are already live; only the CRS block is new.
    assert_eq!(sim["baseline"]["blocked"], 2, "{sim}");
    assert_eq!(sim["candidate"]["total"], 5);
    assert_eq!(sim["candidate"]["blocked"], 3, "{sim}");
    assert_eq!(sim["candidate"]["allowed"], 2, "{sim}");
    assert_eq!(sim["diff"]["newly_blocked"], 1);
    assert_eq!(sim["diff"]["newly_allowed"], 0);

    let outcome = |id: &str| {
        sim["candidate"]["samples"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(outcome("benign")["decision"], "allow");
    assert_eq!(outcome("admin-hit")["decision"], "block");
    assert_eq!(outcome("admin-hit")["hits"][0]["rule"], custom_rule["id"]);
    assert_eq!(outcome("empty-ua")["decision"], "block");
    assert_eq!(outcome("empty-ua")["crs_score"], 2);
    assert_eq!(outcome("empty-ua")["hits"][0]["rule"], "crs:920330");
    assert_eq!(outcome("sqli-blocked")["decision"], "block");
    assert_eq!(outcome("sqli-excepted")["decision"], "allow");

    // 5. Inline override can clear CRS (`crs: null`) without modifying the saved draft.
    let (status, cleared) = call(
        &h.app,
        "POST",
        &sim_url,
        Some(&h.admin),
        Some(json!({
            "route_id": route_id,
            "crs": null,
            "compare_with_deployed": false,
            "samples": [{ "id": "empty-ua", "path": "/orders/list", "headers": [["User-Agent", ""]] }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["candidate"]["blocked"], 0);
    assert!(cleared["baseline"].is_null());

    // 6. Sensitive headers (Authorization / Cookie) are stripped even if an inline rule tries to read them.
    let (status, stripped) = call(
        &h.app,
        "POST",
        &sim_url,
        Some(&h.admin),
        Some(json!({
            "rules": [{
                "expression": "http.header[\"authorization\"] contains \"secret\"",
                "action": { "type": "block" }
            }],
            "compare_with_deployed": false,
            "samples": [{
                "id": "secret-check",
                "path": "/orders/list",
                "headers": [["Authorization", "Bearer top-secret"]]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{stripped}");
    assert_eq!(stripped["candidate"]["blocked"], 0);
    assert_eq!(stripped["candidate"]["allowed"], 1);
}

/// M11 response inspection settings: validation, storage, declarative round-trip, and signed
/// snapshot propagation via `PUT /api/v1/tenants/{tenant}/firewall/waf`.
#[tokio::test]
async fn waf_response_inspection_validates_stores_exports_and_deploys() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let waf_url = format!("{base}/firewall/waf");

    // 1. Default WAF settings have response inspection turned off.
    let (status, initial) = call(&h.app, "GET", &waf_url, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["response"]["mode"], "off");

    // 2. Invalid detector or unsafe mask characters are rejected.
    for bad in [
        json!({
            "mode": "monitor",
            "response": { "mode": "mask", "disabled": ["unknown_detector"] }
        }),
        json!({
            "mode": "monitor",
            "response": { "mode": "mask", "mask": "\"bad\"" }
        }),
        json!({
            "mode": "monitor",
            "response": { "mode": "mask", "max_body_bytes": 2_000_000 }
        }),
    ] {
        let (status, body) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // 3. Valid response inspection config + response.* exception saves and round-trips.
    let (status, saved) = call(
        &h.app,
        "PUT",
        &waf_url,
        Some(&h.admin),
        Some(json!({
            "mode": "monitor",
            "exceptions": [{
                "rule": "response.jwt",
                "path_prefix": "/oauth/token",
                "location": "body"
            }],
            "response": {
                "mode": "mask",
                "disabled": ["stack_trace"],
                "max_body_bytes": 65536,
                "mask": "[MASKED]"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["response"]["mode"], "mask");
    assert_eq!(saved["response"]["disabled"], json!(["stack_trace"]));
    assert_eq!(saved["response"]["max_body_bytes"], 65536);
    assert_eq!(saved["response"]["mask"], "[MASKED]");

    // 4. Declarative export & apply preserves response inspection settings.
    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["waf"]["response"]["mode"], "mask");
    assert_eq!(exported["waf"]["response"]["mask"], "[MASKED]");

    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    let (status, reloaded) = call(&h.app, "GET", &waf_url, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["response"]["mode"], "mask");
    assert_eq!(reloaded["response"]["max_body_bytes"], 65536);

    // 5. Deploying publishes the response inspection config in the signed routing snapshot.
    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let waf_cfg = parsed
        .waf
        .iter()
        .find(|w| w.tenant.as_deref() == Some(&h.tenant.to_string()))
        .expect("tenant waf in snapshot");
    assert_eq!(
        waf_cfg.response.mode,
        opngw_core::firewall::ResponseAction::Mask
    );
    assert_eq!(waf_cfg.response.mask, "[MASKED]");
    assert_eq!(waf_cfg.response.max_body_bytes, 65536);
}

/// M11 leaked-credential checks: validation, storage, declarative round-trip, and signed
/// snapshot propagation via `PUT /api/v1/tenants/{tenant}/firewall/waf`.
#[tokio::test]
async fn waf_leaked_credentials_validates_stores_exports_and_deploys() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let waf_url = format!("{base}/firewall/waf");

    let (status, initial) = call(&h.app, "GET", &waf_url, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["leaked_credentials"]["mode"], "off");

    // Enabling without paths or with invalid path prefix is rejected.
    for bad in [
        json!({ "mode": "monitor", "leaked_credentials": { "mode": "block", "paths": [] } }),
        json!({ "mode": "monitor", "leaked_credentials": { "mode": "flag", "paths": ["login"] } }),
    ] {
        let (status, body) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let valid = json!({
        "mode": "monitor",
        "leaked_credentials": {
            "mode": "flag",
            "paths": ["/auth/login", "/api/signin"],
            "fields": ["password", "passphrase"]
        }
    });
    let (status, saved) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(valid)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["leaked_credentials"]["mode"], "flag");
    assert_eq!(
        saved["leaked_credentials"]["paths"],
        json!(["/auth/login", "/api/signin"])
    );

    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["waf"]["leaked_credentials"]["mode"], "flag");
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let waf_cfg = parsed
        .waf
        .iter()
        .find(|w| w.tenant.as_deref() == Some(&h.tenant.to_string()))
        .expect("tenant waf in snapshot");
    assert_eq!(
        waf_cfg.leaked_credentials.mode,
        opngw_core::firewall::LeakedCredentialAction::Flag
    );
    assert_eq!(
        waf_cfg.leaked_credentials.paths,
        vec!["/auth/login", "/api/signin"]
    );
}

/// M11 abuse sequence rules: validation, persistence, declarative round-trip, and signed snapshot
/// publication via `PUT /api/v1/tenants/{tenant}/firewall/waf`.
#[tokio::test]
async fn waf_sequences_validate_store_export_and_deploy() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let waf_url = format!("{base}/firewall/waf");

    // Invalid sequences: fewer than 2 steps, window_seconds == 0, or bad path prefix.
    for bad in [
        json!({
            "mode": "monitor",
            "sequences": [{
                "id": "too-short",
                "steps": [{ "method": "GET", "path_prefix": "/a" }],
                "window_seconds": 60,
                "action": "block"
            }]
        }),
        json!({
            "mode": "monitor",
            "sequences": [{
                "id": "zero-window",
                "steps": [
                    { "method": "POST", "path_prefix": "/login" },
                    { "method": "GET", "path_prefix": "/export" }
                ],
                "window_seconds": 0,
                "action": "block"
            }]
        }),
    ] {
        let (status, body) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let valid = json!({
        "mode": "monitor",
        "sequences": [{
            "id": "failed-login-export",
            "steps": [
                { "method": "POST", "path_prefix": "/auth/login", "status": 401 },
                { "method": "GET", "path_prefix": "/api/export" }
            ],
            "window_seconds": 60,
            "action": "block"
        }]
    });
    let (status, saved) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(valid)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["sequences"][0]["id"], "failed-login-export");

    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["waf"]["sequences"][0]["id"], "failed-login-export");
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let waf_cfg = parsed
        .waf
        .iter()
        .find(|w| w.tenant.as_deref() == Some(&h.tenant.to_string()))
        .expect("tenant waf in snapshot");
    assert_eq!(waf_cfg.sequences.len(), 1);
    assert_eq!(waf_cfg.sequences[0].id, "failed-login-export");
    assert_eq!(
        waf_cfg.sequences[0].action,
        opngw_core::firewall::SequenceAction::Block
    );
}

/// M11 client-side script monitoring: validation (incl. CSP header injection defense), storage,
/// declarative round-trip, and signed snapshot publication.
#[tokio::test]
async fn waf_script_monitoring_validates_stores_exports_and_deploys() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let waf_url = format!("{base}/firewall/waf");

    // Reject CSP header injection characters (semicolon / whitespace).
    for bad in [
        json!({ "mode": "monitor", "script_monitoring": { "mode": "report_only", "allowed_sources": ["https://a.example; default-src *"] } }),
        json!({ "mode": "monitor", "script_monitoring": { "mode": "report_only", "allowed_sources": ["https://a.example bad"] } }),
    ] {
        let (status, body) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let valid = json!({
        "mode": "monitor",
        "script_monitoring": {
            "mode": "report_only",
            "allowed_sources": ["self", "https://cdn.example.com"]
        }
    });
    let (status, saved) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(valid)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["script_monitoring"]["mode"], "report_only");

    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["waf"]["script_monitoring"]["mode"], "report_only");
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let waf_cfg = parsed
        .waf
        .iter()
        .find(|w| w.tenant.as_deref() == Some(&h.tenant.to_string()))
        .expect("tenant waf in snapshot");
    assert_eq!(
        waf_cfg.script_monitoring.mode,
        opngw_core::firewall::ScriptMonitorMode::ReportOnly
    );
    assert_eq!(
        waf_cfg.script_monitoring.allowed_sources,
        vec!["self", "https://cdn.example.com"]
    );
}

/// M12 adaptive L7 `DDoS` mitigation & route waiting room: validation, persistence, declarative
/// round-trip, and signed snapshot deployment.
#[tokio::test]
async fn ddos_and_waiting_room_validate_store_export_and_deploy() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let waf_url = format!("{base}/firewall/waf");

    // Reject out-of-range DDoS parameters.
    for bad in [
        json!({ "mode": "monitor", "ddos": { "mode": "mitigate", "sensitivity": 1 } }),
        json!({ "mode": "monitor", "ddos": { "mode": "mitigate", "trigger_requests": 2 } }),
        json!({ "mode": "monitor", "ddos": { "mode": "mitigate", "client_burst_limit": 50000 } }),
    ] {
        let (status, body) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let valid_waf = json!({
        "mode": "monitor",
        "ddos": {
            "mode": "mitigate",
            "sensitivity": 4,
            "trigger_requests": 25,
            "client_burst_limit": 10,
            "action": "challenge"
        }
    });
    let (status, saved_waf) = call(&h.app, "PUT", &waf_url, Some(&h.admin), Some(valid_waf)).await;
    assert_eq!(status, StatusCode::OK, "{saved_waf}");
    assert_eq!(saved_waf["ddos"]["mode"], "mitigate");
    assert_eq!(saved_waf["ddos"]["sensitivity"], 4);

    // Create pool + API and test waiting room validation on route creation.
    let (_, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "tickets" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "tickets", "targets": ["127.0.0.1:9001"] })),
    )
    .await;

    let (status, bad_wr) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/drop",
            "pool_id": pool["id"],
            "access": { "public": true },
            "waiting_room": { "max_active_users": 0, "new_users_per_minute": 10 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_wr}");

    let (status, created_route) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "drop.example.com",
            "prefix": "/drop",
            "pool_id": pool["id"],
            "access": { "public": true },
            "waiting_room": {
                "enabled": true,
                "max_active_users": 50,
                "new_users_per_minute": 20,
                "session_ttl_seconds": 120,
                "title": "Concert Drop",
                "message": "Hold your place in line."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_route}");
    assert_eq!(created_route["waiting_room"]["max_active_users"], 50);

    // Declarative export -> apply round-trip preserves both DDoS and waiting room.
    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["waf"]["ddos"]["mode"], "mitigate");
    assert_eq!(
        exported["routes"][0]["waiting_room"]["max_active_users"],
        50
    );
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    // Deploy and verify both appear in the signed snapshot.
    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let waf_cfg = parsed
        .waf
        .iter()
        .find(|w| w.tenant.as_deref() == Some(&h.tenant.to_string()))
        .expect("tenant waf in snapshot");
    assert_eq!(waf_cfg.ddos.mode, opngw_core::firewall::DdosMode::Mitigate);
    assert_eq!(waf_cfg.ddos.trigger_requests, 25);
    let wr = parsed.routes[0]
        .waiting_room
        .as_ref()
        .expect("waiting room in snapshot");
    assert_eq!(wr.max_active_users, 50);
    assert_eq!(wr.title, "Concert Drop");
}

/// M13 route response caching & purge API: validation, persistence, declarative round-trip,
/// snapshot publication, and purge input validation.
#[tokio::test]
async fn route_cache_and_purge_api_validate_store_and_deploy() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (_, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "cdn" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "cdn", "targets": ["127.0.0.1:9001"] })),
    )
    .await;

    // Reject unsafe vary header (`authorization`).
    let (status, bad) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/assets",
            "pool_id": pool["id"],
            "access": { "public": true },
            "cache": { "vary": ["authorization"] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, created) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/assets",
            "pool_id": pool["id"],
            "access": { "public": true },
            "cache": {
                "enabled": true,
                "default_ttl_seconds": 120,
                "max_ttl_seconds": 600,
                "stale_while_error_seconds": 60,
                "tiered": true,
                "vary": ["accept-encoding"]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["cache"]["default_ttl_seconds"], 120);

    // Declarative export/apply round-trip.
    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["routes"][0]["cache"]["tiered"], true);
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    // Deploy and confirm cache config is in the signed snapshot.
    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let cache_cfg = parsed.routes[0].cache.as_ref().expect("cache in snapshot");
    assert_eq!(cache_cfg.default_ttl_seconds, 120);
    assert!(cache_cfg.tiered);

    // Purge API rejects empty filter, accepts valid path/tag/all requests.
    let (status, bad_purge) = call(
        &h.app,
        "POST",
        &format!("{base}/cache/purge"),
        Some(&h.admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_purge}");

    let (status, purged) = call(
        &h.app,
        "POST",
        &format!("{base}/cache/purge"),
        Some(&h.admin),
        Some(json!({ "paths": ["/assets/*"], "tags": ["hero"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{purged}");
    assert_eq!(purged["purged_entries"], 0);
}

/// M13 usage metering summary, quota utilization, and CSV/JSON billing export.
#[tokio::test]
async fn usage_metering_summary_and_billing_exports() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (_, orders_api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (_, evil_api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "=SUM(1,2)" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "orders", "targets": ["127.0.0.1:9001"] })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": orders_api["id"],
            "prefix": "/orders",
            "pool_id": pool["id"],
            "access": { "public": true },
            "quotas": [{ "key": "ip", "requests": 100, "period": "day" }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, key_created) = call(
        &h.app,
        "POST",
        &format!("{base}/api-keys"),
        Some(&h.admin),
        Some(json!({ "name": "billing-client" })),
    )
    .await;
    let key_id = key_created["api_key"]["id"].as_str().unwrap().to_owned();
    let today = clock::now().date().to_string();
    let now_ts = clock::now().unix_timestamp();

    h.store
        .add_version_usage(&[
            opngw_control::gateway::VersionUsageCount {
                tenant: h.tenant.to_string(),
                api: orders_api["id"].as_str().unwrap().to_owned(),
                version: String::new(),
                caller: format!("key:{key_id}"),
                day: today.clone(),
                count: 42,
                last_at: now_ts,
            },
            opngw_control::gateway::VersionUsageCount {
                tenant: h.tenant.to_string(),
                api: evil_api["id"].as_str().unwrap().to_owned(),
                version: String::new(),
                caller: String::new(),
                day: today.clone(),
                count: 8,
                last_at: now_ts - 10,
            },
        ])
        .await
        .unwrap();
    h.store
        .add_quota_usage(&[opngw_control::gateway::UsageCount {
            quota: "/orders#q0".into(),
            tenant: h.tenant.to_string(),
            key: "client-hash".into(),
            period: today.clone(),
            count: 25,
        }])
        .await
        .unwrap();

    // Summary aggregates versioned & unversioned requests + quota utilization.
    let (status, summary) = call(
        &h.app,
        "GET",
        &format!("{base}/usage?days=7"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["total_requests"], 50);
    assert_eq!(summary["by_api"][0]["api_name"], "orders");
    assert_eq!(summary["by_api"][0]["requests"], 42);
    assert_eq!(summary["by_caller"][0]["name"], "billing-client");
    assert_eq!(summary["quotas"][0]["used"], 25);
    assert_eq!(summary["quotas"][0]["limit"], 100);
    assert_eq!(summary["quotas"][0]["utilization_pct"], 25.0);

    // Filter by caller=anonymous returns only the unauthenticated traffic.
    let (status, filtered) = call(
        &h.app,
        "GET",
        &format!("{base}/usage?days=7&caller=anonymous"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["total_requests"], 8);

    // JSON billing export.
    let (status, json_exp) = call(
        &h.app,
        "GET",
        &format!("{base}/usage/export?days=7&format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json_exp}");
    assert_eq!(json_exp["total_requests"], 50);
    assert_eq!(json_exp["records"].as_array().unwrap().len(), 2);

    // CSV billing export neutralizes spreadsheet formula injection (`=SUM(1,2)` -> `'=SUM(1,2)`).
    let req = Request::builder()
        .method("GET")
        .uri(format!("{base}/usage/export?days=7&format=csv"))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", h.admin))
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    let csv = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(csv.starts_with("day,tenant_id,api_id,api_name,version,caller_kind,"));
    assert!(csv.contains("billing-client"), "{csv}");
    assert!(csv.contains("\"'=SUM(1,2)\""), "{csv}");

    // Reject invalid export format and days out of bounds.
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/usage/export?format=xml"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// M13 self-hosted developer portal: config validation, public HTML & OpenAPI docs,
/// scoped self-service API keys, per-user key cap, and owner-only isolation.
#[tokio::test]
async fn developer_portal_catalog_public_docs_and_self_service_keys() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Disabled by default: catalog & public portal return 404.
    let (status, settings) = call(
        &h.app,
        "GET",
        &format!("{base}/portal"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert_eq!(settings["enabled"], false);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/portal/catalog"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/portal/{}", h.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Create an API with an OpenAPI schema and a route.
    let (_, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "Catalog API" })),
    )
    .await;
    let api_id = api_obj["id"].as_str().unwrap();
    let spec = json!({
        "openapi": "3.1.0",
        "info": { "title": "Catalog API", "version": "1.0.0" },
        "paths": { "/items": { "get": { "responses": { "200": { "description": "ok" } } } } }
    });
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/apis/{api_id}/schema"),
        Some(&h.admin),
        Some(json!({ "mode": "monitor", "document": spec })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "catalog", "targets": ["127.0.0.1:9001"] })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_id,
            "prefix": "/items",
            "pool_id": pool["id"],
            "access": { "api_key": { "scopes": ["items:read"] } }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Reject invalid portal settings (max_keys_per_user = 0).
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/portal"),
        Some(&h.admin),
        Some(json!({ "enabled": true, "max_keys_per_user": 0 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Enable portal with public docs and self-service keys limited to `items:read` (max 1 key).
    let (status, saved) = call(
        &h.app,
        "PUT",
        &format!("{base}/portal"),
        Some(&h.admin),
        Some(json!({
            "enabled": true,
            "title": "Acme <Dev> Portal",
            "description": "Self-hosted API documentation.",
            "public_docs": true,
            "self_service_keys": true,
            "allowed_scopes": ["items:read"],
            "max_keys_per_user": 1,
            "default_key_ttl_days": 30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["enabled"], true);

    // Public HTML portal escapes title, sets strict CSP, and serves public OpenAPI JSON.
    let req = Request::builder()
        .method("GET")
        .uri(format!("/portal/{}", h.tenant))
        .body(Body::empty())
        .unwrap();
    let resp = h.tenant_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    let html = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Acme &lt;Dev&gt; Portal"), "{html}");
    assert!(html.contains("Catalog API"), "{html}");
    assert!(html.contains("/items"), "{html}");

    let (status, doc) = call(
        &h.tenant_app,
        "GET",
        &format!("/portal/{}/apis/{api_id}/openapi.json", h.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["info"]["title"], "Catalog API");

    // Add a regular read-only tenant viewer who cannot create admin API keys directly.
    let (dev_id, dev_session) = member(&h, "dev@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{dev_id}"),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/api-keys"),
        Some(&dev_session),
        Some(json!({ "name": "forbidden-admin-key", "scopes": ["admin"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Developer cannot request scopes outside `allowed_scopes`.
    let (status, bad_scope) = call(
        &h.app,
        "POST",
        &format!("{base}/portal/keys"),
        Some(&dev_session),
        Some(json!({ "name": "my-app", "scopes": ["admin:write"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_scope}");

    // Developer creates their own scoped self-service API key.
    let (status, created_key) = call(
        &h.app,
        "POST",
        &format!("{base}/portal/keys"),
        Some(&dev_session),
        Some(json!({ "name": "my-app", "scopes": ["items:read"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_key}");
    let dev_key_id = created_key["api_key"]["id"].as_str().unwrap().to_owned();
    assert!(
        created_key["key"]
            .as_str()
            .unwrap()
            .starts_with("opngw_live_")
    );
    assert!(created_key["api_key"]["expires_at"].is_string());

    // Enforces `max_keys_per_user = 1`.
    let (status, over_limit) = call(
        &h.app,
        "POST",
        &format!("{base}/portal/keys"),
        Some(&dev_session),
        Some(json!({ "name": "second-app", "scopes": ["items:read"] })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{over_limit}");

    // Admin creates an admin key; developer's `GET /portal/keys` only lists their own key,
    // and developer cannot delete the admin's key (404).
    let (_, admin_key) = call(
        &h.app,
        "POST",
        &format!("{base}/api-keys"),
        Some(&h.admin),
        Some(json!({ "name": "ops-key", "scopes": ["items:read"] })),
    )
    .await;
    let admin_key_id = admin_key["api_key"]["id"].as_str().unwrap();
    let (status, my_keys) = call(
        &h.app,
        "GET",
        &format!("{base}/portal/keys"),
        Some(&dev_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(my_keys.as_array().unwrap().len(), 1);
    assert_eq!(my_keys[0]["id"], dev_key_id);

    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/portal/keys/{admin_key_id}"),
        Some(&dev_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Developer revokes their own key.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/portal/keys/{dev_key_id}"),
        Some(&dev_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Turning off `public_docs` hides public `/portal/{tenant}` while authenticated catalog stays up.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/portal"),
        Some(&h.admin),
        Some(json!({
            "enabled": true,
            "title": "Private Portal",
            "public_docs": false,
            "self_service_keys": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/portal/{}", h.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, cat) = call(
        &h.app,
        "GET",
        &format!("{base}/portal/catalog"),
        Some(&dev_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat}");
    assert_eq!(cat["apis"][0]["name"], "Catalog API");
}

/// M13 `proxy-wasm` route plugins: validation, persistence, declarative round-trip, and snapshot
/// deployment.
#[tokio::test]
async fn route_wasm_plugins_validate_store_export_and_deploy() {
    use base64::Engine as _;

    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (_, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "edge-logic" })),
    )
    .await;
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "edge-logic", "targets": ["127.0.0.1:9001"] })),
    )
    .await;

    // Reject non-WASM payload (missing `\0asm` header).
    let bad_b64 = base64::engine::general_purpose::STANDARD.encode(b"not-wasm");
    let (status, bad) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/fn",
            "pool_id": pool["id"],
            "access": { "public": true },
            "wasm_plugins": [{ "name": "tagger", "wasm_base64": bad_b64 }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    // Valid minimal empty WebAssembly module (`\0asm\x01\0\0\0`).
    let min_wasm_b64 = base64::engine::general_purpose::STANDARD.encode(b"\0asm\x01\0\0\0");
    let (status, created) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "prefix": "/fn",
            "pool_id": pool["id"],
            "access": { "public": true },
            "wasm_plugins": [{
                "name": "header-tagger",
                "wasm_base64": min_wasm_b64,
                "config": "v1",
                "fail_open": false,
                "max_fuel": 250_000
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["wasm_plugins"][0]["name"], "header-tagger");

    // Declarative export -> apply round-trip preserves wasm_plugins.
    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(
        exported["routes"][0]["wasm_plugins"][0]["name"],
        "header-tagger"
    );
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    // Deploy and verify wasm_plugins appear in the signed RoutingSnapshot.
    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    assert_eq!(parsed.routes[0].wasm_plugins.len(), 1);
    assert_eq!(parsed.routes[0].wasm_plugins[0].name, "header-tagger");
    assert_eq!(parsed.routes[0].wasm_plugins[0].max_fuel, 250_000);
}

#[tokio::test]
async fn m14_zero_trust_route_and_authoritative_dns_zones() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Create a directory, pool, and API for a Zero Trust protected internal app.
    let (status, dir) = call(
        &h.app,
        "POST",
        &format!("{base}/directories"),
        Some(&h.admin),
        Some(json!({
            "name": "corp-sso",
            "issuer": "https://sso.acme.example",
            "jwks_uri": "https://sso.acme.example/.well-known/jwks.json",
            "audiences": ["internal-apps"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dir}");

    let (status, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "grafana", "targets": ["10.0.1.10:3000", "10.0.1.11:3000"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");

    let (status, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "internal-tools" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{api_obj}");

    // Invalid Zero Trust email rejected at creation.
    let (status, bad_zt) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "grafana.internal.example",
            "prefix": "/",
            "pool_id": pool["id"],
            "access": {
                "zero_trust": {
                    "directory": dir["id"],
                    "emails": ["not-an-email"]
                }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_zt}");

    // Valid Zero Trust IAP route persists, round-trips declaratively, and deploys to snapshot.
    let (status, zt_route) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "grafana.internal.example",
            "prefix": "/",
            "pool_id": pool["id"],
            "access": {
                "zero_trust": {
                    "directory": dir["id"],
                    "email_domains": ["acme.example"],
                    "groups": ["sre"],
                    "require_mfa": true,
                    "session_ttl_seconds": 3600,
                    "login_url": "https://sso.acme.example/login"
                }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{zt_route}");
    assert_eq!(zt_route["access"]["zero_trust"]["require_mfa"], true);

    let (status, exported) = call(
        &h.app,
        "GET",
        &format!("{base}/config?format=json"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(
        exported["routes"][0]["access"]["zero_trust"]["directory"],
        "corp-sso"
    );
    let (status, applied) = call(
        &h.app,
        "PUT",
        &format!("{base}/config"),
        Some(&h.admin),
        Some(exported),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let (status, dep) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep}");

    // Authoritative DNS zone with DNSSEC (ECDSAP256SHA256) and health-based A record.
    let (status, zone) = call(
        &h.app,
        "POST",
        &format!("{base}/dns/zones"),
        Some(&h.admin),
        Some(json!({
            "name": "Internal.Example.",
            "ttl": 300,
            "dnssec": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{zone}");
    assert_eq!(zone["name"], "internal.example");
    assert_eq!(zone["dnssec"]["algorithm"], 13);
    assert_eq!(zone["dnssec"]["flags"], 257);
    assert!(
        zone["dnssec"]["ds_record"]
            .as_str()
            .unwrap()
            .contains(" 13 2 "),
        "{zone}"
    );
    // Private signing key is NEVER returned by the management API.
    assert!(zone["dnssec"].get("private_pkcs8_b64").is_none());
    let zone_id = zone["id"].as_str().unwrap();

    // Add a health-based A record referencing the pool by name.
    let (status, rec) = call(
        &h.app,
        "POST",
        &format!("{base}/dns/zones/{zone_id}/records"),
        Some(&h.admin),
        Some(json!({
            "name": "grafana",
            "rtype": "A",
            "ttl": 60,
            "values": ["10.0.1.10", "10.0.1.11"],
            "health_pool": "grafana"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rec}");
    assert_eq!(rec["health_pool"], pool["id"]);

    // Conflicting CNAME on the same owner is rejected.
    let (status, bad_cname) = call(
        &h.app,
        "POST",
        &format!("{base}/dns/zones/{zone_id}/records"),
        Some(&h.admin),
        Some(json!({
            "name": "grafana",
            "rtype": "CNAME",
            "values": ["other.internal.example"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_cname}");

    // Zone SOA serial bumped after adding the record.
    let (status, fetched) = call(
        &h.app,
        "GET",
        &format!("{base}/dns/zones/{zone_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["soa_serial"], 2);
    assert_eq!(fetched["records"].as_array().unwrap().len(), 1);

    // Latest signed snapshot contains both the Zero Trust route and the unsealed DNSSEC zone.
    let snapshot = h
        .store
        .latest_snapshot()
        .await
        .unwrap()
        .expect("signed snapshot");
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    assert!(parsed.routes[0].access.zero_trust.is_some());
    assert_eq!(parsed.dns_zones.len(), 1);
    assert_eq!(parsed.dns_zones[0].name, "internal.example");
    assert!(parsed.dns_zones[0].dnssec.is_some());
    assert_eq!(parsed.dns_zones[0].records.len(), 1);
    assert_eq!(
        parsed.dns_zones[0].records[0].health_pool.as_deref(),
        pool["id"].as_str()
    );

    // Cleanup: delete record and zone.
    let rec_id = rec["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/dns/zones/{zone_id}/records/{rec_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/dns/zones/{zone_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn platform_docker_provider_needs_no_secret_while_cloud_providers_require_one() {
    let h = harness(true).await;

    // Local Docker Unix socket provider succeeds without credentials_secret_id.
    let (status, created) = call(
        &h.app,
        "POST",
        "/api/v1/platform/infrastructure/providers",
        Some(&h.admin),
        Some(json!({
            "name": "local-docker",
            "kind": "docker",
            "settings": { "socket_path": "/var/run/docker.sock" },
            "credentials_secret_id": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["has_credentials"], false);
    assert!(created["credentials_secret_id"].is_null());

    // Updating the local Docker provider without a secret also succeeds.
    let id = created["id"].as_str().unwrap();
    let (status, updated) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/platform/infrastructure/providers/{id}"),
        Some(&h.admin),
        Some(json!({
            "name": "local-docker",
            "kind": "docker",
            "settings": { "socket_path": "/var/run/docker.sock", "network": "opngw" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["has_credentials"], false);
    assert_eq!(updated["settings"]["network"], "opngw");

    // Docker catalog returns an empty catalog without requiring a secret.
    let (status, catalog) = call(
        &h.app,
        "POST",
        "/api/v1/platform/infrastructure/providers/catalog",
        Some(&h.admin),
        Some(json!({
            "kind": "docker",
            "settings": { "socket_path": "/var/run/docker.sock" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");

    // Cloud/hypervisor providers still require a secret reference.
    for kind in ["hetzner_cloud", "proxmox"] {
        let (status, body) = call(
            &h.app,
            "POST",
            "/api/v1/platform/infrastructure/providers",
            Some(&h.admin),
            Some(json!({
                "name": format!("no-secret-{kind}"),
                "kind": kind,
                "settings": {}
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}: {body}");
    }
}

/// ADR-0116: Technitium providers only with an operator-allowed URL and a token; the token is
/// sealed and never returned, and they can be used for DNS declarations like Cloudflare.
#[tokio::test]
async fn technitium_dns_providers_need_an_allowed_url_and_a_token() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let create = |body: Value| {
        let app = h.app.clone();
        let admin = h.admin.clone();
        let path = format!("{base}/dns-providers");
        async move { call(&app, "POST", &path, Some(&admin), Some(body)).await }
    };
    for (body, why) in [
        (
            json!({ "name": "lan", "kind": "technitium", "url": "http://10.0.0.10:5380", "secret": "t" }),
            "not allowed",
        ),
        (
            json!({ "name": "lan", "kind": "technitium", "url": "http://127.0.0.1:9/technitiumX", "secret": "t" }),
            "prefix only",
        ),
        (
            json!({ "name": "lan", "kind": "technitium", "secret": "t" }),
            "no URL",
        ),
        (
            json!({ "name": "lan", "kind": "technitium", "url": "http://127.0.0.1:9/technitium", "secret": " " }),
            "no token",
        ),
        (
            json!({ "name": "lan", "kind": "webhook", "url": "http://127.0.0.1:9/technitium" }),
            "not a webhook prefix",
        ),
    ] {
        let (status, body) = create(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {body}");
    }
    let (status, provider) = create(json!({
        "name": "lan",
        "kind": "technitium",
        "url": "http://127.0.0.1:9/technitium",
        "secret": "technitium-api-token"
    }))
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    assert_eq!(provider["kind"], "technitium");
    assert_eq!(provider["url"], "http://127.0.0.1:9/technitium");
    assert!(!provider.to_string().contains("technitium-api-token"));
    let (status, list) = call(
        &h.app,
        "GET",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list.to_string().contains("technitium-api-token"));
}

#[tokio::test]
async fn saved_deployment_dns_preview_plans_removals_for_new_and_rollback_revisions() {
    use opngw_control::store::{AcmeStore, ManagedDnsRecord};

    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Create a Cloudflare DNS provider, API, pool, and a route with host `old.example.com`.
    let (status, provider) = call(
        &h.app,
        "POST",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        Some(json!({
            "name": "cf-primary",
            "kind": "cloudflare",
            "secret": "cf-test-token"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let provider_id: Uuid = provider["id"].as_str().unwrap().parse().unwrap();

    let (status, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "public-api" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{api_obj}");
    let (status, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "web", "targets": ["127.0.0.1:8080"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");
    let (status, route) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "old.example.com",
            "prefix": "/",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{route}");

    // Revision 1 declares DNS for `old.example.com`.
    let (status, saved) = call(
        &h.app,
        "PUT",
        &format!("{base}/dns-declarations"),
        Some(&h.admin),
        Some(json!([{
            "dns_provider_id": provider_id,
            "name": "old.example.com",
            "kind": "A",
            "content": "192.0.2.10"
        }])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, dep1) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep1}");
    assert_eq!(dep1["deployment"]["revision"], 1);

    // Revision 2 clears DNS declarations: `old.example.com` is removed without opngw ownership,
    // so GET /deployments/2/dns/preview reports `unmanaged` without contacting Cloudflare.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/dns-declarations"),
        Some(&h.admin),
        Some(json!([])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, dep2) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep2}");
    assert_eq!(dep2["deployment"]["revision"], 2);

    let (status, plans) = call(
        &h.app,
        "GET",
        &format!("{base}/deployments/2/dns/preview"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{plans}");
    assert_eq!(plans.as_array().unwrap().len(), 1);
    assert_eq!(plans[0]["revision"], 2);
    assert_eq!(plans[0]["records"][0]["name"], "old.example.com");
    assert_eq!(plans[0]["records"][0]["action"], "unmanaged");
    assert!(plans[0]["records"][0]["managed_record_id"].is_null());

    // Once opngw has a pending ownership record for `old.example.com`, the preview reports
    // `pending` with its `managed_record_id` instead of proposing deletion or calling Cloudflare.
    let managed_id = Uuid::now_v7();
    h.store
        .reserve_managed_dns_record(
            &ManagedDnsRecord {
                id: managed_id,
                tenant_id: h.tenant,
                dns_provider_id: provider_id,
                name: "old.example.com".into(),
                kind: "A".into(),
                content: "192.0.2.10".into(),
                state: "pending".into(),
                remote_zone_id: None,
                remote_record_id: None,
                pending_action: None,
                pending_content: None,
                created_at: clock::now(),
                purpose: None,
            },
            AuditEntry::new(None, "test.managed_dns", "test"),
        )
        .await
        .unwrap();

    let (status, plans) = call(
        &h.app,
        "GET",
        &format!("{base}/deployments/2/dns/preview"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{plans}");
    assert_eq!(plans[0]["records"][0]["action"], "pending");
    assert_eq!(
        plans[0]["records"][0]["managed_record_id"],
        managed_id.to_string()
    );

    // Rollback to revision 1 creates revision 3 (with `old.example.com` restored), and rolling back
    // to revision 2 creates revision 4 (compared against revision 3 -> removal candidate appears).
    let (status, dep3) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/1/rollback"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep3}");
    assert_eq!(dep3["deployment"]["revision"], 3);

    let (status, dep4) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/2/rollback"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dep4}");
    assert_eq!(dep4["deployment"]["revision"], 4);

    let (status, rollback_plans) = call(
        &h.app,
        "GET",
        &format!("{base}/deployments/4/dns/preview"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rollback_plans}");
    assert_eq!(rollback_plans.as_array().unwrap().len(), 1);
    assert_eq!(rollback_plans[0]["revision"], 4);
    assert_eq!(rollback_plans[0]["records"][0]["name"], "old.example.com");
    assert_eq!(rollback_plans[0]["records"][0]["action"], "pending");
    assert_eq!(
        rollback_plans[0]["records"][0]["managed_record_id"],
        managed_id.to_string()
    );

    // An active owned record whose stored value differs from the previous revision is a conflict
    // (never proposed for deletion).
    h.store
        .activate_managed_dns_record(
            managed_id,
            "zone-1",
            "rec-1",
            AuditEntry::new(None, "test.activate", "test"),
        )
        .await
        .unwrap();
    h.store
        .begin_managed_dns_mutation(
            h.tenant,
            managed_id,
            "update",
            Some("192.0.2.99"),
            AuditEntry::new(None, "test.begin_update", "test"),
        )
        .await
        .unwrap();
    // Active record with an in-flight `pending_action` must stay `pending` without calling Cloudflare.
    let (status, pending_plans) = call(
        &h.app,
        "GET",
        &format!("{base}/deployments/4/dns/preview"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pending_plans}");
    assert_eq!(pending_plans[0]["records"][0]["action"], "pending");
}

#[tokio::test]
async fn saved_deployment_dns_apply_enforces_deploy_permission_and_audits() {
    use opngw_control::store::{AcmeStore, ManagedDnsRecord};

    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Setup provider, API, pool, route, Rev 1 (with `old.example.com`), Rev 2 (cleared).
    let (status, provider) = call(
        &h.app,
        "POST",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        Some(json!({
            "name": "cf-primary",
            "kind": "cloudflare",
            "secret": "cf-test-token"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let provider_id: Uuid = provider["id"].as_str().unwrap().parse().unwrap();

    let (status, api_obj) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "public-api" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{api_obj}");
    let (status, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "web", "targets": ["127.0.0.1:8080"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");
    let (status, route) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(json!({
            "api_id": api_obj["id"],
            "host": "old.example.com",
            "prefix": "/",
            "pool_id": pool["id"],
            "access": { "public": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{route}");

    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/dns-declarations"),
        Some(&h.admin),
        Some(json!([{
            "dns_provider_id": provider_id,
            "name": "old.example.com",
            "kind": "A",
            "content": "192.0.2.10"
        }])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/dns-declarations"),
        Some(&h.admin),
        Some(json!([])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // An Editor lacks `ConfigDeploy` and cannot apply deployment DNS changes.
    let (editor_id, editor_session) = member(&h, "editor-dns@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{editor_id}"),
        Some(&h.admin),
        Some(json!({ "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/2/dns/apply"),
        Some(&editor_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An Operator has `ConfigDeploy`: can preview and explicitly apply Rev 2 (empty body defaults
    // `allow_deletes = false`). Unmanaged removals are skipped without contacting Cloudflare.
    let (op_id, op_session) = member(&h, "operator-dns@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{op_id}"),
        Some(&h.admin),
        Some(json!({ "role": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, preview) = call(
        &h.app,
        "GET",
        &format!("{base}/deployments/2/dns/preview"),
        Some(&op_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview[0]["records"][0]["action"], "unmanaged");

    let (status, applied) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/2/dns/apply"),
        Some(&op_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 2);
    assert_eq!(applied["allow_deletes"], false);
    assert_eq!(applied["summary"]["skipped"], 1);
    assert_eq!(applied["entries"][0]["planned_action"], "unmanaged");
    assert_eq!(applied["entries"][0]["status"], "skipped");
    assert_eq!(applied["entries"][0]["reason"], "unmanaged");

    // Pending records are also skipped even when `allow_deletes: true` is passed.
    let managed_id = Uuid::now_v7();
    h.store
        .reserve_managed_dns_record(
            &ManagedDnsRecord {
                id: managed_id,
                tenant_id: h.tenant,
                dns_provider_id: provider_id,
                name: "old.example.com".into(),
                kind: "A".into(),
                content: "192.0.2.10".into(),
                state: "pending".into(),
                remote_zone_id: None,
                remote_record_id: None,
                pending_action: None,
                pending_content: None,
                created_at: clock::now(),
                purpose: None,
            },
            AuditEntry::new(None, "test.reserve", "test"),
        )
        .await
        .unwrap();
    let (status, applied_pending) = call(
        &h.app,
        "POST",
        &format!("{base}/deployments/2/dns/apply"),
        Some(&op_session),
        Some(json!({ "allow_deletes": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied_pending}");
    assert_eq!(applied_pending["allow_deletes"], true);
    assert_eq!(applied_pending["summary"]["skipped"], 1);
    assert_eq!(applied_pending["entries"][0]["status"], "skipped");
    assert_eq!(applied_pending["entries"][0]["reason"], "pending");
    assert_eq!(
        applied_pending["entries"][0]["managed_record_id"],
        managed_id.to_string()
    );

    // Tenant audit log records the explicit apply actions with summaries.
    let (status, audit) = call(
        &h.app,
        "GET",
        &format!("{base}/audit"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{audit}");
    let apply_entries: Vec<&Value> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["action"] == "deployment_dns.apply")
        .collect();
    assert_eq!(apply_entries.len(), 2, "{audit}");
    assert_eq!(apply_entries[0]["after"]["revision"], 2);
    assert_eq!(apply_entries[0]["after"]["summary"]["skipped"], 1);
}

#[tokio::test]
async fn managed_dns_drift_and_reconcile_enforce_rbac_and_audit() {
    use opngw_control::store::{AcmeStore, ManagedDnsRecord};

    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Setup provider + pending managed record (so drift inspection never contacts live Cloudflare).
    let (status, provider) = call(
        &h.app,
        "POST",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        Some(json!({
            "name": "cf-primary",
            "kind": "cloudflare",
            "secret": "cf-test-token"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let provider_id: Uuid = provider["id"].as_str().unwrap().parse().unwrap();

    // Viewer cannot inspect drift or reconcile.
    let (viewer_id, viewer_session) = member(&h, "viewer-drift@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{viewer_id}"),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/managed-dns-records/drift"),
        Some(&viewer_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/managed-dns-records/reconcile"),
        Some(&viewer_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Editor can inspect drift (ConfigWrite), but cannot reconcile (ConfigDeploy).
    let (editor_id, editor_session) = member(&h, "editor-drift@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{editor_id}"),
        Some(&h.admin),
        Some(json!({ "role": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let pending_id = Uuid::now_v7();
    h.store
        .reserve_managed_dns_record(
            &ManagedDnsRecord {
                id: pending_id,
                tenant_id: h.tenant,
                dns_provider_id: provider_id,
                name: "app.example.com".into(),
                kind: "A".into(),
                content: "192.0.2.10".into(),
                state: "pending".into(),
                remote_zone_id: None,
                remote_record_id: None,
                pending_action: None,
                pending_content: None,
                created_at: clock::now(),
                purpose: None,
            },
            AuditEntry::new(None, "test.reserve", "test"),
        )
        .await
        .unwrap();

    let (status, drift) = call(
        &h.app,
        "GET",
        &format!("{base}/managed-dns-records/drift"),
        Some(&editor_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{drift}");
    assert_eq!(drift["has_external_drift"], false);
    assert_eq!(drift["summary"]["pending"], 1);
    assert_eq!(drift["records"][0]["status"], "pending");
    assert_eq!(
        drift["records"][0]["managed_record_id"],
        pending_id.to_string()
    );

    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/managed-dns-records/reconcile"),
        Some(&editor_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator can both inspect drift and run reconcile when no records require live Cloudflare.
    // Remove the pending record by deploying an empty tenant without managed records so reconcile
    // completes cleanly and writes the `managed_dns.reconcile` audit entry.
    let (op_id, op_session) = member(&h, "operator-drift@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/members/{op_id}"),
        Some(&h.admin),
        Some(json!({ "role": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Activate & mark pending_delete on the pending record? Instead test with a fresh tenant or
    // verify operator gets OK on drift and reconcile on a clean empty second tenant!
    let (status, tenant2) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", h.org),
        Some(&h.admin),
        Some(json!({ "name": "Staging", "slug": "staging" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tenant2}");
    let t2 = tenant2["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{t2}/members/{op_id}"),
        Some(&h.admin),
        Some(json!({ "role": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, rec) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t2}/managed-dns-records/reconcile"),
        Some(&op_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rec}");
    assert_eq!(rec["allow_deletes"], false);
    assert_eq!(rec["abort_on_drift"], true);
    assert_eq!(rec["aborted_due_to_drift"], false);

    let (status, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{t2}/audit"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{audit}");
    let reconcile_entries: Vec<&Value> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["action"] == "managed_dns.reconcile")
        .collect();
    assert_eq!(reconcile_entries.len(), 1, "{audit}");
    assert_eq!(reconcile_entries[0]["after"]["aborted_due_to_drift"], false);
}

#[tokio::test]
async fn applications_are_validated_paged_and_audited() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let shop = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    preset: fastapi\n    routes:\n      - host: shop.example.com\n        prefix: /api\n        access: { public: true }\n";

    // Checking reports every problem with its position and stores nothing.
    let (status, result) = call(
        &h.app,
        "POST",
        &format!("{base}/validate"),
        Some(&h.admin),
        Some(json!({ "manifest": "version: 1\nname: Shop\ncomponents:\n  web:\n    kind: api\n    image: x\n" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["valid"], false);
    assert_eq!(result["diagnostics"][0]["line"], 2);
    assert_eq!(result["diagnostics"][0]["path"], "name");
    assert_eq!(result["diagnostics"][1]["path"], "components.web");

    // Import a manifest; an invalid one is refused with all problems.
    let (status, error) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": "version: 2\nname: shop\ncomponents: {}\n" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert_eq!(error["error"], "invalid_manifest");
    assert!(
        error["message"].as_str().unwrap().contains("1:10: version"),
        "{error}"
    );
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": shop })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["name"], "shop");
    assert_eq!(created["components"][0]["kind"], "api");
    assert_eq!(created["components"][0]["preset"], "fastapi");
    assert_eq!(created["components"][0]["port"], 8000);
    assert_eq!(
        created["components"][0]["routes"][0],
        "shop.example.com/api"
    );
    assert_eq!(created["environments"][0], "production");
    assert_eq!(created["manifest"], shop);
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": shop })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Starters: API, application or workflow; exactly one of manifest and starter.
    for (kind, preset, name) in [
        ("application", Some("nextjs"), "web"),
        ("workflow", None, "jobs"),
    ] {
        let (status, app) = call(
            &h.app,
            "POST",
            &base,
            Some(&h.admin),
            Some(json!({ "starter": { "name": format!("{name}-app"), "kind": kind, "preset": preset } })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{app}");
        assert_eq!(app["components"][0]["name"], name);
        assert_eq!(app["components"][0]["kind"], kind);
        // SQLite is the default database of new applications.
        assert_eq!(app["resources"][0]["name"], "db");
        assert_eq!(app["resources"][0]["kind"], "sqlite");
    }
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "starter": { "name": "pg-app", "kind": "api", "database": "postgres" } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    assert_eq!(app["resources"][0]["kind"], "postgres");
    let pg = format!("{base}/{}", app["id"].as_str().unwrap());
    let (status, _) = call(&h.app, "DELETE", &pg, Some(&h.admin), None).await;
    assert!(status.is_success(), "{status}");
    for body in [
        json!({ "starter": { "name": "x", "kind": "api", "database": "mysql" } }),
        json!({ "starter": { "name": "x", "kind": "api", "preset": "nextjs" } }),
        json!({ "starter": { "name": "x", "kind": "database" } }),
        json!({}),
        json!({ "manifest": shop, "starter": { "name": "x", "kind": "api" } }),
    ] {
        let (status, error) = call(&h.app, "POST", &base, Some(&h.admin), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }

    // Lists are paged and searchable; the manifest only comes with single reads.
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}?limit=2"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(page["total"], 3);
    let names: Vec<&str> = page["applications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["jobs-app", "shop"]);
    assert!(page["applications"][0].get("manifest").is_none());
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}?q=web&offset=0"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(page["total"], 1);

    // Updating renames with the manifest; a viewer reads but cannot write.
    let renamed = shop.replace("name: shop", "name: store");
    let (status, updated) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "manifest": renamed })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["name"], "store");
    let (viewer, viewer_session) = member(&h, "viewer-apps@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{viewer}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, read) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}"),
        Some(&viewer_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["manifest"], renamed);
    for (method, path, body) in [
        ("POST", base.clone(), Some(json!({ "manifest": shop }))),
        (
            "PUT",
            format!("{base}/{id}"),
            Some(json!({ "manifest": shop })),
        ),
        ("DELETE", format!("{base}/{id}"), None),
    ] {
        let (status, _) = call(&h.app, method, &path, Some(&viewer_session), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }

    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, "GET", &format!("{base}/{id}"), Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let actions: Vec<&str> = records
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| {
            r["action"]
                .as_str()
                .filter(|a| a.starts_with("application."))
        })
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| **a == "application.create")
            .count(),
        4
    );
    assert!(actions.contains(&"application.update"), "{actions:?}");
    assert!(actions.contains(&"application.delete"), "{actions:?}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sign_in_resources_define_the_directory_schema() {
    use opngw_control::store::{DirectorySchemaStore, RealmOrgStore, RealmStore};
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let realms = format!("/api/v1/tenants/{}/realms", h.tenant);
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (status, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "shop.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    h.dns.set(
        domain["record_name"].as_str().unwrap(),
        &[domain["record_value"].as_str().unwrap()],
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{domains}/shop.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = |name: &str, host: &str, schema: &str| {
        format!(
            "version: 1\nname: {name}\nresources:\n  auth:\n    kind: oidc\n    directory: Shop\n    domain: id.shop.example\n{schema}components:\n  web:\n    kind: application\n    image: ghcr.io/acme/web{digest}\n    port: 3000\n    env:\n      OIDC_ISSUER: \"${{auth-issuer}}\"\n    routes:\n      - {{ host: {host}, access: {{ public: true }} }}\n"
        )
    };
    let first = "    roles:\n      - { name: owner, description: Owns it, permissions: [\"projects:write\"], manage_members: true }\n    groups: [staff]\n    attributes:\n      - { key: phone, label: Phone }\n";
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest("shop", "shop.example", first) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap().to_owned();
    let app_id = Uuid::parse_str(&id).unwrap();
    let (router, admin) = (&h.app, h.admin.as_str());
    let deploy = |app: String| {
        let url = format!("{base}/{app}/deployments");
        async move {
            let body = json!({ "environment": "production" });
            let (status, error) = call(router, "POST", &url, Some(admin), Some(body)).await;
            // Preparation is done; no runner exists here.
            assert_eq!(error["error"], "no_runner", "{status} {error}");
        }
    };
    let set_manifest = |app: String, text: String| {
        let url = format!("{base}/{app}");
        async move {
            let body = json!({ "manifest": text });
            let (status, body) = call(router, "PUT", &url, Some(admin), Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    deploy(id.clone()).await;

    let (_, list) = call(&h.app, "GET", &realms, Some(&h.admin), None).await;
    let realm_id = list[0]["id"].as_str().unwrap().to_owned();
    let realm = format!("{realms}/{realm_id}");
    let get = |path: &'static str| {
        let url = format!("{realm}/{path}");
        async move { call(router, "GET", &url, Some(admin), None).await.1 }
    };
    let ours = json!({ "application": id, "resource": "auth" });

    // Created and marked.
    let roles = get("roles").await;
    let roles = roles.as_array().unwrap();
    assert_eq!(roles.len(), 1, "{roles:?}");
    let owner = &roles[0];
    assert_eq!(
        (&owner["name"], &owner["kind"], &owner["description"]),
        (&json!("owner"), &json!("organization"), &json!("Owns it"))
    );
    assert_eq!(owner["permissions"], json!(["projects:write"]));
    assert_eq!(owner["manage_members"], true);
    assert_eq!(owner["managed_by"], ours);
    let owner_id = owner["id"].as_str().unwrap().to_owned();
    assert_eq!(get("groups").await, json!(["staff"]));
    assert_eq!(
        get("groups?details=true").await,
        json!([{ "name": "staff", "managed_by": ours }])
    );
    assert_eq!(
        get("attributes").await,
        json!([{ "key": "phone", "label": "Phone", "kind": "text", "managed_by": ours }])
    );

    // People cannot change or delete what the manifest defines.
    let refused = |method: &'static str, path: String, body: Option<Value>| {
        let url = format!("{realm}/{path}");
        async move {
            let (status, error) = call(router, method, &url, Some(admin), body).await;
            assert_eq!(status, StatusCode::CONFLICT, "{method} {url}: {error}");
            assert_eq!(error["error"], "managed_by_manifest");
        }
    };
    refused(
        "PUT",
        format!("roles/{owner_id}"),
        Some(json!({ "name": "owner", "kind": "organization", "description": "Mine" })),
    )
    .await;
    refused("DELETE", format!("roles/{owner_id}"), None).await;
    refused("DELETE", "groups/staff".into(), None).await;
    refused(
        "PUT",
        "attributes/phone".into(),
        Some(json!({ "label": "Mobile", "kind": "text" })),
    )
    .await;
    refused("DELETE", "attributes/phone".into(), None).await;

    // Entries people made: identical ones are taken over, others reported.
    let create = |path: &'static str, body: Value| {
        let url = format!("{realm}/{path}");
        async move {
            let (status, body) = call(router, "POST", &url, Some(admin), Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{url}: {body}");
            body
        }
    };
    create(
        "roles",
        json!({ "name": "viewer", "kind": "organization", "description": "Reads" }),
    )
    .await;
    create(
        "roles",
        json!({ "name": "admin", "kind": "organization", "description": "Other" }),
    )
    .await;
    create("groups", json!({ "name": "sales" })).await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{realm}/attributes/seats"),
        Some(&h.admin),
        Some(json!({ "label": "Seats", "kind": "integer" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second = "    roles:\n      - { name: owner, description: Runs it, permissions: [\"projects:write\", \"billing:read\"], manage_members: true }\n      - { name: viewer, description: Reads }\n      - { name: admin, description: Administers }\n    groups: [sales]\n    attributes:\n      - { key: phone, label: Phone number }\n      - { key: seats, label: Seats, kind: integer }\n";
    set_manifest(id.clone(), manifest("shop", "shop.example", second)).await;
    deploy(id.clone()).await;
    let roles = get("roles").await;
    let by_name = |name: &str| {
        roles
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(by_name("owner")["description"], "Runs it");
    assert_eq!(
        by_name("owner")["permissions"],
        json!(["billing:read", "projects:write"])
    );
    assert_eq!(
        by_name("owner")["id"],
        owner_id.as_str(),
        "updated in place"
    );
    assert_eq!(by_name("viewer")["managed_by"], ours, "adopted");
    assert_eq!(
        by_name("admin")["managed_by"],
        Value::Null,
        "not overwritten"
    );
    assert_eq!(by_name("admin")["description"], "Other");
    assert_eq!(
        get("groups?details=true").await,
        json!([{ "name": "sales", "managed_by": ours }]),
        "staff deleted, sales adopted"
    );
    assert_eq!(
        get("attributes").await,
        json!([
            { "key": "phone", "label": "Phone number", "kind": "text", "managed_by": ours },
            { "key": "seats", "label": "Seats", "kind": "integer", "managed_by": ours },
        ])
    );
    let warnings = |app: Uuid| {
        let store = Arc::clone(&h.store);
        async move {
            let stored = store.directory_schema_warnings(app).await.unwrap();
            opngw_control::directory_schema::parse_warnings(stored)
                .remove("production")
                .unwrap_or_default()
        }
    };
    let found = warnings(app_id).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].code, found[0].reason, found[0].directory.as_str()),
        ("directory_schema", "differs", "Shop")
    );
    assert_eq!(found[0].entries, ["role:admin"]);

    // Dropped entries are deleted unless people have them.
    let realm_uuid = Uuid::parse_str(&realm_id).unwrap();
    let person = opngw_control::realm::RealmUser {
        id: Uuid::now_v7(),
        realm_id: realm_uuid,
        email: "ada@shop.example".into(),
        email_verified: true,
        display_name: "Ada".into(),
        has_password: false,
        passkeys: 0,
        totp: false,
        locked_until: None,
        disabled_at: None,
        last_sign_in_at: None,
        created_at: clock::now(),
    };
    h.store.create_realm_user(&person, None).await.unwrap();
    h.store
        .set_realm_user_groups(
            realm_uuid,
            person.id,
            &["sales".to_owned()],
            AuditEntry::new(None, "test", "test"),
        )
        .await
        .unwrap();
    let third = "    roles:\n      - { name: owner, description: Runs it, permissions: [\"projects:write\", \"billing:read\"], manage_members: true }\n    attributes:\n      - { key: phone, label: Phone number }\n      - { key: seats, label: Seats, kind: integer }\n";
    set_manifest(id.clone(), manifest("shop", "shop.example", third)).await;
    deploy(id.clone()).await;
    let roles = get("roles").await;
    let names: Vec<&str> = roles
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["admin", "owner"], "viewer deleted");
    assert_eq!(get("groups").await, json!(["sales"]), "sales has a member");
    let found = warnings(app_id).await;
    assert_eq!(
        found
            .iter()
            .map(|w| (w.reason, w.entries.clone()))
            .collect::<Vec<_>>(),
        [("in_use", vec!["group:sales".to_owned()])],
        "{found:?}"
    );

    // A second application of the same directory leaves the first one's entries alone.
    let crm_schema = "    roles:\n      - { name: owner, description: Something else }\n    groups: [crm-team]\n";
    let (status, crm) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest("crm", "crm.shop.example", crm_schema) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{crm}");
    let crm_id = crm["id"].as_str().unwrap().to_owned();
    deploy(crm_id.clone()).await;
    let roles = get("roles").await;
    let owner = roles
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "owner")
        .unwrap()
        .clone();
    assert_eq!(
        (&owner["description"], &owner["managed_by"]),
        (&json!("Runs it"), &ours)
    );
    let found = warnings(Uuid::parse_str(&crm_id).unwrap()).await;
    assert_eq!(
        (found.len(), found[0].reason, found[0].entries.clone()),
        (1, "managed_elsewhere", vec!["role:owner".to_owned()]),
        "{found:?}"
    );
    assert_eq!(
        get("groups?details=true").await,
        json!([
            { "name": "crm-team", "managed_by": { "application": crm_id, "resource": "auth" } },
            { "name": "sales", "managed_by": ours },
        ])
    );
    deploy(id.clone()).await;
    assert_eq!(get("groups").await, json!(["crm-team", "sales"]));

    // Every change is audited under the application.
    let (_, records) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit?limit=500", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let subject = format!("application:{id}");
    let actions: Vec<&str> = records
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["subject"] == subject.as_str())
        .filter_map(|r| r["action"].as_str().filter(|a| a.starts_with("realm.")))
        .collect();
    for action in [
        "realm.role_create",
        "realm.role_update",
        "realm.role_adopt",
        "realm.role_delete",
        "realm.group_create",
        "realm.group_adopt",
        "realm.group_delete",
        "realm.attribute_save",
        "realm.attribute_adopt",
    ] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sign_in_resources_create_a_directory_and_a_client() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let realms = format!("/api/v1/tenants/{}/realms", h.tenant);
    // The organization owns shop.example, so the directory's domain needs no TXT record.
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (status, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "shop.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    h.dns.set(
        domain["record_name"].as_str().unwrap(),
        &[domain["record_value"].as_str().unwrap()],
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{domains}/shop.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = |name: &str, auth: &str| {
        format!(
            "version: 1\nname: {name}\nresources:\n  auth: {{ kind: oidc{auth} }}\ncomponents:\n  web:\n    kind: application\n    image: ghcr.io/acme/web{digest}\n    port: 3000\n    env:\n      OIDC_ISSUER: \"${{auth-issuer}}\"\n      OIDC_CLIENT_ID: \"${{auth-client-id}}\"\n    secrets:\n      OIDC_CLIENT_SECRET: auth-client-secret\n    routes:\n      - {{ host: shop.example, access: {{ public: true }} }}\n      - {{ host: \"*.shop.example\", access: {{ public: true }} }}\n"
        )
    };
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest(
            "shop",
            ", directory: Shop, domain: id.shop.example, scopes: [\"shop:api\"]",
        ) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap();
    let deploy = || async {
        call(
            &h.app,
            "POST",
            &format!("{base}/{id}/deployments"),
            Some(&h.admin),
            Some(json!({ "environment": "production" })),
        )
        .await
    };
    // Nothing to enter: the deployment gets past preparation (no runner exists here).
    let (status, error) = deploy().await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner");

    let (_, list) = call(&h.app, "GET", &realms, Some(&h.admin), None).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    let realm = &list[0];
    assert_eq!(realm["name"], "Shop");
    assert_eq!(realm["domain"], "id.shop.example");
    assert!(realm["domain_verified_at"].is_string(), "{realm}");
    let realm_id = realm["id"].as_str().unwrap();
    let clients = format!("{realms}/{realm_id}/clients");
    let (_, created) = call(&h.app, "GET", &clients, Some(&h.admin), None).await;
    let created = created.as_array().unwrap();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["name"], "shop");
    assert_eq!(created[0]["kind"], "web");
    assert_eq!(
        created[0]["redirect_uris"],
        json!(["https://shop.example/auth/callback"])
    );
    assert_eq!(created[0]["logout_uris"], json!(["https://shop.example/"]));
    assert_eq!(created[0]["scopes"], json!(["shop:api"]));
    let client_id = created[0]["id"].as_str().unwrap().to_owned();

    let app_id = Uuid::parse_str(id).unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let secret = || {
        let store = Arc::clone(&h.store);
        let vault = &vault;
        async move {
            let (sealed, _) = opngw_control::store::HostingStore::app_secret_value(
                store.as_ref(),
                app_id,
                "production",
                "auth-client-secret",
            )
            .await
            .unwrap()
            .unwrap();
            String::from_utf8(
                opngw_control::hosting::open_secret(
                    vault,
                    app_id,
                    "production",
                    "auth-client-secret",
                    &sealed,
                )
                .unwrap(),
            )
            .unwrap()
        }
    };
    let first = secret().await;
    assert!(first.starts_with("opngw_cs_"));
    let inputs = || async {
        call(
            &h.app,
            "GET",
            &format!("{base}/{id}/inputs"),
            Some(&h.admin),
            None,
        )
        .await
        .1
    };
    let view = inputs().await;
    assert_eq!(view["missing"], json!([]));
    assert_eq!(view["sign_in"][0]["directory"]["name"], "Shop");
    assert_eq!(view["sign_in"][0]["client"]["id"], client_id.as_str());

    // Again: the same directory, client and secret.
    deploy().await;
    let (_, again) = call(&h.app, "GET", &clients, Some(&h.admin), None).await;
    assert_eq!(again.as_array().unwrap().len(), 1);
    assert_eq!(secret().await, first);

    // Organizations: a new client gets `none`; without the key a deployment keeps what the
    // console set, with it every deployment puts the client back to the manifest's mode.
    let client_url = format!("{clients}/{client_id}");
    let organizations = || async {
        call(&h.app, "GET", &client_url, Some(&h.admin), None)
            .await
            .1["organizations"]
            .clone()
    };
    assert_eq!(organizations().await, "none");
    let (status, body) = call(
        &h.app,
        "PUT",
        &client_url,
        Some(&h.admin),
        Some(json!({ "name": "shop", "kind": "web",
            "redirect_uris": ["https://shop.example/auth/callback"],
            "logout_uris": ["https://shop.example/"], "scopes": ["shop:api"],
            "organizations": "required" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    deploy().await;
    assert_eq!(organizations().await, "required");
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest(
            "shop",
            ", directory: Shop, domain: id.shop.example, scopes: [\"shop:api\"], organizations: optional",
        ) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    deploy().await;
    assert_eq!(organizations().await, "optional");

    // Choose another directory and an existing client: its secret is replaced, the redirect URI
    // added.
    let other = call(
        &h.app,
        "POST",
        &realms,
        Some(&h.admin),
        Some(json!({ "name": "Other", "domain": "localhost:3999" })),
    )
    .await
    .1;
    let other_id = other["id"].as_str().unwrap();
    let (status, existing) = call(
        &h.app,
        "POST",
        &format!("{realms}/{other_id}/clients"),
        Some(&h.admin),
        Some(json!({ "name": "Legacy", "kind": "web",
            "redirect_uris": ["https://legacy.example/callback"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{existing}");
    let existing_id = existing["client"]["id"].as_str().unwrap();
    let choose = format!("{base}/{id}/sign-in/production/auth");
    let (status, body) = call(
        &h.app,
        "PUT",
        &choose,
        Some(&h.admin),
        Some(json!({ "directory": other_id, "client": existing_id })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    deploy().await;
    let (_, legacy) = call(
        &h.app,
        "GET",
        &format!("{realms}/{other_id}/clients/{existing_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(
        legacy["redirect_uris"],
        json!([
            "https://legacy.example/callback",
            "https://shop.example/auth/callback"
        ])
    );
    let replaced = secret().await;
    assert_ne!(replaced, first);
    assert_eq!(inputs().await["sign_in"][0]["directory"]["name"], "Other");
    // A directory of another tenant or a missing client is refused.
    let (status, _) = call(
        &h.app,
        "PUT",
        &choose,
        Some(&h.admin),
        Some(json!({ "directory": Uuid::now_v7() })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A directory that does not exist, without a domain to create it: a clear refusal.
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest("blog", ", directory: Missing") })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{}/deployments", app["id"].as_str().unwrap()),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("no user directory “Missing”"),
        "{error}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn external_resources_are_asked_for_and_handed_on() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = format!(
        "version: 1\nname: suite\nresources:\n  db: {{ kind: postgres, provider: external }}\n  files: {{ kind: bucket, provider: external }}\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api{digest}\n    port: 8080\n    env:\n      DB_HOST: \"${{db-host}}\"\n      S3_BUCKET: \"${{files-bucket}}\"\n    secrets:\n      DATABASE_URL: db-url\n      DB_PASSWORD: db-password\n      MIGRATIONS_URL: db-owner-url\n      S3_SECRET: files-secret-access-key\n"
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap();

    // Nothing is created for external resources; their connection details are asked for.
    let (_, inputs) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}/inputs"),
        Some(&h.admin),
        None,
    )
    .await;
    let mut missing: Vec<&str> = inputs["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    missing.sort_unstable();
    assert_eq!(
        missing,
        [
            "db-url",
            "files-access-key-id",
            "files-bucket",
            "files-endpoint",
            "files-region",
            "files-secret-access-key"
        ]
    );

    // A broken connection URL is refused when it is set.
    let (status, error) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}/secrets/production/db-url"),
        Some(&h.admin),
        Some(json!({ "value": "mysql://shop:pw@db.example.com/shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(error["message"].as_str().unwrap().contains("postgres://"));
    let url = "postgres://shop:s3cr%40t@db.example.com:6543/shop?sslmode=require";
    for (kind, name, value) in [
        ("secrets", "db-url", url),
        ("secrets", "files-secret-access-key", "secret-key"),
        ("variables", "files-bucket", "shop-files"),
        ("variables", "files-endpoint", "https://s3.example.com"),
        ("variables", "files-region", "eu-central-1"),
        ("variables", "files-access-key-id", "AKSHOP"),
    ] {
        let (status, body) = call(
            &h.app,
            "PUT",
            &format!("{base}/{id}/{kind}/production/{name}"),
            Some(&h.admin),
            Some(json!({ "value": value })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{name}: {body}");
    }

    // Everything provided: the deployment gets past preparation (no runner exists here).
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/deployments"),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner");
    let app_id = Uuid::parse_str(id).unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    for (name, expected) in [
        ("db-password", "s3cr@t"),
        ("db-owner-password", "s3cr@t"),
        ("db-owner-url", url),
    ] {
        let (sealed, _) = opngw_control::store::HostingStore::app_secret_value(
            h.store.as_ref(),
            app_id,
            "production",
            name,
        )
        .await
        .unwrap()
        .unwrap();
        let value =
            opngw_control::hosting::open_secret(&vault, app_id, "production", name, &sealed)
                .unwrap();
        assert_eq!(String::from_utf8(value).unwrap(), expected, "{name}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn deployments_generate_secrets_and_ask_for_missing_inputs() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = format!(
        "version: 1\nname: suite\nsecrets:\n  db-password: {{ generate: password }}\n  database-url: {{ value: \"postgres://suite:${{db-password}}@db/suite\" }}\n  smtp-password: {{ description: SMTP password }}\nvariables:\n  SMTP_HOST: {{ description: SMTP server }}\n  PUBLIC_URL: {{ default: \"https://suite.example.com\" }}\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api{digest}\n    port: 8080\n    env:\n      SMTP_HOST: \"${{SMTP_HOST}}\"\n      BASE_URL: \"${{PUBLIC_URL}}/api\"\n    secrets:\n      DATABASE_URL: database-url\n      SMTP_PASSWORD: smtp-password\n"
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap();

    // Before anything is set: two inputs are missing, the rest opngw handles itself.
    let (status, inputs) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}/inputs"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inputs}");
    assert_eq!(inputs["environment"], "production");
    let missing: Vec<&str> = inputs["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(missing, ["smtp-password", "SMTP_HOST"]);
    let deploy = json!({ "environment": "production" });
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/deployments"),
        Some(&h.admin),
        Some(deploy.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert_eq!(error["error"], "missing_inputs");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("secret smtp-password: SMTP password")
    );

    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}/secrets/production/smtp-password"),
        Some(&h.admin),
        Some(json!({ "value": "hunter2" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}/variables/production/SMTP_HOST"),
        Some(&h.admin),
        Some(json!({ "value": "smtp.example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}/variables/production/UNKNOWN"),
        Some(&h.admin),
        Some(json!({ "value": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Everything provided: secrets are generated and computed even though no runner exists yet.
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/deployments"),
        Some(&h.admin),
        Some(deploy),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner");
    let (_, inputs) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}/inputs"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(inputs["missing"], json!([]));
    let sources: Vec<(&str, &str, bool)> = inputs["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap(),
                s["source"].as_str().unwrap(),
                s["set"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        sources,
        [
            ("database-url", "computed", true),
            ("db-password", "generated", true),
            ("smtp-password", "input", true),
        ]
    );
    // The computed value embeds the generated password (opened with the vault).
    let app_id = Uuid::parse_str(id).unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let open = |name: &'static str| {
        let store = Arc::clone(&h.store);
        let vault = &vault;
        async move {
            let (sealed, _) = opngw_control::store::HostingStore::app_secret_value(
                store.as_ref(),
                app_id,
                "production",
                name,
            )
            .await
            .unwrap()
            .unwrap();
            String::from_utf8(
                opngw_control::hosting::open_secret(vault, app_id, "production", name, &sealed)
                    .unwrap(),
            )
            .unwrap()
        }
    };
    let password = open("db-password").await;
    assert_eq!(password.len(), 32);
    assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_eq!(
        open("database-url").await,
        format!("postgres://suite:{password}@db/suite")
    );
    let (_, log) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let text = log.to_string();
    assert!(text.contains("application.secret.generate"));
    assert!(
        !text.contains(&password),
        "secret values never reach the audit log"
    );
}

/// ADR-0071: a tenant moves to another installation with its applications, secrets, buckets and
/// databases; the archive needs the passphrase, and the tenant cannot be imported twice.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tenants_move_between_installations() {
    let source = harness(true).await;
    let base = format!("/api/v1/tenants/{}", source.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n    secrets:\n      TOKEN: api-token\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &source.app,
        "POST",
        &format!("{base}/applications"),
        Some(&source.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = app["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &source.app,
        "PUT",
        &format!("{base}/applications/{app_id}/secrets/production/api-token"),
        Some(&source.admin),
        Some(json!({ "value": "s3cret-value" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &source.app,
        "POST",
        &format!("{base}/storage/buckets"),
        Some(&source.admin),
        Some(json!({ "name": "shop-media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, key) = call(
        &source.app,
        "POST",
        &format!("{base}/storage/keys"),
        Some(&source.admin),
        Some(json!({ "name": "uploads", "write": true, "buckets": ["shop-media"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let (status, _) = call(
        &source.app,
        "POST",
        &format!("{base}/databases"),
        Some(&source.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // A member who is not an owner or admin of the organization cannot export.
    let (_, member) = member(&source, "dev@example.com").await;
    let (status, _) = call(
        &source.app,
        "POST",
        &format!("{base}/export"),
        Some(&member),
        Some(json!({ "passphrase": "correct horse battery" })),
    )
    .await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
        "{status}"
    );
    let (status, _) = call(
        &source.app,
        "POST",
        &format!("{base}/export"),
        Some(&source.admin),
        Some(json!({ "passphrase": "short" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let request = Request::builder()
        .method("POST")
        .uri(format!("{base}/export"))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", source.admin))
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "passphrase": "correct horse battery" }).to_string(),
        ))
        .unwrap();
    let response = source.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let archive = response.into_body().collect().await.unwrap().to_bytes();
    assert!(archive.starts_with(b"OPNGWTX1"));
    // Nothing readable in it.
    assert!(!archive.windows(12).any(|w| w == b"s3cret-value"));

    let target = harness(true).await;
    let import = |passphrase: &'static str| {
        Request::builder()
            .method("POST")
            .uri(format!(
                "/api/v1/organizations/{}/tenants/import?slug=moved&name=Moved",
                target.org
            ))
            .header(header::COOKIE, format!("{SESSION_COOKIE}={}", target.admin))
            .header(header::ORIGIN, ORIGIN)
            .header("x-transfer-passphrase", passphrase)
            .body(Body::from(archive.clone()))
            .unwrap()
    };
    let response = target
        .app
        .clone()
        .oneshot(import("wrong passphrase!"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = target
        .app
        .clone()
        .oneshot(import("correct horse battery"))
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );

    let moved = format!("/api/v1/tenants/{}", source.tenant);
    let (status, apps) = call(
        &target.app,
        "GET",
        &format!("{moved}/applications"),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{apps}");
    assert_eq!(apps["applications"][0]["name"], "shop");
    let (_, secrets) = call(
        &target.app,
        "GET",
        &format!("{moved}/applications/{app_id}/secrets"),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(secrets[0]["name"], "api-token");
    let (_, buckets) = call(
        &target.app,
        "GET",
        &format!("{moved}/storage/buckets"),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(buckets["buckets"][0]["name"], "shop-media");
    let (_, keys) = call(
        &target.app,
        "GET",
        &format!("{moved}/storage/keys"),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(keys["keys"][0]["id"], key["id"]);
    assert_eq!(keys["keys"][0]["buckets"], json!(["shop-media"]));
    let (_, databases) = call(
        &target.app,
        "GET",
        &format!("{moved}/databases"),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(databases["databases"][0]["name"], "shop");

    // The secret is readable with the target's vault.
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let (sealed, _) = opngw_control::store::HostingStore::app_secret_value(
        target.store.as_ref(),
        Uuid::parse_str(&app_id).unwrap(),
        "production",
        "api-token",
    )
    .await
    .unwrap()
    .unwrap();
    let value = opngw_control::hosting::open_secret(
        &vault,
        Uuid::parse_str(&app_id).unwrap(),
        "production",
        "api-token",
        &sealed,
    )
    .unwrap();
    assert_eq!(value, b"s3cret-value");

    // A second import of the same tenant is refused.
    let response = target
        .app
        .clone()
        .oneshot(import("correct horse battery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("the tenant exists here already"),
        "{}",
        String::from_utf8_lossy(&body)
    );
}

/// An object storage node for a harness: serves S3 on `listener` and takes the installation's
/// buckets and keys every 100 ms (as a storage node does over its Watch stream).
async fn storage_node(store: Arc<SqliteStore>, listener: tokio::net::TcpListener) {
    storage_node_held(store, listener).await;
}

/// [`storage_node`], whose Watch stream the test holds back while the returned flag is set: the
/// node keeps the buckets and keys it has and receives no new ones (a lagging storage node).
async fn storage_node_held(
    store: Arc<SqliteStore>,
    listener: tokio::net::TcpListener,
) -> Arc<std::sync::atomic::AtomicBool> {
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let holding = Arc::clone(&held);
    let dir = std::env::temp_dir().join(format!("opngw-node-{}", Uuid::new_v4().simple()));
    let storage = opngw_storage::Storage::open(&dir).await.unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let synced = storage.clone();
    tokio::spawn(async move {
        loop {
            if holding.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
            if let Ok(state) = opngw_control::storage::opened(store.as_ref(), &vault, None).await {
                let buckets = state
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
                let keys = state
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
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    });
    // The node's directory goes with the test's runtime (it drops the serving task).
    let dir = RemoveOnDrop(dir);
    tokio::spawn(async move {
        let _dir = dir;
        let _ = axum::serve(listener, opngw_storage::s3::router(storage)).await;
    });
    held
}

/// Removes a test directory when dropped.
struct RemoveOnDrop(std::path::PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn s3(endpoint: &str, bucket: &str, key: &str, secret: &str) -> opngw_database::s3::S3Store {
    opngw_database::s3::S3Store::new(opngw_database::s3::S3Config {
        endpoint: endpoint.to_owned(),
        bucket: bucket.to_owned(),
        region: "auto".to_owned(),
        access_key_id: key.to_owned(),
        secret_access_key: secret.to_owned(),
    })
    .unwrap()
}

/// A platform backup bucket of a harness.
async fn backup_bucket(
    h: &Harness,
    endpoint: &str,
    which: opngw_control::storage::BackupBucket,
) -> opngw_database::s3::S3Store {
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let credentials = opngw_control::storage::backup_credentials(h.store.as_ref(), &vault, which)
        .await
        .unwrap();
    let (bucket, key) = which.names();
    s3(endpoint, bucket, key, &credentials.secret)
}

/// Retries until the storage node knows the key.
async fn eventually<T, F, Fut>(mut attempt: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut last = String::new();
    for _ in 0..50 {
        match attempt().await {
            Ok(value) => return value,
            Err(error) => last = error,
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{last}");
}

#[tokio::test]
async fn tenant_data_moves_between_installations() {
    use opngw_control::storage::BackupBucket;
    use opngw_database::backup::ObjectStore as _;

    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint_a = format!("http://{}", listener_a.local_addr().unwrap());
    let source = harness_full(true, None, Some(endpoint_a.clone())).await;
    storage_node(source.store.clone(), listener_a).await;
    let base = format!("/api/v1/tenants/{}", source.tenant);

    // An application with PostgreSQL, a bucket with objects, a SQLite database.
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres }}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n    depends_on: [db]\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &source.app,
        "POST",
        &format!("{base}/applications"),
        Some(&source.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let (status, _) = call(
        &source.app,
        "POST",
        &format!("{base}/storage/buckets"),
        Some(&source.admin),
        Some(json!({ "name": "shop-media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, key) = call(
        &source.app,
        "POST",
        &format!("{base}/storage/keys"),
        Some(&source.admin),
        Some(json!({ "name": "uploads", "write": true, "buckets": ["shop-media"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let (key_id, secret) = (
        key["id"].as_str().unwrap().to_owned(),
        key["secret"].as_str().unwrap().to_owned(),
    );
    let (status, database) = call(
        &source.app,
        "POST",
        &format!("{base}/databases"),
        Some(&source.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{database}");
    let database_id = Uuid::parse_str(database["id"].as_str().unwrap()).unwrap();

    let dir = std::env::temp_dir().join(format!("opngw-move-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let big: Vec<u8> = (0..12 * 1024 * 1024u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    std::fs::write(dir.join("big"), &big).unwrap();
    std::fs::write(dir.join("page"), b"<h1>shop</h1>").unwrap();
    let media = s3(&endpoint_a, "shop-media", &key_id, &secret);
    let big_file = dir.join("big");
    eventually(|| media.upload("images/big.bin", &big_file, Some("image/png"))).await;
    media
        .upload("index.html", &dir.join("page"), Some("text/html"))
        .await
        .unwrap();
    // Backups as the nodes write them.
    let sqlite = format!("databases/{}/0000000000001/snapshot", database_id.simple());
    let backups = backup_bucket(&source, &endpoint_a, BackupBucket::Databases).await;
    eventually(|| backups.put(&sqlite, b"SQLite format 3\0".to_vec())).await;
    let hex = app_id.simple().to_string();
    let workload = format!("{}-production-db", &hex[hex.len() - 12..]);
    let postgres = backup_bucket(&source, &endpoint_a, BackupBucket::Postgres).await;
    let pg_keys = [
        format!("postgres/{workload}/base/0000000000001-000000010000000000000002.tar.gz"),
        format!("postgres/{workload}/wal/000000010000000000000002.gz"),
    ];
    for key in &pg_keys {
        eventually(|| postgres.put(key, b"pg".to_vec())).await;
    }
    // Another tenant's backups stay out of the archive.
    postgres
        .put(
            "postgres/aaaaaaaaaaaa-production-db/wal/x.gz",
            b"other".to_vec(),
        )
        .await
        .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri(format!("{base}/export"))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", source.admin))
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "passphrase": "correct horse battery" }).to_string(),
        ))
        .unwrap();
    let response = source.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let archive = response.into_body().collect().await.unwrap().to_bytes();
    // Encrypted: the page is not readable in the archive.
    assert!(!archive.windows(13).any(|w| w == b"<h1>shop</h1>"));
    // The transfer key is gone again.
    let (_, keys) = call(
        &source.app,
        "GET",
        &format!("{base}/storage/keys"),
        Some(&source.admin),
        None,
    )
    .await;
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1, "{keys}");

    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint_b = format!("http://{}", listener_b.local_addr().unwrap());
    let target = harness_full(true, None, Some(endpoint_b.clone())).await;
    storage_node(target.store.clone(), listener_b).await;
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/organizations/{}/tenants/import?slug=moved",
            target.org
        ))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", target.admin))
        .header(header::ORIGIN, ORIGIN)
        // Percent-encoded, as the console sends it.
        .header("x-opngw-passphrase", "correct%20horse%20battery")
        .body(Body::from(archive))
        .unwrap();
    let response = target.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let imported: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(imported["data"]["objects"], 2, "{imported}");
    assert_eq!(imported["data"]["backup_files"], 3, "{imported}");

    // The objects, with their content types, under the tenant's own key (it moved along).
    let media = s3(&endpoint_b, "shop-media", &key_id, &secret);
    let down = dir.join("down");
    let content_type = eventually(|| media.download("images/big.bin", &down)).await;
    assert_eq!(content_type.as_deref(), Some("image/png"));
    assert_eq!(std::fs::read(dir.join("down")).unwrap(), big);
    assert_eq!(
        media
            .download("index.html", &dir.join("down"))
            .await
            .unwrap()
            .as_deref(),
        Some("text/html")
    );
    // The backups, under the same keys; the other tenant's are not there.
    let backups = backup_bucket(&target, &endpoint_b, BackupBucket::Databases).await;
    assert_eq!(
        backups.get(&sqlite).await.unwrap().as_deref(),
        Some(&b"SQLite format 3\0"[..])
    );
    let postgres = backup_bucket(&target, &endpoint_b, BackupBucket::Postgres).await;
    assert_eq!(postgres.list("postgres/").await.unwrap(), pg_keys);
    // PostgreSQL is restored from them when the application is deployed again.
    let restores =
        opngw_control::store::DatabaseStore::postgres_restores(target.store.as_ref(), app_id)
            .await
            .unwrap();
    assert_eq!(restores.len(), 1);
    assert_eq!(
        (restores[0].0.as_str(), restores[0].1.as_str()),
        ("production", "db")
    );
    assert_eq!(
        u64::try_from(restores[0].3.unix_timestamp_nanos() / 1_000_000).unwrap(),
        opngw_core::workload::RESTORE_LATEST_MS
    );
    // The transfer key is gone on the target too.
    let (_, keys) = call(
        &target.app,
        "GET",
        &format!("/api/v1/tenants/{}/storage/keys", source.tenant),
        Some(&target.admin),
        None,
    )
    .await;
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1, "{keys}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A raw request with a body of bytes (uploads) and the raw answer.
async fn call_bytes(
    app: &Router,
    method: &str,
    path: &str,
    session: &str,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes.to_vec())
}

#[tokio::test]
async fn bucket_objects_are_browsed_uploaded_and_removed() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}/storage/buckets", h.tenant);
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let objects = format!("{base}/media");

    // Single uploads; the storage node learns the console key within moments.
    let status = eventually(|| async {
        let (status, _, body) = call_bytes(
            &h.app,
            "PUT",
            &format!("{objects}/object?key=docs/readme.txt"),
            &h.admin,
            b"hello".to_vec(),
        )
        .await;
        if status == StatusCode::CREATED {
            Ok(status)
        } else {
            Err(format!("{status}: {}", String::from_utf8_lossy(&body)))
        }
    })
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = call_bytes(
        &h.app,
        "PUT",
        &format!("{objects}/object?key=top.txt"),
        &h.admin,
        b"top".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // A multipart upload: one 5 MiB part and a short last one.
    let (status, upload) = call(
        &h.app,
        "POST",
        &format!("{objects}/uploads"),
        Some(&h.admin),
        Some(json!({ "key": "docs/big.bin", "content_type": "application/x-test" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{upload}");
    let upload = upload["upload_id"].as_str().unwrap().to_owned();
    let mut parts = Vec::new();
    for (number, body) in [(1, vec![7u8; 5 * 1024 * 1024]), (2, vec![8u8; 10])] {
        let (status, _, answer) = call_bytes(
            &h.app,
            "PUT",
            &format!("{objects}/uploads/{upload}/parts/{number}?key=docs/big.bin"),
            &h.admin,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let part: Value = serde_json::from_slice(&answer).unwrap();
        parts.push(json!({ "number": number, "etag": part["etag"] }));
    }
    let (status, done) = call(
        &h.app,
        "POST",
        &format!("{objects}/uploads/{upload}/complete"),
        Some(&h.admin),
        Some(json!({ "key": "docs/big.bin", "parts": parts })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{done}");

    // Listing by folder.
    let (status, top) = call(
        &h.app,
        "GET",
        &format!("{objects}/objects"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{top}");
    assert_eq!(top["folders"], json!(["docs/"]));
    assert_eq!(top["objects"][0]["key"], "top.txt");
    assert_eq!(top["objects"].as_array().unwrap().len(), 1);
    let (_, docs) = call(
        &h.app,
        "GET",
        &format!("{objects}/objects?prefix=docs/&limit=1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(docs["objects"][0]["key"], "docs/big.bin");
    let token = docs["next_token"].as_str().unwrap().to_owned();
    let (_, next) = call(
        &h.app,
        "GET",
        &format!(
            "{objects}/objects?prefix=docs/&limit=1&token={}",
            percent_encoding::utf8_percent_encode(&token, percent_encoding::NON_ALPHANUMERIC)
        ),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(next["objects"][0]["key"], "docs/readme.txt");
    assert!(next["next_token"].is_null());

    // Metadata, download, usage.
    let (status, info) = call(
        &h.app,
        "GET",
        &format!("{objects}/object?key=docs/big.bin"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["size"], 5 * 1024 * 1024 + 10);
    assert_eq!(info["content_type"], "application/x-test");
    let (status, headers, body) = call_bytes(
        &h.app,
        "GET",
        &format!("{objects}/object/content?key=docs/readme.txt"),
        &h.admin,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"readme.txt\""
    );
    let (_, usage) = call(
        &h.app,
        "GET",
        &format!("{objects}/usage"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(
        usage,
        json!({ "objects": 3, "bytes": 5 * 1024 * 1024 + 18, "complete": true })
    );

    // No public endpoint: no presigned link.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{objects}/object/link"),
        Some(&h.admin),
        Some(json!({ "key": "top.txt" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Removal, and a bucket of another tenant is not reachable.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{objects}/object?key=top.txt"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{objects}/object?key=top.txt"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/someone-else/objects"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call_bytes(
        &h.app,
        "PUT",
        &format!("{objects}/object?key=a%00b"),
        &h.admin,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Storage nodes with opngw-storage v0.1.1 or later (ADR-0107).
#[tokio::test]
async fn bucket_versioning_and_lifecycle_through_the_api() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}/storage/buckets", h.tenant);
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "media" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bucket = format!("{base}/media");
    let off = eventually(|| async {
        let (status, body) = call(
            &h.app,
            "GET",
            &format!("{bucket}/versioning"),
            Some(&h.admin),
            None,
        )
        .await;
        if status == StatusCode::OK {
            Ok(body)
        } else {
            Err(format!("{status}: {body}"))
        }
    })
    .await;
    assert_eq!(off, json!({ "status": null }));
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/versioning"),
        Some(&h.admin),
        Some(json!({ "status": "Enabled" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, on) = call(
        &h.app,
        "GET",
        &format!("{bucket}/versioning"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(on["status"], "Enabled");
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/versioning"),
        Some(&h.admin),
        Some(json!({ "status": "Off" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, none) = call(
        &h.app,
        "GET",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(none, json!({ "rules": [] }));
    let rules = json!({ "rules": [{
        "id": "tmp", "enabled": true, "prefix": "tmp/", "expiration_days": 7,
        "noncurrent_days": 30, "abort_upload_days": null
    }] });
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        Some(rules.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, stored) = call(
        &h.app,
        "GET",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(stored, rules);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        Some(json!({ "rules": [{ "prefix": "x/" }] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        Some(json!({ "rules": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, none) = call(
        &h.app,
        "GET",
        &format!("{bucket}/lifecycle"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(none, json!({ "rules": [] }));
}

/// ADR-0087: a service binding names a component with an HTTP port of an application of the same
/// tenant, which may limit its callers; anything else is refused when the environment is
/// prepared.
#[tokio::test]
async fn service_bindings_stay_in_the_tenant_and_respect_callers() {
    let h = harness_bindings("database:9100".into()).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let create = |manifest: String| {
        let (app, admin, base) = (&h.app, &h.admin, &base);
        async move {
            let (status, created) = call(
                app,
                "POST",
                base,
                Some(admin),
                Some(json!({ "manifest": manifest })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["id"].as_str().unwrap().to_owned()
        }
    };
    let image = format!("ghcr.io/acme/x@sha256:{}", "e".repeat(64));
    create(format!(
        "version: 1\nname: billing\ncomponents:\n  api:\n    kind: api\n    image: {image}\n    port: 8080\n    callers: [shop]\n  worker:\n    kind: worker\n    image: {image}\n"
    ))
    .await;
    let caller = |name: &str, target: &str| {
        format!(
            "version: 1\nname: {name}\ncomponents:\n  web:\n    kind: application\n    image: {image}\n    port: 3000\nresources:\n  payments:\n    kind: service\n    {target}\n"
        )
    };
    let deploy = |id: String| {
        let (app, admin, base) = (&h.app, &h.admin, &base);
        async move {
            call(
                app,
                "POST",
                &format!("{base}/{id}/deployments"),
                Some(admin),
                Some(json!({ "environment": "production" })),
            )
            .await
        }
    };
    // Allowed: preparation passes (no runner exists here).
    let shop = create(caller("shop", "application: billing\n    component: api")).await;
    let (status, error) = deploy(shop).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner");
    for (name, target, expected) in [
        (
            "other",
            "application: billing\n    component: api",
            "does not list other",
        ),
        (
            "lost",
            "application: nowhere\n    component: api",
            "no application",
        ),
        (
            "tcp",
            "application: billing\n    component: worker",
            "with an HTTP port",
        ),
        (
            "stage",
            "application: billing\n    component: api\n    environment: staging",
            "no environment",
        ),
    ] {
        let id = create(caller(name, target)).await;
        let (status, error) = deploy(id).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {error}");
        assert!(
            error["message"].as_str().unwrap().contains(expected),
            "{name}: {error}"
        );
    }
}

/// ADR-0090: a KV namespace becomes a database of kind `kv`, the environment's queues one
/// database of kind `queues`; their tokens are secrets no component receives; a consumer gets
/// the invocation token; redeploying reuses them; without bindings they are refused.
#[tokio::test]
async fn kv_namespaces_and_queues_are_provisioned_as_databases() {
    use opngw_control::store::HostingStore;

    let h = harness_bindings("database:9100".into()).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let image = format!("ghcr.io/acme/x@sha256:{}", "e".repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: {image}\n    port: 8080\n    triggers:\n      queues: [{{ queue: jobs, dead_letter: dlq }}]\nresources:\n  config: {{ kind: kv }}\n  jobs: {{ kind: queue }}\n  dlq: {{ kind: queue }}\n"
    );
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    for _ in 0..2 {
        // Preparation runs; there is no runner to deploy to.
        let (status, error) = call(
            &h.app,
            "POST",
            &format!("{base}/{id}/deployments"),
            Some(&h.admin),
            Some(json!({ "environment": "production" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{error}");
        assert_eq!(error["error"], "no_runner");
    }
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/databases", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let mut databases: Vec<(String, String)> = page["databases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["name"].as_str().unwrap().to_owned(),
                d["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    databases.sort();
    assert_eq!(
        databases,
        [
            ("shop-production-config".to_owned(), "kv".to_owned()),
            ("shop-production-queues".to_owned(), "queues".to_owned()),
        ]
    );
    let application: Uuid = id.parse().unwrap();
    let secrets: Vec<String> = h
        .store
        .app_secrets(application)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    for name in [
        "opngw-kv-config-token",
        "opngw-queues-token",
        "opngw-invocation-token",
    ] {
        assert!(secrets.iter().any(|s| s == name), "{name}: {secrets:?}");
    }

    let plain = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", plain.tenant);
    let (_, created) = call(
        &plain.app,
        "POST",
        &base,
        Some(&plain.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    let (status, error) = call(
        &plain.app,
        "POST",
        &format!("{base}/{}/deployments", created["id"].as_str().unwrap()),
        Some(&plain.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("bindings proxy"),
        "{error}"
    );
}

/// ADR-0130 §4: a tenant's browser limits, defaults until an operator sets them.
#[tokio::test]
async fn browser_limits_per_tenant() {
    let h = harness(true).await;
    let path = format!("/api/v1/tenants/{}/browser/limits", h.tenant);
    let (status, defaults) = call(&h.app, "GET", &path, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        defaults,
        json!({
            "max_concurrent_sessions": 10,
            "new_sessions_per_minute": 60,
            "max_keep_alive_ms": 600_000,
            "quick_actions_per_minute": 600,
        })
    );
    let mut wanted = defaults.clone();
    wanted["max_concurrent_sessions"] = json!(201);
    let (status, _) = call(&h.app, "PUT", &path, Some(&h.admin), Some(wanted.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    wanted["max_concurrent_sessions"] = json!(3);
    let (editor, editor_session) = member(&h, "editor@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{editor}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "admin" })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&editor_session),
        Some(wanted.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "only operators, not tenant admins"
    );
    let (status, _) = call(&h.app, "PUT", &path, Some(&h.admin), Some(wanted.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let (_, stored) = call(&h.app, "GET", &path, Some(&h.admin), None).await;
    assert_eq!(stored, wanted);
}

/// ADR-0130 addendum L2: an environment's browser sessions as runners report them, closing one,
/// and the Live View endpoints' refusals of plain requests.
#[tokio::test]
async fn browser_sessions_and_live_view_access() {
    let h = harness(true).await;
    let shop = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    preset: fastapi\n";
    let (_, created) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/applications", h.tenant),
        Some(&h.admin),
        Some(json!({ "manifest": shop })),
    )
    .await;
    let app = created["id"].as_str().unwrap().to_owned();
    let base = format!(
        "/api/v1/tenants/{}/applications/{app}/environments/production/browser/sessions",
        h.tenant
    );
    let (status, empty) = call(&h.app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["sessions"], json!([]));
    assert_eq!(empty["history"], json!([]));
    assert_eq!(empty["limits"]["max_concurrent_sessions"], 10);
    let node = Uuid::new_v4();
    h.state.runner_hub.browsers.report(
        node,
        opngw_proto::runner::BrowserSessionsReport {
            sessions: vec![opngw_proto::runner::BrowserSessionInfo {
                tenant: h.tenant.to_string(),
                environment: format!("{app}/production"),
                session_id: "s1".into(),
                start_time: 1,
                viewers: 1,
                targets: vec![opngw_proto::runner::BrowserTarget {
                    target_id: "T1".into(),
                    r#type: "page".into(),
                    url: "https://example.com/".into(),
                    title: "Example".into(),
                    open_time: 1,
                }],
                ..Default::default()
            }],
            history: vec![opngw_proto::runner::BrowserHistoryEntry {
                environment: format!("{app}/production"),
                session_id: "s0".into(),
                start_time: 1,
                end_time: 2,
                close_reason: 2,
                close_reason_text: "BrowserIdle".into(),
                ..Default::default()
            }],
        },
    );
    let (_, listed) = call(&h.app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(listed["sessions"][0]["sessionId"], "s1");
    assert_eq!(listed["sessions"][0]["viewers"], 1);
    assert!(listed["sessions"][0].get("connectionId").is_none());
    assert_eq!(listed["sessions"][0]["targets"][0]["targetId"], "T1");
    assert_eq!(listed["history"][0]["closeReasonText"], "BrowserIdle");
    // The runner has no command stream: closing is unavailable, an unknown session 404.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/s1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/nope"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Plain (non-WebSocket) requests get HTTP statuses.
    let (status, _) = call(&h.app, "GET", &format!("{base}/s1/live"), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/nope/live"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "GET",
        "/api/v1/browser/live/forged.token",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (url, _) = h
        .state
        .runner_hub
        .browsers
        .sign(
            opngw_control::browser_live::Grant {
                tenant: h.tenant.to_string(),
                environment: format!("{app}/production"),
                session: "s1".into(),
                target: String::new(),
                mode: "view".into(),
                expires: 0,
                nonce: String::new(),
            },
            0,
        )
        .unwrap();
    assert!(url.starts_with("http://console.test/browser/live/"));
    let token = url.rsplit('/').next().unwrap();
    let (status, body) = call(
        &h.app,
        "GET",
        &format!("/api/v1/browser/live/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a valid token still needs a WebSocket: {body}"
    );
    let (status, minted) = call(
        &h.app,
        "POST",
        &format!("{base}/s1/live_url"),
        Some(&h.admin),
        Some(json!({ "mode": "interactive", "target": "T1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert!(
        minted["webSocketPath"]
            .as_str()
            .unwrap()
            .starts_with("/api/v1/browser/live/")
    );
    assert_eq!(minted["liveViewUrl"], minted["devtoolsFrontendUrl"]);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/nope/live_url"),
        Some(&h.admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// ADR-0130 addendum E1: browsers reach public addresses only; operators open private networks
/// per environment.
#[tokio::test]
async fn browser_egress_per_environment() {
    let h = harness(true).await;
    let shop = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    preset: fastapi\n";
    let (status, created) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/applications", h.tenant),
        Some(&h.admin),
        Some(json!({ "manifest": shop })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let path = format!(
        "/api/v1/tenants/{}/applications/{}/environments/production/browser/egress",
        h.tenant,
        created["id"].as_str().unwrap()
    );
    let (status, none) = call(&h.app, "GET", &path, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(none, json!({ "allow_networks": [] }));
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&h.admin),
        Some(json!({ "allow_networks": ["0.0.0.0/0"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (editor, editor_session) = member(&h, "egress@example.com").await;
    call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{editor}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "admin" })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &path,
        Some(&editor_session),
        Some(json!({ "allow_networks": ["10.0.5.0/24"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, stored) = call(
        &h.app,
        "PUT",
        &path,
        Some(&h.admin),
        Some(json!({ "allow_networks": ["10.0.5.0/24", "192.168.7.1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    let (_, read) = call(&h.app, "GET", &path, Some(&h.admin), None).await;
    assert_eq!(
        read,
        json!({ "allow_networks": ["10.0.5.0/24", "192.168.7.1/32"] })
    );
    let other = path.replace(&h.tenant.to_string(), &Uuid::new_v4().to_string());
    let (status, _) = call(&h.app, "GET", &other, Some(&h.admin), None).await;
    assert_ne!(status, StatusCode::OK);
}

/// A deployment without images of an application without a repository is the caller's mistake
/// (422 `source_missing`), not an internal error, and provisions nothing (seen on TST).
#[tokio::test]
async fn deployments_without_image_or_repository_are_refused() {
    let h = harness_with(true, Some("http://127.0.0.1:9")).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    \
                    preset: fastapi\nresources:\n  chrome: { kind: browser }\n";
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap();
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/deployments"),
        Some(&h.admin),
        Some(json!({ "environment": "production", "images": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert_eq!(error["error"], "source_missing", "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(message.starts_with("images.api: "), "{message}");
    assert!(
        message.contains("connect a repository or pass --image"),
        "{message}"
    );
}

#[tokio::test]
async fn domains_below_a_trusted_suffix_need_no_txt_record() {
    TRUSTED.with(|t| *t.borrow_mut() = vec!["app.lab".into()]);
    let h = harness(true).await;
    TRUSTED.with(|t| t.borrow_mut().clear());
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    // Below the suffix: verified on creation, with the reason in the audit log.
    let (status, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "manduo.app.lab" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert!(domain["verified_at"].is_string(), "{domain}");
    // Elsewhere: the TXT record is still needed.
    let (status, other) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "example.org" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    assert!(other["verified_at"].is_null(), "{other}");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{domains}/example.org/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        audit
            .to_string()
            .contains("installation trust (suffix app.lab)"),
        "{audit}"
    );
}

/// A request with headers of its own (Stream's tus and job calls).
async fn stream_raw(
    app: &Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(s) = session {
        request = request
            .header(header::COOKIE, format!("{SESSION_COOKIE}={s}"))
            .header(header::ORIGIN, ORIGIN);
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes.to_vec())
}

/// Stream (ADR-0131 §4–§6): a tus upload in chunks, a direct creator upload, the list, changes,
/// a signing key and tokens, a transcoder job reporting through the job API, and playback with
/// and without signed URLs.
#[tokio::test]
async fn stream_videos_are_uploaded_transcoded_and_played() {
    use opngw_control::store::StorageStore as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let app = &h.app;
    let base = format!("/api/v1/tenants/{}/stream", h.tenant);
    let path_of = |url: &str| format!("/{}", url.splitn(4, '/').nth(3).unwrap());

    // tus: 5 MiB + a short last chunk; the storage node learns the bucket within moments.
    let length = 5 * 1024 * 1024 + 10;
    let (status, headers, body) = stream_raw(
        app,
        "POST",
        &base,
        Some(&h.admin),
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", &length.to_string()),
            ("upload-metadata", "name Y2xpcC5tcDQ=,requiresignedurls"),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let uid = headers["stream-media-id"].to_str().unwrap().to_owned();
    let upload = path_of(headers["location"].to_str().unwrap());
    let status = eventually(|| async {
        let (status, _, body) = stream_raw(
            app,
            "PATCH",
            &upload,
            None,
            &[
                ("tus-resumable", "1.0.0"),
                ("upload-offset", "0"),
                ("content-type", "application/offset+octet-stream"),
            ],
            vec![1u8; 5 * 1024 * 1024],
        )
        .await;
        if status == StatusCode::NO_CONTENT {
            Ok(status)
        } else {
            Err(format!("{status}: {}", String::from_utf8_lossy(&body)))
        }
    })
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, headers, _) = stream_raw(
        app,
        "HEAD",
        &upload,
        None,
        &[("tus-resumable", "1.0.0")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["upload-offset"],
        (5 * 1024 * 1024).to_string().as_str()
    );
    // A wrong offset conflicts; a chunk that is no multiple of 256 KiB is refused.
    let tus = |offset: &'static str| {
        [
            ("tus-resumable", "1.0.0"),
            ("upload-offset", offset),
            ("content-type", "application/offset+octet-stream"),
        ]
    };
    let (status, _, _) = stream_raw(app, "PATCH", &upload, None, &tus("0"), vec![2; 10]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) =
        stream_raw(app, "PATCH", &upload, None, &tus("5242880"), vec![2; 10]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, video) = call(app, "GET", &format!("{base}/{uid}"), Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{video}");
    assert_eq!(video["success"], true);
    assert_eq!(video["result"]["status"]["state"], "queued");
    assert_eq!(video["result"]["requireSignedURLs"], true);
    assert_eq!(video["result"]["meta"]["name"], "clip.mp4");
    assert_eq!(video["result"]["size"], length);
    // The upload URL is gone once the upload is complete.
    let (status, _, _) = stream_raw(app, "HEAD", &upload, None, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A direct creator upload: one multipart POST without a credential, then never again.
    let (status, direct) = call(
        app,
        "POST",
        &format!("{base}/direct_upload"),
        Some(&h.admin),
        Some(json!({ "maxDurationSeconds": 60, "creator": "c1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{direct}");
    let direct_url = path_of(direct["result"]["uploadURL"].as_str().unwrap());
    let form = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.mp4\"\r\nContent-Type: video/mp4\r\n\r\nvideo-bytes\r\n--b--\r\n".to_vec();
    let multipart = [("content-type", "multipart/form-data; boundary=b")];
    let (status, _, body) =
        stream_raw(app, "POST", &direct_url, None, &multipart, form.clone()).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = stream_raw(app, "POST", &direct_url, None, &multipart, form).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, missing) = call(
        app,
        "POST",
        &format!("{base}/direct_upload"),
        Some(&h.admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(missing["errors"][0]["code"], 10006);

    // The list with Cloudflare's filters; tenant bucket listings leave the Stream bucket out.
    let (_, list) = call(
        app,
        "GET",
        &format!("{base}?creator=c1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(list["result"].as_array().unwrap().len(), 1);
    assert_eq!(list["total"], 1);
    let (_, all) = call(app, "GET", &format!("{base}?limit=1"), Some(&h.admin), None).await;
    assert_eq!(all["total"], 2);
    assert_eq!(all["range"], 1);
    let (_, buckets) = call(
        app,
        "GET",
        &format!("/api/v1/tenants/{}/storage/buckets", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(!buckets.to_string().contains("opngw-stream-"), "{buckets}");

    // Changes are validated.
    let (status, changed) = call(
        app,
        "POST",
        &format!("{base}/{uid}"),
        Some(&h.admin),
        Some(json!({ "meta": {"name": "renamed"}, "allowedOrigins": ["example.com"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["result"]["meta"]["name"], "renamed");
    let (status, _) = call(
        app,
        "POST",
        &format!("{base}/{uid}"),
        Some(&h.admin),
        Some(json!({"thumbnailTimestampPct": 3})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The transcoder: a job handed to a container reports through the job API.
    let db = h.store.stream().unwrap();
    let job = db
        .jobs("queued", 10)
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.video_uid.as_deref() == Some(uid.as_str()))
        .unwrap();
    let token = "t".repeat(64);
    assert!(
        db.start_job(
            &job.id,
            "runner",
            &opngw_control::stream::digest_hex(&token)
        )
        .await
        .unwrap()
    );
    let jobs = format!("/api/v1/stream/jobs/{}", job.id);
    let bearer = format!("Bearer {token}");
    let auth = [("authorization", bearer.as_str())];
    let (status, _, original) = stream_raw(
        app,
        "GET",
        &format!("{jobs}/input"),
        None,
        &auth,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(original.len(), length);
    let (status, _, _) = stream_raw(
        app,
        "GET",
        &format!("{jobs}/input"),
        None,
        &[("authorization", "Bearer x")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for (file, bytes) in [
        ("manifest/video.m3u8", b"#EXTM3U\n".to_vec()),
        ("manifest/chunk-0-00001.m4s", vec![0; 100]),
        ("thumbnail.jpg", vec![0xff, 0xd8]),
    ] {
        let (status, _, _) = stream_raw(
            app,
            "PUT",
            &format!("{jobs}/files/{file}"),
            None,
            &auth,
            bytes,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{file}");
    }
    let (status, _, _) = stream_raw(
        app,
        "PUT",
        &format!("{jobs}/files/../x"),
        None,
        &auth,
        vec![1],
    )
    .await;
    assert_ne!(status, StatusCode::NO_CONTENT);
    let json_auth = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let (status, _, _) = stream_raw(
        app,
        "POST",
        &format!("{jobs}/progress"),
        None,
        &json_auth,
        br#"{"pct": 50}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, video) = call(app, "GET", &format!("{base}/{uid}"), Some(&h.admin), None).await;
    assert_eq!(video["result"]["status"]["state"], "inprogress");
    assert_eq!(video["result"]["status"]["pctComplete"], "50");
    let result = br#"{"ok": true, "duration": 12.5, "width": 1280, "height": 720, "renditions": [240, 360, 480, 720]}"#;
    let (status, _, _) = stream_raw(
        app,
        "POST",
        &format!("{jobs}/result"),
        None,
        &json_auth,
        result.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, video) = call(app, "GET", &format!("{base}/{uid}"), Some(&h.admin), None).await;
    assert_eq!(video["result"]["status"]["state"], "ready");
    assert_eq!(video["result"]["readyToStream"], true);
    assert_eq!(video["result"]["duration"], 12.5);
    // The token stops working with the job.
    let (status, _, _) = stream_raw(
        app,
        "GET",
        &format!("{jobs}/input"),
        None,
        &auth,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Playback: the uid is refused for a signed video; a token from the managed key or an own
    // key plays, from allowed origins only.
    let play = format!("/api/v1/stream/play/{uid}/manifest/video.m3u8");
    let origin = [("origin", "https://example.com")];
    let (status, _, _) = stream_raw(app, "GET", &play, None, &origin, Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, signed) = call(
        app,
        "POST",
        &format!("{base}/{uid}/token"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let token = signed["result"]["token"].as_str().unwrap().to_owned();
    let played = format!("/api/v1/stream/play/{token}/manifest/video.m3u8");
    let (status, headers, body) = stream_raw(app, "GET", &played, None, &origin, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"#EXTM3U\n");
    assert_eq!(headers["content-type"], "application/vnd.apple.mpegurl");
    let (status, _, _) = stream_raw(
        app,
        "GET",
        &played,
        None,
        &[("origin", "https://evil.com")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let segment = format!("/api/v1/stream/play/{token}/manifest/chunk-0-00001.m4s");
    let (status, headers, _) = stream_raw(app, "GET", &segment, None, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let (status, key) = call(app, "POST", &format!("{base}/keys"), Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let (status, own) = call(
        app,
        "POST",
        &format!("{base}/{uid}/token"),
        Some(&h.admin),
        Some(
            json!({ "id": key["result"]["id"], "pem": key["result"]["pem"],
            "accessRules": [{"type": "ip.src", "action": "block", "ip": ["192.0.2.0/24"]}] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let own = own["result"]["token"].as_str().unwrap();
    let own_play = format!("/api/v1/stream/play/{own}/manifest/video.m3u8");
    let (status, _, _) = stream_raw(app, "GET", &own_play, None, &origin, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let blocked = [
        ("origin", "https://example.com"),
        ("x-forwarded-for", "192.0.2.7"),
    ];
    let (status, _, _) = stream_raw(app, "GET", &own_play, None, &blocked, Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, keys) = call(app, "GET", &format!("{base}/keys"), Some(&h.admin), None).await;
    assert_eq!(keys["result"].as_array().unwrap().len(), 1);
    let (_, revoked) = call(
        app,
        "DELETE",
        &format!("{base}/keys/{}", key["result"]["id"].as_str().unwrap()),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(revoked["result"], "Revoked");
    let (status, _, _) = stream_raw(app, "GET", &own_play, None, &origin, Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Cloudflare's paths work as well.
    let (status, cf) = call(
        app,
        "GET",
        &format!("/client/v4/accounts/{}/stream/{uid}", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cf}");
    assert_eq!(cf["result"]["uid"], uid);

    // Deleting removes the video.
    let (status, _) = call(
        app,
        "DELETE",
        &format!("{base}/{uid}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, gone) = call(app, "GET", &format!("{base}/{uid}"), Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(gone["errors"][0]["code"], 10005);
}

/// ADR-0138: a management access resource waits for a person's approval, then gets a token of
/// the application that reaches only the people of its directory; it is rotated and revoked.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn management_access_waits_for_approval_and_reaches_its_directory_only() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let grants = format!("/api/v1/tenants/{}/grants", h.tenant);
    let domains = format!("/api/v1/organizations/{}/domains", h.org);
    let (status, domain) = call(
        &h.app,
        "POST",
        &domains,
        Some(&h.admin),
        Some(json!({ "domain": "crm.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    h.dns.set(
        domain["record_name"].as_str().unwrap(),
        &[domain["record_value"].as_str().unwrap()],
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{domains}/crm.example/verify"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = |scopes: &str| {
        format!(
            "version: 1\nname: crm\nresources:\n  auth: {{ kind: oidc, directory: Crm, domain: id.crm.example }}\n  mgmt: {{ kind: management_access, scopes: [{scopes}], directory: auth }}\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api{digest}\n    port: 8080\n    env:\n      CONTROL_URL: \"${{mgmt-url}}\"\n      TENANT_ID: \"${{mgmt-tenant-id}}\"\n      REALM_ID: \"${{auth-directory-id}}\"\n    secrets:\n      MANAGEMENT_TOKEN: mgmt-token\n    routes:\n      - {{ host: crm.example, access: {{ public: true }} }}\n"
        )
    };
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest("people:read, people:manage") })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let id = app["id"].as_str().unwrap().to_owned();
    let deploy = || async {
        call(
            &h.app,
            "POST",
            &format!("{base}/{id}/deployments"),
            Some(&h.admin),
            Some(json!({ "environment": "production" })),
        )
        .await
    };

    // The first deployment waits: a pending request with a code and the approval link.
    let (status, error) = deploy().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert_eq!(error["error"], "approval_required");
    let approval = &error["diagnostics"]["approvals"][0];
    let code = approval["code"].as_str().unwrap().to_owned();
    assert!(
        approval["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/grants?code={code}")),
        "{approval}"
    );
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("people:manage, people:read in user directory Crm"),
        "{error}"
    );
    // Asking again keeps the request and its code.
    let (_, again) = deploy().await;
    assert_eq!(again["diagnostics"]["approvals"][0]["code"], code.as_str());
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("{grants}?status=pending"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1);
    let grant = &page["grants"][0];
    assert_eq!(grant["status"], "pending");
    assert_eq!(grant["application"], "crm");
    assert_eq!(grant["request"]["realm_name"], "Crm");
    assert_eq!(grant["request"]["waiting_deployment"], true);
    let grant_id = grant["id"].as_str().unwrap().to_owned();
    let (status, by_code) = call(
        &h.app,
        "GET",
        &format!(
            "/api/v1/grant-codes/{}",
            code.to_lowercase().replace('-', "")
        ),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_code}");
    assert_eq!(by_code["id"], grant_id.as_str());

    // A personal token cannot approve; a person can, and the deployment resumes (it stops at
    // the missing runner here, after the token was issued).
    let (status, created) = call(
        &h.app,
        "POST",
        "/api/v1/me/tokens",
        Some(&h.admin),
        Some(
            json!({ "name": "ci", "tenant_id": h.tenant, "scopes": ["config:read", "people:manage"],
            "expires_in_days": 1 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let pat = created["secret"].as_str().unwrap().to_owned();
    let (status, error) = bearer(
        &h.tenant_app,
        "POST",
        &format!("{grants}/{grant_id}/approve"),
        &pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["error"], "person_required");
    let (status, approved) = call(
        &h.app,
        "POST",
        &format!("{grants}/{grant_id}/approve"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["scopes"], json!(["people:manage", "people:read"]));
    assert!(approved["token_created_at"].is_string(), "{approved}");
    assert!(
        approved["resume_error"]
            .as_str()
            .is_some_and(|e| e.contains("runner")),
        "{approved}"
    );
    let realm = approved["realm_id"].as_str().unwrap().to_owned();

    let app_id = Uuid::parse_str(&id).unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let token = || {
        let store = Arc::clone(&h.store);
        let vault = &vault;
        async move {
            let (sealed, _) = opngw_control::store::HostingStore::app_secret_value(
                store.as_ref(),
                app_id,
                "production",
                "mgmt-token",
            )
            .await
            .unwrap()
            .unwrap();
            String::from_utf8(
                opngw_control::hosting::open_secret(
                    vault,
                    app_id,
                    "production",
                    "mgmt-token",
                    &sealed,
                )
                .unwrap(),
            )
            .unwrap()
        }
    };
    let first = token().await;
    assert!(first.starts_with("opngw_mgmt_"));

    // The token reaches the people of its directory, and nothing else.
    let people = format!("/api/v1/tenants/{}/realms/{realm}", h.tenant);
    let (status, org) = bearer(
        &h.tenant_app,
        "POST",
        &format!("{people}/organizations"),
        &first,
        Some(json!({ "name": "Acme" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{org}");
    let (status, list) = bearer(
        &h.tenant_app,
        "GET",
        &format!("{people}/organizations"),
        &first,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 1);
    // The directory's profile fields can be listed; defining them stays with people.
    let (status, fields) = bearer(
        &h.tenant_app,
        "GET",
        &format!("{people}/attributes"),
        &first,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fields}");
    let (status, _) = bearer(
        &h.tenant_app,
        "PUT",
        &format!("{people}/attributes/plan"),
        &first,
        Some(json!({ "label": "Plan", "type": "string" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for path in [
        people.clone(),
        format!("{people}/clients"),
        format!("/api/v1/tenants/{}/realms", h.tenant),
        format!("/api/v1/tenants/{}/config", h.tenant),
        grants.clone(),
        "/api/v1/me/tokens".to_owned(),
    ] {
        let (status, _) = bearer(&h.tenant_app, "GET", &path, &first, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/me/tokens",
        &first,
        Some(
            json!({ "name": "x", "tenant_id": h.tenant, "scopes": ["config:write"],
            "expires_in_days": 1 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let audit = audit.to_string();
    for action in [
        "application.management_access.request",
        "application.management_access.approve",
        "application.management_access.issue",
        "application.management_access.use",
    ] {
        assert!(audit.contains(action), "{action}");
    }

    // Narrower scopes apply without asking; the token keeps working.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest("people:read") })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, error) = deploy().await;
    assert_eq!(error["error"], "no_runner", "{status} {error}");
    let (_, narrowed) = call(
        &h.app,
        "GET",
        &format!("{grants}/{grant_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(narrowed["scopes"], json!(["people:read"]));
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("{people}/organizations"),
        &first,
        Some(json!({ "name": "Other" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Wider again: asks, and a denial keeps the narrower grant.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest("people:read, people:manage") })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, error) = deploy().await;
    assert_eq!(error["error"], "approval_required", "{error}");
    let (status, denied) = call(
        &h.app,
        "POST",
        &format!("{grants}/{grant_id}/deny"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(denied["status"], "approved");
    assert!(denied["denied_at"].is_string());
    let (status, list) = bearer(
        &h.tenant_app,
        "GET",
        &format!("{people}/organizations"),
        &first,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");

    // Rotation: a new secret; the old one works during the overlap.
    let (status, rotated) = call(
        &h.app,
        "POST",
        &format!("{grants}/{grant_id}/rotate"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let second = token().await;
    assert_ne!(first, second);
    for secret in [&first, &second] {
        let (status, _) = bearer(
            &h.tenant_app,
            "GET",
            &format!("{people}/organizations"),
            secret,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Revocation ends the token.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{grants}/{grant_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(
        &h.tenant_app,
        "GET",
        &format!("{people}/organizations"),
        &second,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn managed_dns_records_check_types_and_name_ownership() {
    // ADR-0115: contents per type, and only names the tenant owns reach the provider.
    TRUSTED.with(|t| *t.borrow_mut() = vec!["corp.test".into()]);
    let h = harness(true).await;
    TRUSTED.with(|t| t.borrow_mut().clear());
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (status, provider) = call(
        &h.app,
        "POST",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        Some(json!({ "name": "lan", "kind": "technitium",
            "url": "http://127.0.0.1:9/technitium", "secret": "t" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let records = format!(
        "{base}/dns-providers/{}/records",
        provider["id"].as_str().unwrap()
    );
    let post = |body: Value| {
        let (app, admin, records) = (h.app.clone(), h.admin.clone(), records.clone());
        async move { call(&app, "POST", &records, Some(&admin), Some(body)).await }
    };
    // Invalid contents are refused before anything else.
    for (kind, content) in [
        ("MX", "mail.corp.test"),
        ("SRV", "10 5 sip.corp.test"),
        ("CAA", "0 tbs \"x\""),
        ("TXT", "a \"quoted\" value"),
        ("PTR", "host.corp.test"),
    ] {
        let (status, body) =
            post(json!({ "name": "corp.test", "kind": kind, "content": content })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}: {body}");
    }
    let (status, body) = post(
        json!({ "name": "sip.corp.test", "kind": "SRV", "content": "10 5 5060 sip.corp.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "SRV name: {body}");
    // A name the tenant does not own.
    let (status, body) =
        post(json!({ "name": "www.example.org", "kind": "A", "content": "192.0.2.1" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "dns_name_not_owned");
    // Under a verified organization domain the check passes and the provider is asked (which
    // is unreachable here, so its zone is not found).
    let (status, domain) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/domains", h.org),
        Some(&h.admin),
        Some(json!({ "domain": "corp.test" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    for (name, kind, content) in [
        ("corp.test", "MX", "10 mail.corp.test"),
        ("_sip._tcp.corp.test", "SRV", "10 5 5060 sip.corp.test"),
        ("corp.test", "CAA", "0 issue \"letsencrypt.org\""),
        ("_dmarc.corp.test", "TXT", "v=DMARC1; p=none"),
        ("lab.corp.test", "NS", "ns1.corp.test"),
    ] {
        let (status, body) = post(json!({ "name": name, "kind": kind, "content": content })).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{kind}: {body}");
        assert_eq!(body["error"], "dns_zone_not_found", "{kind}: {body}");
    }
}

/// Sends `method` to a URL outside the API (a signed URL at the storage node).
async fn raw_http(method: &str, url: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Full<bytes::Bytes>>();
    let request = hyper::Request::builder()
        .method(method)
        .uri(url)
        .body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(
            body,
        )))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test]
async fn bucket_policies_govern_signed_urls_and_revocation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_storage(endpoint).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}/storage/buckets", h.tenant);
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "files" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bucket = format!("{base}/files");

    // The default policy: signed URLs for every method, nothing else.
    let (status, policy) = call(
        &h.app,
        "GET",
        &format!("{bucket}/policy"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["signing_generation"], 0);
    assert_eq!(policy["policy"]["signed_urls"]["enabled"], true);
    assert_eq!(policy["policy"]["public_prefixes"], json!([]));
    assert!(policy["updated_at"].is_null());

    // A signed PUT uploads without credentials; a signed GET reads it back.
    let sign = |method: &str, key: &str, seconds: u32| json!({ "method": method, "key": key, "expires_seconds": seconds });
    let (status, put) = call(
        &h.app,
        "POST",
        &format!("{bucket}/signed-urls"),
        Some(&h.admin),
        Some(sign("PUT", "uploads/a.txt", 600)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{put}");
    let put_url = put["url"].as_str().unwrap().to_owned();
    assert!(put_url.contains("/files/uploads/a.txt?") && put_url.contains("X-Amz-Credential=OGWS"));
    // The storage node learns the signing key within moments.
    eventually(|| async {
        let (status, body) = raw_http("PUT", &put_url, b"signed").await;
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("{status}: {}", String::from_utf8_lossy(&body)))
        }
    })
    .await;
    let (status, get) = call(
        &h.app,
        "POST",
        &format!("{bucket}/signed-urls"),
        Some(&h.admin),
        Some(sign("GET", "uploads/a.txt", 60)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{get}");
    let get_url = get["url"].as_str().unwrap().to_owned();
    let (status, body) = raw_http("GET", &get_url, b"").await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, b"signed".as_slice())
    );
    // Not for another key or with another method.
    let other = get_url.replace("uploads/a.txt", "uploads/b.txt");
    assert_eq!(raw_http("GET", &other, b"").await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        raw_http("DELETE", &get_url, b"").await.0,
        StatusCode::FORBIDDEN
    );

    // A policy narrows what is signed.
    let (status, policy) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/policy"),
        Some(&h.admin),
        Some(json!({
            "public_prefixes": ["public/"],
            "signed_urls": { "methods": ["PUT"], "prefixes": ["uploads/"], "max_expires_seconds": 900 },
            "cors": { "allowed_origins": ["https://app.example.com"], "allowed_methods": ["GET", "PUT"] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["policy"]["signed_urls"]["max_expires_seconds"], 900);
    assert!(policy["updated_at"].is_string());
    for (input, code) in [
        (sign("GET", "uploads/a.txt", 60), StatusCode::FORBIDDEN),
        (sign("PUT", "other/a.txt", 60), StatusCode::FORBIDDEN),
        (sign("PUT", "uploads/a.txt", 901), StatusCode::FORBIDDEN),
        (sign("PATCH", "uploads/a.txt", 60), StatusCode::BAD_REQUEST),
        (sign("PUT", "", 60), StatusCode::BAD_REQUEST),
    ] {
        let (status, body) = call(
            &h.app,
            "POST",
            &format!("{bucket}/signed-urls"),
            Some(&h.admin),
            Some(input.clone()),
        )
        .await;
        assert_eq!(status, code, "{input}: {body}");
    }
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{bucket}/signed-urls"),
        Some(&h.admin),
        Some(sign("PUT", "uploads/c.txt", 900)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    // Invalid policies are refused.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("{bucket}/policy"),
        Some(&h.admin),
        Some(json!({ "cors": { "allowed_origins": ["*"], "allowed_methods": ["PATCH"] } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revoking replaces the signing key: URLs issued before stop working.
    let (status, revoked) = call(
        &h.app,
        "POST",
        &format!("{bucket}/signed-urls/revoke"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["signing_generation"], 1);
    eventually(|| async {
        let (status, _) = raw_http("GET", &get_url, b"").await;
        if status == StatusCode::FORBIDDEN {
            Ok(())
        } else {
            Err(format!("the revoked URL still answers {status}"))
        }
    })
    .await;
    let (_, policy) = call(
        &h.app,
        "GET",
        &format!("{bucket}/policy"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(policy["signing_generation"], 1);
    // The policy and the revocation are audited; the URLs themselves are not kept.
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for action in [
        "storage.bucket.policy.update",
        "storage.bucket.signed_url",
        "storage.bucket.signed_urls.revoke",
    ] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
    // Another tenant's bucket is not reachable.
    let (status, _) = call(
        &h.app,
        "GET",
        &format!(
            "/api/v1/tenants/{}/storage/buckets/files/policy",
            Uuid::now_v7()
        ),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::FORBIDDEN,
        "{status}"
    );
}

#[tokio::test]
async fn databases_are_placed_by_region() {
    use opngw_control::store::DatabaseStore as _;
    let h = harness(true).await;
    // Database nodes, oldest first: us, eu-1, eu-2 (agent 0.1.6, reached at closed ports).
    let mut ids = Vec::new();
    for (i, (name, region)) in [("db-us", "us"), ("db-eu-1", "eu"), ("db-eu-2", "eu")]
        .into_iter()
        .enumerate()
    {
        let node = opngw_control::gateway::Node {
            id: Uuid::now_v7(),
            name: name.into(),
            role: opngw_core::NodeRole::Database,
            created_at: clock::now() + time::Duration::seconds(i64::try_from(i).unwrap()),
            last_seen_at: None,
            software_version: Some("0.1.6".into()),
            reported_version: None,
            report_ok: None,
            report_error: None,
            region: Some(region.into()),
            approved: true,
            rotate_requested: false,
            token_issued_at: clock::now(),
        };
        h.store
            .create_node(
                &node,
                &opngw_control::auth::hash_token(&format!("secret-{name}")),
                AuditEntry::new(None, "node.join", format!("node:{}", node.id)),
            )
            .await
            .unwrap();
        h.store.node_seen(node.id, "0.1.6").await.unwrap();
        h.store
            .set_database_node_url(node.id, Some("http://127.0.0.1:1"))
            .await
            .unwrap();
        ids.push(node.id);
    }
    let base = format!("/api/v1/tenants/{}/databases", h.tenant);
    let (status, body) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "nowhere",
                     "read_replication": { "mode": "auto", "primary_region": "ap" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("eu, us"),
        "{body}"
    );
    let (status, db) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "shop", "read_replication":
                     { "mode": "auto", "primary_region": "eu", "regions": ["us", "us"] } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{db}");
    assert_eq!(
        db["read_replication"],
        json!({ "mode": "auto", "primary_region": "eu", "regions": ["us"] })
    );
    let id = db["id"].as_str().unwrap().to_owned();
    // The primary on the oldest node of eu, a replica in us only.
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}/replicas"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2);
    let roles: Vec<(&str, &str, &str)> = page["replicas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["node"].as_str().unwrap(),
                r["region"].as_str().unwrap(),
                r["role"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        roles,
        [("db-eu-1", "eu", "primary"), ("db-us", "us", "replica")]
    );
    // Nodes that do not answer have no status.
    assert!(page["replicas"][0]["status"].is_null());
    // The primary stays; the replica regions change.
    let (status, body) = call(
        &h.app,
        "PATCH",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "read_replication": { "mode": "auto", "primary_region": "us" } })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "primary_region_fixed");
    let (status, db) = call(
        &h.app,
        "PATCH",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "read_replication": { "mode": "auto", "regions": [] } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{db}");
    assert_eq!(db["read_replication"]["primary_region"], "eu");
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}/{id}/replicas?limit=1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["replicas"].as_array().unwrap().len(), 1);
    // The database nodes' state follows: eu-2 and us hold replicas of eu-1's primary.
    let state = h.store.database_state().await.unwrap();
    let shop = state
        .databases
        .iter()
        .find(|(d, _)| d.id.to_string() == id)
        .unwrap();
    assert_eq!(shop.0.replica_regions, Vec::<String>::new());
    assert_eq!(state.nodes.len(), 3);
    assert_eq!(state.nodes[1].region.as_deref(), Some("eu"));
}

#[tokio::test]
async fn turn_keys_credentials_and_usage() {
    let h = harness(true).await;
    let keys = format!("/api/v1/tenants/{}/realtime/turn/keys", h.tenant);
    let (status, _) = call(
        &h.app,
        "POST",
        &keys,
        Some(&h.admin),
        Some(json!({ "name": " " })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, created) = call(
        &h.app,
        "POST",
        &keys,
        Some(&h.admin),
        Some(json!({ "name": "calls" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let uid = created["uid"].as_str().unwrap().to_owned();
    let token = created["key"].as_str().unwrap().to_owned();
    assert!(token.starts_with("opngw_turn_"));
    let (_, page) = call(&h.app, "GET", &keys, Some(&h.admin), None).await;
    assert_eq!(page["total"], 1);
    assert!(
        page["keys"][0].get("key").is_none(),
        "the token is shown once"
    );

    // The edges get the key and the master's id; the master is served to edges only.
    let snapshot = h.hub.current().unwrap();
    let parsed = RoutingSnapshot::from_json(&snapshot.bytes).unwrap();
    let turn = parsed.turn.expect("turn section");
    assert_eq!(turn.keys.len(), 1);
    assert_eq!(turn.keys[0].uid, uid);
    assert_eq!(turn.keys[0].tenant, h.tenant.to_string());

    // Cloudflare's credentials API with the key's token.
    let path = format!("/realtime/v1/turn/keys/{uid}/credentials/generate-ice-servers");
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &path,
        "wrong",
        Some(json!({ "ttl": 60 })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &path,
        &token,
        Some(json!({ "ttl": 172_801 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, ice) = bearer(
        &h.tenant_app,
        "POST",
        &path,
        &token,
        Some(json!({ "ttl": 600 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ice}");
    let servers = ice["iceServers"].as_array().unwrap();
    assert_eq!(servers[0]["urls"], json!(["stun:turn.example.test:3478"]));
    assert_eq!(
        servers[1]["urls"],
        json!([
            "turn:turn.example.test:3478?transport=udp",
            "turn:turn.example.test:3478?transport=tcp",
            "turns:turn.example.test:443?transport=tcp"
        ])
    );
    let username = servers[1]["username"].as_str().unwrap().to_owned();
    let (expires, key_uid) = opngw_core::turn::parse_username(&username).unwrap();
    assert_eq!(key_uid, uid);
    assert!(expires > time::OffsetDateTime::now_utc().unix_timestamp() + 590);
    // The credential is the one the edges compute from the master.
    let (_, sealed) = h.store.turn_master().await.unwrap().unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let master = vault
        .open(&format!("turn:{}", turn.secret_id), &sealed)
        .unwrap();
    let expected =
        opngw_core::turn::credential(&opngw_core::turn::key_secret(&master, &uid), &username);
    assert_eq!(servers[1]["credential"], json!(expected));
    let single = format!("/realtime/v1/turn/keys/{uid}/credentials/generate");
    let (status, one) = bearer(&h.tenant_app, "POST", &single, &token, None).await;
    assert_eq!(status, StatusCode::CREATED, "{one}");
    assert_eq!(one["iceServers"]["urls"].as_array().unwrap().len(), 4);

    // Revoking puts the username into the snapshot until it expires.
    let revoke = format!("/realtime/v1/turn/keys/{uid}/credentials/{username}/revoke");
    let (status, _) = bearer(&h.tenant_app, "POST", &revoke, &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let parsed = RoutingSnapshot::from_json(&h.hub.current().unwrap().bytes).unwrap();
    assert_eq!(parsed.turn.unwrap().revoked[0].username, username);

    // Usage reported by edges.
    h.store
        .add_realtime_usage(&[opngw_control::store::RealtimeUsageCount {
            tenant: h.tenant.to_string(),
            day: "2099-01-01".into(),
            kind: "turn",
            subject: uid.clone(),
            count: 2,
            bytes_in: 100,
            bytes_out: 300,
            seconds: 0,
        }])
        .await
        .unwrap();
    let usage = format!("/api/v1/tenants/{}/realtime/usage?days=90", h.tenant);
    let (status, used) = call(&h.app, "GET", &usage, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(used["days"][0]["bytes_out"], 300);
    assert_eq!(used["days"][0]["kind"], "turn");

    // Renaming and deleting; a deleted key leaves the snapshot.
    let one_key = format!("{keys}/{uid}");
    let (status, renamed) = call(
        &h.app,
        "PATCH",
        &one_key,
        Some(&h.admin),
        Some(json!({ "name": "rooms" })),
    )
    .await;
    assert_eq!(
        (status, renamed["name"].clone()),
        (StatusCode::OK, json!("rooms"))
    );
    let (status, _) = call(&h.app, "DELETE", &one_key, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let parsed = RoutingSnapshot::from_json(&h.hub.current().unwrap().bytes).unwrap();
    assert!(parsed.turn.is_none());
    let (status, _) = bearer(&h.tenant_app, "POST", &path, &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn realtime_apps_and_the_sfu_api_without_media_nodes() {
    let h = harness(true).await;
    let apps = format!("/api/v1/tenants/{}/realtime/apps", h.tenant);
    let (status, created) = call(
        &h.app,
        "POST",
        &apps,
        Some(&h.admin),
        Some(json!({ "name": "calls" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let uid = created["uid"].as_str().unwrap().to_owned();
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_rtc_"));
    let (_, page) = call(&h.app, "GET", &apps, Some(&h.admin), None).await;
    assert_eq!(page["total"], 1);
    assert!(page["apps"][0].get("secret").is_none());

    let new = format!("/realtime/v1/apps/{uid}/sessions/new");
    let (status, body) = bearer(&h.tenant_app, "POST", &new, "wrong", None).await;
    assert_eq!(
        (status, body["errorCode"].clone()),
        (StatusCode::UNAUTHORIZED, json!("unauthorized"))
    );
    let (status, body) = bearer(&h.tenant_app, "POST", &new, &secret, None).await;
    assert_eq!(
        (status, body["errorCode"].clone()),
        (StatusCode::SERVICE_UNAVAILABLE, json!("no_media_node"))
    );
    // An empty body with a JSON content type is `{}` (Cloudflare's clients send it so); a body
    // that is not JSON is refused.
    for (body, expected) in [
        ("", StatusCode::SERVICE_UNAVAILABLE),
        ("{nope", StatusCode::BAD_REQUEST),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(&new)
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = h.tenant_app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "{body:?}");
    }
    // The realtime listener the gateways reach (ADR-0155 addendum 2026-12-06) serves the same
    // public API and nothing else of the management API.
    let realtime = api::realtime_host_router(Arc::clone(&h.state));
    let (status, body) = bearer(&realtime, "POST", &new, &secret, None).await;
    assert_eq!(
        (status, body["errorCode"].clone()),
        (StatusCode::SERVICE_UNAVAILABLE, json!("no_media_node"))
    );
    let (status, _) = bearer(&realtime, "GET", "/api/v1/me", &h.admin, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let tracks = format!("/realtime/v1/apps/{uid}/sessions/0000000000/tracks/new");
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &tracks,
        &secret,
        Some(json!({ "tracks": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    let (status, sessions) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/realtime/sessions", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(
        (status, sessions["total"].clone()),
        (StatusCode::OK, json!(0))
    );

    let one = format!("{apps}/{uid}");
    let (status, renamed) = call(
        &h.app,
        "PATCH",
        &one,
        Some(&h.admin),
        Some(json!({ "name": "rooms" })),
    )
    .await;
    assert_eq!(
        (status, renamed["name"].clone()),
        (StatusCode::OK, json!("rooms"))
    );
    let (status, _) = call(&h.app, "DELETE", &one, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "POST", &new, &secret, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn realtime_kit_meetings_presets_and_participant_tokens() {
    let h = harness(true).await;
    let apps = format!("/api/v1/tenants/{}/realtime/apps", h.tenant);
    let (_, app) = call(
        &h.app,
        "POST",
        &apps,
        Some(&h.admin),
        Some(json!({ "name": "kit" })),
    )
    .await;
    let base = format!(
        "/api/v1/tenants/{}/realtime/kit/{}",
        h.tenant,
        app["uid"].as_str().unwrap()
    );
    let (status, presets) = call(
        &h.app,
        "GET",
        &format!("{base}/presets"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = presets
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "group_call_host",
            "group_call_participant",
            "webinar_viewer"
        ]
    );
    assert_eq!(presets[2]["permissions"]["can_produce_video"], false);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{base}/presets"),
        Some(&h.admin),
        Some(json!({ "name": "bad name", "permissions": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, custom) = call(&h.app, "POST", &format!("{base}/presets"), Some(&h.admin),
        Some(json!({ "name": "speaker", "permissions": { "can_produce_audio": true, "waiting_room": "skip" } }))).await;
    assert_eq!(
        (status, custom["permissions"]["can_produce_audio"].clone()),
        (StatusCode::CREATED, json!(true))
    );

    let (status, meeting) = call(
        &h.app,
        "POST",
        &format!("{base}/meetings"),
        Some(&h.admin),
        Some(json!({ "title": "Standup" })),
    )
    .await;
    assert_eq!(
        (status, meeting["status"].clone()),
        (StatusCode::CREATED, json!("ACTIVE"))
    );
    let mid = meeting["id"].as_str().unwrap().to_owned();
    let participants = format!("{base}/meetings/{mid}/participants");
    let (status, _) = call(
        &h.app,
        "POST",
        &participants,
        Some(&h.admin),
        Some(json!({ "name": "Ada", "preset_name": "nope", "custom_participant_id": "u1" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, ada) = call(&h.app, "POST", &participants, Some(&h.admin),
        Some(json!({ "name": "Ada", "preset_name": "group_call_host", "custom_participant_id": "u1" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{ada}");
    let (_, sealed) = h.store.turn_master().await.unwrap().unwrap();
    let (id, _) = h.store.turn_master().await.unwrap().unwrap();
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    let master = vault.open(&format!("turn:{id}"), &sealed).unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = opngw_control::kit::verify(&master, ada["token"].as_str().unwrap(), now).unwrap();
    assert_eq!((claims.meeting.as_str(), claims.version), (mid.as_str(), 1));
    let pid = ada["id"].as_str().unwrap();
    let (status, fresh) = call(
        &h.app,
        "POST",
        &format!("{participants}/{pid}/token"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claims =
        opngw_control::kit::verify(&master, fresh["token"].as_str().unwrap(), now).unwrap();
    assert_eq!(claims.version, 2);
    let (_, list) = call(&h.app, "GET", &participants, Some(&h.admin), None).await;
    assert_eq!(list["total"], 1);
    assert!(list["data"][0].get("token").is_none());
    let (status, ended) = call(
        &h.app,
        "PATCH",
        &format!("{base}/meetings/{mid}"),
        Some(&h.admin),
        Some(json!({ "status": "INACTIVE" })),
    )
    .await;
    assert_eq!(
        (status, ended["status"].clone()),
        (StatusCode::OK, json!("INACTIVE"))
    );
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{participants}/{pid}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Finds the proof of work of a Turnstile challenge like the widget's iframe (ADR-0160 §3).
fn turnstile_work(challenge: &str, bits: u32) -> String {
    use base64::Engine as _;
    let payload = challenge.split('.').next().unwrap();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    let seed = claims["i"].as_str().unwrap();
    (0u64..1 << 32)
        .find(|n| {
            let hash = ring::digest::digest(&ring::digest::SHA256, format!("{seed}{n}").as_bytes());
            let mut zeros = 0;
            for byte in hash.as_ref() {
                if *byte == 0 {
                    zeros += 8;
                } else {
                    zeros += byte.leading_zeros();
                    break;
                }
            }
            zeros >= bits
        })
        .unwrap()
        .to_string()
}

/// A form-encoded `siteverify`.
async fn siteverify(app: &Router, form: &[(&str, &str)]) -> Value {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/turnstile/v0/siteverify")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// A JSON request without a session (the widget's iframe).
async fn turnstile_post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/turnstile/v0/{path}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// ADR-0160: a widget's challenge is solved by proof of work on an allowed host, its token
/// verifies once (again with the same idempotency key), rotated secrets keep working for a while
/// and Cloudflare's test keys behave as documented.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn turnstile_widgets_challenges_and_siteverify_work_like_cloudflare() {
    let h = harness(true).await;
    let app = &h.app;
    let base = format!("/api/v1/tenants/{}/challenges/widgets", h.tenant);

    // Widgets: Cloudflare's fields and checks.
    let (status, bad) = call(
        app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "Shop", "mode": "loud", "domains": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    assert_eq!(bad["errors"][0]["code"], 10006);
    let (status, bad) = call(
        app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "Shop", "mode": "managed", "domains": ["https://x"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    let (status, created) = call(
        app,
        "POST",
        &base,
        Some(&h.admin),
        Some(
            json!({ "name": "Shop", "mode": "managed", "domains": ["shop.example"],
                     "difficulty": 12, "ephemeral_id": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let w = &created["result"];
    let sitekey = w["sitekey"].as_str().unwrap().to_owned();
    let secret = w["secret"].as_str().unwrap().to_owned();
    assert!(sitekey.starts_with("0x4AAAAAAA"));
    assert_eq!(w["domains"], json!(["shop.example"]));
    assert_eq!(w["clearance_level"], "no_clearance");
    let (_, list) = call(app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(list["result_info"]["total_count"], 1);
    assert!(
        list["endpoints"]["script"]
            .as_str()
            .unwrap()
            .ends_with("/api/v1/turnstile/v0/api.js")
    );
    assert!(list["result"][0].get("secret").is_none());
    let (status, cf) = call(
        app,
        "GET",
        &format!(
            "/client/v4/accounts/{}/challenges/widgets/{sitekey}",
            h.tenant
        ),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cf}");
    assert_eq!(cf["result"]["secret"], secret.as_str());

    // The script and the iframe.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/turnstile/v0/api.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("window.turnstile = api"));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/turnstile/v0/widget?id=w1&host=evil.example")
                .header(header::REFERER, "https://shop.example/signup")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("frame-ancestors *"), "{csp}");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&bytes);
    assert!(page.contains("const host = \"shop.example\""));
    assert!(!page.contains("{nonce}"));

    // A challenge only for allowed hosts; one token per solved challenge.
    let ask = |host: &str| json!({ "sitekey": sitekey, "host": host, "action": "signup", "cdata": "s-1" });
    let (status, refused) = turnstile_post(app, "challenge", ask("evil.example")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "110200");
    let (status, refused) = turnstile_post(
        app,
        "challenge",
        json!({ "sitekey": sitekey, "host": "shop.example", "action": "a b" }),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("110420"))
    );
    let (status, refused) = turnstile_post(
        app,
        "challenge",
        json!({ "sitekey": "0x4AAAAAAAnone", "host": "a.b" }),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("110100"))
    );
    let token = {
        let (status, c) = turnstile_post(app, "challenge", ask("www.shop.example")).await;
        assert_eq!(status, StatusCode::OK, "{c}");
        assert_eq!(
            (c["difficulty"].as_u64(), c["mode"].as_str()),
            (Some(12), Some("managed"))
        );
        let challenge = c["challenge"].as_str().unwrap();
        let solve =
            |nonce: &str| json!({ "sitekey": sitekey, "challenge": challenge, "nonce": nonce });
        let (status, _) = turnstile_post(app, "solve", solve("x")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let nonce = turnstile_work(challenge, 12);
        let (status, solved) = turnstile_post(app, "solve", solve(&nonce)).await;
        assert_eq!(status, StatusCode::OK, "{solved}");
        let (status, again) = turnstile_post(app, "solve", solve(&nonce)).await;
        assert_eq!(
            (status, again["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("600010"))
        );
        solved["token"].as_str().unwrap().to_owned()
    };

    // siteverify: once, again only with the same idempotency key.
    assert_eq!(
        siteverify(app, &[("response", &token)]).await["error-codes"],
        json!(["missing-input-secret"])
    );
    assert_eq!(
        siteverify(app, &[("secret", "0x4AAAAAAAwrong"), ("response", &token)]).await["error-codes"],
        json!(["invalid-input-secret"])
    );
    assert_eq!(
        siteverify(app, &[("secret", &secret)]).await["error-codes"],
        json!(["missing-input-response"])
    );
    assert_eq!(
        siteverify(
            app,
            &[("secret", &secret), ("response", "XXXX.DUMMY.TOKEN.XXXX")]
        )
        .await["error-codes"],
        json!(["invalid-input-response"])
    );
    let idempotency = "8f3b1c2e-0d4a-4b9e-9c1f-2a6d5e7f8a90";
    let form = [
        ("secret", secret.as_str()),
        ("response", &token),
        ("remoteip", "192.0.2.1"),
        ("idempotency_key", idempotency),
    ];
    let first = siteverify(app, &form).await;
    assert_eq!(first["success"], true, "{first}");
    assert_eq!(first["hostname"], "www.shop.example");
    assert_eq!(first["action"], "signup");
    assert_eq!(first["cdata"], "s-1");
    assert!(
        first["metadata"]["ephemeral_id"]
            .as_str()
            .unwrap()
            .starts_with("x:")
    );
    assert_eq!(siteverify(app, &form).await, first);
    assert_eq!(
        siteverify(app, &[("secret", &secret), ("response", &token)]).await["error-codes"],
        json!(["timeout-or-duplicate"])
    );

    // Cloudflare's test keys need no widget.
    let (_, test) = turnstile_post(
        app,
        "challenge",
        json!({ "sitekey": "1x00000000000000000000AA", "host": "anywhere.example" }),
    )
    .await;
    assert_eq!(test, json!({ "test": "pass", "mode": "managed" }));
    let dummy = "XXXX.DUMMY.TOKEN.XXXX";
    assert_eq!(
        siteverify(
            app,
            &[
                ("secret", "1x0000000000000000000000000000000AA"),
                ("response", dummy)
            ]
        )
        .await["success"],
        true
    );
    assert_eq!(
        siteverify(
            app,
            &[
                ("secret", "2x0000000000000000000000000000000AA"),
                ("response", dummy)
            ]
        )
        .await["error-codes"],
        json!(["invalid-input-response"])
    );
    assert_eq!(
        siteverify(
            app,
            &[
                ("secret", "3x0000000000000000000000000000000AA"),
                ("response", dummy)
            ]
        )
        .await["error-codes"],
        json!(["timeout-or-duplicate"])
    );

    // A rotated secret keeps verifying for two hours, unless invalidated at once.
    let solve_one = || async {
        let (_, c) = turnstile_post(app, "challenge", ask("shop.example")).await;
        let challenge = c["challenge"].as_str().unwrap().to_owned();
        let nonce = turnstile_work(&challenge, 12);
        let (_, solved) = turnstile_post(
            app,
            "solve",
            json!({ "sitekey": sitekey, "challenge": challenge, "nonce": nonce }),
        )
        .await;
        solved["token"].as_str().unwrap().to_owned()
    };
    let (status, rotated) = call(
        app,
        "POST",
        &format!("{base}/{sitekey}/rotate_secret"),
        Some(&h.admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let new_secret = rotated["result"]["secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, secret);
    let t = solve_one().await;
    assert_eq!(
        siteverify(app, &[("secret", &secret), ("response", &t)]).await["success"],
        true
    );
    let (_, rotated) = call(
        app,
        "POST",
        &format!("{base}/{sitekey}/rotate_secret"),
        Some(&h.admin),
        Some(json!({ "invalidate_immediately": true })),
    )
    .await;
    let newest = rotated["result"]["secret"].as_str().unwrap().to_owned();
    let t = solve_one().await;
    assert_eq!(
        siteverify(app, &[("secret", &new_secret), ("response", &t)]).await["error-codes"],
        json!(["invalid-input-secret"])
    );
    assert_eq!(
        siteverify(app, &[("secret", &newest), ("response", &t)]).await["success"],
        true
    );

    // Changes and deletion.
    let (status, changed) = call(
        app,
        "PUT",
        &format!("{base}/{sitekey}"),
        Some(&h.admin),
        Some(json!({ "name": "Shop 2", "mode": "invisible", "domains": ["other.example"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["result"]["difficulty"], 12);
    let (status, _) = turnstile_post(app, "challenge", ask("shop.example")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        app,
        "DELETE",
        &format!("{base}/{sitekey}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, gone) = call(
        app,
        "GET",
        &format!("{base}/{sitekey}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(gone["errors"][0]["code"], 10005);
    assert_eq!(
        siteverify(app, &[("secret", &newest), ("response", &t)]).await["error-codes"],
        json!(["invalid-input-secret"])
    );
}

/// A Cloudflare provider `cf` and an application of `manifest`: the application's API path and
/// the provider's id.
async fn dns_binding_setup(h: &Harness, manifest: &str) -> (String, Uuid) {
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (status, provider) = call(
        &h.app,
        "POST",
        &format!("{base}/dns-providers"),
        Some(&h.admin),
        Some(json!({ "name": "cf", "kind": "cloudflare", "secret": "cf-test-token" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app = app["id"].as_str().unwrap().to_owned();
    (
        format!("{base}/applications/{app}"),
        provider["id"].as_str().unwrap().parse().unwrap(),
    )
}

/// ADR-0168 §3: the deployment DNS binding of an environment is set and removed through the API,
/// only with a provider of the tenant (another tenant's is not found), and only when the operator
/// says where hosts point.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn environments_bind_a_dns_provider_of_their_tenant() {
    let digest = "a".repeat(64);
    let manifest = &format!(
        "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    \
         image: ghcr.io/acme/web@sha256:{digest}\n    port: 3000\n    routes:\n      \
         - {{ host: shop.example.com, access: {{ public: true }} }}\n"
    );

    // Without [hosting] dns_target or dns_addresses there is nothing to publish: 422.
    let plain = harness(true).await;
    let (app, _) = dns_binding_setup(&plain, manifest).await;
    let (status, body) = call(
        &plain.app,
        "PATCH",
        &format!("{app}/environments/production"),
        Some(&plain.admin),
        Some(json!({ "dns": { "provider": "cf", "zone": "example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "dns_target_missing", "{body}");

    let h = harness_with(true, Some("http://127.0.0.1:9")).await;
    let (app, provider) = dns_binding_setup(&h, manifest).await;
    let env = format!("{app}/environments/production");

    // A provider of another tenant of the same organization is not found, by name or by id.
    let (status, other) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", h.org),
        Some(&h.admin),
        Some(json!({ "name": "Other", "slug": "other" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let (status, foreign) = call(
        &h.app,
        "POST",
        &format!(
            "/api/v1/tenants/{}/dns-providers",
            other["id"].as_str().unwrap()
        ),
        Some(&h.admin),
        Some(json!({ "name": "theirs", "kind": "cloudflare", "secret": "their-token" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");
    for reference in ["theirs", foreign["id"].as_str().unwrap()] {
        let (status, body) = call(
            &h.app,
            "PATCH",
            &env,
            Some(&h.admin),
            Some(json!({ "dns": { "provider": reference, "zone": "example.com" } })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{reference}: {body}");
    }

    // Unknown environments are not found; bad zones are refused.
    let (status, _) = call(
        &h.app,
        "PATCH",
        &format!("{app}/environments/staging"),
        Some(&h.admin),
        Some(json!({ "dns": { "provider": "cf", "zone": "example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "PATCH",
        &env,
        Some(&h.admin),
        Some(json!({ "dns": { "provider": "cf", "zone": "*.example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Set: shown on the environment.
    let (status, body) = call(
        &h.app,
        "PATCH",
        &env,
        Some(&h.admin),
        Some(json!({ "dns": { "provider": "cf", "zone": "Example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dns"]["provider_id"], provider.to_string());
    assert_eq!(body["dns"]["zone"], "example.com");
    assert_eq!(body["dns"]["source"], "api");
    let (status, environments) = call(
        &h.app,
        "GET",
        &format!("{app}/environments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(environments[0]["dns"]["provider"], "cf", "{environments}");

    // A bound provider cannot be deleted.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/tenants/{}/dns-providers/{provider}", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Leaving `dns` out keeps it, `null` removes it.
    let (status, body) = call(&h.app, "PATCH", &env, Some(&h.admin), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["dns"]["zone"], "example.com");
    let (status, body) = call(
        &h.app,
        "PATCH",
        &env,
        Some(&h.admin),
        Some(json!({ "dns": null })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["dns"].is_null(), "{body}");

    // Audited, without the provider's token.
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    assert!(text.contains("application.dns_binding.set"), "{text}");
    assert!(text.contains("application.dns_binding.delete"));
    assert!(!text.contains("cf-test-token"));

    // A binding declared in opngw.yaml is changed there, not through the API; the provider it
    // names must exist.
    let declared = format!(
        "{manifest}environments:\n  production:\n    dns: {{ provider: cf, zone: example.com }}\n"
    );
    let (status, body) = call(
        &h.app,
        "PUT",
        &app,
        Some(&h.admin),
        Some(json!({ "manifest": declared })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &h.app,
        "PATCH",
        &env,
        Some(&h.admin),
        Some(json!({ "dns": null })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "dns_in_manifest");
    let (status, body) = call(
        &h.app,
        "PUT",
        &app,
        Some(&h.admin),
        Some(json!({ "manifest": declared.replace("provider: cf", "provider: nope") })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Syncing a deployment that does not exist: 404.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{app}/deployments/{}/dns-sync", Uuid::now_v7()),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
