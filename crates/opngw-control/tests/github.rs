//! "Connect GitHub" (ADR-0059, ADR-0084) over HTTP against a fake GitHub: the platform's app
//! under a GitHub organization, connections of organizations and of persons, the repository
//! picker of a tenant, pushes and what happens to sources when a connection goes.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{OrgRole, Organization, Surface, Tenant, TenantRole, User};
use opngw_control::store::{Bootstrap, Invitation, Session, SqliteStore, Store, StoredPasskey};
use opngw_control::sync::{Signer, SyncHub};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

const ORIGIN: &str = "http://localhost:3000";

struct Harness {
    /// Platform surface.
    app: Router,
    /// Tenant surface (the console people work in).
    tenant_app: Router,
    store: Arc<SqliteStore>,
    org: Uuid,
    tenant: Uuid,
    /// Owner of the organization and platform administrator (platform session).
    admin: String,
    /// The same person in the tenant console.
    owner: String,
}

fn user(email: &str, admin: bool) -> User {
    User {
        id: Uuid::now_v7(),
        email: email.into(),
        display_name: email.split('@').next().unwrap().into(),
        super_admin: admin,
        platform_admin: admin,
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

async fn session(store: &SqliteStore, user: Uuid, surface: Surface) -> String {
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
                surface,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

async fn harness(github: &str) -> Harness {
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
    store
        .bootstrap(&Bootstrap {
            passkey: passkey(admin.id),
            user: admin.clone(),
            organization: org,
            tenant,
        })
        .await
        .unwrap();
    let admin_session = session(&store, admin.id, Surface::Platform).await;
    let owner_session = session(&store, admin.id, Surface::Tenant).await;
    let origin = Url::parse(ORIGIN).unwrap();
    let hub = Arc::new(SyncHub::new(None));
    let signer = Arc::new(Signer::ephemeral());
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap());
    let mails = Arc::new(opngw_control::mail::Recorder::default());
    let apps = Arc::new(
        opngw_control::apps::Apps::new(
            store.clone(),
            &opngw_control::config::PushConfig {
                enabled: false,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let updates = Arc::new(opngw_control::updates::Updates::new(None, store.clone()));
    let state = |surface: Surface| {
        Arc::new(AppState {
            analytics_engine: opngw_control::analytics_engine::AnalyticsEngineConfig::default(),
            realtime: Arc::default(),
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
                storage_endpoint: None,
                // D1 databases of translated Workers projects are reachable (ADR-0166 §4).
                database_endpoint: Some("http://database:9100".into()),
                backup_endpoint: None,
                storage_quota_bytes: None,
                public_buckets: None,
                objects_backup_minutes: None,
                postgres_images: std::collections::BTreeMap::new(),
                postgres_domain: None,
                postgres_port: 5432,
                bindings: None,
                stream: None,
                challenges: None,
                github_api: github.into(),
                github_web: github.into(),
                github_oidc: github.into(),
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
            acme_enabled: false,
            dns_webhooks: Vec::new(),
            dns_technitium: Vec::new(),
            trusted_domains: Vec::new(),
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
            login: api::login::LoginSettings::default(),
            mail: Some(opngw_control::mail::Mailer::start(mails.clone())),
            email: None,
            scim: store.clone(),
            oidc: opngw_control::sso::oidc::Client::default(),
            dns: Arc::new(opngw_control::domains::StaticDns::default()),
            vault: Some(vault.clone()),
            pki_public_url: None,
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
            organizations: opngw_control::config::OrganizationsConfig::default(),
            registry: None,
            registry_store: store.clone(),
            apps: apps.clone(),
            updates: updates.clone(),
        })
    };
    Harness {
        app: api::router(state(Surface::Platform)),
        tenant_app: api::router(state(Surface::Tenant)),
        store,
        org: org_id,
        tenant: tenant_id,
        admin: admin_session,
        owner: owner_session,
    }
}

/// A person invited into an organization (as member) and, with `tenant_role`, into the harness's
/// tenant; returns the id and a tenant console session.
async fn person(
    h: &Harness,
    email: &str,
    org: Uuid,
    tenant_role: Option<TenantRole>,
) -> (Uuid, String) {
    let u = user(email, false);
    let token = Token::generate();
    let inviter = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    h.store
        .create_invitation(
            &Invitation {
                token_hash: token.hash.clone(),
                email: email.into(),
                organization_id: org,
                org_role: OrgRole::Member,
                tenant_id: tenant_role.map(|_| h.tenant),
                tenant_role,
                invited_by: inviter,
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
    (u.id, session(&h.store, u.id, Surface::Tenant).await)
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// An RSA key for the fake GitHub App (generated per run, never stored in the repository):
/// private key PEM and the public key (PKCS#1 DER) to check the app's JWTs.
fn rsa_key() -> (String, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("opngw-gh-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key.pem");
    let status = std::process::Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&key)
        .arg("2048")
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("openssl is needed for this test: {e}"));
    assert!(status.success());
    let public = std::process::Command::new("openssl")
        .args(["rsa", "-RSAPublicKey_out", "-outform", "DER", "-in"])
        .arg(&key)
        .stderr(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(public.status.success());
    let pem = std::fs::read_to_string(&key).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    (pem, public.stdout)
}

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned()
}

/// A fake GitHub. Installation 7 is on the organization account `acme` (repository `acme/shop`),
/// installation 8 on the personal account `dev` (repository `dev/tool`). OAuth code `oauth-ok`
/// belongs to a person who can access 7, `oauth-dev` to one who can access 8.
async fn fake_github(pem: String, public_key: Vec<u8>, manifest: Arc<Mutex<String>>) -> String {
    let app = Router::new()
        .route(
            "/app-manifests/{code}/conversions",
            post(move |AxumPath(code): AxumPath<String>| {
                let pem = pem.clone();
                async move {
                    if code != "good" {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({ "message": "Not Found" })),
                        );
                    }
                    (
                        StatusCode::CREATED,
                        axum::Json(json!({
                            "id": 42, "slug": "opngw-test",
                            "html_url": "https://github.com/apps/opngw-test",
                            "client_id": "Iv1.test", "client_secret": "client-secret",
                            "webhook_secret": "webhook-secret", "pem": pem,
                        })),
                    )
                }
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(move |AxumPath(id): AxumPath<i64>, headers: HeaderMap| {
                let public_key = public_key.clone();
                async move {
                    use base64::Engine;
                    let jwt = bearer(&headers);
                    let parts: Vec<&str> = jwt.split('.').collect();
                    let decode = |part: Option<&&str>| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(part.copied().unwrap_or_default())
                            .unwrap_or_default()
                    };
                    let signed =
                        format!("{}.{}", parts[0], parts.get(1).copied().unwrap_or_default());
                    let valid = ring::signature::UnparsedPublicKey::new(
                        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                        &public_key,
                    )
                    .verify(signed.as_bytes(), &decode(parts.get(2)))
                    .is_ok();
                    let claims: Value =
                        serde_json::from_slice(&decode(parts.get(1))).unwrap_or(Value::Null);
                    let token = match id {
                        7 => "ghs_org",
                        8 => "ghs_dev",
                        _ => "",
                    };
                    if !valid || claims["iss"] != "42" || token.is_empty() {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(json!({ "message": "Bad credentials" })),
                        );
                    }
                    (StatusCode::CREATED, axum::Json(json!({ "token": token })))
                }
            }),
        )
        .route(
            "/login/oauth/access_token",
            post(|axum::Json(body): axum::Json<Value>| async move {
                axum::Json(
                    match (body["code"].as_str(), body["client_secret"].as_str()) {
                        (Some("oauth-ok"), Some("client-secret")) => {
                            json!({ "access_token": "gho_org" })
                        }
                        (Some("oauth-dev"), Some("client-secret")) => {
                            json!({ "access_token": "gho_dev" })
                        }
                        _ => json!({ "error": "bad_verification_code" }),
                    },
                )
            }),
        )
        .route(
            "/user/installations",
            get(|headers: HeaderMap| async move {
                let installation = match bearer(&headers).as_str() {
                    "gho_org" => json!({ "id": 7, "account": { "login": "acme" } }),
                    "gho_dev" => json!({ "id": 8, "account": { "login": "dev" } }),
                    _ => return (StatusCode::UNAUTHORIZED, axum::Json(json!({}))),
                };
                (
                    StatusCode::OK,
                    axum::Json(json!({ "installations": [installation] })),
                )
            }),
        )
        .route(
            "/installation/repositories",
            get(|headers: HeaderMap| async move {
                let name = match bearer(&headers).as_str() {
                    "ghs_org" => "acme/shop",
                    "ghs_dev" => "dev/tool",
                    _ => return (StatusCode::UNAUTHORIZED, axum::Json(json!({}))),
                };
                (
                    StatusCode::OK,
                    axum::Json(json!({ "repositories": [{
                        "full_name": name, "html_url": format!("https://github.com/{name}"),
                        "default_branch": "main", "private": true
                    }] })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/contents/opngw.yaml",
            get(
                move |AxumPath((owner, repo)): AxumPath<(String, String)>,
                      Query(query): Query<std::collections::HashMap<String, String>>,
                      headers: HeaderMap| {
                    // Each repository's application is named after it; the commit `PUSHED`
                    // (behind the branch) serves on another port.
                    let mut manifest = manifest
                        .lock()
                        .unwrap()
                        .replace("name: shop", &format!("name: {repo}"));
                    if query.get("ref").is_some_and(|r| r == PUSHED) {
                        manifest = manifest.replace("port: 3000", "port: 3001");
                    }
                    async move {
                        let token = bearer(&headers);
                        if repo == "edge" {
                            // A Workers project: no opngw.yaml (ADR-0122).
                            (StatusCode::NOT_FOUND, String::new())
                        } else if (owner == "acme" && token == "ghs_org")
                            || (owner == "dev" && token == "ghs_dev")
                        {
                            (StatusCode::OK, manifest)
                        } else {
                            (StatusCode::NOT_FOUND, String::new())
                        }
                    }
                },
            ),
        );
    // Every branch points at one commit (ADR-0054 addendum 2026-12-08).
    let app = app.route(
        "/repos/{owner}/{repo}/commits/{reference}",
        get(
            |AxumPath((owner, _repo, _reference)): AxumPath<(String, String, String)>,
             headers: HeaderMap| async move {
                let token = bearer(&headers);
                if (owner == "acme" && token == "ghs_org") || (owner == "dev" && token == "ghs_dev")
                {
                    (StatusCode::OK, BRANCH_HEAD.to_owned())
                } else {
                    (StatusCode::NOT_FOUND, String::new())
                }
            },
        ),
    );
    let app = app.route(
        "/repos/{owner}/{repo}/contents/{file}",
        get(
            |AxumPath((owner, repo, file)): AxumPath<(String, String, String)>,
             headers: HeaderMap| async move {
                match (
                    owner.as_str(),
                    repo.as_str(),
                    file.as_str(),
                    bearer(&headers).as_str(),
                ) {
                    ("acme", "edge", "wrangler.jsonc", "ghs_org") => {
                        (StatusCode::OK, WRANGLER.to_owned())
                    }
                    ("acme", "edge", "package.json", "ghs_org") => (
                        StatusCode::OK,
                        r#"{"devDependencies": {"wrangler": "4"}}"#.to_owned(),
                    ),
                    _ => (StatusCode::NOT_FOUND, String::new()),
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// A Workers project's configuration (ADR-0122).
const WRANGLER: &str = r#"{
  // Cloudflare's D1 template, trimmed.
  "name": "edge",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-01",
  "d1_databases": [{ "binding": "DB", "database_name": "edge-db", "database_id": "x" }],
}"#;

/// Signs a webhook body like GitHub (`sha256=<hex>`).
fn signature(body: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"webhook-secret");
    let tag = ring::hmac::sign(&key, body.as_bytes());
    let hex = tag.as_ref().iter().fold(String::new(), |mut hex, b| {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
        hex
    });
    format!("sha256={hex}")
}

async fn event(app: &Router, event: &str, body: &str, signature: &str) -> StatusCode {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/github/webhook")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-github-event", event)
        .header("x-github-delivery", "d-1")
        .header("x-hub-signature-256", signature)
        .body(Body::from(body.to_owned()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

/// The commit every branch of the fake GitHub points at.
const BRANCH_HEAD: &str = "cccccccccccccccccccccccccccccccccccccccc";
/// A pushed commit the branch has moved past since.
const PUSHED: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

async fn push(h: &Harness, repository: &str) {
    push_at(h, repository, None).await;
}

/// A push event; `after` is the pushed commit.
async fn push_at(h: &Harness, repository: &str, after: Option<&str>) {
    let mut body = json!({ "ref": "refs/heads/main", "repository": { "html_url": repository } });
    if let Some(after) = after {
        body["after"] = json!(after);
    }
    let body = body.to_string();
    assert_eq!(
        event(&h.tenant_app, "push", &body, &signature(&body)).await,
        StatusCode::NO_CONTENT
    );
}

/// The newest deployment of an application, as stored.
async fn newest_deployment(h: &Harness, app_id: &str) -> opngw_control::store::AppDeployment {
    use opngw_control::store::HostingStore;
    let (page, _) = h
        .store
        .app_deployments(app_id.parse().unwrap(), 0, 1)
        .await
        .unwrap();
    page.into_iter().next().unwrap()
}

async fn deployments(h: &Harness, app_id: &str) -> i64 {
    let path = format!(
        "/api/v1/tenants/{}/applications/{app_id}/deployments",
        h.tenant
    );
    let (_, page) = call(&h.tenant_app, "GET", &path, Some(&h.owner), None).await;
    page["total"].as_i64().unwrap()
}

const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    build: { context: ., dockerfile: Dockerfile }\n    port: 3000\n";

/// Creates the app as platform administrator.
async fn create_app(h: &Harness) {
    let (status, app) = call(
        &h.app,
        "POST",
        "/api/v1/platform/github/conversion",
        Some(&h.admin),
        Some(json!({ "code": "good" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{app}");
}

#[tokio::test]
async fn the_app_is_created_under_a_github_organization() {
    let (pem, public_key) = rsa_key();
    let github = fake_github(pem, public_key, Arc::new(Mutex::new(MANIFEST.into()))).await;
    let h = harness(&github).await;
    let manifest = |organization: Value| {
        call(
            &h.app,
            "POST",
            "/api/v1/platform/github/manifest",
            Some(&h.admin),
            Some(json!({ "organization": organization })),
        )
    };
    for bad in [
        json!(""),
        json!("-acme"),
        json!("acme-"),
        json!("ac--me"),
        json!("acme/evil"),
        json!("a".repeat(40)),
    ] {
        let (status, body) = manifest(bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/platform/github/manifest",
        Some(&h.admin),
        None,
    )
    .await;
    assert!(status.is_client_error(), "the organization is required");
    let (status, form) = manifest(json!("acme-labs")).await;
    assert_eq!(status, StatusCode::OK, "{form}");
    assert_eq!(
        form["url"],
        format!("{github}/organizations/acme-labs/settings/apps/new")
    );
    let app_manifest: Value = serde_json::from_str(form["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(app_manifest["default_permissions"]["contents"], "read");
    assert_eq!(app_manifest["request_oauth_on_install"], true);
    assert_eq!(app_manifest["public"], true);
    // A tenant member may not ask for it.
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/platform/github/manifest",
        Some(&h.owner),
        Some(json!({ "organization": "acme" })),
    )
    .await;
    assert!(status.is_client_error());
    // The conversion stores slug and html_url as GitHub returns them.
    create_app(&h).await;
    let (_, app) = call(
        &h.app,
        "GET",
        "/api/v1/platform/github",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(app["slug"], "opngw-test");
    assert_eq!(app["html_url"], "https://github.com/apps/opngw-test");
}

/// A repository outside GitHub (ADR-0058: create from the manifest, then connect the repository)
/// deploys with the stored manifest and builds from the branch; only GitHub repositories are read
/// again through the contents API.
#[tokio::test]
async fn sources_outside_github_are_resolved_on_their_own_host() {
    let (pem, public_key) = rsa_key();
    let github = fake_github(pem, public_key, Arc::new(Mutex::new(MANIFEST.into()))).await;
    let h = harness(&github).await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let (status, app) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications"),
        Some(&h.owner),
        Some(json!({ "manifest": MANIFEST })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app = app["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &h.tenant_app,
        "PUT",
        &format!("{tenant}/applications/{app}/source"),
        Some(&h.owner),
        Some(
            json!({ "repository": "https://git.example.com/acme/shop", "branch": "main",
                     "path": "apps/shop" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, deployment) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/{app}/deployments"),
        Some(&h.owner),
        Some(json!({ "environment": "production" })),
    )
    .await;
    // The manifest is not read through GitHub's contents API any more; the branch is resolved
    // on the Git host itself (ADR-0054 addendum 2026-12-08), which this test does not run, so the
    // deployment is refused as unreachable, not as "only GitHub".
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{deployment}");
    assert_eq!(
        deployment["error"], "repository_unreachable",
        "{deployment}"
    );
    assert!(!deployment.to_string().contains("GitHub"), "{deployment}");
    assert_eq!(deployments(&h, &app).await, 0);
}

#[tokio::test]
async fn organizations_and_persons_connect_installations() {
    let (pem, public_key) = rsa_key();
    let github = fake_github(pem, public_key, Arc::new(Mutex::new(MANIFEST.into()))).await;
    let h = harness(&github).await;
    let org_github = format!("/api/v1/organizations/{}/github", h.org);
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let bind =
        |installation: i64, code: &str| json!({ "installation_id": installation, "code": code });

    // Before the platform created the app nothing can be installed.
    let (status, view) = call(&h.tenant_app, "GET", &org_github, Some(&h.owner), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["install_url"], Value::Null);
    let (_, view) = call(
        &h.tenant_app,
        "GET",
        &format!("{tenant}/github"),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(view["configured"], false);
    create_app(&h).await;

    // The organization's install link carries the organization as state; the person's "user".
    let (_, view) = call(&h.tenant_app, "GET", &org_github, Some(&h.owner), None).await;
    assert_eq!(
        view["install_url"],
        format!(
            "https://github.com/apps/opngw-test/installations/new?state=organization:{}",
            h.org
        )
    );
    assert_eq!(view["can_manage"], true);
    let (_, view) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/github",
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(
        view["install_url"],
        "https://github.com/apps/opngw-test/installations/new?state=user"
    );

    // An organization owner connects installation 7 after GitHub's confirmation.
    let installations = format!("{org_github}/installations");
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        &installations,
        Some(&h.owner),
        Some(bind(99, "oauth-ok")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &installations,
        Some(&h.owner),
        Some(bind(7, "wrong")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, bound) = call(
        &h.tenant_app,
        "POST",
        &installations,
        Some(&h.owner),
        Some(bind(7, "oauth-ok")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bound}");
    assert_eq!(bound["account"], "acme");
    // One installation has one owner.
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/github/installations",
        Some(&h.owner),
        Some(bind(7, "oauth-ok")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A developer of the tenant reads the organization's connections but does not manage them,
    // and connects a personal installation.
    let (dev_id, dev) = person(&h, "dev@example.com", h.org, Some(TenantRole::Editor)).await;
    let (status, view) = call(&h.tenant_app, "GET", &org_github, Some(&dev), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["can_manage"], false);
    assert_eq!(view["installations"][0]["account"], "acme");
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &installations,
        Some(&dev),
        Some(bind(8, "oauth-dev")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("{installations}/7"),
        Some(&dev),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, bound) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/github/installations",
        Some(&dev),
        Some(bind(8, "oauth-dev")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bound}");
    assert_eq!(bound["account"], "dev");
    // Someone outside the organization sees nothing of it.
    let other = Organization {
        id: Uuid::now_v7(),
        name: "Other".into(),
        slug: "other".into(),
        created_at: clock::now(),
    };
    let owner_id = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    h.store
        .create_organization(
            &other,
            owner_id,
            AuditEntry::new(None, "organization.create", "test"),
        )
        .await
        .unwrap();
    let (_, outsider) = person(&h, "outsider@example.com", other.id, None).await;
    let (status, _) = call(&h.tenant_app, "GET", &org_github, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The picker lists the organization's repositories and the caller's own, tagged.
    let repositories = format!("{tenant}/github/repositories");
    let (status, list) = call(&h.tenant_app, "GET", &repositories, Some(&dev), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list[0]["full_name"], "acme/shop");
    assert_eq!(list[0]["source"], "organization");
    assert_eq!(list[0]["installation_id"], 7);
    assert_eq!(list[1]["full_name"], "dev/tool");
    assert_eq!(list[1]["source"], "personal");
    assert_eq!(list[1]["account"], "dev");
    let (_, list) = call(&h.tenant_app, "GET", &repositories, Some(&h.owner), None).await;
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    let (_, view) = call(
        &h.tenant_app,
        "GET",
        &format!("{tenant}/github"),
        Some(&dev),
        None,
    )
    .await;
    assert_eq!(view["configured"], true);
    assert_eq!(view["installations"].as_array().unwrap().len(), 2, "{view}");

    // Imports through both connections with automatic deployment; someone else's personal
    // installation cannot be used.
    let import = |repository: &str, installation: i64| {
        json!({ "repository": repository, "branch": "main", "installation_id": installation,
                "auto_deploy": true })
    };
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/import"),
        Some(&h.owner),
        Some(import("https://github.com/dev/tool", 8)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, shop) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/import"),
        Some(&dev),
        Some(import("https://github.com/acme/shop", 7)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{shop}");
    let shop = shop["id"].as_str().unwrap().to_owned();
    let (status, tool) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/import"),
        Some(&dev),
        Some(
            json!({ "repository": "https://github.com/dev/tool", "branch": "main",
                      "installation_id": 8, "auto_deploy": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tool}");
    let tool = tool["id"].as_str().unwrap().to_owned();
    // Another member may still change the source that keeps the developer's installation.
    let (status, body) = call(
        &h.tenant_app,
        "PUT",
        &format!("{tenant}/applications/{tool}/source"),
        Some(&h.owner),
        Some(
            json!({ "repository": "https://github.com/dev/tool", "branch": "main",
                      "path": "", "installation_id": 8, "auto_deploy": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    // A push deploys exactly its commit, although the branch points further already
    // (ADR-0054 addendum 2026-12-08).
    push_at(&h, "https://github.com/acme/shop", Some(PUSHED)).await;
    push(&h, "https://github.com/dev/tool").await;
    assert_eq!(deployments(&h, &shop).await, 1);
    assert_eq!(deployments(&h, &tool).await, 1);
    let pushed = newest_deployment(&h, &shop).await;
    assert_eq!(pushed.commit_sha.as_deref(), Some(PUSHED));
    assert!(
        pushed.manifest.contains("port: 3001"),
        "{}",
        pushed.manifest
    );
    // Without the commit in the event, the branch's.
    let tool_deployment = newest_deployment(&h, &tool).await;
    assert_eq!(tool_deployment.commit_sha.as_deref(), Some(BRANCH_HEAD));
    assert!(tool_deployment.manifest.contains("port: 3000"));

    // Disconnecting refuses while sources read through an installation, unless forced.
    let (status, body) = call(
        &h.tenant_app,
        "DELETE",
        "/api/v1/me/github/installations/8",
        Some(&dev),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "installation_in_use", "{body}");
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("{installations}/7"),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, view) = call(&h.tenant_app, "GET", "/api/v1/me/github", Some(&dev), None).await;
    assert_eq!(view["installations"][0]["sources"], 1, "{view}");

    // Once the developer leaves the tenant, their installation no longer deploys there.
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("{tenant}/members/{dev_id}"),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    push(&h, "https://github.com/dev/tool").await;
    assert_eq!(
        deployments(&h, &tool).await,
        1,
        "no deployment after leaving"
    );
    push(&h, "https://github.com/acme/shop").await;
    assert_eq!(deployments(&h, &shop).await, 2);

    // Forced, the sources lose the installation and automatic deployment.
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        "/api/v1/me/github/installations/8?force=true",
        Some(&dev),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, source) = call(
        &h.tenant_app,
        "GET",
        &format!("{tenant}/applications/{tool}/source"),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(source["installation_id"], Value::Null, "{source}");
    assert_eq!(source["auto_deploy"], false);

    // Uninstalling on GitHub disconnects the organization's installation as well.
    let deleted = json!({ "action": "deleted", "installation": { "id": 7 } }).to_string();
    assert_eq!(
        event(
            &h.tenant_app,
            "installation",
            &deleted,
            &signature(&deleted)
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let (_, view) = call(&h.tenant_app, "GET", &org_github, Some(&h.owner), None).await;
    assert_eq!(view["installations"], json!([]));
    let (_, source) = call(
        &h.tenant_app,
        "GET",
        &format!("{tenant}/applications/{shop}/source"),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(source["auto_deploy"], false);

    // Connecting and disconnecting are audited with their scope.
    let (_, audit) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.owner),
        None,
    )
    .await;
    let text = audit.to_string();
    assert!(text.contains("github.installation.bind"), "{text}");
    assert!(text.contains("github.installation.unbind"), "{text}");
}

// ----------------------------------------------------------------------------- OIDC (ADR-0113)

/// An RSA key that signs ID tokens like GitHub Actions does (RS256): ring's key pair and the
/// JWK's modulus.
fn oidc_key() -> (ring::signature::RsaKeyPair, String) {
    let (pem, _) = rsa_key();
    let dir = std::env::temp_dir().join(format!("opngw-oidc-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key.pem");
    std::fs::write(&key, pem).unwrap();
    let der = std::process::Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(der.status.success());
    let modulus = std::process::Command::new("openssl")
        .args(["rsa", "-noout", "-modulus", "-in"])
        .arg(&key)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let hex = String::from_utf8(modulus.stdout).unwrap();
    let hex = hex.trim().trim_start_matches("Modulus=");
    let n: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let b64 = |bytes: &[u8]| {
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    };
    (
        ring::signature::RsaKeyPair::from_pkcs8(&der.stdout).unwrap(),
        b64(&n),
    )
}

fn sign(key: &ring::signature::RsaKeyPair, claims: &Value) -> String {
    let b64 = |bytes: &[u8]| {
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    };
    let input = format!(
        "{}.{}",
        b64(json!({ "alg": "RS256", "typ": "JWT", "kid": "gh1" })
            .to_string()
            .as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{input}.{}", b64(&signature))
}

/// A fake `token.actions.githubusercontent.com`: discovery and JWKS.
async fn fake_issuer(n: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let issuer = base.clone();
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let issuer = issuer.clone();
                async move {
                    axum::Json(json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/jwks") }))
                }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                let n = n.clone();
                async move {
                    axum::Json(json!({ "keys": [
                        { "kty": "RSA", "kid": "gh1", "alg": "RS256", "use": "sig", "n": n, "e": "AQAB" }
                    ] }))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

async fn with_bearer(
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
async fn github_actions_exchange_their_id_token_for_a_deploy_token_of_one_application() {
    let (key, n) = oidc_key();
    let issuer = fake_issuer(n).await;
    let h = harness(&issuer).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    preset: fastapi\n    routes:\n      - host: shop.example.com\n        prefix: /api\n        access: { public: true }\nenvironments:\n  production: {}\n  staging:\n    branch: develop\n  preview:\n    pull_requests: true\n";
    let (status, app) = call(
        &h.tenant_app,
        "POST",
        &base,
        Some(&h.owner),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = app["id"].as_str().unwrap().to_owned();
    let (_, other) = call(
        &h.tenant_app,
        "POST",
        &base,
        Some(&h.owner),
        Some(json!({ "manifest": manifest.replace("name: shop", "name: other") })),
    )
    .await;
    let trust = format!("{base}/{app_id}/github-trust");

    // Rules: validated, listed with the audience and endpoint a workflow needs.
    for bad in ["repo:acme/*:pull_request", "acme/shop", "repo:acme/shop:*"] {
        let (status, _) = call(
            &h.tenant_app,
            "POST",
            &trust,
            Some(&h.owner),
            Some(json!({ "subject": bad })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (status, push_rule) = call(
        &h.tenant_app,
        "POST",
        &trust,
        Some(&h.owner),
        Some(json!({ "subject": "repo:Acme/Shop:ref:refs/heads/main", "environments": ["production"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{push_rule}");
    assert_eq!(push_rule["subject"], "repo:acme/shop:ref:refs/heads/main");
    assert_eq!(push_rule["kind"], "push");
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &trust,
        Some(&h.owner),
        Some(json!({ "subject": "repo:acme/shop:pull_request", "environments": ["production"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, pr_rule) = call(
        &h.tenant_app,
        "POST",
        &trust,
        Some(&h.owner),
        Some(json!({ "subject": "repo:acme/shop:pull_request" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pr_rule}");
    let (status, list) = call(&h.tenant_app, "GET", &trust, Some(&h.owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["audience"], ORIGIN);
    assert_eq!(list["issuer"], issuer.as_str());
    assert_eq!(
        list["token_endpoint"],
        format!("{ORIGIN}/api/v1/github/oidc/token")
    );
    assert_eq!(list["rules"].as_array().unwrap().len(), 2);

    let now = clock::now().unix_timestamp();
    let claims = |sub: &str, git_ref: &str, event: &str| {
        json!({
            "iss": issuer, "aud": ORIGIN, "sub": sub, "jti": Uuid::now_v7().to_string(),
            "iat": now - 5, "nbf": now - 5, "exp": now + 300,
            "repository": "acme/shop", "repository_id": "101", "repository_owner_id": "202",
            "ref": git_ref, "event_name": event, "run_id": "9", "run_attempt": "1",
            "sha": "abc123", "actor": "octocat",
            "workflow_ref": "acme/shop/.github/workflows/deploy.yml@refs/heads/main",
        })
    };
    let exchange = |id_token: String, application: &str| json!({ "id_token": id_token, "application_id": application });
    let endpoint = "/api/v1/github/oidc/token";

    // A push on main gets a deploy token; the same ID token never twice.
    let push = sign(
        &key,
        &claims(
            "repo:acme/shop:ref:refs/heads/main",
            "refs/heads/main",
            "push",
        ),
    );
    let (status, token) = call(
        &h.tenant_app,
        "POST",
        endpoint,
        None,
        Some(exchange(push.clone(), &app_id)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    assert_eq!(token["scope"], "deploy");
    assert_eq!(token["expires_in"], 3600);
    assert_eq!(token["environments"], json!(["production"]));
    assert_eq!(token["tenant_id"], json!(h.tenant));
    let deploy = token["access_token"].as_str().unwrap().to_owned();
    assert!(deploy.starts_with("opngw_gh_"));
    let (status, replay) = call(
        &h.tenant_app,
        "POST",
        endpoint,
        None,
        Some(exchange(push, &app_id)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay["error"], "token_replayed");

    // Strict checks: audience, issuer, signature, event, untrusted refs and applications.
    let mut wrong = claims(
        "repo:acme/shop:ref:refs/heads/main",
        "refs/heads/main",
        "push",
    );
    wrong["aud"] = "https://elsewhere.example".into();
    let mut stale = claims(
        "repo:acme/shop:ref:refs/heads/main",
        "refs/heads/main",
        "push",
    );
    stale["iat"] = (now - 3600).into();
    let mut target = claims(
        "repo:acme/shop:pull_request",
        "refs/heads/main",
        "pull_request_target",
    );
    target["event_name"] = "pull_request_target".into();
    let mut forged = sign(
        &key,
        &claims(
            "repo:acme/shop:ref:refs/heads/main",
            "refs/heads/main",
            "push",
        ),
    );
    forged.push('A');
    for id_token in [
        sign(&key, &wrong),
        sign(&key, &stale),
        sign(&key, &target),
        forged,
    ] {
        let (status, body) = call(
            &h.tenant_app,
            "POST",
            endpoint,
            None,
            Some(exchange(id_token, &app_id)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_token");
    }
    for (sub, git_ref, application) in [
        (
            "repo:acme/shop:ref:refs/heads/main2",
            "refs/heads/main2",
            app_id.as_str(),
        ),
        (
            "repo:acme/shop:ref:refs/heads/main",
            "refs/heads/main",
            other["id"].as_str().unwrap(),
        ),
    ] {
        let (status, body) = call(
            &h.tenant_app,
            "POST",
            endpoint,
            None,
            Some(exchange(
                sign(&key, &claims(sub, git_ref, "push")),
                application,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "untrusted");
    }
    // The rule is pinned to the repository id of its first exchange.
    let mut recreated = claims(
        "repo:acme/shop:ref:refs/heads/main",
        "refs/heads/main",
        "push",
    );
    recreated["repository_id"] = "999".into();
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        endpoint,
        None,
        Some(exchange(sign(&key, &recreated), &app_id)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // The deploy token reaches its application only, and only its environments.
    let app_path = format!("{base}/{app_id}");
    let (status, _) = with_bearer(&h.tenant_app, "GET", &app_path, &deploy, None).await;
    assert_eq!(status, StatusCode::OK);
    let other_path = format!("{base}/{}", other["id"].as_str().unwrap());
    for (method, path) in [
        ("GET", other_path.clone()),
        ("GET", base.clone()),
        ("PUT", format!("{app_path}/secrets/production/x")),
        ("PUT", format!("{app_path}/previews/7")),
        ("POST", trust.clone()),
    ] {
        let (status, body) =
            with_bearer(&h.tenant_app, method, &path, &deploy, Some(json!({}))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
        assert_eq!(body["error"], "github_scope");
    }
    let (status, body) = with_bearer(
        &h.tenant_app,
        "POST",
        &format!("{app_path}/deployments"),
        &deploy,
        Some(json!({ "environment": "staging" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "github_scope");
    let (_, body) = with_bearer(
        &h.tenant_app,
        "POST",
        &format!("{app_path}/deployments"),
        &deploy,
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_ne!(body["error"], "github_scope", "{body}");

    // A pull request token: only its own preview.
    let (status, token) = call(
        &h.tenant_app,
        "POST",
        endpoint,
        None,
        Some(exchange(
            sign(
                &key,
                &claims(
                    "repo:acme/shop:pull_request",
                    "refs/pull/7/merge",
                    "pull_request",
                ),
            ),
            &app_id,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    assert_eq!(token["scope"], "preview");
    assert_eq!(token["pull_request"], 7);
    let preview = token["access_token"].as_str().unwrap().to_owned();
    for (method, path) in [
        ("PUT", format!("{app_path}/previews/8")),
        ("POST", format!("{app_path}/deployments")),
        ("PUT", app_path.clone()),
    ] {
        let (status, body) = with_bearer(
            &h.tenant_app,
            method,
            &path,
            &preview,
            Some(json!({ "branch": "feature", "environment": "production" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
        assert_eq!(body["error"], "github_scope");
    }
    let (_, body) = with_bearer(
        &h.tenant_app,
        "PUT",
        &format!("{app_path}/previews/7"),
        &preview,
        Some(json!({ "branch": "feature" })),
    )
    .await;
    assert_ne!(body["error"], "github_scope", "{body}");
    let (status, _) = with_bearer(
        &h.tenant_app,
        "GET",
        &format!("{app_path}/environments"),
        &preview,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The exchange is audited; deleting the rule ends its tokens at once.
    let (_, audit) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.owner),
        None,
    )
    .await;
    assert!(
        audit
            .to_string()
            .contains("application.github_token.exchange"),
        "{audit}"
    );
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("{trust}/{}", push_rule["id"].as_str().unwrap()),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = with_bearer(&h.tenant_app, "GET", &app_path, &deploy, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn workers_projects_are_imported_and_translated_without_opngw_yaml() {
    let (pem, public_key) = rsa_key();
    let github = fake_github(pem, public_key, Arc::new(Mutex::new(MANIFEST.into()))).await;
    let h = harness(&github).await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    // R2 and D1 need a storage and a database node (ADR-0166 §4).
    for role in ["storage", "database"] {
        let (status, node) = call(
            &h.app,
            "POST",
            "/api/v1/nodes",
            Some(&h.admin),
            Some(json!({ "name": format!("{role}-1"), "role": role })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{node}");
    }

    // The dry run, with the files themselves and from the repository.
    let (status, t) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/translate"),
        Some(&h.owner),
        Some(
            json!({ "files": { "wrangler.jsonc": WRANGLER, "notes.txt": "ignored" },
                     "host": "edge.example.com" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["ok"], true, "{t}");
    assert_eq!(t["source"], "wrangler.jsonc");
    assert!(
        t["manifest"].as_str().unwrap().contains("binding: DB"),
        "{t}"
    );
    assert!(
        t["dockerfiles"]["worker"]
            .as_str()
            .unwrap()
            .starts_with("FROM node:22")
    );
    // The field-by-field preview (ADR-0122 addendum 2026-12-07).
    let mapped = |t: &Value, path: &str| {
        t["mapping"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["wrangler"] == path)
            .cloned()
            .unwrap_or_else(|| panic!("no mapping for {path}: {t}"))
    };
    assert_eq!(
        mapped(&t, "d1_databases[0]")["opngw"],
        "resources.edge-db",
        "{t}"
    );
    assert_eq!(
        mapped(&t, "main")["opngw"],
        "components.worker.build.args.WRANGLER_MAIN"
    );
    let (status, t) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/translate"),
        Some(&h.owner),
        Some(json!({ "repository": "https://github.com/acme/edge", "token": "ghs_org" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["ok"], true, "{t}");
    assert_eq!(t["diagnostics"][0]["code"], "no_route", "{t}");
    let (status, t) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/translate"),
        Some(&h.owner),
        Some(json!({ "files": { "wrangler.json": "{\"name\": \"x\", \"main\": \"a.js\", \"compatibility_date\": \"2026-01-01\", \"ai\": {\"binding\": \"AI\"}}" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["ok"], false);
    assert!(t["manifest"].is_null());
    assert_eq!(t["diagnostics"][0]["path"], "ai");
    let ai = mapped(&t, "ai");
    assert!(ai["opngw"].is_null(), "{t}");
    assert_eq!(ai["code"], "unsupported_binding");
    assert_eq!(
        t["diagnostics"][0]["docs"],
        "https://developers.opngw.com/reference/wrangler#unsupported_binding"
    );
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/translate"),
        Some(&h.owner),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The tenant's zone of the route's host: importing never changes DNS.
    let (status, zone) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/dns/zones"),
        Some(&h.owner),
        Some(json!({ "name": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{zone}");
    let zone_path = format!("{tenant}/dns/zones/{}", zone["id"].as_str().unwrap());
    let (_, before) = call(&h.tenant_app, "GET", &zone_path, Some(&h.owner), None).await;

    // Imported as it is: the Wrangler file is translated, the host kept as its route.
    let (status, app) = call(
        &h.tenant_app,
        "POST",
        &format!("{tenant}/applications/import"),
        Some(&h.owner),
        Some(
            json!({ "repository": "https://github.com/acme/edge", "branch": "main",
                     "token": "ghs_org", "host": "edge.example.com" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    assert_eq!(app["name"], "edge");
    let (status, app) = call(
        &h.tenant_app,
        "GET",
        &format!("{tenant}/applications/{}", app["id"].as_str().unwrap()),
        Some(&h.owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    let manifest = app["manifest"].as_str().unwrap_or_default();
    assert!(
        manifest.starts_with("# Generated from wrangler.jsonc"),
        "{app}"
    );
    assert!(manifest.contains("preset: wrangler"), "{app}");
    assert!(manifest.contains("host: edge.example.com"), "{app}");
    let (status, after) = call(&h.tenant_app, "GET", &zone_path, Some(&h.owner), None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(before, after, "the import changed DNS");
}
