//! Email sending (M22, ADR-0108) over HTTP: a sending domain with its DNS plan and verification,
//! sending keys bound to From addresses, the send API with idempotency keys, rate and queue
//! limits, and delivery through a relay with DKIM signatures, retries and failures. The relay is
//! a recorder; `mailpit_receives_signed_mail` uses a running Mailpit (127.0.0.1:1025) if there is
//! one.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

#[path = "support/fake_mx.rs"]
mod fake_mx;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{OrgRole, Organization, Surface, Tenant, TenantRole, User};
use opngw_control::domains::StaticDns;
use opngw_control::email::{Email, EmailConfig};
use opngw_control::mail::{RawRecorder, RawTransport, SendError};
use opngw_control::store::{Bootstrap, Invitation, Session, SqliteStore, Store, StoredPasskey};
use opngw_control::sync::{Signer, SyncHub};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

const ORIGIN: &str = "http://localhost:3000";

struct Harness {
    /// Tenant surface (the public API).
    app: Router,
    /// Platform surface.
    platform: Router,
    store: Arc<SqliteStore>,
    tenant: Uuid,
    org: Uuid,
    /// Owner of the organization (tenant session).
    owner: String,
    dns: Arc<StaticDns>,
    email: Option<Arc<Email>>,
    /// The state of the tenant surface (the bindings API runs on it).
    state: Arc<AppState>,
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

fn config(rate: u32, queue: u32) -> EmailConfig {
    let mut config: EmailConfig = toml::from_str(
        r#"
        spf = "include:spf.relay.example"
        bounce_mx = "bounce.relay.example"
        [relay]
        host = "127.0.0.1"
        port = 1025
        security = "none"
        "#,
    )
    .unwrap();
    config.rate_per_minute = rate;
    config.queue_limit = queue;
    config.check().unwrap();
    config
}

async fn harness(email: Option<(EmailConfig, Arc<dyn RawTransport>)>) -> Harness {
    harness_with(email, None).await
}

async fn harness_with(
    email: Option<(EmailConfig, Arc<dyn RawTransport>)>,
    records: Option<Arc<dyn opngw_control::email::autodns::RecordApi>>,
) -> Harness {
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
    let owner = session(&store, admin.id, Surface::Tenant).await;
    let origin = Url::parse(ORIGIN).unwrap();
    let hub = Arc::new(SyncHub::new(None));
    let signer = Arc::new(Signer::ephemeral());
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap());
    let dns = Arc::new(StaticDns::default());
    let email = email.map(|(config, transport)| {
        let routing = config.routing.clone();
        let email = Email::new(config, store.clone(), vault.clone(), dns.clone(), transport)
            .with_origin("https://api.example.test");
        // Inbound mail (bounces at the return path) when the settings have [routing].
        let email = match routing {
            Some(routing) => email.with_routing(opngw_control::email::routing::Routing::new(
                routing,
                store.clone(),
                dns.clone(),
            )),
            None => email,
        };
        Arc::new(match records.clone() {
            Some(api) => email.with_record_api(api),
            None => email,
        })
    });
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
            hosting_config: None,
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
            mail: None,
            email: email.clone(),
            scim: store.clone(),
            oidc: opngw_control::sso::oidc::Client::default(),
            dns: dns.clone(),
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
    let tenant_state = state(Surface::Tenant);
    Harness {
        app: api::router(tenant_state.clone()),
        state: tenant_state,
        platform: api::router(state(Surface::Platform)),
        store,
        tenant: tenant_id,
        org: org_id,
        owner,
        dns,
        email,
    }
}

/// How a request authenticates.
enum Auth<'a> {
    Session(&'a str),
    Bearer(&'a str),
}

async fn call_with(
    app: &Router,
    method: &str,
    path: &str,
    auth: &Auth<'_>,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder().method(method).uri(path);
    match auth {
        Auth::Session(s) => {
            request = request.header(header::COOKIE, format!("{SESSION_COOKIE}={s}"));
            if method != "GET" {
                request = request.header(header::ORIGIN, ORIGIN);
            }
        }
        Auth::Bearer(b) => request = request.header(header::AUTHORIZATION, format!("Bearer {b}")),
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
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
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn call(
    h: &Harness,
    method: &str,
    path: &str,
    auth: &Auth<'_>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, body) = call_with(&h.app, method, path, auth, &[], body).await;
    (status, body)
}

/// Adds `example.com`, publishes its required records in the fake DNS and verifies it.
async fn verified_domain(h: &Harness) -> Value {
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let (status, domain) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "Example.COM." })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    for record in domain["records"].as_array().unwrap() {
        if record["type"] == "TXT" && record["purpose"] != "dmarc" {
            h.dns.set(
                record["name"].as_str().unwrap(),
                &[record["value"].as_str().unwrap()],
            );
        }
    }
    let (status, domain) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{domain}");
    assert_eq!(domain["status"], "verified", "{domain}");
    domain
}

fn message(from: &str) -> Value {
    json!({
        "from": from,
        "to": ["Mara <mara@customer.example>"],
        "bcc": ["archive@customer.example"],
        "subject": "Secret subject",
        "text": "Secret body",
        "html": "<p>Secret body</p>",
        "headers": { "X-Order": "42" },
    })
}

#[tokio::test]
async fn domains_are_verified_before_they_send() {
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(60, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);

    let (status, domain) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert_eq!(domain["status"], "pending");
    assert_eq!(domain["dns_mode"], "manual");
    assert_eq!(domain["return_path"], "opngw-bounce.example.com");
    let selector = domain["selector"].as_str().unwrap();
    assert!(
        selector.starts_with("opngw") && selector.len() == 13,
        "{selector}"
    );
    let records = domain["records"].as_array().unwrap();
    let plan: Vec<(&str, &str, bool)> = records
        .iter()
        .map(|r| {
            (
                r["purpose"].as_str().unwrap(),
                r["name"].as_str().unwrap(),
                r["required"].as_bool().unwrap(),
            )
        })
        .collect();
    let dkim_name = format!("{selector}._domainkey.example.com");
    assert_eq!(
        plan,
        [
            ("dkim", dkim_name.as_str(), true),
            ("return_path_spf", "opngw-bounce.example.com", true),
            ("return_path_mx", "opngw-bounce.example.com", false),
            ("dmarc", "_dmarc.example.com", false),
        ]
    );
    assert!(
        records[0]["value"]
            .as_str()
            .unwrap()
            .starts_with("v=DKIM1; k=rsa; p=MIIBIjAN")
    );
    assert_eq!(records[1]["value"], "v=spf1 include:spf.relay.example -all");
    // The private key never leaves the control plane.
    assert!(!domain.to_string().contains("PRIVATE"));

    // The same domain twice is a conflict; a bad name is rejected.
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "EXAMPLE.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "localhost" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Not verified yet: no sending.
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "domain_not_verified");

    // Only DKIM published: still pending, the check says what is missing.
    h.dns
        .set(&dkim_name, &[records[0]["value"].as_str().unwrap()]);
    let (status, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(checked["status"], "pending");
    let statuses: Vec<&str> = checked["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    assert_eq!(statuses, ["ok", "missing", "skipped", "missing"]);

    // An SPF record of someone else at the return path is a conflict, never replaced.
    h.dns.set(
        "opngw-bounce.example.com",
        &["v=spf1 include:other.example ~all"],
    );
    let (_, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(checked["records"][1]["status"], "conflict");
    assert_eq!(checked["status"], "pending");

    h.dns.set(
        "opngw-bounce.example.com",
        &[records[1]["value"].as_str().unwrap()],
    );
    h.dns.set("_dmarc.example.com", &["v=DMARC1; p=quarantine"]);
    let (_, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(checked["status"], "verified", "{checked}");
    // The domain's own DMARC record now applies: kept, and no longer proposed.
    assert_eq!(checked["records"].as_array().unwrap().len(), 3, "{checked}");
    assert_eq!(checked["dmarc"]["policy"], "quarantine");
    assert_eq!(checked["dmarc"]["passes"], true);
    assert!(checked["verified_at"].is_string());

    // The check is kept with the domain.
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        None,
    )
    .await;
    assert_eq!(list["total"], 1);
    assert_eq!(list["domains"][0]["records"][0]["status"], "ok");

    // A record that disappears disables sending again at the next check.
    h.dns.set(&dkim_name, &[]);
    let (_, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(checked["status"], "pending");
    assert!(checked["verified_at"].is_null());

    // A viewer reads but does not change domains.
    let (_, viewer) = person(&h, "viewer@example.com", TenantRole::Viewer).await;
    let viewer = Auth::Session(&viewer);
    let (status, _) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &viewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/example.com/verify"),
        &viewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = call(
        &h,
        "DELETE",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sending_keys_send_signed_mail_from_permitted_addresses() {
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(60, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let domain = verified_domain(&h).await;
    let dkim_value = domain["records"][0]["value"].as_str().unwrap();
    let public = dkim_value.split("p=").nth(1).unwrap().to_owned();

    // Keys only for the tenant's domains.
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/keys"),
        &owner,
        Some(json!({ "name": "shop", "allowed_from": ["noreply@other.example"] })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "unknown_domain");
    let (status, created) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/keys"),
        &owner,
        Some(json!({ "name": "shop", "allowed_from": ["NoReply@example.com"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_mail_"));
    assert_eq!(created["allowed_from"], json!(["noreply@example.com"]));
    let key = Auth::Bearer(&secret);

    // The key reaches the message endpoints of its tenant and nothing else.
    let (status, _) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &key,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let other = Uuid::now_v7();
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{other}/email/messages"),
        &key,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Not on the platform surface.
    let (status, _, _) = call_with(
        &h.platform,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &key,
        &[],
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &Auth::Bearer("opngw_mail_wrong"),
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Only the permitted address.
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &key,
        Some(message("sales@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "from_not_allowed");

    let (status, sent) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &key,
        Some(message("Shop <noreply@example.com>")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    assert_eq!(sent["status"], "queued");
    assert_eq!(
        sent["recipients"],
        json!(["mara@customer.example", "archive@customer.example"])
    );
    assert_eq!(sent["key_id"], created["id"]);
    let id = sent["id"].as_str().unwrap().to_owned();

    // The worker signs and hands it to the relay.
    let email = h.email.clone().unwrap();
    assert_eq!(email.deliver_due().await, 1);
    let delivered = recorder.take();
    assert_eq!(delivered.len(), 1);
    let raw = &delivered[0];
    let simple = Uuid::parse_str(&id).unwrap().simple().to_string();
    assert_eq!(
        raw.from,
        format!("bounce-{simple}@opngw-bounce.example.com")
    );
    assert_eq!(
        raw.to,
        ["mara@customer.example", "archive@customer.example"]
    );
    let text = String::from_utf8(raw.data.clone()).unwrap();
    assert!(
        text.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;")
    );
    assert!(text.contains(&format!("s={};", domain["selector"].as_str().unwrap())));
    assert!(!text.contains("archive@"), "Bcc stays out of the headers");
    assert!(text.contains("X-Order: 42"));
    opngw_control::email::dkim::verify(&raw.data, &public).unwrap();

    let (status, status_view) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages/{id}"),
        &key,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_view["status"], "sent", "{status_view}");
    assert_eq!(status_view["attempts"], 1);
    assert!(status_view["sent_at"].is_string());
    assert!(status_view["next_attempt_at"].is_null());

    // Members send too (the console's test send); a key lists only its own messages.
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        Some(message("billing@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, mine) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &key,
        None,
    )
    .await;
    assert_eq!(mine["total"], 1);
    let (_, all) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        None,
    )
    .await;
    assert_eq!(all["total"], 2);
    assert_eq!(all["messages"][0]["from"], "billing@example.com");

    // Sends are audited without content.
    let (status, audit) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/audit"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = audit.to_string();
    assert!(text.contains("email.send"), "{text}");
    assert!(text.contains("email.key.create"));
    assert!(
        !text.contains("Secret"),
        "no subject or body in the audit log"
    );
    assert!(!text.contains(&secret));

    // A revoked key no longer works.
    let key_id = created["id"].as_str().unwrap();
    let (status, _) = call(
        &h,
        "DELETE",
        &format!("/api/v1/tenants/{t}/email/keys/{key_id}"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &key,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let _ = h.org;
}

#[tokio::test]
async fn idempotency_keys_rate_and_queue_limits() {
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(4, 3), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    verified_domain(&h).await;
    let path = format!("/api/v1/tenants/{t}/email/messages");
    let send = |key: &'static str, body: Value| {
        let h = &h;
        let path = path.clone();
        async move {
            let headers: Vec<(&str, &str)> = if key.is_empty() {
                Vec::new()
            } else {
                vec![("idempotency-key", key)]
            };
            call_with(
                &h.app,
                "POST",
                &path,
                &Auth::Session(&h.owner),
                &headers,
                Some(body),
            )
            .await
        }
    };

    let (status, _, first) = send("order-1", message("noreply@example.com")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // The same request again: the first message, nothing new queued or counted.
    let (status, headers, again) = send("order-1", message("noreply@example.com")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["idempotent-replayed"], "true");
    assert_eq!(again["id"], first["id"]);
    // A different request with the same key.
    let (status, _, body) = send("order-1", message("other@example.com")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "idempotency_conflict");

    // The queue holds 3 waiting messages per tenant.
    send("", message("noreply@example.com")).await;
    send("", message("noreply@example.com")).await;
    let (status, headers, body) = send("", message("noreply@example.com")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "queue_full");
    assert!(headers.contains_key(header::RETRY_AFTER));

    // Delivered messages free the queue; then the rate (4 per minute) is the limit.
    assert_eq!(h.email.as_ref().unwrap().deliver_due().await, 3);
    assert_eq!(recorder.take().len(), 3);
    let (status, _, _) = send("", message("noreply@example.com")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, headers, body) = send("", message("noreply@example.com")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "rate_limited");
    let wait: u64 = headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=15).contains(&wait), "{wait}");

    // Validation.
    let mut bad = message("noreply@example.com");
    bad["headers"] = json!({ "Received": "x" });
    let (status, _) = call(&h, "POST", &path, &owner, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut bad = message("noreply@example.com");
    bad["to"] = json!([]);
    bad["bcc"] = json!([]);
    let (status, _) = call(&h, "POST", &path, &owner, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Fails as told, then records.
#[derive(Debug, Default)]
struct Flaky(RawRecorder);

#[async_trait::async_trait]
impl RawTransport for Flaky {
    async fn send_raw(&self, from: &str, to: &[String], message: &[u8]) -> Result<(), SendError> {
        self.0.send_raw(from, to, message).await
    }
}

#[tokio::test]
async fn temporary_failures_are_retried_and_rejections_fail() {
    let relay = Arc::new(Flaky::default());
    let h = harness(Some((config(60, 100), relay.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    verified_domain(&h).await;
    let email = h.email.clone().unwrap();
    let path = format!("/api/v1/tenants/{t}/email/messages");

    relay.0.fail(vec![SendError {
        message: "451 try again later".into(),
        permanent: false,
    }]);
    let (_, sent) = call(&h, "POST", &path, &owner, Some(message("a@example.com"))).await;
    let id = sent["id"].as_str().unwrap().to_owned();
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "deferred", "{view}");
    assert_eq!(view["attempts"], 1);
    assert_eq!(view["last_error"], "451 try again later");
    let next = clock::parse(view["next_attempt_at"].as_str().unwrap()).unwrap();
    let pause = next - clock::now();
    assert!(
        pause > time::Duration::seconds(50) && pause <= time::Duration::seconds(60),
        "{pause}"
    );
    // Not due yet: nothing happens.
    assert_eq!(email.deliver_due().await, 0);

    relay.0.fail(vec![SendError {
        message: "550 mailbox unavailable".into(),
        permanent: true,
    }]);
    let (_, sent) = call(&h, "POST", &path, &owner, Some(message("b@example.com"))).await;
    let rejected = sent["id"].as_str().unwrap().to_owned();
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{rejected}"), &owner, None).await;
    assert_eq!(view["status"], "failed");
    assert_eq!(view["last_error"], "550 mailbox unavailable");

    // A domain removed while a message waits: the message fails instead of going out unsigned.
    let (_, sent) = call(&h, "POST", &path, &owner, Some(message("c@example.com"))).await;
    let orphan = sent["id"].as_str().unwrap().to_owned();
    call(
        &h,
        "DELETE",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{orphan}"), &owner, None).await;
    assert_eq!(view["status"], "failed");
    assert!(relay.0.take().is_empty());
}

#[tokio::test]
async fn without_email_configured_the_api_is_unavailable() {
    let h = harness(None).await;
    let t = h.tenant;
    let (status, body) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &Auth::Session(&h.owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

/// Sends through a real relay when Mailpit runs on 127.0.0.1:1025 (UI and API on :8025).
#[tokio::test]
async fn mailpit_receives_signed_mail() {
    if tokio::net::TcpStream::connect("127.0.0.1:1025")
        .await
        .is_err()
    {
        eprintln!("skipped: no Mailpit on 127.0.0.1:1025");
        return;
    }
    let settings = config(60, 100);
    let relay = Arc::new(
        opngw_control::mail::Relay::new(settings.relay.as_ref().unwrap(), "localhost").unwrap(),
    );
    let h = harness(Some((settings, relay))).await;
    let t = h.tenant;
    verified_domain(&h).await;
    let marker = Uuid::now_v7().simple().to_string();
    let mut body = message("noreply@example.com");
    body["subject"] = json!(format!("opngw test {marker}"));
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &Auth::Session(&h.owner),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(h.email.as_ref().unwrap().deliver_due().await, 1);
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &Auth::Session(&h.owner),
        None,
    )
    .await;
    assert_eq!(list["messages"][0]["status"], "sent", "{list}");
    eprintln!("sent to Mailpit: subject \"opngw test {marker}\" (http://127.0.0.1:8025)");
}

/// A person in the organization (as member) with a role in the harness's tenant.
async fn person(h: &Harness, email: &str, role: TenantRole) -> (Uuid, String) {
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
                organization_id: h.org,
                org_role: OrgRole::Member,
                tenant_id: Some(h.tenant),
                tenant_role: Some(role),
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

/// The DNS of a zone that receives and sends its mail through Microsoft 365, has a Google site
/// verification, and lets Cloudflare send for it on its own `cf-bounce` subdomain (an anonymised
/// copy of a real zone).
fn microsoft_365_zone(dns: &StaticDns) {
    dns.set(
        "mx:contoso.example",
        &["0 contoso-example.mail.protection.outlook.com"],
    );
    dns.set(
        "contoso.example",
        &[
            "v=spf1 include:spf.protection.outlook.com -all",
            "MS=ms12345678",
            "google-site-verification=Zk3xample",
        ],
    );
    dns.set("_dmarc.contoso.example", &["v=DMARC1; p=reject;"]);
    for (name, target) in [
        ("autodiscover", "autodiscover.outlook.com"),
        (
            "enterpriseenrollment",
            "enterpriseenrollment-s.manage.microsoft.com",
        ),
        (
            "enterpriseregistration",
            "enterpriseregistration.windows.net",
        ),
        (
            "selector1._domainkey",
            "selector1-contoso-example._domainkey.contoso.onmicrosoft.com",
        ),
        (
            "selector2._domainkey",
            "selector2-contoso-example._domainkey.contoso.onmicrosoft.com",
        ),
    ] {
        dns.set(&format!("cname:{name}.contoso.example"), &[target]);
    }
    // A resolver follows the CNAME for TXT; the survey reports the CNAME only.
    dns.set(
        "selector1._domainkey.contoso.example",
        &["v=DKIM1; k=rsa; p=MSKEY1"],
    );
    dns.set(
        "mx:cf-bounce.contoso.example",
        &[
            "10 route1.mx.cloudflare.net",
            "20 route2.mx.cloudflare.net",
            "30 route3.mx.cloudflare.net",
        ],
    );
    dns.set(
        "cf-bounce.contoso.example",
        &["v=spf1 include:_spf.mx.cloudflare.net ~all"],
    );
    dns.set(
        "cf-bounce._domainkey.contoso.example",
        &["v=DKIM1; k=rsa; p=CFKEY"],
    );
}

/// Publishes the TXT records opngw planned (as a tenant would) and nothing else.
fn publish(dns: &StaticDns, domain: &Value) {
    for record in domain["records"].as_array().unwrap() {
        if record["type"] == "TXT" {
            dns.set(
                record["name"].as_str().unwrap(),
                &[record["value"].as_str().unwrap()],
            );
        }
    }
}

fn existing(domain: &Value) -> Vec<(String, String, String, String)> {
    domain["existing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["type"].as_str().unwrap().to_owned(),
                r["name"].as_str().unwrap().to_owned(),
                r["role"].as_str().unwrap().to_owned(),
                r["provider"].as_str().unwrap_or("-").to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn sending_alongside_microsoft_365_touches_nothing_of_it() {
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(60, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    microsoft_365_zone(&h.dns);
    let foreign_names = [
        "contoso.example",
        "_dmarc.contoso.example",
        "autodiscover.contoso.example",
        "enterpriseenrollment.contoso.example",
        "enterpriseregistration.contoso.example",
        "selector1._domainkey.contoso.example",
        "selector2._domainkey.contoso.example",
        "cf-bounce.contoso.example",
        "cf-bounce._domainkey.contoso.example",
    ];

    // The zone itself, no subdomain: the default.
    let (status, domain) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "zone": "Contoso.example", "subdomain": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert_eq!(
        (&domain["domain"], &domain["zone"], &domain["subdomain"]),
        (
            &json!("contoso.example"),
            &json!("contoso.example"),
            &json!("")
        )
    );
    // Only names opngw owns: its DKIM selector and its return path. No DMARC: one exists.
    let selector = domain["selector"].as_str().unwrap();
    let planned: Vec<(&str, &str)> = domain["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["purpose"].as_str().unwrap(), r["name"].as_str().unwrap()))
        .collect();
    let dkim = format!("{selector}._domainkey.contoso.example");
    assert_eq!(
        planned,
        [
            ("dkim", dkim.as_str()),
            ("return_path_spf", "opngw-bounce.contoso.example"),
            ("return_path_mx", "opngw-bounce.contoso.example"),
        ]
    );
    assert!(
        planned
            .iter()
            .all(|(_, name)| !foreign_names.contains(name))
    );
    // What is there is recognised and kept.
    let found = existing(&domain);
    let has = |kind: &str, name: &str, role: &str, provider: &str| {
        assert!(
            found.contains(&(kind.into(), name.into(), role.into(), provider.into())),
            "{kind} {name} {role} {provider} in {found:#?}"
        );
    };
    has("MX", "contoso.example", "inbound_mx", "microsoft_365");
    has("TXT", "contoso.example", "spf", "microsoft_365");
    has("TXT", "contoso.example", "verification", "microsoft_365");
    has("TXT", "contoso.example", "verification", "google_workspace");
    has("TXT", "_dmarc.contoso.example", "dmarc", "-");
    has(
        "CNAME",
        "autodiscover.contoso.example",
        "autodiscover",
        "microsoft_365",
    );
    has(
        "CNAME",
        "enterpriseenrollment.contoso.example",
        "device_management",
        "microsoft_365",
    );
    has(
        "CNAME",
        "enterpriseregistration.contoso.example",
        "device_management",
        "microsoft_365",
    );
    has(
        "CNAME",
        "selector1._domainkey.contoso.example",
        "dkim",
        "microsoft_365",
    );
    has(
        "CNAME",
        "selector2._domainkey.contoso.example",
        "dkim",
        "microsoft_365",
    );
    has(
        "MX",
        "cf-bounce.contoso.example",
        "sending_subdomain",
        "cloudflare",
    );
    has(
        "TXT",
        "cf-bounce.contoso.example",
        "sending_subdomain",
        "cloudflare",
    );
    has(
        "TXT",
        "cf-bounce._domainkey.contoso.example",
        "dkim",
        "cloudflare",
    );
    assert_eq!(found.len(), 15, "{found:#?}");
    // DMARC p=reject: mail from opngw passes it through DKIM (relaxed alignment).
    let dmarc = &domain["dmarc"];
    assert_eq!(dmarc["policy"], "reject");
    assert_eq!(dmarc["inherited"], false);
    assert_eq!(
        (&dmarc["adkim"], &dmarc["aspf"]),
        (&json!("r"), &json!("r"))
    );
    assert_eq!(dmarc["dkim_aligned"], true);
    assert_eq!(dmarc["passes"], true);
    assert!(dmarc["detail"].as_str().unwrap().contains("through DKIM"));

    // Publish only opngw's records; verification passes and nothing foreign is flagged.
    publish(&h.dns, &domain);
    let (status, verified) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/contoso.example/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    for record in verified["records"].as_array().unwrap() {
        assert!(
            record["status"] == "ok" || record["status"] == "skipped",
            "{record}"
        );
    }
    assert_eq!(
        existing(&verified),
        found,
        "the survey still sees the same records"
    );

    // Mail goes out signed for the domain, with the envelope sender on opngw's return path.
    let (status, key) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/keys"),
        &owner,
        Some(json!({ "name": "app", "allowed_from": ["contoso.example"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let (status, sent) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &Auth::Bearer(key["secret"].as_str().unwrap()),
        Some(message("noreply@contoso.example")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    assert_eq!(h.email.as_ref().unwrap().deliver_due().await, 1);
    let mail = recorder.take().remove(0);
    assert!(
        mail.from.ends_with("@opngw-bounce.contoso.example"),
        "{}",
        mail.from
    );
    let raw = String::from_utf8(mail.data).unwrap();
    assert!(raw.contains("d=contoso.example;"), "{raw}");
    assert!(raw.contains(&format!("s={selector};")), "{raw}");
}

#[tokio::test]
async fn sending_from_a_subdomain_keeps_every_record_below_it() {
    let h = harness(Some((config(60, 100), Arc::new(RawRecorder::default())))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    microsoft_365_zone(&h.dns);

    let (status, domain) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "zone": "contoso.example", "subdomain": "Mail" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    assert_eq!(domain["domain"], "mail.contoso.example");
    assert_eq!(domain["zone"], "contoso.example");
    assert_eq!(domain["subdomain"], "mail");
    assert_eq!(domain["return_path"], "opngw-bounce.mail.contoso.example");
    for record in domain["records"].as_array().unwrap() {
        assert!(
            record["name"]
                .as_str()
                .unwrap()
                .ends_with(".mail.contoso.example"),
            "{record}"
        );
        assert_ne!(record["purpose"], "dmarc", "the zone's policy applies");
    }
    // The zone's DMARC policy applies to the subdomain (no `sp`: `p`).
    assert_eq!(domain["dmarc"]["name"], "_dmarc.contoso.example");
    assert_eq!(domain["dmarc"]["inherited"], true);
    assert_eq!(domain["dmarc"]["policy"], "reject");
    assert_eq!(domain["dmarc"]["passes"], true);
    // The zone's Microsoft 365 records are still listed as kept.
    assert!(
        existing(&domain)
            .iter()
            .any(|r| r.0 == "MX" && r.3 == "microsoft_365")
    );

    publish(&h.dns, &domain);
    let (_, verified) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/mail.contoso.example/verify"),
        &owner,
        None,
    )
    .await;
    assert_eq!(verified["status"], "verified", "{verified}");

    // A subdomain on the return path's label, or a bad combination of fields, is refused.
    for body in [
        json!({ "zone": "contoso.example", "subdomain": "opngw-bounce" }),
        json!({ "zone": "contoso.example", "domain": "contoso.example" }),
        json!({ "subdomain": "mail" }),
        json!({ "zone": "contoso.example", "subdomain": "_dmarc" }),
    ] {
        let (status, _) = call(
            &h,
            "POST",
            &format!("/api/v1/tenants/{t}/email/domains"),
            &owner,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // A zone without DMARC gets one proposed (at the domain, not the zone).
    let (_, plain) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "zone": "fabrikam.example", "subdomain": "news" })),
    )
    .await;
    assert!(plain["dmarc"].is_null());
    assert!(
        plain["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["purpose"] == "dmarc" && r["name"] == "_dmarc.news.fabrikam.example")
    );
}

// ------------------------------------------------- ADR-0108 addendum 2026-12-05 (M22 complete)

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Raw messages, attachments, one-click unsubscribe, the suppression list and the events of a
/// message (ADR-0108 §9, §11, §12).
#[tokio::test]
async fn raw_mail_attachments_unsubscribe_and_suppression() {
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(600, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let email = h.email.clone().unwrap();
    verified_domain(&h).await;
    let messages = format!("/api/v1/tenants/{t}/email/messages");

    // Raw: the From header must be the envelope sender; Bcc and old signatures go.
    let raw = "From: Shop <noreply@example.com>\nTo: mara@customer.example\nBcc: hidden@customer.example\nDKIM-Signature: v=1; forged\nSubject: Raw\n\nHello\n";
    let (status, sent) = call(&h, "POST", &messages, &owner, Some(json!({
        "from": "noreply@example.com", "to": "mara@customer.example", "raw": b64(raw.as_bytes()),
    }))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    assert_eq!(sent["source"], "api");
    let (status, body) = call(
        &h,
        "POST",
        &messages,
        &owner,
        Some(json!({
            "from": "other@example.com", "to": "mara@customer.example", "raw": b64(raw.as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = call(&h, "POST", &messages, &owner, Some(json!({
        "from": "noreply@example.com", "to": "a@b.example", "raw": b64(raw.as_bytes()), "subject": "x",
    }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "raw takes nothing else");
    assert_eq!(email.deliver_due().await, 1);
    let out = recorder.take();
    let data = String::from_utf8(out[0].data.clone()).unwrap();
    assert!(
        data.starts_with("DKIM-Signature: v=1; a=rsa-sha256"),
        "{data}"
    );
    assert!(
        !data.contains("forged") && !data.contains("hidden@"),
        "{data}"
    );
    assert_eq!(out[0].to, ["mara@customer.example"]);

    // Structured with an attachment and a one-click unsubscribe link.
    let (status, sent) = call(&h, "POST", &messages, &owner, Some(json!({
        "from": "news@example.com", "to": ["Mara <mara@customer.example>"], "subject": "News",
        "text": "Hi", "unsubscribe": true,
        "attachments": [{ "filename": "report.csv", "content": b64(b"a,b\n1,2\n"), "content_type": "text/csv" }],
    }))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    let id = sent["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h,
        "POST",
        &messages,
        &owner,
        Some(json!({
            "from": "news@example.com", "to": ["a@customer.example", "b@customer.example"],
            "subject": "News", "text": "Hi", "unsubscribe": true,
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unsubscribe needs one recipient"
    );
    assert_eq!(email.deliver_due().await, 1);
    let data = String::from_utf8(recorder.take()[0].data.clone()).unwrap();
    assert!(
        data.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"),
        "{data}"
    );
    assert!(
        data.contains("filename=\"report.csv\"") || data.contains("filename=report.csv"),
        "{data}"
    );
    let link = data
        .split("<https://api.example.test/api/v1/email/unsubscribe?token=")
        .nth(1)
        .unwrap();
    let token = link.split('>').next().unwrap().replace("\r\n ", "");
    let path = format!("/api/v1/email/unsubscribe?token={token}");
    let anon = Auth::Bearer("none");
    let (status, state) = call(&h, "GET", &path, &anon, None).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(
        state,
        json!({ "address": "mara@customer.example", "unsubscribed": false })
    );
    let (status, _) = call(
        &h,
        "GET",
        "/api/v1/email/unsubscribe?token=forged",
        &anon,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, state) = call(&h, "POST", &path, &anon, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["unsubscribed"], true);

    // Suppressed: a send fails fast with a clear code.
    let (status, body) = call(
        &h,
        "POST",
        &messages,
        &owner,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "recipient_suppressed");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("mara@customer.example")
    );
    let suppressions = format!("/api/v1/tenants/{t}/email/suppressions");
    let (_, list) = call(
        &h,
        "GET",
        &format!("{suppressions}?reason=manual"),
        &owner,
        None,
    )
    .await;
    assert_eq!(list["total"], 1, "{list}");
    assert_eq!(list["suppressions"][0]["message_id"], id.as_str());
    let (_, events) = call(&h, "GET", &format!("{messages}/{id}/events"), &owner, None).await;
    let kinds: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["unsubscribed", "sent", "queued"], "{events}");
    let (status, _) = call(
        &h,
        "DELETE",
        &format!("{suppressions}/mara@customer.example"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Suppressed while queued: the worker drops the recipient.
    let (status, sent) = call(
        &h,
        "POST",
        &messages,
        &owner,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    let (status, _) = call(
        &h,
        "POST",
        &suppressions,
        &owner,
        Some(json!({ "address": "Archive@customer.example", "detail": "asked by phone" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &h,
        "POST",
        &suppressions,
        &owner,
        Some(json!({ "address": "archive@customer.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(email.deliver_due().await, 1);
    assert_eq!(recorder.take()[0].to, ["mara@customer.example"]);
    let (_, events) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/events?type=suppressed"),
        &owner,
        None,
    )
    .await;
    assert_eq!(
        events["events"][0]["recipient"], "archive@customer.example",
        "{events}"
    );

    // Metrics per day and domain.
    let (status, metrics) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/metrics?days=1"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{metrics}");
    assert_eq!(metrics["totals"][0]["domain"], "example.com");
    assert_eq!(metrics["totals"][0]["sent"], 3, "{metrics}");
    assert_eq!(metrics["totals"][0]["suppressed"], 1);
    assert_eq!(metrics["totals"][0]["unsubscribed"], 1);
}

/// Signed webhooks with retries (ADR-0108 §12).
#[tokio::test]
async fn webhooks_receive_signed_events() {
    use axum::routing::post;
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(600, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let email = h.email.clone().unwrap();
    verified_domain(&h).await;

    let received: Arc<Mutex<Vec<(HeaderMap, String)>>> = Arc::default();
    let sink = received.clone();
    let server = Router::new()
        .route(
            "/hook",
            post(move |headers: HeaderMap, body: String| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push((headers, body));
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .route(
            "/broken",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });

    let hooks = format!("/api/v1/tenants/{t}/email/webhooks");
    let (status, body) = call(
        &h,
        "POST",
        &hooks,
        &owner,
        Some(json!({ "url": "http://example.org/hook" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, created) = call(
        &h,
        "POST",
        &hooks,
        &owner,
        Some(json!({
            "url": format!("http://127.0.0.1:{}/hook", address.port()), "events": ["sent"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_whsec_"));
    let (status, broken) = call(
        &h,
        "POST",
        &hooks,
        &owner,
        Some(json!({
            "url": format!("http://127.0.0.1:{}/broken", address.port()),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, sent) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        Some(message("noreply@example.com")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(email.deliver_due().await, 1);
    // `queued` and `sent` for the broken hook (all types), `sent` for the other.
    assert_eq!(email.deliver_webhooks().await, 3);
    let got = received.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    let (headers, body) = &got[0];
    let event: Value = serde_json::from_str(body).unwrap();
    assert_eq!(event["type"], "sent");
    assert_eq!(event["message_id"], sent["id"]);
    let signature = headers["x-opngw-signature"].to_str().unwrap();
    let (t_part, v1) = signature.split_once(',').unwrap();
    let ts = t_part.strip_prefix("t=").unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(body.as_bytes());
    let expected = opngw_core::audit::hex(ring::hmac::sign(&key, &signed).as_ref());
    assert_eq!(v1, format!("v1={expected}"));
    assert_eq!(
        headers["x-opngw-event-id"].to_str().unwrap(),
        event["id"].as_str().unwrap()
    );

    // The broken one is retried later and shows its error.
    assert_eq!(email.deliver_webhooks().await, 0, "not due yet");
    let (_, list) = call(&h, "GET", &hooks, &owner, None).await;
    let broken_view = list["webhooks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == broken["id"])
        .unwrap();
    assert!(
        broken_view["last_error"].as_str().unwrap().contains("500"),
        "{list}"
    );
    let (status, test) = call(
        &h,
        "POST",
        &format!("{hooks}/{}/test", created["id"].as_str().unwrap()),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(test["ok"], true, "{test}");
    let (status, _) = call(
        &h,
        "DELETE",
        &format!("{hooks}/{}", broken["id"].as_str().unwrap()),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// The email binding: the bindings proxy's calls with the environment's token, limited to the
/// binding's senders and destinations (ADR-0108 §8).
#[tokio::test]
async fn email_bindings_send_with_the_environments_identity() {
    use opngw_control::store::{
        AppDeployment, Application, ApplicationStore, DeploymentStatus, HostingStore,
    };
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(600, 100), recorder.clone()))).await;
    let t = h.tenant;
    verified_domain(&h).await;
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  mail:\n    kind: email\n    allowed_sender_addresses: [noreply@example.com]\n    allowed_destination_addresses: [ops@customer.example]\n  open: { kind: email }\n";
    let application = Uuid::now_v7();
    let now = clock::now();
    h.store
        .create_application(
            &Application {
                id: application,
                tenant_id: t,
                name: "shop".into(),
                manifest: manifest.into(),
                created_at: now,
                updated_at: now,
            },
            AuditEntry::new(None, "test", "test"),
        )
        .await
        .unwrap();
    h.store
        .create_app_deployment(
            &AppDeployment {
                id: Uuid::now_v7(),
                tenant_id: t,
                application_id: application,
                environment: "production".into(),
                manifest: manifest.into(),
                commit_sha: None,
                images: std::collections::BTreeMap::default(),
                releases: Vec::new(),
                services: Vec::new(),
                node_id: Uuid::now_v7(),
                status: DeploymentStatus::Succeeded,
                message: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            &[],
            AuditEntry::new(None, "test", "test"),
        )
        .await
        .unwrap();
    let vault = h.state.vault.clone().unwrap();
    let sealed = opngw_control::hosting::seal_secret(
        &vault,
        application,
        "production",
        "opngw-email-token",
        b"tok",
    )
    .unwrap();
    h.store
        .set_app_secret(
            application,
            "production",
            "opngw-email-token",
            &sealed,
            AuditEntry::new(None, "test", "test"),
        )
        .await
        .unwrap();
    let bindings = api::email_bindings::router(h.state.clone());
    let rpc =
        async |method: &str, path: &str, token: &str, body: Option<Value>, key: Option<&str>| {
            let mut request = Request::builder()
                .method(method)
                .uri(format!(
                    "/v1/environments/{application}/production/email/{path}"
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json");
            if let Some(key) = key {
                request = request.header("idempotency-key", key);
            }
            let request = request
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap();
            let response = bindings.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let code = response
                .headers()
                .get("x-opngw-error")
                .map(|v| v.to_str().unwrap().to_owned());
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                code,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        };
    let mail = |from: &str, to: &str| json!({ "from": from, "to": to, "subject": "Alert", "text": "disk full" });

    let (status, code, _) = rpc(
        "POST",
        "mail/messages",
        "wrong",
        Some(mail("noreply@example.com", "ops@customer.example")),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::UNAUTHORIZED, Some("denied"))
    );
    let (status, code, _) = rpc(
        "POST",
        "nope/messages",
        "tok",
        Some(mail("noreply@example.com", "ops@customer.example")),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::NOT_FOUND, Some("binding_not_found"))
    );
    let (status, code, _) = rpc(
        "POST",
        "mail/messages",
        "tok",
        Some(mail("sales@example.com", "ops@customer.example")),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::FORBIDDEN, Some("from_not_allowed"))
    );
    let (status, code, _) = rpc(
        "POST",
        "mail/messages",
        "tok",
        Some(mail("noreply@example.com", "dev@customer.example")),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::FORBIDDEN, Some("destination_not_allowed"))
    );
    let (status, code, _) = rpc(
        "POST",
        "mail/messages",
        "tok",
        Some(json!({ "from": "noreply@example.com" })),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid"))
    );
    let (status, _, sent) = rpc(
        "POST",
        "mail/messages",
        "tok",
        Some(mail("noreply@example.com", "ops@customer.example")),
        Some("alert-1"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    assert_eq!(sent["source"], "binding");
    assert_eq!(sent["binding"], "mail");
    assert_eq!(sent["application_id"], application.to_string());
    let (status, _, again) = rpc(
        "POST",
        "mail/messages",
        "tok",
        Some(mail("noreply@example.com", "ops@customer.example")),
        Some("alert-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["id"], sent["id"]);
    // A raw message through the unrestricted binding (Cloudflare's EmailMessage).
    let raw = b"From: billing@example.com\r\nTo: anyone@else.example\r\nSubject: Invoice\r\n\r\nSee attached.\r\n";
    let (status, _, raw_sent) = rpc(
        "POST",
        "open/messages",
        "tok",
        Some(
            json!({ "from": "billing@example.com", "to": "anyone@else.example", "raw": b64(raw) }),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{raw_sent}");
    let email = h.email.clone().unwrap();
    assert_eq!(email.deliver_due().await, 2);
    let id = sent["id"].as_str().unwrap();
    let (status, _, view) = rpc("GET", &format!("mail/messages/{id}"), "tok", None, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "sent");
    let kinds: Vec<&str> = view["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["queued", "sent"]);
    // Another binding's message is not this one's.
    let (status, code, _) = rpc("GET", &format!("open/messages/{id}"), "tok", None, None).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::NOT_FOUND, Some("message_not_found"))
    );

    // Cloudflare's send_email calls (ADR-0117 §4): `message_id` and `E_…` codes.
    let (status, code, sent) = rpc(
        "POST",
        "mail/send",
        "tok",
        Some(json!({
            "from": { "email": "noreply@example.com", "name": "Shop" },
            "to": { "email": "ops@customer.example", "name": "Ops" },
            "subject": "Alert", "text": "disk full",
        })),
        None,
    )
    .await;
    assert_eq!((status, code), (StatusCode::OK, None), "{sent}");
    assert!(
        sent["message_id"]
            .as_str()
            .unwrap()
            .ends_with("@example.com>"),
        "{sent}"
    );
    assert_eq!(sent["queued"], json!(["ops@customer.example"]));
    for (body, expected, error) in [
        (
            mail("sales@example.com", "ops@customer.example"),
            StatusCode::FORBIDDEN,
            "E_SENDER_NOT_VERIFIED",
        ),
        (
            mail("noreply@example.com", "dev@customer.example"),
            StatusCode::FORBIDDEN,
            "E_RECIPIENT_NOT_ALLOWED",
        ),
        (
            json!({ "from": "noreply@example.com", "to": "ops@customer.example",
                "subject": "x", "text": "y", "headers": { "From": "a@b.example" } }),
            StatusCode::BAD_REQUEST,
            "E_HEADER_USE_API_FIELD",
        ),
        (
            json!({ "from": "noreply@example.com", "subject": "x", "text": "y" }),
            StatusCode::BAD_REQUEST,
            "E_VALIDATION_ERROR",
        ),
    ] {
        let (status, code, answer) = rpc("POST", "mail/send", "tok", Some(body), None).await;
        assert_eq!(
            (status, code.as_deref()),
            (expected, Some(error)),
            "{answer}"
        );
        assert_eq!(answer["error"]["code"], error);
    }
    let (status, code, _) = rpc(
        "POST",
        "open/send",
        "tok",
        Some(mail("a@nowhere.example", "x@y.example")),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::FORBIDDEN, Some("E_SENDER_DOMAIN_NOT_AVAILABLE"))
    );
    let mime =
        "From: billing@example.com\r\nTo: anyone@else.example\r\nSubject: Hi\r\n\r\nHello\r\n";
    let (status, _, raw_sent) = rpc(
        "POST",
        "open/send_raw",
        "tok",
        Some(
            json!({ "from": "billing@example.com", "recipients": ["anyone@else.example"],
            "mime_message": mime }),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{raw_sent}");
    assert_eq!(raw_sent["queued"], json!(["anyone@else.example"]));
    let (status, code, _) = rpc(
        "POST",
        "open/send_raw",
        "tok",
        Some(
            json!({ "from": "billing@example.com", "recipients": ["anyone@else.example"],
            "mime_message": "Subject: Hi\r\n\r\nHello\r\n" }),
        ),
        None,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::BAD_REQUEST, Some("E_FIELD_MISSING"))
    );
}

/// Cloudflare's Email Sending REST API (ADR-0117): `send` and `send_raw` with the envelope and
/// numeric codes, the domain settings, and the suppression list with ids, scopes, `PATCH` and
/// bulk import.
#[tokio::test]
async fn cloudflare_sending_api_and_suppressions() {
    let h = harness(Some((config(600, 100), Arc::new(RawRecorder::default())))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    verified_domain(&h).await;
    let send_path = format!("/api/v1/tenants/{t}/email/sending/send");
    let suppressions = format!("/api/v1/tenants/{t}/email/sending/suppressions");
    let mail = |to: Value| json!({ "from": "noreply@example.com", "to": to, "subject": "Hi", "text": "Hello" });

    // Address objects, the envelope and the Message-ID.
    let (status, sent) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(json!({
            "from": { "address": "noreply@example.com", "name": "Shop" },
            "to": ["a@x.test", { "address": "b@x.test", "name": "B" }],
            "reply_to": { "address": "help@example.com" },
            "subject": "Hi", "html": "<p>Hello</p>",
            "headers": { "X-Order": "42", "List-Id": "<news.example.com>" },
            "attachments": [{ "content": b64(b"PNG"), "filename": "logo.png", "type": "image/png",
                "disposition": "inline", "content_id": "logo" }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert_eq!(sent["success"], true);
    assert_eq!(sent["errors"], json!([]));
    assert_eq!(sent["result"]["queued"], json!(["a@x.test", "b@x.test"]));
    assert_eq!(sent["result"]["delivered"], json!([]));
    let message_id = sent["result"]["message_id"].as_str().unwrap().to_owned();
    assert!(message_id.starts_with('<') && message_id.ends_with("@example.com>"));
    let encoded = message_id
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace('@', "%40");
    let (status, view) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages/{encoded}"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["recipients"], json!(["a@x.test", "b@x.test"]));

    // Errors in Cloudflare's envelope with its numeric codes.
    let attachments: Vec<Value> = (0..33)
        .map(|i| json!({ "content": b64(b"x"), "filename": format!("{i}.txt"), "type": "text/plain", "disposition": "attachment" }))
        .collect();
    for (body, expected, code) in [
        (
            json!({ "from": "a@other.example", "to": "x@y.test", "subject": "s", "text": "t" }),
            StatusCode::FORBIDDEN,
            10204,
        ),
        (
            json!({ "from": "a@example.com", "to": "x@y.test", "subject": "s", "text": "t",
                "headers": { "Subject": "nope" } }),
            StatusCode::BAD_REQUEST,
            10001,
        ),
        (
            json!({ "from": "a@example.com", "to": "x@y.test", "subject": "s", "text": "t",
                "headers": { "Received": "nope" } }),
            StatusCode::BAD_REQUEST,
            10001,
        ),
        (
            json!({ "from": "a@example.com", "to": "x@y.test", "subject": "s", "text": "t",
                "headers": { "List-Unsubscribe": "<http://example.com/u>" } }),
            StatusCode::BAD_REQUEST,
            10001,
        ),
        (
            json!({ "from": "a@example.com", "to": "x@y.test", "subject": "s", "text": "t",
                "attachments": attachments }),
            StatusCode::BAD_REQUEST,
            10001,
        ),
        (
            json!({ "from": "a@example.com", "to": (0..51).map(|i| format!("r{i}@y.test")).collect::<Vec<_>>(),
                "subject": "s", "text": "t" }),
            StatusCode::BAD_REQUEST,
            10001,
        ),
    ] {
        let (status, body) = call(&h, "POST", &send_path, &owner, Some(body)).await;
        assert_eq!(status, expected, "{body}");
        assert_eq!(body["success"], false);
        assert_eq!(body["result"], Value::Null);
        assert_eq!(body["errors"][0]["code"], code, "{body}");
        assert!(body["errors"][0]["detail"].is_string());
    }
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "pending.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(json!({ "from": "a@pending.example", "to": "x@y.test", "subject": "s", "text": "t" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["errors"][0]["code"], 10206);
    assert_eq!(
        body["errors"][0]["message"],
        "email.sending.error.email.sending_not_ready"
    );

    // send_raw: the envelope and the MIME text.
    let (status, raw) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/sending/send_raw"),
        &owner,
        Some(json!({ "from": "noreply@example.com", "recipients": ["r@x.test"],
            "mime_message": "From: noreply@example.com\r\nTo: r@x.test\r\nSubject: Hi\r\n\r\nHello\r\n" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{raw}");
    assert_eq!(raw["result"]["queued"], json!(["r@x.test"]));
    let (status, raw) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/sending/send_raw"),
        &owner,
        Some(
            json!({ "from": "noreply@example.com", "recipients": ["r@x.test"],
            "mime_message": "no header here" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
    assert_eq!(raw["errors"][0]["code"], 10202);

    // Suppressions: a sending-domain entry blocks mail from that domain only.
    let (status, created) = call(
        &h,
        "POST",
        &suppressions,
        &owner,
        Some(json!({ "email": "Gone@X.test", "note": "left",
            "scope": { "type": "sending_domain", "value": "Example.COM." } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(
        created["result"]["scope"],
        json!({ "type": "sending_domain", "value": "example.com" })
    );
    let id = created["result"]["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(mail(json!("gone@x.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["code"], 10205);
    let (status, other) = call(
        &h,
        "POST",
        &suppressions,
        &owner,
        Some(json!({ "email": "other@x.test",
            "scope": { "type": "sending_domain", "value": "mail.example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(mail(json!("other@x.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, list) = call(
        &h,
        "GET",
        &format!("{suppressions}?scope_type=sending_domain&scope_value=example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["result"].as_array().unwrap().len(), 1, "{list}");
    let entry = &list["result"][0];
    assert_eq!(
        (
            &entry["email"],
            &entry["reason"],
            &entry["note"],
            &entry["read_only"]
        ),
        (
            &json!("gone@x.test"),
            &json!("manual"),
            &json!("left"),
            &json!(false)
        )
    );
    assert_eq!(entry["expires_at"], Value::Null);
    let (status, body) = call(
        &h,
        "GET",
        &format!("{suppressions}?scope_value=example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["errors"][0]["message"], "scope_value_requires_type");
    let (status, body) = call(
        &h,
        "PATCH",
        &format!("{suppressions}/{id}"),
        &owner,
        Some(json!({ "scope": { "type": "account" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["errors"][0]["message"], "scope_immutable");
    let (status, patched) = call(
        &h,
        "PATCH",
        &format!("{suppressions}/{id}"),
        &owner,
        Some(json!({ "note": "", "expires_at": "2999-01-01T00:00:00Z" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert!(patched["result"].get("note").is_none(), "{patched}");
    assert!(
        patched["result"]["expires_at"]
            .as_str()
            .unwrap()
            .starts_with("2999-01-01T00:00:00"),
        "{patched}"
    );

    // Drop suppressed recipients: the rest is sent; none left is still an error.
    let (status, domain) = call(
        &h,
        "PATCH",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        Some(json!({ "drop_suppressed_recipients": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{domain}");
    assert_eq!(domain["drop_suppressed_recipients"], true);
    assert_eq!(domain["enabled"], true);
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(mail(json!(["gone@x.test", "ok@x.test"]))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["queued"], json!(["ok@x.test"]));
    assert_eq!(
        body["result"]["suppressed_recipients"],
        json!(["gone@x.test"])
    );
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(mail(json!("gone@x.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["code"], 10205);

    // Bulk import: duplicates, invalid items.
    let (status, imported) = call(
        &h,
        "POST",
        &format!("{suppressions}/bulk"),
        &owner,
        Some(json!({ "items": [
            "a@x.test",
            { "email": "A@x.test" },
            { "email": "not an address" },
            { "email": "b@x.test", "scope": { "type": "sending_domain", "value": "bad domain" } },
            { "email": "c@x.test", "expires_at": "2999-01-01T00:00:00Z", "note": "import" },
        ] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let result = &imported["result"];
    assert_eq!(
        (
            &result["total"],
            &result["processed"],
            &result["deduplicated"],
            &result["invalid"]
        ),
        (&json!(5), &json!(2), &json!(1), &json!(2)),
        "{imported}"
    );
    assert_eq!(result["items"][0]["status"], "processed");
    assert_eq!(result["items"][1]["status"], "invalid");
    let (status, page) = call(
        &h,
        "GET",
        &format!("{suppressions}?per_page=2"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["result_info"]["count"], 2);
    let cursor = page["result_info"]["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, next) = call(
        &h,
        "GET",
        &format!("{suppressions}?cursor={cursor}&per_page=2"),
        &owner,
        None,
    )
    .await;
    assert_eq!(next["result_info"]["count"], 2, "{next}");
    let (_, search) = call(
        &h,
        "GET",
        &format!("{suppressions}?search=a%40"),
        &owner,
        None,
    )
    .await;
    assert_eq!(search["result"].as_array().unwrap().len(), 1, "{search}");

    // Delete; then the entry is gone.
    let (status, gone) = call(&h, "DELETE", &format!("{suppressions}/{id}"), &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    assert_eq!(gone["result"]["id"], id.as_str());
    let (status, body) = call(&h, "GET", &format!("{suppressions}/{id}"), &owner, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["errors"][0]["code"], 10000);

    // The deprecated endpoint answers as before, with its successor named.
    let (status, headers, body) = call_with(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        &[],
        Some(mail(json!("x@y.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(headers.get("deprecation").unwrap(), "true");

    // Sending turned off for the domain.
    let (status, _) = call(
        &h,
        "PATCH",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(
        &h,
        "POST",
        &send_path,
        &owner,
        Some(mail(json!("x@y.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["errors"][0]["code"], 10203);

    // The deprecated endpoint keeps ADR-0108's codes.
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &owner,
        Some(mail(json!("x@y.test"))),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "domain_not_verified");
}

/// SMTP credentials belong to an application and send through the same core (ADR-0108 §10).
#[tokio::test]
async fn smtp_credentials_submit_through_the_send_core() {
    use opngw_control::email::submission::{Backend, ControlBackend, Submitted};
    use opngw_control::store::{Application, ApplicationStore};
    let recorder = Arc::new(RawRecorder::default());
    let h = harness(Some((config(600, 100), recorder.clone()))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    verified_domain(&h).await;
    let keys = format!("/api/v1/tenants/{t}/email/keys");
    let (status, _) = call(
        &h,
        "POST",
        &keys,
        &owner,
        Some(json!({ "name": "smtp", "allowed_from": ["example.com"], "smtp": true })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "SMTP needs an application");
    let application = Uuid::now_v7();
    let now = clock::now();
    h.store
        .create_application(
            &Application {
                id: application,
                tenant_id: t,
                name: "legacy".into(),
                manifest: String::new(),
                created_at: now,
                updated_at: now,
            },
            AuditEntry::new(None, "test", "test"),
        )
        .await
        .unwrap();
    let (status, key) = call(&h, "POST", &keys, &owner, Some(json!({ "name": "smtp", "allowed_from": ["example.com"], "smtp": true, "application_id": application }))).await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let username = key["smtp_username"].as_str().unwrap().to_owned();
    assert!(
        username.starts_with("opngw-smtp-") && username.len() == 21,
        "{username}"
    );
    let password = key["secret"].as_str().unwrap().to_owned();

    let backend = ControlBackend(h.state.clone());
    assert!(backend.authenticate(&username, "wrong").await.is_none());
    assert!(
        backend
            .authenticate("opngw-smtp-0000000000", &password)
            .await
            .is_none()
    );
    let found = backend.authenticate(&username, &password).await.unwrap();
    assert!(backend.sender_allowed(&found, "noreply@example.com"));
    assert!(!backend.sender_allowed(&found, "noreply@other.example"));
    let reply = backend
        .submit(Submitted {
            key: found.clone(),
            mail_from: "noreply@example.com".into(),
            recipients: vec!["mara@customer.example".into()],
            raw: b"From: noreply@example.com\r\nSubject: SMTP\r\n\r\nhi\r\n".to_vec(),
        })
        .await;
    assert_eq!((reply.code, reply.enhanced), (250, "2.0.0"), "{reply:?}");
    let reply = backend
        .submit(Submitted {
            key: found,
            mail_from: "noreply@example.com".into(),
            recipients: vec!["mara@customer.example".into()],
            raw: b"From: other@example.com\r\n\r\nhi\r\n".to_vec(),
        })
        .await;
    assert_eq!(reply.code, 554, "{reply:?}");
    assert_eq!(h.email.clone().unwrap().deliver_due().await, 1);
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages?status=sent"),
        &owner,
        None,
    )
    .await;
    assert_eq!(list["messages"][0]["source"], "smtp");
    assert_eq!(
        list["messages"][0]["application_id"],
        application.to_string()
    );
}

/// A provider for automatic DNS that keeps records in memory.
#[derive(Default)]
struct Zone {
    records: Mutex<Vec<(String, opngw_control::dns::ExternalRecord)>>,
}

#[async_trait::async_trait]
impl opngw_control::email::autodns::RecordApi for Zone {
    async fn records_at(
        &self,
        name: &str,
    ) -> Result<Vec<opngw_control::dns::ExternalRecord>, String> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, r)| r.clone())
            .collect())
    }
    async fn create(
        &self,
        record: &opngw_control::email::autodns::Desired,
        operation: Uuid,
    ) -> Result<(String, String), String> {
        let mut records = self.records.lock().unwrap();
        let id = format!("r{}", records.len());
        records.push((
            record.name.clone(),
            opngw_control::dns::ExternalRecord {
                id: Some(id.clone()),
                kind: record.kind.clone(),
                content: record.content.clone(),
                comment: Some(format!("opngw-managed:{operation}")),
                priority: None,
            },
        ));
        Ok(("zone".into(), id))
    }
    async fn update(
        &self,
        _: &opngw_control::email::autodns::Desired,
        _: &str,
        _: Uuid,
        _: &str,
        _: &str,
    ) -> Result<(), opngw_control::dns::ManagedMutationError> {
        Ok(())
    }
    async fn delete(
        &self,
        record: &opngw_control::email::autodns::Desired,
        operation: Uuid,
        _: &str,
        id: &str,
    ) -> Result<(), opngw_control::dns::ManagedMutationError> {
        let mut records = self.records.lock().unwrap();
        let at = records
            .iter()
            .position(|(_, r)| r.id.as_deref() == Some(id))
            .unwrap();
        if records[at].1.comment.as_deref() != Some(&format!("opngw-managed:{operation}"))
            || records[at].1.content != record.content
        {
            return Err(opngw_control::dns::ManagedMutationError::Conflict);
        }
        records.remove(at);
        Ok(())
    }
}

/// Automatic DNS: preview, apply only new records, never foreign ones, rollback by tracked ids
/// (ADR-0108 §13).
#[tokio::test]
async fn automatic_dns_creates_only_new_records_and_rolls_back_its_own() {
    let zone = Arc::new(Zone::default());
    let recorder = Arc::new(RawRecorder::default());
    let h = harness_with(Some((config(600, 100), recorder)), Some(zone.clone())).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let foreign = |name: &str, kind: &str, content: &str| {
        zone.records.lock().unwrap().push((
            name.into(),
            opngw_control::dns::ExternalRecord {
                id: Some(format!("foreign-{name}")),
                kind: kind.into(),
                content: content.into(),
                comment: None,
                priority: None,
            },
        ));
    };
    foreign(
        "example.com",
        "MX",
        "contoso-com.mail.protection.outlook.com",
    );
    foreign(
        "opngw-bounce.example.com",
        "TXT",
        "v=spf1 include:other.example -all",
    );
    let (status, domain) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        &owner,
        Some(json!({ "domain": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    let base = format!("/api/v1/tenants/{t}/email/domains/example.com/dns");
    let provider = Uuid::now_v7();
    let (status, preview) = call(
        &h,
        "POST",
        &format!("{base}/preview"),
        &owner,
        Some(json!({ "provider_id": provider })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let actions: Vec<(&str, &str)> = preview["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["purpose"].as_str().unwrap(),
                c["action"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actions,
        [
            ("dkim", "create"),
            ("return_path_spf", "conflict"),
            ("return_path_mx", "create"),
            ("dmarc", "create")
        ]
    );
    assert_eq!(preview["applicable"], false, "the required SPF conflicts");
    assert_eq!(
        zone.records.lock().unwrap().len(),
        2,
        "a preview writes nothing"
    );

    let (status, applied) = call(
        &h,
        "POST",
        &format!("{base}/apply"),
        &owner,
        Some(json!({ "provider_id": provider })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["domain"]["dns_mode"], "automatic");
    assert_eq!(applied["domain"]["dns_provider_id"], provider.to_string());
    let records = applied["domain"]["records"].as_array().unwrap();
    assert!(records[0]["managed_id"].is_string(), "{applied}");
    assert!(
        records[1].get("managed_id").is_none(),
        "the foreign SPF is never ours"
    );
    assert_eq!(zone.records.lock().unwrap().len(), 5);
    let spf = zone
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|(n, r)| n == "opngw-bounce.example.com" && r.kind == "TXT")
        .count();
    assert_eq!(spf, 1, "never a second SPF record");
    // Applying again creates nothing new.
    let (status, _) = call(
        &h,
        "POST",
        &format!("{base}/apply"),
        &owner,
        Some(json!({ "provider_id": provider })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(zone.records.lock().unwrap().len(), 5);
    let (status, body) = call(
        &h,
        "POST",
        &format!("{base}/apply"),
        &owner,
        Some(json!({ "provider_id": Uuid::now_v7() })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(
        &h,
        "DELETE",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "dns_records_tracked");

    let (status, rolled) = call(&h, "POST", &format!("{base}/rollback"), &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{rolled}");
    assert_eq!(rolled["domain"]["dns_mode"], "manual");
    let left: Vec<String> = zone
        .records
        .lock()
        .unwrap()
        .iter()
        .map(|(_, r)| r.id.clone().unwrap())
        .collect();
    assert_eq!(
        left,
        ["foreign-example.com", "foreign-opngw-bounce.example.com"]
    );
    let (status, _) = call(
        &h,
        "DELETE",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Sends a structured message from `a@example.com` to `to`; the message id.
async fn send_to(h: &Harness, to: &[&str]) -> String {
    let t = h.tenant;
    let (status, sent) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        &Auth::Session(&h.owner),
        Some(json!({ "from": "a@example.com", "to": to, "subject": "Hi", "text": "Hello" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    sent["id"].as_str().unwrap().to_owned()
}

/// The event types of a message per recipient (`-` for the message itself), oldest first.
async fn events_of(h: &Harness, id: &str) -> Vec<(String, String, String)> {
    let t = h.tenant;
    let (_, page) = call(
        h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages/{id}/events"),
        &Auth::Session(&h.owner),
        None,
    )
    .await;
    let mut events: Vec<(String, String, String)> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["type"].as_str().unwrap().to_owned(),
                e["recipient"].as_str().unwrap_or("-").to_owned(),
                e["detail"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    events.reverse();
    events
}

/// Direct delivery (ADR-0123) through the queue: per recipient `delivered` and `bounced` events,
/// Cloudflare-like suppressions, retries only for the recipients still waiting, and bounces at
/// the maximum age.
#[tokio::test]
async fn direct_delivery_records_outcomes_per_recipient() {
    use opngw_control::email::mta::dns::{Mx, StaticResolve};
    let mx = fake_mx::FakeMx::start(None).await;
    let resolve = Arc::new(StaticResolve::default());
    resolve.set_mx(
        "customer.example",
        Mx::Hosts(vec![(10, "mx.customer.example".into())]),
    );
    resolve.set_addresses("mx.customer.example", &["127.0.0.1".parse().unwrap()]);
    resolve.set_mx("nomail.example", Mx::Null);
    // Bounce notices go back to the senders at example.com (ADR-0117 §8).
    resolve.set_mx(
        "example.com",
        Mx::Hosts(vec![(10, "mx.customer.example".into())]),
    );
    let config: EmailConfig = toml::from_str(&format!(
        "[delivery]\nport = {}\nsource_addresses = [\"127.0.0.1\"]\n",
        mx.address.port()
    ))
    .unwrap();
    config.check().unwrap();
    assert_eq!(config.spf_mechanisms(), "ip4:127.0.0.1");
    let mta = opngw_control::email::mta::Mta::new(
        config.delivery_settings(),
        "mta.example.com",
        resolve,
        Arc::new(opngw_control::email::mta::sts::StaticFetch::default()),
    )
    .unwrap();
    let transport: Arc<dyn RawTransport> = Arc::new(mta);
    let h = harness(Some((config, transport))).await;
    let t = h.tenant;
    let owner = Auth::Session(&h.owner);
    let domain = verified_domain(&h).await;
    let spf = domain["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["purpose"] == "return_path_spf")
        .unwrap();
    assert_eq!(spf["value"], "v=spf1 ip4:127.0.0.1 -all");
    let email = h.email.clone().unwrap();
    let path = format!("/api/v1/tenants/{t}/email/messages");

    // One recipient accepted, one unknown: sent, delivered and bounced, a lasting suppression.
    mx.answer("gone@customer.example", &["550 5.1.1 no such user"]);
    let id = send_to(&h, &["mara@customer.example", "gone@customer.example"]).await;
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "sent", "{view}");
    let events = events_of(&h, &id).await;
    let kinds: Vec<(&str, &str)> = events
        .iter()
        .map(|(k, r, _)| (k.as_str(), r.as_str()))
        .collect();
    assert!(
        kinds.contains(&("delivered", "mara@customer.example")),
        "{events:?}"
    );
    assert!(
        kinds.contains(&("bounced", "gone@customer.example")),
        "{events:?}"
    );
    assert!(kinds.contains(&("sent", "-")), "{events:?}");
    let received = mx.take();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].to, ["mara@customer.example"]);
    assert!(received[0].data.contains("DKIM-Signature: "));
    assert!(received[0].from.starts_with("bounce-"));
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/suppressions"),
        &owner,
        None,
    )
    .await;
    assert_eq!(list["suppressions"][0]["address"], "gone@customer.example");
    assert_eq!(list["suppressions"][0]["reason"], "hard_bounce");
    assert_eq!(list["suppressions"][0]["expires_at"], Value::Null);
    assert_eq!(list["suppressions"][0]["scope_value"], "example.com");
    // The sender gets a bounce notice (ADR-0117 §8), once.
    assert_eq!(email.deliver_due().await, 1);
    let notice = mx.take();
    assert_eq!(notice.len(), 1);
    assert_eq!(notice[0].to, ["a@example.com"]);
    assert!(
        notice[0]
            .data
            .contains("Subject: Undelivered Mail Returned to Sender")
    );
    assert!(notice[0].data.contains("gone@customer.example"));
    assert!(notice[0].data.contains("mailer-daemon@example.com"));
    assert_eq!(email.deliver_due().await, 0);

    // Greylisted: deferred for that recipient only; the retry goes only to it.
    mx.answer("slow@customer.example", &["451 4.2.0 greylisted"]);
    let id = send_to(&h, &["slow@customer.example", "fast@customer.example"]).await;
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "deferred", "{view}");
    assert!(
        view["last_error"]
            .as_str()
            .unwrap()
            .contains("slow@customer.example: 451")
    );
    let next = clock::parse(view["next_attempt_at"].as_str().unwrap()).unwrap();
    assert!(next - clock::now() <= time::Duration::seconds(60));
    assert_eq!(mx.take()[0].to, ["fast@customer.example"]);
    assert_eq!(
        email
            .deliver_due_at(clock::now() + time::Duration::minutes(2))
            .await,
        1
    );
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "sent", "{view}");
    assert_eq!(
        mx.take()[0].to,
        ["slow@customer.example"],
        "fast is not sent twice"
    );

    // Still failing after the maximum age (5 days): a bounce and a lasting suppression.
    mx.answer(
        "down@customer.example",
        &["451 4.4.0 down", "451 4.4.0 down"],
    );
    let id = send_to(&h, &["down@customer.example"]).await;
    assert_eq!(email.deliver_due().await, 1);
    assert_eq!(
        email
            .deliver_due_at(clock::now() + time::Duration::days(6))
            .await,
        1
    );
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "failed", "{view}");
    let events = events_of(&h, &id).await;
    assert!(
        events.iter().any(|(k, r, d)| k == "bounced"
            && r == "down@customer.example"
            && d.contains("gave up")),
        "{events:?}"
    );
    assert_eq!(email.deliver_due().await, 1, "the bounce notice");
    assert_eq!(mx.take()[0].to, ["a@example.com"]);

    // A null MX bounces at once; 5.7.1 (content) is not suppressed; a full mailbox is a soft
    // bounce for 24 hours.
    mx.answer("strict@customer.example", &["550 5.7.1 message refused"]);
    mx.answer("full@customer.example", &["552 5.2.2 mailbox full"]);
    let id = send_to(
        &h,
        &[
            "x@nomail.example",
            "strict@customer.example",
            "full@customer.example",
        ],
    )
    .await;
    assert_eq!(email.deliver_due().await, 1);
    let (_, view) = call(&h, "GET", &format!("{path}/{id}"), &owner, None).await;
    assert_eq!(view["status"], "failed", "{view}");
    assert!(
        view["last_error"]
            .as_str()
            .unwrap()
            .starts_with("every recipient bounced"),
        "{view}"
    );
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/suppressions?limit=50"),
        &owner,
        None,
    )
    .await;
    let entries: Vec<(String, String, bool)> = list["suppressions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["address"].as_str().unwrap().to_owned(),
                s["reason"].as_str().unwrap().to_owned(),
                s["expires_at"].is_string(),
            )
        })
        .collect();
    for expected in [
        ("gone@customer.example", "hard_bounce", false),
        ("down@customer.example", "hard_bounce", false),
        ("x@nomail.example", "hard_bounce", false),
        ("full@customer.example", "soft_bounce", true),
    ] {
        assert!(
            entries.contains(&(expected.0.into(), expected.1.into(), expected.2)),
            "{expected:?} in {entries:?}"
        );
    }
    assert!(
        !entries
            .iter()
            .any(|(a, _, _)| a == "strict@customer.example"),
        "5.7.1 is about the message"
    );
    assert!(mx.take().is_empty());
}

/// The edge's SMTP listener in front of the routing, without the gRPC hop (lab).
#[derive(Debug)]
struct Edge(Arc<AppState>);

impl opngw_proxy::mail::Inbound for Edge {
    fn recipient(
        &self,
        request: opngw_proto::mail::RecipientRequest,
    ) -> opngw_proxy::mail::BoxFuture<'_, Result<opngw_proto::mail::Verdict, String>> {
        Box::pin(
            async move { Ok(opngw_control::email::routing::recipient(&self.0, request).await) },
        )
    }

    fn deliver(
        &self,
        message: opngw_proto::mail::InboundMessage,
    ) -> opngw_proxy::mail::BoxFuture<'_, Result<opngw_proto::mail::DeliverResponse, String>> {
        Box::pin(async move { Ok(opngw_control::email::routing::deliver(&self.0, message).await) })
    }
}

/// Direct delivery in a lab (ADR-0123, `scripts/e2e-mta.sh`): an application's email binding
/// sends through opngw's own MTA to the lab's MX (Postfix behind the lab's DNS), which accepts
/// `ok@lab.test` and later bounces `nobody@lab.test`; the DSN comes back through the edge's SMTP
/// listener (M26's inbound path) and suppresses the address. Runs only with
/// `OPNGW_MTA_LAB_DNS` (the lab's name server) and `OPNGW_MTA_LAB_EDGE` (the edge's address on
/// the lab network, port 25).
#[tokio::test]
async fn lab_direct_delivery_and_bounces_through_the_edge() {
    use opngw_control::store::{
        AppDeployment, Application, ApplicationStore, DeploymentStatus, HostingStore,
    };
    let (Ok(dns_server), Ok(edge)) = (
        std::env::var("OPNGW_MTA_LAB_DNS"),
        std::env::var("OPNGW_MTA_LAB_EDGE"),
    ) else {
        return;
    };
    let config: EmailConfig = toml::from_str(&format!(
        "spf = \"ip4:192.0.2.25\"\n[delivery]\nnameservers = [\"{dns_server}\"]\n\
         [routing]\nmx = [\"bounce.lab.test\"]\n"
    ))
    .unwrap();
    config.check().unwrap();
    let mta =
        opngw_control::email::mta::Mta::from_config(config.delivery_settings(), "mta.opngw.lab")
            .unwrap();
    let transport: Arc<dyn RawTransport> = Arc::new(mta.clone());
    let h = harness(Some((config, transport))).await;
    let t = h.tenant;
    verified_domain(&h).await;
    let email = h.email.clone().unwrap();

    // The edge on the lab network.
    let smtp_config = opngw_core::config::SmtpConfig {
        address: edge.clone(),
        hostname: "bounce.lab.test".into(),
        max_message_bytes: 25 * 1024 * 1024,
        max_recipients: 50,
        messages_per_minute_per_ip: 30,
        max_connections: 8,
        max_connections_per_ip: 8,
        require_tls: false,
        dnsbl: Vec::new(),
    };
    let key = rcgen::generate_simple_self_signed(vec!["bounce.lab.test".to_owned()]).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![key.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
    )
    .unwrap();
    let checker = opngw_proxy::mail::auth::Checker::offline("bounce.lab.test").unwrap();
    let smtp = opngw_proxy::mail::SmtpServer::bind(
        &smtp_config,
        &tls,
        Arc::new(Edge(h.state.clone())),
        Arc::new(checker),
    )
    .await
    .unwrap();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(smtp.serve(stopped));

    // An application with an email binding and its environment's token.
    let manifest = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  mail: { kind: email }\n";
    let application = Uuid::now_v7();
    let now = clock::now();
    let audit = || AuditEntry::new(None, "test", "test");
    h.store
        .create_application(
            &Application {
                id: application,
                tenant_id: t,
                name: "shop".into(),
                manifest: manifest.into(),
                created_at: now,
                updated_at: now,
            },
            audit(),
        )
        .await
        .unwrap();
    h.store
        .create_app_deployment(
            &AppDeployment {
                id: Uuid::now_v7(),
                tenant_id: t,
                application_id: application,
                environment: "production".into(),
                manifest: manifest.into(),
                commit_sha: None,
                images: std::collections::BTreeMap::default(),
                releases: Vec::new(),
                services: Vec::new(),
                node_id: Uuid::now_v7(),
                status: DeploymentStatus::Succeeded,
                message: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            &[],
            audit(),
        )
        .await
        .unwrap();
    let vault = h.state.vault.clone().unwrap();
    let sealed = opngw_control::hosting::seal_secret(
        &vault,
        application,
        "production",
        "opngw-email-token",
        b"lab-token",
    )
    .unwrap();
    h.store
        .set_app_secret(
            application,
            "production",
            "opngw-email-token",
            &sealed,
            audit(),
        )
        .await
        .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/environments/{application}/production/email/mail/messages"
        ))
        .header("authorization", "Bearer lab-token")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "from": "noreply@example.com",
                "to": ["ok@lab.test", "nobody@lab.test"],
                "subject": "Lab delivery",
                "text": "Sent by opngw's own MTA.",
            })
            .to_string(),
        ))
        .unwrap();
    let response = api::email_bindings::router(h.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let sent: Value = serde_json::from_slice(&bytes).unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    println!("LAB message {id}");

    // The MX takes both (Postfix accepts unlisted recipients and bounces them later).
    while email.deliver_due().await > 0 {}
    let (_, view) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages/{id}"),
        &Auth::Session(&h.owner),
        None,
    )
    .await;
    assert_eq!(view["status"], "sent", "{view}");
    let stats = mta.stats();
    println!(
        "LAB mta delivered={} tls={} plain={}",
        stats.delivered, stats.tls_sessions, stats.plaintext_sessions
    );
    assert_eq!(stats.delivered, 2);
    assert_eq!(stats.tls_sessions, 1, "Postfix offers STARTTLS");

    // The DSN arrives at bounce-<id>@opngw-bounce.example.com through the edge.
    let mut bounced = false;
    for _ in 0..120 {
        let events = events_of(&h, &id).await;
        if events
            .iter()
            .any(|(k, r, _)| k == "bounced" && r == "nobody@lab.test")
        {
            println!("LAB events {events:?}");
            assert!(
                events
                    .iter()
                    .any(|(k, r, _)| k == "delivered" && r == "ok@lab.test")
            );
            bounced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(bounced, "no bounce came back");
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/suppressions"),
        &Auth::Session(&h.owner),
        None,
    )
    .await;
    assert_eq!(
        list["suppressions"][0]["address"], "nobody@lab.test",
        "{list}"
    );
    assert_eq!(list["suppressions"][0]["reason"], "hard_bounce");
    println!("LAB suppression {}", list["suppressions"][0]);
    mta.close_idle().await;
}
