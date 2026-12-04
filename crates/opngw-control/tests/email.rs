//! Email sending (M22, ADR-0108) over HTTP: a sending domain with its DNS plan and verification,
//! sending keys bound to From addresses, the send API with idempotency keys, rate and queue
//! limits, and delivery through a relay with DKIM signatures, retries and failures. The relay is
//! a recorder; `mailpit_receives_signed_mail` uses a running Mailpit (127.0.0.1:1025) if there is
//! one.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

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
    let store = Arc::new(SqliteStore::open("sqlite::memory:").await.unwrap());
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
        Arc::new(Email::new(
            config,
            store.clone(),
            vault.clone(),
            dns.clone(),
            transport,
        ))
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
            setup_token: Mutex::new(None),
            origin: ORIGIN.into(),
            tenant_origin: ORIGIN.into(),
            surface,
            sessions: SessionConfig::default(),
            registry: None,
            registry_store: store.clone(),
            apps: apps.clone(),
            updates: updates.clone(),
        })
    };
    Harness {
        app: api::router(state(Surface::Tenant)),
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
    assert_eq!(checked["records"][3]["status"], "exists");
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
    let relay = Arc::new(opngw_control::mail::Relay::new(&settings.relay, "localhost").unwrap());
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
