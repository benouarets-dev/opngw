//! Email routing (M26, ADR-0111): routing domains with their MX check, rules with catch-all and
//! subaddressing, destination addresses confirmed through a verification mail of the send
//! queue, forwarding with SRS, bounces, DMARC rejections, `email()` handlers through a stand-in
//! invoker, the activity log and metrics, and SMTP sessions of an edge listener that reach the
//! routing. The relay is a recorder.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{Organization, Surface, Tenant, User};
use opngw_control::domains::StaticDns;
use opngw_control::email::routing::{self, Invoker, Routing, Target};
use opngw_control::email::{Email, EmailConfig};
use opngw_control::invoke::Answer;
use opngw_control::mail::{RawRecorder, SendError};
use opngw_control::store::{
    Application, ApplicationStore, Bootstrap, Session, SqliteStore, Store, StoredPasskey,
};
use opngw_control::sync::{Signer, SyncHub};
use opngw_proto::mail::{AuthResults, InboundMessage, RecipientRequest};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

const ORIGIN: &str = "http://localhost:3000";
const MX: &str = "mx1.opngw.test";

/// Answers `email()` calls in order and keeps what it was given.
#[derive(Debug, Default)]
struct FakeInvoker {
    calls: Mutex<Vec<(Target, Value)>>,
    answers: Mutex<Vec<Answer>>,
}

impl FakeInvoker {
    fn answer(&self, status: u16, body: &Value) {
        self.answers.lock().unwrap().push(Answer {
            status: Some(status),
            body: if body.is_null() {
                Vec::new()
            } else {
                body.to_string().into_bytes()
            },
            error: None,
            duration_ms: 1,
        });
    }

    fn take(&self) -> Vec<(Target, Value)> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

impl Invoker for FakeInvoker {
    fn invoke(&self, target: &Target, body: Vec<u8>) -> routing::BoxFuture<'_, Answer> {
        let target = target.clone();
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((target, serde_json::from_slice(&body).unwrap()));
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                Answer {
                    status: Some(200),
                    body: Vec::new(),
                    error: None,
                    duration_ms: 1,
                }
            } else {
                answers.remove(0)
            }
        })
    }
}

struct Harness {
    app: Router,
    state: Arc<AppState>,
    store: Arc<SqliteStore>,
    tenant: Uuid,
    owner: String,
    dns: Arc<StaticDns>,
    email: Arc<Email>,
    relay: Arc<RawRecorder>,
    invoker: Arc<FakeInvoker>,
    zone: Arc<Zone>,
}

fn user(email: &str) -> User {
    User {
        id: Uuid::now_v7(),
        email: email.into(),
        display_name: email.split('@').next().unwrap().into(),
        super_admin: true,
        platform_admin: true,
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
                surface: Surface::Tenant,
                mfa: None,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

fn config() -> EmailConfig {
    let config: EmailConfig = toml::from_str(&format!(
        r#"
        spf = "include:spf.relay.example"
        [relay]
        host = "127.0.0.1"
        port = 1025
        security = "none"
        [routing]
        mx = ["{MX}"]
        "#
    ))
    .unwrap();
    config.check().unwrap();
    config
}

async fn harness() -> Harness {
    let store = Arc::new(SqliteStore::open_for_tests().await.unwrap());
    let admin = user("admin@example.com");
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
            passkey: passkey(admin.id),
            user: admin.clone(),
            organization: org,
            tenant,
        })
        .await
        .unwrap();
    let owner = session(&store, admin.id).await;
    let origin = Url::parse(ORIGIN).unwrap();
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap());
    let dns = Arc::new(StaticDns::default());
    let relay = Arc::new(RawRecorder::default());
    let invoker = Arc::new(FakeInvoker::default());
    let zone = Arc::new(Zone::default());
    let settings = config();
    let email = Arc::new(
        Email::new(
            settings.clone(),
            store.clone(),
            vault.clone(),
            dns.clone(),
            relay.clone(),
        )
        .with_routing(
            Routing::new(settings.routing.unwrap(), store.clone(), dns.clone())
                .with_invoker(invoker.clone()),
        )
        .with_record_api(zone.clone()),
    );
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
    let state = Arc::new(AppState {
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
        email: Some(email.clone()),
        scim: store.clone(),
        oidc: opngw_control::sso::oidc::Client::default(),
        dns: dns.clone(),
        vault: Some(vault),
        pki_public_url: None,
        signer: Arc::new(Signer::ephemeral()),
        hub: Arc::new(SyncHub::new(None)),
        store: store.clone(),
        webauthn: WebauthnBuilder::new("localhost", &origin)
            .unwrap()
            .build()
            .unwrap(),
        ceremonies: Ceremonies::default(),
        origin: ORIGIN.into(),
        tenant_origin: ORIGIN.into(),
        surface: Surface::Tenant,
        sessions: SessionConfig::default(),
        organizations: opngw_control::config::OrganizationsConfig::default(),
        registry: None,
        registry_store: store.clone(),
        apps,
        updates: Arc::new(opngw_control::updates::Updates::new(None, store.clone())),
    });
    Harness {
        app: api::router(state.clone()),
        state,
        store,
        tenant: tenant_id,
        owner,
        dns,
        email,
        relay,
        invoker,
        zone,
    }
}

async fn call(h: &Harness, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    request(h, method, path, Some(&h.owner), body).await
}

async fn request(
    h: &Harness,
    method: &str,
    path: &str,
    session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(s) = session {
        request = request.header(header::COOKIE, format!("{SESSION_COOKIE}={s}"));
        if method != "GET" {
            request = request.header(header::ORIGIN, ORIGIN);
        }
    }
    let request = match body {
        Some(b) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Adds `domain` as a sending domain and verifies it with its records in the fake DNS.
async fn verified_domain(h: &Harness, domain: &str) -> Value {
    let t = h.tenant;
    let (status, added) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        Some(json!({ "domain": domain })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    for record in added["records"].as_array().unwrap() {
        if record["type"] == "TXT" && record["purpose"] != "dmarc" {
            h.dns.set(
                record["name"].as_str().unwrap(),
                &[record["value"].as_str().unwrap()],
            );
        }
    }
    let (status, verified) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains/{domain}/verify"),
        None,
    )
    .await;
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(status, StatusCode::OK);
    verified
}

/// Routing for `example.com` with a verified destination `me@inbox.example`.
async fn routed(h: &Harness) {
    let t = h.tenant;
    verified_domain(h, "example.com").await;
    let (status, _) = call(
        h,
        "PUT",
        &format!("/api/v1/tenants/{t}/email/routing/domains/example.com"),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = destination(h, "Me@Inbox.example").await;
    let (status, confirmed) = request(
        h,
        "POST",
        "/api/v1/email/destinations/confirm",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
}

/// Adds a destination and returns the token of its verification mail (sent through the queue).
async fn destination(h: &Harness, address: &str) -> String {
    let t = h.tenant;
    let (status, added) = call(
        h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/routing/destinations"),
        Some(json!({ "address": address })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["status"], "pending");
    assert!(h.email.deliver_due().await >= 1);
    let sent = h.relay.take();
    let mail = sent
        .iter()
        .find(|m| m.to == vec![address.to_ascii_lowercase()])
        .unwrap();
    let raw = String::from_utf8(mail.data.clone()).unwrap();
    assert!(raw.contains("From: opngw <opngw-verify@"), "{raw}");
    assert!(raw.contains("DKIM-Signature:"), "signed like any sent mail");
    let text = mail_parser::MessageParser::default()
        .parse(&mail.data)
        .unwrap()
        .body_text(0)
        .unwrap()
        .into_owned();
    assert!(
        text.contains(&format!("{ORIGIN}/email/confirm?token=")),
        "{text}"
    );
    let start = text.find("/email/confirm?token=").unwrap() + "/email/confirm?token=".len();
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

fn pass() -> AuthResults {
    AuthResults {
        spf: "pass".into(),
        dkim: "pass".into(),
        dkim_domains: vec!["sender.example".into()],
        dmarc: "pass".into(),
        dmarc_policy: "reject".into(),
        from_domain: "sender.example".into(),
    }
}

fn inbound(mail_from: &str, recipients: &[&str], raw: &str, auth: AuthResults) -> InboundMessage {
    InboundMessage {
        id: "Q1".into(),
        mail_from: mail_from.into(),
        recipients: recipients.iter().map(|r| (*r).to_owned()).collect(),
        client_ip: "192.0.2.10".into(),
        helo: "mail.sender.example".into(),
        tls: true,
        auth: Some(auth),
        raw: raw.as_bytes().to_vec(),
    }
}

const RAW: &str = "Received: from mail.sender.example\r\nFrom: Alice <alice@sender.example>\r\nTo: info@example.com\r\nSubject: Order 42\r\nMessage-ID: <m42@sender.example>\r\n\r\nPlease ship it.\r\n";

async fn ask(h: &Harness, recipient: &str) -> (u32, String) {
    let verdict = routing::recipient(
        &h.state,
        RecipientRequest {
            mail_from: "alice@sender.example".into(),
            recipient: recipient.into(),
            client_ip: "192.0.2.10".into(),
        },
    )
    .await;
    (verdict.code, verdict.enhanced)
}

fn codes(outcome: &opngw_proto::mail::DeliverResponse) -> Vec<u32> {
    outcome
        .recipients
        .iter()
        .map(|r| r.verdict.as_ref().unwrap().code)
        .collect()
}

#[tokio::test]
async fn domains_rules_and_destinations() {
    let h = harness().await;
    let t = h.tenant;
    verified_domain(&h, "example.com").await;

    // Every sending domain is listed; routing is off until enabled.
    let (status, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/domains"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let domain = &list["domains"][0];
    assert_eq!(domain["status"], "disabled");
    assert_eq!(domain["verification"], "verified");
    let purposes: Vec<&str> = domain["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["purpose"].as_str().unwrap())
        .collect();
    assert_eq!(purposes, vec!["routing_mx", "routing_bounce_mx"]);
    assert_eq!(domain["records"][0]["name"], "example.com");
    assert_eq!(domain["records"][0]["value"], MX);
    assert_eq!(domain["records"][1]["name"], "opngw-bounce.example.com");

    // Only verified sending domains receive mail.
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/domains"),
        Some(json!({ "domain": "pending.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = call(
        &h,
        "PUT",
        &format!("/api/v1/tenants/{t}/email/routing/domains/pending.example"),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("domain_not_verified")
        )
    );

    // A destination needs a verified routing domain to be sent from.
    let (status, body) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/routing/destinations"),
        Some(json!({ "address": "me@inbox.example" })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("no_routing_domain"))
    );

    let (status, enabled) = call(
        &h,
        "PUT",
        &format!("/api/v1/tenants/{t}/email/routing/domains/example.com"),
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(enabled["status"], "pending");
    assert_eq!(enabled["subaddressing"], true);

    // MX check: another provider's host next to ours splits the mail.
    h.dns.set(
        "mx:example.com",
        &[&format!("10 {MX}"), "20 aspmx.l.google.com"],
    );
    let (_, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/routing/domains/example.com/verify"),
        None,
    )
    .await;
    assert_eq!(checked["status"], "pending");
    assert_eq!(checked["records"][0]["status"], "conflict", "{checked}");
    assert!(
        checked["records"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("aspmx.l.google.com")
    );
    assert_eq!(checked["records"][1]["status"], "missing");
    h.dns.set("mx:example.com", &[&format!("10 {MX}")]);
    let (_, checked) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/routing/domains/example.com/verify"),
        None,
    )
    .await;
    assert_eq!(checked["status"], "active", "{checked}");
    // The sending domain's plan shows the routing records too.
    let (_, plan) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains/example.com"),
        None,
    )
    .await;
    assert!(
        plan["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["purpose"] == "routing_mx" && r["status"] == "ok"),
        "{plan}"
    );

    // Destinations: confirmed with the token of the verification mail.
    let token = destination(&h, "me@inbox.example").await;
    let (status, shown) = request(
        &h,
        "GET",
        &format!("/api/v1/email/destinations/confirm?token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, shown["status"].as_str()),
        (StatusCode::OK, Some("pending"))
    );
    assert_eq!(shown["address"], "me@inbox.example");
    let (status, _) = request(
        &h,
        "POST",
        "/api/v1/email/destinations/confirm",
        None,
        Some(json!({ "token": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, done) = request(
        &h,
        "POST",
        "/api/v1/email/destinations/confirm",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(
        (status, done["status"].as_str()),
        (StatusCode::OK, Some("verified"))
    );
    let (status, _) = request(
        &h,
        "POST",
        "/api/v1/email/destinations/confirm",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a link works once");
    let (status, _) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/routing/destinations"),
        Some(json!({ "address": "ME@inbox.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let _ = destination(&h, "later@inbox.example").await;
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/destinations"),
        None,
    )
    .await;
    assert_eq!(list["total"], 2);
    let later = list["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["address"] == "later@inbox.example")
        .unwrap()
        .clone();
    let me = list["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["address"] == "me@inbox.example")
        .unwrap()
        .clone();
    let (status, _) = call(
        &h,
        "POST",
        &format!(
            "/api/v1/tenants/{t}/email/routing/destinations/{}/resend",
            me["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "verified already");
    let (status, _) = call(
        &h,
        "POST",
        &format!(
            "/api/v1/tenants/{t}/email/routing/destinations/{}/resend",
            later["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "once a minute");

    // Rules.
    let rules = format!("/api/v1/tenants/{t}/email/routing/rules");
    let (status, body) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "info", "action": "forward", "destinations": ["stranger@inbox.example"] }))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("unknown_destination")
        )
    );
    let (status, info) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "Info", "name": "Info", "action": "forward", "destinations": ["me@inbox.example"] }))).await;
    assert_eq!(status, StatusCode::CREATED, "{info}");
    assert_eq!(info["address"], "info@example.com");
    let (status, _) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "info", "action": "drop" }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "one rule per address");
    let (status, _) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "sales", "action": "forward", "destinations": ["later@inbox.example"] }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, all) = call(
        &h,
        "POST",
        &rules,
        Some(json!({ "domain": "example.com", "match": "catch_all", "action": "drop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(all["address"], "*@example.com");
    let (status, _) = call(
        &h,
        "POST",
        &rules,
        Some(json!({ "domain": "example.com", "match": "catch_all", "action": "drop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "one catch-all");
    let (status, body) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "app", "action": "worker", "worker": { "application_id": Uuid::now_v7(), "environment": "production", "component": "web" } }))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("unknown_application")
        )
    );
    let (status, body) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "a b", "action": "drop" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Recipients: the address, a subaddress, the catch-all, nothing for other domains.
    assert_eq!(ask(&h, "info@example.com").await.0, 250);
    assert_eq!(ask(&h, "INFO+newsletter@example.com").await.0, 250);
    assert_eq!(ask(&h, "anyone@example.com").await.0, 250);
    assert_eq!(
        ask(&h, "info@elsewhere.example").await,
        (550, "5.7.1".into())
    );
    // Pending destinations receive nothing yet.
    assert_eq!(ask(&h, "sales@example.com").await, (451, "4.7.1".into()));
    // Without the catch-all, unknown addresses are rejected and logged.
    let all_id = all["id"].as_str().unwrap();
    let (status, _) = call(&h, "PUT", &format!("{rules}/{all_id}"), Some(json!({ "domain": "example.com", "match": "catch_all", "enabled": false, "action": "drop" }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ask(&h, "anyone@example.com").await, (550, "5.1.1".into()));
    // Without subaddressing, `info+tag` is an address of its own.
    let (status, _) = call(
        &h,
        "PUT",
        &format!("/api/v1/tenants/{t}/email/routing/domains/example.com"),
        Some(json!({ "enabled": true, "subaddressing": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ask(&h, "info+newsletter@example.com").await.0, 550);
    let (_, list) = call(&h, "GET", &format!("{rules}?domain=example.com"), None).await;
    assert_eq!(list["total"], 3);
    let (status, _) = call(&h, "DELETE", &format!("{rules}/{all_id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=rejected"),
        None,
    )
    .await;
    assert_eq!(log["total"], 2, "{log}");
    assert_eq!(log["events"][0]["detail"], "no rule for the address");
    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=failed"),
        None,
    )
    .await;
    assert_eq!(log["events"][0]["recipient"], "sales@example.com");
}

#[tokio::test]
async fn forwarding_with_srs_bounces_and_dmarc() {
    let h = harness().await;
    let t = h.tenant;
    routed(&h).await;
    let rules = format!("/api/v1/tenants/{t}/email/routing/rules");
    let (status, _) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "info", "action": "forward", "destinations": ["me@inbox.example"] }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(&h, "POST", &rules, Some(json!({ "domain": "example.com", "match": "address", "local_part": "spam", "action": "drop" }))).await;
    assert_eq!(status, StatusCode::CREATED);

    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["info@example.com", "nobody@example.com", "spam@example.com"],
            RAW,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250, 550, 250]);
    let sent = h.relay.take();
    assert_eq!(sent.len(), 1, "dropped and rejected mail goes nowhere");
    let forwarded = &sent[0];
    assert_eq!(forwarded.to, vec!["me@inbox.example"]);
    assert_eq!(forwarded.data, RAW.as_bytes(), "the bytes as received");
    let (local, domain) = forwarded.from.rsplit_once('@').unwrap();
    assert_eq!(domain, "opngw-bounce.example.com");
    assert!(
        local.starts_with("SRS0=") && local.ends_with("=sender.example=alice"),
        "{local}"
    );

    // A bounce to the SRS address goes back to the original sender with the null sender.
    let srs = forwarded.from.clone();
    assert_eq!(ask(&h, &srs).await.0, 250);
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "",
            &[&srs],
            "Subject: Undelivered\r\n\r\nbounce\r\n",
            AuthResults::default(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let bounced = h.relay.take();
    assert_eq!(bounced[0].from, "");
    assert_eq!(bounced[0].to, vec!["alice@sender.example"]);
    // A forged SRS address is unknown.
    let forged = srs.replacen("sender.example", "victim.example", 1);
    assert_eq!(ask(&h, &forged).await.0, 550);
    assert_eq!(ask(&h, "postmaster@opngw-bounce.example.com").await.0, 550);

    // DMARC: p=reject failures are rejected, quarantine is delivered and noted.
    let mut failed = pass();
    failed.dmarc = "fail".into();
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["info@example.com"],
            RAW,
            failed.clone(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![550]);
    assert!(
        outcome.recipients[0]
            .verdict
            .as_ref()
            .unwrap()
            .message
            .contains("DMARC policy of sender.example")
    );
    assert!(h.relay.take().is_empty());
    failed.dmarc_policy = "quarantine".into();
    let outcome = routing::deliver(
        &h.state,
        inbound("alice@sender.example", &["info@example.com"], RAW, failed),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    assert_eq!(h.relay.take().len(), 1);

    // The relay's answers decide: temporary → 451 (the sender retries), permanent → 550.
    h.relay.fail(vec![SendError {
        message: "421 try later".into(),
        permanent: false,
    }]);
    let outcome = routing::deliver(
        &h.state,
        inbound("alice@sender.example", &["info@example.com"], RAW, pass()),
    )
    .await;
    assert_eq!(codes(&outcome), vec![451]);
    h.relay.fail(vec![SendError {
        message: "550 no such mailbox".into(),
        permanent: true,
    }]);
    let outcome = routing::deliver(
        &h.state,
        inbound("alice@sender.example", &["info@example.com"], RAW, pass()),
    )
    .await;
    assert_eq!(codes(&outcome), vec![550]);

    // Activity: one entry per recipient, never the subject or the body.
    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?limit=200"),
        None,
    )
    .await;
    let events = log["events"].as_array().unwrap();
    let text = log.to_string();
    assert!(
        !text.contains("Order 42") && !text.contains("ship it"),
        "{text}"
    );
    let count = |o: &str| events.iter().filter(|e| e["outcome"] == o).count();
    assert_eq!(count("forwarded"), 2);
    assert_eq!(count("dropped"), 1);
    assert_eq!(count("bounced"), 1);
    assert_eq!(
        count("rejected"),
        4,
        "nobody@, the forged SRS address, postmaster@ at the return path and the DMARC rejection"
    );
    assert_eq!(count("failed"), 2);
    let quarantined = events
        .iter()
        .find(|e| e["detail"] == "dmarc=fail p=quarantine")
        .unwrap();
    assert_eq!(quarantined["outcome"], "forwarded");
    assert_eq!(quarantined["spf"], "pass");
    assert_eq!(quarantined["tls"], true);
    let (_, filtered) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=bounced&domain=example.com"),
        None,
    )
    .await;
    assert_eq!(filtered["total"], 1);
    let (status, _) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=lost"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, metrics) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/metrics?days=3"),
        None,
    )
    .await;
    assert_eq!(metrics["days"], 3);
    assert_eq!(metrics["totals"]["received"], 10);
    assert_eq!(metrics["totals"]["forwarded"], 2);
    assert_eq!(metrics["totals"]["rejected"], 4);
    let series = metrics["series"].as_array().unwrap();
    assert_eq!(series.len(), 3);
    assert_eq!(series[2]["received"], 10, "today is last");
    assert_eq!(series[0]["received"], 0);
}

#[tokio::test]
async fn applications_handle_mail() {
    let h = harness().await;
    let t = h.tenant;
    routed(&h).await;
    let app = Application {
        id: Uuid::now_v7(),
        tenant_id: t,
        name: "shop".into(),
        manifest: "version: 1\nname: shop\n".into(),
        created_at: clock::now(),
        updated_at: clock::now(),
    };
    h.store
        .create_application(&app, AuditEntry::new(None, "application.create", "test"))
        .await
        .unwrap();
    let (status, rule) = call(&h, "POST", &format!("/api/v1/tenants/{t}/email/routing/rules"), Some(json!({ "domain": "example.com", "match": "address", "local_part": "orders", "action": "worker", "worker": { "application_id": app.id, "environment": "production", "component": "web" } }))).await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    assert_eq!(rule["worker"]["component"], "web");

    let multipart = "From: Alice <alice@sender.example>\r\nTo: orders+42@example.com\r\nSubject: Order 42\r\nMessage-ID: <m42@sender.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nPlease ship it.\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"order.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\n--b--\r\n";

    // setReject(reason).
    h.invoker.answer(
        200,
        &json!({ "reject": "Unknown order\r\nInjected: header" }),
    );
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders+42@example.com"],
            multipart,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![550]);
    assert_eq!(
        outcome.recipients[0].verdict.as_ref().unwrap().message,
        "Unknown orderInjected: header"
    );
    let calls = h.invoker.take();

    // No `email()` export (501) is a configuration error: a permanent failure, not a retry.
    h.invoker.answer(501, &json!({ "error": "no_handler" }));
    let missing = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders+42@example.com"],
            multipart,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&missing), vec![550]);
    h.invoker.take();

    let (target, body) = &calls[0];
    assert_eq!(target.application_id, app.id);
    assert_eq!(target.component, "web");
    assert_eq!(body["version"], 1);
    assert_eq!(body["from"], "alice@sender.example");
    assert_eq!(body["to"], "orders+42@example.com");
    assert_eq!(body["domain"], "example.com");
    assert_eq!(body["subject"], "Order 42");
    assert_eq!(body["message_id"], "<m42@sender.example>");
    assert_eq!(body["text"], "Please ship it.");
    assert_eq!(body["attachments"][0]["filename"], "order.pdf");
    assert_eq!(body["attachments"][0]["content_type"], "application/pdf");
    assert_eq!(body["attachments"][0]["size"], 6);
    assert_eq!(body["auth"]["dmarc"], "pass");
    assert_eq!(body["truncated"], false);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body["raw"].as_str().unwrap())
        .unwrap();
    assert_eq!(raw, multipart.as_bytes());
    assert!(
        body["headers"]
            .as_array()
            .unwrap()
            .contains(&json!(["Subject", "Order 42"]))
    );

    // forward() to a verified destination with an extra header, and reply() to the sender.
    h.invoker.answer(200, &json!({
        "forward": [{ "to": "me@inbox.example", "headers": { "X-Ticket": "42", "Bcc": "x@evil.example" } }, { "to": "stranger@inbox.example" }],
        "reply": [{ "text": "Your order ships tomorrow." }],
    }));
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders+42@example.com"],
            multipart,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let forwarded = h.relay.take();
    assert_eq!(forwarded.len(), 1, "only verified destinations");
    let text = String::from_utf8(forwarded[0].data.clone()).unwrap();
    assert!(text.starts_with("X-Ticket: 42\r\nFrom: Alice"), "{text}");
    assert!(!text.contains("x@evil.example"));
    assert!(forwarded[0].from.starts_with("SRS0="));
    // The reply is queued like any sent message: From the address, to the sender only.
    let (_, sent) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages"),
        None,
    )
    .await;
    let reply = sent["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["from"] == "orders+42@example.com")
        .unwrap()
        .clone();
    assert_eq!(reply["recipients"], json!(["alice@sender.example"]));
    assert!(h.email.deliver_due().await >= 1);
    let replies = h.relay.take();
    let reply = replies
        .iter()
        .find(|m| m.to == vec!["alice@sender.example".to_owned()])
        .unwrap();
    let text = String::from_utf8(reply.data.clone()).unwrap();
    assert!(text.contains("Subject: Re: Order 42"), "{text}");
    assert!(text.contains("In-Reply-To: <m42@sender.example>"), "{text}");
    assert!(text.contains("DKIM-Signature:"));
    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=handled"),
        None,
    )
    .await;
    let detail = log["events"][0]["detail"].as_str().unwrap();
    assert!(detail.contains("forwarded to me@inbox.example"), "{detail}");
    assert!(
        detail.contains("stranger@inbox.example refused"),
        "{detail}"
    );
    assert!(detail.contains("header Bcc not added"), "{detail}");
    assert!(detail.contains("reply queued"), "{detail}");

    // No replies to bounces or automatic mail.
    h.invoker
        .answer(200, &json!({ "reply": [{ "text": "x" }] }));
    let auto = multipart.replacen("Subject:", "Auto-Submitted: auto-replied\r\nSubject:", 1);
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders@example.com"],
            &auto,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=handled"),
        None,
    )
    .await;
    assert!(
        log["events"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("sent automatically")
    );

    // A failing handler is a temporary failure; the sender retries.
    h.invoker.answer(500, &json!({ "error": "boom" }));
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders@example.com"],
            multipart,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![451]);
    h.invoker.answer(200, &json!("not an object"));
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders@example.com"],
            multipart,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![451]);

    // Messages larger than the invocation limit are refused for applications.
    let big = format!("Subject: big\r\n\r\n{}\r\n", "x".repeat(1024 * 1024));
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders@example.com"],
            &big,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![552]);
    // Between 768 KiB and 1 MiB, the parsed bodies are left out.
    h.invoker.take();
    let medium = format!("Subject: medium\r\n\r\n{}\r\n", "y".repeat(600 * 1024));
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["orders@example.com"],
            &medium,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let calls = h.invoker.take();
    assert_eq!(calls[0].1["truncated"], true);
    assert!(calls[0].1.get("text").is_none());

    let (_, metrics) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/metrics"),
        None,
    )
    .await;
    assert_eq!(metrics["days"], 7);
    assert_eq!(metrics["totals"]["handled"], 3);
    assert_eq!(metrics["totals"]["rejected"], 2);
    assert_eq!(metrics["totals"]["failed"], 3);
}

/// The edge's listener in front of the routing (without the gRPC hop).
#[derive(Debug)]
struct Direct(Arc<AppState>);

impl opngw_proxy::mail::Inbound for Direct {
    fn recipient(
        &self,
        request: RecipientRequest,
    ) -> opngw_proxy::mail::BoxFuture<'_, Result<opngw_proto::mail::Verdict, String>> {
        Box::pin(async move { Ok(routing::recipient(&self.0, request).await) })
    }

    fn deliver(
        &self,
        message: InboundMessage,
    ) -> opngw_proxy::mail::BoxFuture<'_, Result<opngw_proto::mail::DeliverResponse, String>> {
        Box::pin(async move { Ok(routing::deliver(&self.0, message).await) })
    }
}

#[tokio::test]
async fn smtp_sessions_reach_the_routing() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let h = harness().await;
    let t = h.tenant;
    routed(&h).await;
    let (status, _) = call(&h, "POST", &format!("/api/v1/tenants/{t}/email/routing/rules"), Some(json!({ "domain": "example.com", "match": "address", "local_part": "info", "action": "forward", "destinations": ["me@inbox.example"] }))).await;
    assert_eq!(status, StatusCode::CREATED);

    let config = opngw_core::config::SmtpConfig {
        address: "127.0.0.1:0".into(),
        hostname: MX.into(),
        max_message_bytes: 25 * 1024 * 1024,
        max_recipients: 50,
        messages_per_minute_per_ip: 30,
        max_connections: 8,
        max_connections_per_ip: 8,
        require_tls: false,
        dnsbl: Vec::new(),
    };
    let key = rcgen::generate_simple_self_signed(vec![MX.to_owned()]).unwrap();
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
    let checker = opngw_proxy::mail::auth::Checker::offline(MX).unwrap();
    checker
        .add_txt("sender.example", "v=spf1 ip4:127.0.0.1 -all")
        .unwrap();
    let smtp = opngw_proxy::mail::SmtpServer::bind(
        &config,
        &tls,
        Arc::new(Direct(h.state.clone())),
        Arc::new(checker),
    )
    .await
    .unwrap();
    let address = smtp.local_addr().unwrap();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(smtp.serve(stopped));

    let mut c = BufReader::new(tokio::net::TcpStream::connect(address).await.unwrap());
    let mut exchange = async |line: &str| {
        if !line.is_empty() {
            c.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
        let mut all = String::new();
        loop {
            let mut reply = String::new();
            c.read_line(&mut reply).await.unwrap();
            all.push_str(&reply);
            if reply.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    };
    assert!(exchange("").await.starts_with("220 "));
    assert!(
        exchange("EHLO mail.sender.example\r\n")
            .await
            .starts_with("250-")
    );
    assert!(
        exchange("MAIL FROM:<alice@sender.example>\r\n")
            .await
            .starts_with("250 ")
    );
    assert!(
        exchange("RCPT TO:<nobody@example.com>\r\n")
            .await
            .starts_with("550 5.1.1")
    );
    assert!(
        exchange("RCPT TO:<someone@gmail.example>\r\n")
            .await
            .starts_with("550 5.7.1"),
        "no open relay"
    );
    assert!(
        exchange("RCPT TO:<Info@example.com>\r\n")
            .await
            .starts_with("250 ")
    );
    assert!(exchange("DATA\r\n").await.starts_with("354 "));
    let answer =
        exchange("From: Alice <alice@sender.example>\r\nSubject: hi\r\n\r\nhello\r\n.\r\n").await;
    assert!(answer.starts_with("250 2.0.0"), "{answer}");
    assert!(exchange("QUIT\r\n").await.starts_with("221 "));

    let sent = h.relay.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, vec!["me@inbox.example"]);
    let text = String::from_utf8(sent[0].data.clone()).unwrap();
    assert!(text.starts_with("Received: from mail.sender.example ([127.0.0.1])\r\n\tby mx1.opngw.test (opngw) with ESMTP id "), "{text}");
    assert!(text.contains("spf=pass"), "{text}");
    let (_, log) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/routing/activity?outcome=forwarded"),
        None,
    )
    .await;
    assert_eq!(log["events"][0]["spf"], "pass");
    assert_eq!(log["events"][0]["dkim"], "none");
    assert_eq!(log["events"][0]["tls"], false);
}

#[tokio::test]
async fn the_mail_service_wants_an_edge_token() {
    use opngw_proto::mail::mail_server::Mail as _;
    let h = harness().await;
    let service = opngw_control::email::service::MailService::new(h.store.clone(), h.state.clone());
    let request = tonic::Request::new(RecipientRequest {
        mail_from: String::new(),
        recipient: "info@example.com".into(),
        client_ip: "192.0.2.1".into(),
    });
    let status = service.recipient(request).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    let mut request = tonic::Request::new(RecipientRequest::default());
    request
        .metadata_mut()
        .insert("authorization", "Bearer nope".parse().unwrap());
    let status = service.recipient(request).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);

    // Edges and gateways (single-host installations, ADR-0157) may ask; other roles may not.
    for (role, allowed) in [
        (opngw_core::NodeRole::Edge, true),
        (opngw_core::NodeRole::Gateway, true),
        (opngw_core::NodeRole::Runner, false),
    ] {
        let secret = format!("node-token-{}", role.as_str());
        let node = opngw_control::gateway::Node {
            id: uuid::Uuid::now_v7(),
            name: format!("{}-1", role.as_str()),
            role,
            created_at: clock::now(),
            last_seen_at: None,
            software_version: None,
            reported_version: None,
            report_ok: None,
            report_error: None,
            region: Some("eu".into()),
            approved: true,
            rotate_requested: false,
            token_issued_at: clock::now(),
        };
        opngw_control::store::ConfigStore::create_node(
            &*h.store,
            &node,
            &opngw_control::auth::hash_token(&secret),
            AuditEntry::new(None, "node.join", format!("node:{}", node.id)),
        )
        .await
        .unwrap();
        let mut request = tonic::Request::new(RecipientRequest {
            mail_from: String::new(),
            recipient: "info@example.com".into(),
            client_ip: "192.0.2.1".into(),
        });
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {secret}").parse().unwrap());
        match service.recipient(request).await {
            Ok(verdict) => assert!(allowed, "{role:?} got {verdict:?}"),
            Err(status) => {
                assert!(!allowed, "{role:?}: {status:?}");
                assert_eq!(status.code(), tonic::Code::PermissionDenied);
            }
        }
    }
}

/// A zone whose mail Microsoft 365 receives (an anonymised copy of a real zone).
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
        ],
    );
    dns.set("_dmarc.contoso.example", &["v=DMARC1; p=reject;"]);
    dns.set(
        "cname:autodiscover.contoso.example",
        &["autodiscover.outlook.com"],
    );
    dns.set(
        "mx:cf-bounce.contoso.example",
        &["10 route1.mx.cloudflare.net"],
    );
}

#[tokio::test]
async fn routing_next_to_another_provider_uses_a_subdomain() {
    let h = harness().await;
    let t = h.tenant;
    microsoft_365_zone(&h.dns);
    // `mail` is in use already; the suggestion skips it.
    h.dns.set("mail.contoso.example", &["v=spf1 -all"]);
    verified_domain(&h, "contoso.example").await;
    let path = format!("/api/v1/tenants/{t}/email/routing/domains/contoso.example");

    let (status, view) = call(&h, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        view["foreign_mx"],
        json!(["contoso-example.mail.protection.outlook.com"])
    );
    assert_eq!(view["suggested_subdomain"], "in");
    assert_eq!(view["address_domain"], "contoso.example");

    // The apex receives through Microsoft 365: routing there needs the explicit opt-in.
    let (status, refused) = call(&h, "PUT", &path, Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "foreign_mx");
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("in.contoso.example"),
        "{refused}"
    );

    // On a subdomain: MX records only there (and the bounce MX on opngw's return path).
    let (status, routed) = call(
        &h,
        "PUT",
        &path,
        Some(json!({ "enabled": true, "subdomain": "in" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{routed}");
    assert_eq!(routed["address_domain"], "in.contoso.example");
    assert_eq!(routed["subdomain"], "in");
    assert_eq!(routed["takeover_apex"], false);
    assert!(routed["warning"].is_null());
    let records: Vec<(&str, &str)> = routed["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["purpose"].as_str().unwrap(), r["name"].as_str().unwrap()))
        .collect();
    assert_eq!(
        records,
        [
            ("routing_mx", "in.contoso.example"),
            ("routing_bounce_mx", "opngw-bounce.contoso.example"),
        ]
    );
    // The sending domain's plan shows the same records, and never one at the apex.
    let (_, sending) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/domains/contoso.example"),
        None,
    )
    .await;
    assert!(
        sending["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["name"] != "contoso.example"),
        "{sending}"
    );

    // Rules live at the subdomain; either name finds the routing domain.
    let rules = format!("/api/v1/tenants/{t}/email/routing/rules");
    let token = destination(&h, "me@inbox.example").await;
    let (status, _) = request(
        &h,
        "POST",
        "/api/v1/email/destinations/confirm",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, rule) = call(&h, "POST", &rules, Some(json!({ "domain": "in.contoso.example", "match": "address", "local_part": "info", "action": "forward", "destinations": ["me@inbox.example"] }))).await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    assert_eq!(rule["address"], "info@in.contoso.example");
    let (status, rule) = call(
        &h,
        "POST",
        &rules,
        Some(json!({ "domain": "contoso.example", "match": "catch_all", "action": "drop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    assert_eq!(rule["domain"], "in.contoso.example");

    // Mail for the subdomain is routed; the apex stays Microsoft 365's.
    assert_eq!(ask(&h, "info@in.contoso.example").await.0, 250);
    assert_eq!(ask(&h, "info@contoso.example").await.0, 550);
    let outcome = routing::deliver(
        &h.state,
        inbound(
            "alice@sender.example",
            &["info@in.contoso.example"],
            RAW,
            pass(),
        ),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let sent = h.relay.take();
    let (local, bounce) = sent[0].from.rsplit_once('@').unwrap();
    assert!(local.starts_with("SRS0="), "{local}");
    assert_eq!(
        bounce, "opngw-bounce.contoso.example",
        "the sending domain's return path"
    );
    // Bounces to that address find the routing domain through its sending domain.
    let srs = sent[0].from.clone();
    assert_eq!(ask(&h, &srs).await.0, 250);

    // The MX check of the subdomain.
    h.dns.set("mx:in.contoso.example", &[&format!("10 {MX}")]);
    let (_, checked) = call(&h, "POST", &format!("{path}/verify"), None).await;
    assert_eq!(checked["status"], "active", "{checked}");

    // Taking the apex over is possible, explicitly, with a warning.
    let (status, apex) = call(
        &h,
        "PUT",
        &path,
        Some(json!({ "enabled": true, "subdomain": "", "takeover_apex": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{apex}");
    assert_eq!(apex["address_domain"], "contoso.example");
    assert_eq!(apex["takeover_apex"], true);
    assert_eq!(apex["status"], "pending", "a new name is checked again");
    assert!(
        apex["warning"]
            .as_str()
            .unwrap()
            .contains("mail.protection.outlook.com"),
        "{apex}"
    );
    assert_eq!(apex["records"][0]["name"], "contoso.example");
    // A later change without the flag keeps the choice; moving away drops it.
    let (_, kept) = call(&h, "PUT", &path, Some(json!({ "enabled": true }))).await;
    assert_eq!(kept["takeover_apex"], true, "{kept}");
    let (_, moved) = call(
        &h,
        "PUT",
        &path,
        Some(json!({ "enabled": true, "subdomain": "in" })),
    )
    .await;
    assert_eq!(moved["takeover_apex"], false, "{moved}");
    // The return path is not a routing subdomain.
    let (status, _) = call(
        &h,
        "PUT",
        &path,
        Some(json!({ "enabled": true, "subdomain": "opngw-bounce" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Bounces and complaints at a sent message's return path come back through the edges: events,
/// and a suppression for hard bounces and complaints (ADR-0108 §12).
#[tokio::test]
async fn reports_at_the_return_path_become_events_and_suppressions() {
    let h = harness().await;
    let t = h.tenant;
    verified_domain(&h, "example.com").await;
    let (status, sent) = call(
        &h,
        "POST",
        &format!("/api/v1/tenants/{t}/email/messages"),
        Some(json!({
            "from": "noreply@example.com",
            "to": ["gone@customer.example", "angry@customer.example"],
            "subject": "Hi", "text": "Hi",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    while h.email.deliver_due().await > 0 {}
    let out = h.relay.take();
    let bounce = out.last().unwrap().from.clone();
    let id: Uuid = sent["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        bounce,
        format!("bounce-{}@opngw-bounce.example.com", id.simple())
    );
    // Without a sent message there, the address does not exist.
    assert_eq!(
        ask(
            &h,
            &format!(
                "bounce-{}@opngw-bounce.example.com",
                Uuid::now_v7().simple()
            )
        )
        .await
        .0,
        550
    );
    assert_eq!(ask(&h, &bounce).await.0, 250);
    let dsn = "From: MAILER-DAEMON@mx.customer.example\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.customer.example\r\n\r\nFinal-Recipient: rfc822; gone@customer.example\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 no such user\r\n\r\n--b--\r\n";
    let outcome = routing::deliver(
        &h.state,
        inbound("", &[&bounce], dsn, AuthResults::default()),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    let arf = "Content-Type: multipart/report; report-type=feedback-report; boundary=x\r\n\r\n--x\r\nContent-Type: message/feedback-report\r\n\r\nFeedback-Type: abuse\r\nOriginal-Rcpt-To: angry@customer.example\r\n\r\n--x--\r\n";
    let outcome = routing::deliver(
        &h.state,
        inbound("", &[&bounce], arf, AuthResults::default()),
    )
    .await;
    assert_eq!(codes(&outcome), vec![250]);
    assert!(h.relay.take().is_empty(), "reports are not forwarded");

    let (_, events) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/messages/{id}/events"),
        None,
    )
    .await;
    let kinds: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["complained", "bounced", "sent", "queued"],
        "{events}"
    );
    let (_, list) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/suppressions"),
        None,
    )
    .await;
    let reasons: Vec<(&str, &str)> = list["suppressions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["address"].as_str().unwrap(),
                s["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        reasons.contains(&("gone@customer.example", "hard_bounce")),
        "{list}"
    );
    assert!(
        reasons.contains(&("angry@customer.example", "complaint")),
        "{list}"
    );
    let (_, metrics) = call(
        &h,
        "GET",
        &format!("/api/v1/tenants/{t}/email/metrics"),
        None,
    )
    .await;
    assert_eq!(metrics["totals"][0]["bounced"], 1, "{metrics}");
    assert_eq!(metrics["totals"][0]["bounce_rate"], 1.0);
}

/// A provider for automatic DNS that keeps records in memory.
#[derive(Default)]
struct Zone {
    records: Mutex<Vec<(String, opngw_control::dns::ExternalRecord)>>,
}

impl Zone {
    fn add(&self, name: &str, kind: &str, content: &str) {
        self.records.lock().unwrap().push((
            name.to_owned(),
            opngw_control::dns::ExternalRecord {
                id: Some(format!("foreign-{name}-{kind}")),
                kind: kind.to_owned(),
                content: content.to_owned(),
                comment: None,
                priority: None,
            },
        ));
    }

    fn snapshot(&self) -> Vec<(String, String, String)> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .map(|(n, r)| (n.clone(), r.kind.clone(), r.content.clone()))
            .collect()
    }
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
        _: &opngw_control::email::autodns::Desired,
        _: Uuid,
        _: &str,
        _: &str,
    ) -> Result<(), opngw_control::dns::ManagedMutationError> {
        Err(opngw_control::dns::ManagedMutationError::Conflict)
    }
}

/// The step `id` of an onboarding: its status and code.
fn onboarding_step(view: &Value, id: &str) -> (String, String) {
    let step = view["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap();
    (
        step["status"].as_str().unwrap().to_owned(),
        step["code"].as_str().unwrap_or_default().to_owned(),
    )
}

/// Makes the onboarding's records visible to lookups, as DNS would once they propagated.
fn propagate(dns: &StaticDns, view: &Value) {
    let mut mx = std::collections::BTreeMap::<String, Vec<String>>::new();
    for record in view["records"].as_array().unwrap() {
        let name = record["name"].as_str().unwrap();
        let value = record["value"].as_str().unwrap();
        match record["type"].as_str().unwrap() {
            "TXT" if record["purpose"] != "dmarc" => dns.set(name, &[value]),
            "MX" => mx
                .entry(name.to_owned())
                .or_default()
                .push(format!("{} {value}", record["priority"])),
            _ => {}
        }
    }
    for (name, hosts) in mx {
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
        dns.set(&format!("mx:{name}"), &hosts);
    }
}

/// Domain onboarding as one flow (ADR-0133): a domain next to Microsoft 365 gets its sending
/// records through the DNS provider, routing on a subdomain instead of the apex, one
/// verification for both; re-runs change nothing twice; manual DNS shows the records.
#[tokio::test]
async fn onboarding_runs_sending_and_routing_in_one_flow() {
    let h = harness().await;
    let t = h.tenant;
    microsoft_365_zone(&h.dns);
    // The zone at the DNS provider: Microsoft 365's records stay untouched.
    h.zone.add(
        "contoso.example",
        "MX",
        "contoso-example.mail.protection.outlook.com",
    );
    h.zone.add(
        "contoso.example",
        "TXT",
        "v=spf1 include:spf.protection.outlook.com -all",
    );
    let foreign = h.zone.snapshot();
    let provider = Uuid::now_v7();
    let path = format!("/api/v1/tenants/{t}/email/onboarding");
    let body = json!({
        "name": "contoso.example",
        "purpose": "both",
        "dns": "auto",
        "provider_id": provider,
    });

    // Added; sending records created; routing at the apex is refused, not proposed.
    let (status, view) = call(&h, "POST", &path, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    assert_eq!(view["status"], "action_required", "{view}");
    assert_eq!(onboarding_step(&view, "dns").0, "done", "{view}");
    assert_eq!(
        onboarding_step(&view, "routing"),
        ("action_required".to_owned(), "foreign_mx".to_owned())
    );
    assert_eq!(view["dns"]["mode"], "automatic");
    assert!(
        view["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["purpose"] != "routing_mx"),
        "{view}"
    );
    let after_first = h.zone.snapshot();
    assert_eq!(&after_first[..foreign.len()], &foreign[..]);
    assert!(
        after_first
            .iter()
            .any(|(n, k, _)| n.contains("._domainkey.contoso.example") && k == "TXT")
    );

    // Routing on a subdomain: its MX records are planned and created; sending ones not again.
    let mut body = body;
    body["routing_subdomain"] = json!("in");
    let (status, view) = call(&h, "POST", &path, Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["routing_subdomain"], "in");
    assert!(
        view["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["purpose"] == "routing_mx" && r["name"] == "in.contoso.example"),
        "{view}"
    );
    assert_eq!(view["status"], "pending", "{view}");
    assert_eq!(
        onboarding_step(&view, "verification"),
        ("pending".to_owned(), "not_checked".to_owned())
    );
    let after_second = h.zone.snapshot();
    assert_eq!(after_second.len(), after_first.len() + 1);

    // The same request again changes nothing.
    let (status, again) = call(&h, "POST", &path, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(h.zone.snapshot(), after_second);
    assert!(
        again["dns"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["action"] == "managed"),
        "{again}"
    );

    // Manual DNS while opngw tracks records is refused.
    let (status, refused) = call(
        &h,
        "POST",
        &path,
        Some(json!({ "name": "contoso.example", "dns": "manual" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "dns_records_tracked");

    // One verification: sending verified, routing turned on at the subdomain and checked.
    propagate(&h.dns, &again);
    let (status, view) = call(&h, "POST", &format!("{path}/contoso.example/verify"), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "active", "{view}");
    assert_eq!(view["sending"]["status"], "verified");
    assert_eq!(view["routing"]["enabled"], true);
    assert_eq!(view["routing"]["address_domain"], "in.contoso.example");
    assert_eq!(view["routing"]["status"], "active");
    assert_eq!(view["next"], Value::Null);
    let (_, read) = call(&h, "GET", &format!("{path}/contoso.example"), None).await;
    assert_eq!(read["status"], "active", "{read}");
    // Microsoft 365 still receives the apex's mail.
    assert_eq!(&h.zone.snapshot()[..foreign.len()], &foreign[..]);

    // Routing only, manual DNS: the records are shown, sending stays off.
    let (status, view) = call(
        &h,
        "POST",
        &path,
        Some(json!({ "name": "fabrikam.example", "purpose": "routing" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    assert_eq!(view["dns"]["mode"], "manual");
    assert_eq!(
        onboarding_step(&view, "dns"),
        (
            "action_required".to_owned(),
            "dns_records_missing".to_owned()
        )
    );
    assert_eq!(onboarding_step(&view, "sending").0, "skipped");
    assert_eq!(view["sending"]["enabled"], false);
    propagate(&h.dns, &view);
    let (_, view) = call(&h, "POST", &format!("{path}/fabrikam.example/verify"), None).await;
    assert_eq!(view["status"], "active", "{view}");
    assert_eq!(view["routing"]["address_domain"], "fabrikam.example");
    assert_eq!(view["sending"]["enabled"], false);

    // Automatic DNS without a provider to choose.
    let (status, refused) = call(
        &h,
        "POST",
        &path,
        Some(json!({ "name": "new.example", "dns": "auto" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["error"], "dns_provider_required");
}
