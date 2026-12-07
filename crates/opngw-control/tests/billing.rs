//! Usage and billing (M21, ADR-0110) over HTTP: the installation's switch, plans and their
//! assignment, metering per tenant and period, provider webhooks with signatures (Stripe and
//! Mollie, recorded payloads against a fake provider API), invoices, dunning and its enforcement
//! (read-only API, suspended tenants left out of the snapshot, route limits).

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::post;
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{Ceremonies, SESSION_COOKIE, Token};
use opngw_control::billing::{Billing, Endpoints, Period, mollie, stripe};
use opngw_control::clock;
use opngw_control::config::SessionConfig;
use opngw_control::domain::{Organization, Surface, Tenant, User};
use opngw_control::store::{
    BillingStore, Bootstrap, ConfigStore, DunningState, Session, SqliteStore, Store, StoredPasskey,
    TenantUsageCount,
};
use opngw_control::sync::{Signer, SyncHub};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

const ORIGIN: &str = "http://localhost:3000";
const STRIPE_SECRET: &str = "whsec_test_secret";
const MOLLIE_SECRET: &str = "mollie-webhook-secret";

/// The fake provider API: answers like Stripe and Mollie and records every call.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<(String, String, String)>>,
    /// Mollie payments by id as `GET /v2/payments/{id}` answers them.
    payments: Mutex<HashMap<String, Value>>,
}

type FakeRef = Arc<Fake>;

fn record(fake: &Fake, method: &str, path: &str, headers: &HeaderMap, body: &str) {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    fake.calls
        .lock()
        .unwrap()
        .push((format!("{method} {path}"), auth, body.to_owned()));
}

async fn fake_post(
    State(fake): State<FakeRef>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: String,
) -> axum::Json<Value> {
    let path = format!("/{path}");
    record(&fake, "POST", &path, &headers, &body);
    let answer = match path.as_str() {
        "/v1/customers" | "/v1/customers/cus_1" => json!({ "id": "cus_1" }),
        "/v1/checkout/sessions" => json!({ "url": "https://checkout.stripe.test/c/1" }),
        "/v1/billing_portal/sessions" => json!({ "url": "https://billing.stripe.test/p/1" }),
        "/v1/invoices" => json!({ "id": "in_1" }),
        "/v1/invoiceitems" => json!({ "id": "ii_1" }),
        "/v1/invoices/in_1/finalize" => {
            json!({ "id": "in_1", "hosted_invoice_url": "https://invoice.stripe.test/in_1" })
        }
        "/v2/customers" => json!({ "id": "cst_1" }),
        "/v2/customers/cst_1/payments" => {
            let body: Value = serde_json::from_str(&body).unwrap();
            if body["sequenceType"] == "first" {
                json!({ "id": "tr_first",
                    "_links": { "checkout": { "href": "https://mollie.test/checkout/first" } } })
            } else {
                json!({ "id": "tr_inv", "_links": {} })
            }
        }
        _ => json!({}),
    };
    axum::Json(answer)
}

async fn fake_get(
    State(fake): State<FakeRef>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, axum::Json<Value>) {
    let path = format!("/{path}");
    record(&fake, "GET", &path, &headers, "");
    if path == "/v1/setup_intents/seti_1" {
        return (
            StatusCode::OK,
            axum::Json(json!({ "payment_method": "pm_1" })),
        );
    }
    if let Some(id) = path.strip_prefix("/v2/payments/")
        && let Some(payment) = fake.payments.lock().unwrap().get(id)
    {
        return (StatusCode::OK, axum::Json(payment.clone()));
    }
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({ "detail": "not found" })),
    )
}

/// Starts the fake provider; answers its base URL.
async fn fake_provider() -> (String, FakeRef) {
    let fake = FakeRef::default();
    let app = Router::new()
        .route("/{*path}", post(fake_post).get(fake_get))
        .with_state(Arc::clone(&fake));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), fake)
}

struct Harness {
    app: Router,
    platform: Router,
    store: Arc<SqliteStore>,
    billing: Arc<Billing>,
    tenant: Uuid,
    org: Uuid,
    /// Owner of the organization (tenant session).
    owner: String,
    /// Platform administrator (platform session).
    admin: String,
    fake: FakeRef,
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

async fn harness() -> Harness {
    let store = Arc::new(SqliteStore::open_for_tests().await.unwrap());
    let admin = User {
        id: Uuid::now_v7(),
        email: "admin@example.com".into(),
        display_name: "admin".into(),
        super_admin: true,
        platform_admin: true,
        sso_idp_id: None,
        created_at: clock::now(),
    };
    let org = Organization {
        id: Uuid::now_v7(),
        name: "Acme".into(),
        slug: "acme".into(),
        // Older than any period the tests invoice.
        created_at: clock::now() - time::Duration::days(120),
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
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id: admin.id,
                name: "test".into(),
                credential_id: Uuid::now_v7().to_string(),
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
    let owner = session(&store, admin.id, Surface::Tenant).await;
    let platform_session = session(&store, admin.id, Surface::Platform).await;
    let (base, fake) = fake_provider().await;
    let vault = Arc::new(opngw_pki::vault::Vault::from_key(&[7; 32]).unwrap());
    let billing = Arc::new(Billing::new(
        store.clone(),
        Some(vault.clone()),
        Endpoints {
            stripe: base.clone(),
            mollie: base,
        },
        ORIGIN,
    ));
    let origin = Url::parse(ORIGIN).unwrap();
    let hub = Arc::new(SyncHub::new(None));
    let signer = Arc::new(Signer::ephemeral());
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
            billing: billing.clone(),
            realm_ceremonies: api::login::Ceremonies::default(),
            login: api::login::LoginSettings::default(),
            mail: None,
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
        app: api::router(state(Surface::Tenant)),
        platform: api::router(state(Surface::Platform)),
        store,
        billing,
        tenant: tenant_id,
        org: org_id,
        owner,
        admin: platform_session,
        fake,
    }
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(session) = session {
        request = request.header(header::COOKIE, format!("{SESSION_COOKIE}={session}"));
        if method != "GET" {
            request = request.header(header::ORIGIN, ORIGIN);
        }
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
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

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    session: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    match body {
        Some(body) => {
            send(
                app,
                method,
                path,
                Some(session),
                &[("content-type", "application/json")],
                Body::from(body.to_string()),
            )
            .await
        }
        None => send(app, method, path, Some(session), &[], Body::empty()).await,
    }
}

async fn webhook(h: &Harness, token: &str, headers: &[(&str, &str)], body: &str) -> StatusCode {
    send(
        &h.app,
        "POST",
        &format!("/api/v1/billing/webhook/{token}"),
        None,
        headers,
        Body::from(body.to_owned()),
    )
    .await
    .0
}

fn plan(name: &str) -> Value {
    json!({
        "name": name,
        "description": "For teams",
        "price_cents": 2900,
        "included_requests": 1_000_000,
        "included_bandwidth_bytes": 10_000_000_000_i64,
        "max_routes": 10,
        "max_nodes": 2,
        "request_overage_cents_per_million": 50,
        "bandwidth_overage_cents_per_gb": 8,
    })
}

/// Billing on since 60 days, with `provider` and a plan for the organization.
async fn selling(h: &Harness, provider: Value) -> Value {
    let (status, _) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing/provider",
        &h.admin,
        Some(provider),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, created) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(plan("Pro")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, _) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/accounts/{}", h.org),
        &h.admin,
        Some(json!({ "plan_id": created["id"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut settings = h.store.billing_settings().await.unwrap();
    settings.enabled = true;
    settings.enabled_at = Some(clock::now() - time::Duration::days(60));
    h.store
        .save_billing_settings(&settings, AuditEntry::new(None, "test", "billing"))
        .await
        .unwrap();
    created
}

fn last_period_day() -> String {
    Period::containing(clock::now()).previous().first_day()
}

/// How many tenants the next snapshot would carry.
async fn snapshot_tenants(store: &SqliteStore) -> usize {
    let seen = Arc::new(Mutex::new(None));
    let probe = Arc::clone(&seen);
    let build = move |_: u64, input: &opngw_control::gateway::SnapshotInput| {
        *probe.lock().unwrap() = Some(input.tenants.len());
        Err::<opngw_control::gateway::SignedSnapshot, String>("probe".into())
    };
    let _ = ConfigStore::publish(store, &build, None).await;
    seen.lock().unwrap().unwrap()
}

#[tokio::test]
async fn platform_manages_the_switch_plans_and_assignments() {
    let h = harness().await;
    // Billing is off by default; the webhook URL carries a random token.
    let (status, settings) = call(
        &h.platform,
        "GET",
        "/api/v1/platform/billing",
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["enabled"], false);
    assert_eq!(settings["currency"], "EUR");
    assert!(settings["provider"].is_null());
    let url = settings["webhook_url"].as_str().unwrap();
    assert!(
        url.starts_with("http://localhost:3000/api/billing/webhook/"),
        "{url}"
    );
    assert!(url.len() > 60);

    // The tenant surface has no platform endpoints.
    let (status, _) = call(&h.app, "GET", "/api/v1/platform/billing", &h.owner, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing",
        &h.admin,
        Some(
            json!({ "enabled": true, "currency": "eu", "due_days": 7, "grace_days": 14,
            "read_only_days": 14 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, settings) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing",
        &h.admin,
        Some(
            json!({ "enabled": true, "currency": "usd", "due_days": 3, "grace_days": 5,
            "read_only_days": 10 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["enabled"], true);
    assert_eq!(settings["currency"], "USD");
    assert!(settings["enabled_at"].is_string());

    // Provider credentials are sealed and never returned.
    let (status, _) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing/provider",
        &h.admin,
        Some(json!({ "provider": "stripe", "api_key": "sk_test_123" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Stripe needs a signing secret"
    );
    let (status, settings) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing/provider",
        &h.admin,
        Some(json!({ "provider": "stripe", "api_key": "sk_test_123",
            "webhook_secret": STRIPE_SECRET })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        settings["provider"],
        json!({ "provider": "stripe", "test_mode": true, "webhook_secret": true })
    );
    assert!(!settings.to_string().contains("sk_test_123"));
    let stored = h.store.billing_settings().await.unwrap();
    let sealed = stored.sealed_credentials.unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("sk_test_123"));

    // Plans: validation, one default, archived plans keep existing assignments only.
    let (status, _) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(json!({ "name": "", "price_cents": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(json!({ "name": "Bad", "price_cents": -1 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut free = json!({ "name": "Free", "price_cents": 0, "included_requests": 100_000,
        "max_routes": 3, "is_default": true });
    let (status, free_plan) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(free.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, pro) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(plan("Pro")),
    )
    .await;
    let (status, _) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(plan("Pro")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "names are unique");
    let mut team = plan("Team");
    team["is_default"] = json!(true);
    let (_, team) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(team),
    )
    .await;
    let (_, plans) = call(
        &h.platform,
        "GET",
        "/api/v1/platform/billing/plans",
        &h.admin,
        None,
    )
    .await;
    let defaults: Vec<&str> = plans
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["is_default"] == true)
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(defaults, ["Team"], "one default plan");

    // Without an assignment the default plan applies.
    let (_, accounts) = call(
        &h.platform,
        "GET",
        "/api/v1/platform/billing/accounts?limit=10",
        &h.admin,
        None,
    )
    .await;
    assert_eq!(accounts["total"], 1);
    assert_eq!(accounts["accounts"][0]["plan"], "Team");
    assert_eq!(accounts["accounts"][0]["state"], "active");

    let (status, account) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/accounts/{}", h.org),
        &h.admin,
        Some(json!({ "plan_id": pro["id"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(account["plan"], "Pro");
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!(
            "/api/v1/platform/billing/plans/{}",
            pro["id"].as_str().unwrap()
        ),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the plan is in use"
    );
    free["archived"] = json!(true);
    free["is_default"] = json!(false);
    let (status, _) = call(
        &h.platform,
        "PUT",
        &format!(
            "/api/v1/platform/billing/plans/{}",
            free_plan["id"].as_str().unwrap()
        ),
        &h.admin,
        Some(free),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/accounts/{}", h.org),
        &h.admin,
        Some(json!({ "plan_id": free_plan["id"] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "archived plans take no new organizations"
    );
    let (status, _) = call(
        &h.platform,
        "DELETE",
        &format!(
            "/api/v1/platform/billing/plans/{}",
            team["id"].as_str().unwrap()
        ),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Tenants see plan and quotas while billing is on.
    let (status, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["enabled"], true);
    assert_eq!(view["plan"]["name"], "Pro");
    assert_eq!(view["plan"]["currency"], "USD");
    assert_eq!(view["provider"], "stripe");
    let kinds: Vec<&str> = view["quotas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| q["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["requests", "bandwidth", "routes", "nodes"]);

    // Off again: usage only.
    let (_, _) = call(
        &h.platform,
        "PUT",
        "/api/v1/platform/billing",
        &h.admin,
        Some(
            json!({ "enabled": false, "currency": "USD", "due_days": 3, "grace_days": 5,
            "read_only_days": 10 }),
        ),
    )
    .await;
    let (_, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(view["enabled"], false);
    assert!(view["plan"].is_null());
    assert_eq!(view["quotas"], json!([]));
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/billing/checkout", h.org),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "no payment pages while billing is off"
    );
}

#[tokio::test]
async fn usage_is_aggregated_per_tenant_and_period() {
    let h = harness().await;
    let other = Tenant {
        id: Uuid::now_v7(),
        organization_id: h.org,
        name: "Second".into(),
        slug: "second".into(),
        created_at: clock::now(),
        region: None,
    };
    h.store
        .create_tenant(&other, AuditEntry::new(None, "tenant.create", "test"))
        .await
        .unwrap();
    let period = Period::containing(clock::now());
    let today = clock::now().date().to_string();
    let first = period.first_day();
    let last_month = last_period_day();
    let count = |tenant: Uuid, day: &str, requests, bytes_in, bytes_out| TenantUsageCount {
        tenant: tenant.to_string(),
        day: day.to_owned(),
        requests,
        bytes_in,
        bytes_out,
    };
    // Reported through the sync API's store method, twice for the same day (gateways add up).
    let reports = [
        count(h.tenant, &first, 10, 100, 1_000),
        count(h.tenant, &today, 5, 50, 500),
        count(h.tenant, &today, 5, 50, 500),
        count(h.tenant, &last_month, 1_000, 0, 7),
        count(other.id, &today, 3, 0, 30),
        count(Uuid::now_v7(), &today, 99, 99, 99),
    ];
    ConfigStore::add_tenant_usage(h.store.as_ref(), &reports)
        .await
        .unwrap();

    let (status, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["enabled"], false);
    assert_eq!(view["period"]["period"], period.label());
    let same_day = first == today;
    let (requests, bytes_in, bytes_out) = (20, 200, 2_000);
    assert_eq!(
        view["tenant"],
        json!({ "requests": requests, "bytes_in": bytes_in, "bytes_out": bytes_out })
    );
    assert_eq!(view["organization"]["requests"], requests + 3);
    assert_eq!(view["organization"]["bytes_out"], bytes_out + 30);
    let days = view["daily"].as_array().unwrap();
    assert_eq!(days.len(), if same_day { 1 } else { 2 });
    assert_eq!(days.last().unwrap()["day"], today);
    assert!(view["plan"].is_null());

    let (status, periods) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing/usage?months=3", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let periods = periods.as_array().unwrap();
    assert_eq!(periods.len(), 3);
    assert_eq!(periods[0]["period"], period.label());
    assert_eq!(periods[0]["requests"], requests);
    assert_eq!(periods[1]["period"], period.previous().label());
    assert_eq!(periods[1]["requests"], 1_000);
    assert_eq!(periods[2]["requests"], 0);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing/usage?months=30", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Days older than the kept 400 are removed by the billing job.
    let old = (clock::now() - time::Duration::days(401))
        .date()
        .to_string();
    ConfigStore::add_tenant_usage(h.store.as_ref(), &[count(h.tenant, &old, 1, 1, 1)])
        .await
        .unwrap();
    h.billing.tick(clock::now()).await.unwrap();
    let kept = h
        .store
        .tenant_usage(h.tenant, "2000-01-01", "9999-12-31")
        .await
        .unwrap();
    assert!(kept.iter().all(|d| d.day != old));
}

#[tokio::test]
async fn stripe_webhooks_are_verified_and_drive_invoices_and_dunning() {
    let h = harness().await;
    selling(
        &h,
        json!({ "provider": "stripe", "api_key": "sk_test_123", "webhook_secret": STRIPE_SECRET }),
    )
    .await;
    let token = h.store.billing_settings().await.unwrap().webhook_token;

    // The tenant adds a payment method on Stripe's page.
    let (status, page) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/billing/checkout", h.org),
        &h.owner,
        Some(json!({ "return_path": format!("/t/{}/billing", h.tenant) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["url"], "https://checkout.stripe.test/c/1");
    {
        let calls = h.fake.calls.lock().unwrap();
        let checkout = calls
            .iter()
            .find(|c| c.0 == "POST /v1/checkout/sessions")
            .unwrap();
        assert_eq!(checkout.1, "Bearer sk_test_123");
        assert!(checkout.2.contains("mode=setup"), "{}", checkout.2);
        assert!(checkout.2.contains("customer=cus_1"));
        assert!(
            checkout
                .2
                .contains("success_url=http%3A%2F%2Flocalhost%3A3000%2Ft%2F")
        );
    }
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/billing/checkout", h.org),
        &h.owner,
        Some(json!({ "return_path": "https://evil.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let now = clock::now().unix_timestamp();
    let completed = json!({
        "id": "evt_setup", "type": "checkout.session.completed",
        "data": { "object": { "mode": "setup", "customer": "cus_1", "setup_intent": "seti_1" } }
    })
    .to_string();
    let signature = stripe::sign(STRIPE_SECRET, completed.as_bytes(), now);
    // Wrong secret, tampered body, stale timestamp, no header: refused.
    let wrong = stripe::sign("whsec_other", completed.as_bytes(), now);
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &wrong)], &completed).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        webhook(
            &h,
            &token,
            &[("stripe-signature", &signature)],
            &completed.replace("cus_1", "cus_2")
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    let stale = stripe::sign(STRIPE_SECRET, completed.as_bytes(), now - 600);
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &stale)], &completed).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        webhook(&h, &token, &[], &completed).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        webhook(
            &h,
            "wrong-token",
            &[("stripe-signature", &signature)],
            &completed
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &signature)], &completed).await,
        StatusCode::NO_CONTENT
    );
    {
        let calls = h.fake.calls.lock().unwrap();
        let default = calls
            .iter()
            .find(|c| c.0 == "POST /v1/customers/cus_1")
            .unwrap();
        assert!(
            default.2.contains("pm_1"),
            "the setup's method becomes the default"
        );
    }
    let (_, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/billing", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(view["payment_method_ready"], true);

    // Last period: 3 million requests (2 million beyond the plan at 50 cents each).
    ConfigStore::add_tenant_usage(
        h.store.as_ref(),
        &[TenantUsageCount {
            tenant: h.tenant.to_string(),
            day: last_period_day(),
            requests: 3_000_000,
            bytes_in: 0,
            bytes_out: 1_000,
        }],
    )
    .await
    .unwrap();
    let outcome = h.billing.tick(clock::now()).await.unwrap();
    assert_eq!(
        (outcome.invoices_created, outcome.invoices_collected),
        (1, 1)
    );
    assert_eq!(
        h.billing.tick(clock::now()).await.unwrap().invoices_created,
        0,
        "once per period"
    );
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/billing/invoices?limit=10", h.org),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 1);
    let invoice = &page["invoices"][0];
    assert_eq!(invoice["total_cents"], 2_900 + 100);
    assert_eq!(invoice["status"], "open");
    assert_eq!(invoice["provider"], "stripe");
    assert_eq!(invoice["hosted_url"], "https://invoice.stripe.test/in_1");
    assert_eq!(
        invoice["period"],
        Period::containing(clock::now()).previous().label()
    );
    assert!(invoice["number"].as_str().unwrap().starts_with("INV-"));
    let invoice_id = invoice["id"].as_str().unwrap().to_owned();
    {
        let calls = h.fake.calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.0 == "POST /v1/invoiceitems")
                .count(),
            2
        );
        let created = calls.iter().find(|c| c.0 == "POST /v1/invoices").unwrap();
        assert!(
            created
                .2
                .contains(&format!("metadata%5Bopngw_invoice%5D={invoice_id}"))
        );
    }

    // The charge fails: grace, then read-only, then suspended; nothing is deleted.
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/pools", h.tenant),
        &h.owner,
        Some(json!({ "name": "orders", "targets": ["127.0.0.1:9001"] })),
    )
    .await;
    let (_, api_obj) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/apis", h.tenant),
        &h.owner,
        Some(json!({ "name": "orders" })),
    )
    .await;
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/routes", h.tenant),
        &h.owner,
        Some(
            json!({ "api_id": api_obj["id"], "prefix": "/orders", "pool_id": pool["id"],
            "access": { "public": true } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/deployments", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert!(status.is_success(), "{status}");
    assert_eq!(snapshot_tenants(&h.store).await, 1);

    let failed = json!({
        "id": "evt_failed", "type": "invoice.payment_failed",
        "data": { "object": { "id": "in_1", "metadata": { "opngw_invoice": invoice_id } } }
    })
    .to_string();
    let signature = stripe::sign(STRIPE_SECRET, failed.as_bytes(), now);
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &signature)], &failed).await,
        StatusCode::NO_CONTENT
    );
    let account_state = |h: &Harness| {
        let (store, org) = (h.store.clone(), h.org);
        async move {
            store
                .billing_account(org)
                .await
                .unwrap()
                .unwrap()
                .account
                .state
        }
    };
    assert_eq!(account_state(&h).await, DunningState::Grace);
    let pools = format!("/api/v1/tenants/{}/pools", h.tenant);
    let (status, _) = call(
        &h.app,
        "POST",
        &pools,
        &h.owner,
        Some(json!({ "name": "a", "targets": ["127.0.0.1:1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "grace only warns");

    let later = |days: i64| clock::now() + time::Duration::days(days);
    let outcome = h.billing.tick(later(15)).await.unwrap();
    assert_eq!(outcome.state_changes, 1);
    assert!(!outcome.suspension_changed);
    assert_eq!(account_state(&h).await, DunningState::ReadOnly);
    let (status, body) = call(
        &h.app,
        "POST",
        &pools,
        &h.owner,
        Some(json!({ "name": "b", "targets": ["127.0.0.1:1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body["error"], "billing_read_only");
    let (status, _) = call(&h.app, "GET", &pools, &h.owner, None).await;
    assert_eq!(status, StatusCode::OK, "reads stay possible");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/billing/portal", h.org),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "paying stays possible");
    // The platform surface is never gated.
    let (status, _) = call(
        &h.platform,
        "GET",
        "/api/v1/platform/billing/accounts",
        &h.admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let outcome = h.billing.tick(later(30)).await.unwrap();
    assert!(outcome.suspension_changed);
    assert_eq!(account_state(&h).await, DunningState::Suspended);
    assert_eq!(
        snapshot_tenants(&h.store).await,
        0,
        "the gateways stop serving the tenant"
    );
    let (status, routes) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/routes", h.tenant),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(routes.as_array().unwrap().len(), 1, "configuration is kept");

    // Paid: active again at once, served again; a replayed event changes nothing.
    let paid = json!({
        "id": "evt_paid", "type": "invoice.paid",
        "data": { "object": { "id": "in_1", "metadata": { "opngw_invoice": invoice_id } } }
    })
    .to_string();
    let signature = stripe::sign(STRIPE_SECRET, paid.as_bytes(), now);
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &signature)], &paid).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(account_state(&h).await, DunningState::Active);
    assert_eq!(snapshot_tenants(&h.store).await, 1);
    let replay = stripe::sign(STRIPE_SECRET, failed.as_bytes(), now);
    assert_eq!(
        webhook(&h, &token, &[("stripe-signature", &replay)], &failed).await,
        StatusCode::NO_CONTENT
    );
    let invoice = h
        .store
        .invoice(Uuid::parse_str(&invoice_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        invoice.status,
        opngw_control::store::InvoiceStatus::Paid,
        "paid is final"
    );
    let (status, _) = call(
        &h.app,
        "POST",
        &pools,
        &h.owner,
        Some(json!({ "name": "c", "targets": ["127.0.0.1:1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The plan's route limit (10) is enforced on creation.
    let mut limited = plan("Tiny");
    limited["max_routes"] = json!(1);
    let (_, tiny) = call(
        &h.platform,
        "POST",
        "/api/v1/platform/billing/plans",
        &h.admin,
        Some(limited),
    )
    .await;
    call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/accounts/{}", h.org),
        &h.admin,
        Some(json!({ "plan_id": tiny["id"] })),
    )
    .await;
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/routes", h.tenant),
        &h.owner,
        Some(
            json!({ "api_id": api_obj["id"], "prefix": "/more", "pool_id": pool["id"],
            "access": { "public": true } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(body["error"], "plan_limit");

    // Audit trail without credentials.
    let audit = h.store.audit_export(None).await.unwrap();
    let actions: Vec<&str> = audit.iter().map(|r| r.action.as_str()).collect();
    for action in [
        "billing.provider.set",
        "billing.plan.create",
        "billing.account.plan",
        "billing.checkout",
        "billing.portal",
        "billing.invoice.create",
        "billing.invoice.failed",
        "billing.invoice.paid",
        "billing.state",
    ] {
        assert!(actions.contains(&action), "{action} missing in {actions:?}");
    }
    let text = format!("{audit:?}");
    assert!(!text.contains("sk_test_123") && !text.contains(STRIPE_SECRET));
}

#[tokio::test]
async fn mollie_webhooks_are_read_back_and_signed_when_configured() {
    let h = harness().await;
    selling(
        &h,
        json!({ "provider": "mollie", "api_key": "test_abc", "webhook_secret": MOLLIE_SECRET }),
    )
    .await;
    let token = h.store.billing_settings().await.unwrap().webhook_token;

    let (status, page) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/billing/checkout", h.org),
        &h.owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["url"], "https://mollie.test/checkout/first");
    {
        let calls = h.fake.calls.lock().unwrap();
        let first = calls
            .iter()
            .find(|c| c.0 == "POST /v2/customers/cst_1/payments")
            .unwrap();
        let body: Value = serde_json::from_str(&first.2).unwrap();
        assert_eq!(body["sequenceType"], "first");
        assert_eq!(
            body["amount"],
            json!({ "currency": "EUR", "value": "0.01" })
        );
        assert!(
            body.get("webhookUrl").is_none(),
            "Mollie cannot reach localhost"
        );
    }

    // The body only names the payment; its state is read back with the API key.
    h.fake.payments.lock().unwrap().insert(
        "tr_first".into(),
        json!({ "id": "tr_first", "status": "paid", "customerId": "cst_1",
            "metadata": { "purpose": "mandate" } }),
    );
    let body = "id=tr_first";
    assert_eq!(
        webhook(&h, &token, &[], body).await,
        StatusCode::UNAUTHORIZED
    );
    let forged = mollie::sign("other", body.as_bytes());
    assert_eq!(
        webhook(&h, &token, &[("x-mollie-signature", &forged)], body).await,
        StatusCode::UNAUTHORIZED
    );
    let signature = mollie::sign(MOLLIE_SECRET, body.as_bytes());
    assert_eq!(
        webhook(
            &h,
            &token,
            &[
                ("x-mollie-signature", &signature),
                ("content-type", "application/x-www-form-urlencoded")
            ],
            body
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let account = h
        .store
        .billing_account(h.org)
        .await
        .unwrap()
        .unwrap()
        .account;
    assert!(account.payment_method_ready);
    assert_eq!(account.customer_id.as_deref(), Some("cst_1"));
    {
        let calls = h.fake.calls.lock().unwrap();
        let read = calls
            .iter()
            .find(|c| c.0 == "GET /v2/payments/tr_first")
            .unwrap();
        assert_eq!(read.1, "Bearer test_abc");
    }

    // An invoice is collected as a recurring payment with the mandate.
    ConfigStore::add_tenant_usage(
        h.store.as_ref(),
        &[TenantUsageCount {
            tenant: h.tenant.to_string(),
            day: last_period_day(),
            requests: 10,
            bytes_in: 0,
            bytes_out: 0,
        }],
    )
    .await
    .unwrap();
    let outcome = h.billing.tick(clock::now()).await.unwrap();
    assert_eq!(
        (outcome.invoices_created, outcome.invoices_collected),
        (1, 1)
    );
    let (invoices, _) = h.store.invoices(h.org, 0, 10).await.unwrap();
    let invoice = &invoices[0];
    assert_eq!(invoice.total_cents, 2_900);
    {
        let calls = h.fake.calls.lock().unwrap();
        let payment = calls
            .iter()
            .rfind(|c| c.0 == "POST /v2/customers/cst_1/payments")
            .unwrap();
        let body: Value = serde_json::from_str(&payment.2).unwrap();
        assert_eq!(body["sequenceType"], "recurring");
        assert_eq!(body["amount"]["value"], "29.00");
        assert_eq!(body["metadata"]["opngw_invoice"], invoice.id.to_string());
    }
    // A forged "paid" for a payment Mollie reports as open changes nothing.
    h.fake.payments.lock().unwrap().insert(
        "tr_inv".into(),
        json!({ "id": "tr_inv", "status": "open",
            "metadata": { "opngw_invoice": invoice.id.to_string() } }),
    );
    let body = r#"{"resource":"event","type":"payment.paid","entityId":"tr_inv"}"#;
    let signature = mollie::sign(MOLLIE_SECRET, body.as_bytes());
    assert_eq!(
        webhook(&h, &token, &[("x-mollie-signature", &signature)], body).await,
        StatusCode::NO_CONTENT
    );
    let open = h.store.invoice(invoice.id).await.unwrap().unwrap();
    assert_eq!(open.status, opngw_control::store::InvoiceStatus::Open);
    h.fake.payments.lock().unwrap().insert(
        "tr_inv".into(),
        json!({ "id": "tr_inv", "status": "paid",
            "metadata": { "opngw_invoice": invoice.id.to_string() } }),
    );
    assert_eq!(
        webhook(&h, &token, &[("x-mollie-signature", &signature)], body).await,
        StatusCode::NO_CONTENT
    );
    let paid = h.store.invoice(invoice.id).await.unwrap().unwrap();
    assert_eq!(paid.status, opngw_control::store::InvoiceStatus::Paid);
    assert!(paid.paid_at.is_some());
}

#[tokio::test]
async fn invoices_can_be_settled_by_hand_and_lift_dunning() {
    let h = harness().await;
    selling(
        &h,
        json!({ "provider": "stripe", "api_key": "sk_test_123", "webhook_secret": STRIPE_SECRET }),
    )
    .await;
    ConfigStore::add_tenant_usage(
        h.store.as_ref(),
        &[TenantUsageCount {
            tenant: h.tenant.to_string(),
            day: last_period_day(),
            requests: 1,
            bytes_in: 0,
            bytes_out: 0,
        }],
    )
    .await
    .unwrap();
    h.billing.tick(clock::now()).await.unwrap();
    let (invoices, _) = h.store.invoices(h.org, 0, 10).await.unwrap();
    let id = invoices[0].id;
    // Due after 7 days: nothing happens before, read-only after due + 14 days of grace.
    let at = |days: i64| clock::now() + time::Duration::days(days);
    h.billing.tick(at(6)).await.unwrap();
    let state = h
        .store
        .billing_account(h.org)
        .await
        .unwrap()
        .unwrap()
        .account
        .state;
    assert_eq!(state, DunningState::Active);
    h.billing.tick(at(8)).await.unwrap();
    let state = h
        .store
        .billing_account(h.org)
        .await
        .unwrap()
        .unwrap()
        .account
        .state;
    assert_eq!(state, DunningState::Grace);
    h.billing.tick(at(22)).await.unwrap();
    let state = h
        .store
        .billing_account(h.org)
        .await
        .unwrap()
        .unwrap()
        .account
        .state;
    assert_eq!(state, DunningState::ReadOnly);

    let (status, body) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/invoices/{id}"),
        &h.admin,
        Some(json!({ "status": "open" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, invoice) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/invoices/{id}"),
        &h.admin,
        Some(json!({ "status": "paid" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(invoice["status"], "paid");
    let state = h
        .store
        .billing_account(h.org)
        .await
        .unwrap()
        .unwrap()
        .account
        .state;
    assert_eq!(state, DunningState::Active);
    let (status, _) = call(
        &h.platform,
        "PUT",
        &format!("/api/v1/platform/billing/invoices/{id}"),
        &h.admin,
        Some(json!({ "status": "void" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "paid is final");
    let (_, page) = call(
        &h.platform,
        "GET",
        &format!("/api/v1/platform/billing/accounts/{}/invoices", h.org),
        &h.admin,
        None,
    )
    .await;
    assert_eq!(page["total"], 1);
}

#[tokio::test]
async fn periods_before_billing_was_switched_on_are_never_invoiced() {
    let h = harness().await;
    selling(
        &h,
        json!({ "provider": "stripe", "api_key": "sk_test_123", "webhook_secret": STRIPE_SECRET }),
    )
    .await;
    let mut settings = h.store.billing_settings().await.unwrap();
    settings.enabled_at = Some(clock::now());
    h.store
        .save_billing_settings(&settings, AuditEntry::new(None, "test", "billing"))
        .await
        .unwrap();
    ConfigStore::add_tenant_usage(
        h.store.as_ref(),
        &[TenantUsageCount {
            tenant: h.tenant.to_string(),
            day: last_period_day(),
            requests: 5_000_000,
            bytes_in: 0,
            bytes_out: 0,
        }],
    )
    .await
    .unwrap();
    let outcome = h.billing.tick(clock::now()).await.unwrap();
    assert_eq!(outcome.invoices_created, 0);
    // The next month invoices this one.
    let next_month: OffsetDateTime =
        Period::containing(clock::now()).end() + time::Duration::hours(1);
    let outcome = h.billing.tick(next_month).await.unwrap();
    assert_eq!(outcome.invoices_created, 1);
}
