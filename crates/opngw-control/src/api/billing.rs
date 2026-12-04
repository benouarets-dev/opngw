//! Usage and billing (ADR-0110): the installation's switch, provider and plans (platform), the
//! usage and billing view of tenants, invoices and the provider's hosted pages of
//! organizations, provider webhooks, and the gate that refuses changes while an organization is
//! read-only or suspended.

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::organizations::visible_org;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::billing::{self, BillingError, BillingQuota, Credentials, PaymentProviderKind, Period};
use crate::clock;
use crate::domain::{Permission, Scope};
use crate::store::{
    BillingAccountRow, BillingPlan, DailyUsage, DunningState, Invoice, InvoiceStatus, UsageTotals,
    usage_total,
};

/// Largest webhook body accepted.
const MAX_WEBHOOK_BYTES: usize = 256 * 1024;
/// Plans an installation may define.
const MAX_PLANS: usize = 100;

impl From<BillingError> for ApiError {
    fn from(err: BillingError) -> Self {
        match err {
            BillingError::Disabled => {
                Self::new(StatusCode::CONFLICT, "billing_disabled", err.to_string())
            }
            BillingError::NoProvider => {
                Self::new(StatusCode::CONFLICT, "no_payment_provider", err.to_string())
            }
            BillingError::NoVault => Self::unavailable(err.to_string()),
            BillingError::Provider(message) => {
                tracing::warn!(error = %message, "payment provider failed");
                Self::new(StatusCode::BAD_GATEWAY, "payment_provider", message)
            }
            BillingError::Webhook(billing::WebhookError::Signature(message)) => {
                Self::new(StatusCode::UNAUTHORIZED, "invalid_signature", message)
            }
            BillingError::Webhook(billing::WebhookError::Invalid(message)) => {
                Self::bad_request(message)
            }
            BillingError::Webhook(billing::WebhookError::Unavailable(message)) => {
                Self::new(StatusCode::BAD_GATEWAY, "payment_provider", message)
            }
            BillingError::NotFound => Self::not_found(),
            BillingError::Store(err) => err.into(),
        }
    }
}

// ----------------------------------------------------------------------------- views

/// Billing settings of the installation.
#[derive(Debug, Serialize, ToSchema)]
pub struct BillingSettingsView {
    /// Billing is on: plans are invoiced, tenants see plans, invoices and payment pages.
    pub enabled: bool,
    /// When billing was last switched on.
    #[serde(with = "time::serde::rfc3339::option")]
    pub enabled_at: Option<OffsetDateTime>,
    /// ISO 4217 currency of plans and invoices.
    pub currency: String,
    /// Days from issue to due date.
    pub due_days: u32,
    /// Days overdue before an organization becomes read-only.
    pub grace_days: u32,
    /// Further days before it is suspended.
    pub read_only_days: u32,
    /// The payment provider, if configured.
    pub provider: Option<PaymentProviderView>,
    /// URL to enter at the provider for webhooks.
    pub webhook_url: String,
}

/// The configured payment provider (credentials are never returned).
#[derive(Debug, Serialize, ToSchema)]
pub struct PaymentProviderView {
    /// `stripe` or `mollie`.
    pub provider: PaymentProviderKind,
    /// The key is a test key (`sk_test_`, `rk_test_`, `test_`).
    pub test_mode: bool,
    /// A webhook signing secret is stored.
    pub webhook_secret: bool,
}

/// Change of the billing settings.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BillingSettingsInput {
    pub enabled: bool,
    /// ISO 4217 (three letters).
    pub currency: String,
    /// 0–90.
    pub due_days: u32,
    /// 0–90.
    pub grace_days: u32,
    /// 0–365.
    pub read_only_days: u32,
}

/// Payment provider credentials (stored sealed).
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PaymentProviderInput {
    pub provider: PaymentProviderKind,
    /// Stripe secret or restricted key, or Mollie API key.
    pub api_key: String,
    /// Stripe endpoint signing secret (`whsec_…`, required for Stripe), or Mollie's webhook
    /// secret for signed webhooks.
    pub webhook_secret: Option<String>,
}

/// A plan as created or changed.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Monthly price in cents.
    pub price_cents: i64,
    pub included_requests: Option<i64>,
    pub included_bandwidth_bytes: Option<i64>,
    pub max_routes: Option<i64>,
    pub max_nodes: Option<i64>,
    #[serde(default)]
    pub request_overage_cents_per_million: i64,
    #[serde(default)]
    pub bandwidth_overage_cents_per_gb: i64,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub archived: bool,
}

/// A plan with the number of organizations that have it assigned.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlanView {
    #[serde(flatten)]
    pub plan: BillingPlan,
    pub organizations: u64,
}

/// Paging of lists.
#[derive(Debug, Deserialize, IntoParams)]
pub struct BillingPageQuery {
    /// Entries to skip.
    pub offset: Option<u64>,
    /// 1–100 (default 25).
    pub limit: Option<u64>,
}

impl BillingPageQuery {
    fn range(&self) -> (u64, u64) {
        (
            self.offset.unwrap_or(0),
            self.limit.unwrap_or(25).clamp(1, 100),
        )
    }
}

/// The billing account of an organization.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountView {
    pub organization_id: Uuid,
    pub organization_name: String,
    /// Assigned plan; `null`: the default plan.
    pub plan_id: Option<Uuid>,
    /// The plan that applies (assigned or default).
    pub plan: Option<String>,
    pub state: DunningState,
    #[serde(with = "time::serde::rfc3339")]
    pub state_since: OffsetDateTime,
    /// Provider of the customer.
    pub provider: Option<String>,
    pub payment_method_ready: bool,
    /// Usage of the current period.
    pub usage: UsageTotals,
}

/// A page of billing accounts.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountPage {
    pub accounts: Vec<AccountView>,
    pub total: u64,
}

/// Plan assignment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccountInput {
    /// `null`: the default plan.
    pub plan_id: Option<Uuid>,
}

/// A page of invoices.
#[derive(Debug, Serialize, ToSchema)]
pub struct InvoicePage {
    pub invoices: Vec<Invoice>,
    pub total: u64,
}

/// Manual status of an invoice.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InvoiceInput {
    /// `paid` (paid outside the provider) or `void`.
    pub status: InvoiceStatus,
}

/// The current billing period.
#[derive(Debug, Serialize, ToSchema)]
pub struct PeriodView {
    /// `YYYY-MM`.
    pub period: String,
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub end: OffsetDateTime,
}

/// The plan of the organization as tenants see it.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantPlan {
    pub name: String,
    pub description: String,
    pub price_cents: i64,
    pub currency: String,
}

/// Usage and billing of a tenant and its organization.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantBilling {
    /// Billing is on; otherwise only usage is shown.
    pub enabled: bool,
    pub organization_id: Uuid,
    pub period: PeriodView,
    /// This tenant's usage in the period.
    pub tenant: UsageTotals,
    /// The organization's usage in the period (all its tenants).
    pub organization: UsageTotals,
    /// This tenant's usage per day of the period.
    pub daily: Vec<DailyUsage>,
    /// With billing on: the plan.
    pub plan: Option<TenantPlan>,
    /// With billing on: the plan's quotas against the organization's usage.
    pub quotas: Vec<BillingQuota>,
    /// With billing on: the dunning state.
    pub state: Option<DunningState>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub state_since: Option<OffsetDateTime>,
    /// With billing on: a provider is configured (payment pages are available).
    pub provider: Option<PaymentProviderKind>,
    /// With billing on: the organization has a payment method at the provider.
    pub payment_method_ready: bool,
}

/// Usage totals of one period.
#[derive(Debug, Serialize, ToSchema)]
pub struct PeriodUsage {
    /// `YYYY-MM`.
    pub period: String,
    #[serde(flatten)]
    pub totals: UsageTotals,
}

/// Periods of the usage history.
#[derive(Debug, Deserialize, IntoParams)]
pub struct UsageQuery {
    /// Periods up to the current one, 1–24 (default 6).
    pub months: Option<u8>,
}

/// A provider's hosted page.
#[derive(Debug, Serialize, ToSchema)]
pub struct HostedPage {
    pub url: String,
}

/// Where the hosted page returns to.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct HostedInput {
    /// Path on the tenant console (default `/settings`).
    pub return_path: Option<String>,
}

// ----------------------------------------------------------------------------- helpers

fn platform(authed: &Authed) -> ApiResult<()> {
    authed.require(Permission::PlatformManage, Scope::Platform)
}

fn audit(authed: &Authed, action: &'static str, subject: String) -> AuditEntry {
    AuditEntry::new(Some(authed.actor.user.id), action, subject)
}

fn test_key(kind: PaymentProviderKind, key: &str) -> bool {
    match kind {
        PaymentProviderKind::Stripe => key.starts_with("sk_test_") || key.starts_with("rk_test_"),
        PaymentProviderKind::Mollie => key.starts_with("test_"),
    }
}

fn settings_view(
    state: &AppStateRef,
    settings: &crate::store::BillingSettings,
) -> ApiResult<BillingSettingsView> {
    let provider = match settings
        .provider
        .as_deref()
        .and_then(PaymentProviderKind::parse)
    {
        Some(kind) => {
            let credentials = state.billing.credentials(settings)?;
            credentials.map(|c| PaymentProviderView {
                provider: kind,
                test_mode: test_key(kind, &c.api_key),
                webhook_secret: c.webhook_secret.is_some(),
            })
        }
        None => None,
    };
    Ok(BillingSettingsView {
        enabled: settings.enabled,
        enabled_at: settings.enabled_at,
        currency: settings.currency.clone(),
        due_days: settings.due_days,
        grace_days: settings.grace_days,
        read_only_days: settings.read_only_days,
        provider,
        webhook_url: state.billing.webhook_url(&settings.webhook_token),
    })
}

fn plan_from_input(
    id: Uuid,
    input: &PlanInput,
    created_at: OffsetDateTime,
) -> ApiResult<BillingPlan> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request("name must have 1–80 characters"));
    }
    if input.description.chars().count() > 500 {
        return Err(ApiError::bad_request(
            "description must have at most 500 characters",
        ));
    }
    let money = [
        ("price_cents", input.price_cents),
        (
            "request_overage_cents_per_million",
            input.request_overage_cents_per_million,
        ),
        (
            "bandwidth_overage_cents_per_gb",
            input.bandwidth_overage_cents_per_gb,
        ),
    ];
    if let Some((field, _)) = money.iter().find(|(_, v)| !(0..=100_000_000).contains(v)) {
        return Err(ApiError::bad_request(format!(
            "{field} must be 0–100000000 cents"
        )));
    }
    let quotas = [
        ("included_requests", input.included_requests),
        ("included_bandwidth_bytes", input.included_bandwidth_bytes),
        ("max_routes", input.max_routes),
        ("max_nodes", input.max_nodes),
    ];
    if let Some((field, _)) = quotas.iter().find(|(_, v)| v.is_some_and(|v| v < 0)) {
        return Err(ApiError::bad_request(format!(
            "{field} must not be negative"
        )));
    }
    if input.is_default && input.archived {
        return Err(ApiError::bad_request(
            "an archived plan cannot be the default",
        ));
    }
    Ok(BillingPlan {
        id,
        name,
        description: input.description.trim().to_owned(),
        price_cents: input.price_cents,
        included_requests: input.included_requests,
        included_bandwidth_bytes: input.included_bandwidth_bytes,
        max_routes: input.max_routes,
        max_nodes: input.max_nodes,
        request_overage_cents_per_million: input.request_overage_cents_per_million,
        bandwidth_overage_cents_per_gb: input.bandwidth_overage_cents_per_gb,
        is_default: input.is_default,
        archived: input.archived,
        created_at,
        updated_at: clock::now(),
    })
}

fn current_period() -> (Period, String, String) {
    let period = Period::containing(clock::now());
    (period, period.first_day(), period.next().first_day())
}

async fn account_view(
    state: &AppStateRef,
    row: BillingAccountRow,
    plans: &[BillingPlan],
) -> ApiResult<AccountView> {
    let (_, from, to) = current_period();
    let usage = usage_total(
        &state
            .billing
            .store()
            .organization_usage(row.organization_id, &from, &to)
            .await?,
    );
    let plan = billing::effective_plan(&row, plans).map(|p| p.name.clone());
    Ok(AccountView {
        organization_id: row.organization_id,
        organization_name: row.organization_name,
        plan_id: row.account.plan_id,
        plan,
        state: row.account.state,
        state_since: row.account.state_since,
        provider: row.account.provider,
        payment_method_ready: row.account.payment_method_ready,
        usage,
    })
}

// ----------------------------------------------------------------------------- platform

/// Billing settings of the installation.
#[utoipa::path(get, path = "/api/v1/platform/billing", tag = "billing",
    responses((status = 200, body = BillingSettingsView)))]
pub async fn settings(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<BillingSettingsView>> {
    platform(&authed)?;
    let settings = state.billing.store().billing_settings().await?;
    Ok(Json(settings_view(&state, &settings)?))
}

/// Switches billing on or off and sets currency and dunning periods.
#[utoipa::path(put, path = "/api/v1/platform/billing", tag = "billing",
    request_body = BillingSettingsInput,
    responses((status = 200, body = BillingSettingsView), (status = 400, body = super::ErrorBody)))]
pub async fn set_settings(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<BillingSettingsInput>,
) -> ApiResult<Json<BillingSettingsView>> {
    platform(&authed)?;
    let currency = input.currency.trim().to_ascii_uppercase();
    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ApiError::bad_request("currency must be an ISO 4217 code"));
    }
    if input.due_days > 90 || input.grace_days > 90 || input.read_only_days > 365 {
        return Err(ApiError::bad_request(
            "due_days and grace_days must be 0–90, read_only_days 0–365",
        ));
    }
    let store = state.billing.store();
    let before = store.billing_settings().await?;
    let mut settings = before.clone();
    settings.enabled_at = match (before.enabled, input.enabled) {
        (false, true) => Some(clock::now()),
        _ => before.enabled_at,
    };
    settings.enabled = input.enabled;
    settings.currency = currency;
    settings.due_days = input.due_days;
    settings.grace_days = input.grace_days;
    settings.read_only_days = input.read_only_days;
    let entry = audit(&authed, "billing.settings", "billing:settings".into())
        .before(
            serde_json::json!({ "enabled": before.enabled, "currency": before.currency,
            "due_days": before.due_days, "grace_days": before.grace_days,
            "read_only_days": before.read_only_days }),
        )
        .after(
            serde_json::json!({ "enabled": settings.enabled, "currency": settings.currency,
            "due_days": settings.due_days, "grace_days": settings.grace_days,
            "read_only_days": settings.read_only_days }),
        );
    store.save_billing_settings(&settings, entry).await?;
    // Switching billing on or off changes which organizations the gateways serve.
    if before.enabled != settings.enabled {
        state
            .billing
            .refresh_states(&settings, clock::now(), None)
            .await?;
        super::republish(&state, None).await?;
    }
    Ok(Json(settings_view(&state, &settings)?))
}

/// Stores the payment provider and its credentials (sealed with the vault).
#[utoipa::path(put, path = "/api/v1/platform/billing/provider", tag = "billing",
    request_body = PaymentProviderInput,
    responses((status = 200, body = BillingSettingsView), (status = 400, body = super::ErrorBody),
        (status = 503, body = super::ErrorBody)))]
pub async fn set_provider(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<PaymentProviderInput>,
) -> ApiResult<Json<BillingSettingsView>> {
    platform(&authed)?;
    let api_key = input.api_key.trim().to_owned();
    let valid_key = match input.provider {
        PaymentProviderKind::Stripe => ["sk_live_", "sk_test_", "rk_live_", "rk_test_"]
            .iter()
            .any(|p| api_key.starts_with(p)),
        PaymentProviderKind::Mollie => api_key.starts_with("live_") || api_key.starts_with("test_"),
    };
    if !valid_key || api_key.len() > 255 || api_key.contains(char::is_whitespace) {
        return Err(ApiError::bad_request(match input.provider {
            PaymentProviderKind::Stripe => "api_key must be a Stripe secret or restricted key",
            PaymentProviderKind::Mollie => "api_key must be a Mollie API key (live_… or test_…)",
        }));
    }
    let webhook_secret = input
        .webhook_secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if webhook_secret.as_ref().is_some_and(|s| s.len() > 255) {
        return Err(ApiError::bad_request("webhook_secret is too long"));
    }
    if input.provider == PaymentProviderKind::Stripe
        && !webhook_secret
            .as_ref()
            .is_some_and(|s| s.starts_with("whsec_"))
    {
        return Err(ApiError::bad_request(
            "Stripe needs the endpoint's signing secret (whsec_…) as webhook_secret",
        ));
    }
    let sealed = state.billing.seal(&Credentials {
        api_key,
        webhook_secret,
    })?;
    let store = state.billing.store();
    let mut settings = store.billing_settings().await?;
    settings.provider = Some(input.provider.as_str().to_owned());
    settings.sealed_credentials = Some(sealed);
    store
        .save_billing_settings(
            &settings,
            audit(&authed, "billing.provider.set", "billing:provider".into())
                .after(serde_json::json!({ "provider": input.provider })),
        )
        .await?;
    Ok(Json(settings_view(&state, &settings)?))
}

/// Removes the payment provider and its credentials.
#[utoipa::path(delete, path = "/api/v1/platform/billing/provider", tag = "billing",
    responses((status = 204)))]
pub async fn remove_provider(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    platform(&authed)?;
    let store = state.billing.store();
    let mut settings = store.billing_settings().await?;
    let before = settings.provider.take();
    settings.sealed_credentials = None;
    store
        .save_billing_settings(
            &settings,
            audit(
                &authed,
                "billing.provider.remove",
                "billing:provider".into(),
            )
            .before(serde_json::json!({ "provider": before })),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Plans, active ones first, by name.
#[utoipa::path(get, path = "/api/v1/platform/billing/plans", tag = "billing",
    responses((status = 200, body = Vec<PlanView>)))]
pub async fn plans(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<PlanView>>> {
    platform(&authed)?;
    let store = state.billing.store();
    let mut views = Vec::new();
    for plan in store.billing_plans().await? {
        let organizations = store.billing_plan_users(plan.id).await?;
        views.push(PlanView {
            plan,
            organizations,
        });
    }
    Ok(Json(views))
}

/// Creates a plan.
#[utoipa::path(post, path = "/api/v1/platform/billing/plans", tag = "billing",
    request_body = PlanInput,
    responses((status = 201, body = BillingPlan), (status = 400, body = super::ErrorBody),
        (status = 409, body = super::ErrorBody)))]
pub async fn create_plan(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<PlanInput>,
) -> ApiResult<(StatusCode, Json<BillingPlan>)> {
    platform(&authed)?;
    let store = state.billing.store();
    if store.billing_plans().await?.len() >= MAX_PLANS {
        return Err(ApiError::bad_request("at most 100 plans"));
    }
    let plan = plan_from_input(Uuid::now_v7(), &input, clock::now())?;
    store
        .save_billing_plan(
            &plan,
            true,
            audit(
                &authed,
                "billing.plan.create",
                format!("billing-plan:{}", plan.id),
            )
            .after(&plan),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(plan)))
}

/// Changes a plan; issued invoices keep their lines.
#[utoipa::path(put, path = "/api/v1/platform/billing/plans/{id}", tag = "billing",
    params(("id" = Uuid, Path)), request_body = PlanInput,
    responses((status = 200, body = BillingPlan), (status = 404, body = super::ErrorBody)))]
pub async fn update_plan(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
    Json(input): Json<PlanInput>,
) -> ApiResult<Json<BillingPlan>> {
    platform(&authed)?;
    let store = state.billing.store();
    let before = store
        .billing_plan(id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let plan = plan_from_input(id, &input, before.created_at)?;
    store
        .save_billing_plan(
            &plan,
            false,
            audit(&authed, "billing.plan.update", format!("billing-plan:{id}"))
                .before(&before)
                .after(&plan),
        )
        .await?;
    Ok(Json(plan))
}

/// Deletes a plan no organization has.
#[utoipa::path(delete, path = "/api/v1/platform/billing/plans/{id}", tag = "billing",
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn delete_plan(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    platform(&authed)?;
    state
        .billing
        .store()
        .delete_billing_plan(
            id,
            audit(&authed, "billing.plan.delete", format!("billing-plan:{id}")),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Organizations with plan, dunning state and the current period's usage, by name.
#[utoipa::path(get, path = "/api/v1/platform/billing/accounts", tag = "billing",
    params(BillingPageQuery), responses((status = 200, body = AccountPage)))]
pub async fn accounts(
    State(state): State<AppStateRef>,
    authed: Authed,
    Query(query): Query<BillingPageQuery>,
) -> ApiResult<Json<AccountPage>> {
    platform(&authed)?;
    let (offset, limit) = query.range();
    let store = state.billing.store();
    let plans = store.billing_plans().await?;
    let (rows, total) = store.billing_accounts(offset, limit).await?;
    let mut accounts = Vec::with_capacity(rows.len());
    for row in rows {
        accounts.push(account_view(&state, row, &plans).await?);
    }
    Ok(Json(AccountPage { accounts, total }))
}

/// Assigns a plan to an organization (`null`: the default plan).
#[utoipa::path(put, path = "/api/v1/platform/billing/accounts/{org}", tag = "billing",
    params(("org" = Uuid, Path)), request_body = AccountInput,
    responses((status = 200, body = AccountView), (status = 404, body = super::ErrorBody)))]
pub async fn set_account(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(input): Json<AccountInput>,
) -> ApiResult<Json<AccountView>> {
    platform(&authed)?;
    let store = state.billing.store();
    let before = store
        .billing_account(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if let Some(plan) = input.plan_id {
        let plan = store.billing_plan(plan).await?.ok_or_else(|| {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", "unknown plan")
        })?;
        if plan.archived && before.account.plan_id != Some(plan.id) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "the plan is archived",
            ));
        }
    }
    store
        .set_billing_plan(
            org,
            input.plan_id,
            audit(
                &authed,
                "billing.account.plan",
                format!("organization:{org}"),
            )
            .org(org)
            .before(serde_json::json!({ "plan_id": before.account.plan_id }))
            .after(serde_json::json!({ "plan_id": input.plan_id })),
        )
        .await?;
    let plans = store.billing_plans().await?;
    let row = store
        .billing_account(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(account_view(&state, row, &plans).await?))
}

/// Invoices of an organization, newest first (platform view).
#[utoipa::path(get, path = "/api/v1/platform/billing/accounts/{org}/invoices", tag = "billing",
    params(("org" = Uuid, Path), BillingPageQuery),
    responses((status = 200, body = InvoicePage)))]
pub async fn account_invoices(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<BillingPageQuery>,
) -> ApiResult<Json<InvoicePage>> {
    platform(&authed)?;
    let (offset, limit) = query.range();
    let (invoices, total) = state.billing.store().invoices(org, offset, limit).await?;
    Ok(Json(InvoicePage { invoices, total }))
}

/// Marks an invoice paid (outside the provider) or void.
#[utoipa::path(put, path = "/api/v1/platform/billing/invoices/{id}", tag = "billing",
    params(("id" = Uuid, Path)), request_body = InvoiceInput,
    responses((status = 200, body = Invoice), (status = 404, body = super::ErrorBody),
        (status = 409, body = super::ErrorBody)))]
pub async fn set_invoice(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
    Json(input): Json<InvoiceInput>,
) -> ApiResult<Json<Invoice>> {
    platform(&authed)?;
    let action = match input.status {
        InvoiceStatus::Paid => "billing.invoice.paid",
        InvoiceStatus::Void => "billing.invoice.void",
        InvoiceStatus::Open | InvoiceStatus::Failed => {
            return Err(ApiError::bad_request("status must be paid or void"));
        }
    };
    let store = state.billing.store();
    let invoice = store.invoice(id).await?.ok_or_else(ApiError::not_found)?;
    let changed = store
        .set_invoice_status(
            id,
            input.status,
            clock::now(),
            audit(&authed, action, format!("invoice:{id}"))
                .org(invoice.organization_id)
                .after(serde_json::json!({ "number": invoice.number, "manual": true })),
        )
        .await?;
    if !changed {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the invoice is already paid or void",
        ));
    }
    let settings = store.billing_settings().await?;
    if settings.enabled {
        let (_, suspension) = state
            .billing
            .refresh_states(&settings, clock::now(), Some(invoice.organization_id))
            .await?;
        if suspension {
            super::republish(&state, None).await?;
        }
    }
    Ok(Json(
        store.invoice(id).await?.ok_or_else(ApiError::not_found)?,
    ))
}

// ----------------------------------------------------------------------------- tenants

/// Usage of the tenant and its organization in the current period; with billing on also plan,
/// quotas, dunning state and payment method.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/billing", tag = "billing",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = TenantBilling)))]
pub async fn tenant_billing(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<TenantBilling>> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    let store = state.billing.store();
    let (period, from, to) = current_period();
    let daily = store.tenant_usage(tenant, &from, &to).await?;
    let org_days = store.organization_usage(org, &from, &to).await?;
    let organization = usage_total(&org_days);
    let settings = store.billing_settings().await?;
    let mut view = TenantBilling {
        enabled: settings.enabled,
        organization_id: org,
        period: PeriodView {
            period: period.label(),
            start: period.start(),
            end: period.end(),
        },
        tenant: usage_total(&daily),
        organization,
        daily,
        plan: None,
        quotas: Vec::new(),
        state: None,
        state_since: None,
        provider: None,
        payment_method_ready: false,
    };
    if !settings.enabled {
        return Ok(Json(view));
    }
    let row = store
        .billing_account(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let plans = store.billing_plans().await?;
    if let Some(plan) = billing::effective_plan(&row, &plans) {
        let (routes, nodes) = store.organization_counts(org).await?;
        view.quotas = billing::quotas(plan, &organization, routes, nodes);
        view.plan = Some(TenantPlan {
            name: plan.name.clone(),
            description: plan.description.clone(),
            price_cents: plan.price_cents,
            currency: settings.currency.clone(),
        });
    }
    let provider = settings
        .provider
        .as_deref()
        .and_then(PaymentProviderKind::parse);
    view.state = Some(row.account.state);
    view.state_since = Some(row.account.state_since);
    view.payment_method_ready = row.account.payment_method_ready
        && row.account.provider.as_deref() == provider.map(PaymentProviderKind::as_str);
    view.provider = provider.filter(|_| settings.sealed_credentials.is_some());
    Ok(Json(view))
}

/// Usage totals of the tenant per period, newest first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/billing/usage", tag = "billing",
    params(("tenant" = Uuid, Path), UsageQuery),
    responses((status = 200, body = Vec<PeriodUsage>)))]
pub async fn tenant_usage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<Vec<PeriodUsage>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let months = query.months.unwrap_or(6);
    if !(1..=24).contains(&months) {
        return Err(ApiError::bad_request("months must be 1–24"));
    }
    let mut period = Period::containing(clock::now());
    let mut oldest = period;
    for _ in 1..months {
        oldest = oldest.previous();
    }
    let days = state
        .billing
        .store()
        .tenant_usage(tenant, &oldest.first_day(), &period.next().first_day())
        .await?;
    let mut periods = Vec::with_capacity(usize::from(months));
    for _ in 0..months {
        let label = period.label();
        let in_period: Vec<DailyUsage> = days
            .iter()
            .filter(|d| d.day.starts_with(&label))
            .cloned()
            .collect();
        periods.push(PeriodUsage {
            period: label,
            totals: usage_total(&in_period),
        });
        period = period.previous();
    }
    Ok(Json(periods))
}

/// Invoices of an organization, newest first.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/billing/invoices", tag = "billing",
    params(("org" = Uuid, Path), BillingPageQuery),
    responses((status = 200, body = InvoicePage)))]
pub async fn invoices(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<BillingPageQuery>,
) -> ApiResult<Json<InvoicePage>> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgRead, Scope::Org(org))?;
    let (offset, limit) = query.range();
    let (invoices, total) = state.billing.store().invoices(org, offset, limit).await?;
    Ok(Json(InvoicePage { invoices, total }))
}

fn return_path(input: Option<HostedInput>) -> ApiResult<String> {
    let path = input
        .and_then(|i| i.return_path)
        .unwrap_or_else(|| "/settings".into());
    let safe = path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 300
        && !path.contains(['\\', '\r', '\n']);
    if safe {
        Ok(path)
    } else {
        Err(ApiError::bad_request(
            "return_path must be a path on the console",
        ))
    }
}

/// The provider's hosted page to add a payment method (no card data passes through opngw).
#[utoipa::path(post, path = "/api/v1/organizations/{org}/billing/checkout", tag = "billing",
    params(("org" = Uuid, Path)), request_body = HostedInput,
    responses((status = 200, body = HostedPage), (status = 409, body = super::ErrorBody),
        (status = 502, body = super::ErrorBody)))]
pub async fn checkout(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    input: Option<Json<HostedInput>>,
) -> ApiResult<Json<HostedPage>> {
    hosted(&state, &authed, org, false, input.map(|Json(i)| i)).await
}

/// The provider's hosted page to manage the payment method (Mollie: a new mandate).
#[utoipa::path(post, path = "/api/v1/organizations/{org}/billing/portal", tag = "billing",
    params(("org" = Uuid, Path)), request_body = HostedInput,
    responses((status = 200, body = HostedPage), (status = 409, body = super::ErrorBody),
        (status = 502, body = super::ErrorBody)))]
pub async fn portal(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    input: Option<Json<HostedInput>>,
) -> ApiResult<Json<HostedPage>> {
    hosted(&state, &authed, org, true, input.map(|Json(i)| i)).await
}

async fn hosted(
    state: &AppStateRef,
    authed: &Authed,
    org: Uuid,
    portal: bool,
    input: Option<HostedInput>,
) -> ApiResult<Json<HostedPage>> {
    visible_org(state, authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let path = return_path(input)?;
    let url = state
        .billing
        .hosted_page(org, portal, &path, authed.actor.user.id)
        .await?;
    Ok(Json(HostedPage { url }))
}

/// Events of the payment provider (signed; the tenant console passes them on unchanged).
#[utoipa::path(post, path = "/api/v1/billing/webhook/{token}", tag = "billing",
    params(("token" = String, Path)),
    responses((status = 204), (status = 401, body = super::ErrorBody),
        (status = 404, body = super::ErrorBody)))]
pub async fn webhook(
    State(state): State<AppStateRef>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let republish = state
        .billing
        .handle_webhook(&token, &headers, &body, clock::now())
        .await
        .inspect_err(|err| {
            if let BillingError::Webhook(e) = err {
                tracing::warn!(error = %e, "billing webhook refused");
            }
        })?;
    if republish {
        super::republish(&state, None).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- gate

/// The organization a tenant-surface path refers to, and whether it creates a route.
async fn path_org(state: &AppStateRef, path: &str) -> Option<(Uuid, bool)> {
    let path = path
        .strip_prefix("/api/v1/")
        .or_else(|| path.strip_prefix("/api/"))
        .unwrap_or(path)
        .trim_start_matches('/');
    let mut parts = path.split('/');
    match (
        parts.next(),
        parts.next().and_then(|id| Uuid::parse_str(id).ok()),
    ) {
        (Some("tenants"), Some(tenant)) => {
            let rest: Vec<&str> = parts.collect();
            if rest.first() == Some(&"billing") {
                return None;
            }
            let route = rest.as_slice() == ["routes"];
            let org = state.store.tenant(tenant).await.ok()??.organization_id;
            Some((org, route))
        }
        (Some("organizations"), Some(org)) => {
            if parts.next() == Some("billing") {
                return None;
            }
            Some((org, false))
        }
        _ => None,
    }
}

/// Refuses changes while the organization is read-only or suspended, and routes beyond the
/// plan (ADR-0110 §5). Reads, billing paths and the platform surface are never gated.
pub(super) async fn gate(
    State(state): State<AppStateRef>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return next.run(request).await;
    }
    let Some((org, creates_route)) = path_org(&state, request.uri().path()).await else {
        return next.run(request).await;
    };
    match state.billing.store().billing_gate(org).await {
        Ok(Some((billing_state, _))) if billing_state.blocks_writes() => ApiError::new(
            StatusCode::PAYMENT_REQUIRED,
            "billing_read_only",
            format!(
                "the organization is {} because of unpaid invoices; changes are possible again once they are paid",
                if billing_state == DunningState::Suspended { "suspended" } else { "read-only" }
            ),
        )
        .into_response(),
        Ok(Some((_, Some(max_routes)))) if creates_route && *request.method() == Method::POST => {
            match state.billing.store().organization_counts(org).await {
                Ok((routes, _)) if routes >= u64::try_from(max_routes).unwrap_or(0) => {
                    ApiError::new(
                        StatusCode::PAYMENT_REQUIRED,
                        "plan_limit",
                        format!("the plan allows {max_routes} routes"),
                    )
                    .into_response()
                }
                Ok(_) => next.run(request).await,
                Err(err) => ApiError::from(err).into_response(),
            }
        }
        Ok(_) => next.run(request).await,
        Err(err) => ApiError::from(err).into_response(),
    }
}

// ----------------------------------------------------------------------------- routes

/// Tenant-surface routes (both surfaces read the tenant view).
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/billing", get(tenant_billing))
        .route("/tenants/{tenant}/billing/usage", get(tenant_usage))
        .route("/organizations/{org}/billing/invoices", get(invoices))
        .route("/organizations/{org}/billing/checkout", post(checkout))
        .route("/organizations/{org}/billing/portal", post(portal))
}

/// Platform routes.
pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/platform/billing", get(settings).put(set_settings))
        .route(
            "/platform/billing/provider",
            put(set_provider).delete(remove_provider),
        )
        .route("/platform/billing/plans", get(plans).post(create_plan))
        .route(
            "/platform/billing/plans/{id}",
            put(update_plan).delete(delete_plan),
        )
        .route("/platform/billing/accounts", get(accounts))
        .route("/platform/billing/accounts/{org}", put(set_account))
        .route(
            "/platform/billing/accounts/{org}/invoices",
            get(account_invoices),
        )
        .route("/platform/billing/invoices/{id}", put(set_invoice))
}

/// Provider webhooks (no session, signed).
pub(super) fn webhook_router() -> Router<AppStateRef> {
    Router::new()
        .route("/api/v1/billing/webhook/{token}", post(webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BYTES))
}
