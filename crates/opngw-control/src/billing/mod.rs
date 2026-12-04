//! Usage and billing (ADR-0110): billing periods, plans and their quotas, invoices from the
//! gateways' meters, payment providers behind [`PaymentProvider`] (Stripe, Mollie), webhooks and
//! dunning.

pub mod http;
pub mod mollie;
pub mod stripe;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::HeaderMap;
use opngw_pki::vault::Vault;
use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime, Time};
use tokio::sync::watch;
use uuid::Uuid;

use crate::audit::AuditEntry;
use crate::clock;
use crate::store::{
    BillingAccountRow, BillingPlan, BillingSettings, BillingStore, DunningState, Invoice,
    InvoiceLine, InvoiceStatus, StoreError, UsageTotals,
};

/// How often the billing job runs.
pub const INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);
/// Days of usage kept in `tenant_usage`.
pub const USAGE_DAYS: i64 = 400;
/// Vault context of the provider credentials.
pub const CREDENTIALS_CONTEXT: &str = "billing:provider";

/// The payment provider of the installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PaymentProviderKind {
    Stripe,
    Mollie,
}

impl PaymentProviderKind {
    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Mollie => "mollie",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "stripe" => Some(Self::Stripe),
            "mollie" => Some(Self::Mollie),
            _ => None,
        }
    }
}

/// Provider credentials (sealed as JSON).
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub api_key: String,
    #[serde(default)]
    pub webhook_secret: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").finish_non_exhaustive()
    }
}

/// A customer to create at the provider.
#[derive(Debug)]
pub struct CustomerInput<'a> {
    pub organization: Uuid,
    pub name: &'a str,
}

/// What a hosted page or a collection needs.
#[derive(Debug)]
pub struct HostedRequest<'a> {
    pub organization: Uuid,
    pub customer: &'a str,
    pub currency: &'a str,
    /// Where the provider sends the person back.
    pub return_url: &'a str,
    /// Where the provider posts events (Mollie takes it per payment).
    pub webhook_url: &'a str,
}

/// How the provider collects an invoice.
#[derive(Debug, Clone)]
pub struct Collection {
    /// The provider's invoice or payment id.
    pub reference: String,
    /// The provider's page to view or pay it.
    pub hosted_url: Option<String>,
}

/// What a webhook tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderEvent {
    /// The customer has a payment method (Stripe setup, Mollie mandate).
    PaymentMethodReady { customer: String },
    /// An invoice was paid.
    InvoicePaid { invoice: Uuid },
    /// Collecting an invoice failed.
    InvoiceFailed { invoice: Uuid },
}

/// A verified webhook: its id (processed once) and its events.
#[derive(Debug, Clone)]
pub struct WebhookEvents {
    pub id: String,
    pub events: Vec<ProviderEvent>,
}

/// Why a webhook was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookError {
    /// Missing or wrong signature.
    #[error("invalid webhook signature: {0}")]
    Signature(&'static str),
    /// Not an event the provider sends.
    #[error("invalid webhook: {0}")]
    Invalid(String),
    /// The provider could not be asked.
    #[error("{0}")]
    Unavailable(String),
}

/// A payment provider (ADR-0110 §4). No card data passes through opngw: payment methods are
/// added on the provider's hosted pages.
#[async_trait]
pub trait PaymentProvider: Send + Sync {
    /// Which provider.
    fn kind(&self) -> PaymentProviderKind;
    /// Creates the customer of an organization; answers its id.
    async fn create_customer(&self, customer: &CustomerInput<'_>) -> Result<String, String>;
    /// The hosted page that adds a payment method.
    async fn checkout(&self, request: &HostedRequest<'_>) -> Result<String, String>;
    /// The hosted page that manages payment methods (and invoices, where the provider has them).
    async fn portal(&self, request: &HostedRequest<'_>) -> Result<String, String>;
    /// Hands an invoice to the provider for collection.
    async fn collect(
        &self,
        invoice: &Invoice,
        customer: &str,
        mandate: bool,
        request: &HostedRequest<'_>,
    ) -> Result<Collection, String>;
    /// Verifies and reads a webhook.
    async fn webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: i64,
    ) -> Result<WebhookEvents, WebhookError>;
}

/// Errors of billing operations.
#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    /// Billing is switched off.
    #[error("billing is not enabled on this installation")]
    Disabled,
    /// No payment provider is configured.
    #[error("no payment provider is configured")]
    NoProvider,
    /// Sealing needs the vault.
    #[error("the payment provider needs [pki] (the vault seals its credentials)")]
    NoVault,
    /// The provider failed.
    #[error("{0}")]
    Provider(String),
    /// A webhook was refused.
    #[error(transparent)]
    Webhook(#[from] WebhookError),
    /// Unknown webhook URL or organization.
    #[error("not found")]
    NotFound,
    /// Persistence failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// API bases of the providers (overridden by tests).
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub stripe: String,
    pub mollie: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            stripe: "https://api.stripe.com".into(),
            mollie: "https://api.mollie.com".into(),
        }
    }
}

/// A billing period: a calendar month in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub year: i32,
    pub month: Month,
}

impl Period {
    /// The period that contains `at`.
    #[must_use]
    pub fn containing(at: OffsetDateTime) -> Self {
        let at = at.to_offset(time::UtcOffset::UTC);
        Self {
            year: at.year(),
            month: at.month(),
        }
    }

    /// Parses `YYYY-MM`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (year, month) = text.split_once('-')?;
        let month: u8 = month.parse().ok()?;
        Some(Self {
            year: year.parse().ok().filter(|y| (2000..=9999).contains(y))?,
            month: Month::try_from(month).ok()?,
        })
    }

    /// The period before.
    #[must_use]
    pub fn previous(self) -> Self {
        if self.month == Month::January {
            Self {
                year: self.year - 1,
                month: Month::December,
            }
        } else {
            Self {
                year: self.year,
                month: self.month.previous(),
            }
        }
    }

    /// The period after.
    #[must_use]
    pub fn next(self) -> Self {
        if self.month == Month::December {
            Self {
                year: self.year + 1,
                month: Month::January,
            }
        } else {
            Self {
                year: self.year,
                month: self.month.next(),
            }
        }
    }

    /// `YYYY-MM`.
    #[must_use]
    pub fn label(self) -> String {
        format!("{:04}-{:02}", self.year, u8::from(self.month))
    }

    /// First day (`YYYY-MM-01`).
    #[must_use]
    pub fn first_day(self) -> String {
        format!("{}-01", self.label())
    }

    /// Start of the period.
    #[must_use]
    pub fn start(self) -> OffsetDateTime {
        Date::from_calendar_date(self.year, self.month, 1).map_or(OffsetDateTime::UNIX_EPOCH, |d| {
            d.with_time(Time::MIDNIGHT).assume_utc()
        })
    }

    /// End of the period (the start of the next).
    #[must_use]
    pub fn end(self) -> OffsetDateTime {
        self.next().start()
    }
}

/// Usage measured against one quota of a plan.
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
pub struct BillingQuota {
    /// `requests`, `bandwidth`, `routes` or `nodes`.
    pub kind: &'static str,
    /// Used in the period (requests, bandwidth) or now (routes, nodes).
    pub used: u64,
    /// Included or allowed; `null`: none included (requests, bandwidth) or unlimited.
    pub included: Option<u64>,
    /// `requests`, `bytes` or `count`.
    pub unit: &'static str,
    /// Overage price per million requests or per GB, in cents (requests, bandwidth).
    pub overage_cents: Option<i64>,
}

fn non_negative(value: Option<i64>) -> Option<u64> {
    value.map(|v| u64::try_from(v).unwrap_or(0))
}

/// The plan's quotas with the organization's usage.
#[must_use]
pub fn quotas(
    plan: &BillingPlan,
    usage: &UsageTotals,
    routes: u64,
    nodes: u64,
) -> Vec<BillingQuota> {
    vec![
        BillingQuota {
            kind: "requests",
            used: usage.requests,
            included: non_negative(plan.included_requests),
            unit: "requests",
            overage_cents: Some(plan.request_overage_cents_per_million),
        },
        BillingQuota {
            kind: "bandwidth",
            used: usage.bytes_out,
            included: non_negative(plan.included_bandwidth_bytes),
            unit: "bytes",
            overage_cents: Some(plan.bandwidth_overage_cents_per_gb),
        },
        BillingQuota {
            kind: "routes",
            used: routes,
            included: non_negative(plan.max_routes),
            unit: "count",
            overage_cents: None,
        },
        BillingQuota {
            kind: "nodes",
            used: nodes,
            included: non_negative(plan.max_nodes),
            unit: "count",
            overage_cents: None,
        },
    ]
}

/// `ceil(quantity * price / per)` in cents, saturating.
fn overage_amount(quantity: u64, price: i64, per: u64) -> i64 {
    let price = u128::try_from(price.max(0)).unwrap_or(0);
    let amount = (u128::from(quantity) * price).div_ceil(u128::from(per));
    i64::try_from(amount).unwrap_or(i64::MAX)
}

/// The lines of a period's invoice: the plan price and the overage of requests and bandwidth.
#[must_use]
pub fn invoice_lines(plan: &BillingPlan, usage: &UsageTotals, period: Period) -> Vec<InvoiceLine> {
    let mut lines = Vec::new();
    if plan.price_cents > 0 {
        lines.push(InvoiceLine {
            kind: "plan".into(),
            description: format!("{} ({})", plan.name, period.label()),
            quantity: 1,
            unit: "period".into(),
            amount_cents: plan.price_cents,
        });
    }
    let included = non_negative(plan.included_requests).unwrap_or(0);
    let over = usage.requests.saturating_sub(included);
    let amount = overage_amount(over, plan.request_overage_cents_per_million, 1_000_000);
    if amount > 0 {
        lines.push(InvoiceLine {
            kind: "requests".into(),
            description: format!("Requests beyond the plan ({over})"),
            quantity: over,
            unit: "requests".into(),
            amount_cents: amount,
        });
    }
    let included = non_negative(plan.included_bandwidth_bytes).unwrap_or(0);
    let over = usage.bytes_out.saturating_sub(included);
    let amount = overage_amount(over, plan.bandwidth_overage_cents_per_gb, 1_000_000_000);
    if amount > 0 {
        lines.push(InvoiceLine {
            kind: "bandwidth".into(),
            description: format!("Bandwidth beyond the plan ({over} bytes)"),
            quantity: over,
            unit: "bytes".into(),
            amount_cents: amount,
        });
    }
    lines
}

/// The dunning state for an oldest unpaid invoice overdue since `overdue_since` (ADR-0110 §5).
#[must_use]
pub fn dunning_state(
    overdue_since: Option<OffsetDateTime>,
    now: OffsetDateTime,
    grace_days: u32,
    read_only_days: u32,
) -> DunningState {
    let Some(since) = overdue_since.filter(|since| *since <= now) else {
        return DunningState::Active;
    };
    let overdue = now - since;
    let grace = time::Duration::days(i64::from(grace_days));
    let read_only = grace + time::Duration::days(i64::from(read_only_days));
    if overdue < grace {
        DunningState::Grace
    } else if overdue < read_only {
        DunningState::ReadOnly
    } else {
        DunningState::Suspended
    }
}

/// The plan that applies to an account: the assigned one, else the default.
#[must_use]
pub fn effective_plan<'a>(
    account: &BillingAccountRow,
    plans: &'a [BillingPlan],
) -> Option<&'a BillingPlan> {
    match account.account.plan_id {
        Some(id) => plans.iter().find(|p| p.id == id),
        None => plans.iter().find(|p| p.is_default),
    }
}

/// What a run of the billing job did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickOutcome {
    pub invoices_created: usize,
    pub invoices_collected: usize,
    pub state_changes: usize,
    /// An organization entered or left `suspended`: the snapshot must be published again.
    pub suspension_changed: bool,
}

/// Billing of the installation.
pub struct Billing {
    store: Arc<dyn BillingStore>,
    vault: Option<Arc<Vault>>,
    endpoints: Endpoints,
    /// Origin of the tenant console: return and webhook URLs.
    origin: String,
    http: http::Client,
}

impl std::fmt::Debug for Billing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Billing")
            .field("endpoints", &self.endpoints)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// Lower-case hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl Billing {
    /// Billing on `store`; `origin` is the tenant console's.
    #[must_use]
    pub fn new(
        store: Arc<dyn BillingStore>,
        vault: Option<Arc<Vault>>,
        endpoints: Endpoints,
        origin: &str,
    ) -> Self {
        Self {
            store,
            vault,
            endpoints,
            origin: origin.trim_end_matches('/').to_owned(),
            http: http::Client::default(),
        }
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn BillingStore> {
        &self.store
    }

    /// The URL the provider posts webhooks to (through the tenant console).
    #[must_use]
    pub fn webhook_url(&self, token: &str) -> String {
        format!("{}/api/billing/webhook/{token}", self.origin)
    }

    /// Where hosted pages send people back.
    #[must_use]
    pub fn return_url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    /// Seals provider credentials.
    ///
    /// # Errors
    ///
    /// Without the vault.
    pub fn seal(&self, credentials: &Credentials) -> Result<Vec<u8>, BillingError> {
        let vault = self.vault.as_ref().ok_or(BillingError::NoVault)?;
        let plain =
            serde_json::to_vec(credentials).map_err(|e| BillingError::Provider(e.to_string()))?;
        vault
            .seal(CREDENTIALS_CONTEXT, &plain)
            .map_err(|e| BillingError::Provider(e.to_string()))
    }

    /// Opens the stored credentials.
    ///
    /// # Errors
    ///
    /// Without the vault or with undecodable credentials.
    pub fn credentials(
        &self,
        settings: &BillingSettings,
    ) -> Result<Option<Credentials>, BillingError> {
        let Some(sealed) = &settings.sealed_credentials else {
            return Ok(None);
        };
        let vault = self.vault.as_ref().ok_or(BillingError::NoVault)?;
        let plain = vault
            .open(CREDENTIALS_CONTEXT, sealed)
            .map_err(|e| BillingError::Provider(e.to_string()))?;
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(|e| BillingError::Provider(format!("stored credentials: {e}")))
    }

    /// The configured provider, if any.
    ///
    /// # Errors
    ///
    /// When the credentials cannot be opened.
    pub fn provider(
        &self,
        settings: &BillingSettings,
    ) -> Result<Option<Box<dyn PaymentProvider>>, BillingError> {
        let Some(kind) = settings
            .provider
            .as_deref()
            .and_then(PaymentProviderKind::parse)
        else {
            return Ok(None);
        };
        let Some(credentials) = self.credentials(settings)? else {
            return Ok(None);
        };
        let provider: Box<dyn PaymentProvider> = match kind {
            PaymentProviderKind::Stripe => Box::new(stripe::Stripe::new(
                &self.endpoints.stripe,
                credentials.api_key,
                credentials.webhook_secret,
                self.http.clone(),
            )),
            PaymentProviderKind::Mollie => Box::new(mollie::Mollie::new(
                &self.endpoints.mollie,
                credentials.api_key,
                credentials.webhook_secret,
                self.http.clone(),
            )),
        };
        Ok(Some(provider))
    }

    /// The provider's customer of an organization, created when there is none for this provider.
    async fn customer(
        &self,
        provider: &dyn PaymentProvider,
        row: &BillingAccountRow,
        actor: Option<Uuid>,
    ) -> Result<String, BillingError> {
        let kind = provider.kind().as_str();
        if row.account.provider.as_deref() == Some(kind)
            && let Some(customer) = &row.account.customer_id
        {
            return Ok(customer.clone());
        }
        let customer = provider
            .create_customer(&CustomerInput {
                organization: row.organization_id,
                name: &row.organization_name,
            })
            .await
            .map_err(BillingError::Provider)?;
        self.store
            .set_billing_customer(
                row.organization_id,
                kind,
                &customer,
                AuditEntry::new(
                    actor,
                    "billing.customer",
                    format!("organization:{}", row.organization_id),
                )
                .org(row.organization_id)
                .after(serde_json::json!({ "provider": kind })),
            )
            .await?;
        Ok(customer)
    }

    /// The provider's hosted page to add (`portal = false`) or manage a payment method.
    ///
    /// # Errors
    ///
    /// Billing off, no provider, unknown organization, provider failures.
    pub async fn hosted_page(
        &self,
        org: Uuid,
        portal: bool,
        return_path: &str,
        actor: Uuid,
    ) -> Result<String, BillingError> {
        let settings = self.store.billing_settings().await?;
        if !settings.enabled {
            return Err(BillingError::Disabled);
        }
        let provider = self.provider(&settings)?.ok_or(BillingError::NoProvider)?;
        let row = self
            .store
            .billing_account(org)
            .await?
            .ok_or(BillingError::NotFound)?;
        let customer = self.customer(provider.as_ref(), &row, Some(actor)).await?;
        let return_url = self.return_url(return_path);
        let webhook_url = self.webhook_url(&settings.webhook_token);
        let request = HostedRequest {
            organization: org,
            customer: &customer,
            currency: &settings.currency,
            return_url: &return_url,
            webhook_url: &webhook_url,
        };
        let url = if portal {
            provider.portal(&request).await
        } else {
            provider.checkout(&request).await
        }
        .map_err(BillingError::Provider)?;
        let action = if portal {
            "billing.portal"
        } else {
            "billing.checkout"
        };
        self.store
            .touch_billing_account(
                org,
                AuditEntry::new(Some(actor), action, format!("organization:{org}"))
                    .org(org)
                    .after(serde_json::json!({ "provider": provider.kind().as_str() })),
            )
            .await?;
        Ok(url)
    }

    /// Recomputes the dunning state of every organization (or one); whether an organization
    /// entered or left `suspended`.
    ///
    /// # Errors
    ///
    /// Store failures.
    pub async fn refresh_states(
        &self,
        settings: &BillingSettings,
        now: OffsetDateTime,
        only: Option<Uuid>,
    ) -> Result<(usize, bool), BillingError> {
        let mut changes = 0;
        let mut suspension = false;
        for (org, since) in self.store.overdue_since().await? {
            if only.is_some_and(|o| o != org) {
                continue;
            }
            let Some(row) = self.store.billing_account(org).await? else {
                continue;
            };
            let current = row.account.state;
            let next = dunning_state(since, now, settings.grace_days, settings.read_only_days);
            if next == current {
                continue;
            }
            self.store
                .set_billing_state(
                    org,
                    next,
                    AuditEntry::new(None, "billing.state", format!("organization:{org}"))
                        .org(org)
                        .before(serde_json::json!({ "state": current }))
                        .after(serde_json::json!({ "state": next })),
                )
                .await?;
            tracing::info!(%org, from = current.as_str(), to = next.as_str(), "billing state changed");
            changes += 1;
            suspension |= (current == DunningState::Suspended) != (next == DunningState::Suspended);
        }
        Ok((changes, suspension))
    }

    /// Invoices the period before `now` for every organization with a plan (once).
    async fn invoice_period(
        &self,
        settings: &BillingSettings,
        now: OffsetDateTime,
    ) -> Result<usize, BillingError> {
        let period = Period::containing(now).previous();
        // Periods that ended before billing was switched on are never invoiced.
        if settings.enabled_at.is_none_or(|at| at >= period.end()) {
            return Ok(0);
        }
        let plans = self.store.billing_plans().await?;
        let (from, to) = (period.first_day(), period.next().first_day());
        let mut created = 0;
        let mut offset = 0;
        loop {
            let (rows, total) = self.store.billing_accounts(offset, 200).await?;
            for row in &rows {
                let Some(plan) = effective_plan(row, &plans) else {
                    continue;
                };
                if row.organization_created_at >= period.end() {
                    continue;
                }
                let days = self
                    .store
                    .organization_usage(row.organization_id, &from, &to)
                    .await?;
                let lines = invoice_lines(plan, &crate::store::usage_total(&days), period);
                let total_cents: i64 = lines.iter().map(|l| l.amount_cents).sum();
                if total_cents <= 0 {
                    continue;
                }
                let invoice = Invoice {
                    id: Uuid::now_v7(),
                    organization_id: row.organization_id,
                    organization_name: row.organization_name.clone(),
                    number: String::new(),
                    period: period.label(),
                    plan_name: plan.name.clone(),
                    currency: settings.currency.clone(),
                    lines,
                    total_cents,
                    status: InvoiceStatus::Open,
                    provider: None,
                    provider_ref: None,
                    hosted_url: None,
                    issued_at: now,
                    due_at: now + time::Duration::days(i64::from(settings.due_days)),
                    failed_at: None,
                    paid_at: None,
                };
                let audit = AuditEntry::new(
                    None,
                    "billing.invoice.create",
                    format!("invoice:{}", invoice.id),
                )
                .org(row.organization_id);
                if self.store.create_invoice(&invoice, audit).await? {
                    created += 1;
                }
            }
            offset += 200;
            if offset >= total || rows.is_empty() {
                break;
            }
        }
        Ok(created)
    }

    /// Hands open invoices without a provider reference to the provider.
    async fn collect(&self, settings: &BillingSettings) -> Result<usize, BillingError> {
        let Some(provider) = self.provider(settings)? else {
            return Ok(0);
        };
        let webhook_url = self.webhook_url(&settings.webhook_token);
        let return_url = self.return_url("/");
        let mut collected = 0;
        for invoice in self.store.uncollected_invoices().await? {
            let Some(row) = self.store.billing_account(invoice.organization_id).await? else {
                continue;
            };
            let outcome = async {
                let customer = self.customer(provider.as_ref(), &row, None).await?;
                let mandate = row.account.provider.as_deref() == Some(provider.kind().as_str())
                    && row.account.payment_method_ready;
                let request = HostedRequest {
                    organization: invoice.organization_id,
                    customer: &customer,
                    currency: &invoice.currency,
                    return_url: &return_url,
                    webhook_url: &webhook_url,
                };
                provider
                    .collect(&invoice, &customer, mandate, &request)
                    .await
                    .map_err(BillingError::Provider)
            }
            .await;
            match outcome {
                Ok(collection) => {
                    self.store
                        .record_collection(
                            invoice.id,
                            provider.kind().as_str(),
                            &collection.reference,
                            collection.hosted_url.as_deref(),
                        )
                        .await?;
                    collected += 1;
                }
                Err(err) => {
                    tracing::warn!(invoice = %invoice.id, error = %err, "billing: cannot collect the invoice, retrying later");
                }
            }
        }
        Ok(collected)
    }

    /// One run of the billing job at `now`: prune old usage, invoice the last period, collect,
    /// and update dunning states.
    ///
    /// # Errors
    ///
    /// Store failures (provider failures are logged and retried).
    pub async fn tick(&self, now: OffsetDateTime) -> Result<TickOutcome, BillingError> {
        let before = (now - time::Duration::days(USAGE_DAYS)).date().to_string();
        self.store.prune_tenant_usage(&before).await?;
        let settings = self.store.billing_settings().await?;
        if !settings.enabled {
            return Ok(TickOutcome::default());
        }
        let invoices_created = self.invoice_period(&settings, now).await?;
        let invoices_collected = self.collect(&settings).await?;
        let (state_changes, suspension_changed) = self.refresh_states(&settings, now, None).await?;
        Ok(TickOutcome {
            invoices_created,
            invoices_collected,
            state_changes,
            suspension_changed,
        })
    }

    /// Verifies and applies a provider webhook posted to `token`; whether the snapshot must be
    /// published again.
    ///
    /// # Errors
    ///
    /// Unknown token, no provider, refused webhooks.
    pub async fn handle_webhook(
        &self,
        token: &str,
        headers: &HeaderMap,
        body: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, BillingError> {
        let settings = self.store.billing_settings().await?;
        if !constant_time_eq(token, &settings.webhook_token) {
            return Err(BillingError::NotFound);
        }
        let provider = self.provider(&settings)?.ok_or(BillingError::NoProvider)?;
        let kind = provider.kind().as_str();
        let verified = provider
            .webhook(headers, body, now.unix_timestamp())
            .await?;
        for event in &verified.events {
            match event {
                ProviderEvent::PaymentMethodReady { customer } => {
                    if let Some(org) = self.store.set_payment_method_ready(kind, customer).await? {
                        tracing::info!(%org, provider = kind, "billing: payment method ready");
                    }
                }
                ProviderEvent::InvoicePaid { invoice }
                | ProviderEvent::InvoiceFailed { invoice } => {
                    let Some(found) = self.store.invoice(*invoice).await? else {
                        continue;
                    };
                    let (status, action) = if matches!(event, ProviderEvent::InvoicePaid { .. }) {
                        (InvoiceStatus::Paid, "billing.invoice.paid")
                    } else {
                        (InvoiceStatus::Failed, "billing.invoice.failed")
                    };
                    self.store
                        .set_invoice_status(
                            found.id,
                            status,
                            now,
                            AuditEntry::new(None, action, format!("invoice:{}", found.id))
                                .org(found.organization_id)
                                .after(
                                    serde_json::json!({ "provider": kind, "number": found.number }),
                                ),
                        )
                        .await?;
                }
            }
        }
        // Processed (idempotently) before it is recorded, so a failure above is retried.
        if !self.store.record_webhook_event(kind, &verified.id).await? {
            tracing::debug!(event = %verified.id, "billing webhook replayed");
        }
        if !settings.enabled {
            return Ok(false);
        }
        let (_, suspension) = self.refresh_states(&settings, now, None).await?;
        Ok(suspension)
    }
}

/// The billing job: every [`INTERVAL`], publishing the snapshot again when a suspension changes.
pub async fn run(state: Arc<crate::api::AppState>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        match state.billing.tick(clock::now()).await {
            Ok(outcome) => {
                if outcome.invoices_created + outcome.invoices_collected + outcome.state_changes > 0
                {
                    tracing::info!(?outcome, "billing run");
                }
                if outcome.suspension_changed
                    && let Err(err) = crate::api::republish(&state, None).await
                {
                    tracing::error!(error = %err.message(), "billing: cannot publish the configuration");
                }
            }
            Err(err) => tracing::error!(error = %err, "billing run failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(year: i32, month: u8, day: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, Month::try_from(month).unwrap(), day)
            .unwrap()
            .with_time(Time::MIDNIGHT)
            .assume_utc()
    }

    fn plan() -> BillingPlan {
        BillingPlan {
            id: Uuid::now_v7(),
            name: "Pro".into(),
            description: String::new(),
            price_cents: 2_900,
            included_requests: Some(1_000_000),
            included_bandwidth_bytes: Some(10_000_000_000),
            max_routes: Some(10),
            max_nodes: None,
            request_overage_cents_per_million: 50,
            bandwidth_overage_cents_per_gb: 8,
            is_default: false,
            archived: false,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn periods() {
        let at = day(2026, 1, 15) + time::Duration::hours(10);
        let p = Period::containing(at);
        assert_eq!(p.label(), "2026-01");
        assert_eq!(p.previous().label(), "2025-12");
        assert_eq!(p.previous().next(), p);
        assert_eq!(p.first_day(), "2026-01-01");
        assert_eq!(p.end(), day(2026, 2, 1));
        assert_eq!(
            Period::parse("2026-12").map(Period::label).as_deref(),
            Some("2026-12")
        );
        assert_eq!(Period::parse("2026-13"), None);
    }

    #[test]
    fn lines_bill_overage_rounded_up() {
        let period = Period::parse("2026-11").unwrap();
        let usage = UsageTotals {
            requests: 1_000_001,
            bytes_in: 5,
            bytes_out: 10_000_000_001,
        };
        let lines = invoice_lines(&plan(), &usage, period);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].amount_cents, 2_900);
        assert_eq!((lines[1].quantity, lines[1].amount_cents), (1, 1));
        assert_eq!((lines[2].quantity, lines[2].amount_cents), (1, 1));
        let usage = UsageTotals {
            requests: 3_000_000,
            bytes_in: 0,
            bytes_out: 0,
        };
        let lines = invoice_lines(&plan(), &usage, period);
        assert_eq!(lines[1].amount_cents, 100, "2 million beyond at 50 cents");
        let within = invoice_lines(&plan(), &UsageTotals::default(), period);
        assert_eq!(within.len(), 1);
    }

    #[test]
    fn dunning() {
        let since = day(2026, 12, 1);
        let at = |days: i64| since + time::Duration::days(days);
        assert_eq!(dunning_state(None, at(100), 14, 14), DunningState::Active);
        assert_eq!(
            dunning_state(Some(since), at(-1), 14, 14),
            DunningState::Active
        );
        assert_eq!(
            dunning_state(Some(since), at(0), 14, 14),
            DunningState::Grace
        );
        assert_eq!(
            dunning_state(Some(since), at(13), 14, 14),
            DunningState::Grace
        );
        assert_eq!(
            dunning_state(Some(since), at(14), 14, 14),
            DunningState::ReadOnly
        );
        assert_eq!(
            dunning_state(Some(since), at(28), 14, 14),
            DunningState::Suspended
        );
        assert_eq!(
            dunning_state(Some(since), at(0), 0, 0),
            DunningState::Suspended
        );
    }
}
