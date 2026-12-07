//! Persistence of usage and billing (ADR-0110): requests and bytes per tenant and day, the
//! installation's billing settings, plans, billing accounts of organizations, invoices and
//! processed webhook events.

use crate::store::db::{Db, Tx};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Tenants whose organization is suspended while billing is on: the snapshot leaves their routing
/// out (ADR-0110 §5); nothing is deleted.
/// Also the tenants suspended while they wait for their deletion (ADR-0164 addendum; see
/// `deletions::DELETION_SUSPENDED_TENANTS`, the same subquery).
pub(super) const SUSPENDED_TENANTS: &str = "SELECT t.id FROM tenants t JOIN billing_accounts b \
     ON b.organization_id = t.organization_id WHERE b.state = 'suspended' \
     AND EXISTS (SELECT 1 FROM billing_settings WHERE enabled = 1) \
     UNION SELECT tenant_id FROM deletion_schedules WHERE suspend = 1 AND tenant_id IS NOT NULL \
     UNION SELECT t.id FROM tenants t JOIN deletion_schedules s \
     ON s.organization_id = t.organization_id WHERE s.kind = 'organization' AND s.suspend = 1";

/// Requests and bytes of one tenant on one day, as reported by a gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantUsageCount {
    pub tenant: String,
    /// UTC day (`YYYY-MM-DD`).
    pub day: String,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Usage totals over some days.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct UsageTotals {
    /// Requests routed.
    pub requests: u64,
    /// Request body bytes (Content-Length).
    pub bytes_in: u64,
    /// Response body bytes sent (bandwidth).
    pub bytes_out: u64,
}

impl UsageTotals {
    fn add(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(other.bytes_out);
    }
}

/// Usage on one UTC day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DailyUsage {
    /// Day (`YYYY-MM-DD`).
    pub day: String,
    /// Totals of the day.
    #[serde(flatten)]
    pub totals: UsageTotals,
}

/// Dunning state of a billing account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DunningState {
    /// Nothing overdue.
    Active,
    /// Overdue within the grace period.
    Grace,
    /// Changes refused.
    ReadOnly,
    /// Changes refused and the gateways stop serving the tenants; nothing is deleted.
    Suspended,
}

impl DunningState {
    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Grace => "grace",
            Self::ReadOnly => "read_only",
            Self::Suspended => "suspended",
        }
    }

    fn parse(text: &str) -> StoreResult<Self> {
        match text {
            "active" => Ok(Self::Active),
            "grace" => Ok(Self::Grace),
            "read_only" => Ok(Self::ReadOnly),
            "suspended" => Ok(Self::Suspended),
            other => Err(StoreError::Corrupt(format!("billing state {other:?}"))),
        }
    }

    /// Whether changes through the tenant API are refused.
    #[must_use]
    pub const fn blocks_writes(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Suspended)
    }
}

/// The installation's billing settings (one row).
#[derive(Clone)]
pub struct BillingSettings {
    pub enabled: bool,
    pub enabled_at: Option<OffsetDateTime>,
    /// ISO 4217, upper case.
    pub currency: String,
    pub due_days: u32,
    pub grace_days: u32,
    pub read_only_days: u32,
    /// `stripe` or `mollie`.
    pub provider: Option<String>,
    /// Credentials JSON sealed with `billing:provider`.
    pub sealed_credentials: Option<Vec<u8>>,
    /// Random path segment of the webhook URL.
    pub webhook_token: String,
}

impl std::fmt::Debug for BillingSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BillingSettings")
            .field("enabled", &self.enabled)
            .field("currency", &self.currency)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

/// A plan: monthly price, quotas and overage prices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BillingPlan {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// Price per period in minor units (cents).
    pub price_cents: i64,
    /// Requests included per period; `null`: none (all are overage).
    pub included_requests: Option<i64>,
    /// Bytes out included per period; `null`: none.
    pub included_bandwidth_bytes: Option<i64>,
    /// Routes over all tenants of the organization; `null`: unlimited.
    pub max_routes: Option<i64>,
    /// Nodes running the organization's workloads (reported only); `null`: unlimited.
    pub max_nodes: Option<i64>,
    /// Price per million requests beyond the included ones (cents).
    pub request_overage_cents_per_million: i64,
    /// Price per GB (10^9 bytes) out beyond the included bandwidth (cents).
    pub bandwidth_overage_cents_per_gb: i64,
    /// Applies to organizations without an assignment.
    pub is_default: bool,
    /// No new assignments; existing ones keep it.
    pub archived: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Billing account of an organization (defaults when none is stored yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingAccount {
    pub organization_id: Uuid,
    /// Assigned plan (`None`: the default plan, if any).
    pub plan_id: Option<Uuid>,
    /// Provider of `customer_id`.
    pub provider: Option<String>,
    pub customer_id: Option<String>,
    pub payment_method_ready: bool,
    pub state: DunningState,
    pub state_since: OffsetDateTime,
}

/// An organization with its billing account.
#[derive(Debug, Clone)]
pub struct AccountRow {
    pub organization_id: Uuid,
    pub organization_name: String,
    pub organization_created_at: OffsetDateTime,
    pub account: BillingAccount,
}

/// One line of an invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InvoiceLine {
    /// `plan`, `requests` or `bandwidth`.
    pub kind: String,
    /// Text on the invoice.
    pub description: String,
    /// Billed quantity in `unit`.
    pub quantity: u64,
    /// `period`, `requests` or `bytes`.
    pub unit: String,
    /// Amount in minor units.
    pub amount_cents: i64,
}

/// Status of an invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    Open,
    Paid,
    Failed,
    Void,
}

impl InvoiceStatus {
    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Paid => "paid",
            Self::Failed => "failed",
            Self::Void => "void",
        }
    }

    fn parse(text: &str) -> StoreResult<Self> {
        match text {
            "open" => Ok(Self::Open),
            "paid" => Ok(Self::Paid),
            "failed" => Ok(Self::Failed),
            "void" => Ok(Self::Void),
            other => Err(StoreError::Corrupt(format!("invoice status {other:?}"))),
        }
    }
}

/// An invoice of an organization for one period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Invoice {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub organization_name: String,
    /// `INV-<YYYYMM>-<n>`; assigned by the store.
    pub number: String,
    /// Billing period (`YYYY-MM`).
    pub period: String,
    pub plan_name: String,
    pub currency: String,
    pub lines: Vec<InvoiceLine>,
    pub total_cents: i64,
    pub status: InvoiceStatus,
    /// Provider that collects it.
    pub provider: Option<String>,
    /// The provider's invoice or payment id.
    #[serde(skip)]
    pub provider_ref: Option<String>,
    /// The provider's page to view or pay it.
    pub hosted_url: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub due_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub failed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub paid_at: Option<OffsetDateTime>,
}

/// Persistence of usage and billing.
#[async_trait]
pub trait BillingStore: Send + Sync {
    /// The settings (created with a random webhook token on first use).
    async fn billing_settings(&self) -> StoreResult<BillingSettings>;
    /// Replaces the settings.
    async fn save_billing_settings(
        &self,
        settings: &BillingSettings,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// All plans, by name.
    async fn billing_plans(&self) -> StoreResult<Vec<BillingPlan>>;
    /// One plan.
    async fn billing_plan(&self, id: Uuid) -> StoreResult<Option<BillingPlan>>;
    /// Creates or replaces a plan; a default plan makes every other one non-default.
    async fn save_billing_plan(
        &self,
        plan: &BillingPlan,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a plan; rejected while an organization has it.
    async fn delete_billing_plan(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Number of organizations with the plan assigned.
    async fn billing_plan_users(&self, id: Uuid) -> StoreResult<u64>;

    /// The account of an organization (defaults if none is stored); `None` if the organization
    /// does not exist.
    async fn billing_account(&self, org: Uuid) -> StoreResult<Option<AccountRow>>;
    /// Organizations with their accounts, by name, and their total number.
    async fn billing_accounts(
        &self,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<AccountRow>, u64)>;
    /// Assigns a plan (`None`: the default plan).
    async fn set_billing_plan(
        &self,
        org: Uuid,
        plan: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Records the provider's customer of an organization (a new one starts without a payment
    /// method).
    async fn set_billing_customer(
        &self,
        org: Uuid,
        provider: &str,
        customer: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Marks the payment method of a provider's customer as ready; the organization, if known.
    async fn set_payment_method_ready(
        &self,
        provider: &str,
        customer: &str,
    ) -> StoreResult<Option<Uuid>>;
    /// Changes the dunning state.
    async fn set_billing_state(
        &self,
        org: Uuid,
        state: DunningState,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Writes an audit entry about an account (checkout, portal), touching it.
    async fn touch_billing_account(&self, org: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Adds reported requests and bytes (unknown tenants are skipped).
    async fn add_tenant_usage(&self, entries: &[TenantUsageCount]) -> StoreResult<()>;
    /// Usage of a tenant per day in `[from, to)` (days `YYYY-MM-DD`), oldest first.
    async fn tenant_usage(
        &self,
        tenant: Uuid,
        from: &str,
        to: &str,
    ) -> StoreResult<Vec<DailyUsage>>;
    /// Usage of all tenants of an organization per day in `[from, to)`, oldest first.
    async fn organization_usage(
        &self,
        org: Uuid,
        from: &str,
        to: &str,
    ) -> StoreResult<Vec<DailyUsage>>;
    /// Routes over all tenants of an organization and the nodes running its workloads.
    async fn organization_counts(&self, org: Uuid) -> StoreResult<(u64, u64)>;
    /// Removes usage days before `day`.
    async fn prune_tenant_usage(&self, before: &str) -> StoreResult<u64>;

    /// Stores a new invoice with the next number; `false` if the organization already has one
    /// for the period.
    async fn create_invoice(&self, invoice: &Invoice, audit: AuditEntry) -> StoreResult<bool>;
    /// Invoices of an organization, newest first, and their total number.
    async fn invoices(
        &self,
        org: Uuid,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<Invoice>, u64)>;
    /// One invoice.
    async fn invoice(&self, id: Uuid) -> StoreResult<Option<Invoice>>;
    /// Open invoices not handed to a provider yet.
    async fn uncollected_invoices(&self) -> StoreResult<Vec<Invoice>>;
    /// Records how a provider collects an invoice.
    async fn record_collection(
        &self,
        id: Uuid,
        provider: &str,
        reference: &str,
        hosted_url: Option<&str>,
    ) -> StoreResult<()>;
    /// Changes an invoice's status (paid and void are final); `false` if nothing changed.
    async fn set_invoice_status(
        &self,
        id: Uuid,
        status: InvoiceStatus,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// For every organization with an account or an unpaid invoice: since when its oldest
    /// unpaid invoice is overdue (the earlier of due date and first failure).
    async fn overdue_since(&self) -> StoreResult<Vec<(Uuid, Option<OffsetDateTime>)>>;
    /// Records a webhook event; `false` if it was processed before.
    async fn record_webhook_event(&self, provider: &str, event: &str) -> StoreResult<bool>;
    /// The dunning state of the organization of a tenant while billing is on.
    async fn billing_gate(&self, org: Uuid) -> StoreResult<Option<(DunningState, Option<i64>)>>;
}

fn int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn unsigned(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

#[derive(FromRow)]
struct SettingsRow {
    #[sqlx(try_from = "crate::store::db::Flag")]
    enabled: bool,
    enabled_at: Option<String>,
    currency: String,
    due_days: i64,
    grace_days: i64,
    read_only_days: i64,
    provider: Option<String>,
    sealed_credentials: Option<Vec<u8>>,
    webhook_token: String,
}

fn days(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

#[derive(FromRow)]
struct PlanRow {
    id: String,
    name: String,
    description: String,
    price_cents: i64,
    included_requests: Option<i64>,
    included_bandwidth_bytes: Option<i64>,
    max_routes: Option<i64>,
    max_nodes: Option<i64>,
    request_overage_cents_per_million: i64,
    bandwidth_overage_cents_per_gb: i64,
    #[sqlx(try_from = "crate::store::db::Flag")]
    is_default: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    archived: bool,
    created_at: String,
    updated_at: String,
}

impl PlanRow {
    fn into_plan(self) -> StoreResult<BillingPlan> {
        Ok(BillingPlan {
            id: uuid(&self.id)?,
            name: self.name,
            description: self.description,
            price_cents: self.price_cents,
            included_requests: self.included_requests,
            included_bandwidth_bytes: self.included_bandwidth_bytes,
            max_routes: self.max_routes,
            max_nodes: self.max_nodes,
            request_overage_cents_per_million: self.request_overage_cents_per_million,
            bandwidth_overage_cents_per_gb: self.bandwidth_overage_cents_per_gb,
            is_default: self.is_default,
            archived: self.archived,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const PLAN_COLUMNS: &str = "id, name, description, price_cents, included_requests, \
     included_bandwidth_bytes, max_routes, max_nodes, request_overage_cents_per_million, \
     bandwidth_overage_cents_per_gb, is_default, archived, created_at, updated_at";

#[derive(FromRow)]
struct AccountJoinRow {
    org_id: String,
    org_name: String,
    org_created_at: String,
    plan_id: Option<String>,
    provider: Option<String>,
    customer_id: Option<String>,
    #[sqlx(try_from = "crate::store::db::OptFlag")]
    payment_method_ready: Option<bool>,
    state: Option<String>,
    state_since: Option<String>,
}

impl AccountJoinRow {
    fn into_row(self) -> StoreResult<AccountRow> {
        let organization_id = uuid(&self.org_id)?;
        let created = ts(&self.org_created_at)?;
        Ok(AccountRow {
            organization_id,
            organization_name: self.org_name,
            organization_created_at: created,
            account: BillingAccount {
                organization_id,
                plan_id: opt_uuid(self.plan_id.as_deref())?,
                provider: self.provider,
                customer_id: self.customer_id,
                payment_method_ready: self.payment_method_ready.unwrap_or(false),
                state: self
                    .state
                    .as_deref()
                    .map_or(Ok(DunningState::Active), DunningState::parse)?,
                state_since: opt_ts(self.state_since.as_deref())?.unwrap_or(created),
            },
        })
    }
}

const ACCOUNT_SELECT: &str = "SELECT o.id AS org_id, o.name AS org_name, o.created_at AS \
     org_created_at, a.plan_id, a.provider, a.customer_id, a.payment_method_ready, a.state, \
     a.state_since FROM organizations o LEFT JOIN billing_accounts a ON a.organization_id = o.id";

#[derive(FromRow)]
struct InvoiceRow {
    id: String,
    organization_id: String,
    organization_name: String,
    number: String,
    period: String,
    plan_name: String,
    currency: String,
    lines: String,
    total_cents: i64,
    status: String,
    provider: Option<String>,
    provider_ref: Option<String>,
    hosted_url: Option<String>,
    issued_at: String,
    due_at: String,
    failed_at: Option<String>,
    paid_at: Option<String>,
}

impl InvoiceRow {
    fn into_invoice(self) -> StoreResult<Invoice> {
        Ok(Invoice {
            id: uuid(&self.id)?,
            organization_id: uuid(&self.organization_id)?,
            organization_name: self.organization_name,
            number: self.number,
            period: self.period,
            plan_name: self.plan_name,
            currency: self.currency,
            lines: serde_json::from_str(&self.lines)
                .map_err(|e| StoreError::Corrupt(format!("invoice lines: {e}")))?,
            total_cents: self.total_cents,
            status: InvoiceStatus::parse(&self.status)?,
            provider: self.provider,
            provider_ref: self.provider_ref,
            hosted_url: self.hosted_url,
            issued_at: ts(&self.issued_at)?,
            due_at: ts(&self.due_at)?,
            failed_at: opt_ts(self.failed_at.as_deref())?,
            paid_at: opt_ts(self.paid_at.as_deref())?,
        })
    }
}

const INVOICE_COLUMNS: &str = "id, organization_id, organization_name, number, period, \
     plan_name, currency, lines, total_cents, status, provider, provider_ref, hosted_url, \
     issued_at, due_at, failed_at, paid_at";

#[derive(FromRow)]
struct DayRow {
    day: String,
    requests: i64,
    bytes_in: i64,
    bytes_out: i64,
}

impl From<DayRow> for DailyUsage {
    fn from(r: DayRow) -> Self {
        Self {
            day: r.day,
            totals: UsageTotals {
                requests: unsigned(r.requests),
                bytes_in: unsigned(r.bytes_in),
                bytes_out: unsigned(r.bytes_out),
            },
        }
    }
}

/// Sums daily usage.
#[must_use]
pub fn total(days: &[DailyUsage]) -> UsageTotals {
    let mut sum = UsageTotals::default();
    for d in days {
        sum.add(&d.totals);
    }
    sum
}

/// A random token for the webhook URL.
fn random_token() -> String {
    let mut bytes = [0u8; 24];
    let rng = ring::rand::SystemRandom::new();
    let _ = ring::rand::SecureRandom::fill(&rng, &mut bytes);
    bytes.iter().fold(String::with_capacity(48), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

async fn ensure_account(tx: &mut Tx, org: Uuid) -> StoreResult<()> {
    let now = clock::format(clock::now());
    sqlx::query(
        "INSERT INTO billing_accounts (organization_id, state, state_since, updated_at) \
         SELECT ?, 'active', ?, ? WHERE EXISTS (SELECT 1 FROM organizations WHERE id = ?) \
         ON CONFLICT (organization_id) DO NOTHING",
    )
    .bind(org.to_string())
    .bind(&now)
    .bind(&now)
    .bind(org.to_string())
    .execute(&mut **tx)
    .await?;
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM billing_accounts WHERE organization_id = ?")
            .bind(org.to_string())
            .fetch_optional(&mut **tx)
            .await?;
    if exists.is_none() {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Adds reported requests and bytes (shared with the sync API through the config store).
pub(super) async fn add_tenant_usage(pool: &Db, entries: &[TenantUsageCount]) -> StoreResult<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut tx = pool.begin_write().await?;
    for e in entries {
        sqlx::query(
            "INSERT INTO tenant_usage (tenant_id, day, requests, bytes_in, bytes_out) \
             SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?) \
             ON CONFLICT (tenant_id, day) DO UPDATE SET requests = tenant_usage.requests + excluded.requests, \
             bytes_in = tenant_usage.bytes_in + excluded.bytes_in, bytes_out = tenant_usage.bytes_out + excluded.bytes_out",
        )
        .bind(&e.tenant)
        .bind(&e.day)
        .bind(int(e.requests))
        .bind(int(e.bytes_in))
        .bind(int(e.bytes_out))
        .bind(&e.tenant)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[async_trait]
impl BillingStore for SqliteStore {
    async fn billing_settings(&self) -> StoreResult<BillingSettings> {
        sqlx::query(
            "INSERT INTO billing_settings (id, webhook_token, updated_at) VALUES (1, ?, ?) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(random_token())
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        let row: SettingsRow = sqlx::query_as(
            "SELECT enabled, enabled_at, currency, due_days, grace_days, read_only_days, provider, \
             sealed_credentials, webhook_token FROM billing_settings WHERE id = 1",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(BillingSettings {
            enabled: row.enabled,
            enabled_at: opt_ts(row.enabled_at.as_deref())?,
            currency: row.currency,
            due_days: days(row.due_days),
            grace_days: days(row.grace_days),
            read_only_days: days(row.read_only_days),
            provider: row.provider,
            sealed_credentials: row.sealed_credentials,
            webhook_token: row.webhook_token,
        })
    }

    async fn save_billing_settings(
        &self,
        s: &BillingSettings,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "UPDATE billing_settings SET enabled = ?, enabled_at = ?, currency = ?, due_days = ?, \
             grace_days = ?, read_only_days = ?, provider = ?, sealed_credentials = ?, \
             webhook_token = ?, updated_at = ? WHERE id = 1",
        )
        .bind(s.enabled)
        .bind(s.enabled_at.map(clock::format))
        .bind(&s.currency)
        .bind(i64::from(s.due_days))
        .bind(i64::from(s.grace_days))
        .bind(i64::from(s.read_only_days))
        .bind(&s.provider)
        .bind(&s.sealed_credentials)
        .bind(&s.webhook_token)
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn billing_plans(&self) -> StoreResult<Vec<BillingPlan>> {
        let rows: Vec<PlanRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PLAN_COLUMNS} FROM billing_plans ORDER BY archived, name"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(PlanRow::into_plan).collect()
    }

    async fn billing_plan(&self, id: Uuid) -> StoreResult<Option<BillingPlan>> {
        let row: Option<PlanRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PLAN_COLUMNS} FROM billing_plans WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(PlanRow::into_plan).transpose()
    }

    async fn save_billing_plan(
        &self,
        plan: &BillingPlan,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let sql = if create {
            "INSERT INTO billing_plans (name, description, price_cents, included_requests, \
             included_bandwidth_bytes, max_routes, max_nodes, request_overage_cents_per_million, \
             bandwidth_overage_cents_per_gb, is_default, archived, created_at, updated_at, id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        } else {
            "UPDATE billing_plans SET name = ?, description = ?, price_cents = ?, \
             included_requests = ?, included_bandwidth_bytes = ?, max_routes = ?, max_nodes = ?, \
             request_overage_cents_per_million = ?, bandwidth_overage_cents_per_gb = ?, \
             is_default = ?, archived = ?, created_at = ?, updated_at = ? WHERE id = ?"
        };
        let done = sqlx::query(sql)
            .bind(&plan.name)
            .bind(&plan.description)
            .bind(plan.price_cents)
            .bind(plan.included_requests)
            .bind(plan.included_bandwidth_bytes)
            .bind(plan.max_routes)
            .bind(plan.max_nodes)
            .bind(plan.request_overage_cents_per_million)
            .bind(plan.bandwidth_overage_cents_per_gb)
            .bind(plan.is_default)
            .bind(plan.archived)
            .bind(clock::format(plan.created_at))
            .bind(clock::format(plan.updated_at))
            .bind(plan.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        if plan.is_default {
            sqlx::query("UPDATE billing_plans SET is_default = 0 WHERE id != ?")
                .bind(plan.id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_billing_plan(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let users: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM billing_accounts WHERE plan_id = ?")
                .bind(id.to_string())
                .fetch_one(&mut *tx)
                .await?;
        if users > 0 {
            return Err(StoreError::Rejected(
                "organizations have this plan; archive it instead",
            ));
        }
        let done = sqlx::query("DELETE FROM billing_plans WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn billing_plan_users(&self, id: Uuid) -> StoreResult<u64> {
        let users: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM billing_accounts WHERE plan_id = ?")
                .bind(id.to_string())
                .fetch_one(&self.pool)
                .await?;
        Ok(unsigned(users))
    }

    async fn billing_account(&self, org: Uuid) -> StoreResult<Option<AccountRow>> {
        let row: Option<AccountJoinRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{ACCOUNT_SELECT} WHERE o.id = ?"
        )))
        .bind(org.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(AccountJoinRow::into_row).transpose()
    }

    async fn billing_accounts(
        &self,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<AccountRow>, u64)> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations")
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<AccountJoinRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{ACCOUNT_SELECT} ORDER BY o.name, o.id LIMIT ? OFFSET ?"
        )))
        .bind(int(limit))
        .bind(int(offset))
        .fetch_all(&self.pool)
        .await?;
        Ok((
            rows.into_iter()
                .map(AccountJoinRow::into_row)
                .collect::<StoreResult<_>>()?,
            unsigned(total),
        ))
    }

    async fn set_billing_plan(
        &self,
        org: Uuid,
        plan: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        ensure_account(&mut tx, org).await?;
        sqlx::query(
            "UPDATE billing_accounts SET plan_id = ?, updated_at = ? WHERE organization_id = ?",
        )
        .bind(plan.map(|p| p.to_string()))
        .bind(clock::format(clock::now()))
        .bind(org.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_billing_customer(
        &self,
        org: Uuid,
        provider: &str,
        customer: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        ensure_account(&mut tx, org).await?;
        sqlx::query(
            "UPDATE billing_accounts SET provider = ?, customer_id = ?, payment_method_ready = 0, \
             updated_at = ? WHERE organization_id = ?",
        )
        .bind(provider)
        .bind(customer)
        .bind(clock::format(clock::now()))
        .bind(org.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_payment_method_ready(
        &self,
        provider: &str,
        customer: &str,
    ) -> StoreResult<Option<Uuid>> {
        let org: Option<String> = sqlx::query_scalar(
            "UPDATE billing_accounts SET payment_method_ready = 1, updated_at = ? \
             WHERE provider = ? AND customer_id = ? RETURNING organization_id",
        )
        .bind(clock::format(clock::now()))
        .bind(provider)
        .bind(customer)
        .fetch_optional(&self.pool)
        .await?;
        opt_uuid(org.as_deref())
    }

    async fn set_billing_state(
        &self,
        org: Uuid,
        state: DunningState,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        ensure_account(&mut tx, org).await?;
        let now = clock::format(clock::now());
        sqlx::query(
            "UPDATE billing_accounts SET state = ?, state_since = ?, updated_at = ? \
             WHERE organization_id = ?",
        )
        .bind(state.as_str())
        .bind(&now)
        .bind(&now)
        .bind(org.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn touch_billing_account(&self, org: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        ensure_account(&mut tx, org).await?;
        sqlx::query("UPDATE billing_accounts SET updated_at = ? WHERE organization_id = ?")
            .bind(clock::format(clock::now()))
            .bind(org.to_string())
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn add_tenant_usage(&self, entries: &[TenantUsageCount]) -> StoreResult<()> {
        add_tenant_usage(&self.pool, entries).await
    }

    async fn tenant_usage(
        &self,
        tenant: Uuid,
        from: &str,
        to: &str,
    ) -> StoreResult<Vec<DailyUsage>> {
        let rows: Vec<DayRow> = sqlx::query_as(
            "SELECT day, requests, bytes_in, bytes_out FROM tenant_usage \
             WHERE tenant_id = ? AND day >= ? AND day < ? ORDER BY day",
        )
        .bind(tenant.to_string())
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(DailyUsage::from).collect())
    }

    async fn organization_usage(
        &self,
        org: Uuid,
        from: &str,
        to: &str,
    ) -> StoreResult<Vec<DailyUsage>> {
        let rows: Vec<DayRow> = sqlx::query_as(
            "SELECT u.day, CAST(SUM(u.requests) AS BIGINT) AS requests, \
             CAST(SUM(u.bytes_in) AS BIGINT) AS bytes_in, \
             CAST(SUM(u.bytes_out) AS BIGINT) AS bytes_out FROM tenant_usage u JOIN tenants t ON t.id = u.tenant_id \
             WHERE t.organization_id = ? AND u.day >= ? AND u.day < ? GROUP BY u.day ORDER BY u.day",
        )
        .bind(org.to_string())
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(DailyUsage::from).collect())
    }

    async fn organization_counts(&self, org: Uuid) -> StoreResult<(u64, u64)> {
        let (routes, nodes): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM routes r JOIN tenants t ON t.id = r.tenant_id \
                     WHERE t.organization_id = ?1), \
                    (SELECT COUNT(DISTINCT w.node_id) FROM runner_workloads w \
                     JOIN tenants t ON t.id = w.tenant_id WHERE t.organization_id = ?1)",
        )
        .bind(org.to_string())
        .fetch_one(&self.pool)
        .await?;
        Ok((unsigned(routes), unsigned(nodes)))
    }

    async fn prune_tenant_usage(&self, before: &str) -> StoreResult<u64> {
        let done = sqlx::query("DELETE FROM tenant_usage WHERE day < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    async fn create_invoice(&self, invoice: &Invoice, audit: AuditEntry) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM billing_invoices WHERE organization_id = ? AND period = ?",
        )
        .bind(invoice.organization_id.to_string())
        .bind(&invoice.period)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_some() {
            return Ok(false);
        }
        let prefix = format!("INV-{}-", invoice.period.replace('-', ""));
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM billing_invoices WHERE number LIKE ? || '%'")
                .bind(&prefix)
                .fetch_one(&mut *tx)
                .await?;
        let number = format!("{prefix}{:05}", count + 1);
        let lines = serde_json::to_string(&invoice.lines)
            .map_err(|e| StoreError::Corrupt(format!("invoice lines: {e}")))?;
        let issued = clock::format(invoice.issued_at);
        sqlx::query(
            "INSERT INTO billing_invoices (id, organization_id, organization_name, number, period, \
             plan_name, currency, lines, total_cents, status, provider, provider_ref, hosted_url, \
             issued_at, due_at, failed_at, paid_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, NULL, NULL, ?)",
        )
        .bind(invoice.id.to_string())
        .bind(invoice.organization_id.to_string())
        .bind(&invoice.organization_name)
        .bind(&number)
        .bind(&invoice.period)
        .bind(&invoice.plan_name)
        .bind(&invoice.currency)
        .bind(lines)
        .bind(invoice.total_cents)
        .bind(invoice.status.as_str())
        .bind(&issued)
        .bind(clock::format(invoice.due_at))
        .bind(&issued)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(
            &mut tx,
            audit.after(serde_json::json!({ "number": number })),
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn invoices(
        &self,
        org: Uuid,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<Invoice>, u64)> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM billing_invoices WHERE organization_id = ?")
                .bind(org.to_string())
                .fetch_one(&self.pool)
                .await?;
        let rows: Vec<InvoiceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {INVOICE_COLUMNS} FROM billing_invoices WHERE organization_id = ? \
             ORDER BY period DESC, issued_at DESC LIMIT ? OFFSET ?"
        )))
        .bind(org.to_string())
        .bind(int(limit))
        .bind(int(offset))
        .fetch_all(&self.pool)
        .await?;
        Ok((
            rows.into_iter()
                .map(InvoiceRow::into_invoice)
                .collect::<StoreResult<_>>()?,
            unsigned(total),
        ))
    }

    async fn invoice(&self, id: Uuid) -> StoreResult<Option<Invoice>> {
        let row: Option<InvoiceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {INVOICE_COLUMNS} FROM billing_invoices WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(InvoiceRow::into_invoice).transpose()
    }

    async fn uncollected_invoices(&self) -> StoreResult<Vec<Invoice>> {
        let rows: Vec<InvoiceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {INVOICE_COLUMNS} FROM billing_invoices WHERE status = 'open' \
             AND provider_ref IS NULL ORDER BY issued_at LIMIT 500"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(InvoiceRow::into_invoice).collect()
    }

    async fn record_collection(
        &self,
        id: Uuid,
        provider: &str,
        reference: &str,
        hosted_url: Option<&str>,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE billing_invoices SET provider = ?, provider_ref = ?, hosted_url = ?, \
             updated_at = ? WHERE id = ?",
        )
        .bind(provider)
        .bind(reference)
        .bind(hosted_url)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_invoice_status(
        &self,
        id: Uuid,
        status: InvoiceStatus,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let at = clock::format(at);
        // Paid and void are final; a failure does not undo a payment.
        let done = sqlx::query(
            "UPDATE billing_invoices SET status = ?1, \
             failed_at = CASE WHEN ?1 = 'failed' THEN COALESCE(failed_at, ?2) ELSE failed_at END, \
             paid_at = CASE WHEN ?1 = 'paid' THEN ?2 ELSE paid_at END, updated_at = ?2 \
             WHERE id = ?3 AND status IN ('open', 'failed') AND status != ?1",
        )
        .bind(status.as_str())
        .bind(&at)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn overdue_since(&self) -> StoreResult<Vec<(Uuid, Option<OffsetDateTime>)>> {
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT o.id, (SELECT MIN(CASE WHEN i.failed_at < i.due_at THEN i.failed_at ELSE i.due_at END) \
                FROM billing_invoices i WHERE i.organization_id = o.id \
                AND i.status IN ('open', 'failed')) \
             FROM organizations o ORDER BY o.id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(org, at)| Ok((uuid(&org)?, opt_ts(at.as_deref())?)))
            .collect()
    }

    async fn record_webhook_event(&self, provider: &str, event: &str) -> StoreResult<bool> {
        let done = sqlx::query(
            "INSERT INTO billing_webhook_events (provider, event_id, received_at) VALUES (?, ?, ?) \
             ON CONFLICT (provider, event_id) DO NOTHING",
        )
        .bind(provider)
        .bind(event)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    async fn billing_gate(&self, org: Uuid) -> StoreResult<Option<(DunningState, Option<i64>)>> {
        let row: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT a.state, p.max_routes FROM billing_settings s \
             LEFT JOIN billing_accounts a ON a.organization_id = ?1 \
             LEFT JOIN billing_plans p ON p.id = COALESCE(a.plan_id, \
                (SELECT id FROM billing_plans WHERE is_default = 1 LIMIT 1)) \
             WHERE s.id = 1 AND s.enabled = 1",
        )
        .bind(org.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(state, max_routes)| {
            Ok((
                state
                    .as_deref()
                    .map_or(Ok(DunningState::Active), DunningState::parse)?,
                max_routes,
            ))
        })
        .transpose()
    }
}
