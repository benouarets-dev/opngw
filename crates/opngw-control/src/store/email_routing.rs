//! Persistence of email routing (ADR-0111): routing settings of sending domains, rules per
//! address, destination addresses, the activity log and the installation's SRS key.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Routing of a sending domain.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct RoutingDomain {
    /// The sending domain's id.
    pub domain_id: Uuid,
    pub tenant_id: Uuid,
    /// Where mail arrives: the sending domain or, with [`RoutingDomain::subdomain`], a subdomain
    /// of it (`mail.example.com`). Rules and addresses live here.
    pub domain: String,
    /// Labels in front of the sending domain (`mail`); empty for the sending domain itself.
    pub subdomain: String,
    /// The tenant chose to receive at a name whose MX records pointed at another provider.
    pub takeover_apex: bool,
    pub enabled: bool,
    /// `user+tag@` matches the rule of `user@`.
    pub subaddressing: bool,
    /// Every planned MX host was found at the last check.
    pub mx_ok: bool,
    /// The records of the last MX check.
    pub last_check: Option<serde_json::Value>,
    pub checked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl RoutingDomain {
    /// The sending domain (ADR-0108) whose keys and return path routing uses.
    #[must_use]
    pub fn sending_domain(&self) -> &str {
        if self.subdomain.is_empty() {
            &self.domain
        } else {
            self.domain
                .strip_prefix(&self.subdomain)
                .and_then(|rest| rest.strip_prefix('.'))
                .unwrap_or(&self.domain)
        }
    }
}

/// Which recipients a rule takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatch {
    /// One local part, lowercase.
    Address(String),
    /// Every recipient no other rule takes.
    CatchAll,
}

/// What a rule does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    /// To destination addresses of the tenant.
    Forward(Vec<String>),
    /// Accept and discard.
    Drop,
    /// The `email()` handler of a component.
    Worker {
        application_id: Uuid,
        environment: String,
        component: String,
    },
}

impl RuleAction {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Forward(_) => "forward",
            Self::Drop => "drop",
            Self::Worker { .. } => "worker",
        }
    }
}

/// A routing rule.
#[derive(Debug, Clone)]
pub struct RoutingRule {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub domain_id: Uuid,
    /// The domain's name (joined).
    pub domain: String,
    pub matcher: RuleMatch,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A destination address.
#[derive(Debug, Clone)]
pub struct Destination {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Lowercase.
    pub address: String,
    /// When the pending verification link stops working.
    pub token_until: Option<OffsetDateTime>,
    pub sent_at: Option<OffsetDateTime>,
    pub verified_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

/// One recipient of a routed message in the activity log.
#[derive(Debug, Clone)]
pub struct RoutingEvent {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub domain: String,
    /// The edge's queue id.
    pub message_id: String,
    /// Envelope sender; empty for the null sender.
    pub mail_from: String,
    pub recipient: String,
    pub rule_id: Option<Uuid>,
    pub action: Option<String>,
    /// `forwarded`, `dropped`, `rejected`, `handled`, `failed` or `bounced`.
    pub outcome: String,
    pub detail: Option<String>,
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub size: i64,
    pub tls: bool,
    pub created_at: OffsetDateTime,
}

/// Events per day (`YYYY-MM-DD`, UTC) and outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeCount {
    pub day: String,
    pub outcome: String,
    pub count: i64,
}

/// A filter of the activity log.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub domain: Option<String>,
    pub outcome: Option<String>,
}

#[async_trait]
pub trait EmailRoutingStore: Send + Sync + std::fmt::Debug {
    /// A page of the tenant's routing domains by name, and how many there are.
    async fn routing_domains(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingDomain>, i64)>;
    /// The tenant's routing domain by the name where mail arrives or by its sending domain.
    async fn routing_domain(
        &self,
        tenant: Uuid,
        domain: &str,
    ) -> StoreResult<Option<RoutingDomain>>;
    /// The routing of a sending domain (by its id).
    async fn routing_domain_of(&self, domain_id: Uuid) -> StoreResult<Option<RoutingDomain>>;
    /// The routing of the name where mail arrives, whatever the tenant (inbound mail).
    async fn routing_domain_by_name(&self, domain: &str) -> StoreResult<Option<RoutingDomain>>;
    /// An enabled routing whose sending domain is `domain`, whatever the tenant (bounces to the
    /// sending domain's return path).
    async fn routing_domain_by_sending(&self, domain: &str) -> StoreResult<Option<RoutingDomain>>;
    /// Creates or changes the routing of a domain. `Conflict` if another tenant routes it.
    async fn put_routing_domain(
        &self,
        domain: &RoutingDomain,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn record_routing_check(
        &self,
        domain_id: Uuid,
        check: &serde_json::Value,
        mx_ok: bool,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// A page of the tenant's rules (of one domain), newest first, and how many there are.
    async fn routing_rules(
        &self,
        tenant: Uuid,
        domain_id: Option<Uuid>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingRule>, i64)>;
    async fn routing_rule(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<RoutingRule>>;
    /// The enabled rules of a domain (for matching).
    async fn domain_rules(&self, domain_id: Uuid) -> StoreResult<Vec<RoutingRule>>;
    /// `Conflict` if the domain has a rule for the address or a catch-all already.
    async fn create_routing_rule(&self, rule: &RoutingRule, audit: AuditEntry) -> StoreResult<()>;
    async fn update_routing_rule(&self, rule: &RoutingRule, audit: AuditEntry) -> StoreResult<()>;
    async fn delete_routing_rule(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// A page of the tenant's destinations by address, and how many there are.
    async fn destinations(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Destination>, i64)>;
    async fn destination(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Destination>>;
    async fn destination_by_address(
        &self,
        tenant: Uuid,
        address: &str,
    ) -> StoreResult<Option<Destination>>;
    /// `Conflict` if the tenant has the address already.
    async fn create_destination(
        &self,
        destination: &Destination,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A new verification token (the old one stops working).
    async fn reissue_destination(
        &self,
        id: Uuid,
        token_hash: &[u8],
        until: OffsetDateTime,
        sent_at: OffsetDateTime,
    ) -> StoreResult<()>;
    /// The pending destination with this token (also an expired one).
    async fn destination_by_token(&self, token_hash: &[u8]) -> StoreResult<Option<Destination>>;
    async fn confirm_destination(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_destination(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    async fn record_routing_events(&self, events: &[RoutingEvent]) -> StoreResult<()>;
    /// A page of the tenant's activity log, newest first, and how many entries match.
    async fn routing_events(
        &self,
        tenant: Uuid,
        filter: &EventFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingEvent>, i64)>;
    /// Events per day and outcome since `since`.
    async fn routing_counts(
        &self,
        tenant: Uuid,
        domain: Option<&str>,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<OutcomeCount>>;
    /// Removes events older than `before`; how many.
    async fn purge_routing_events(&self, before: OffsetDateTime) -> StoreResult<u64>;

    /// The installation's SRS key (sealed): the stored one, or `candidate` stored now.
    async fn srs_key(&self, id: Uuid, candidate: &[u8]) -> StoreResult<(Uuid, Vec<u8>)>;
}

#[derive(FromRow)]
#[allow(clippy::struct_excessive_bools)]
struct DomainRow {
    domain_id: String,
    tenant_id: String,
    domain: String,
    subdomain: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    takeover_apex: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    enabled: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    subaddressing: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    mx_ok: bool,
    last_check: Option<String>,
    checked_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl DomainRow {
    fn into_domain(self) -> StoreResult<RoutingDomain> {
        Ok(RoutingDomain {
            domain_id: uuid(&self.domain_id)?,
            tenant_id: uuid(&self.tenant_id)?,
            domain: self.domain,
            subdomain: self.subdomain,
            takeover_apex: self.takeover_apex,
            enabled: self.enabled,
            subaddressing: self.subaddressing,
            mx_ok: self.mx_ok,
            last_check: self
                .last_check
                .map(|text| serde_json::from_str(&text))
                .transpose()
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            checked_at: opt_ts(self.checked_at.as_deref())?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const DOMAIN_COLUMNS: &str = "domain_id, tenant_id, domain, subdomain, takeover_apex, enabled, \
     subaddressing, mx_ok, last_check, checked_at, created_at, updated_at";

#[derive(FromRow)]
struct RuleRow {
    id: String,
    tenant_id: String,
    domain_id: String,
    domain: String,
    kind: String,
    local_part: Option<String>,
    name: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    enabled: bool,
    action: String,
    destinations: String,
    application_id: Option<String>,
    environment: Option<String>,
    component: Option<String>,
    created_at: String,
    updated_at: String,
}

impl RuleRow {
    fn into_rule(self) -> StoreResult<RoutingRule> {
        let corrupt = |what: &str| StoreError::Corrupt(format!("email routing rule: {what}"));
        let matcher = match (self.kind.as_str(), self.local_part) {
            ("address", Some(local)) => RuleMatch::Address(local),
            ("catch_all", _) => RuleMatch::CatchAll,
            _ => return Err(corrupt("kind")),
        };
        let action = match self.action.as_str() {
            "forward" => RuleAction::Forward(
                serde_json::from_str(&self.destinations)
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            ),
            "drop" => RuleAction::Drop,
            "worker" => RuleAction::Worker {
                application_id: opt_uuid(self.application_id.as_deref())?
                    .ok_or_else(|| corrupt("application"))?,
                environment: self.environment.ok_or_else(|| corrupt("environment"))?,
                component: self.component.ok_or_else(|| corrupt("component"))?,
            },
            _ => return Err(corrupt("action")),
        };
        Ok(RoutingRule {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            domain_id: uuid(&self.domain_id)?,
            domain: self.domain,
            matcher,
            name: self.name,
            enabled: self.enabled,
            action,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const RULE_SELECT: &str = "SELECT r.id, r.tenant_id, r.domain_id, d.domain, r.kind, \
     r.local_part, r.name, r.enabled, r.action, r.destinations, r.application_id, \
     r.environment, r.component, r.created_at, r.updated_at \
     FROM email_routing_rules r JOIN email_routing_domains d ON d.domain_id = r.domain_id";

#[derive(FromRow)]
struct DestinationRow {
    id: String,
    tenant_id: String,
    address: String,
    token_until: Option<String>,
    sent_at: Option<String>,
    verified_at: Option<String>,
    created_at: String,
}

impl DestinationRow {
    fn into_destination(self) -> StoreResult<Destination> {
        Ok(Destination {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            address: self.address,
            token_until: opt_ts(self.token_until.as_deref())?,
            sent_at: opt_ts(self.sent_at.as_deref())?,
            verified_at: opt_ts(self.verified_at.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

const DESTINATION_COLUMNS: &str =
    "id, tenant_id, address, token_until, sent_at, verified_at, created_at";

#[derive(FromRow)]
struct EventRow {
    id: String,
    tenant_id: String,
    domain: String,
    message_id: String,
    mail_from: String,
    recipient: String,
    rule_id: Option<String>,
    action: Option<String>,
    outcome: String,
    detail: Option<String>,
    spf: Option<String>,
    dkim: Option<String>,
    dmarc: Option<String>,
    size: i64,
    #[sqlx(try_from = "crate::store::db::Flag")]
    tls: bool,
    created_at: String,
}

impl EventRow {
    fn into_event(self) -> StoreResult<RoutingEvent> {
        Ok(RoutingEvent {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            domain: self.domain,
            message_id: self.message_id,
            mail_from: self.mail_from,
            recipient: self.recipient,
            rule_id: opt_uuid(self.rule_id.as_deref())?,
            action: self.action,
            outcome: self.outcome,
            detail: self.detail,
            spf: self.spf,
            dkim: self.dkim,
            dmarc: self.dmarc,
            size: self.size,
            tls: self.tls,
            created_at: ts(&self.created_at)?,
        })
    }
}

const EVENT_COLUMNS: &str = "id, tenant_id, domain, message_id, mail_from, recipient, rule_id, \
     action, outcome, detail, spf, dkim, dmarc, size, tls, created_at";

fn json(value: &impl serde::Serialize) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

/// The columns of a rule's action: destinations, application, environment, component.
type ActionColumns = (String, Option<String>, Option<String>, Option<String>);

fn action_columns(action: &RuleAction) -> StoreResult<ActionColumns> {
    Ok(match action {
        RuleAction::Forward(list) => (json(list)?, None, None, None),
        RuleAction::Drop => ("[]".to_owned(), None, None, None),
        RuleAction::Worker {
            application_id,
            environment,
            component,
        } => (
            "[]".to_owned(),
            Some(application_id.to_string()),
            Some(environment.clone()),
            Some(component.clone()),
        ),
    })
}

fn matcher_columns(matcher: &RuleMatch) -> (&'static str, Option<&str>) {
    match matcher {
        RuleMatch::Address(local) => ("address", Some(local.as_str())),
        RuleMatch::CatchAll => ("catch_all", None),
    }
}

#[async_trait]
impl EmailRoutingStore for SqliteStore {
    async fn routing_domains(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingDomain>, i64)> {
        let rows: Vec<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM email_routing_domains WHERE tenant_id = ? \
             ORDER BY domain LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_routing_domains WHERE tenant_id = ?")
                .bind(tenant.to_string())
                .fetch_one(&self.pool)
                .await?;
        let list = rows
            .into_iter()
            .map(DomainRow::into_domain)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn routing_domain(
        &self,
        tenant: Uuid,
        domain: &str,
    ) -> StoreResult<Option<RoutingDomain>> {
        let row: Option<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM email_routing_domains WHERE tenant_id = ?1 \
             AND (domain = ?2 OR (subdomain <> '' AND domain = subdomain || '.' || ?2)) \
             ORDER BY domain = ?2 DESC LIMIT 1"
        )))
        .bind(tenant.to_string())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DomainRow::into_domain).transpose()
    }

    async fn routing_domain_of(&self, domain_id: Uuid) -> StoreResult<Option<RoutingDomain>> {
        let row: Option<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM email_routing_domains WHERE domain_id = ?"
        )))
        .bind(domain_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(DomainRow::into_domain).transpose()
    }

    async fn routing_domain_by_sending(&self, domain: &str) -> StoreResult<Option<RoutingDomain>> {
        let row: Option<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM email_routing_domains WHERE enabled = 1 \
             AND ((subdomain = '' AND domain = ?1) \
             OR (subdomain <> '' AND domain = subdomain || '.' || ?1)) \
             ORDER BY created_at LIMIT 1"
        )))
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DomainRow::into_domain).transpose()
    }

    async fn routing_domain_by_name(&self, domain: &str) -> StoreResult<Option<RoutingDomain>> {
        let row: Option<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM email_routing_domains WHERE domain = ?"
        )))
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DomainRow::into_domain).transpose()
    }

    async fn put_routing_domain(
        &self,
        domain: &RoutingDomain,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let owner: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM email_routing_domains WHERE domain = ?")
                .bind(&domain.domain)
                .fetch_optional(&mut *tx)
                .await?;
        if owner.is_some_and(|o| o != domain.tenant_id.to_string()) {
            return Err(StoreError::Conflict);
        }
        sqlx::query(
            "INSERT INTO email_routing_domains (domain_id, tenant_id, domain, subdomain, \
             takeover_apex, enabled, subaddressing, mx_ok, last_check, checked_at, created_at, \
             updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (domain_id) DO UPDATE SET domain = excluded.domain, \
             subdomain = excluded.subdomain, takeover_apex = excluded.takeover_apex, \
             enabled = excluded.enabled, subaddressing = excluded.subaddressing, \
             mx_ok = excluded.mx_ok, last_check = excluded.last_check, \
             checked_at = excluded.checked_at, updated_at = excluded.updated_at",
        )
        .bind(domain.domain_id.to_string())
        .bind(domain.tenant_id.to_string())
        .bind(&domain.domain)
        .bind(&domain.subdomain)
        .bind(domain.takeover_apex)
        .bind(domain.enabled)
        .bind(domain.subaddressing)
        .bind(domain.mx_ok)
        .bind(domain.last_check.as_ref().map(json).transpose()?)
        .bind(domain.checked_at.map(clock::format))
        .bind(clock::format(domain.created_at))
        .bind(clock::format(domain.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_routing_check(
        &self,
        domain_id: Uuid,
        check: &serde_json::Value,
        mx_ok: bool,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "UPDATE email_routing_domains SET last_check = ?, checked_at = ?, mx_ok = ? \
             WHERE domain_id = ?",
        )
        .bind(json(check)?)
        .bind(clock::format(at))
        .bind(mx_ok)
        .bind(domain_id.to_string())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn routing_rules(
        &self,
        tenant: Uuid,
        domain_id: Option<Uuid>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingRule>, i64)> {
        let domain = domain_id.map(|d| d.to_string());
        let rows: Vec<RuleRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{RULE_SELECT} WHERE r.tenant_id = ? AND (? IS NULL OR r.domain_id = ?) \
             ORDER BY d.domain, r.kind DESC, r.local_part, r.id LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(&domain)
        .bind(&domain)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email_routing_rules WHERE tenant_id = ? \
             AND (? IS NULL OR domain_id = ?)",
        )
        .bind(tenant.to_string())
        .bind(&domain)
        .bind(&domain)
        .fetch_one(&self.pool)
        .await?;
        let list = rows
            .into_iter()
            .map(RuleRow::into_rule)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn routing_rule(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<RoutingRule>> {
        let row: Option<RuleRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{RULE_SELECT} WHERE r.tenant_id = ? AND r.id = ?"
        )))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(RuleRow::into_rule).transpose()
    }

    async fn domain_rules(&self, domain_id: Uuid) -> StoreResult<Vec<RoutingRule>> {
        let rows: Vec<RuleRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{RULE_SELECT} WHERE r.domain_id = ? AND r.enabled = 1"
        )))
        .bind(domain_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(RuleRow::into_rule).collect()
    }

    async fn create_routing_rule(&self, rule: &RoutingRule, audit: AuditEntry) -> StoreResult<()> {
        let (kind, local) = matcher_columns(&rule.matcher);
        let (destinations, application, environment, component) = action_columns(&rule.action)?;
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO email_routing_rules (id, tenant_id, domain_id, kind, local_part, name, \
             enabled, action, destinations, application_id, environment, component, created_at, \
             updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(rule.id.to_string())
        .bind(rule.tenant_id.to_string())
        .bind(rule.domain_id.to_string())
        .bind(kind)
        .bind(local)
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(rule.action.name())
        .bind(destinations)
        .bind(application)
        .bind(environment)
        .bind(component)
        .bind(clock::format(rule.created_at))
        .bind(clock::format(rule.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_routing_rule(&self, rule: &RoutingRule, audit: AuditEntry) -> StoreResult<()> {
        let (kind, local) = matcher_columns(&rule.matcher);
        let (destinations, application, environment, component) = action_columns(&rule.action)?;
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "UPDATE email_routing_rules SET kind = ?, local_part = ?, name = ?, enabled = ?, \
             action = ?, destinations = ?, application_id = ?, environment = ?, component = ?, \
             updated_at = ? WHERE id = ? AND tenant_id = ?",
        )
        .bind(kind)
        .bind(local)
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(rule.action.name())
        .bind(destinations)
        .bind(application)
        .bind(environment)
        .bind(component)
        .bind(clock::format(rule.updated_at))
        .bind(rule.id.to_string())
        .bind(rule.tenant_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_routing_rule(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query("DELETE FROM email_routing_rules WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn destinations(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Destination>, i64)> {
        let rows: Vec<DestinationRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DESTINATION_COLUMNS} FROM email_destinations WHERE tenant_id = ? \
             ORDER BY address LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_destinations WHERE tenant_id = ?")
                .bind(tenant.to_string())
                .fetch_one(&self.pool)
                .await?;
        let list = rows
            .into_iter()
            .map(DestinationRow::into_destination)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn destination(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Destination>> {
        let row: Option<DestinationRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DESTINATION_COLUMNS} FROM email_destinations WHERE tenant_id = ? AND id = ?"
        )))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(DestinationRow::into_destination).transpose()
    }

    async fn destination_by_address(
        &self,
        tenant: Uuid,
        address: &str,
    ) -> StoreResult<Option<Destination>> {
        let row: Option<DestinationRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DESTINATION_COLUMNS} FROM email_destinations \
             WHERE tenant_id = ? AND address = ?"
        )))
        .bind(tenant.to_string())
        .bind(address)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DestinationRow::into_destination).transpose()
    }

    async fn create_destination(
        &self,
        destination: &Destination,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO email_destinations (id, tenant_id, address, token_hash, token_until, \
             sent_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(destination.id.to_string())
        .bind(destination.tenant_id.to_string())
        .bind(&destination.address)
        .bind(token_hash)
        .bind(destination.token_until.map(clock::format))
        .bind(destination.sent_at.map(clock::format))
        .bind(clock::format(destination.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn reissue_destination(
        &self,
        id: Uuid,
        token_hash: &[u8],
        until: OffsetDateTime,
        sent_at: OffsetDateTime,
    ) -> StoreResult<()> {
        let result = sqlx::query(
            "UPDATE email_destinations SET token_hash = ?, token_until = ?, sent_at = ? \
             WHERE id = ? AND verified_at IS NULL",
        )
        .bind(token_hash)
        .bind(clock::format(until))
        .bind(clock::format(sent_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn destination_by_token(&self, token_hash: &[u8]) -> StoreResult<Option<Destination>> {
        let row: Option<DestinationRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DESTINATION_COLUMNS} FROM email_destinations \
             WHERE token_hash = ? AND verified_at IS NULL"
        )))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DestinationRow::into_destination).transpose()
    }

    async fn confirm_destination(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "UPDATE email_destinations SET verified_at = ?, token_hash = NULL, token_until = NULL \
             WHERE id = ? AND verified_at IS NULL",
        )
        .bind(clock::format(at))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_destination(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query("DELETE FROM email_destinations WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_routing_events(&self, events: &[RoutingEvent]) -> StoreResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin_write().await?;
        for e in events {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO email_routing_events ({EVENT_COLUMNS}) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )))
            .bind(e.id.to_string())
            .bind(e.tenant_id.to_string())
            .bind(&e.domain)
            .bind(&e.message_id)
            .bind(&e.mail_from)
            .bind(&e.recipient)
            .bind(e.rule_id.map(|id| id.to_string()))
            .bind(&e.action)
            .bind(&e.outcome)
            .bind(&e.detail)
            .bind(&e.spf)
            .bind(&e.dkim)
            .bind(&e.dmarc)
            .bind(e.size)
            .bind(e.tls)
            .bind(clock::format(e.created_at))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn routing_events(
        &self,
        tenant: Uuid,
        filter: &EventFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RoutingEvent>, i64)> {
        let condition =
            "tenant_id = ? AND (? IS NULL OR domain = ?) AND (? IS NULL OR outcome = ?)";
        let rows: Vec<EventRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {EVENT_COLUMNS} FROM email_routing_events WHERE {condition} \
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(&filter.domain)
        .bind(&filter.domain)
        .bind(&filter.outcome)
        .bind(&filter.outcome)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM email_routing_events WHERE {condition}"
        )))
        .bind(tenant.to_string())
        .bind(&filter.domain)
        .bind(&filter.domain)
        .bind(&filter.outcome)
        .bind(&filter.outcome)
        .fetch_one(&self.pool)
        .await?;
        let list = rows
            .into_iter()
            .map(EventRow::into_event)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn routing_counts(
        &self,
        tenant: Uuid,
        domain: Option<&str>,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<OutcomeCount>> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT substr(created_at, 1, 10) AS day, outcome, COUNT(*) \
             FROM email_routing_events WHERE tenant_id = ? AND created_at >= ? \
             AND (? IS NULL OR domain = ?) GROUP BY day, outcome ORDER BY day, outcome",
        )
        .bind(tenant.to_string())
        .bind(clock::format(since))
        .bind(domain)
        .bind(domain)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(day, outcome, count)| OutcomeCount {
                day,
                outcome,
                count,
            })
            .collect())
    }

    async fn purge_routing_events(&self, before: OffsetDateTime) -> StoreResult<u64> {
        let result = sqlx::query("DELETE FROM email_routing_events WHERE created_at < ?")
            .bind(clock::format(before))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn srs_key(&self, id: Uuid, candidate: &[u8]) -> StoreResult<(Uuid, Vec<u8>)> {
        let mut tx = self.pool.begin_write().await?;
        let existing: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, sealed_key FROM email_srs_keys ORDER BY created_at, id LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let found = if let Some((id, sealed)) = existing {
            (uuid(&id)?, sealed)
        } else {
            sqlx::query("INSERT INTO email_srs_keys (id, sealed_key, created_at) VALUES (?, ?, ?)")
                .bind(id.to_string())
                .bind(candidate)
                .bind(clock::format(clock::now()))
                .execute(&mut *tx)
                .await?;
            (id, candidate.to_vec())
        };
        tx.commit().await?;
        Ok(found)
    }
}
