//! Persistence of firewall rules and named lists (part of the tenant draft) – SQLite.

use sqlx::{FromRow, Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use super::sqlite::{map_conflict, ts, uuid};
use super::{StoreError, StoreResult};
use crate::clock;
use crate::gateway::{
    EventFilter, Rule, RuleList, SecurityEvent, UsageCount, VersionUsageCount, WafSettings,
};

fn corrupt(e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

#[derive(FromRow)]
struct RuleRow {
    id: String,
    tenant_id: String,
    position: i64,
    description: String,
    expression: String,
    action: String,
    enabled: bool,
    updated_at: String,
}

impl RuleRow {
    fn into_rule(self) -> StoreResult<Rule> {
        Ok(Rule {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            position: self.position,
            description: self.description,
            expression: self.expression,
            action: serde_json::from_str(&self.action).map_err(corrupt)?,
            enabled: self.enabled,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct ListRow {
    id: String,
    tenant_id: String,
    name: String,
    items: String,
    updated_at: String,
}

impl ListRow {
    fn into_list(self) -> StoreResult<RuleList> {
        Ok(RuleList {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            items: serde_json::from_str(&self.items).map_err(corrupt)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

pub(super) async fn rules(pool: &SqlitePool, tenant: Uuid) -> StoreResult<Vec<Rule>> {
    let rows: Vec<RuleRow> = sqlx::query_as(
        "SELECT id, tenant_id, position, description, expression, action, enabled, updated_at \
         FROM firewall_rules WHERE tenant_id = ? ORDER BY position, id",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(RuleRow::into_rule).collect()
}

pub(super) async fn lists(pool: &SqlitePool, tenant: Uuid) -> StoreResult<Vec<RuleList>> {
    let rows: Vec<ListRow> = sqlx::query_as(
        "SELECT id, tenant_id, name, items, updated_at FROM rule_lists WHERE tenant_id = ? ORDER BY name",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(ListRow::into_list).collect()
}

/// Inserts a rule (also used to restore a draft).
pub(super) async fn insert_rule(tx: &mut Transaction<'_, Sqlite>, rule: &Rule) -> StoreResult<()> {
    let at = clock::format(rule.updated_at);
    sqlx::query(
        "INSERT INTO firewall_rules (id, tenant_id, position, description, expression, action, enabled, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(rule.id.to_string())
    .bind(rule.tenant_id.to_string())
    .bind(rule.position)
    .bind(&rule.description)
    .bind(&rule.expression)
    .bind(serde_json::to_string(&rule.action).map_err(corrupt)?)
    .bind(rule.enabled)
    .bind(&at)
    .bind(&at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn update_rule(tx: &mut Transaction<'_, Sqlite>, rule: &Rule) -> StoreResult<()> {
    let n = sqlx::query(
        "UPDATE firewall_rules SET position = ?, description = ?, expression = ?, action = ?, enabled = ?, updated_at = ? \
         WHERE id = ? AND tenant_id = ?",
    )
    .bind(rule.position)
    .bind(&rule.description)
    .bind(&rule.expression)
    .bind(serde_json::to_string(&rule.action).map_err(corrupt)?)
    .bind(rule.enabled)
    .bind(clock::format(rule.updated_at))
    .bind(rule.id.to_string())
    .bind(rule.tenant_id.to_string())
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Inserts a list (also used to restore a draft).
pub(super) async fn insert_list(
    tx: &mut Transaction<'_, Sqlite>,
    list: &RuleList,
) -> StoreResult<()> {
    let at = clock::format(list.updated_at);
    sqlx::query(
        "INSERT INTO rule_lists (id, tenant_id, name, items, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(list.id.to_string())
    .bind(list.tenant_id.to_string())
    .bind(&list.name)
    .bind(serde_json::to_string(&list.items).map_err(corrupt)?)
    .bind(&at)
    .bind(&at)
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

pub(super) async fn update_list(
    tx: &mut Transaction<'_, Sqlite>,
    list: &RuleList,
) -> StoreResult<()> {
    let n = sqlx::query(
        "UPDATE rule_lists SET name = ?, items = ?, updated_at = ? WHERE id = ? AND tenant_id = ?",
    )
    .bind(&list.name)
    .bind(serde_json::to_string(&list.items).map_err(corrupt)?)
    .bind(clock::format(list.updated_at))
    .bind(list.id.to_string())
    .bind(list.tenant_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

pub(super) async fn delete(
    tx: &mut Transaction<'_, Sqlite>,
    table: &'static str,
    tenant: Uuid,
    id: Uuid,
) -> StoreResult<()> {
    let sql = match table {
        "firewall_rules" => "DELETE FROM firewall_rules WHERE id = ? AND tenant_id = ?",
        _ => "DELETE FROM rule_lists WHERE id = ? AND tenant_id = ?",
    };
    let n = sqlx::query(sql)
        .bind(id.to_string())
        .bind(tenant.to_string())
        .execute(&mut **tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Removes all rules and lists of a tenant (restoring a draft).
pub(super) async fn clear(tx: &mut Transaction<'_, Sqlite>, tenant: &str) -> StoreResult<()> {
    for sql in [
        "DELETE FROM firewall_rules WHERE tenant_id = ?",
        "DELETE FROM rule_lists WHERE tenant_id = ?",
    ] {
        sqlx::query(sql).bind(tenant).execute(&mut **tx).await?;
    }
    Ok(())
}

#[derive(FromRow)]
struct WafRow {
    tenant_id: String,
    mode: String,
    disabled: String,
    exceptions: String,
    spam: String,
    response: String,
    leaked_credentials: String,
    sequences: String,
    script_monitoring: String,
    ddos: String,
    updated_at: String,
}

pub(super) async fn waf(pool: &SqlitePool, tenant: Uuid) -> StoreResult<Option<WafSettings>> {
    let row: Option<WafRow> = sqlx::query_as(
        "SELECT tenant_id, mode, disabled, exceptions, spam, response, leaked_credentials, sequences, script_monitoring, ddos, updated_at FROM waf_settings WHERE tenant_id = ?",
    )
    .bind(tenant.to_string())
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(WafSettings {
            tenant_id: uuid(&r.tenant_id)?,
            mode: serde_json::from_value(serde_json::Value::String(r.mode)).map_err(corrupt)?,
            disabled: serde_json::from_str(&r.disabled).map_err(corrupt)?,
            exceptions: serde_json::from_str(&r.exceptions).map_err(corrupt)?,
            spam: serde_json::from_str(&r.spam).map_err(corrupt)?,
            response: serde_json::from_str(&r.response).map_err(corrupt)?,
            leaked_credentials: serde_json::from_str(&r.leaked_credentials).map_err(corrupt)?,
            sequences: serde_json::from_str(&r.sequences).map_err(corrupt)?,
            script_monitoring: serde_json::from_str(&r.script_monitoring).map_err(corrupt)?,
            ddos: serde_json::from_str(&r.ddos).map_err(corrupt)?,
            updated_at: ts(&r.updated_at)?,
        })
    })
    .transpose()
}

/// Replaces the settings (`None` removes them: monitor mode).
pub(super) async fn set_waf(
    tx: &mut Transaction<'_, Sqlite>,
    tenant: &str,
    waf: Option<&WafSettings>,
) -> StoreResult<()> {
    sqlx::query("DELETE FROM waf_settings WHERE tenant_id = ?")
        .bind(tenant)
        .execute(&mut **tx)
        .await?;
    if let Some(waf) = waf {
        let mode = serde_json::to_value(waf.mode).map_err(corrupt)?;
        sqlx::query(
            "INSERT INTO waf_settings (tenant_id, mode, disabled, exceptions, spam, response, leaked_credentials, sequences, script_monitoring, ddos, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant)
        .bind(mode.as_str().unwrap_or("monitor"))
        .bind(serde_json::to_string(&waf.disabled).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.exceptions).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.spam).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.response).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.leaked_credentials).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.sequences).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.script_monitoring).map_err(corrupt)?)
        .bind(serde_json::to_string(&waf.ddos).map_err(corrupt)?)
        .bind(clock::format(waf.updated_at))
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Stores reported events (unknown tenants are skipped); the retention job removes expired ones.
pub(super) async fn add_events(
    pool: &SqlitePool,
    node: Uuid,
    events: &[SecurityEvent],
) -> StoreResult<usize> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let mut stored = 0;
    for e in events {
        let result = sqlx::query(
            "INSERT INTO security_events (tenant_id, node_id, at, request_id, route, rule, action, location, method) \
             SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?)",
        )
        .bind(&e.tenant_id)
        .bind(node.to_string())
        .bind(clock::format(e.at))
        .bind(&e.request_id)
        .bind(&e.route)
        .bind(&e.rule)
        .bind(&e.action)
        .bind(&e.location)
        .bind(&e.method)
        .bind(&e.tenant_id)
        .execute(&mut *tx)
        .await?;
        stored += usize::try_from(result.rows_affected()).unwrap_or(0);
    }
    tx.commit().await?;
    Ok(stored)
}

/// Newest events of a tenant, optionally filtered, before an id (paging).
pub(super) async fn events(
    pool: &SqlitePool,
    tenant: Uuid,
    filter: &EventFilter,
) -> StoreResult<Vec<SecurityEvent>> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT id, tenant_id, at, request_id, route, rule, action, location, method FROM security_events \
         WHERE tenant_id = ? AND (? IS NULL OR id < ?) AND (? IS NULL OR at < ?) AND (? IS NULL OR action = ?) \
         AND (? IS NULL OR rule LIKE ? || '%') \
         ORDER BY id DESC LIMIT ?",
    )
    .bind(tenant.to_string())
    .bind(filter.before)
    .bind(filter.before)
    .bind(filter.before_at.map(clock::format))
    .bind(filter.before_at.map(clock::format))
    .bind(filter.action.as_deref())
    .bind(filter.action.as_deref())
    .bind(filter.rule.as_deref())
    .bind(filter.rule.as_deref())
    .bind(filter.limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(event).collect()
}

fn event(r: EventRow) -> StoreResult<SecurityEvent> {
    Ok(SecurityEvent {
        id: r.id,
        tenant_id: r.tenant_id,
        at: ts(&r.at)?,
        request_id: r.request_id,
        route: r.route,
        rule: r.rule,
        action: r.action,
        location: r.location,
        method: r.method,
    })
}

/// Events of a tenant after id `after`, oldest first (log export).
pub(super) async fn events_after(
    pool: &SqlitePool,
    tenant: Uuid,
    after: i64,
    limit: i64,
) -> StoreResult<Vec<SecurityEvent>> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT id, tenant_id, at, request_id, route, rule, action, location, method FROM security_events \
         WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?",
    )
    .bind(tenant.to_string())
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(event).collect()
}

#[derive(FromRow)]
struct EventRow {
    id: i64,
    tenant_id: String,
    at: String,
    request_id: String,
    route: String,
    rule: String,
    action: String,
    location: String,
    method: String,
}

/// Usage rows are kept this long after their last update (covers a full month period).
const USAGE_RETENTION: time::Duration = time::Duration::days(62);

/// Adds reported quota usage and returns the new totals of the same entries (unknown tenants are
/// skipped).
pub(super) async fn add_usage(
    pool: &SqlitePool,
    entries: &[UsageCount],
) -> StoreResult<Vec<UsageCount>> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = clock::format(clock::now());
    let mut totals = Vec::with_capacity(entries.len());
    for e in entries {
        let total: Option<i64> = sqlx::query_scalar(
            "INSERT INTO quota_usage (quota_id, key, period, tenant_id, count, updated_at) \
             SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?) \
             ON CONFLICT (quota_id, key, period) DO UPDATE SET count = count + excluded.count, updated_at = excluded.updated_at \
             RETURNING count",
        )
        .bind(&e.quota)
        .bind(&e.key)
        .bind(&e.period)
        .bind(&e.tenant)
        .bind(i64::try_from(e.count).unwrap_or(i64::MAX))
        .bind(&now)
        .bind(&e.tenant)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(total) = total {
            totals.push(UsageCount {
                count: u64::try_from(total).unwrap_or(0),
                ..e.clone()
            });
        }
    }
    sqlx::query("DELETE FROM quota_usage WHERE updated_at < ?")
        .bind(clock::format(clock::now() - USAGE_RETENTION))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(totals)
}

/// Adds reported requests per API version (entries whose API is not the tenant's are skipped);
/// the retention job removes old days.
pub(super) async fn add_version_usage(
    pool: &SqlitePool,
    entries: &[VersionUsageCount],
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    for e in entries {
        sqlx::query(
            "INSERT INTO version_usage (api_id, version, caller, day, tenant_id, count, last_at) \
             SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM apis WHERE id = ? AND tenant_id = ?) \
             ON CONFLICT (api_id, version, caller, day) DO UPDATE SET count = count + excluded.count, \
             last_at = max(last_at, excluded.last_at)",
        )
        .bind(&e.api)
        .bind(&e.version)
        .bind(&e.caller)
        .bind(&e.day)
        .bind(&e.tenant)
        .bind(i64::try_from(e.count).unwrap_or(i64::MAX))
        .bind(e.last_at)
        .bind(&e.api)
        .bind(&e.tenant)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(FromRow)]
struct VersionUsageRow {
    version: String,
    caller: String,
    day: String,
    count: i64,
    last_at: i64,
}

/// Requests per version, caller and day of an API from day `since` on, oldest day first.
pub(super) async fn version_usage(
    pool: &SqlitePool,
    tenant: Uuid,
    api: Uuid,
    since: &str,
) -> StoreResult<Vec<VersionUsageCount>> {
    let rows: Vec<VersionUsageRow> = sqlx::query_as(
        "SELECT version, caller, day, count, last_at FROM version_usage \
         WHERE tenant_id = ? AND api_id = ? AND version != '' AND day >= ? ORDER BY day, version, caller",
    )
    .bind(tenant.to_string())
    .bind(api.to_string())
    .bind(since)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| VersionUsageCount {
            tenant: tenant.to_string(),
            api: api.to_string(),
            version: r.version,
            caller: r.caller,
            day: r.day,
            count: u64::try_from(r.count).unwrap_or(0),
            last_at: r.last_at,
        })
        .collect())
}

#[derive(FromRow)]
struct TenantUsageRow {
    api_id: String,
    version: String,
    caller: String,
    day: String,
    count: i64,
    last_at: i64,
}

/// All metered requests (versioned and unversioned) across every API of a tenant from day `since`.
pub(super) async fn tenant_version_usage(
    pool: &SqlitePool,
    tenant: Uuid,
    since: &str,
) -> StoreResult<Vec<VersionUsageCount>> {
    let rows: Vec<TenantUsageRow> = sqlx::query_as(
        "SELECT api_id, version, caller, day, count, last_at FROM version_usage \
         WHERE tenant_id = ? AND day >= ? ORDER BY day, api_id, version, caller",
    )
    .bind(tenant.to_string())
    .bind(since)
    .fetch_all(pool)
    .await?;
    let tenant_str = tenant.to_string();
    Ok(rows
        .into_iter()
        .map(|r| VersionUsageCount {
            tenant: tenant_str.clone(),
            api: r.api_id,
            version: r.version,
            caller: r.caller,
            day: r.day,
            count: u64::try_from(r.count).unwrap_or(0),
            last_at: r.last_at,
        })
        .collect())
}

#[derive(FromRow)]
struct QuotaUsageRow {
    quota_id: String,
    key: String,
    period: String,
    count: i64,
}

/// Active quota usage rows of a tenant, ordered by period descending then count descending.
pub(super) async fn tenant_quota_usage(
    pool: &SqlitePool,
    tenant: Uuid,
) -> StoreResult<Vec<UsageCount>> {
    let rows: Vec<QuotaUsageRow> = sqlx::query_as(
        "SELECT quota_id, key, period, count FROM quota_usage \
         WHERE tenant_id = ? ORDER BY period DESC, count DESC, quota_id, key",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?;
    let tenant_str = tenant.to_string();
    Ok(rows
        .into_iter()
        .map(|r| UsageCount {
            quota: r.quota_id,
            tenant: tenant_str.clone(),
            key: r.key,
            period: r.period,
            count: u64::try_from(r.count).unwrap_or(0),
        })
        .collect())
}
