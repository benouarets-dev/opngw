//! Management access of applications (ADR-0138): per application, environment and resource the
//! approved scopes and directory, a pending request and the token issued for the grant.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// What a deployment asked for and is waiting on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRequest {
    /// Scopes, sorted.
    pub scopes: Vec<String>,
    /// The sign-in resource and its user directory.
    pub directory: String,
    pub realm_id: Uuid,
    /// `ABCD-EFGH`.
    pub user_code: String,
    /// The person whose deployment asked; `None` for pushes and the control plane.
    pub requested_by: Option<Uuid>,
    pub requested_at: OffsetDateTime,
    /// The deployment to start once approved (JSON, see `api::grants::Resume`).
    pub resume: Option<serde_json::Value>,
}

/// The grant of one `kind: management_access` resource in one environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementGrant {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment: String,
    pub resource: String,
    /// Approved scopes; empty: nothing approved (yet).
    pub scopes: Vec<String>,
    pub directory: Option<String>,
    pub realm_id: Option<Uuid>,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<OffsetDateTime>,
    pub request: Option<GrantRequest>,
    pub denied_by: Option<Uuid>,
    pub denied_at: Option<OffsetDateTime>,
    pub resumed_deployment: Option<Uuid>,
    pub resume_error: Option<String>,
    pub token_hash: Option<Vec<u8>>,
    pub token_created_at: Option<OffsetDateTime>,
    pub previous_token_hash: Option<Vec<u8>>,
    pub previous_valid_until: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl ManagementGrant {
    /// `pending` with a request, else `approved` with scopes, else `denied`.
    #[must_use]
    pub fn status(&self) -> &'static str {
        if self.request.is_some() {
            "pending"
        } else if self.scopes.is_empty() {
            "denied"
        } else {
            "approved"
        }
    }
}

/// Which grants to list.
#[derive(Debug, Clone, Default)]
pub struct GrantFilter {
    /// `pending`, `approved` or `denied`.
    pub status: Option<String>,
    pub application: Option<Uuid>,
}

/// Persistence of management grants.
#[async_trait]
pub trait ManagementGrantStore: Send + Sync + std::fmt::Debug {
    /// A tenant's grants, newest request first, and their total.
    async fn management_grants(
        &self,
        tenant: Uuid,
        filter: &GrantFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ManagementGrant>, i64)>;
    async fn management_grant(&self, id: Uuid) -> StoreResult<Option<ManagementGrant>>;
    /// The grant with a pending request of this code (normalized, without separator).
    async fn management_grant_by_code(&self, code: &str) -> StoreResult<Option<ManagementGrant>>;
    async fn management_grant_for(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<ManagementGrant>>;
    /// The grants of an environment.
    async fn environment_grants(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ManagementGrant>>;
    /// The grant whose current token, or previous one within its overlap, has this hash.
    async fn management_grant_by_token(&self, hash: &[u8]) -> StoreResult<Option<ManagementGrant>>;
    /// Inserts or replaces the grant; with `audit`, in the same transaction.
    async fn save_management_grant(
        &self,
        grant: &ManagementGrant,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Deletes the grant and its token; `NotFound` when it does not exist.
    async fn delete_management_grant(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Records a use of the token.
    async fn touch_management_grant(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()>;
}

const COLUMNS: &str = "id, tenant_id, application_id, environment, resource, scopes, directory, \
     realm_id, approved_by, approved_at, request_scopes, request_directory, request_realm_id, \
     user_code, requested_by, requested_at, resume, denied_by, denied_at, resumed_deployment, \
     resume_error, token_hash, token_created_at, previous_token_hash, previous_valid_until, \
     last_used_at, created_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    application_id: String,
    environment: String,
    resource: String,
    scopes: String,
    directory: Option<String>,
    realm_id: Option<String>,
    approved_by: Option<String>,
    approved_at: Option<String>,
    request_scopes: Option<String>,
    request_directory: Option<String>,
    request_realm_id: Option<String>,
    user_code: Option<String>,
    requested_by: Option<String>,
    requested_at: Option<String>,
    resume: Option<String>,
    denied_by: Option<String>,
    denied_at: Option<String>,
    resumed_deployment: Option<String>,
    resume_error: Option<String>,
    token_hash: Option<Vec<u8>>,
    token_created_at: Option<String>,
    previous_token_hash: Option<Vec<u8>>,
    previous_valid_until: Option<String>,
    last_used_at: Option<String>,
    created_at: String,
}

fn scopes(text: &str) -> StoreResult<Vec<String>> {
    serde_json::from_str(text)
        .map_err(|e| StoreError::Corrupt(format!("management_grants.scopes: {e}")))
}

fn grant(r: Row) -> StoreResult<ManagementGrant> {
    let request = match (
        r.request_scopes,
        r.request_directory,
        r.request_realm_id,
        r.user_code,
        r.requested_at,
    ) {
        (Some(s), Some(directory), Some(realm), Some(user_code), Some(at)) => Some(GrantRequest {
            scopes: scopes(&s)?,
            directory,
            realm_id: uuid(&realm)?,
            user_code,
            requested_by: opt_uuid(r.requested_by.as_deref())?,
            requested_at: ts(&at)?,
            resume: r
                .resume
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| StoreError::Corrupt(format!("management_grants.resume: {e}")))?,
        }),
        _ => None,
    };
    Ok(ManagementGrant {
        id: uuid(&r.id)?,
        tenant_id: uuid(&r.tenant_id)?,
        application_id: uuid(&r.application_id)?,
        environment: r.environment,
        resource: r.resource,
        scopes: scopes(&r.scopes)?,
        directory: r.directory,
        realm_id: opt_uuid(r.realm_id.as_deref())?,
        approved_by: opt_uuid(r.approved_by.as_deref())?,
        approved_at: opt_ts(r.approved_at.as_deref())?,
        request,
        denied_by: opt_uuid(r.denied_by.as_deref())?,
        denied_at: opt_ts(r.denied_at.as_deref())?,
        resumed_deployment: opt_uuid(r.resumed_deployment.as_deref())?,
        resume_error: r.resume_error,
        token_hash: r.token_hash,
        token_created_at: opt_ts(r.token_created_at.as_deref())?,
        previous_token_hash: r.previous_token_hash,
        previous_valid_until: opt_ts(r.previous_valid_until.as_deref())?,
        last_used_at: opt_ts(r.last_used_at.as_deref())?,
        created_at: ts(&r.created_at)?,
    })
}

/// `WHERE` of a filtered listing: `status` as the columns express it.
fn status_clause(status: Option<&str>) -> &'static str {
    match status {
        Some("pending") => " AND request_scopes IS NOT NULL",
        Some("approved") => " AND request_scopes IS NULL AND scopes <> '[]'",
        Some("denied") => " AND request_scopes IS NULL AND scopes = '[]'",
        _ => "",
    }
}

#[async_trait]
impl ManagementGrantStore for SqliteStore {
    async fn management_grants(
        &self,
        tenant: Uuid,
        filter: &GrantFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ManagementGrant>, i64)> {
        let mut clause = String::from("tenant_id = ?");
        clause.push_str(status_clause(filter.status.as_deref()));
        if filter.application.is_some() {
            clause.push_str(" AND application_id = ?");
        }
        let app = filter.application.map(|a| a.to_string());
        let mut count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM management_grants WHERE {clause}"
        )))
        .bind(tenant.to_string());
        if let Some(app) = &app {
            count = count.bind(app);
        }
        let total = count.fetch_one(&self.pool).await?;
        let mut rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants WHERE {clause} \
             ORDER BY COALESCE(requested_at, created_at) DESC, id DESC LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string());
        if let Some(app) = &app {
            rows = rows.bind(app);
        }
        let rows = rows.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((
            rows.into_iter().map(grant).collect::<StoreResult<_>>()?,
            total,
        ))
    }

    async fn management_grant(&self, id: Uuid) -> StoreResult<Option<ManagementGrant>> {
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(grant).transpose()
    }

    async fn management_grant_by_code(&self, code: &str) -> StoreResult<Option<ManagementGrant>> {
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants \
             WHERE REPLACE(user_code, '-', '') = ? AND request_scopes IS NOT NULL"
        )))
        .bind(code)
        .fetch_optional(&self.pool)
        .await?;
        row.map(grant).transpose()
    }

    async fn management_grant_for(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<ManagementGrant>> {
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants \
             WHERE application_id = ? AND environment = ? AND resource = ?"
        )))
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&self.pool)
        .await?;
        row.map(grant).transpose()
    }

    async fn environment_grants(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ManagementGrant>> {
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants \
             WHERE application_id = ? AND environment = ? ORDER BY resource"
        )))
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(grant).collect()
    }

    async fn management_grant_by_token(&self, hash: &[u8]) -> StoreResult<Option<ManagementGrant>> {
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM management_grants WHERE token_hash = ? \
             OR (previous_token_hash = ? AND previous_valid_until > ?)"
        )))
        .bind(hash)
        .bind(hash)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(grant).transpose()
    }

    async fn save_management_grant(
        &self,
        g: &ManagementGrant,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let fmt = |t: Option<OffsetDateTime>| t.map(clock::format);
        let text = |u: Option<Uuid>| u.map(|u| u.to_string());
        let list = |s: &[String]| serde_json::to_string(s).unwrap_or_else(|_| "[]".into());
        let request = g.request.as_ref();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Every column but the key and the creation, replaced by the saved grant.
        let updates = COLUMNS
            .split(", ")
            .filter(|c| !matches!(*c, "id" | "created_at"))
            .map(|c| format!("{c} = excluded.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO management_grants ({COLUMNS}) VALUES \
             (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET {updates}"
        )))
        .bind(g.id.to_string())
        .bind(g.tenant_id.to_string())
        .bind(g.application_id.to_string())
        .bind(&g.environment)
        .bind(&g.resource)
        .bind(list(&g.scopes))
        .bind(&g.directory)
        .bind(text(g.realm_id))
        .bind(text(g.approved_by))
        .bind(fmt(g.approved_at))
        .bind(request.map(|r| list(&r.scopes)))
        .bind(request.map(|r| r.directory.clone()))
        .bind(request.map(|r| r.realm_id.to_string()))
        .bind(request.map(|r| r.user_code.clone()))
        .bind(text(request.and_then(|r| r.requested_by)))
        .bind(fmt(request.map(|r| r.requested_at)))
        .bind(request.and_then(|r| r.resume.as_ref().map(ToString::to_string)))
        .bind(text(g.denied_by))
        .bind(fmt(g.denied_at))
        .bind(text(g.resumed_deployment))
        .bind(&g.resume_error)
        .bind(&g.token_hash)
        .bind(fmt(g.token_created_at))
        .bind(&g.previous_token_hash)
        .bind(fmt(g.previous_valid_until))
        .bind(fmt(g.last_used_at))
        .bind(clock::format(g.created_at))
        .execute(&mut *tx)
        .await?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn delete_management_grant(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let deleted = sqlx::query("DELETE FROM management_grants WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn touch_management_grant(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE management_grants SET last_used_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
