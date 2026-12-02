//! Verified domains and just-in-time members (ADR-0043).

use sqlx::{FromRow, SqlitePool};
use uuid::Uuid;

use super::sqlite::{
    append_audit, insert_user, map_conflict, opt_ts, opt_uuid, ts, upsert_org_member,
    upsert_tenant_member, uuid,
};
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{OrgRole, TenantRole, User};
use crate::domains::{OrgDomain, record_name, record_value};

#[derive(FromRow)]
struct Row {
    organization_id: String,
    domain: String,
    token: String,
    tenant_id: Option<String>,
    tenant_role: Option<String>,
    created_at: String,
    verified_at: Option<String>,
}

impl Row {
    fn into_domain(self) -> StoreResult<OrgDomain> {
        let role = self
            .tenant_role
            .map(|r| {
                serde_json::from_value::<TenantRole>(serde_json::Value::String(r))
                    .map_err(|e| StoreError::Corrupt(format!("domain role: {e}")))
            })
            .transpose()?;
        Ok(OrgDomain {
            organization_id: uuid(&self.organization_id)?,
            record_name: record_name(&self.domain),
            record_value: record_value(&self.token),
            domain: self.domain,
            tenant_id: opt_uuid(self.tenant_id.as_deref())?,
            tenant_role: role,
            created_at: ts(&self.created_at)?,
            verified_at: opt_ts(self.verified_at.as_deref())?,
        })
    }
}

/// Domains of an organization.
pub(super) async fn list(pool: &SqlitePool, org: Uuid) -> StoreResult<Vec<OrgDomain>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT organization_id, domain, token, tenant_id, tenant_role, created_at, verified_at \
         FROM org_domains WHERE organization_id = ? ORDER BY domain",
    )
    .bind(org.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(Row::into_domain).collect()
}

/// The organization that verified `domain`, if any.
pub(super) async fn verified(pool: &SqlitePool, domain: &str) -> StoreResult<Option<OrgDomain>> {
    let row: Option<Row> = sqlx::query_as(
        "SELECT organization_id, domain, token, tenant_id, tenant_role, created_at, verified_at \
         FROM org_domains WHERE domain = ? AND verified_at IS NOT NULL",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await?;
    row.map(Row::into_domain).transpose()
}

/// Adds an unverified domain with its token.
pub(super) async fn add(
    pool: &SqlitePool,
    org: Uuid,
    domain: &str,
    token: &str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO org_domains (organization_id, domain, token, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(org.to_string())
    .bind(domain)
    .bind(token)
    .bind(clock::format(clock::now()))
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// The token of a domain (to look for its record).
pub(super) async fn token(pool: &SqlitePool, org: Uuid, domain: &str) -> StoreResult<String> {
    sqlx::query_scalar("SELECT token FROM org_domains WHERE organization_id = ? AND domain = ?")
        .bind(org.to_string())
        .bind(domain)
        .fetch_optional(pool)
        .await?
        .ok_or(StoreError::NotFound)
}

/// Marks a domain verified; `Conflict` if another organization verified it first.
pub(super) async fn verify(
    pool: &SqlitePool,
    org: Uuid,
    domain: &str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let n = sqlx::query(
        "UPDATE org_domains SET verified_at = ? WHERE organization_id = ? AND domain = ? \
         AND verified_at IS NULL",
    )
    .bind(clock::format(clock::now()))
    .bind(org.to_string())
    .bind(domain)
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Sets or clears the home tenant and role of a verified domain.
pub(super) async fn set_home(
    pool: &SqlitePool,
    org: Uuid,
    domain: &str,
    home: Option<(Uuid, TenantRole)>,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let role = home.and_then(|(_, r)| {
        serde_json::to_value(r)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
    });
    let n = sqlx::query(
        "UPDATE org_domains SET tenant_id = ?, tenant_role = ? WHERE organization_id = ? \
         AND domain = ? AND verified_at IS NOT NULL",
    )
    .bind(home.map(|(t, _)| t.to_string()))
    .bind(role)
    .bind(org.to_string())
    .bind(domain)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Removes a domain.
pub(super) async fn delete(
    pool: &SqlitePool,
    org: Uuid,
    domain: &str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let n = sqlx::query("DELETE FROM org_domains WHERE organization_id = ? AND domain = ?")
        .bind(org.to_string())
        .bind(domain)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// A member created on the first SSO sign-in (ADR-0043).
#[derive(Debug, Clone)]
pub struct JitMember {
    /// The new account (bound to `idp`).
    pub user: User,
    /// Organization of the verified domain.
    pub organization_id: Uuid,
    /// Home tenant and role.
    pub tenant_id: Uuid,
    /// Role in the home tenant.
    pub role: TenantRole,
    /// The IdP that signed the person in.
    pub idp_id: Uuid,
    /// The person's subject at the IdP.
    pub subject: String,
}

/// Creates the account, its memberships, the binding to the IdP and the link of its subject in
/// one transaction.
pub(super) async fn create_jit_member(
    pool: &SqlitePool,
    member: &JitMember,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    insert_user(&mut tx, &member.user).await?;
    upsert_org_member(
        &mut tx,
        member.organization_id,
        member.user.id,
        OrgRole::Member,
    )
    .await?;
    upsert_tenant_member(&mut tx, member.tenant_id, member.user.id, member.role).await?;
    let user = member.user.id.to_string();
    sqlx::query("UPDATE users SET sso_idp_id = ? WHERE id = ?")
        .bind(member.idp_id.to_string())
        .bind(&user)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_identities (idp_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(member.idp_id.to_string())
    .bind(&member.subject)
    .bind(&user)
    .bind(clock::format(clock::now()))
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}
