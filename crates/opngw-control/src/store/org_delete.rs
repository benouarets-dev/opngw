//! Deleting an organization (ADR-0164): what still keeps it, and the final removal of the
//! organization with its tenants, memberships, invitations and tokens.
//!
//! Resources with effects outside the store (runner workloads, data on storage and database
//! nodes, records at DNS providers, registry manifests, GitHub installations, verified domains)
//! are removed through their own delete paths before; [`delete_organization`] removes what is
//! left of the tenants' configuration, children before parents (the order of
//! [`super::transfer::TABLES`], reversed: some references refuse a parent that still has
//! children), and lets the foreign keys take the rest. Audit records have no foreign key to the
//! organization and stay.

use uuid::Uuid;

use super::db::{Db, Tx};
use super::sqlite::append_audit;
use super::transfer::TABLES;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;

/// Kinds of resources that keep an organization (its own delete path removes each), with the
/// query counting them; `?1` is the organization id.
const KINDS: &[(&str, &str)] = &[
    (
        "applications",
        "SELECT COUNT(*) FROM applications WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "postgres",
        "SELECT COUNT(*) FROM postgres_instances WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "databases",
        "SELECT COUNT(*) FROM databases WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "buckets",
        "SELECT COUNT(*) FROM storage_buckets WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "pipelines",
        "SELECT COUNT(*) FROM pipeline_pipelines WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "pipeline_sinks",
        "SELECT COUNT(*) FROM pipeline_sinks WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "pipeline_streams",
        "SELECT COUNT(*) FROM pipeline_streams WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "iceberg_catalogs",
        "SELECT COUNT(*) FROM pipeline_catalogs WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "storage_keys",
        "SELECT COUNT(*) FROM storage_keys WHERE tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "managed_dns_records",
        "SELECT COUNT(*) FROM managed_dns_records WHERE state = 'active' AND tenant_id IN \
         (SELECT id FROM tenants WHERE organization_id = ?1)",
    ),
    (
        "github_installations",
        "SELECT COUNT(*) FROM github_installations WHERE organization_id = ?1",
    ),
    (
        "domains",
        "SELECT COUNT(*) FROM org_domains WHERE organization_id = ?1",
    ),
];

async fn counts(tx: &mut Tx, org: Uuid) -> StoreResult<Vec<(&'static str, i64)>> {
    let mut out = Vec::with_capacity(KINDS.len());
    for (kind, sql) in KINDS {
        let count: i64 = sqlx::query_scalar(*sql)
            .bind(org.to_string())
            .fetch_one(&mut **tx)
            .await?;
        out.push((*kind, count));
    }
    Ok(out)
}

/// Every kind of resource that keeps the organization, with its count (zero included).
pub(super) async fn organization_resources(
    pool: &Db,
    org: Uuid,
) -> StoreResult<Vec<(&'static str, i64)>> {
    let mut tx = pool.begin().await?;
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM organizations WHERE id = ?")
        .bind(org.to_string())
        .fetch_optional(&mut *tx)
        .await?;
    if found.is_none() {
        return Err(StoreError::NotFound);
    }
    let out = counts(&mut tx, org).await?;
    tx.commit().await?;
    Ok(out)
}

/// Deletes the organization with its tenants and everything that belongs to them. With
/// `require_empty`, resources of the kinds in [`KINDS`] refuse it (`Rejected`).
pub(super) async fn delete_organization(
    pool: &Db,
    org: Uuid,
    require_empty: bool,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    if require_empty && counts(&mut tx, org).await?.iter().any(|(_, n)| *n > 0) {
        return Err(StoreError::Rejected(
            "the organization still has resources; delete them first or cascade",
        ));
    }
    let tenants: Vec<String> =
        sqlx::query_scalar("SELECT id FROM tenants WHERE organization_id = ? ORDER BY id")
            .bind(org.to_string())
            .fetch_all(&mut *tx)
            .await?;
    // Runners holding workloads of these tenants look again (the workloads go with the rows).
    sqlx::query(
        "UPDATE nodes SET assignment_version = assignment_version + 1 WHERE id IN \
         (SELECT node_id FROM runner_workloads WHERE tenant_id IN \
          (SELECT id FROM tenants WHERE organization_id = ?1) \
          UNION SELECT node_id FROM postgres_instances WHERE tenant_id IN \
          (SELECT id FROM tenants WHERE organization_id = ?1))",
    )
    .bind(org.to_string())
    .execute(&mut *tx)
    .await?;
    for tenant in &tenants {
        // Records still pending at a provider were never confirmed there.
        sqlx::query("DELETE FROM managed_dns_records WHERE tenant_id = ?")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        for spec in TABLES.iter().rev() {
            // Table names and conditions are constants of the transfer module.
            let sql = format!("DELETE FROM {} WHERE {}", spec.name, spec.scope);
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(tenant)
                .execute(&mut *tx)
                .await?;
        }
    }
    let removed = sqlx::query("DELETE FROM organizations WHERE id = ?")
        .bind(org.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}
