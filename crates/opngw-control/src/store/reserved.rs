//! Reserved domains (ADR-0113): the suffixes only platform organizations may claim, the marked
//! organizations, and every host tenants have claimed (for the report of existing violations).

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A host a tenant (or an organization) claims somewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedHost {
    /// `route`, `application`, `directory`, `certificate`, `ca_certificate`, `email_domain`,
    /// `dns_zone` or `org_domain`.
    pub kind: &'static str,
    /// The claiming object (route, application, user directory, ... id; the domain for
    /// organization domains).
    pub id: String,
    pub organization_id: Uuid,
    /// `None` for organization domains.
    pub tenant_id: Option<Uuid>,
    /// The host, or for `application` the stored manifest (the caller reads its hosts).
    pub host: String,
}

/// Persistence of reserved domains.
#[async_trait]
pub trait ReservedDomainStore: Send + Sync + std::fmt::Debug {
    /// The stored suffixes; `None` while the defaults apply.
    async fn reserved_suffixes(&self) -> StoreResult<Option<Vec<String>>>;
    /// Stores the suffixes (`None`: back to the defaults).
    async fn set_reserved_suffixes(
        &self,
        suffixes: Option<&[String]>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The platform organizations with when they were marked.
    async fn platform_organizations(&self) -> StoreResult<Vec<(Uuid, OffsetDateTime)>>;
    /// Whether the organization of `tenant` is a platform organization.
    async fn tenant_is_platform(&self, tenant: Uuid) -> StoreResult<bool>;
    /// Whether `org` is a platform organization.
    async fn org_is_platform(&self, org: Uuid) -> StoreResult<bool>;
    /// Marks or unmarks an organization; `NotFound` when it does not exist.
    async fn set_platform_organization(
        &self,
        org: Uuid,
        platform: bool,
        by: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Every host claimed by an organization that is not a platform organization.
    async fn claimed_hosts(&self) -> StoreResult<Vec<ClaimedHost>>;
    /// Unverified domains of every organization that a TXT record would verify: `directory`
    /// (id: user directory), `org_domain` (id: the domain, no tenant) and `bucket_domain`
    /// (id: `<bucket id>/<host>`).
    async fn pending_domain_claims(&self) -> StoreResult<Vec<ClaimedHost>>;
    /// Every claim that can own DNS names (ADR-0115), of every organization, with whether it is
    /// verified. `application` rows carry the stored manifest in `host`.
    async fn dns_name_claims(&self) -> StoreResult<Vec<(ClaimedHost, bool)>>;
}

/// Claims that can own DNS names: `SELECT id, organization, tenant, host-or-JSON, verified`.
const NAME_CLAIMS: &[(&str, &str)] = &[
    (
        "route",
        "SELECT r.id, t.organization_id, r.tenant_id, r.host, 1 FROM routes r \
         JOIN tenants t ON t.id = r.tenant_id WHERE r.host <> ''",
    ),
    (
        "application",
        "SELECT a.id, t.organization_id, a.tenant_id, a.manifest, 1 FROM applications a \
         JOIN tenants t ON t.id = a.tenant_id",
    ),
    (
        "directory",
        "SELECT r.id, t.organization_id, r.tenant_id, r.domain, \
         r.domain_verified_at IS NOT NULL FROM realms r JOIN tenants t ON t.id = r.tenant_id",
    ),
    (
        "bucket_domain",
        "SELECT d.host, t.organization_id, b.tenant_id, d.host, d.verified_at IS NOT NULL \
         FROM storage_bucket_domains d JOIN storage_buckets b ON b.id = d.bucket_id \
         JOIN tenants t ON t.id = b.tenant_id",
    ),
    (
        "email_domain",
        "SELECT e.id, t.organization_id, e.tenant_id, e.domain, e.verified_at IS NOT NULL \
         FROM email_domains e JOIN tenants t ON t.id = e.tenant_id",
    ),
    (
        "dns_zone",
        "SELECT z.id, t.organization_id, z.tenant_id, z.name, 1 FROM dns_zones z \
         JOIN tenants t ON t.id = z.tenant_id",
    ),
    (
        "org_domain",
        "SELECT d.domain, d.organization_id, NULL, d.domain, d.verified_at IS NOT NULL \
         FROM org_domains d",
    ),
];

/// Unverified domains: `SELECT id, organization, tenant, host`.
const PENDING: &[(&str, &str)] = &[
    (
        "directory",
        "SELECT r.id, t.organization_id, r.tenant_id, r.domain FROM realms r \
         JOIN tenants t ON t.id = r.tenant_id WHERE r.domain_verified_at IS NULL",
    ),
    (
        "org_domain",
        "SELECT d.domain, d.organization_id, NULL, d.domain FROM org_domains d \
         WHERE d.verified_at IS NULL",
    ),
    (
        "bucket_domain",
        "SELECT d.bucket_id || '/' || d.host, t.organization_id, b.tenant_id, d.host \
         FROM storage_bucket_domains d JOIN storage_buckets b ON b.id = d.bucket_id \
         JOIN tenants t ON t.id = b.tenant_id WHERE d.verified_at IS NULL",
    ),
];

/// Hosts by kind: `SELECT kind-specific id, organization, tenant, host-or-JSON`. Rows of platform
/// organizations are left out.
const CLAIMS: &[(&str, &str)] = &[
    (
        "route",
        "SELECT r.id, t.organization_id, r.tenant_id, r.host FROM routes r \
         JOIN tenants t ON t.id = r.tenant_id WHERE r.host <> ''",
    ),
    (
        "application",
        "SELECT a.id, t.organization_id, a.tenant_id, a.manifest FROM applications a \
         JOIN tenants t ON t.id = a.tenant_id",
    ),
    (
        "directory",
        "SELECT r.id, t.organization_id, r.tenant_id, r.domain FROM realms r \
         JOIN tenants t ON t.id = r.tenant_id",
    ),
    (
        "certificate",
        "SELECT c.id, t.organization_id, c.tenant_id, j.value FROM public_certificates c \
         JOIN tenants t ON t.id = c.tenant_id, json_each(c.hosts) j",
    ),
    (
        "ca_certificate",
        "SELECT c.serial, t.organization_id, c.tenant_id, j.value FROM certificates c \
         JOIN tenants t ON t.id = c.tenant_id, json_each(c.names) j \
         WHERE c.revoked_at IS NULL AND c.profile = 'server'",
    ),
    (
        "email_domain",
        "SELECT e.id, t.organization_id, e.tenant_id, e.domain FROM email_domains e \
         JOIN tenants t ON t.id = e.tenant_id",
    ),
    (
        "dns_zone",
        "SELECT z.id, t.organization_id, z.tenant_id, z.name FROM dns_zones z \
         JOIN tenants t ON t.id = z.tenant_id",
    ),
    (
        "org_domain",
        "SELECT d.domain, d.organization_id, NULL, d.domain FROM org_domains d",
    ),
];

#[async_trait]
impl ReservedDomainStore for SqliteStore {
    async fn reserved_suffixes(&self) -> StoreResult<Option<Vec<String>>> {
        let text: Option<String> =
            sqlx::query_scalar("SELECT suffixes FROM reserved_domains WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?;
        text.map(|t| {
            serde_json::from_str(&t)
                .map_err(|e| StoreError::Corrupt(format!("reserved_domains.suffixes: {e}")))
        })
        .transpose()
    }

    async fn set_reserved_suffixes(
        &self,
        suffixes: Option<&[String]>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        match suffixes {
            Some(list) => {
                let text =
                    serde_json::to_string(list).map_err(|e| StoreError::Invalid(e.to_string()))?;
                sqlx::query(
                    "INSERT INTO reserved_domains (id, suffixes, updated_at) VALUES (1, ?, ?) \
                     ON CONFLICT (id) DO UPDATE SET suffixes = excluded.suffixes, \
                     updated_at = excluded.updated_at",
                )
                .bind(text)
                .bind(clock::format(clock::now()))
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM reserved_domains")
                    .execute(&mut *tx)
                    .await?;
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn platform_organizations(&self) -> StoreResult<Vec<(Uuid, OffsetDateTime)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT organization_id, marked_at FROM platform_organizations ORDER BY marked_at",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|(org, at)| Ok((uuid(org)?, ts(at)?)))
            .collect()
    }

    async fn tenant_is_platform(&self, tenant: Uuid) -> StoreResult<bool> {
        Ok(sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM tenants t JOIN platform_organizations p \
             ON p.organization_id = t.organization_id WHERE t.id = ?)",
        )
        .bind(tenant.to_string())
        .fetch_one(&self.pool)
        .await?
        .0)
    }

    async fn org_is_platform(&self, org: Uuid) -> StoreResult<bool> {
        Ok(sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM platform_organizations WHERE organization_id = ?)",
        )
        .bind(org.to_string())
        .fetch_one(&self.pool)
        .await?
        .0)
    }

    async fn set_platform_organization(
        &self,
        org: Uuid,
        platform: bool,
        by: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let exists: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = ?)",
        )
        .bind(org.to_string())
        .fetch_one(&mut *tx)
        .await?
        .0;
        if !exists {
            return Err(StoreError::NotFound);
        }
        if platform {
            sqlx::query(
                "INSERT INTO platform_organizations (organization_id, marked_by, marked_at) \
                 VALUES (?, ?, ?) ON CONFLICT (organization_id) DO NOTHING",
            )
            .bind(org.to_string())
            .bind(by.to_string())
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query("DELETE FROM platform_organizations WHERE organization_id = ?")
                .bind(org.to_string())
                .execute(&mut *tx)
                .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn claimed_hosts(&self) -> StoreResult<Vec<ClaimedHost>> {
        let mut out = Vec::new();
        for (kind, sql) in CLAIMS {
            let sql = format!(
                "SELECT c.* FROM ({sql}) AS c WHERE NOT EXISTS \
                 (SELECT 1 FROM platform_organizations p WHERE p.organization_id = c.organization_id)"
            );
            let rows: Vec<(String, String, Option<String>, String)> =
                sqlx::query_as(sqlx::AssertSqlSafe(sql))
                    .fetch_all(&self.pool)
                    .await?;
            for (id, org, tenant, host) in rows {
                out.push(ClaimedHost {
                    kind,
                    id,
                    organization_id: uuid(&org)?,
                    tenant_id: opt_uuid(tenant.as_deref())?,
                    host,
                });
            }
        }
        Ok(out)
    }

    async fn dns_name_claims(&self) -> StoreResult<Vec<(ClaimedHost, bool)>> {
        let mut out = Vec::new();
        for (kind, sql) in NAME_CLAIMS {
            let rows: Vec<(
                String,
                String,
                Option<String>,
                String,
                crate::store::db::Flag,
            )> = sqlx::query_as(*sql).fetch_all(&self.pool).await?;
            for (id, org, tenant, host, verified) in rows {
                out.push((
                    ClaimedHost {
                        kind,
                        id,
                        organization_id: uuid(&org)?,
                        tenant_id: opt_uuid(tenant.as_deref())?,
                        host,
                    },
                    verified.0,
                ));
            }
        }
        Ok(out)
    }

    async fn pending_domain_claims(&self) -> StoreResult<Vec<ClaimedHost>> {
        let mut out = Vec::new();
        for (kind, sql) in PENDING {
            let rows: Vec<(String, String, Option<String>, String)> =
                sqlx::query_as(*sql).fetch_all(&self.pool).await?;
            for (id, org, tenant, host) in rows {
                out.push(ClaimedHost {
                    kind,
                    id,
                    organization_id: uuid(&org)?,
                    tenant_id: opt_uuid(tenant.as_deref())?,
                    host,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn suffixes_are_stored_and_reset() {
        let store = SqliteStore::open_for_tests().await.unwrap();
        assert_eq!(store.reserved_suffixes().await.unwrap(), None);
        let list = vec!["opngw.com".to_owned(), "opngw.app".to_owned()];
        store
            .set_reserved_suffixes(
                Some(&list),
                AuditEntry::new(None, "platform.reserved_domains.set", "reserved-domains"),
            )
            .await
            .unwrap();
        assert_eq!(store.reserved_suffixes().await.unwrap(), Some(list));
        store
            .set_reserved_suffixes(
                None,
                AuditEntry::new(None, "platform.reserved_domains.set", "reserved-domains"),
            )
            .await
            .unwrap();
        assert_eq!(store.reserved_suffixes().await.unwrap(), None);
        assert!(matches!(
            store
                .set_platform_organization(
                    Uuid::now_v7(),
                    true,
                    Uuid::now_v7(),
                    AuditEntry::new(None, "organization.platform.set", "organization")
                )
                .await,
            Err(StoreError::NotFound)
        ));
    }
}
