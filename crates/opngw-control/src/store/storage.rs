//! Buckets and access keys of the object storage (M19, ADR-0061). Data keys and secrets are
//! sealed with the vault; storage nodes receive them opened over the authenticated storage API.

use crate::store::db::Tx;
use std::collections::BTreeMap;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A bucket; its data key sealed with the vault.
#[derive(Clone)]
pub struct StorageBucket {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Unique in the installation.
    pub name: String,
    pub sealed_key: Vec<u8>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for StorageBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageBucket")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// An S3 access key; its secret sealed with the vault.
#[derive(Clone)]
pub struct StorageKey {
    /// The access key id.
    pub id: String,
    pub tenant_id: Uuid,
    pub name: String,
    pub sealed_secret: Vec<u8>,
    /// Whether it may write (otherwise read and list only).
    pub write: bool,
    /// Whether it reaches every bucket of the tenant, including later ones.
    pub all_buckets: bool,
    /// Names of the buckets it reaches otherwise.
    pub buckets: Vec<String>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageKey")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("name", &self.name)
            .field("write", &self.write)
            .field("all_buckets", &self.all_buckets)
            .field("buckets", &self.buckets)
            .finish_non_exhaustive()
    }
}

/// The bucket of an application resource in one environment (it exists), and its access key if
/// that still exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBucket {
    pub bucket_id: Uuid,
    pub bucket: String,
    pub key_id: Option<String>,
}

/// Everything storage nodes serve, at one version.
#[derive(Debug, Clone)]
pub struct StorageState {
    pub version: u64,
    pub buckets: Vec<StorageBucket>,
    pub keys: Vec<StorageKey>,
    /// Buckets that are public now (ADR-0127): they get a read-only public key.
    pub public: Vec<Uuid>,
    /// Replica sets by bucket id (ADR-0139).
    pub placements: BTreeMap<Uuid, super::StoredPlacement>,
    /// Storage nodes with their private addresses (ADR-0139).
    pub peers: Vec<super::StoragePeerRow>,
    /// Buckets whose policy allows signed URLs, with their signing generation (ADR-0127
    /// addendum): they get a signing key.
    pub signing: Vec<(Uuid, u32)>,
}

/// A bucket's stored policy (ADR-0127 addendum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBucketPolicy {
    /// JSON of [`crate::bucket_policy::BucketPolicy`].
    pub policy: String,
    /// The generation of the signing key; raising it revokes every signed URL issued before.
    pub signing_generation: u32,
    pub updated_at: OffsetDateTime,
}

/// Most custom domains of one bucket (ADR-0127).
pub const MAX_BUCKET_DOMAINS: i64 = 50;

/// A bucket's public access settings (ADR-0127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketPublic {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    /// The managed URL is on.
    pub public_url: bool,
}

/// A custom domain of a bucket (ADR-0127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketDomain {
    /// Host, lower case.
    pub host: String,
    pub bucket_id: Uuid,
    /// Value of the verification TXT record (`opngw-verification=<token>`).
    pub token: String,
    pub verified_at: Option<OffsetDateTime>,
    pub enabled: bool,
    /// `1.2` or `1.3`.
    pub min_tls: String,
    pub cache_enabled: bool,
    pub cache_default_ttl: u32,
    pub cache_max_ttl: u32,
    pub created_at: OffsetDateTime,
}

impl BucketDomain {
    /// Verified and enabled: routed by the gateways.
    #[must_use]
    pub const fn active(&self) -> bool {
        self.enabled && self.verified_at.is_some()
    }
}

/// A public bucket as the gateways serve it: the managed URL if on, and its active domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBucketRouting {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub public_url: bool,
    pub domains: Vec<BucketDomain>,
    /// The bucket's policy (ADR-0127 addendum): public prefixes and CORS.
    pub policy: crate::bucket_policy::BucketPolicy,
}

#[async_trait]
pub trait StorageStore: Send + Sync + std::fmt::Debug {
    /// A tenant's buckets by name whose name contains `query` (any case), and how many match.
    async fn storage_buckets(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<StorageBucket>, i64)>;
    /// Creates a bucket; `Conflict` if the name is taken in the installation.
    async fn create_storage_bucket(
        &self,
        bucket: &StorageBucket,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a tenant's bucket; storage nodes delete its objects.
    async fn delete_storage_bucket(
        &self,
        tenant: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A tenant's access keys by name whose name or id contains `query` (any case), and how many
    /// match.
    async fn storage_keys(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<StorageKey>, i64)>;
    /// Creates an access key; `Invalid` if a listed bucket is not the tenant's.
    async fn create_storage_key(&self, key: &StorageKey, audit: AuditEntry) -> StoreResult<()>;
    async fn delete_storage_key(
        &self,
        tenant: Uuid,
        id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The bucket of an application resource, if it still exists.
    async fn app_bucket(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<AppBucket>>;
    /// Links a resource to a bucket (created when `new_bucket` is given, else `bucket_id`) and a
    /// new access key that reaches only that bucket; the key it replaces is removed.
    async fn bind_app_bucket(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        new_bucket: Option<&StorageBucket>,
        bucket_id: Uuid,
        key: &StorageKey,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes the buckets of an environment's resources (a removed preview's, ADR-0120
    /// addendum) with their access keys and links, in one transaction; storage nodes delete the
    /// objects with the next state. Only the tenant's own buckets go. Returns their names.
    async fn remove_environment_buckets(
        &self,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<String>>;
    /// The sealed seed of the backup bucket and key, if created.
    async fn backup_seed(&self) -> StoreResult<Option<Vec<u8>>>;
    /// Stores the sealed seed unless one exists (another instance may have been first).
    async fn init_backup_seed(&self, sealed: &[u8]) -> StoreResult<()>;
    /// The version only (cheap check for changes).
    async fn storage_version(&self) -> StoreResult<u64>;
    /// Every bucket and access key, read consistently with their version.
    async fn storage_state(&self) -> StoreResult<StorageState>;
    /// Records a storage node's replica report (ADR-0139); returns whether the storage state
    /// changed (new addresses, a replacement became ready).
    async fn storage_report(
        &self,
        node: Uuid,
        report: &super::StorageReport,
        platform: &[(String, Uuid)],
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Brings the buckets' replica sets in line with the plan (ADR-0139); returns whether
    /// anything changed. `platform` are the platform buckets' ids.
    async fn reconcile_storage_placements(
        &self,
        params: crate::storage_placement::PlacementParams,
        platform: &[Uuid],
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Replication of one bucket of a tenant, a tenant's buckets, or every bucket (with the
    /// platform buckets), paged by name (ADR-0139).
    async fn bucket_replication(
        &self,
        tenant: Option<Uuid>,
        bucket: Option<&str>,
        platform: &[(String, Uuid)],
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::BucketReplication>, i64)>;
    /// A tenant's bucket with its public access settings.
    async fn bucket_public(&self, tenant: Uuid, name: &str) -> StoreResult<Option<BucketPublic>>;
    /// Turns the managed URL of a bucket on or off.
    async fn set_bucket_public_url(
        &self,
        bucket: Uuid,
        enabled: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A bucket's custom domains by host.
    async fn bucket_domains(&self, bucket: Uuid) -> StoreResult<Vec<BucketDomain>>;
    /// Adds a custom domain; `Conflict` if the host is taken, `Rejected` beyond
    /// [`MAX_BUCKET_DOMAINS`].
    async fn create_bucket_domain(
        &self,
        domain: &BucketDomain,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Stores a domain's `verified_at`, `enabled`, `min_tls` and cache settings.
    async fn update_bucket_domain(
        &self,
        domain: &BucketDomain,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a custom domain.
    async fn delete_bucket_domain(
        &self,
        bucket: Uuid,
        host: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A bucket's policy, if it ever had one (ADR-0127 addendum).
    async fn bucket_policy(&self, bucket: Uuid) -> StoreResult<Option<StoredBucketPolicy>>;
    /// Stores a bucket's policy (checked JSON) and whether it allows signed URLs; storage nodes
    /// get or lose the bucket's signing key when that changes.
    async fn set_bucket_policy(
        &self,
        bucket: Uuid,
        policy: &str,
        signed_urls: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Replaces a bucket's signing key (the next generation), so every signed URL issued before
    /// stops working; returns the new generation.
    async fn rotate_bucket_signing(&self, bucket: Uuid, audit: AuditEntry) -> StoreResult<u32>;
    /// Every public bucket with its active custom domains.
    async fn public_buckets(&self) -> StoreResult<Vec<PublicBucketRouting>>;
    /// A bucket if it is public now (the gateways' read key is handed out only then).
    async fn public_bucket(&self, id: Uuid) -> StoreResult<Option<PublicBucketRouting>>;
    /// Stream's tables (ADR-0131), which live next to the buckets they describe.
    fn stream(&self) -> Option<super::stream::StreamDb> {
        None
    }
    /// The tenants' streams, sinks and pipelines (ADR-0159).
    fn pipelines(&self) -> Option<super::pipelines::PipelinesDb> {
        None
    }
    /// Turnstile's tables (ADR-0160).
    fn turnstile(&self) -> Option<super::turnstile::TurnstileDb> {
        None
    }
}

type DomainRow = (
    String,
    String,
    String,
    Option<String>,
    crate::store::db::Flag,
    String,
    crate::store::db::Flag,
    i64,
    i64,
    String,
);

const DOMAIN_COLUMNS: &str = "host, bucket_id, token, verified_at, enabled, min_tls, \
     cache_enabled, cache_default_ttl, cache_max_ttl, created_at";

fn domain_row(
    (host, bucket, token, verified, enabled, min_tls, cache, ttl, max_ttl, created): DomainRow,
) -> StoreResult<BucketDomain> {
    let seconds = |v: i64| {
        u32::try_from(v).map_err(|_| StoreError::Corrupt(format!("bucket domain ttl {v}")))
    };
    Ok(BucketDomain {
        host,
        bucket_id: uuid(&bucket)?,
        token,
        verified_at: verified.as_deref().map(ts).transpose()?,
        enabled: enabled.0,
        min_tls,
        cache_enabled: cache.0,
        cache_default_ttl: seconds(ttl)?,
        cache_max_ttl: seconds(max_ttl)?,
        created_at: ts(&created)?,
    })
}

/// Every public bucket (managed URL on, or an active custom domain), by name; suspended
/// organizations' tenants are left out like their routes.
pub(super) async fn public_routing(tx: &mut Tx) -> StoreResult<Vec<PublicBucketRouting>> {
    type PublicRow = (
        String,
        String,
        String,
        crate::store::db::Flag,
        Option<String>,
    );
    let buckets: Vec<PublicRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT b.id, b.tenant_id, b.name, b.public_url, p.policy FROM storage_buckets b \
         LEFT JOIN storage_bucket_policies p ON p.bucket_id = b.id \
         WHERE (b.public_url = 1 OR EXISTS (SELECT 1 FROM storage_bucket_domains d \
             WHERE d.bucket_id = b.id AND d.enabled = 1 AND d.verified_at IS NOT NULL)) \
         AND b.tenant_id NOT IN ({}) ORDER BY b.name",
        super::billing::SUSPENDED_TENANTS
    )))
    .fetch_all(&mut **tx)
    .await?;
    let domains: Vec<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM storage_bucket_domains \
         WHERE enabled = 1 AND verified_at IS NOT NULL ORDER BY host"
    )))
    .fetch_all(&mut **tx)
    .await?;
    let mut by_bucket: BTreeMap<Uuid, Vec<BucketDomain>> = BTreeMap::new();
    for row in domains {
        let domain = domain_row(row)?;
        by_bucket.entry(domain.bucket_id).or_default().push(domain);
    }
    buckets
        .into_iter()
        .map(|(id, tenant, name, public_url, policy)| {
            let id = uuid(&id)?;
            Ok(PublicBucketRouting {
                domains: by_bucket.remove(&id).unwrap_or_default(),
                id,
                tenant_id: uuid(&tenant)?,
                name,
                public_url: public_url.0,
                policy: crate::bucket_policy::BucketPolicy::parse(policy.as_deref()),
            })
        })
        .collect()
}

/// The CORS rules of buckets on the S3 endpoint (ADR-0127 addendum), by bucket name; suspended
/// organizations' tenants are left out.
pub(super) async fn s3_cors(tx: &mut Tx) -> StoreResult<Vec<opngw_core::config::BucketCorsConfig>> {
    let rows: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT b.name, p.policy FROM storage_bucket_policies p \
         JOIN storage_buckets b ON b.id = p.bucket_id \
         WHERE b.tenant_id NOT IN ({}) ORDER BY b.name",
        super::billing::SUSPENDED_TENANTS
    )))
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(bucket, policy)| {
            crate::bucket_policy::BucketPolicy::parse(Some(&policy))
                .s3_cors()
                .map(|cors| opngw_core::config::BucketCorsConfig { bucket, cors })
        })
        .collect())
}

fn generation(raw: i64) -> StoreResult<u32> {
    u32::try_from(raw).map_err(|_| StoreError::Corrupt(format!("signing generation {raw}")))
}

async fn bump_storage_version(tx: &mut Tx) -> StoreResult<()> {
    sqlx::query("UPDATE storage_version SET version = version + 1 WHERE id = 1")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

type BucketRow = (String, String, String, Vec<u8>, String);
type KeyRow = (
    String,
    String,
    String,
    Vec<u8>,
    crate::store::db::Flag,
    crate::store::db::Flag,
    String,
);

fn bucket_row((id, tenant, name, sealed_key, created): BucketRow) -> StoreResult<StorageBucket> {
    Ok(StorageBucket {
        id: uuid(&id)?,
        tenant_id: uuid(&tenant)?,
        name,
        sealed_key,
        created_at: ts(&created)?,
    })
}

fn key_row(
    (
        id,
        tenant,
        name,
        sealed_secret,
        crate::store::db::Flag(write),
        crate::store::db::Flag(all_buckets),
        created,
    ): KeyRow,
    buckets: &mut BTreeMap<String, Vec<String>>,
) -> StoreResult<StorageKey> {
    Ok(StorageKey {
        buckets: buckets.remove(&id).unwrap_or_default(),
        id,
        tenant_id: uuid(&tenant)?,
        name,
        sealed_secret,
        write,
        all_buckets,
        created_at: ts(&created)?,
    })
}

/// Bucket names per key id, ordered by name.
fn group(rows: Vec<(String, String)>) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, bucket) in rows {
        out.entry(key).or_default().push(bucket);
    }
    out
}

fn version(raw: i64) -> StoreResult<u64> {
    u64::try_from(raw).map_err(|_| StoreError::Corrupt(format!("storage version {raw}")))
}

#[async_trait]
impl StorageStore for SqliteStore {
    fn stream(&self) -> Option<super::stream::StreamDb> {
        Some(super::stream::StreamDb::new(self.pool.clone()))
    }

    fn pipelines(&self) -> Option<super::pipelines::PipelinesDb> {
        Some(super::pipelines::PipelinesDb::new(self.pool.clone()))
    }

    fn turnstile(&self) -> Option<super::turnstile::TurnstileDb> {
        Some(super::turnstile::TurnstileDb::new(self.pool.clone()))
    }

    async fn storage_buckets(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<StorageBucket>, i64)> {
        let rows: Vec<BucketRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, sealed_key, created_at FROM storage_buckets \
             WHERE tenant_id = ? AND instr(lower(name), lower(?)) > 0 \
             AND substr(name, 1, 6) != 'opngw-' ORDER BY name LIMIT ? OFFSET ?",
        )
        .bind(tenant.to_string())
        .bind(query)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM storage_buckets \
             WHERE tenant_id = ? AND instr(lower(name), lower(?)) > 0 \
             AND substr(name, 1, 6) != 'opngw-'",
        )
        .bind(tenant.to_string())
        .bind(query)
        .fetch_one(&self.pool)
        .await?;
        Ok((
            rows.into_iter()
                .map(bucket_row)
                .collect::<StoreResult<_>>()?,
            total,
        ))
    }

    async fn create_storage_bucket(
        &self,
        bucket: &StorageBucket,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO storage_buckets (id, tenant_id, name, sealed_key, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(bucket.id.to_string())
        .bind(bucket.tenant_id.to_string())
        .bind(&bucket.name)
        .bind(&bucket.sealed_key)
        .bind(clock::format(bucket.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_storage_bucket(
        &self,
        tenant: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM storage_buckets WHERE tenant_id = ? AND name = ?")
            .bind(tenant.to_string())
            .bind(name)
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

    async fn storage_keys(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<StorageKey>, i64)> {
        let mut tx = self.pool.begin_write().await?;
        let rows: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, sealed_secret, write, all_buckets, created_at \
             FROM storage_keys WHERE tenant_id = ?1 \
             AND (instr(lower(name), lower(?2)) > 0 OR instr(lower(id), lower(?2)) > 0) \
             ORDER BY name, id LIMIT ?3 OFFSET ?4",
        )
        .bind(tenant.to_string())
        .bind(query)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM storage_keys WHERE tenant_id = ?1 \
             AND (instr(lower(name), lower(?2)) > 0 OR instr(lower(id), lower(?2)) > 0)",
        )
        .bind(tenant.to_string())
        .bind(query)
        .fetch_one(&mut *tx)
        .await?;
        let mut buckets = group(
            sqlx::query_as(
                "SELECT kb.key_id, b.name FROM storage_key_buckets kb \
                 JOIN storage_buckets b ON b.id = kb.bucket_id \
                 WHERE b.tenant_id = ? ORDER BY b.name",
            )
            .bind(tenant.to_string())
            .fetch_all(&mut *tx)
            .await?,
        );
        tx.commit().await?;
        Ok((
            rows.into_iter()
                .map(|row| key_row(row, &mut buckets))
                .collect::<StoreResult<_>>()?,
            total,
        ))
    }

    async fn create_storage_key(&self, key: &StorageKey, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO storage_keys (id, tenant_id, name, sealed_secret, write, all_buckets, \
             created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key.id)
        .bind(key.tenant_id.to_string())
        .bind(&key.name)
        .bind(&key.sealed_secret)
        .bind(key.write)
        .bind(key.all_buckets)
        .bind(clock::format(key.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        for name in &key.buckets {
            let inserted = sqlx::query(
                "INSERT INTO storage_key_buckets (key_id, bucket_id) \
                 SELECT ?, id FROM storage_buckets WHERE tenant_id = ? AND name = ? \
                 ON CONFLICT DO NOTHING",
            )
            .bind(&key.id)
            .bind(key.tenant_id.to_string())
            .bind(name)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if inserted == 0 {
                return Err(StoreError::Invalid(format!("no bucket {name:?}")));
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_storage_key(
        &self,
        tenant: Uuid,
        id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM storage_keys WHERE tenant_id = ? AND id = ?")
            .bind(tenant.to_string())
            .bind(id)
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

    async fn app_bucket(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<AppBucket>> {
        let row: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT b.id, b.name, k.id FROM application_buckets ab \
             JOIN storage_buckets b ON b.id = ab.bucket_id \
             LEFT JOIN storage_keys k ON k.id = ab.key_id \
             WHERE ab.application_id = ? AND ab.environment = ? AND ab.resource = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, bucket, key_id)| {
            Ok(AppBucket {
                bucket_id: uuid(&id)?,
                bucket,
                key_id,
            })
        })
        .transpose()
    }

    async fn bind_app_bucket(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        new_bucket: Option<&StorageBucket>,
        bucket_id: Uuid,
        key: &StorageKey,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if let Some(bucket) = new_bucket {
            sqlx::query(
                "INSERT INTO storage_buckets (id, tenant_id, name, sealed_key, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(bucket.id.to_string())
            .bind(bucket.tenant_id.to_string())
            .bind(&bucket.name)
            .bind(&bucket.sealed_key)
            .bind(clock::format(bucket.created_at))
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT key_id FROM application_buckets \
             WHERE application_id = ? AND environment = ? AND resource = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(previous) = previous {
            sqlx::query("DELETE FROM storage_keys WHERE id = ? AND tenant_id = ?")
                .bind(previous)
                .bind(key.tenant_id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO storage_keys (id, tenant_id, name, sealed_secret, write, all_buckets, \
             created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
        )
        .bind(&key.id)
        .bind(key.tenant_id.to_string())
        .bind(&key.name)
        .bind(&key.sealed_secret)
        .bind(key.write)
        .bind(clock::format(key.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        sqlx::query("INSERT INTO storage_key_buckets (key_id, bucket_id) VALUES (?, ?)")
            .bind(&key.id)
            .bind(bucket_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        sqlx::query(
            "INSERT INTO application_buckets (application_id, environment, resource, bucket_id, \
             key_id) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, resource) \
             DO UPDATE SET bucket_id = excluded.bucket_id, key_id = excluded.key_id",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(bucket_id.to_string())
        .bind(&key.id)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn remove_environment_buckets(
        &self,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<String>> {
        let mut tx = self.pool.begin_write().await?;
        let linked: Vec<(String, String)> = sqlx::query_as(
            "SELECT bucket_id, key_id FROM application_buckets \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&mut *tx)
        .await?;
        let mut removed = Vec::new();
        for (bucket, key) in linked {
            sqlx::query("DELETE FROM storage_keys WHERE id = ? AND tenant_id = ?")
                .bind(&key)
                .bind(tenant.to_string())
                .execute(&mut *tx)
                .await?;
            let name: Option<String> = sqlx::query_scalar(
                "DELETE FROM storage_buckets WHERE id = ? AND tenant_id = ? RETURNING name",
            )
            .bind(&bucket)
            .bind(tenant.to_string())
            .fetch_optional(&mut *tx)
            .await?;
            removed.extend(name);
        }
        sqlx::query("DELETE FROM application_buckets WHERE application_id = ? AND environment = ?")
            .bind(application.to_string())
            .bind(environment)
            .execute(&mut *tx)
            .await?;
        if !removed.is_empty() {
            let audit =
                audit.after(serde_json::json!({ "environment": environment, "buckets": removed }));
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    async fn backup_seed(&self) -> StoreResult<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT sealed_seed FROM storage_backup WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn init_backup_seed(&self, sealed: &[u8]) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO storage_backup (id, sealed_seed) VALUES (1, ?) ON CONFLICT DO NOTHING",
        )
        .bind(sealed)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn storage_version(&self) -> StoreResult<u64> {
        let raw: i64 = sqlx::query_scalar("SELECT version FROM storage_version WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        version(raw)
    }

    async fn storage_state(&self) -> StoreResult<StorageState> {
        // One transaction: the version matches the rows read.
        let mut tx = self.pool.begin_write().await?;
        let raw: i64 = sqlx::query_scalar("SELECT version FROM storage_version WHERE id = 1")
            .fetch_one(&mut *tx)
            .await?;
        let buckets: Vec<BucketRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, sealed_key, created_at FROM storage_buckets ORDER BY name",
        )
        .fetch_all(&mut *tx)
        .await?;
        let keys: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, sealed_secret, write, all_buckets, created_at \
                 FROM storage_keys ORDER BY id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut names = group(
            sqlx::query_as(
                "SELECT kb.key_id, b.name FROM storage_key_buckets kb \
                 JOIN storage_buckets b ON b.id = kb.bucket_id ORDER BY b.name",
            )
            .fetch_all(&mut *tx)
            .await?,
        );
        let public = public_routing(&mut tx)
            .await?
            .into_iter()
            .map(|b| b.id)
            .collect();
        let placements = Self::read_storage_placements(&mut tx).await?;
        let peers = Self::read_storage_peers(&mut tx).await?;
        let policies: BTreeMap<String, (bool, i64)> =
            sqlx::query_as::<_, (String, crate::store::db::Flag, i64)>(
                "SELECT bucket_id, signed_urls, signing_generation FROM storage_bucket_policies",
            )
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|(bucket, signed, generation)| (bucket, (signed.0, generation)))
            .collect();
        tx.commit().await?;
        let mut signing = Vec::new();
        for (id, ..) in &buckets {
            let (signed, raw) = policies.get(id).copied().unwrap_or((true, 0));
            if signed {
                signing.push((uuid(id)?, generation(raw)?));
            }
        }
        Ok(StorageState {
            version: version(raw)?,
            buckets: buckets
                .into_iter()
                .map(bucket_row)
                .collect::<StoreResult<_>>()?,
            keys: keys
                .into_iter()
                .map(|row| key_row(row, &mut names))
                .collect::<StoreResult<_>>()?,
            public,
            placements,
            peers,
            signing,
        })
    }

    async fn storage_report(
        &self,
        node: Uuid,
        report: &super::StorageReport,
        platform: &[(String, Uuid)],
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        self.record_storage_report(node, report, platform, now)
            .await
    }

    async fn reconcile_storage_placements(
        &self,
        params: crate::storage_placement::PlacementParams,
        platform: &[Uuid],
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        self.reconcile_placements(params, platform, now).await
    }

    async fn bucket_replication(
        &self,
        tenant: Option<Uuid>,
        bucket: Option<&str>,
        platform: &[(String, Uuid)],
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::BucketReplication>, i64)> {
        self.read_bucket_replication(tenant, bucket, platform, offset, limit)
            .await
    }

    async fn bucket_public(&self, tenant: Uuid, name: &str) -> StoreResult<Option<BucketPublic>> {
        let row: Option<(String, crate::store::db::Flag)> = sqlx::query_as(
            "SELECT id, public_url FROM storage_buckets WHERE tenant_id = ? AND name = ?",
        )
        .bind(tenant.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, crate::store::db::Flag(public_url))| {
            Ok(BucketPublic {
                id: uuid(&id)?,
                tenant_id: tenant,
                name: name.to_owned(),
                public_url,
            })
        })
        .transpose()
    }

    async fn set_bucket_public_url(
        &self,
        bucket: Uuid,
        enabled: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE storage_buckets SET public_url = ? WHERE id = ? AND public_url IS DISTINCT FROM ?",
        )
        .bind(enabled)
        .bind(bucket.to_string())
        .bind(enabled)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed > 0 {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn bucket_domains(&self, bucket: Uuid) -> StoreResult<Vec<BucketDomain>> {
        let rows: Vec<DomainRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DOMAIN_COLUMNS} FROM storage_bucket_domains WHERE bucket_id = ? ORDER BY host"
        )))
        .bind(bucket.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(domain_row).collect()
    }

    async fn create_bucket_domain(
        &self,
        domain: &BucketDomain,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM storage_bucket_domains WHERE bucket_id = ?")
                .bind(domain.bucket_id.to_string())
                .fetch_one(&mut *tx)
                .await?;
        if count >= MAX_BUCKET_DOMAINS {
            return Err(StoreError::Rejected(
                "a bucket has at most 50 custom domains",
            ));
        }
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO storage_bucket_domains ({DOMAIN_COLUMNS}) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )))
        .bind(&domain.host)
        .bind(domain.bucket_id.to_string())
        .bind(&domain.token)
        .bind(domain.verified_at.map(clock::format))
        .bind(domain.enabled)
        .bind(&domain.min_tls)
        .bind(domain.cache_enabled)
        .bind(i64::from(domain.cache_default_ttl))
        .bind(i64::from(domain.cache_max_ttl))
        .bind(clock::format(domain.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_bucket_domain(
        &self,
        domain: &BucketDomain,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE storage_bucket_domains SET verified_at = ?, enabled = ?, min_tls = ?, \
             cache_enabled = ?, cache_default_ttl = ?, cache_max_ttl = ? \
             WHERE host = ? AND bucket_id = ?",
        )
        .bind(domain.verified_at.map(clock::format))
        .bind(domain.enabled)
        .bind(&domain.min_tls)
        .bind(domain.cache_enabled)
        .bind(i64::from(domain.cache_default_ttl))
        .bind(i64::from(domain.cache_max_ttl))
        .bind(&domain.host)
        .bind(domain.bucket_id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_bucket_domain(
        &self,
        bucket: Uuid,
        host: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed =
            sqlx::query("DELETE FROM storage_bucket_domains WHERE host = ? AND bucket_id = ?")
                .bind(host)
                .bind(bucket.to_string())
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

    async fn bucket_policy(&self, bucket: Uuid) -> StoreResult<Option<StoredBucketPolicy>> {
        let row: Option<(String, i64, String)> = sqlx::query_as(
            "SELECT policy, signing_generation, updated_at FROM storage_bucket_policies \
             WHERE bucket_id = ?",
        )
        .bind(bucket.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(policy, raw, updated)| {
            Ok(StoredBucketPolicy {
                policy,
                signing_generation: generation(raw)?,
                updated_at: ts(&updated)?,
            })
        })
        .transpose()
    }

    async fn set_bucket_policy(
        &self,
        bucket: Uuid,
        policy: &str,
        signed_urls: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let before: Option<crate::store::db::Flag> = sqlx::query_scalar(
            "SELECT signed_urls FROM storage_bucket_policies WHERE bucket_id = ?",
        )
        .bind(bucket.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO storage_bucket_policies (bucket_id, policy, signed_urls, updated_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT (bucket_id) DO UPDATE SET \
             policy = excluded.policy, signed_urls = excluded.signed_urls, \
             updated_at = excluded.updated_at",
        )
        .bind(bucket.to_string())
        .bind(policy)
        .bind(i64::from(signed_urls))
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        // A bucket without a row signs (the default), so only a real change moves the key.
        if before.is_none_or(|f| f.0) != signed_urls {
            bump_storage_version(&mut tx).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn rotate_bucket_signing(&self, bucket: Uuid, audit: AuditEntry) -> StoreResult<u32> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO storage_bucket_policies (bucket_id, policy, signing_generation, \
             updated_at) VALUES (?, '{}', 1, ?) ON CONFLICT (bucket_id) DO UPDATE SET \
             signing_generation = storage_bucket_policies.signing_generation + 1, \
             updated_at = excluded.updated_at",
        )
        .bind(bucket.to_string())
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        let raw: i64 = sqlx::query_scalar(
            "SELECT signing_generation FROM storage_bucket_policies WHERE bucket_id = ?",
        )
        .bind(bucket.to_string())
        .fetch_one(&mut *tx)
        .await?;
        bump_storage_version(&mut tx).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        generation(raw)
    }

    async fn public_buckets(&self) -> StoreResult<Vec<PublicBucketRouting>> {
        let mut tx = self.pool.begin().await?;
        let buckets = public_routing(&mut tx).await?;
        tx.commit().await?;
        Ok(buckets)
    }

    async fn public_bucket(&self, id: Uuid) -> StoreResult<Option<PublicBucketRouting>> {
        Ok(self
            .public_buckets()
            .await?
            .into_iter()
            .find(|b| b.id == id))
    }
}
