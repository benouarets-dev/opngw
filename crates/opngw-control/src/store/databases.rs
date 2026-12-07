//! SQLite databases and their tokens (M19, ADR-0065). Tokens are stored as SHA-256 only; database
//! nodes receive the same hashes.

use crate::store::db::DbConn;
use std::collections::BTreeMap;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A database of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedDatabase {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Unique per tenant.
    pub name: String,
    /// Largest database file.
    pub max_bytes: u64,
    pub created_at: OffsetDateTime,
    /// The last requested point-in-time restore: request id and time.
    pub restore: Option<(Uuid, OffsetDateTime)>,
    /// `sqlite`, `kv` (a KV namespace) or `queues` (an environment's queues, ADR-0090).
    pub kind: String,
    /// `disabled` or `auto`: read replicas on the other database nodes (ADR-0125).
    pub read_replication: String,
    /// Region of the primary (ADR-0125 addendum); `None`: the oldest database node of all.
    pub primary_region: Option<String>,
    /// Regions whose database nodes run replicas; empty: every region.
    pub replica_regions: Vec<String>,
}

/// An approved database node as placement sees it (ADR-0125).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseNode {
    pub id: Uuid,
    pub software_version: Option<String>,
    /// Where the other database nodes reach it.
    pub url: Option<String>,
    /// Its region (from its setup key), if any.
    pub region: Option<String>,
}

/// A token that may query a database (without the token itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseToken {
    pub id: Uuid,
    pub database_id: Uuid,
    pub name: String,
    pub created_at: OffsetDateTime,
}

/// The database of an application resource in one environment (it exists), and whether its
/// token still exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDatabase {
    pub database_id: Uuid,
    pub token_exists: bool,
}

/// Everything database nodes serve, at one version: each database with its token hashes.
#[derive(Debug, Clone)]
pub struct DatabaseState {
    pub version: u64,
    pub databases: Vec<(HostedDatabase, Vec<Vec<u8>>)>,
    /// Databases that start as a copy of another (ADR-0120): branch id → base id.
    pub branches: BTreeMap<Uuid, Uuid>,
    /// The approved database nodes, oldest first (ADR-0125).
    pub nodes: Vec<DatabaseNode>,
}

/// Includes the exports and imports of PostgreSQL instances ([`super::PostgresJobStore`]) and
/// standalone PostgreSQL ([`super::PostgresInstanceStore`]).
#[async_trait]
pub trait DatabaseStore:
    super::PostgresJobStore
    + super::PostgresInstanceStore
    + super::PostgresUpgradeStore
    + super::QueryLogStore
    + super::BindingStore
    + super::BranchStore
    + Send
    + Sync
    + std::fmt::Debug
{
    /// A tenant's databases by name whose name contains `query` (any case), and how many match.
    async fn databases(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<HostedDatabase>, i64)>;
    async fn database(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<HostedDatabase>>;
    /// Creates a database; `Conflict` if the tenant has one of this name.
    async fn create_database(
        &self,
        database: &HostedDatabase,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a tenant's database with its tokens; database nodes delete its file.
    async fn delete_database(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Requests a point-in-time restore of a tenant's database.
    async fn request_database_restore(
        &self,
        tenant: Uuid,
        id: Uuid,
        restore: (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The tokens of a database, by name.
    async fn database_tokens(&self, database: Uuid) -> StoreResult<Vec<DatabaseToken>>;
    async fn create_database_token(
        &self,
        token: &DatabaseToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_database_token(
        &self,
        database: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The database of an application resource, if it still exists.
    async fn app_database(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<AppDatabase>>;
    /// Links a resource to a database (created when `new_database` is given, else
    /// `token.database_id`) and a new token; the token it replaces is removed.
    async fn bind_app_database(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        new_database: Option<&HostedDatabase>,
        token: &DatabaseToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Requests a point-in-time restore of an application's PostgreSQL resource.
    async fn request_postgres_restore(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        restore: (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The last requested restores of an application's PostgreSQL resources:
    /// `(environment, resource, id, time)`.
    async fn postgres_restores(
        &self,
        application: Uuid,
    ) -> StoreResult<Vec<(String, String, Uuid, OffsetDateTime)>>;
    /// The version only (cheap check for changes).
    async fn database_version(&self) -> StoreResult<u64>;
    /// Every database with its token hashes, read consistently with their version.
    async fn database_state(&self) -> StoreResult<DatabaseState>;
    /// Sets a database's replication mode (`disabled`, `auto`) and replica regions (empty:
    /// every region).
    async fn set_read_replication(
        &self,
        tenant: Uuid,
        id: Uuid,
        (mode, replica_regions): (&str, &[String]),
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The approved database nodes, oldest first (ADR-0125), with their URLs and regions.
    async fn database_nodes(&self) -> StoreResult<Vec<DatabaseNode>>;
    /// Records where a database node is reached (`None`: nowhere); whether it changed.
    async fn set_database_node_url(&self, node: Uuid, url: Option<&str>) -> StoreResult<bool>;
    /// The tenant's analytics database (ADR-0140 §1), if it has one.
    async fn analytics_database(&self, tenant: Uuid) -> StoreResult<Option<Uuid>>;
    /// The tenant's analytics database: the existing one, or `new` created and recorded.
    async fn ensure_analytics_database(&self, new: &HostedDatabase) -> StoreResult<Uuid>;
    /// Registers Analytics Engine datasets of a tenant.
    async fn register_analytics_datasets(&self, tenant: Uuid, names: &[String]) -> StoreResult<()>;
    /// The tenant's dataset names, sorted.
    async fn analytics_dataset_names(&self, tenant: Uuid) -> StoreResult<Vec<String>>;
    /// A page of the tenant's datasets whose name contains `query` (only those `application`
    /// writes, if given), with their writers, and how many match.
    async fn analytics_datasets(
        &self,
        tenant: Uuid,
        filter: (&str, Option<Uuid>),
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::AnalyticsDataset>, i64)>;
    /// Every tenant's analytics database `(tenant, database)`, least recently pruned first.
    async fn analytics_databases(&self) -> StoreResult<Vec<(Uuid, Uuid)>>;
    /// Records that retention ran for the tenant's analytics database.
    async fn set_analytics_pruned(&self, tenant: Uuid, at: OffsetDateTime) -> StoreResult<()>;
}

type DatabaseRow = (
    String,
    String,
    String,
    i64,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    Option<String>,
    String,
);

const DATABASE_COLUMNS: &str = "id, tenant_id, name, max_bytes, created_at, restore_id, \
     restore_at, kind, read_replication, primary_region, replica_regions";

/// Regions as stored (comma-separated) and back.
fn regions(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(str::to_owned)
        .collect()
}

fn database_row(
    (
        id,
        tenant,
        name,
        max_bytes,
        created,
        restore_id,
        restore_at,
        kind,
        read_replication,
        primary_region,
        replica_regions,
    ): DatabaseRow,
) -> StoreResult<HostedDatabase> {
    let restore = match (restore_id, restore_at) {
        (Some(id), Some(at)) => Some((uuid(&id)?, ts(&at)?)),
        _ => None,
    };
    Ok(HostedDatabase {
        id: uuid(&id)?,
        tenant_id: uuid(&tenant)?,
        name,
        max_bytes: u64::try_from(max_bytes)
            .map_err(|_| StoreError::Corrupt(format!("max_bytes {max_bytes}")))?,
        created_at: ts(&created)?,
        restore,
        kind,
        read_replication,
        primary_region,
        replica_regions: regions(&replica_regions),
    })
}

/// The approved database nodes, oldest first.
pub(super) async fn database_nodes(conn: &mut DbConn) -> StoreResult<Vec<DatabaseNode>> {
    type NodeRow = (String, Option<String>, Option<String>, Option<String>);
    let nodes: Vec<NodeRow> = sqlx::query_as(
        "SELECT n.id, n.software_version, u.url, n.region FROM nodes n \
         LEFT JOIN database_node_urls u ON u.node_id = n.id \
         WHERE n.role = 'database' AND n.approved = 1 ORDER BY n.created_at, n.id",
    )
    .fetch_all(&mut *conn)
    .await?;
    nodes
        .into_iter()
        .map(|(id, software_version, url, region)| {
            Ok(DatabaseNode {
                id: uuid(&id)?,
                software_version,
                url,
                region,
            })
        })
        .collect()
}

/// The replication settings of the SQLite databases bound to environments (ADR-0125
/// addendum): id → (mode, primary region, replica regions), for the gateways' regional binding
/// targets.
pub(super) async fn replication_settings(
    conn: &mut DbConn,
) -> StoreResult<BTreeMap<Uuid, (String, Option<String>, Vec<String>)>> {
    let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT d.id, d.read_replication, d.primary_region, d.replica_regions FROM databases d \
         WHERE d.kind = 'sqlite' AND EXISTS (SELECT 1 FROM environment_bindings b \
         WHERE b.kind = 'sqlite' AND b.target = d.id)",
    )
    .fetch_all(&mut *conn)
    .await?;
    rows.into_iter()
        .map(|(id, mode, primary, replicas)| Ok((uuid(&id)?, (mode, primary, regions(&replicas)))))
        .collect()
}

fn version(raw: i64) -> StoreResult<u64> {
    u64::try_from(raw).map_err(|_| StoreError::Corrupt(format!("database version {raw}")))
}

#[async_trait]
impl DatabaseStore for SqliteStore {
    async fn databases(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<HostedDatabase>, i64)> {
        let rows: Vec<DatabaseRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DATABASE_COLUMNS} FROM databases \
             WHERE tenant_id = ? AND instr(lower(name), lower(?)) > 0 \
             AND substr(name, 1, 1) <> '_' ORDER BY name LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(query)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM databases WHERE tenant_id = ? \
             AND instr(lower(name), lower(?)) > 0 AND substr(name, 1, 1) <> '_'",
        )
        .bind(tenant.to_string())
        .bind(query)
        .fetch_one(&self.pool)
        .await?;
        Ok((
            rows.into_iter()
                .map(database_row)
                .collect::<StoreResult<_>>()?,
            total,
        ))
    }

    async fn database(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<HostedDatabase>> {
        let row: Option<DatabaseRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DATABASE_COLUMNS} FROM databases WHERE tenant_id = ? AND id = ? \
             AND substr(name, 1, 1) <> '_'"
        )))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(database_row).transpose()
    }

    async fn create_database(
        &self,
        database: &HostedDatabase,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO databases (id, tenant_id, name, max_bytes, created_at, kind, \
             read_replication, primary_region, replica_regions) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(database.id.to_string())
        .bind(database.tenant_id.to_string())
        .bind(&database.name)
        .bind(i64::try_from(database.max_bytes).unwrap_or(i64::MAX))
        .bind(clock::format(database.created_at))
        .bind(&database.kind)
        .bind(&database.read_replication)
        .bind(database.primary_region.as_deref())
        .bind(database.replica_regions.join(","))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_database(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM databases WHERE tenant_id = ? AND id = ?")
            .bind(tenant.to_string())
            .bind(id.to_string())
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

    async fn request_database_restore(
        &self,
        tenant: Uuid,
        id: Uuid,
        (restore_id, at): (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let updated = sqlx::query(
            "UPDATE databases SET restore_id = ?, restore_at = ? WHERE tenant_id = ? AND id = ?",
        )
        .bind(restore_id.to_string())
        .bind(clock::format(at))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn database_tokens(&self, database: Uuid) -> StoreResult<Vec<DatabaseToken>> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, name, created_at FROM database_tokens WHERE database_id = ? \
             ORDER BY name, id",
        )
        .bind(database.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, name, created)| {
                Ok(DatabaseToken {
                    id: uuid(&id)?,
                    database_id: database,
                    name,
                    created_at: ts(&created)?,
                })
            })
            .collect()
    }

    async fn create_database_token(
        &self,
        token: &DatabaseToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO database_tokens (id, database_id, name, token_hash, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.database_id.to_string())
        .bind(&token.name)
        .bind(hash)
        .bind(clock::format(token.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_database_token(
        &self,
        database: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM database_tokens WHERE database_id = ? AND id = ?")
            .bind(database.to_string())
            .bind(id.to_string())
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

    async fn app_database(
        &self,
        application: Uuid,
        environment: &str,
        resource: &str,
    ) -> StoreResult<Option<AppDatabase>> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT d.id, t.id FROM application_databases ad \
             JOIN databases d ON d.id = ad.database_id \
             LEFT JOIN database_tokens t ON t.id = ad.token_id \
             WHERE ad.application_id = ? AND ad.environment = ? AND ad.resource = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, token)| {
            Ok(AppDatabase {
                database_id: uuid(&id)?,
                token_exists: token.is_some(),
            })
        })
        .transpose()
    }

    async fn bind_app_database(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        new_database: Option<&HostedDatabase>,
        token: &DatabaseToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if let Some(database) = new_database {
            sqlx::query(
                "INSERT INTO databases (id, tenant_id, name, max_bytes, created_at, kind) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(database.id.to_string())
            .bind(database.tenant_id.to_string())
            .bind(&database.name)
            .bind(i64::try_from(database.max_bytes).unwrap_or(i64::MAX))
            .bind(clock::format(database.created_at))
            .bind(&database.kind)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT token_id FROM application_databases \
             WHERE application_id = ? AND environment = ? AND resource = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(previous) = previous {
            sqlx::query("DELETE FROM database_tokens WHERE id = ?")
                .bind(previous)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO database_tokens (id, database_id, name, token_hash, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.database_id.to_string())
        .bind(&token.name)
        .bind(hash)
        .bind(clock::format(token.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        sqlx::query(
            "INSERT INTO application_databases (application_id, environment, resource, \
             database_id, token_id) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, resource) \
             DO UPDATE SET database_id = excluded.database_id, token_id = excluded.token_id",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(token.database_id.to_string())
        .bind(token.id.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn request_postgres_restore(
        &self,
        (application, environment, resource): (Uuid, &str, &str),
        (id, at): (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO application_postgres_restores (application_id, environment, resource, \
             restore_id, restore_at) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, resource) \
             DO UPDATE SET restore_id = excluded.restore_id, restore_at = excluded.restore_at",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(id.to_string())
        .bind(clock::format(at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn postgres_restores(
        &self,
        application: Uuid,
    ) -> StoreResult<Vec<(String, String, Uuid, OffsetDateTime)>> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT environment, resource, restore_id, restore_at \
             FROM application_postgres_restores WHERE application_id = ?",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(environment, resource, id, at)| {
                Ok((environment, resource, uuid(&id)?, ts(&at)?))
            })
            .collect()
    }

    async fn database_version(&self) -> StoreResult<u64> {
        let raw: i64 = sqlx::query_scalar("SELECT version FROM database_version WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        version(raw)
    }

    async fn database_state(&self) -> StoreResult<DatabaseState> {
        // One transaction: the version matches the rows read.
        let mut tx = self.pool.begin_write().await?;
        let raw: i64 = sqlx::query_scalar("SELECT version FROM database_version WHERE id = 1")
            .fetch_one(&mut *tx)
            .await?;
        let rows: Vec<DatabaseRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DATABASE_COLUMNS} FROM databases ORDER BY id"
        )))
        .fetch_all(&mut *tx)
        .await?;
        let hashes: Vec<(String, Vec<u8>)> =
            sqlx::query_as("SELECT database_id, token_hash FROM database_tokens")
                .fetch_all(&mut *tx)
                .await?;
        // The link and the database are made in one transaction after the branch row, so a
        // node never sees a branch without its base.
        let copies: Vec<(String, String)> = sqlx::query_as(
            "SELECT ad.database_id, b.source_id FROM database_branches b \
             JOIN application_databases ad ON ad.application_id = b.application_id \
             AND ad.environment = b.environment AND ad.resource = b.resource \
             WHERE b.kind = 'sqlite' AND b.mode = 'copy' AND b.source_id IS NOT NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        let nodes = database_nodes(&mut tx).await?;
        tx.commit().await?;
        let branches = copies
            .iter()
            .map(|(branch, base)| Ok((uuid(branch)?, uuid(base)?)))
            .collect::<StoreResult<_>>()?;
        let mut by_database: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        for (database, hash) in hashes {
            by_database.entry(database).or_default().push(hash);
        }
        let databases = rows
            .into_iter()
            .map(|row| {
                let hashes = by_database.remove(&row.0).unwrap_or_default();
                Ok((database_row(row)?, hashes))
            })
            .collect::<StoreResult<_>>()?;
        Ok(DatabaseState {
            version: version(raw)?,
            databases,
            branches,
            nodes,
        })
    }

    async fn set_read_replication(
        &self,
        tenant: Uuid,
        id: Uuid,
        (mode, replica_regions): (&str, &[String]),
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE databases SET read_replication = ?, replica_regions = ? \
             WHERE tenant_id = ? AND id = ?",
        )
        .bind(mode)
        .bind(replica_regions.join(","))
        .bind(tenant.to_string())
        .bind(id.to_string())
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

    async fn database_nodes(&self) -> StoreResult<Vec<DatabaseNode>> {
        let mut tx = self.pool.begin().await?;
        let nodes = database_nodes(&mut tx).await?;
        tx.commit().await?;
        Ok(nodes)
    }

    async fn set_database_node_url(&self, node: Uuid, url: Option<&str>) -> StoreResult<bool> {
        let changed = match url {
            Some(url) => sqlx::query(
                "INSERT INTO database_node_urls (node_id, url, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (node_id) DO UPDATE SET url = excluded.url, \
                 updated_at = excluded.updated_at \
                 WHERE database_node_urls.url IS DISTINCT FROM excluded.url",
            )
            .bind(node.to_string())
            .bind(url)
            .bind(clock::format(clock::now()))
            .execute(&self.pool)
            .await?
            .rows_affected(),
            None => sqlx::query("DELETE FROM database_node_urls WHERE node_id = ?")
                .bind(node.to_string())
                .execute(&self.pool)
                .await?
                .rows_affected(),
        };
        Ok(changed > 0)
    }

    async fn analytics_database(&self, tenant: Uuid) -> StoreResult<Option<Uuid>> {
        super::analytics_engine::database(&self.pool, tenant).await
    }

    async fn ensure_analytics_database(&self, new: &HostedDatabase) -> StoreResult<Uuid> {
        super::analytics_engine::ensure_database(&self.pool, new).await
    }

    async fn register_analytics_datasets(&self, tenant: Uuid, names: &[String]) -> StoreResult<()> {
        super::analytics_engine::register_datasets(&self.pool, tenant, names).await
    }

    async fn analytics_dataset_names(&self, tenant: Uuid) -> StoreResult<Vec<String>> {
        super::analytics_engine::dataset_names(&self.pool, tenant).await
    }

    async fn analytics_datasets(
        &self,
        tenant: Uuid,
        filter: (&str, Option<Uuid>),
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::AnalyticsDataset>, i64)> {
        super::analytics_engine::datasets(&self.pool, tenant, filter, offset, limit).await
    }

    async fn analytics_databases(&self) -> StoreResult<Vec<(Uuid, Uuid)>> {
        super::analytics_engine::databases(&self.pool).await
    }

    async fn set_analytics_pruned(&self, tenant: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        super::analytics_engine::set_pruned(&self.pool, tenant, at).await
    }
}
