//! Streams, sinks and pipelines of the tenants (ADR-0159 §1, migration 0190).

use serde_json::Value;
use uuid::Uuid;

use super::db::Db;
use super::sqlite::append_audit;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;

/// Access to the pipeline tables (from [`super::StorageStore::pipelines`]).
#[derive(Debug, Clone)]
pub struct PipelinesDb {
    pool: Db,
}

/// Which of the two definition tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Stream,
    Sink,
}

impl Kind {
    const fn table(self) -> &'static str {
        match self {
            Self::Stream => "pipeline_streams",
            Self::Sink => "pipeline_sinks",
        }
    }

    const fn column(self) -> &'static str {
        match self {
            Self::Stream => "stream_id",
            Self::Sink => "sink_id",
        }
    }
}

/// A stream or a sink.
#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    pub id: String,
    pub tenant: Uuid,
    pub name: String,
    pub definition: Value,
    pub version: i64,
    /// RFC 3339.
    pub created_at: String,
    pub modified_at: String,
}

/// A pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    pub id: String,
    pub tenant: Uuid,
    pub name: String,
    pub sql: String,
    pub stream_id: String,
    pub sink_id: String,
    /// Rolls that failed in a row.
    pub failures: i64,
    pub failure_reason: Option<String>,
    pub created_at: String,
    pub modified_at: String,
}

type ObjectRow = (String, String, String, String, i64, String, String);
type PipelineRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
    String,
    String,
);

fn object(row: ObjectRow) -> StoreResult<Object> {
    let (id, tenant, name, definition, version, created_at, modified_at) = row;
    Ok(Object {
        id,
        tenant: Uuid::parse_str(&tenant).map_err(|e| StoreError::Corrupt(e.to_string()))?,
        name,
        definition: serde_json::from_str(&definition)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?,
        version,
        created_at,
        modified_at,
    })
}

fn pipeline(row: PipelineRow) -> StoreResult<Pipeline> {
    let (
        id,
        tenant,
        name,
        sql,
        stream_id,
        sink_id,
        failures,
        failure_reason,
        created_at,
        modified_at,
    ) = row;
    Ok(Pipeline {
        id,
        tenant: Uuid::parse_str(&tenant).map_err(|e| StoreError::Corrupt(e.to_string()))?,
        name,
        sql,
        stream_id,
        sink_id,
        failures,
        failure_reason,
        created_at,
        modified_at,
    })
}

const OBJECT_COLUMNS: &str = "id, tenant_id, name, definition, version, created_at, modified_at";
const PIPELINE_COLUMNS: &str = "id, tenant_id, name, sql_text, stream_id, sink_id, failures, \
                                failure_reason, created_at, modified_at";

#[allow(clippy::missing_errors_doc)] // every method fails only when the database does
impl PipelinesDb {
    pub(super) const fn new(pool: Db) -> Self {
        Self { pool }
    }

    /// Stores a new stream or sink; `Conflict` when the tenant has one of that name.
    pub async fn create(&self, kind: Kind, object: &Object, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let taken: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {} WHERE tenant_id = ? AND name = ?",
            kind.table()
        )))
        .bind(object.tenant.to_string())
        .bind(&object.name)
        .fetch_one(&mut *tx)
        .await?;
        if taken > 0 {
            return Err(StoreError::Conflict);
        }
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {} ({OBJECT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?)",
            kind.table()
        )))
        .bind(&object.id)
        .bind(object.tenant.to_string())
        .bind(&object.name)
        .bind(object.definition.to_string())
        .bind(object.version)
        .bind(&object.created_at)
        .bind(&object.modified_at)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replaces a stream's or sink's definition and counts its version up.
    pub async fn update(
        &self,
        kind: Kind,
        tenant: Uuid,
        id: &str,
        definition: &Value,
        modified_at: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {} SET definition = ?, version = version + 1, modified_at = ? \
             WHERE tenant_id = ? AND id = ?",
            kind.table()
        )))
        .bind(definition.to_string())
        .bind(modified_at)
        .bind(tenant.to_string())
        .bind(id)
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

    /// A page of the tenant's streams or sinks by name, with the total; `name` filters exactly,
    /// `pipeline` to the one a pipeline uses.
    pub async fn list(
        &self,
        kind: Kind,
        tenant: Uuid,
        name: Option<&str>,
        pipeline: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Object>, i64)> {
        let filter = format!(
            "FROM {table} WHERE tenant_id = ? AND (? IS NULL OR name = ?) AND (? IS NULL OR id IN \
             (SELECT {column} FROM pipeline_pipelines WHERE id = ?))",
            table = kind.table(),
            column = kind.column(),
        );
        let total: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) {filter}")))
                .bind(tenant.to_string())
                .bind(name)
                .bind(name)
                .bind(pipeline)
                .bind(pipeline)
                .fetch_one(&self.pool)
                .await?;
        let rows: Vec<ObjectRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {OBJECT_COLUMNS} {filter} ORDER BY created_at, id LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(name)
        .bind(name)
        .bind(pipeline)
        .bind(pipeline)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        Ok((
            rows.into_iter().map(object).collect::<StoreResult<_>>()?,
            total,
        ))
    }

    /// A stream or sink by id or, failing that, by name; `tenant` `None`: any tenant (ingest).
    pub async fn get(
        &self,
        kind: Kind,
        tenant: Option<Uuid>,
        id: &str,
    ) -> StoreResult<Option<Object>> {
        let tenant = tenant.map(|t| t.to_string());
        let row: Option<ObjectRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {OBJECT_COLUMNS} FROM {} WHERE (? IS NULL OR tenant_id = ?) AND \
             (id = ? OR (? IS NOT NULL AND name = ?)) ORDER BY (id = ?) DESC LIMIT 1",
            kind.table()
        )))
        .bind(tenant.as_deref())
        .bind(tenant.as_deref())
        .bind(id)
        .bind(tenant.as_deref())
        .bind(id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(object).transpose()
    }

    /// Removes a stream or sink; `Conflict` while a pipeline uses it.
    pub async fn delete(
        &self,
        kind: Kind,
        tenant: Uuid,
        id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let used: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM pipeline_pipelines WHERE {} = ?",
            kind.column()
        )))
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if used > 0 {
            return Err(StoreError::Conflict);
        }
        let removed = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {} WHERE tenant_id = ? AND id = ?",
            kind.table()
        )))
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

    /// Stores a new pipeline; `Conflict` when the tenant has one of that name.
    pub async fn create_pipeline(&self, p: &Pipeline, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let taken: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_pipelines WHERE tenant_id = ? AND name = ?",
        )
        .bind(p.tenant.to_string())
        .bind(&p.name)
        .fetch_one(&mut *tx)
        .await?;
        if taken > 0 {
            return Err(StoreError::Conflict);
        }
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO pipeline_pipelines ({PIPELINE_COLUMNS}) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )))
        .bind(&p.id)
        .bind(p.tenant.to_string())
        .bind(&p.name)
        .bind(&p.sql)
        .bind(&p.stream_id)
        .bind(&p.sink_id)
        .bind(p.failures)
        .bind(p.failure_reason.as_deref())
        .bind(&p.created_at)
        .bind(&p.modified_at)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A page of the tenant's pipelines with the total; `name` filters exactly.
    pub async fn pipelines(
        &self,
        tenant: Uuid,
        name: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Pipeline>, i64)> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_pipelines WHERE tenant_id = ? AND (? IS NULL OR name = ?)",
        )
        .bind(tenant.to_string())
        .bind(name)
        .bind(name)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<PipelineRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PIPELINE_COLUMNS} FROM pipeline_pipelines WHERE tenant_id = ? AND \
             (? IS NULL OR name = ?) ORDER BY created_at, id LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(name)
        .bind(name)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        Ok((
            rows.into_iter().map(pipeline).collect::<StoreResult<_>>()?,
            total,
        ))
    }

    /// A pipeline by id or name.
    pub async fn pipeline(&self, tenant: Uuid, id: &str) -> StoreResult<Option<Pipeline>> {
        let row: Option<PipelineRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PIPELINE_COLUMNS} FROM pipeline_pipelines WHERE tenant_id = ? AND \
             (id = ? OR name = ?) ORDER BY (id = ?) DESC LIMIT 1"
        )))
        .bind(tenant.to_string())
        .bind(id)
        .bind(id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(pipeline).transpose()
    }

    /// The pipelines that read a stream.
    pub async fn pipelines_of_stream(&self, stream: &str) -> StoreResult<Vec<Pipeline>> {
        let rows: Vec<PipelineRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PIPELINE_COLUMNS} FROM pipeline_pipelines WHERE stream_id = ? ORDER BY id"
        )))
        .bind(stream)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(pipeline).collect()
    }

    /// Every pipeline of the installation (the roller's work list).
    pub async fn all_pipelines(&self) -> StoreResult<Vec<Pipeline>> {
        let rows: Vec<PipelineRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PIPELINE_COLUMNS} FROM pipeline_pipelines ORDER BY id"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(pipeline).collect()
    }

    /// Removes a pipeline.
    pub async fn delete_pipeline(
        &self,
        tenant: Uuid,
        id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM pipeline_pipelines WHERE tenant_id = ? AND id = ?")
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

    /// Records the outcome of a roll: `None` resets the failure count.
    pub async fn record_roll(&self, id: &str, error: Option<&str>) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        match error {
            None => {
                sqlx::query(
                    "UPDATE pipeline_pipelines SET failures = 0, failure_reason = NULL \
                     WHERE id = ? AND failures > 0",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
            Some(error) => {
                sqlx::query(
                    "UPDATE pipeline_pipelines SET failures = failures + 1, failure_reason = ? \
                     WHERE id = ?",
                )
                .bind(error)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }
}

/// A bucket's Iceberg catalog (ADR-0159 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// The warehouse id (a UUID), also the first path segment below `__r2_data_catalog/`.
    pub id: String,
    pub tenant: Uuid,
    pub bucket: String,
    /// The storage access key vended to Iceberg clients and its sealed secret.
    pub key_id: String,
    pub sealed_secret: Vec<u8>,
    pub created_at: String,
}

/// A table of a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogTable {
    pub namespace: String,
    pub name: String,
    pub uuid: String,
    pub metadata_location: String,
}

type CatalogRow = (String, String, String, String, Vec<u8>, String);

fn catalog(row: CatalogRow) -> StoreResult<Catalog> {
    let (id, tenant, bucket, key_id, sealed_secret, created_at) = row;
    Ok(Catalog {
        id,
        tenant: Uuid::parse_str(&tenant).map_err(|e| StoreError::Corrupt(e.to_string()))?,
        bucket,
        key_id,
        sealed_secret,
        created_at,
    })
}

#[allow(clippy::missing_errors_doc)] // every method fails only when the database does
impl PipelinesDb {
    /// Stores a bucket's catalog; `Conflict` when it has one.
    pub async fn create_catalog(&self, c: &Catalog, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let taken: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_catalogs WHERE tenant_id = ? AND bucket = ?",
        )
        .bind(c.tenant.to_string())
        .bind(&c.bucket)
        .fetch_one(&mut *tx)
        .await?;
        if taken > 0 {
            return Err(StoreError::Conflict);
        }
        sqlx::query(
            "INSERT INTO pipeline_catalogs (id, tenant_id, bucket, key_id, sealed_secret, \
             created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&c.id)
        .bind(c.tenant.to_string())
        .bind(&c.bucket)
        .bind(&c.key_id)
        .bind(&c.sealed_secret)
        .bind(&c.created_at)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A bucket's catalog.
    pub async fn catalog(&self, tenant: Uuid, bucket: &str) -> StoreResult<Option<Catalog>> {
        let row: Option<CatalogRow> = sqlx::query_as(
            "SELECT id, tenant_id, bucket, key_id, sealed_secret, created_at FROM \
             pipeline_catalogs WHERE tenant_id = ? AND bucket = ?",
        )
        .bind(tenant.to_string())
        .bind(bucket)
        .fetch_optional(&self.pool)
        .await?;
        row.map(catalog).transpose()
    }

    /// The tenant's catalogs.
    pub async fn catalogs(&self, tenant: Uuid) -> StoreResult<Vec<Catalog>> {
        let rows: Vec<CatalogRow> = sqlx::query_as(
            "SELECT id, tenant_id, bucket, key_id, sealed_secret, created_at FROM \
             pipeline_catalogs WHERE tenant_id = ? ORDER BY bucket",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(catalog).collect()
    }

    /// Forgets a catalog with its namespaces and tables (the files stay).
    pub async fn delete_catalog(&self, id: &str, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM pipeline_catalog_tables WHERE catalog_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM pipeline_catalog_namespaces WHERE catalog_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let removed = sqlx::query("DELETE FROM pipeline_catalogs WHERE id = ?")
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

    /// Namespaces of a catalog (levels joined with U+001F), optionally below a parent.
    pub async fn namespaces(&self, catalog: &str) -> StoreResult<Vec<(String, Value)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT name, properties FROM pipeline_catalog_namespaces WHERE catalog_id = ? \
             ORDER BY name",
        )
        .bind(catalog)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(n, p)| {
                Ok((
                    n,
                    serde_json::from_str(&p).map_err(|e| StoreError::Corrupt(e.to_string()))?,
                ))
            })
            .collect()
    }

    /// Creates a namespace; `Conflict` when it exists.
    pub async fn create_namespace(
        &self,
        catalog: &str,
        name: &str,
        properties: &Value,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let taken: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_catalog_namespaces WHERE catalog_id = ? AND name = ?",
        )
        .bind(catalog)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
        if taken > 0 {
            return Err(StoreError::Conflict);
        }
        sqlx::query(
            "INSERT INTO pipeline_catalog_namespaces (catalog_id, name, properties) VALUES (?, ?, ?)",
        )
        .bind(catalog)
        .bind(name)
        .bind(properties.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replaces a namespace's properties.
    pub async fn set_namespace_properties(
        &self,
        catalog: &str,
        name: &str,
        properties: &Value,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE pipeline_catalog_namespaces SET properties = ? WHERE catalog_id = ? AND name = ?",
        )
        .bind(properties.to_string())
        .bind(catalog)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Removes an empty namespace; `Conflict` while it has tables.
    pub async fn delete_namespace(&self, catalog: &str, name: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_catalog_tables WHERE catalog_id = ? AND namespace = ?",
        )
        .bind(catalog)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
        if tables > 0 {
            return Err(StoreError::Conflict);
        }
        let removed = sqlx::query(
            "DELETE FROM pipeline_catalog_namespaces WHERE catalog_id = ? AND name = ?",
        )
        .bind(catalog)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Tables of a namespace.
    pub async fn tables(&self, catalog: &str, namespace: &str) -> StoreResult<Vec<CatalogTable>> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT namespace, name, table_uuid, metadata_location FROM pipeline_catalog_tables \
             WHERE catalog_id = ? AND namespace = ? ORDER BY name",
        )
        .bind(catalog)
        .bind(namespace)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(namespace, name, uuid, metadata_location)| CatalogTable {
                namespace,
                name,
                uuid,
                metadata_location,
            })
            .collect())
    }

    /// A table.
    pub async fn table(
        &self,
        catalog: &str,
        namespace: &str,
        name: &str,
    ) -> StoreResult<Option<CatalogTable>> {
        Ok(self
            .tables(catalog, namespace)
            .await?
            .into_iter()
            .find(|t| t.name == name))
    }

    /// Creates a table (`Conflict` when it exists, `NotFound` without its namespace), or, with
    /// `previous`, moves it to a new metadata file if it is still at `previous` (`Conflict`
    /// otherwise).
    pub async fn put_table(
        &self,
        catalog: &str,
        table: &CatalogTable,
        previous: Option<&str>,
        updated_at: &str,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if let Some(previous) = previous {
            let changed = sqlx::query(
                "UPDATE pipeline_catalog_tables SET metadata_location = ?, updated_at = ? \
                 WHERE catalog_id = ? AND namespace = ? AND name = ? AND metadata_location = ?",
            )
            .bind(&table.metadata_location)
            .bind(updated_at)
            .bind(catalog)
            .bind(&table.namespace)
            .bind(&table.name)
            .bind(previous)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if changed == 0 {
                return Err(StoreError::Conflict);
            }
        } else {
            let namespace: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pipeline_catalog_namespaces WHERE catalog_id = ? AND name = ?",
            )
            .bind(catalog)
            .bind(&table.namespace)
            .fetch_one(&mut *tx)
            .await?;
            if namespace == 0 {
                return Err(StoreError::NotFound);
            }
            let taken: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pipeline_catalog_tables WHERE catalog_id = ? AND \
                 namespace = ? AND name = ?",
            )
            .bind(catalog)
            .bind(&table.namespace)
            .bind(&table.name)
            .fetch_one(&mut *tx)
            .await?;
            if taken > 0 {
                return Err(StoreError::Conflict);
            }
            sqlx::query(
                "INSERT INTO pipeline_catalog_tables (catalog_id, namespace, name, table_uuid, \
                 metadata_location, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(catalog)
            .bind(&table.namespace)
            .bind(&table.name)
            .bind(&table.uuid)
            .bind(&table.metadata_location)
            .bind(updated_at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Renames or moves a table (`NotFound`, `Conflict` when the target exists).
    pub async fn rename_table(
        &self,
        catalog: &str,
        from: (&str, &str),
        to: (&str, &str),
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let target: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_catalog_tables WHERE catalog_id = ? AND namespace = ? \
             AND name = ?",
        )
        .bind(catalog)
        .bind(to.0)
        .bind(to.1)
        .fetch_one(&mut *tx)
        .await?;
        if target > 0 {
            return Err(StoreError::Conflict);
        }
        let namespace: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pipeline_catalog_namespaces WHERE catalog_id = ? AND name = ?",
        )
        .bind(catalog)
        .bind(to.0)
        .fetch_one(&mut *tx)
        .await?;
        if namespace == 0 {
            return Err(StoreError::NotFound);
        }
        let changed = sqlx::query(
            "UPDATE pipeline_catalog_tables SET namespace = ?, name = ? WHERE catalog_id = ? AND \
             namespace = ? AND name = ?",
        )
        .bind(to.0)
        .bind(to.1)
        .bind(catalog)
        .bind(from.0)
        .bind(from.1)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Forgets a table.
    pub async fn delete_table(
        &self,
        catalog: &str,
        namespace: &str,
        name: &str,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query(
            "DELETE FROM pipeline_catalog_tables WHERE catalog_id = ? AND namespace = ? AND name = ?",
        )
        .bind(catalog)
        .bind(namespace)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    }
}
