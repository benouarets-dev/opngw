//! Iceberg REST catalogs of buckets (ADR-0159 §5, R2 Data Catalog): tables, their commits and
//! the appends of `r2_data_catalog` sinks. Metadata files live in the bucket, the location of each
//! table's current one in the store.

use bytes::Bytes;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::iceberg::{self, CommitError, DataFile, ManifestFile};
use super::schema::Field;
use super::{Unavailable, files};
use crate::api::AppState;
use crate::bucket_objects::BucketClient;
use crate::clock;
use crate::store::StoreError;
use crate::store::pipelines::{Catalog, CatalogTable, PipelinesDb};

/// Namespace levels are joined with this in the store and in URLs (`%1F`).
pub const SEPARATOR: char = '\u{1f}';
/// A table's summary property naming the pipeline batch its snapshot appended.
pub const BATCH: &str = "opngw.pipeline-batch";

/// Why a catalog operation failed, as the REST catalog answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// 404 with the Iceberg exception type (`NoSuchTableException`, …).
    NotFound(&'static str, String),
    /// 409 (`AlreadyExistsException`, `CommitFailedException`, `NamespaceNotEmptyException`).
    Conflict(&'static str, String),
    /// 400 (`BadRequestException`).
    Invalid(String),
    /// 413: a query would read more than its limits.
    TooLarge(String),
    /// 422: the table needs what is not implemented (delete files).
    Unsupported(String),
    /// 503.
    Unavailable(String),
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(_, m)
            | Self::Conflict(_, m)
            | Self::Invalid(m)
            | Self::TooLarge(m)
            | Self::Unsupported(m)
            | Self::Unavailable(m) => f.write_str(m),
        }
    }
}

impl From<Unavailable> for CatalogError {
    fn from(e: Unavailable) -> Self {
        Self::Unavailable(e.to_string())
    }
}

impl From<StoreError> for CatalogError {
    fn from(e: StoreError) -> Self {
        Self::Unavailable(e.to_string())
    }
}

impl From<CommitError> for CatalogError {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Conflict(m) => Self::Conflict("CommitFailedException", m),
            CommitError::Invalid(m) => Self::Invalid(m),
        }
    }
}

fn no_table(ns: &str, name: &str) -> CatalogError {
    CatalogError::NotFound(
        "NoSuchTableException",
        format!(
            "table does not exist: {}.{name}",
            ns.replace(SEPARATOR, ".")
        ),
    )
}

/// The warehouse name of a bucket's catalog (Wrangler splits it at the first `_`).
#[must_use]
pub fn warehouse(tenant: Uuid, bucket: &str) -> String {
    format!("{}_{bucket}", tenant.simple())
}

/// The REST catalog's URI.
#[must_use]
pub fn catalog_uri(origin: &str, tenant: Uuid, bucket: &str) -> String {
    format!(
        "{}/api/v1/tenants/{tenant}/iceberg/{bucket}",
        origin.trim_end_matches('/')
    )
}

/// A catalog with a client of its bucket.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub db: PipelinesDb,
    pub client: BucketClient,
    pub catalog: Catalog,
}

impl Ctx {
    /// The catalog of a tenant's bucket.
    ///
    /// # Errors
    ///
    /// No catalog, or the store or object storage is not reachable.
    pub async fn open(state: &AppState, tenant: Uuid, bucket: &str) -> Result<Self, CatalogError> {
        let db = super::db(state)?;
        let catalog = db.catalog(tenant, bucket).await?.ok_or_else(|| {
            CatalogError::NotFound(
                "NoSuchWarehouseException",
                format!("bucket {bucket:?} has no catalog"),
            )
        })?;
        let client = super::bucket_client(state, tenant).await?;
        Ok(Self {
            db,
            client,
            catalog,
        })
    }

    /// The object key of an `s3://<bucket>/…` location in the catalog's bucket.
    fn key<'a>(&self, location: &'a str) -> Result<&'a str, CatalogError> {
        let rest = location
            .strip_prefix("s3://")
            .or_else(|| location.strip_prefix("s3a://"))
            .ok_or_else(|| CatalogError::Invalid(format!("not an s3:// location: {location}")))?;
        rest.strip_prefix(&format!("{}/", self.catalog.bucket))
            .ok_or_else(|| {
                CatalogError::Invalid(format!("{location} is not in the catalog's bucket"))
            })
    }

    /// The default location of a new table.
    #[must_use]
    pub fn table_location(&self, uuid: &str) -> String {
        format!(
            "s3://{}/__r2_data_catalog/{}/{uuid}",
            self.catalog.bucket, self.catalog.id
        )
    }

    /// Reads a file of the bucket by its location.
    ///
    /// # Errors
    ///
    /// It is missing, outside the bucket or not readable.
    pub async fn read(&self, location: &str) -> Result<Bytes, CatalogError> {
        let key = self.key(location)?;
        super::read_object(&self.client, &self.catalog.bucket, key)
            .await?
            .ok_or_else(|| CatalogError::Unavailable(format!("{location} is missing")))
    }

    async fn write(
        &self,
        location: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(), CatalogError> {
        let key = self.key(location)?.to_owned();
        self.client
            .put(
                &self.catalog.bucket,
                &key,
                Some(content_type),
                Bytes::from(body),
            )
            .await
            .map_err(|e| CatalogError::Unavailable(e.to_string()))?;
        Ok(())
    }

    /// A table's current metadata location and metadata.
    ///
    /// # Errors
    ///
    /// No such table, or its metadata file is unreadable.
    pub async fn load(&self, ns: &str, name: &str) -> Result<(String, Value), CatalogError> {
        let table = self
            .db
            .table(&self.catalog.id, ns, name)
            .await?
            .ok_or_else(|| no_table(ns, name))?;
        let bytes = self.read(&table.metadata_location).await?;
        let metadata = serde_json::from_slice(&bytes)
            .map_err(|e| CatalogError::Unavailable(format!("metadata: {e}")))?;
        Ok((table.metadata_location, metadata))
    }

    /// Whether a namespace exists.
    ///
    /// # Errors
    ///
    /// The store failed.
    pub async fn namespace(&self, ns: &str) -> Result<Option<Value>, CatalogError> {
        Ok(self
            .db
            .namespaces(&self.catalog.id)
            .await?
            .into_iter()
            .find(|(n, _)| n == ns)
            .map(|(_, p)| p))
    }

    /// Writes metadata for a new table and records it; `stage`: only the metadata is returned.
    ///
    /// # Errors
    ///
    /// The namespace is missing, the table exists or the request is invalid.
    pub async fn create(
        &self,
        ns: &str,
        name: &str,
        request: &Value,
    ) -> Result<(String, Value), CatalogError> {
        if self.namespace(ns).await?.is_none() {
            return Err(no_namespace(ns));
        }
        if self.db.table(&self.catalog.id, ns, name).await?.is_some() {
            return Err(CatalogError::Conflict(
                "AlreadyExistsException",
                format!("table already exists: {name}"),
            ));
        }
        let uuid = Uuid::new_v4().to_string();
        let location = request.get("location").and_then(Value::as_str).map_or_else(
            || self.table_location(&uuid),
            |l| l.trim_end_matches('/').to_owned(),
        );
        self.key(&location)?;
        let schema = request
            .get("schema")
            .ok_or_else(|| CatalogError::Invalid("schema is required".into()))?;
        let mut metadata = iceberg::new_metadata(
            &location,
            schema,
            request.get("partition-spec"),
            request.get("write-order"),
            request.get("properties"),
        )?;
        metadata["table-uuid"] = json!(uuid);
        let metadata_location = iceberg::next_location(&mut metadata, None);
        if request.get("stage-create").and_then(Value::as_bool) == Some(true) {
            return Ok((metadata_location, metadata));
        }
        self.store_new(ns, name, &metadata_location, &metadata)
            .await?;
        Ok((metadata_location, metadata))
    }

    async fn store_new(
        &self,
        ns: &str,
        name: &str,
        location: &str,
        metadata: &Value,
    ) -> Result<(), CatalogError> {
        self.write(
            location,
            "application/json",
            metadata.to_string().into_bytes(),
        )
        .await?;
        let table = CatalogTable {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uuid: metadata["table-uuid"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            metadata_location: location.to_owned(),
        };
        match self
            .db
            .put_table(&self.catalog.id, &table, None, &clock::format(clock::now()))
            .await
        {
            Err(StoreError::NotFound) => Err(no_namespace(ns)),
            Err(StoreError::Conflict) => Err(CatalogError::Conflict(
                "AlreadyExistsException",
                format!("table already exists: {name}"),
            )),
            other => other.map_err(CatalogError::from),
        }
    }

    /// Commits requirements and updates to a table (or creates it: `assert-create`).
    ///
    /// # Errors
    ///
    /// A requirement failed (`Conflict`), the table is missing or the updates are invalid.
    pub async fn commit(
        &self,
        ns: &str,
        name: &str,
        requirements: &[Value],
        updates: &[Value],
    ) -> Result<(String, Value), CatalogError> {
        let creates = requirements
            .iter()
            .any(|r| r.get("type").and_then(Value::as_str) == Some("assert-create"));
        if creates {
            let existing = self.db.table(&self.catalog.id, ns, name).await?;
            iceberg::check(existing.as_ref().map(|_| &Value::Null), requirements)?;
            let mut metadata = iceberg::apply(&empty_metadata(), updates)?;
            let uuid = metadata["table-uuid"]
                .as_str()
                .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
            metadata["table-uuid"] = json!(uuid);
            if metadata["location"].as_str().is_none_or(str::is_empty) {
                metadata["location"] = json!(self.table_location(&uuid));
            }
            self.key(metadata["location"].as_str().unwrap_or_default())?;
            let location = iceberg::next_location(&mut metadata, None);
            self.store_new(ns, name, &location, &metadata).await?;
            return Ok((location, metadata));
        }
        let (previous, current) = self.load(ns, name).await?;
        iceberg::check(Some(&current), requirements)?;
        let mut metadata = iceberg::apply(&current, updates)?;
        if let Some(l) = metadata["location"].as_str() {
            self.key(l)?;
        }
        let location = iceberg::next_location(&mut metadata, Some(&previous));
        self.write(
            &location,
            "application/json",
            metadata.to_string().into_bytes(),
        )
        .await?;
        let table = CatalogTable {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uuid: metadata["table-uuid"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            metadata_location: location.clone(),
        };
        match self
            .db
            .put_table(
                &self.catalog.id,
                &table,
                Some(&previous),
                &clock::format(clock::now()),
            )
            .await
        {
            Err(StoreError::Conflict) => Err(CatalogError::Conflict(
                "CommitFailedException",
                "the table changed during the commit".into(),
            )),
            other => other.map_err(CatalogError::from),
        }?;
        Ok((location, metadata))
    }

    /// Registers an existing metadata file as a table.
    ///
    /// # Errors
    ///
    /// The file is unreadable, outside the bucket, or the table exists.
    pub async fn register(
        &self,
        ns: &str,
        name: &str,
        location: &str,
    ) -> Result<(String, Value), CatalogError> {
        if self.namespace(ns).await?.is_none() {
            return Err(no_namespace(ns));
        }
        let bytes = self.read(location).await?;
        let metadata: Value = serde_json::from_slice(&bytes)
            .map_err(|e| CatalogError::Invalid(format!("metadata: {e}")))?;
        let table = CatalogTable {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uuid: metadata["table-uuid"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            metadata_location: location.to_owned(),
        };
        match self
            .db
            .put_table(&self.catalog.id, &table, None, &clock::format(clock::now()))
            .await
        {
            Err(StoreError::Conflict) => Err(CatalogError::Conflict(
                "AlreadyExistsException",
                format!("table already exists: {name}"),
            )),
            other => other.map_err(CatalogError::from),
        }?;
        Ok((location.to_owned(), metadata))
    }

    /// Forgets a table; `purge` removes its files in the background.
    ///
    /// # Errors
    ///
    /// No such table.
    pub async fn drop_table(&self, ns: &str, name: &str, purge: bool) -> Result<(), CatalogError> {
        let (_, metadata) = self.load(ns, name).await?;
        match self.db.delete_table(&self.catalog.id, ns, name).await {
            Err(StoreError::NotFound) => return Err(no_table(ns, name)),
            other => other?,
        }
        // Only the catalog's own layout is purged: a table placed elsewhere keeps its files.
        let own = format!("__r2_data_catalog/{}/", self.catalog.id);
        if purge
            && let Some(location) = metadata["location"].as_str()
            && let Ok(key) = self.key(location)
            && key.len() > own.len()
            && key.starts_with(&own)
        {
            let prefix = format!("{}/", key.trim_end_matches('/'));
            let (client, bucket) = (self.client.clone(), self.catalog.bucket.clone());
            tokio::spawn(async move {
                for _ in 0..1000 {
                    let Ok(page) = client.list(&bucket, &prefix, None, 1000, true).await else {
                        return;
                    };
                    if page.objects.is_empty() {
                        return;
                    }
                    for o in page.objects {
                        let _ = client.delete(&bucket, &o.key).await;
                    }
                }
            });
        }
        Ok(())
    }

    /// The live data files of a table's current snapshot.
    ///
    /// # Errors
    ///
    /// A manifest is unreadable, or the table has delete files.
    pub async fn data_files(&self, metadata: &Value) -> Result<Vec<iceberg::Entry>, CatalogError> {
        let Some(snapshot) = iceberg::snapshot(metadata) else {
            return Ok(Vec::new());
        };
        let list = snapshot["manifest-list"].as_str().unwrap_or_default();
        let manifests = iceberg::read_manifest_list(&self.read(list).await?)
            .map_err(CatalogError::Unavailable)?;
        let mut out = Vec::new();
        for m in manifests {
            let entries = iceberg::read_manifest(&self.read(&m.path).await?)
                .map_err(CatalogError::Unavailable)?;
            for e in entries {
                if e.content != 0 {
                    return Err(CatalogError::Unsupported(
                        "the table has delete files, which are not applied".into(),
                    ));
                }
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Appends one Parquet data file of a pipeline batch as a new snapshot (ADR-0159 §5); a
    /// batch already in the current snapshot is not appended again.
    ///
    /// # Errors
    ///
    /// The table is missing or partitioned, a file could not be written, or another commit won
    /// twice.
    pub async fn append(
        &self,
        ns: &str,
        name: &str,
        batch: &str,
        output: (&[Field], &[Map<String, Value>]),
        compression: &str,
    ) -> Result<(), CatalogError> {
        for _ in 0..3 {
            match self.append_once(ns, name, batch, output, compression).await {
                Err(CatalogError::Conflict("CommitFailedException", _)) => {}
                other => return other,
            }
        }
        Err(CatalogError::Conflict(
            "CommitFailedException",
            "the table kept changing".into(),
        ))
    }

    #[allow(clippy::too_many_lines)] // one append: data file, manifest, list, commit
    async fn append_once(
        &self,
        ns: &str,
        name: &str,
        batch: &str,
        (fields, rows): (&[Field], &[Map<String, Value>]),
        compression: &str,
    ) -> Result<(), CatalogError> {
        let (_, metadata) = self.load(ns, name).await?;
        let parent = iceberg::snapshot(&metadata);
        if parent
            .and_then(|s| s.pointer(&format!("/summary/{BATCH}")))
            .and_then(Value::as_str)
            == Some(batch)
        {
            return Ok(());
        }
        let spec_fields = metadata["partition-specs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["spec-id"] == metadata["default-spec-id"])
            .and_then(|s| s["fields"].as_array())
            .map_or(0, Vec::len);
        if spec_fields > 0 {
            return Err(CatalogError::Invalid(
                "pipelines append only to unpartitioned tables".into(),
            ));
        }
        let schema = iceberg::current_schema(&metadata)
            .cloned()
            .ok_or_else(|| CatalogError::Invalid("the table has no schema".into()))?;
        let table_fields = fields_of(&schema).map_err(CatalogError::Invalid)?;
        // Output rows as the table stores them, matched by column name.
        let mut stored = Vec::with_capacity(rows.len());
        for row in rows {
            let mut object = Map::new();
            for f in fields {
                if let Some(v) = row.get(f.name()) {
                    object.insert(f.name().to_owned(), iceberg::stored_value(f, v));
                }
            }
            if let Ok(r) = super::schema::record(&table_fields, &Value::Object(object), false) {
                stored.push(r);
            }
        }
        let ids = iceberg::ids(&schema);
        let format = files::Format::Parquet {
            compression: compression.to_owned(),
            row_group_bytes: None,
        };
        let body = tokio::task::spawn_blocking(move || {
            files::write(&format, &table_fields, &stored, Some(&ids))
        })
        .await
        .map_err(|e| CatalogError::Unavailable(e.to_string()))?
        .map_err(CatalogError::Unavailable)?;
        let location = metadata["location"].as_str().unwrap_or_default().to_owned();
        let records = i64::try_from(rows.len()).unwrap_or(0);
        let data_path = format!("{location}/data/{batch}.parquet");
        let size = i64::try_from(body.len()).unwrap_or(0);
        self.write(&data_path, "application/vnd.apache.parquet", body)
            .await?;
        let snapshot_id =
            i64::from_ne_bytes(Uuid::new_v4().as_bytes()[..8].try_into().unwrap_or([1; 8]))
                .abs()
                .max(1);
        let sequence = metadata["last-sequence-number"].as_i64().unwrap_or(0) + 1;
        let spec = metadata["partition-specs"]
            .as_array()
            .and_then(|s| s.first())
            .cloned()
            .unwrap_or_else(|| json!({ "spec-id": 0, "fields": [] }));
        let manifest = iceberg::write_manifest(
            &schema,
            &spec,
            snapshot_id,
            &[DataFile {
                path: data_path,
                records,
                size,
            }],
        )
        .map_err(CatalogError::Unavailable)?;
        let manifest_path = format!("{location}/metadata/{}-m0.avro", Uuid::new_v4());
        let manifest_length = i64::try_from(manifest.len()).unwrap_or(0);
        self.write(&manifest_path, "avro/binary", manifest).await?;
        let mut manifests = vec![ManifestFile {
            path: manifest_path,
            length: manifest_length,
            spec_id: i32::try_from(spec["spec-id"].as_i64().unwrap_or(0)).unwrap_or(0),
            content: 0,
            sequence_number: sequence,
            min_sequence_number: sequence,
            added_snapshot_id: snapshot_id,
            added_files: 1,
            existing_files: 0,
            deleted_files: 0,
            added_rows: records,
            existing_rows: 0,
            deleted_rows: 0,
        }];
        let parent_id = parent.and_then(|p| p["snapshot-id"].as_i64());
        let mut total = records;
        if let Some(p) = parent {
            let list = p["manifest-list"].as_str().unwrap_or_default();
            manifests.extend(
                iceberg::read_manifest_list(&self.read(list).await?)
                    .map_err(CatalogError::Unavailable)?,
            );
            total += p
                .pointer("/summary/total-records")
                .and_then(Value::as_str)
                .and_then(|t| t.parse::<i64>().ok())
                .unwrap_or(0);
        }
        let list = iceberg::write_manifest_list(snapshot_id, parent_id, sequence, &manifests)
            .map_err(CatalogError::Unavailable)?;
        let list_path = format!(
            "{location}/metadata/snap-{snapshot_id}-1-{}.avro",
            Uuid::new_v4()
        );
        self.write(&list_path, "avro/binary", list).await?;
        let now = i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .unwrap_or(0);
        let mut snapshot = json!({
            "snapshot-id": snapshot_id, "sequence-number": sequence, "timestamp-ms": now,
            "manifest-list": list_path, "schema-id": schema["schema-id"],
            "summary": {
                "operation": "append", "added-data-files": "1",
                "added-records": records.to_string(), "added-files-size": size.to_string(),
                "total-records": total.to_string(), BATCH: batch,
            },
        });
        if let Some(p) = parent_id {
            snapshot["parent-snapshot-id"] = json!(p);
        }
        self.commit(
            ns,
            name,
            &[json!({ "type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": parent_id })],
            &[
                json!({ "action": "add-snapshot", "snapshot": snapshot }),
                json!({ "action": "set-snapshot-ref", "ref-name": "main", "type": "branch",
                        "snapshot-id": snapshot_id }),
            ],
        )
        .await?;
        Ok(())
    }
}

fn no_namespace(ns: &str) -> CatalogError {
    CatalogError::NotFound(
        "NoSuchNamespaceException",
        format!("namespace does not exist: {}", ns.replace(SEPARATOR, ".")),
    )
}

/// Metadata a table created by a commit starts from.
fn empty_metadata() -> Value {
    json!({
        "format-version": 2, "table-uuid": Uuid::new_v4().to_string(), "location": "",
        "last-sequence-number": 0, "last-updated-ms": 0, "last-column-id": 0,
        "current-schema-id": 0, "schemas": [], "default-spec-id": 0, "partition-specs": [],
        "last-partition-id": 999, "default-sort-order-id": 0, "sort-orders": [],
        "properties": {}, "current-snapshot-id": -1, "refs": {}, "snapshots": [],
        "statistics": [], "snapshot-log": [], "metadata-log": [],
    })
}

/// Pipeline fields of an Iceberg schema.
///
/// # Errors
///
/// A type pipelines do not write (date, time, map, …).
pub fn fields_of(schema: &Value) -> Result<Vec<Field>, String> {
    fields_in(schema, false)
}

/// Fields to read an Iceberg schema with: types pipelines do not write become `string` (dates,
/// times, UUIDs) or `json` (maps).
///
/// # Errors
///
/// The schema has no fields.
pub fn reading_fields(schema: &Value) -> Result<Vec<Field>, String> {
    fields_in(schema, true)
}

fn fields_in(schema: &Value, lenient: bool) -> Result<Vec<Field>, String> {
    schema["fields"]
        .as_array()
        .ok_or("the schema has no fields")?
        .iter()
        .map(|f| {
            let mut field = field_of(&f["type"], lenient)?;
            field.name = Some(f["name"].as_str().unwrap_or_default().to_owned());
            field.required = f["required"].as_bool().unwrap_or(false);
            Ok(field)
        })
        .collect()
}

fn field_of(t: &Value, lenient: bool) -> Result<Field, String> {
    if let Some(name) = t.as_str() {
        let kind = match name {
            "boolean" => "bool",
            "int" => "int32",
            "long" => "int64",
            "float" => "float32",
            "double" => "float64",
            "string" | "uuid" => "string",
            "binary" => "binary",
            "timestamptz" | "timestamp" => {
                let mut f = Field::new("", "timestamp");
                f.unit = Some("microsecond".into());
                return Ok(f);
            }
            "timestamptz_ns" | "timestamp_ns" => {
                let mut f = Field::new("", "timestamp");
                f.unit = Some("nanosecond".into());
                return Ok(f);
            }
            other if other.starts_with("decimal(") => {
                let inner = other.trim_start_matches("decimal(").trim_end_matches(')');
                let (p, s) = inner.split_once(',').ok_or("decimal")?;
                let mut f = Field::new("", "decimal128");
                f.precision = p.trim().parse().ok();
                f.scale = s.trim().parse().ok();
                return Ok(f);
            }
            other if other.starts_with("fixed[") => "binary",
            _ if lenient => "string",
            other => return Err(format!("pipelines do not write Iceberg {other} columns")),
        };
        return Ok(Field::new("", kind));
    }
    match t["type"].as_str() {
        Some("list") => {
            let mut items = field_of(&t["element"], lenient)?;
            items.required = t["element-required"].as_bool().unwrap_or(false);
            let mut f = Field::new("", "list");
            f.items = Some(Box::new(items));
            Ok(f)
        }
        Some("struct") => {
            let mut f = Field::new("", "struct");
            f.fields = Some(fields_in(t, lenient)?);
            Ok(f)
        }
        _ if lenient => Ok(Field::new("", "json")),
        other => Err(format!("pipelines do not write Iceberg {other:?} columns")),
    }
}
