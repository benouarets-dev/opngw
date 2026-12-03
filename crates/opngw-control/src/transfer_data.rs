//! The data of a tenant in its archive (ADR-0071): the objects of its buckets and the backups of
//! its SQLite databases and PostgreSQL instances. Everything travels through the object storage
//! at `[hosting] backup_endpoint`: bucket objects with a temporary access key of the tenant,
//! backups with the platform's backup keys. Without an endpoint an archive holds no data.
//!
//! On import, backups are written back under the same keys (ids are kept); database nodes restore
//! a database that is missing from its backup, and each PostgreSQL instance gets a request to
//! restore all of its archived WAL (the WAL shipped before the export may end before the export's
//! time), applied before its container is first created.

use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::Duration;

use opngw_database::backup::ObjectStore as _;
use opngw_database::s3::{S3Config, S3Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::storage::BackupBucket;
use crate::store::{StorageKey, TransferTables};
use crate::tenant_archive::Writer;
use crate::transfer::{TransferError, kind};

/// The archive being written.
pub type ArchiveWriter = Writer<BufWriter<std::fs::File>>;

/// How much data an archive holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataCounts {
    /// Bucket objects and their bytes.
    pub objects: u64,
    pub object_bytes: u64,
    /// Backup files of SQLite databases and PostgreSQL instances, and their bytes.
    pub backup_files: u64,
    pub backup_bytes: u64,
}

/// Name of an object entry (JSON).
#[derive(Debug, Serialize, Deserialize)]
struct ObjectName {
    bucket: String,
    key: String,
    content_type: String,
}

/// A data entry of an archive, extracted to a file.
#[derive(Debug)]
pub struct DataFile {
    pub kind: u8,
    pub name: String,
    pub path: PathBuf,
}

/// Backup entries are named `<sqlite|postgres>:<key in the backup bucket>`.
fn backup_name(bucket: BackupBucket, key: &str) -> String {
    match bucket {
        BackupBucket::Databases => format!("sqlite:{key}"),
        BackupBucket::Postgres => format!("postgres:{key}"),
    }
}

fn endpoint(state: &AppState) -> Option<String> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
}

fn internal(error: &dyn std::fmt::Display) -> TransferError {
    TransferError::Internal(error.to_string())
}

fn vault(state: &AppState) -> Result<&opngw_pki::vault::Vault, TransferError> {
    state
        .vault
        .as_deref()
        .ok_or_else(|| TransferError::Invalid("the vault is not configured".into()))
}

/// A client of a platform backup bucket.
pub(crate) async fn backup_store(
    state: &AppState,
    endpoint: &str,
    bucket: BackupBucket,
) -> Result<S3Store, TransferError> {
    let credentials = crate::storage::backup_credentials(&*state.storage, vault(state)?, bucket)
        .await
        .map_err(|e| internal(&e))?;
    let (name, key) = bucket.names();
    S3Store::new(S3Config {
        endpoint: endpoint.to_owned(),
        bucket: name.to_owned(),
        region: "auto".to_owned(),
        access_key_id: key.to_owned(),
        secret_access_key: credentials.secret,
    })
    .map_err(|e| internal(&e))
}

/// A temporary access key of the tenant to all its buckets, removed by [`remove_key`].
async fn temporary_key(
    state: &AppState,
    tenant: Uuid,
    write: bool,
) -> Result<(String, String), TransferError> {
    let (id, secret, sealed) =
        crate::storage::new_access_key(vault(state)?).map_err(|e| internal(&e))?;
    let key = StorageKey {
        id: id.clone(),
        tenant_id: tenant,
        name: "opngw-transfer".to_owned(),
        sealed_secret: sealed,
        write,
        all_buckets: true,
        buckets: Vec::new(),
        created_at: crate::clock::now(),
    };
    let audit = AuditEntry::new(None, "storage.key.create", format!("storage-key:{id}"))
        .tenant(tenant)
        .after(
            serde_json::json!({ "name": key.name, "write": write, "purpose": "tenant transfer" }),
        );
    state
        .storage
        .create_storage_key(&key, audit)
        .await
        .map_err(|e| internal(&e))?;
    state.storage_hub.notify();
    Ok((id, secret))
}

async fn remove_key(state: &AppState, tenant: Uuid, id: &str) {
    let audit = AuditEntry::new(None, "storage.key.delete", format!("storage-key:{id}"))
        .tenant(tenant)
        .after(serde_json::json!({ "purpose": "tenant transfer" }));
    if let Err(error) = state.storage.delete_storage_key(tenant, id, audit).await {
        tracing::error!(%tenant, key = id, %error, "cannot remove the transfer key");
    }
    state.storage_hub.notify();
}

/// A client of a tenant bucket that works once the storage nodes know the key (they learn new
/// keys within seconds).
async fn bucket_store(
    endpoint: &str,
    bucket: &str,
    (key, secret): &(String, String),
) -> Result<S3Store, TransferError> {
    let store = S3Store::new(S3Config {
        endpoint: endpoint.to_owned(),
        bucket: bucket.to_owned(),
        region: "auto".to_owned(),
        access_key_id: key.clone(),
        secret_access_key: secret.clone(),
    })
    .map_err(|e| internal(&e))?;
    let mut last = String::new();
    for _ in 0..60 {
        match store.get("opngw-transfer-probe").await {
            Ok(_) => return Ok(store),
            Err(error) => last = error,
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(TransferError::Internal(format!(
        "the object storage does not accept the transfer key: {last}"
    )))
}

/// Values of a column of an exported table.
fn column<'a>(tables: &'a TransferTables, table: &str, column: &str) -> Vec<&'a str> {
    tables
        .iter()
        .filter(|(name, _)| name == table)
        .flat_map(|(_, rows)| rows.iter())
        .filter_map(|row| row.get(column).and_then(Value::as_str))
        .collect()
}

/// Backup key prefixes of the tenant's databases and PostgreSQL instances.
fn backup_prefixes(tables: &TransferTables) -> Vec<(BackupBucket, String)> {
    let databases = column(tables, "databases", "id")
        .into_iter()
        .filter_map(|id| Uuid::parse_str(id).ok())
        .map(|id| {
            (
                BackupBucket::Databases,
                format!("databases/{}/", id.simple()),
            )
        });
    let instances = postgres_workloads(tables)
        .into_iter()
        .map(|(workload, ..)| (BackupBucket::Postgres, format!("postgres/{workload}/")));
    databases.chain(instances).collect()
}

/// PostgreSQL instances the tenant's applications declare: workload id, application,
/// environment and resource.
fn postgres_workloads(tables: &TransferTables) -> Vec<(String, Uuid, String, String)> {
    let mut out = Vec::new();
    for (_, rows) in tables.iter().filter(|(name, _)| name == "applications") {
        for row in rows {
            let (Some(id), Some(text)) = (
                row.get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| Uuid::parse_str(id).ok()),
                row.get("manifest").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Ok(manifest) = opngw_core::manifest::parse(text) else {
                continue;
            };
            for environment in &manifest.environments {
                for (resource, spec) in &manifest.resources {
                    if spec.runs_postgres() {
                        out.push((
                            crate::hosting::workload_id(id, &environment.name, resource),
                            id,
                            environment.name.clone(),
                            resource.clone(),
                        ));
                    }
                }
            }
        }
    }
    out
}

/// Adds a file to the archive (on a blocking thread: encryption is CPU work).
async fn add_file(
    writer: ArchiveWriter,
    kind: u8,
    name: String,
    path: PathBuf,
) -> Result<ArchiveWriter, TransferError> {
    tokio::task::spawn_blocking(move || -> Result<ArchiveWriter, TransferError> {
        let mut writer = writer;
        let file = std::fs::File::open(&path)?;
        let length = file.metadata()?.len();
        writer.entry(kind, &name, length, &mut std::io::BufReader::new(file))?;
        Ok(writer)
    })
    .await
    .map_err(|e| internal(&e))?
}

/// Writes the tenant's data to the archive; `work` is a private directory for one file at a time.
///
/// # Errors
///
/// The object storage, the archive or the work directory failed.
pub async fn export(
    state: &AppState,
    tenant: Uuid,
    tables: &TransferTables,
    writer: ArchiveWriter,
    work: &Path,
) -> Result<(ArchiveWriter, DataCounts), TransferError> {
    let mut counts = DataCounts::default();
    let Some(endpoint) = endpoint(state) else {
        return Ok((writer, counts));
    };
    let mut writer = writer;
    let file = work.join("data");
    let buckets = column(tables, "storage_buckets", "name");
    if !buckets.is_empty() {
        let key = temporary_key(state, tenant, false).await?;
        let result = async {
            for bucket in buckets {
                let store = bucket_store(&endpoint, bucket, &key).await?;
                for object in store.list("").await.map_err(|e| internal(&e))? {
                    // An object removed meanwhile is left out.
                    let Some(content_type) = store
                        .download(&object, &file)
                        .await
                        .map_err(|e| internal(&e))?
                    else {
                        continue;
                    };
                    counts.objects += 1;
                    counts.object_bytes += std::fs::metadata(&file)?.len();
                    let name = serde_json::to_string(&ObjectName {
                        bucket: bucket.to_owned(),
                        key: object,
                        content_type,
                    })
                    .map_err(|e| internal(&e))?;
                    writer = add_file(writer, kind::OBJECT, name, file.clone()).await?;
                }
            }
            Ok::<_, TransferError>(writer)
        }
        .await;
        remove_key(state, tenant, &key.0).await;
        writer = result?;
    }
    for (bucket, prefix) in backup_prefixes(tables) {
        let store = backup_store(state, &endpoint, bucket).await?;
        for object in store.list(&prefix).await.map_err(|e| internal(&e))? {
            // Exports and imports of PostgreSQL instances (ADR-0080) are not backups.
            if crate::postgres::job_file(&object) {
                continue;
            }
            if !store
                .get_to_file(&object, &file)
                .await
                .map_err(|e| internal(&e))?
            {
                continue;
            }
            counts.backup_files += 1;
            counts.backup_bytes += std::fs::metadata(&file)?.len();
            writer = add_file(
                writer,
                kind::BACKUP,
                backup_name(bucket, &object),
                file.clone(),
            )
            .await?;
        }
    }
    let _ = std::fs::remove_file(&file);
    Ok((writer, counts))
}

/// What an import writes: objects by bucket, backups by bucket.
#[derive(Debug, Default)]
pub struct Plan<'a> {
    objects: Vec<(ObjectName, &'a Path)>,
    backups: Vec<(BackupBucket, String, &'a Path)>,
}

impl Plan<'_> {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty() && self.backups.is_empty()
    }
}

/// Checks the data entries against the imported rows before anything is written: objects only
/// into the tenant's buckets, backups only under its databases and instances.
///
/// # Errors
///
/// An entry that does not belong to the tenant, or data without a backup endpoint.
pub fn plan<'a>(
    state: &AppState,
    tables: &TransferTables,
    files: &'a [DataFile],
) -> Result<Plan<'a>, TransferError> {
    let mut plan = Plan::default();
    if files.is_empty() {
        return Ok(plan);
    }
    if endpoint(state).is_none() {
        return Err(TransferError::Invalid(
            "the archive holds data; set [hosting] backup_endpoint to import it".into(),
        ));
    }
    let buckets = column(tables, "storage_buckets", "name");
    let prefixes = backup_prefixes(tables);
    for file in files {
        match file.kind {
            kind::OBJECT => {
                let name: ObjectName = serde_json::from_str(&file.name)
                    .map_err(|_| TransferError::Invalid("an object entry is not valid".into()))?;
                if !buckets.contains(&name.bucket.as_str())
                    || name.key.is_empty()
                    || name.key.len() > 1024
                    || name.content_type.len() > 256
                    || name.content_type.chars().any(char::is_control)
                {
                    return Err(TransferError::Invalid(format!(
                        "the object {:?} is not in a bucket of the tenant",
                        name.key
                    )));
                }
                plan.objects.push((name, &file.path));
            }
            kind::BACKUP => {
                let (bucket, key) = match file.name.split_once(':') {
                    Some(("sqlite", key)) => (BackupBucket::Databases, key),
                    Some(("postgres", key)) => (BackupBucket::Postgres, key),
                    _ => return Err(TransferError::Invalid("a backup entry is not valid".into())),
                };
                let inside = prefixes
                    .iter()
                    .any(|(b, prefix)| *b == bucket && key.starts_with(prefix.as_str()));
                if !inside || key.split('/').any(|part| part.is_empty() || part == "..") {
                    return Err(TransferError::Invalid(format!(
                        "the backup {key:?} does not belong to the tenant"
                    )));
                }
                plan.backups.push((bucket, key.to_owned(), &file.path));
            }
            _ => {}
        }
    }
    Ok(plan)
}

/// Writes the planned data after the rows were imported, and requests the restore of each
/// PostgreSQL instance from its imported backups.
///
/// # Errors
///
/// The object storage or the store failed.
pub async fn import(
    state: &AppState,
    tenant: Uuid,
    tables: &TransferTables,
    plan: &Plan<'_>,
    exported_at: time::OffsetDateTime,
) -> Result<DataCounts, TransferError> {
    let mut counts = DataCounts::default();
    let Some(endpoint) = endpoint(state) else {
        return Ok(counts);
    };
    // Backups first: they live in the platform's buckets, which need no new key.
    for bucket in [BackupBucket::Databases, BackupBucket::Postgres] {
        let mine: Vec<_> = plan.backups.iter().filter(|(b, ..)| *b == bucket).collect();
        if mine.is_empty() {
            continue;
        }
        let store = backup_store(state, &endpoint, bucket).await?;
        // Leftovers of a deleted tenant with these ids would mix with the imported history.
        for (b, prefix) in backup_prefixes(tables) {
            if b == bucket {
                let leftovers = store.list(&prefix).await.map_err(|e| internal(&e))?;
                if !leftovers.is_empty() {
                    store.delete(leftovers).await.map_err(|e| internal(&e))?;
                }
            }
        }
        for (_, key, path) in mine {
            store.put_file(key, path).await.map_err(|e| internal(&e))?;
            counts.backup_files += 1;
            counts.backup_bytes += std::fs::metadata(path)?.len();
        }
    }
    if !plan.objects.is_empty() {
        let key = temporary_key(state, tenant, true).await?;
        let result = async {
            let mut stores: Vec<(String, S3Store)> = Vec::new();
            for (name, path) in &plan.objects {
                if !stores.iter().any(|(b, _)| *b == name.bucket) {
                    let store = bucket_store(&endpoint, &name.bucket, &key).await?;
                    stores.push((name.bucket.clone(), store));
                }
                let Some((_, store)) = stores.iter().find(|(b, _)| *b == name.bucket) else {
                    continue;
                };
                store
                    .upload(&name.key, path, Some(&name.content_type))
                    .await
                    .map_err(|e| internal(&e))?;
                counts.objects += 1;
                counts.object_bytes += std::fs::metadata(path)?.len();
            }
            Ok::<_, TransferError>(())
        }
        .await;
        remove_key(state, tenant, &key.0).await;
        result?;
    }
    let latest = time::OffsetDateTime::from_unix_timestamp_nanos(
        i128::from(opngw_core::workload::RESTORE_LATEST_MS) * 1_000_000,
    )
    .map_err(|e| internal(&e))?;
    for (workload, application, environment, resource) in postgres_workloads(tables) {
        let prefix = format!("postgres/{workload}/");
        if !plan
            .backups
            .iter()
            .any(|(b, key, _)| *b == BackupBucket::Postgres && key.starts_with(&prefix))
        {
            continue;
        }
        let audit = AuditEntry::new(
            None,
            "application.postgres.restore",
            format!("application:{application}"),
        )
        .tenant(tenant)
        .after(serde_json::json!({
            "environment": environment,
            "resource": resource,
            "at": "latest",
            "exported_at": crate::clock::format(exported_at),
            "purpose": "tenant import",
        }));
        state
            .databases
            .request_postgres_restore(
                (application, &environment, &resource),
                (Uuid::new_v4(), latest),
                audit,
            )
            .await
            .map_err(|e| internal(&e))?;
    }
    Ok(counts)
}
