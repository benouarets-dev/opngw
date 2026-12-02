//! Export and import of a complete tenant (ADR-0071): its rows (configuration, applications, user
//! directories with their people, domains and certificates, keys and secrets) and the data of its
//! buckets and databases, in an archive encrypted with a passphrase ([`crate::tenant_archive`]).
//!
//! Sealed values are opened with this installation's vault on export and sealed with the target's
//! on import; ids are kept, so an import is a move (or a restore after deletion), refused while
//! the tenant exists.

use std::io::Read;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::store::{
    AuditScope, TRANSFER_TABLES, TableSpec, TransferRow, TransferTables, transfer_blob,
    transfer_blob_bytes,
};
use crate::tenant_archive::{ArchiveError, Cost, Reader, Writer};
use crate::transfer_data::DataFile;

/// Archive entry kinds.
pub mod kind {
    /// `manifest.json`: what the archive holds.
    pub const MANIFEST: u8 = 1;
    /// `tables.json`: the rows, sealed values opened.
    pub const TABLES: u8 = 2;
    /// `audit.jsonl`: the tenant's audit records, for reading only.
    pub const AUDIT: u8 = 3;
    /// An object of a bucket; the name is JSON (bucket, key, content type).
    pub const OBJECT: u8 = 4;
    /// A backup file of a database or PostgreSQL instance: `<sqlite|postgres>:<key>`.
    pub const BACKUP: u8 = 5;
}

/// Format of the archive's contents.
pub const FORMAT: u32 = 1;
/// Shortest passphrase.
pub const MIN_PASSPHRASE: usize = 12;

/// What an archive holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub tenant: Uuid,
    pub name: String,
    pub slug: String,
    pub exported_at: String,
    /// Rows per table.
    pub tables: Vec<(String, usize)>,
    /// Tables not exported, and why.
    #[serde(default)]
    pub left_out: Vec<(String, String)>,
    /// Bucket objects and backups in the archive.
    #[serde(default)]
    pub data: crate::transfer_data::DataCounts,
}

/// Why an export or import failed.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("{0}")]
    Archive(#[from] ArchiveError),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Internal(String),
}

impl From<std::io::Error> for TransferError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(e.to_string())
    }
}

fn internal(e: &dyn std::fmt::Display) -> TransferError {
    TransferError::Internal(e.to_string())
}

/// The context of a sealed column, with `{column}` filled from the row.
fn context(template: &str, row: &TransferRow) -> Result<String, TransferError> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let end = rest[start..]
            .find('}')
            .ok_or_else(|| TransferError::Internal(format!("bad context {template}")))?;
        let column = &rest[start + 1..start + end];
        match row.get(column) {
            Some(Value::String(s)) => out.push_str(s),
            Some(Value::Number(n)) => out.push_str(&n.to_string()),
            _ => {
                return Err(TransferError::Internal(format!(
                    "context {template}: no {column}"
                )));
            }
        }
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn spec(table: &str) -> Option<&'static TableSpec> {
    TRANSFER_TABLES.iter().find(|s| s.name == table)
}

/// Opens (`open = true`) or seals the sealed columns of the rows in place. Opened values are
/// `{"$s": "<base64 of the plaintext>"}`.
fn convert_sealed(
    tables: &mut [(String, Vec<TransferRow>)],
    vault: &opngw_pki::vault::Vault,
    open: bool,
) -> Result<(), TransferError> {
    for (table, rows) in tables.iter_mut() {
        let Some(spec) = spec(table) else { continue };
        for row in rows.iter_mut() {
            for (column, template) in spec.sealed {
                let Some(value) = row.get(*column).cloned() else {
                    continue;
                };
                if value.is_null() {
                    continue;
                }
                let ctx = context(template, row)?;
                let converted = if open {
                    let sealed = transfer_blob_bytes(&value).ok_or_else(|| {
                        TransferError::Internal(format!("{table}.{column} is not a blob"))
                    })?;
                    let plain = vault
                        .open(&ctx, &sealed)
                        .map_err(|e| TransferError::Internal(format!("{table}.{column}: {e}")))?;
                    serde_json::json!({ "$s": STANDARD.encode(plain) })
                } else {
                    let plain = value
                        .get("$s")
                        .and_then(Value::as_str)
                        .and_then(|s| STANDARD.decode(s).ok())
                        .ok_or_else(|| {
                            TransferError::Invalid(format!("{table}.{column}: not an opened value"))
                        })?;
                    transfer_blob(&vault.seal(&ctx, &plain).map_err(|e| internal(&e))?)
                };
                row.insert((*column).to_owned(), converted);
            }
        }
    }
    Ok(())
}

/// Writes the archive of a tenant to `out`.
///
/// # Errors
///
/// No vault, a store failure, or writing failed.
pub async fn export(
    state: &AppState,
    tenant: Uuid,
    passphrase: &str,
    out: &Path,
    cost: Cost,
) -> Result<Manifest, TransferError> {
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| TransferError::Invalid("the vault is not configured".into()))?;
    let mut tables = state
        .transfer
        .tenant_rows(tenant)
        .await
        .map_err(|e| internal(&e))?;
    let tenant_row = tables
        .first()
        .and_then(|(_, rows)| rows.first())
        .ok_or_else(|| TransferError::Invalid("no such tenant".into()))?
        .clone();
    convert_sealed(&mut tables, vault, true)?;
    let mut manifest = Manifest {
        format: FORMAT,
        tenant,
        name: tenant_row["name"].as_str().unwrap_or_default().to_owned(),
        slug: tenant_row["slug"].as_str().unwrap_or_default().to_owned(),
        exported_at: crate::clock::format(crate::clock::now()),
        tables: tables
            .iter()
            .map(|(name, rows)| (name.clone(), rows.len()))
            .collect(),
        left_out: crate::store::TRANSFER_EXCLUDED
            .iter()
            .map(|(t, why)| ((*t).to_owned(), (*why).to_owned()))
            .collect(),
        data: crate::transfer_data::DataCounts::default(),
    };
    let audit = state
        .store
        .audit_export(Some(AuditScope::Tenant(tenant)))
        .await
        .map_err(|e| internal(&e))?;
    let mut audit_lines = Vec::new();
    for record in audit {
        serde_json::to_writer(&mut audit_lines, &record).map_err(|e| internal(&e))?;
        audit_lines.push(b'\n');
    }
    let rows = serde_json::to_vec(&tables).map_err(|e| internal(&e))?;
    let path = out.to_path_buf();
    let passphrase = passphrase.to_owned();
    // Key derivation and encryption are CPU work; they leave the async workers alone.
    let writer = tokio::task::spawn_blocking(move || -> Result<_, TransferError> {
        let file = std::fs::File::create(&path)?;
        let mut writer = Writer::new(std::io::BufWriter::new(file), &passphrase, cost)?;
        writer.bytes(kind::TABLES, "tables.json", &rows)?;
        writer.bytes(kind::AUDIT, "audit.jsonl", &audit_lines)?;
        Ok(writer)
    })
    .await
    .map_err(|e| internal(&e))??;
    let work = WorkDir::new(out)?;
    let (writer, data) =
        crate::transfer_data::export(state, tenant, &tables, writer, &work.0).await?;
    manifest.data = data;
    // The manifest comes last: it counts the data.
    let written = serde_json::to_vec(&manifest).map_err(|e| internal(&e))?;
    tokio::task::spawn_blocking(move || -> Result<(), TransferError> {
        let mut writer = writer;
        writer.bytes(kind::MANIFEST, "manifest.json", &written)?;
        let out = writer.finish()?;
        out.into_inner()
            .map_err(|e| internal(&e.error()))?
            .sync_all()?;
        Ok(())
    })
    .await
    .map_err(|e| internal(&e))??;
    Ok(manifest)
}

/// A private directory next to an archive for its data files, removed when dropped.
struct WorkDir(std::path::PathBuf);

impl WorkDir {
    fn new(archive: &Path) -> Result<Self, TransferError> {
        let path = archive.with_extension("work");
        let _ = std::fs::remove_dir_all(&path);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Reads one entry's data into memory (bounded).
fn read_entry(
    reader: &mut Reader<impl Read>,
    length: u64,
    limit: u64,
) -> Result<Vec<u8>, TransferError> {
    if length > limit {
        return Err(TransferError::Invalid(
            "an archive entry is too large".into(),
        ));
    }
    let mut data = vec![0u8; usize::try_from(length).map_err(|e| internal(&e))?];
    reader.read_exact(&mut data)?;
    Ok(data)
}

/// The manifest and rows of an archive (blocking: key derivation, decryption, parsing).
fn read_archive(
    archive: &Path,
    passphrase: &str,
    work: &Path,
) -> Result<(Manifest, TransferTables, Vec<DataFile>), TransferError> {
    let file = std::fs::File::open(archive)?;
    let mut reader = Reader::new(std::io::BufReader::new(file), passphrase)?;
    let mut manifest: Option<Manifest> = None;
    let mut tables: Option<Vec<(String, Vec<TransferRow>)>> = None;
    let mut files = Vec::new();
    while let Some((entry, name, length)) = reader.next_entry()? {
        match entry {
            kind::MANIFEST => {
                let data = read_entry(&mut reader, length, 16 * 1024 * 1024)?;
                let read: Manifest = serde_json::from_slice(&data)
                    .map_err(|e| TransferError::Invalid(format!("manifest: {e}")))?;
                if read.format != FORMAT {
                    return Err(TransferError::Invalid(format!(
                        "archive format {} is not supported",
                        read.format
                    )));
                }
                manifest = Some(read);
            }
            kind::TABLES => {
                let data = read_entry(&mut reader, length, 1024 * 1024 * 1024)?;
                tables = Some(
                    serde_json::from_slice(&data)
                        .map_err(|e| TransferError::Invalid(format!("tables: {e}")))?,
                );
            }
            kind::OBJECT | kind::BACKUP => {
                let path = work.join(files.len().to_string());
                let mut out = std::io::BufWriter::new(private_file(&path)?);
                std::io::copy(&mut (&mut reader).take(length), &mut out)?;
                std::io::Write::flush(&mut out)?;
                files.push(DataFile {
                    kind: entry,
                    name,
                    path,
                });
            }
            _ => {
                // Informational entries (the audit log) are skipped.
                std::io::copy(&mut (&mut reader).take(length), &mut std::io::sink())?;
            }
        }
    }
    Ok((
        manifest.ok_or_else(|| TransferError::Invalid("no manifest".into()))?,
        tables.ok_or_else(|| TransferError::Invalid("no tables".into()))?,
        files,
    ))
}

/// A new file readable by its owner only.
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Imports an archive into `organization`.
///
/// # Errors
///
/// Wrong passphrase, a damaged archive, a tenant or unique name that exists here, or a store
/// failure.
pub async fn import(
    state: &AppState,
    archive: &Path,
    passphrase: &str,
    organization: Uuid,
    importer: Uuid,
    rename: (Option<String>, Option<String>),
) -> Result<Manifest, TransferError> {
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| TransferError::Invalid("the vault is not configured".into()))?;
    let work = WorkDir::new(archive)?;
    let path = archive.to_path_buf();
    let key = passphrase.to_owned();
    let into = work.0.clone();
    let (manifest, tables, files) =
        tokio::task::spawn_blocking(move || read_archive(&path, &key, &into))
            .await
            .map_err(|e| internal(&e))??;
    let mut tables = tables;
    let tenant_matches = tables
        .first()
        .and_then(|(t, rows)| (t == "tenants").then(|| rows.first()).flatten())
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
        == Some(manifest.tenant.to_string().as_str());
    if !tenant_matches {
        return Err(TransferError::Invalid(
            "the archive's tables do not belong to its tenant".into(),
        ));
    }
    convert_sealed(&mut tables, vault, false)?;
    // Another name or slug, when the organization has a tenant of that slug.
    let mut manifest = manifest;
    if let Some(row) = tables.first_mut().and_then(|(_, rows)| rows.first_mut()) {
        if let Some(name) = rename.0 {
            row.insert("name".into(), Value::String(name.clone()));
            manifest.name = name;
        }
        if let Some(slug) = rename.1 {
            row.insert("slug".into(), Value::String(slug.clone()));
            manifest.slug = slug;
        }
    }
    // The tenant row came from the archive: its name and slug are checked like new ones.
    if let Some(row) = tables.first().and_then(|(_, rows)| rows.first()) {
        let name = row.get("name").and_then(Value::as_str).unwrap_or_default();
        let slug = row.get("slug").and_then(Value::as_str).unwrap_or_default();
        if name.trim().is_empty()
            || name.chars().count() > 100
            || name.chars().any(char::is_control)
        {
            return Err(TransferError::Invalid(
                "the tenant name is not valid here; choose one".into(),
            ));
        }
        if !crate::domain::is_valid_slug(slug) {
            return Err(TransferError::Invalid(
                "the tenant slug is not valid here; choose one".into(),
            ));
        }
    }
    manifest.tables = tables
        .iter()
        .map(|(name, rows)| (name.clone(), rows.len()))
        .collect();
    // Data entries are checked against the rows before anything is written.
    let plan = crate::transfer_data::plan(state, &tables, &files)?;
    let exported_at = crate::clock::parse(&manifest.exported_at)
        .map_err(|_| TransferError::Invalid("the export time is not valid".into()))?;
    let entry = AuditEntry::new(
        Some(importer),
        "tenant.import",
        format!("tenant:{}", manifest.tenant),
    )
    .org(organization)
    .tenant(manifest.tenant)
    .after(serde_json::json!({
        "name": manifest.name,
        "exported_at": manifest.exported_at,
        "tables": manifest.tables,
    }));
    state
        .transfer
        .import_tenant_rows(&tables, organization, importer, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Invalid(message) => TransferError::Invalid(message),
            crate::store::StoreError::Conflict => {
                TransferError::Invalid("the tenant exists already".into())
            }
            other => internal(&other),
        })?;
    if !plan.is_empty() {
        manifest.data =
            crate::transfer_data::import(state, manifest.tenant, &tables, &plan, exported_at)
                .await
                .map_err(|e| {
                    TransferError::Internal(format!(
                        "the tenant was imported, but not all of its data: {e}"
                    ))
                })?;
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sealed values are opened with the source's vault and sealed again with the target's.
    #[test]
    fn secrets_move_between_vaults() {
        let source = opngw_pki::vault::Vault::from_key(&[1; 32]).unwrap();
        let target = opngw_pki::vault::Vault::from_key(&[2; 32]).unwrap();
        let sealed = source.seal("storage-bucket:b1", b"data key").unwrap();
        let row: TransferRow = serde_json::from_value(serde_json::json!({
            "id": "b1", "name": "media", "sealed_key": transfer_blob(&sealed)
        }))
        .unwrap();
        let mut tables = vec![("storage_buckets".to_owned(), vec![row])];
        convert_sealed(&mut tables, &source, true).unwrap();
        assert!(tables[0].1[0]["sealed_key"].get("$s").is_some());
        convert_sealed(&mut tables, &target, false).unwrap();
        let resealed = transfer_blob_bytes(&tables[0].1[0]["sealed_key"]).unwrap();
        assert_eq!(
            target.open("storage-bucket:b1", &resealed).unwrap(),
            b"data key"
        );
        assert!(source.open("storage-bucket:b1", &resealed).is_err());
    }

    #[test]
    fn contexts_are_filled_from_rows() {
        let row: TransferRow = serde_json::from_value(serde_json::json!({
            "application_id": "a", "environment": "production", "name": "db-url"
        }))
        .unwrap();
        assert_eq!(
            context(
                "application-secret:{application_id}:{environment}:{name}",
                &row
            )
            .unwrap(),
            "application-secret:a:production:db-url"
        );
        assert!(context("x:{missing}", &row).is_err());
    }
}
