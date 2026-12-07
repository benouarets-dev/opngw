//! Pipelines as tables (ADR-0159): streams receive records over the HTTP ingest endpoint, which
//! stages them in the sink's bucket; the roller runs each pipeline's SQL over a batch on SQLite
//! and writes the result as a JSON or Parquet file into the sink.

pub mod batch;
pub mod catalog;
pub mod files;
pub mod iceberg;
pub mod roller;
pub mod schema;
pub mod sql;

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::BodyExt;
use uuid::Uuid;

use crate::api::AppState;
use crate::bucket_objects::{BucketClient, ObjectError};
use crate::store::pipelines::PipelinesDb;

/// Largest ingest request.
pub const MAX_INGEST: usize = 5 * 1024 * 1024;
/// Largest staged object or file read back into memory.
pub const MAX_READ: usize = 128 * 1024 * 1024;
/// Most bytes of staged records one roll takes.
pub const MAX_ROLL_BYTES: u64 = 64 * 1024 * 1024;
/// Most staged objects one roll takes.
pub const MAX_ROLL_OBJECTS: usize = 1000;
/// Prefix of everything the pipelines keep in a bucket besides the files.
pub const STAGING: &str = "__pipelines";

/// Why the pipelines cannot reach the object storage.
#[derive(Debug, thiserror::Error)]
pub enum Unavailable {
    #[error("the store has no pipeline tables")]
    NoStore,
    #[error("the pipelines need [hosting] backup_endpoint (the object storage)")]
    NoStorage,
    #[error("the vault is not configured")]
    NoVault,
    #[error("{0}")]
    Failed(String),
}

impl From<ObjectError> for Unavailable {
    fn from(e: ObjectError) -> Self {
        Self::Failed(format!("the object storage failed: {e}"))
    }
}

/// The pipeline tables.
///
/// # Errors
///
/// The store has none.
pub fn db(state: &AppState) -> Result<PipelinesDb, Unavailable> {
    state.storage.pipelines().ok_or(Unavailable::NoStore)
}

/// A client of the tenant's buckets (its console key, ADR-0105).
///
/// # Errors
///
/// No object storage or vault is configured, or the key cannot be read.
pub async fn bucket_client(state: &AppState, tenant: Uuid) -> Result<BucketClient, Unavailable> {
    let endpoint = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
        .ok_or(Unavailable::NoStorage)?;
    let vault = state.vault.as_deref().ok_or(Unavailable::NoVault)?;
    let (key, secret) = crate::storage::console_credentials(&*state.storage, vault, tenant)
        .await
        .map_err(Unavailable::Failed)?;
    BucketClient::new(&endpoint, key, secret).map_err(Unavailable::Failed)
}

/// Whether the tenant has a bucket of that name.
///
/// # Errors
///
/// The store failed.
pub async fn bucket_exists(state: &AppState, tenant: Uuid, name: &str) -> Result<bool, String> {
    let (list, _) = state
        .storage
        .storage_buckets(tenant, name, 0, 200)
        .await
        .map_err(|e| e.to_string())?;
    Ok(list.iter().any(|b| b.name == name))
}

/// Reads an object whole (at most [`MAX_READ`] bytes); `None` when it does not exist.
///
/// # Errors
///
/// The object storage failed or the object is larger.
pub async fn read_object(
    client: &BucketClient,
    bucket: &str,
    key: &str,
) -> Result<Option<Bytes>, Unavailable> {
    let Some(response) = client.get(bucket, key).await? else {
        return Ok(None);
    };
    let body = http_body_util::Limited::new(response.into_body(), MAX_READ)
        .collect()
        .await
        .map_err(|e| Unavailable::Failed(format!("reading {key}: {e}")))?;
    Ok(Some(body.to_bytes()))
}

/// A new id: a UUIDv7 as 32 lower-case hex digits.
#[must_use]
pub fn new_id() -> String {
    Uuid::now_v7().simple().to_string()
}

/// Whether a name is a SQL identifier (`[A-Za-z_][A-Za-z0-9_]*`, at most 128 characters).
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 128
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The staging prefix of a pipeline: `__pipelines/<pipeline id>/incoming/`.
#[must_use]
pub fn incoming_prefix(pipeline: &str) -> String {
    format!("{STAGING}/{pipeline}/incoming/")
}

/// Spawns the roller (ADR-0159 §4).
pub fn spawn(
    state: &Arc<AppState>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(roller::run(Arc::clone(state), stop))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sql_identifiers() {
        assert!(valid_name("events"));
        assert!(valid_name("_a1"));
        assert!(!valid_name("1a"));
        assert!(!valid_name("a-b"));
        assert!(!valid_name(""));
        assert!(!valid_name(&"a".repeat(129)));
    }
}
