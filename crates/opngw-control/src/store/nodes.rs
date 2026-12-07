//! Nodes, setup keys and node token rotation (PLAN §6.5) – SQLite implementation.

use crate::store::db::Db;
use opngw_core::NodeRole;
use sqlx::FromRow;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, ts, uuid};
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::gateway::{Node, SetupKey};

/// Columns of [`NodeRow`].
macro_rules! node_columns {
    () => {
        "id, name, role, created_at, last_seen_at, software_version, reported_version, \
         report_ok, report_error, region, approved, rotate_requested, token_issued_at"
    };
}
pub(super) use node_columns;

#[derive(FromRow)]
pub(super) struct NodeRow {
    id: String,
    name: String,
    role: String,
    created_at: String,
    last_seen_at: Option<String>,
    software_version: Option<String>,
    reported_version: Option<i64>,
    #[sqlx(try_from = "crate::store::db::OptFlag")]
    report_ok: Option<bool>,
    report_error: Option<String>,
    region: Option<String>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    approved: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    rotate_requested: bool,
    token_issued_at: Option<String>,
}

impl NodeRow {
    pub(super) fn into_node(self) -> StoreResult<Node> {
        let created_at = ts(&self.created_at)?;
        Ok(Node {
            id: uuid(&self.id)?,
            role: NodeRole::parse(&self.role)
                .ok_or_else(|| StoreError::Corrupt(format!("role {}", self.role)))?,
            name: self.name,
            created_at,
            last_seen_at: opt_ts(self.last_seen_at.as_deref())?,
            software_version: self.software_version,
            reported_version: self.reported_version,
            report_ok: self.report_ok,
            report_error: self.report_error,
            region: self.region,
            approved: self.approved,
            rotate_requested: self.rotate_requested,
            // Nodes from before rotation existed: their token dates from the registration.
            token_issued_at: opt_ts(self.token_issued_at.as_deref())?.unwrap_or(created_at),
        })
    }
}

/// Resolves a node token. The first use of a rotated token replaces the previous one.
///
/// Every request of every node comes through here, so the common case (the current token) only
/// reads: a write would contend for SQLite's single write lock on each call (TST 2026-12-06,
/// `database is locked` while a slow disk stalled a writer).
pub(super) async fn by_token(pool: &Db, token_hash: &[u8]) -> StoreResult<Option<Node>> {
    if let Some(row) = with_token(pool, token_hash).await? {
        return row.into_node().map(Some);
    }
    let rotated: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM nodes WHERE next_token_hash = ?")
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;
    if rotated.is_none() {
        return Ok(None);
    }
    sqlx::query(
        "UPDATE nodes SET token_hash = next_token_hash, next_token_hash = NULL, \
         token_issued_at = ? WHERE next_token_hash = ?",
    )
    .bind(clock::format(clock::now()))
    .bind(token_hash)
    .execute(pool)
    .await?;
    with_token(pool, token_hash)
        .await?
        .map(NodeRow::into_node)
        .transpose()
}

async fn with_token(pool: &Db, token_hash: &[u8]) -> StoreResult<Option<NodeRow>> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        node_columns!(),
        " FROM nodes WHERE token_hash = ?"
    ))
    .bind(token_hash)
    .fetch_optional(pool)
    .await?)
}

#[derive(FromRow)]
struct SetupKeyRow {
    id: String,
    name: String,
    role: String,
    region: Option<String>,
    expires_at: String,
    max_uses: i64,
    uses: i64,
    #[sqlx(try_from = "crate::store::db::Flag")]
    requires_approval: bool,
    revoked_at: Option<String>,
    created_at: String,
}

impl SetupKeyRow {
    fn into_key(self) -> StoreResult<SetupKey> {
        Ok(SetupKey {
            id: uuid(&self.id)?,
            role: NodeRole::parse(&self.role)
                .ok_or_else(|| StoreError::Corrupt(format!("role {}", self.role)))?,
            name: self.name,
            region: self.region,
            expires_at: ts(&self.expires_at)?,
            max_uses: self.max_uses,
            uses: self.uses,
            requires_approval: self.requires_approval,
            revoked_at: opt_ts(self.revoked_at.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

macro_rules! setup_key_columns {
    () => {
        "id, name, role, region, expires_at, max_uses, uses, requires_approval, revoked_at, \
         created_at"
    };
}

pub(super) async fn setup_keys(pool: &Db) -> StoreResult<Vec<SetupKey>> {
    let rows: Vec<SetupKeyRow> = sqlx::query_as(concat!(
        "SELECT ",
        setup_key_columns!(),
        " FROM setup_keys ORDER BY created_at DESC"
    ))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(SetupKeyRow::into_key).collect()
}

pub(super) async fn create_setup_key(
    pool: &Db,
    key: &SetupKey,
    secret_hash: &[u8],
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(
        "INSERT INTO setup_keys (id, name, role, region, secret_hash, expires_at, max_uses, \
         requires_approval, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(key.id.to_string())
    .bind(&key.name)
    .bind(key.role.as_str())
    .bind(key.region.as_deref())
    .bind(secret_hash)
    .bind(clock::format(key.expires_at))
    .bind(key.max_uses)
    .bind(key.requires_approval)
    .bind(clock::format(key.created_at))
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn revoke_setup_key(pool: &Db, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query("UPDATE setup_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?")
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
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

pub(super) async fn join(
    pool: &Db,
    secret_hash: &[u8],
    name: &str,
    token_hash: &[u8],
) -> StoreResult<Option<Node>> {
    let now = clock::now();
    let mut tx = pool.begin_write().await?;
    let row: Option<SetupKeyRow> = sqlx::query_as(concat!(
        "SELECT ",
        setup_key_columns!(),
        " FROM setup_keys WHERE secret_hash = ?"
    ))
    .bind(secret_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(key) = row.map(SetupKeyRow::into_key).transpose()? else {
        return Ok(None);
    };
    if !key.usable(now) {
        return Ok(None);
    }
    sqlx::query("UPDATE setup_keys SET uses = uses + 1 WHERE id = ?")
        .bind(key.id.to_string())
        .execute(&mut *tx)
        .await?;
    let id = Uuid::now_v7();
    let taken: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
        "SELECT EXISTS (SELECT 1 FROM nodes WHERE name = ?)",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await?
    .0;
    // Replicas often share a name prefix; the id's random tail keeps them apart.
    let name = if taken {
        let suffix = id.simple().to_string();
        let base: String = name.chars().take(56).collect();
        format!(
            "{}-{}",
            base.trim_end_matches('-'),
            &suffix[suffix.len() - 6..]
        )
    } else {
        name.to_owned()
    };
    let node = Node {
        id,
        name,
        role: key.role,
        created_at: now,
        last_seen_at: None,
        software_version: None,
        reported_version: None,
        report_ok: None,
        report_error: None,
        region: key.region.clone(),
        approved: !key.requires_approval,
        rotate_requested: false,
        token_issued_at: now,
    };
    sqlx::query(
        "INSERT INTO nodes (id, name, role, token_hash, created_at, token_issued_at, region, \
         approved, setup_key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(node.id.to_string())
    .bind(&node.name)
    .bind(node.role.as_str())
    .bind(token_hash)
    .bind(clock::format(now))
    .bind(clock::format(now))
    .bind(node.region.as_deref())
    .bind(node.approved)
    .bind(key.id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?;
    let audit = AuditEntry::new(None, "node.join", format!("node:{}", node.id))
        .after(serde_json::json!({ "node": &node, "setup_key": key.id }));
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(Some(node))
}

/// Runs a single-node update (`query` binds the id) with its audit entry.
pub(super) async fn flag(
    pool: &Db,
    id: Uuid,
    query: &'static str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query(query)
        .bind(id.to_string())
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
