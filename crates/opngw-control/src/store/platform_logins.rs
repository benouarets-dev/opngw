//! Logins of the command line tool on the platform surface (ADR-0089 addendum 2026-12-08). Only
//! the hash of a token is stored; ending a login is always recorded in the audit log.

use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::db::Db;
use super::sqlite::{append_audit, ts, uuid};
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A platform login of the command line tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformLogin {
    pub id: Uuid,
    /// SHA-256 of `opngw_pt_…`.
    pub token_hash: Vec<u8>,
    /// The platform admin.
    pub user_id: Uuid,
    /// Client label, e.g. `opngw cli`.
    pub client: String,
    /// Host name the device reported.
    pub device_host: Option<String>,
    /// Address the device asked from.
    pub device_ip: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
    /// End unless used (moved on with each use, never past `max_expires_at`).
    pub expires_at: OffsetDateTime,
    /// End at the latest.
    pub max_expires_at: OffsetDateTime,
}

#[derive(FromRow)]
struct Row {
    id: String,
    token_hash: Vec<u8>,
    user_id: String,
    client: String,
    device_host: Option<String>,
    device_ip: Option<String>,
    created_at: String,
    last_used_at: Option<String>,
    expires_at: String,
    max_expires_at: String,
}

impl Row {
    fn into_login(self) -> StoreResult<PlatformLogin> {
        Ok(PlatformLogin {
            id: uuid(&self.id)?,
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            client: self.client,
            device_host: self.device_host,
            device_ip: self.device_ip,
            created_at: ts(&self.created_at)?,
            last_used_at: self.last_used_at.as_deref().map(ts).transpose()?,
            expires_at: ts(&self.expires_at)?,
            max_expires_at: ts(&self.max_expires_at)?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, token_hash, user_id, client, device_host, device_ip, created_at, last_used_at, \
         expires_at, max_expires_at"
    };
}

pub(super) async fn create(pool: &Db, login: &PlatformLogin, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(concat!(
        "INSERT INTO platform_logins (",
        columns!(),
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(login.id.to_string())
    .bind(&login.token_hash)
    .bind(login.user_id.to_string())
    .bind(&login.client)
    .bind(login.device_host.as_deref())
    .bind(login.device_ip.as_deref())
    .bind(clock::format(login.created_at))
    .bind(login.last_used_at.map(clock::format))
    .bind(clock::format(login.expires_at))
    .bind(clock::format(login.max_expires_at))
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn by_hash(pool: &Db, token_hash: &[u8]) -> StoreResult<Option<PlatformLogin>> {
    let row: Option<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM platform_logins WHERE token_hash = ?"
    ))
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;
    row.map(Row::into_login).transpose()
}

pub(super) async fn of_user(pool: &Db, user: Uuid) -> StoreResult<Vec<PlatformLogin>> {
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM platform_logins WHERE user_id = ? ORDER BY created_at DESC, id"
    ))
    .bind(user.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(Row::into_login).collect()
}

pub(super) async fn touch(
    pool: &Db,
    id: Uuid,
    at: OffsetDateTime,
    expires_at: OffsetDateTime,
) -> StoreResult<()> {
    sqlx::query("UPDATE platform_logins SET last_used_at = ?, expires_at = ? WHERE id = ?")
        .bind(clock::format(at))
        .bind(clock::format(expires_at))
        .bind(id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Ends one login of `user`; `NotFound` when it is not theirs or gone.
pub(super) async fn delete(pool: &Db, user: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let removed = sqlx::query("DELETE FROM platform_logins WHERE id = ? AND user_id = ?")
        .bind(id.to_string())
        .bind(user.to_string())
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

/// Ends every login of `user` (the platform admin role went), each recorded as
/// `platform_login.revoke` with the device; returns how many.
pub(super) async fn delete_all(pool: &Db, user: Uuid, actor: Option<Uuid>) -> StoreResult<u64> {
    let mut tx = pool.begin_write().await?;
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM platform_logins WHERE user_id = ?"
    ))
    .bind(user.to_string())
    .fetch_all(&mut *tx)
    .await?;
    let logins = rows
        .into_iter()
        .map(Row::into_login)
        .collect::<StoreResult<Vec<_>>>()?;
    sqlx::query("DELETE FROM platform_logins WHERE user_id = ?")
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?;
    for login in &logins {
        let entry = AuditEntry::new(
            actor,
            "platform_login.revoke",
            format!("platform-login:{}", login.id),
        )
        .before(serde_json::json!({
            "login": login.id,
            "client": login.client,
            "host": login.device_host,
            "ip": login.device_ip,
        }))
        .after(serde_json::json!({ "reason": "platform_admin_revoked" }));
        append_audit(&mut tx, entry).await?;
    }
    tx.commit().await?;
    Ok(logins.len() as u64)
}
