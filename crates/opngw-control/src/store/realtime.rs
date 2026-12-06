//! Realtime (ADR-0154): the TURN master, TURN keys, revoked credentials and usage.

use serde::Serialize;
use sqlx::FromRow;

use crate::store::db::{Db, Tx};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::append_audit;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A TURN key (without its token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnKey {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Option<Uuid>,
    /// Set for the key of an environment's `realtime` binding.
    pub environment: Option<String>,
    pub name: String,
    pub token_hash: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct KeyRow {
    id: String,
    tenant_id: String,
    application_id: Option<String>,
    environment: Option<String>,
    name: String,
    token_hash: Vec<u8>,
    created_at: String,
    updated_at: String,
}

const KEY_COLUMNS: &str =
    "id, tenant_id, application_id, environment, name, token_hash, created_at, updated_at";

fn uuid(text: &str) -> StoreResult<Uuid> {
    text.parse()
        .map_err(|e| StoreError::Corrupt(format!("realtime id {text}: {e}")))
}

impl KeyRow {
    fn into_key(self) -> StoreResult<TurnKey> {
        Ok(TurnKey {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            application_id: self.application_id.as_deref().map(uuid).transpose()?,
            environment: self.environment,
            name: self.name,
            token_hash: self.token_hash,
            created_at: super::sqlite::ts(&self.created_at)?,
            updated_at: super::sqlite::ts(&self.updated_at)?,
        })
    }
}

/// Realtime use of one subject on one day, as reported by nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeUsageCount {
    pub tenant: String,
    pub day: String,
    /// `turn` (ADR-0154) or `sfu` (ADR-0155).
    pub kind: &'static str,
    pub subject: String,
    pub count: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub seconds: u64,
}

/// Stored realtime use of one subject on one day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, FromRow, utoipa::ToSchema)]
pub struct RealtimeUsageDay {
    pub day: String,
    pub kind: String,
    pub subject: String,
    /// Allocations (`turn`) or sessions (`sfu`).
    pub count: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub seconds: i64,
}

/// The TURN master's id and sealed value, if created.
pub(super) async fn master(pool: &Db) -> StoreResult<Option<(String, Vec<u8>)>> {
    Ok(sqlx::query_as(
        "SELECT turn_secret_id, sealed_turn_master FROM realtime_settings WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?)
}

/// Stores the TURN master unless one exists; answers the one in effect.
pub(super) async fn ensure_master(
    pool: &Db,
    secret_id: &str,
    sealed: &[u8],
) -> StoreResult<(String, Vec<u8>)> {
    sqlx::query(
        "INSERT INTO realtime_settings (id, turn_secret_id, sealed_turn_master, created_at) \
         VALUES (1, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
    )
    .bind(secret_id)
    .bind(sealed)
    .bind(clock::format(clock::now()))
    .execute(pool)
    .await?;
    master(pool)
        .await?
        .ok_or_else(|| StoreError::Corrupt("realtime settings missing".into()))
}

/// The tenant's keys, newest first, and how many there are.
pub(super) async fn keys(
    pool: &Db,
    tenant: Uuid,
    offset: i64,
    limit: i64,
) -> StoreResult<(Vec<TurnKey>, i64)> {
    let rows: Vec<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM realtime_turn_keys WHERE tenant_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    )))
    .bind(tenant.to_string())
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM realtime_turn_keys WHERE tenant_id = ?")
            .bind(tenant.to_string())
            .fetch_one(pool)
            .await?;
    Ok((
        rows.into_iter()
            .map(KeyRow::into_key)
            .collect::<StoreResult<_>>()?,
        total,
    ))
}

/// One key by id (of any tenant).
pub(super) async fn key(pool: &Db, id: Uuid) -> StoreResult<Option<TurnKey>> {
    let row: Option<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM realtime_turn_keys WHERE id = ?"
    )))
    .bind(id.to_string())
    .fetch_optional(pool)
    .await?;
    row.map(KeyRow::into_key).transpose()
}

/// The key of an environment's `realtime` binding.
pub(super) async fn environment_key(
    pool: &Db,
    application: Uuid,
    environment: &str,
) -> StoreResult<Option<TurnKey>> {
    let row: Option<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM realtime_turn_keys WHERE application_id = ? AND environment = ?"
    )))
    .bind(application.to_string())
    .bind(environment)
    .fetch_optional(pool)
    .await?;
    row.map(KeyRow::into_key).transpose()
}

/// Stores a new key.
pub(super) async fn create_key(
    pool: &Db,
    key: &TurnKey,
    audit: Option<AuditEntry>,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO realtime_turn_keys ({KEY_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(key.id.to_string())
    .bind(key.tenant_id.to_string())
    .bind(key.application_id.map(|a| a.to_string()))
    .bind(&key.environment)
    .bind(&key.name)
    .bind(&key.token_hash)
    .bind(clock::format(key.created_at))
    .bind(clock::format(key.updated_at))
    .execute(&mut *tx)
    .await?;
    if let Some(audit) = audit {
        append_audit(&mut tx, audit).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Renames a key.
pub(super) async fn rename_key(
    pool: &Db,
    (tenant, id): (Uuid, Uuid),
    name: &str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query(
        "UPDATE realtime_turn_keys SET name = ?, updated_at = ? WHERE id = ? AND tenant_id = ?",
    )
    .bind(name)
    .bind(clock::format(clock::now()))
    .bind(id.to_string())
    .bind(tenant.to_string())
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

/// Deletes a key: its credentials end with the next snapshot.
pub(super) async fn delete_key(
    pool: &Db,
    (tenant, id): (Uuid, Uuid),
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query("DELETE FROM realtime_turn_keys WHERE id = ? AND tenant_id = ?")
        .bind(id.to_string())
        .bind(tenant.to_string())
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

/// Revokes a credential until it expires; expired revocations are removed.
pub(super) async fn revoke(pool: &Db, key: Uuid, username: &str, expires: i64) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query("DELETE FROM realtime_turn_revoked WHERE expires_at <= ?")
        .bind(clock::now().unix_timestamp())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO realtime_turn_revoked (username, key_id, expires_at) VALUES (?, ?, ?) \
         ON CONFLICT (username) DO NOTHING",
    )
    .bind(username)
    .bind(key.to_string())
    .bind(expires)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The snapshot's TURN section: `None` without a master or without keys.
pub(super) async fn snapshot(tx: &mut Tx) -> StoreResult<Option<opngw_core::turn::TurnSnapshot>> {
    let master: Option<String> =
        sqlx::query_scalar("SELECT turn_secret_id FROM realtime_settings WHERE id = 1")
            .fetch_optional(&mut **tx)
            .await?;
    let Some(secret_id) = master else {
        return Ok(None);
    };
    let keys: Vec<(String, String)> =
        sqlx::query_as("SELECT id, tenant_id FROM realtime_turn_keys ORDER BY id")
            .fetch_all(&mut **tx)
            .await?;
    if keys.is_empty() {
        return Ok(None);
    }
    let revoked: Vec<(String, i64)> = sqlx::query_as(
        "SELECT username, expires_at FROM realtime_turn_revoked WHERE expires_at > ? ORDER BY username",
    )
    .bind(clock::now().unix_timestamp())
    .fetch_all(&mut **tx)
    .await?;
    Ok(Some(opngw_core::turn::TurnSnapshot {
        realm: crate::realtime::REALM.to_owned(),
        secret_id,
        keys: keys
            .into_iter()
            .map(|(uid, tenant)| opngw_core::turn::TurnKey { uid, tenant })
            .collect(),
        revoked: revoked
            .into_iter()
            .map(|(username, expires)| opngw_core::turn::TurnRevoked { username, expires })
            .collect(),
        media_peers: Vec::new(),
    }))
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Adds reported use (unknown tenants are skipped).
pub(super) async fn add_usage(pool: &Db, entries: &[RealtimeUsageCount]) -> StoreResult<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut tx = pool.begin_write().await?;
    for e in entries {
        sqlx::query(
            "INSERT INTO realtime_usage (tenant_id, day, kind, subject, count, bytes_in, bytes_out, seconds) \
             SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?) \
             ON CONFLICT (tenant_id, day, kind, subject) DO UPDATE SET \
             count = realtime_usage.count + excluded.count, \
             bytes_in = realtime_usage.bytes_in + excluded.bytes_in, \
             bytes_out = realtime_usage.bytes_out + excluded.bytes_out, \
             seconds = realtime_usage.seconds + excluded.seconds",
        )
        .bind(&e.tenant)
        .bind(&e.day)
        .bind(e.kind)
        .bind(&e.subject)
        .bind(int(e.count))
        .bind(int(e.bytes_in))
        .bind(int(e.bytes_out))
        .bind(int(e.seconds))
        .bind(&e.tenant)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The tenant's use from day `since` on, by day, kind and subject.
pub(super) async fn usage(
    pool: &Db,
    tenant: Uuid,
    since: &str,
) -> StoreResult<Vec<RealtimeUsageDay>> {
    Ok(sqlx::query_as(
        "SELECT day, kind, subject, count, bytes_in, bytes_out, seconds FROM realtime_usage \
         WHERE tenant_id = ? AND day >= ? ORDER BY day, kind, subject",
    )
    .bind(tenant.to_string())
    .bind(since)
    .fetch_all(pool)
    .await?)
}

/// A realtime app of the SFU (ADR-0155), without its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeApp {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// With `environment`: the app of that environment's `realtime` binding.
    pub application_id: Option<Uuid>,
    pub environment: Option<String>,
    pub name: String,
    pub secret_hash: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct AppRow {
    id: String,
    tenant_id: String,
    application_id: Option<String>,
    environment: Option<String>,
    name: String,
    secret_hash: Vec<u8>,
    created_at: String,
    updated_at: String,
}

impl AppRow {
    fn into_app(self) -> StoreResult<RealtimeApp> {
        Ok(RealtimeApp {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            application_id: self.application_id.as_deref().map(uuid).transpose()?,
            environment: self.environment,
            name: self.name,
            secret_hash: self.secret_hash,
            created_at: super::sqlite::ts(&self.created_at)?,
            updated_at: super::sqlite::ts(&self.updated_at)?,
        })
    }
}

const APP_COLUMNS: &str =
    "id, tenant_id, application_id, environment, name, secret_hash, created_at, updated_at";

/// The tenant's apps, newest first, and how many there are.
pub(super) async fn apps(
    pool: &Db,
    tenant: Uuid,
    offset: i64,
    limit: i64,
) -> StoreResult<(Vec<RealtimeApp>, i64)> {
    let rows: Vec<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {APP_COLUMNS} FROM realtime_apps WHERE tenant_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    )))
    .bind(tenant.to_string())
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM realtime_apps WHERE tenant_id = ?")
        .bind(tenant.to_string())
        .fetch_one(pool)
        .await?;
    Ok((
        rows.into_iter()
            .map(AppRow::into_app)
            .collect::<StoreResult<_>>()?,
        total,
    ))
}

/// One app by id (of any tenant).
pub(super) async fn app(pool: &Db, id: Uuid) -> StoreResult<Option<RealtimeApp>> {
    let row: Option<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {APP_COLUMNS} FROM realtime_apps WHERE id = ?"
    )))
    .bind(id.to_string())
    .fetch_optional(pool)
    .await?;
    row.map(AppRow::into_app).transpose()
}

/// The app of an environment's `realtime` binding.
pub(super) async fn environment_app(
    pool: &Db,
    application: Uuid,
    environment: &str,
) -> StoreResult<Option<RealtimeApp>> {
    let row: Option<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {APP_COLUMNS} FROM realtime_apps WHERE application_id = ? AND environment = ?"
    )))
    .bind(application.to_string())
    .bind(environment)
    .fetch_optional(pool)
    .await?;
    row.map(AppRow::into_app).transpose()
}

/// Stores a new app.
pub(super) async fn create_app(pool: &Db, app: &RealtimeApp, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO realtime_apps ({APP_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(app.id.to_string())
    .bind(app.tenant_id.to_string())
    .bind(app.application_id.map(|a| a.to_string()))
    .bind(&app.environment)
    .bind(&app.name)
    .bind(&app.secret_hash)
    .bind(clock::format(app.created_at))
    .bind(clock::format(app.updated_at))
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Renames an app.
pub(super) async fn rename_app(
    pool: &Db,
    (tenant, id): (Uuid, Uuid),
    name: &str,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query(
        "UPDATE realtime_apps SET name = ?, updated_at = ? WHERE id = ? AND tenant_id = ?",
    )
    .bind(name)
    .bind(clock::format(clock::now()))
    .bind(id.to_string())
    .bind(tenant.to_string())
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

/// Deletes an app.
pub(super) async fn delete_app(
    pool: &Db,
    (tenant, id): (Uuid, Uuid),
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let n = sqlx::query("DELETE FROM realtime_apps WHERE id = ? AND tenant_id = ?")
        .bind(id.to_string())
        .bind(tenant.to_string())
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
