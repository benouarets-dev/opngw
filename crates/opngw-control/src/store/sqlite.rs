//! SQL implementation of [`Store`] on SQLite (WAL mode, default) or PostgreSQL (ADR-0150).

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::any::AnyPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions as _, Connection as _, Executor as _, FromRow};
use time::OffsetDateTime;
use uuid::Uuid;

use super::db::{Db, Engine, Tx};
use super::{
    AuditCheckpoint, AuditFilter, AuditScope, Bootstrap, Invitation, ManagementToken, Session,
    Store, StoreError, StoreResult, StoredPasskey,
};
use crate::audit::{self, AuditEntry, AuditRecord, StoredHashInput};
use crate::clock;
use crate::domain::{
    OrgMembership, OrgRole, Organization, Tenant, TenantMembership, TenantRole, User,
};

/// How long a SQLite statement waits for the write lock before failing with `database is
/// locked`. Generous: on a host whose disk stalls (a single fsync took 41 s on TST, 2026-12-06)
/// the writer holding the lock is slow, not stuck, and a wait beats a 500.
const BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// Settings of every pooled SQLite connection (the URL carries none of them).
const BUSY_PRAGMAS: &str =
    "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 30000";

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");
static PG_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

/// Oldest supported PostgreSQL server (`server_version_num`).
const MIN_POSTGRES: i64 = 140_000;

/// SQL-backed store (SQLite or PostgreSQL, chosen by the URL scheme).
#[derive(Debug, Clone)]
pub struct SqlStore {
    pub(super) pool: Db,
}

/// The store's historical name; SQLite is no longer the only engine.
pub type SqliteStore = SqlStore;

impl SqlStore {
    /// Opens (or creates) the database and runs pending migrations. `sqlite:` URLs open SQLite,
    /// `postgres://`/`postgresql://` PostgreSQL (16 connections).
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened or migrated.
    pub async fn open(url: &str) -> StoreResult<Self> {
        Self::open_with(url, 16).await
    }

    /// [`Self::open`] with the size of the PostgreSQL pool.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened or migrated.
    pub async fn open_with(url: &str, max_connections: u32) -> StoreResult<Self> {
        sqlx::any::install_default_drivers();
        let engine = Engine::of_url(url).ok_or_else(|| {
            StoreError::Invalid(
                "database url must start with sqlite:, postgres:// or postgresql://".into(),
            )
        })?;
        let pool = match engine {
            Engine::Sqlite => {
                // Create the file and switch it to WAL once (persistent) with the native driver.
                let options = SqliteConnectOptions::from_str(url)?
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .foreign_keys(true)
                    .busy_timeout(BUSY_TIMEOUT);
                // In-memory databases exist per connection; tests use a single one.
                let memory = url.contains(":memory:");
                if !memory {
                    options.connect().await?.close().await?;
                }
                AnyPoolOptions::new()
                    .max_connections(if memory { 1 } else { 8 })
                    .after_connect(|conn, _| {
                        Box::pin(async move {
                            conn.execute(BUSY_PRAGMAS).await?;
                            Ok(())
                        })
                    })
                    .connect(url)
                    .await?
            }
            Engine::Postgres => {
                let pool = AnyPoolOptions::new()
                    .max_connections(max_connections.max(2))
                    .connect(&postgres_url(url)?)
                    .await?;
                let version: String = sqlx::query_scalar("SHOW server_version_num")
                    .fetch_one(&pool)
                    .await?;
                if version.trim().parse::<i64>().unwrap_or(0) < MIN_POSTGRES {
                    return Err(StoreError::Invalid(format!(
                        "PostgreSQL {version} is too old; opngw needs PostgreSQL 14 or newer"
                    )));
                }
                pool
            }
        };
        let db = Db::new(pool, engine);
        db.install_compat().await?;
        let migrator = match engine {
            Engine::Sqlite => &MIGRATOR,
            Engine::Postgres => &PG_MIGRATOR,
        };
        migrator.run(db.any()).await.map_err(sqlx::Error::from)?;
        super::email_service::adopt_legacy_suppressions(&db).await?;
        Ok(Self { pool: db })
    }

    /// A fresh, empty store for tests: SQLite in memory, or a new database
    /// `opngw_test_<uuid>` on the PostgreSQL server of `OPNGW_TEST_POSTGRES_URL` when that is set
    /// (ADR-0150 §6; `scripts/check.sh` drops those databases after the run).
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be created, opened or migrated.
    #[doc(hidden)]
    pub async fn open_for_tests() -> StoreResult<Self> {
        let Ok(admin) = std::env::var("OPNGW_TEST_POSTGRES_URL") else {
            return Self::open("sqlite::memory:").await;
        };
        sqlx::any::install_default_drivers();
        let name = format!("opngw_test_{}", Uuid::now_v7().simple());
        let mut conn = sqlx::AnyConnection::connect(&admin).await?;
        conn.execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await?;
        conn.close().await?;
        let mut url = url::Url::parse(&admin)
            .map_err(|e| StoreError::Invalid(format!("OPNGW_TEST_POSTGRES_URL: {e}")))?;
        url.set_path(&name);
        Self::open_with(url.as_str(), 4).await
    }

    /// The engine behind the store.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        self.pool.engine()
    }

    /// The store's connection pool (maintenance tools such as the migration to PostgreSQL).
    #[must_use]
    pub const fn db(&self) -> &Db {
        &self.pool
    }

    /// Embedded SQLite migrations in order (used by upgrade-path tests).
    #[must_use]
    pub const fn migrations() -> &'static sqlx::migrate::Migrator {
        &MIGRATOR
    }

    /// Embedded PostgreSQL migrations in order (the mirror of [`Self::migrations`]).
    #[must_use]
    pub const fn postgres_migrations() -> &'static sqlx::migrate::Migrator {
        &PG_MIGRATOR
    }

    /// Creates a consistent, standalone backup copy of the database using SQLite `VACUUM INTO`.
    ///
    /// Safe to run while the database is open in WAL mode. Fails with [`StoreError::Conflict`] if
    /// `destination` already exists so existing backups are never overwritten silently.
    ///
    /// # Errors
    ///
    /// Returns an error if `destination` already exists, cannot be represented as UTF-8, or if
    /// SQLite fails to write the backup.
    pub async fn backup(&self, destination: &Path) -> StoreResult<()> {
        if self.engine() != Engine::Sqlite {
            return Err(StoreError::Rejected(
                "backups of a PostgreSQL store are taken with pg_dump or by the database provider",
            ));
        }
        if destination.exists() {
            return Err(StoreError::Conflict);
        }
        if let Some(parent) = destination.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Invalid(format!("{}: {e}", parent.display())))?;
        }
        let target = destination
            .to_str()
            .ok_or_else(|| StoreError::Invalid("backup path must be valid UTF-8".into()))?;
        sqlx::query("VACUUM INTO ?")
            .bind(target)
            .execute(&self.pool)
            .await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| StoreError::Invalid(format!("{}: {e}", destination.display())))?;
        }
        Ok(())
    }

    /// Runs SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] if SQLite reports any structural or foreign-key violation.
    pub async fn integrity_check(&self) -> StoreResult<()> {
        if self.engine() != Engine::Sqlite {
            return Ok(());
        }
        let rows: Vec<(String,)> = sqlx::query_as("PRAGMA integrity_check")
            .fetch_all(&self.pool)
            .await?;
        if rows.len() != 1 || rows[0].0 != "ok" {
            let details: Vec<String> = rows.into_iter().map(|(line,)| line).collect();
            return Err(StoreError::Corrupt(format!(
                "integrity_check failed: {}",
                details.join("; ")
            )));
        }
        let fk_rows: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
            .fetch_all(&self.pool)
            .await?;
        if !fk_rows.is_empty() {
            return Err(StoreError::Corrupt(format!(
                "foreign_key_check failed ({} violations, first in table {:?})",
                fk_rows.len(),
                fk_rows[0].0
            )));
        }
        Ok(())
    }
}

/// Adds `OPNGW_DATABASE_PASSWORD` to a PostgreSQL URL without a password (compose secrets).
///
/// # Errors
///
/// Fails for a URL that cannot be parsed or take a password.
pub fn postgres_url(url: &str) -> StoreResult<String> {
    let Ok(password) = std::env::var("OPNGW_DATABASE_PASSWORD") else {
        return Ok(url.to_owned());
    };
    let mut parsed =
        url::Url::parse(url).map_err(|e| StoreError::Invalid(format!("database url: {e}")))?;
    if parsed.password().is_none() {
        parsed
            .set_password(Some(password.trim()))
            .map_err(|()| StoreError::Invalid("database url cannot take a password".into()))?;
    }
    Ok(parsed.into())
}

// ----------------------------------------------------------------------------- conversions

pub(super) fn uuid(text: &str) -> StoreResult<Uuid> {
    Uuid::parse_str(text).map_err(|e| StoreError::Corrupt(format!("uuid {text:?}: {e}")))
}

pub(super) fn opt_uuid(text: Option<&str>) -> StoreResult<Option<Uuid>> {
    text.map(uuid).transpose()
}

pub(super) fn ts(text: &str) -> StoreResult<OffsetDateTime> {
    clock::parse(text).map_err(|e| StoreError::Corrupt(format!("timestamp {text:?}: {e}")))
}

pub(super) fn opt_ts(text: Option<&str>) -> StoreResult<Option<OffsetDateTime>> {
    text.map(ts).transpose()
}

pub(super) fn map_conflict(err: sqlx::Error) -> StoreError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => StoreError::Conflict,
        sqlx::Error::Database(db) if db.is_foreign_key_violation() => StoreError::NotFound,
        _ => StoreError::Database(err),
    }
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    email: String,
    display_name: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    super_admin: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    platform_admin: bool,
    sso_idp_id: Option<String>,
    created_at: String,
}

#[derive(FromRow)]
struct SessionRow {
    token_hash: Vec<u8>,
    user_id: String,
    expires_at: String,
    last_seen_at: String,
    created_at: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    persistent: bool,
    surface: String,
    mfa: Option<String>,
}

impl SessionRow {
    fn into_session(self) -> StoreResult<Session> {
        Ok(Session {
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            expires_at: ts(&self.expires_at)?,
            last_seen_at: ts(&self.last_seen_at)?,
            created_at: ts(&self.created_at)?,
            persistent: self.persistent,
            surface: crate::domain::Surface::parse(&self.surface).ok_or_else(|| {
                StoreError::Corrupt(format!("session surface {:?}", self.surface))
            })?,
            mfa: self
                .mfa
                .as_deref()
                .map(|m| {
                    super::SessionMfa::parse(m)
                        .ok_or_else(|| StoreError::Corrupt(format!("session mfa {m:?}")))
                })
                .transpose()?,
        })
    }
}

#[derive(FromRow)]
struct ManagementTokenRow {
    id: String,
    token_hash: Vec<u8>,
    user_id: String,
    tenant_id: String,
    name: String,
    scopes: String,
    created_at: String,
    expires_at: String,
    last_used_at: Option<String>,
}

impl ManagementTokenRow {
    fn into_token(self) -> StoreResult<ManagementToken> {
        Ok(ManagementToken {
            id: uuid(&self.id)?,
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            scopes: serde_json::from_str(&self.scopes)
                .map_err(|e| StoreError::Corrupt(format!("token scopes: {e}")))?,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
            last_used_at: self.last_used_at.as_deref().map(ts).transpose()?,
        })
    }
}

#[derive(FromRow)]
struct MemberRow<Role> {
    #[sqlx(flatten)]
    user: UserRow,
    role: Role,
}

impl UserRow {
    fn into_user(self) -> StoreResult<User> {
        Ok(User {
            id: uuid(&self.id)?,
            email: self.email,
            display_name: self.display_name,
            super_admin: self.super_admin,
            platform_admin: self.platform_admin,
            sso_idp_id: opt_uuid(self.sso_idp_id.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

/// Column list of [`UserRow`]; a macro so that queries stay `&'static str` (sqlx rejects
/// dynamically built SQL).
macro_rules! user_columns {
    () => {
        "u.id, u.email, u.display_name, u.super_admin, u.platform_admin, u.sso_idp_id, u.created_at"
    };
}

#[derive(FromRow)]
pub(super) struct OrgRow {
    id: String,
    name: String,
    slug: String,
    created_at: String,
}

impl OrgRow {
    pub(super) fn into_org(self) -> StoreResult<Organization> {
        Ok(Organization {
            id: uuid(&self.id)?,
            name: self.name,
            slug: self.slug,
            created_at: ts(&self.created_at)?,
        })
    }
}

#[derive(FromRow)]
struct TenantRow {
    id: String,
    organization_id: String,
    name: String,
    slug: String,
    region: Option<String>,
    created_at: String,
}

impl TenantRow {
    fn into_tenant(self) -> StoreResult<Tenant> {
        Ok(Tenant {
            id: uuid(&self.id)?,
            organization_id: uuid(&self.organization_id)?,
            name: self.name,
            slug: self.slug,
            region: self.region,
            created_at: ts(&self.created_at)?,
        })
    }
}

#[derive(FromRow)]
struct PasskeyRow {
    id: String,
    user_id: String,
    name: String,
    credential_id: String,
    credential: String,
    created_at: String,
    last_used_at: Option<String>,
}

#[derive(FromRow)]
struct InvitationRow {
    token_hash: Vec<u8>,
    email: String,
    organization_id: String,
    org_role: OrgRole,
    tenant_id: Option<String>,
    tenant_role: Option<TenantRole>,
    invited_by: String,
    created_at: String,
    expires_at: String,
    accepted_at: Option<String>,
}

impl InvitationRow {
    fn into_invitation(self) -> StoreResult<Invitation> {
        Ok(Invitation {
            token_hash: self.token_hash,
            email: self.email,
            organization_id: uuid(&self.organization_id)?,
            org_role: self.org_role,
            tenant_id: opt_uuid(self.tenant_id.as_deref())?,
            tenant_role: self.tenant_role,
            invited_by: uuid(&self.invited_by)?,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
            accepted_at: opt_ts(self.accepted_at.as_deref())?,
        })
    }
}

#[derive(FromRow)]
pub(super) struct AuditRow {
    seq: i64,
    id: String,
    at: String,
    actor_user_id: Option<String>,
    organization_id: Option<String>,
    tenant_id: Option<String>,
    action: String,
    subject: String,
    before: Option<String>,
    after: Option<String>,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
}

/// A stored audit row in the export format (time formatted as it is hashed).
pub(super) fn export_record(r: AuditRow) -> StoreResult<opngw_core::audit::ExportRecord> {
    Ok(opngw_core::audit::ExportRecord {
        seq: r.seq,
        id: r.id,
        at: ts(&r.at)?
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        actor_user_id: r.actor_user_id,
        organization_id: r.organization_id,
        tenant_id: r.tenant_id,
        action: r.action,
        subject: r.subject,
        before: r.before,
        after: r.after,
        prev_hash: audit::hex(&r.prev_hash),
        hash: audit::hex(&r.hash),
    })
}

fn json(text: Option<&str>) -> Option<serde_json::Value> {
    text.and_then(|t| serde_json::from_str(t).ok())
}

// ----------------------------------------------------------------------------- write helpers

/// Appends an audit record. Must run after the transaction's first write, so that the write lock
/// is already held and the chain cannot fork.
pub(super) async fn append_audit(tx: &mut Tx, entry: AuditEntry) -> StoreResult<()> {
    let prev: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?;
    let prev = prev.unwrap_or_else(|| audit::GENESIS.to_vec());
    let (id, at) = (Uuid::now_v7(), clock::now());
    let actor = entry.actor.map(|u| u.to_string());
    let org = entry.organization_id.map(|u| u.to_string());
    let tenant = entry.tenant_id.map(|u| u.to_string());
    let before = entry.before.map(|v| v.to_string());
    let after = entry.after.map(|v| v.to_string());
    let hash = audit::chain_hash(
        &prev,
        id,
        at,
        audit::fields(
            actor.as_deref(),
            org.as_deref(),
            tenant.as_deref(),
            entry.action,
            &entry.subject,
            before.as_deref(),
            after.as_deref(),
        ),
    );
    sqlx::query(
        "INSERT INTO audit_log (id, at, actor_user_id, organization_id, tenant_id, action, subject, \
         before, after, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(clock::format(at))
    .bind(actor)
    .bind(org)
    .bind(tenant)
    .bind(entry.action)
    .bind(entry.subject)
    .bind(before)
    .bind(after)
    .bind(prev)
    .bind(hash.to_vec())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn insert_user(tx: &mut Tx, user: &User) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO users (id, email, display_name, super_admin, platform_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(user.id.to_string())
    .bind(&user.email)
    .bind(&user.display_name)
    .bind(user.super_admin)
    .bind(user.platform_admin || user.super_admin)
    .bind(clock::format(user.created_at))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

async fn insert_passkey(tx: &mut Tx, p: &StoredPasskey) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, name, credential_id, credential, created_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(p.id.to_string())
    .bind(p.user_id.to_string())
    .bind(&p.name)
    .bind(&p.credential_id)
    .bind(&p.credential)
    .bind(clock::format(p.created_at))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

async fn insert_org(tx: &mut Tx, org: &Organization) -> StoreResult<()> {
    sqlx::query("INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)")
        .bind(org.id.to_string())
        .bind(&org.name)
        .bind(&org.slug)
        .bind(clock::format(org.created_at))
        .execute(&mut **tx)
        .await
        .map_err(map_conflict)?;
    Ok(())
}

async fn insert_tenant(tx: &mut Tx, t: &Tenant) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO tenants (id, organization_id, name, slug, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(t.id.to_string())
    .bind(t.organization_id.to_string())
    .bind(&t.name)
    .bind(&t.slug)
    .bind(clock::format(t.created_at))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

pub(super) async fn upsert_org_member(
    tx: &mut Tx,
    org: Uuid,
    user: Uuid,
    role: OrgRole,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO org_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT (organization_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(org.to_string())
    .bind(user.to_string())
    .bind(role)
    .bind(clock::format(clock::now()))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

pub(super) async fn upsert_tenant_member(
    tx: &mut Tx,
    tenant: Uuid,
    user: Uuid,
    role: TenantRole,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(tenant.to_string())
    .bind(user.to_string())
    .bind(role)
    .bind(clock::format(clock::now()))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

async fn current_org_role(tx: &mut Tx, org: Uuid, user: Uuid) -> StoreResult<Option<OrgRole>> {
    Ok(sqlx::query_scalar(
        "SELECT role FROM org_memberships WHERE organization_id = ? AND user_id = ?",
    )
    .bind(org.to_string())
    .bind(user.to_string())
    .fetch_optional(&mut **tx)
    .await?)
}

// ----------------------------------------------------------------------------- Store

#[async_trait]
impl Store for SqliteStore {
    async fn user_count(&self) -> StoreResult<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }

    async fn bootstrap(&self, data: &Bootstrap) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_user(&mut tx, &data.user).await?;
        // Another setup may have won the race between the check and this transaction.
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if users != 1 {
            return Err(StoreError::Rejected("setup has already been completed"));
        }
        insert_passkey(&mut tx, &data.passkey).await?;
        insert_org(&mut tx, &data.organization).await?;
        insert_tenant(&mut tx, &data.tenant).await?;
        upsert_org_member(&mut tx, data.organization.id, data.user.id, OrgRole::Owner).await?;
        let entry = AuditEntry::new(None, "setup.complete", format!("user:{}", data.user.id))
            .org(data.organization.id)
            .tenant(data.tenant.id)
            .after(serde_json::json!({
                "user": data.user.email,
                "organization": data.organization.slug,
                "tenant": data.tenant.slug,
            }));
        append_audit(&mut tx, entry).await?;
        // The token has served its purpose: no setup is possible any more.
        sqlx::query("DELETE FROM setup_token")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn setup_token(&self) -> StoreResult<Option<(Vec<u8>, OffsetDateTime)>> {
        let row: Option<(Vec<u8>, String)> =
            sqlx::query_as("SELECT token_hash, created_at FROM setup_token WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?;
        row.map(|(hash, at)| Ok((hash, ts(&at)?))).transpose()
    }

    async fn replace_setup_token(&self, hash: &[u8]) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if users != 0 {
            return Err(StoreError::Rejected("setup has already been completed"));
        }
        sqlx::query(
            "INSERT INTO setup_token (id, token_hash, created_at) VALUES (1, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET token_hash = excluded.token_hash, \
             created_at = excluded.created_at",
        )
        .bind(hash)
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn user_by_email(&self, email: &str) -> StoreResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users u WHERE u.email = ? AND u.disabled_at IS NULL"
        ))
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        row.map(UserRow::into_user).transpose()
    }

    async fn platform_admins(&self) -> StoreResult<Vec<User>> {
        let rows: Vec<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users u WHERE u.platform_admin = 1 AND u.disabled_at IS NULL \
             ORDER BY u.super_admin DESC, u.created_at"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(UserRow::into_user).collect()
    }

    async fn set_platform_admin(
        &self,
        user: Uuid,
        admin: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE users SET platform_admin = ? WHERE id = ? AND super_admin = 0 AND disabled_at IS NULL",
        )
        .bind(admin)
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Rejected(
                "unknown user, or the super admin (who always stays a platform admin)",
            ));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn transfer_super_admin(
        &self,
        from: Uuid,
        to: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let passkeys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM passkeys p JOIN users u ON u.id = p.user_id \
             WHERE p.user_id = ? AND u.disabled_at IS NULL",
        )
        .bind(to.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if passkeys == 0 || from == to {
            return Err(StoreError::Rejected(
                "the new super admin must be another active account with a passkey",
            ));
        }
        let n = sqlx::query(
            "UPDATE users SET super_admin = 0, platform_admin = 1 WHERE id = ? AND super_admin = 1",
        )
        .bind(from.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Rejected(
                "only the super admin can hand over the role",
            ));
        }
        sqlx::query("UPDATE users SET super_admin = 1, platform_admin = 1 WHERE id = ?")
            .bind(to.to_string())
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn user_with_memberships(
        &self,
        id: Uuid,
    ) -> StoreResult<Option<(User, Vec<OrgMembership>, Vec<TenantMembership>)>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users u WHERE u.id = ? AND u.disabled_at IS NULL"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let Some(user) = row.map(UserRow::into_user).transpose()? else {
            return Ok(None);
        };
        let orgs: Vec<(String, OrgRole)> =
            sqlx::query_as("SELECT organization_id, role FROM org_memberships WHERE user_id = ?")
                .bind(id.to_string())
                .fetch_all(&self.pool)
                .await?;
        let tenants: Vec<(String, String, TenantRole)> = sqlx::query_as(
            "SELECT m.tenant_id, t.organization_id, m.role FROM tenant_memberships m \
             JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = ?",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let orgs = orgs
            .into_iter()
            .map(|(org, role)| {
                Ok(OrgMembership {
                    organization_id: uuid(&org)?,
                    role,
                })
            })
            .collect::<StoreResult<_>>()?;
        let tenants = tenants
            .into_iter()
            .map(|(tenant, org, role)| {
                Ok(TenantMembership {
                    tenant_id: uuid(&tenant)?,
                    organization_id: uuid(&org)?,
                    role,
                })
            })
            .collect::<StoreResult<_>>()?;
        Ok(Some((user, orgs, tenants)))
    }

    async fn passkeys(&self, user: Uuid) -> StoreResult<Vec<StoredPasskey>> {
        let rows: Vec<PasskeyRow> = sqlx::query_as(
            "SELECT id, user_id, name, credential_id, credential, created_at, last_used_at FROM passkeys \
             WHERE user_id = ? ORDER BY created_at",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(StoredPasskey {
                    id: uuid(&r.id)?,
                    user_id: uuid(&r.user_id)?,
                    name: r.name,
                    credential_id: r.credential_id,
                    credential: r.credential,
                    created_at: ts(&r.created_at)?,
                    last_used_at: opt_ts(r.last_used_at.as_deref())?,
                })
            })
            .collect()
    }

    async fn add_passkey(&self, passkey: &StoredPasskey, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_passkey(&mut tx, passkey).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_passkey(&self, user: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let deleted = sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?")
            .bind(id.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
            .bind(user.to_string())
            .fetch_one(&mut *tx)
            .await?;
        if left == 0 {
            return Err(StoreError::Rejected("the last passkey cannot be removed"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_passkey(
        &self,
        id: Uuid,
        credential: &str,
        used_at: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query("UPDATE passkeys SET credential = ?, last_used_at = ? WHERE id = ?")
            .bind(credential)
            .bind(clock::format(used_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_session(&self, session: &Session, audit: AuditEntry) -> StoreResult<()> {
        let now = clock::format(clock::now());
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at, persistent, surface, mfa) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&session.token_hash)
        .bind(session.user_id.to_string())
        .bind(clock::format(session.created_at))
        .bind(clock::format(session.expires_at))
        .bind(clock::format(session.last_seen_at))
        .bind(session.persistent)
        .bind(session.surface.as_str())
        .bind(session.mfa.map(super::SessionMfa::as_str))
        .execute(&mut *tx)
        .await?;
        // Opportunistic cleanup of expired sessions.
        sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn session(&self, token_hash: &[u8]) -> StoreResult<Option<Session>> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT token_hash, user_id, expires_at, last_seen_at, created_at, persistent, surface, mfa FROM sessions WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(SessionRow::into_session).transpose()
    }

    async fn user_sessions(&self, user: Uuid) -> StoreResult<Vec<Session>> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT token_hash, user_id, expires_at, last_seen_at, created_at, persistent, surface, mfa FROM sessions \
             WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC",
        )
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(SessionRow::into_session).collect()
    }

    async fn delete_user_session(
        &self,
        user: Uuid,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token_hash = ?")
            .bind(user.to_string())
            .bind(token_hash)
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

    async fn touch_session(&self, token_hash: &[u8], at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
            .bind(clock::format(at))
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_session(&self, token_hash: &[u8]) -> StoreResult<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_management_token(
        &self,
        token: &ManagementToken,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let scopes = serde_json::to_string(&token.scopes)
            .map_err(|e| StoreError::Corrupt(format!("token scopes: {e}")))?;
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO management_tokens (id, token_hash, user_id, tenant_id, name, scopes, created_at, expires_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
        )
        .bind(token.id.to_string())
        .bind(&token.token_hash)
        .bind(token.user_id.to_string())
        .bind(token.tenant_id.to_string())
        .bind(&token.name)
        .bind(scopes)
        .bind(clock::format(token.created_at))
        .bind(clock::format(token.expires_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn management_token(&self, token_hash: &[u8]) -> StoreResult<Option<ManagementToken>> {
        let row: Option<ManagementTokenRow> = sqlx::query_as(
            "SELECT id, token_hash, user_id, tenant_id, name, scopes, created_at, expires_at, last_used_at FROM management_tokens WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(ManagementTokenRow::into_token).transpose()
    }

    async fn management_tokens(&self, user: Uuid) -> StoreResult<Vec<ManagementToken>> {
        let rows: Vec<ManagementTokenRow> = sqlx::query_as(
            "SELECT id, token_hash, user_id, tenant_id, name, scopes, created_at, expires_at, last_used_at FROM management_tokens WHERE user_id = ? ORDER BY created_at DESC",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(ManagementTokenRow::into_token)
            .collect()
    }

    async fn touch_management_token(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE management_tokens SET last_used_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_management_token(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM management_tokens WHERE user_id = ? AND id = ?")
            .bind(user.to_string())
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

    async fn delete_user_sessions(&self, user: Uuid, audit: AuditEntry) -> StoreResult<u64> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(n)
    }

    async fn replace_recovery_codes(
        &self,
        user: Uuid,
        hashes: &[Vec<u8>],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        let now = clock::format(clock::now());
        for hash in hashes {
            sqlx::query(
                "INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
            )
            .bind(user.to_string())
            .bind(hash)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn recovery_codes_left(&self, user: Uuid) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        )
        .bind(user.to_string())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn use_recovery_code(
        &self,
        user: Uuid,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(user.to_string())
        .bind(hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Ok(false);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn organizations(&self) -> StoreResult<Vec<Organization>> {
        let rows: Vec<OrgRow> =
            sqlx::query_as("SELECT id, name, slug, created_at FROM organizations ORDER BY name")
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(OrgRow::into_org).collect()
    }

    async fn organization(&self, id: Uuid) -> StoreResult<Option<Organization>> {
        let row: Option<OrgRow> =
            sqlx::query_as("SELECT id, name, slug, created_at FROM organizations WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        row.map(OrgRow::into_org).transpose()
    }

    async fn create_organization(
        &self,
        org: &Organization,
        owner: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_org(&mut tx, org).await?;
        upsert_org_member(&mut tx, org.id, owner, OrgRole::Owner).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn deletion_schedules(&self) -> StoreResult<Vec<super::DeletionSchedule>> {
        super::deletions::deletion_schedules(&self.pool).await
    }

    async fn deletion_schedule(&self, id: Uuid) -> StoreResult<Option<super::DeletionSchedule>> {
        super::deletions::deletion(&self.pool, id).await
    }

    async fn deletion_of(
        &self,
        org: Uuid,
        tenant: Option<Uuid>,
    ) -> StoreResult<Option<super::DeletionSchedule>> {
        super::deletions::deletion_of(&self.pool, org, tenant).await
    }

    async fn schedule_deletion(
        &self,
        schedule: &super::DeletionSchedule,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::deletions::schedule_deletion(&self.pool, schedule, audit).await
    }

    async fn cancel_deletion(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::deletions::cancel_deletion(&self.pool, id, audit).await
    }

    async fn claim_deletion(
        &self,
        id: Uuid,
        owner: &str,
        now: time::OffsetDateTime,
        until: time::OffsetDateTime,
    ) -> StoreResult<bool> {
        super::deletions::claim_deletion(&self.pool, id, owner, now, until).await
    }

    async fn renew_deletion(
        &self,
        id: Uuid,
        owner: &str,
        until: time::OffsetDateTime,
    ) -> StoreResult<bool> {
        super::deletions::renew_deletion(&self.pool, id, owner, until).await
    }

    async fn claim_deletion_reminder(
        &self,
        id: Uuid,
        now: time::OffsetDateTime,
    ) -> StoreResult<bool> {
        super::deletions::claim_reminder(&self.pool, id, now).await
    }

    async fn delete_tenant(&self, tenant: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::deletions::delete_tenant(&self.pool, tenant, audit).await
    }

    async fn create_platform_login(
        &self,
        login: &super::PlatformLogin,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::platform_logins::create(&self.pool, login, audit).await
    }

    async fn platform_login(&self, token_hash: &[u8]) -> StoreResult<Option<super::PlatformLogin>> {
        super::platform_logins::by_hash(&self.pool, token_hash).await
    }

    async fn platform_logins(&self, user: Uuid) -> StoreResult<Vec<super::PlatformLogin>> {
        super::platform_logins::of_user(&self.pool, user).await
    }

    async fn touch_platform_login(
        &self,
        id: Uuid,
        at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> StoreResult<()> {
        super::platform_logins::touch(&self.pool, id, at, expires_at).await
    }

    async fn delete_platform_login(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::platform_logins::delete(&self.pool, user, id, audit).await
    }

    async fn delete_platform_logins(&self, user: Uuid, actor: Option<Uuid>) -> StoreResult<u64> {
        super::platform_logins::delete_all(&self.pool, user, actor).await
    }

    async fn organization_resources(&self, id: Uuid) -> StoreResult<Vec<(&'static str, i64)>> {
        super::org_delete::organization_resources(&self.pool, id).await
    }

    async fn delete_organization(
        &self,
        id: Uuid,
        require_empty: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::org_delete::delete_organization(&self.pool, id, require_empty, audit).await
    }

    async fn rename_organization(
        &self,
        id: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("UPDATE organizations SET name = ? WHERE id = ?")
            .bind(name)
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

    async fn tenants(&self, org: Uuid) -> StoreResult<Vec<Tenant>> {
        let rows: Vec<TenantRow> = sqlx::query_as(
            "SELECT id, organization_id, name, slug, region, created_at FROM tenants \
             WHERE organization_id = ? ORDER BY name",
        )
        .bind(org.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TenantRow::into_tenant).collect()
    }

    async fn tenant(&self, id: Uuid) -> StoreResult<Option<Tenant>> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, organization_id, name, slug, region, created_at FROM tenants WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(TenantRow::into_tenant).transpose()
    }

    async fn create_tenant(&self, tenant: &Tenant, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_tenant(&mut tx, tenant).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn org_members(&self, org: Uuid) -> StoreResult<Vec<(User, OrgRole)>> {
        let rows: Vec<MemberRow<OrgRole>> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            ", m.role FROM org_memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.organization_id = ? ORDER BY u.display_name"
        ))
        .bind(org.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| Ok((r.user.into_user()?, r.role)))
            .collect()
    }

    async fn set_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        role: OrgRole,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        upsert_org_member(&mut tx, org, user, role).await?;
        if role != OrgRole::Owner {
            let owners: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM org_memberships WHERE organization_id = ? AND role = 'owner'",
            )
            .bind(org.to_string())
            .fetch_one(&mut *tx)
            .await?;
            if owners == 0 {
                return Err(StoreError::Rejected(
                    "an organization needs at least one owner",
                ));
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn remove_org_member(&self, org: Uuid, user: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n =
            sqlx::query("DELETE FROM org_memberships WHERE organization_id = ? AND user_id = ?")
                .bind(org.to_string())
                .bind(user.to_string())
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        let owners: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_memberships WHERE organization_id = ? AND role = 'owner'",
        )
        .bind(org.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if owners == 0 {
            return Err(StoreError::Rejected(
                "an organization needs at least one owner",
            ));
        }
        sqlx::query(
            "DELETE FROM tenant_memberships WHERE user_id = ? AND tenant_id IN \
             (SELECT id FROM tenants WHERE organization_id = ?)",
        )
        .bind(user.to_string())
        .bind(org.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn tenant_members(&self, tenant: Uuid) -> StoreResult<Vec<(User, TenantRole)>> {
        let rows: Vec<MemberRow<TenantRole>> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            ", m.role FROM tenant_memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.tenant_id = ? ORDER BY u.display_name"
        ))
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| Ok((r.user.into_user()?, r.role)))
            .collect()
    }

    async fn set_tenant_member(
        &self,
        tenant: Uuid,
        user: Uuid,
        role: TenantRole,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        upsert_tenant_member(&mut tx, tenant, user, role).await?;
        let in_org: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_memberships m JOIN tenants t ON t.organization_id = m.organization_id \
             WHERE t.id = ? AND m.user_id = ?",
        )
        .bind(tenant.to_string())
        .bind(user.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if in_org == 0 {
            return Err(StoreError::Rejected(
                "the user must be a member of the organization first",
            ));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn remove_tenant_member(
        &self,
        tenant: Uuid,
        user: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM tenant_memberships WHERE tenant_id = ? AND user_id = ?")
            .bind(tenant.to_string())
            .bind(user.to_string())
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

    async fn create_invitation(&self, inv: &Invitation, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO invitations (token_hash, email, organization_id, org_role, tenant_id, \
             tenant_role, invited_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&inv.token_hash)
        .bind(&inv.email)
        .bind(inv.organization_id.to_string())
        .bind(inv.org_role)
        .bind(inv.tenant_id.map(|t| t.to_string()))
        .bind(inv.tenant_role)
        .bind(inv.invited_by.to_string())
        .bind(clock::format(inv.created_at))
        .bind(clock::format(inv.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn invitation(&self, token_hash: &[u8]) -> StoreResult<Option<Invitation>> {
        let row: Option<InvitationRow> = sqlx::query_as(
            "SELECT token_hash, email, organization_id, org_role, tenant_id, tenant_role, invited_by, \
             created_at, expires_at, accepted_at FROM invitations WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(InvitationRow::into_invitation).transpose()
    }

    async fn invitations(&self, org: Uuid) -> StoreResult<Vec<Invitation>> {
        let rows: Vec<InvitationRow> = sqlx::query_as(
            "SELECT token_hash, email, organization_id, org_role, tenant_id, tenant_role, invited_by, \
             created_at, expires_at, accepted_at FROM invitations \
             WHERE organization_id = ? AND accepted_at IS NULL AND expires_at > ? ORDER BY created_at",
        )
        .bind(org.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(InvitationRow::into_invitation)
            .collect()
    }

    async fn accept_invitation(
        &self,
        token_hash: &[u8],
        user: Uuid,
        new_user: Option<(&User, &StoredPasskey)>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::now();
        let n = sqlx::query(
            "UPDATE invitations SET accepted_at = ? WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?",
        )
        .bind(clock::format(now))
        .bind(token_hash)
        .bind(clock::format(now))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Rejected(
                "the invitation is invalid, expired or already used",
            ));
        }
        let row: InvitationRow = sqlx::query_as(
            "SELECT token_hash, email, organization_id, org_role, tenant_id, tenant_role, invited_by, \
             created_at, expires_at, accepted_at FROM invitations WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_one(&mut *tx)
        .await?;
        let inv = row.into_invitation()?;
        if let Some((new, passkey)) = new_user {
            insert_user(&mut tx, new).await?;
            insert_passkey(&mut tx, passkey).await?;
        }
        // Accepting never lowers an existing role.
        match current_org_role(&mut tx, inv.organization_id, user).await? {
            Some(OrgRole::Owner | OrgRole::Admin) => {}
            _ => upsert_org_member(&mut tx, inv.organization_id, user, inv.org_role).await?,
        }
        if let (Some(tenant), Some(role)) = (inv.tenant_id, inv.tenant_role) {
            upsert_tenant_member(&mut tx, tenant, user, role).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn audit_records(
        &self,
        scope: AuditScope,
        after_seq: i64,
        limit: i64,
        filter: &AuditFilter,
    ) -> StoreResult<Vec<AuditRecord>> {
        macro_rules! select {
            ($column:literal, $order:literal) => {
                concat!(
                    "SELECT seq, id, at, actor_user_id, organization_id, tenant_id, action, subject, \
                     before, after, prev_hash, hash FROM audit_log WHERE ",
                    $column,
                    " = ? AND seq > ? AND seq < ? AND (? IS NULL OR action = ?) ORDER BY seq ",
                    $order,
                    " LIMIT ?"
                )
            };
        }
        let (sql, id) = match (scope, filter.newest) {
            (AuditScope::Org(id), false) => (select!("organization_id", "ASC"), id),
            (AuditScope::Org(id), true) => (select!("organization_id", "DESC"), id),
            (AuditScope::Tenant(id), false) => (select!("tenant_id", "ASC"), id),
            (AuditScope::Tenant(id), true) => (select!("tenant_id", "DESC"), id),
        };
        let after = if filter.newest { 0 } else { after_seq };
        let rows: Vec<AuditRow> = sqlx::query_as(sql)
            .bind(id.to_string())
            .bind(after)
            .bind(filter.before.unwrap_or(i64::MAX))
            .bind(filter.action.as_deref())
            .bind(filter.action.as_deref())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|r| {
                Ok(AuditRecord {
                    seq: r.seq,
                    id: uuid(&r.id)?,
                    at: ts(&r.at)?,
                    actor_user_id: opt_uuid(r.actor_user_id.as_deref())?,
                    organization_id: opt_uuid(r.organization_id.as_deref())?,
                    tenant_id: opt_uuid(r.tenant_id.as_deref())?,
                    action: r.action,
                    subject: r.subject,
                    before: json(r.before.as_deref()),
                    after: json(r.after.as_deref()),
                    prev_hash: audit::hex(&r.prev_hash),
                    hash: audit::hex(&r.hash),
                })
            })
            .collect()
    }

    async fn record_audit(&self, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn audit_export(
        &self,
        scope: Option<AuditScope>,
    ) -> StoreResult<Vec<opngw_core::audit::ExportRecord>> {
        macro_rules! select {
            ($filter:literal) => {
                concat!(
                    "SELECT seq, id, at, actor_user_id, organization_id, tenant_id, action, subject, \
                     before, after, prev_hash, hash FROM audit_log ",
                    $filter,
                    " ORDER BY seq"
                )
            };
        }
        let rows: Vec<AuditRow> = match scope {
            None => sqlx::query_as(select!("")).fetch_all(&self.pool).await?,
            Some(AuditScope::Org(id)) => {
                sqlx::query_as(select!("WHERE organization_id = ?"))
                    .bind(id.to_string())
                    .fetch_all(&self.pool)
                    .await?
            }
            Some(AuditScope::Tenant(id)) => {
                sqlx::query_as(select!("WHERE tenant_id = ?"))
                    .bind(id.to_string())
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        rows.into_iter().map(export_record).collect()
    }

    async fn org_domains(&self, org: Uuid) -> StoreResult<Vec<crate::domains::OrgDomain>> {
        super::domains::list(&self.pool, org).await
    }

    async fn verified_domain(
        &self,
        domain: &str,
    ) -> StoreResult<Option<crate::domains::OrgDomain>> {
        super::domains::verified(&self.pool, domain).await
    }

    async fn add_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        token: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::domains::add(&self.pool, org, domain, token, audit).await
    }

    async fn domain_token(&self, org: Uuid, domain: &str) -> StoreResult<String> {
        super::domains::token(&self.pool, org, domain).await
    }

    async fn verify_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::domains::verify(&self.pool, org, domain, audit).await
    }

    async fn set_domain_home(
        &self,
        org: Uuid,
        domain: &str,
        home: Option<(Uuid, TenantRole)>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::domains::set_home(&self.pool, org, domain, home, audit).await
    }

    async fn delete_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::domains::delete(&self.pool, org, domain, audit).await
    }

    async fn create_jit_member(
        &self,
        member: &super::JitMember,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::domains::create_jit_member(&self.pool, member, audit).await
    }

    async fn set_tenant_region(
        &self,
        tenant: Uuid,
        region: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let updated = sqlx::query("UPDATE tenants SET region = ? WHERE id = ? AND region IS NULL")
            .bind(region)
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if updated == 0 {
            let exists: Option<String> = sqlx::query_scalar("SELECT id FROM tenants WHERE id = ?")
                .bind(tenant.to_string())
                .fetch_optional(&mut *tx)
                .await?;
            return Err(if exists.is_some() {
                StoreError::Conflict
            } else {
                StoreError::NotFound
            });
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn gateway_regions(&self) -> StoreResult<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT region FROM nodes WHERE role = 'gateway' AND approved = 1 \
             AND region IS NOT NULL ORDER BY region",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    async fn audit_about_user(
        &self,
        user: Uuid,
    ) -> StoreResult<Vec<opngw_core::audit::ExportRecord>> {
        super::privacy::audit_about_user(&self.pool, user).await
    }

    async fn erase_user(&self, user: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::privacy::erase_user(&self.pool, user, audit).await
    }

    async fn erase_credential(
        &self,
        tenant: Uuid,
        credential: &str,
        audit: AuditEntry,
    ) -> StoreResult<super::CredentialErasure> {
        super::privacy::erase_credential(&self.pool, tenant, credential, audit).await
    }

    async fn audit_head(&self) -> StoreResult<Option<(i64, Vec<u8>)>> {
        Ok(
            sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn add_audit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO audit_checkpoints (seq, hash, at, signature, public_key) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (seq) DO NOTHING",
        )
        .bind(checkpoint.seq)
        .bind(&checkpoint.hash)
        .bind(clock::format(checkpoint.at))
        .bind(&checkpoint.signature)
        .bind(&checkpoint.public_key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn audit_checkpoints(&self) -> StoreResult<Vec<AuditCheckpoint>> {
        let rows: Vec<(i64, Vec<u8>, String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT seq, hash, at, signature, public_key FROM audit_checkpoints ORDER BY seq",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, hash, at, signature, public_key)| {
                Ok(AuditCheckpoint {
                    seq,
                    hash,
                    at: ts(&at)?,
                    signature,
                    public_key,
                })
            })
            .collect()
    }

    async fn verify_audit_chain(&self) -> StoreResult<Option<i64>> {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT seq, id, at, actor_user_id, organization_id, tenant_id, action, subject, before, \
             after, prev_hash, hash FROM audit_log ORDER BY seq",
        )
        .fetch_all(&self.pool)
        .await?;
        let inputs = rows
            .into_iter()
            .map(|r| {
                Ok(StoredHashInput {
                    seq: r.seq,
                    id: uuid(&r.id)?,
                    at: ts(&r.at)?,
                    fields: [
                        r.actor_user_id,
                        r.organization_id,
                        r.tenant_id,
                        Some(r.action),
                        Some(r.subject),
                        r.before,
                        r.after,
                    ],
                    prev_hash: r.prev_hash,
                    hash: r.hash,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;
        Ok(audit::verify_chain(inputs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Migration 0226 rebuilds nodes for the role `builder` without losing what references a
    /// node: with foreign keys enforced, dropping nodes would cascade into runner runtimes,
    /// storage placements and replication states.
    #[tokio::test]
    async fn the_builder_rebuild_of_nodes_keeps_what_references_them() {
        use sqlx::sqlite::SqlitePoolOptions;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&pool)
            .await
            .unwrap();
        let migrations = SqliteStore::migrations();
        for migration in migrations.iter().filter(|m| m.version < 226) {
            sqlx::raw_sql(migration.sql.clone())
                .execute(&pool)
                .await
                .unwrap();
        }
        for sql in [
            "INSERT INTO nodes (id, name, role, token_hash, created_at) \
             VALUES ('n1', 'runner-1', 'runner', x'01', '2026-12-08T00:00:00Z')",
            "INSERT INTO runner_runtimes (node_id, engine, updated_at) \
             VALUES ('n1', 'docker', '2026-12-08T00:00:00Z')",
            "INSERT INTO setup_keys (id, name, role, secret_hash, expires_at, max_uses, \
             created_at) VALUES ('k1', 'runners', 'runner', x'02', '2027-01-01T00:00:00Z', 1, \
             '2026-12-08T00:00:00Z')",
        ] {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        }
        for migration in migrations.iter().filter(|m| m.version >= 226) {
            sqlx::raw_sql(migration.sql.clone())
                .execute(&pool)
                .await
                .unwrap();
        }
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM runner_runtimes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, 1, "the runner's runtime survives the rebuild");
        let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM setup_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(keys, 1);
        sqlx::raw_sql(
            "INSERT INTO nodes (id, name, role, token_hash, created_at) \
             VALUES ('b1', 'build-1', 'builder', x'03', '2026-12-08T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let broken: Vec<(String,)> = sqlx::query_as("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(broken.is_empty(), "{broken:?}");
        let enforced: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(enforced, 1, "foreign keys are on again");
    }

    /// ADR-0086 addendum 2026-12-07: what the gateways route to comes from the version every
    /// live gateway activated; a gateway that rejected its version makes it unknown.
    #[tokio::test]
    async fn routed_addresses_follow_the_version_every_gateway_activated() {
        use crate::store::ConfigStore;
        use uuid::Uuid;
        let store = crate::store::SqlStore::open_for_tests().await.unwrap();
        let since = crate::clock::now() - time::Duration::minutes(2);
        assert_eq!(
            store.gateways_activated(since).await.unwrap(),
            Some(0),
            "no gateway"
        );
        let now = crate::clock::format(crate::clock::now());
        for (version, snapshot) in [
            (
                7,
                r#"{"pools":[{"name":"p","targets":["10.0.0.5:32768"]}]}"#,
            ),
            (
                8,
                r#"{"tenants":[{"pools":[{"targets":["10.0.0.5:32800"]}]}]}"#,
            ),
        ] {
            sqlx::query(
                "INSERT INTO config_versions (version, snapshot, sha256, signature, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(version)
            .bind(snapshot.as_bytes())
            .bind(vec![0u8; 32])
            .bind(vec![0u8; 64])
            .bind(&now)
            .execute(&store.pool)
            .await
            .unwrap();
        }
        for (name, version, ok) in [("g1", 8, 1), ("g2", 7, 1)] {
            sqlx::query(
                "INSERT INTO nodes (id, name, role, token_hash, created_at, last_seen_at, \
                 reported_version, report_ok) VALUES (?, ?, 'gateway', ?, ?, ?, ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(name)
            .bind(name.as_bytes().to_vec())
            .bind(&now)
            .bind(&now)
            .bind(version)
            .bind(ok)
            .execute(&store.pool)
            .await
            .unwrap();
        }
        assert_eq!(store.gateways_activated(since).await.unwrap(), Some(7));
        let snapshot = store.config_snapshot(7).await.unwrap().unwrap();
        assert!(
            String::from_utf8(snapshot)
                .unwrap()
                .contains("10.0.0.5:32768")
        );
        sqlx::query("UPDATE nodes SET report_ok = 0 WHERE name = 'g2'")
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            store.gateways_activated(since).await.unwrap(),
            None,
            "rejected"
        );
    }

    async fn store() -> SqliteStore {
        SqliteStore::open_for_tests().await.unwrap()
    }

    fn user(email: &str) -> User {
        User {
            id: Uuid::now_v7(),
            email: email.into(),
            display_name: email.into(),
            super_admin: false,
            platform_admin: false,
            sso_idp_id: None,
            created_at: clock::now(),
        }
    }

    fn passkey(user: Uuid) -> StoredPasskey {
        StoredPasskey {
            id: Uuid::now_v7(),
            user_id: user,
            name: "key".into(),
            credential_id: Uuid::now_v7().to_string(),
            credential: "{}".into(),
            created_at: clock::now(),
            last_used_at: None,
        }
    }

    async fn bootstrap(s: &SqliteStore) -> Bootstrap {
        let mut admin = user("admin@example.com");
        admin.super_admin = true;
        let org = Organization {
            id: Uuid::now_v7(),
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: clock::now(),
        };
        let data = Bootstrap {
            passkey: passkey(admin.id),
            tenant: Tenant {
                id: Uuid::now_v7(),
                organization_id: org.id,
                name: "Default".into(),
                slug: "default".into(),
                created_at: clock::now(),
                region: None,
            },
            organization: org,
            user: admin,
        };
        s.bootstrap(&data).await.unwrap();
        data
    }

    #[tokio::test]
    async fn bootstrap_only_once_and_memberships() {
        let s = store().await;
        assert_eq!(s.user_count().await.unwrap(), 0);
        let data = bootstrap(&s).await;
        let (u, orgs, tenants) = s
            .user_with_memberships(data.user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(u.super_admin);
        assert_eq!(orgs[0].role, OrgRole::Owner);
        assert!(tenants.is_empty());

        let mut again = bootstrap_data_like(&data);
        again.user.email = "other@example.com".into();
        assert!(matches!(
            s.bootstrap(&again).await,
            Err(StoreError::Rejected(_))
        ));
    }

    #[tokio::test]
    async fn setup_token_survives_restarts_until_the_setup() {
        use crate::server::{SetupToken, ensure_setup_token, rotate_setup_token};
        let dir = std::env::temp_dir().join(format!("opngw-setup-token-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite://{}", dir.join("control.db").display());

        // First start: a new token, only its hash at rest.
        let first = SqliteStore::open(&url).await.unwrap();
        let SetupToken::Created(secret) = ensure_setup_token(&first).await.unwrap() else {
            panic!("the first start creates a token");
        };
        let (hash, _) = first.setup_token().await.unwrap().unwrap();
        assert_eq!(hash, crate::auth::hash_token(&secret));
        let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM setup_token")
            .fetch_all(&first.pool)
            .await
            .unwrap();
        assert!(stored.iter().all(|h| h.as_slice() != secret.as_bytes()));
        drop(first);

        // Restart: the same token stays valid and is not created again.
        let again = SqliteStore::open(&url).await.unwrap();
        assert!(matches!(
            ensure_setup_token(&again).await.unwrap(),
            SetupToken::Pending(_)
        ));
        assert_eq!(again.setup_token().await.unwrap().unwrap().0, hash);

        // Rotation replaces it: the old token no longer matches.
        let rotated = rotate_setup_token(&again).await.unwrap();
        assert_ne!(rotated, secret);
        let (new_hash, _) = again.setup_token().await.unwrap().unwrap();
        assert_eq!(new_hash, crate::auth::hash_token(&rotated));
        assert_ne!(new_hash, hash);

        // The setup deletes it; no token can be created or rotated afterwards.
        bootstrap(&again).await;
        assert!(again.setup_token().await.unwrap().is_none());
        assert!(matches!(
            ensure_setup_token(&again).await.unwrap(),
            SetupToken::NotNeeded
        ));
        assert!(matches!(
            rotate_setup_token(&again).await,
            Err(StoreError::Rejected(_))
        ));
        drop(again);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn bootstrap_data_like(d: &Bootstrap) -> Bootstrap {
        let user = user("x@example.com");
        Bootstrap {
            passkey: passkey(user.id),
            organization: Organization {
                id: Uuid::now_v7(),
                slug: "other".into(),
                ..d.organization.clone()
            },
            tenant: Tenant {
                id: Uuid::now_v7(),
                ..d.tenant.clone()
            },
            user,
        }
    }

    #[tokio::test]
    async fn last_owner_is_protected() {
        let s = store().await;
        let data = bootstrap(&s).await;
        let org = data.organization.id;
        let entry = || AuditEntry::new(None, "test", "x").org(org);
        assert!(matches!(
            s.set_org_member(org, data.user.id, OrgRole::Admin, entry())
                .await,
            Err(StoreError::Rejected(_))
        ));
        assert!(matches!(
            s.remove_org_member(org, data.user.id, entry()).await,
            Err(StoreError::Rejected(_))
        ));
        // The failed transactions must not have changed anything.
        let members = s.org_members(org).await.unwrap();
        assert_eq!(members[0].1, OrgRole::Owner);
    }

    #[tokio::test]
    async fn invitation_creates_user_and_memberships_once() {
        let s = store().await;
        let data = bootstrap(&s).await;
        let org = data.organization.id;
        let inv = Invitation {
            token_hash: vec![7; 32],
            email: "new@example.com".into(),
            organization_id: org,
            org_role: OrgRole::Member,
            tenant_id: Some(data.tenant.id),
            tenant_role: Some(TenantRole::Editor),
            invited_by: data.user.id,
            created_at: clock::now(),
            expires_at: clock::now() + clock::hours(1),
            accepted_at: None,
        };
        s.create_invitation(
            &inv,
            AuditEntry::new(Some(data.user.id), "invitation.create", "x").org(org),
        )
        .await
        .unwrap();
        let new = user("new@example.com");
        let key = passkey(new.id);
        let entry = || AuditEntry::new(Some(new.id), "invitation.accept", "x").org(org);
        s.accept_invitation(&inv.token_hash, new.id, Some((&new, &key)), entry())
            .await
            .unwrap();
        let (_, orgs, tenants) = s.user_with_memberships(new.id).await.unwrap().unwrap();
        assert_eq!(orgs[0].role, OrgRole::Member);
        assert_eq!(tenants[0].role, TenantRole::Editor);

        let replay = s
            .accept_invitation(&inv.token_hash, new.id, None, entry())
            .await;
        assert!(matches!(replay, Err(StoreError::Rejected(_))));
    }

    #[tokio::test]
    async fn audit_chain_is_verifiable_and_detects_tampering() {
        let s = store().await;
        let data = bootstrap(&s).await;
        let org = data.organization.id;
        for i in 0..3 {
            s.rename_organization(
                org,
                &format!("Acme {i}"),
                AuditEntry::new(Some(data.user.id), "organization.rename", "x").org(org),
            )
            .await
            .unwrap();
        }
        assert_eq!(s.verify_audit_chain().await.unwrap(), None);
        let records = s
            .audit_records(AuditScope::Org(org), 0, 100, &AuditFilter::default())
            .await
            .unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[1].prev_hash, records[0].hash);

        sqlx::query("UPDATE audit_log SET subject = 'forged' WHERE seq = 3")
            .execute(&s.pool)
            .await
            .unwrap();
        assert_eq!(s.verify_audit_chain().await.unwrap(), Some(3));
    }
}
