//! Turnstile widgets and spent challenges and tokens (ADR-0160, migration 0191).

use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use super::db::Db;
use super::sqlite::append_audit;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// The tables of Turnstile.
#[derive(Debug, Clone)]
pub struct TurnstileDb {
    pool: Db,
}

/// A widget as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widget {
    pub sitekey: String,
    pub tenant: Uuid,
    pub name: String,
    pub domains: Vec<String>,
    pub mode: String,
    /// Leading zero bits of the proof of work.
    pub difficulty: u32,
    /// Cloudflare's other fields, accepted and echoed (`bot_fight_mode`, `clearance_level`,
    /// `ephemeral_id`, `offlabel`, `region`).
    pub options: Map<String, Value>,
    pub secret_hash: String,
    pub sealed_secret: Vec<u8>,
    pub previous_hash: Option<String>,
    pub previous_until: Option<OffsetDateTime>,
    pub sealed_key: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub modified_at: OffsetDateTime,
}

/// What a claim found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The id was free and is now spent.
    New,
    /// The id was spent before, with this idempotency key and answer.
    Spent {
        idempotency_key: Option<String>,
        answer: Option<String>,
    },
}

const COLUMNS: &str = "sitekey, tenant_id, name, domains, mode, difficulty, options, secret_hash, \
                       sealed_secret, previous_hash, previous_until, sealed_key, created_at, \
                       modified_at";

fn widget_row(row: &sqlx::any::AnyRow) -> StoreResult<Widget> {
    use sqlx::Row as _;
    let corrupt = |what: &str| StoreError::Corrupt(format!("turnstile widget {what}"));
    let time = |text: String| clock::parse(&text).map_err(|_| corrupt("time"));
    let tenant: String = row.try_get("tenant_id")?;
    let domains: String = row.try_get("domains")?;
    let options: String = row.try_get("options")?;
    let difficulty: i64 = row.try_get("difficulty")?;
    let previous_until: Option<String> = row.try_get("previous_until")?;
    Ok(Widget {
        sitekey: row.try_get("sitekey")?,
        tenant: Uuid::parse_str(&tenant).map_err(|_| corrupt("tenant"))?,
        name: row.try_get("name")?,
        domains: serde_json::from_str(&domains).map_err(|_| corrupt("domains"))?,
        mode: row.try_get("mode")?,
        difficulty: u32::try_from(difficulty).map_err(|_| corrupt("difficulty"))?,
        options: serde_json::from_str(&options).map_err(|_| corrupt("options"))?,
        secret_hash: row.try_get("secret_hash")?,
        sealed_secret: row.try_get("sealed_secret")?,
        previous_hash: row.try_get("previous_hash")?,
        previous_until: previous_until.map(time).transpose()?,
        sealed_key: row.try_get("sealed_key")?,
        created_at: time(row.try_get("created_at")?)?,
        modified_at: time(row.try_get("modified_at")?)?,
    })
}

#[allow(clippy::missing_errors_doc)] // every method fails only when the database does
impl TurnstileDb {
    pub(super) const fn new(pool: Db) -> Self {
        Self { pool }
    }

    /// Stores a new widget.
    pub async fn create(&self, w: &Widget, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO turnstile_widgets ({COLUMNS}) VALUES \
             (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )))
        .bind(&w.sitekey)
        .bind(w.tenant.to_string())
        .bind(&w.name)
        .bind(Value::from(w.domains.clone()).to_string())
        .bind(&w.mode)
        .bind(i64::from(w.difficulty))
        .bind(Value::Object(w.options.clone()).to_string())
        .bind(&w.secret_hash)
        .bind(&w.sealed_secret)
        .bind(&w.previous_hash)
        .bind(w.previous_until.map(clock::format))
        .bind(&w.sealed_key)
        .bind(clock::format(w.created_at))
        .bind(clock::format(w.modified_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replaces a widget's fields and secrets; `NotFound` if it is not the tenant's.
    pub async fn update(&self, w: &Widget, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let done = sqlx::query(
            "UPDATE turnstile_widgets SET name = ?, domains = ?, mode = ?, difficulty = ?, \
             options = ?, secret_hash = ?, sealed_secret = ?, previous_hash = ?, \
             previous_until = ?, modified_at = ? WHERE sitekey = ? AND tenant_id = ?",
        )
        .bind(&w.name)
        .bind(Value::from(w.domains.clone()).to_string())
        .bind(&w.mode)
        .bind(i64::from(w.difficulty))
        .bind(Value::Object(w.options.clone()).to_string())
        .bind(&w.secret_hash)
        .bind(&w.sealed_secret)
        .bind(&w.previous_hash)
        .bind(w.previous_until.map(clock::format))
        .bind(clock::format(w.modified_at))
        .bind(&w.sitekey)
        .bind(w.tenant.to_string())
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Deletes a widget; `NotFound` if it is not the tenant's.
    pub async fn delete(&self, tenant: Uuid, sitekey: &str, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let done = sqlx::query("DELETE FROM turnstile_widgets WHERE sitekey = ? AND tenant_id = ?")
            .bind(sitekey)
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A widget by its site key.
    pub async fn widget(&self, sitekey: &str) -> StoreResult<Option<Widget>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM turnstile_widgets WHERE sitekey = ?"
        )))
        .bind(sitekey)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(widget_row).transpose()
    }

    /// The widget whose secret, or whose previous secret still valid at `now`, has this hash.
    pub async fn by_secret(&self, hash: &str, now: OffsetDateTime) -> StoreResult<Option<Widget>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM turnstile_widgets WHERE secret_hash = ? \
             OR (previous_hash = ? AND previous_until > ?)"
        )))
        .bind(hash)
        .bind(hash)
        .bind(clock::format(now))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(widget_row).transpose()
    }

    /// A page of the tenant's widgets, oldest first, and their number.
    pub async fn widgets(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Widget>, i64)> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM turnstile_widgets WHERE tenant_id = ? \
             ORDER BY created_at, sitekey LIMIT ? OFFSET ?"
        )))
        .bind(tenant.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM turnstile_widgets WHERE tenant_id = ?")
                .bind(tenant.to_string())
                .fetch_one(&self.pool)
                .await?;
        Ok((
            rows.iter().map(widget_row).collect::<StoreResult<_>>()?,
            total,
        ))
    }

    /// Spends `id` (a challenge's seed or a token's id) until `expires_at`, or reports how it
    /// was spent before.
    pub async fn claim(
        &self,
        id: &str,
        sitekey: &str,
        (idempotency_key, answer): (Option<&str>, Option<&str>),
        expires_at: OffsetDateTime,
    ) -> StoreResult<Claim> {
        let mut tx = self.pool.begin_write().await?;
        let done = sqlx::query(
            "INSERT INTO turnstile_spent (id, sitekey, idempotency_key, answer, expires_at) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(sitekey)
        .bind(idempotency_key)
        .bind(answer)
        .bind(clock::format(expires_at))
        .execute(&mut *tx)
        .await?;
        let claim = if done.rows_affected() == 1 {
            Claim::New
        } else {
            let (idempotency_key, answer): (Option<String>, Option<String>) =
                sqlx::query_as("SELECT idempotency_key, answer FROM turnstile_spent WHERE id = ?")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
            Claim::Spent {
                idempotency_key,
                answer,
            }
        };
        tx.commit().await?;
        Ok(claim)
    }

    /// Deletes spent ids that expired before `now`; returns how many.
    pub async fn prune(&self, now: OffsetDateTime) -> StoreResult<u64> {
        let done = sqlx::query("DELETE FROM turnstile_spent WHERE expires_at < ?")
            .bind(clock::format(now))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }
}
