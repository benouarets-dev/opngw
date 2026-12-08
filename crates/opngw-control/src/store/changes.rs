//! Database change streams (ADR-0128): the state of each stream and the lease of the control
//! plane that reads it. The events stay in the database; the control plane keeps only this.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::ts;
use super::{SqliteStore, StoreResult};
use crate::clock;

/// A stream: an environment's database resource.
pub type StreamKey<'a> = (Uuid, &'a str, &'a str);

/// What the last pass of a stream saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeStreamState {
    pub resource: String,
    /// `sqlite` or `postgres`.
    pub engine: String,
    /// `starting`, `active`, `reset` or `error`.
    pub status: String,
    pub error: Option<String>,
    /// When the source lost events (a PostgreSQL slot that fell too far behind).
    pub reset_at: Option<OffsetDateTime>,
    /// The newest cursor read from the source.
    pub head: Option<String>,
    /// Events in the source.
    pub pending: u64,
    pub oldest_pending_at: Option<OffsetDateTime>,
    pub updated_at: OffsetDateTime,
}

/// Where the realtime tail of a stream stands (ADR-0170 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeTailState {
    pub resource: String,
    /// `starting`, `active`, `reset` or `error`.
    pub status: String,
    pub error: Option<String>,
    /// The last cursor fanned out.
    pub cursor: Option<String>,
    pub updated_at: OffsetDateTime,
}

/// The public key that names an environment to realtime clients and the version below which
/// its changes tokens are revoked (ADR-0170 §1, §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeChangeKey {
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment: String,
    /// `rtpk_…`: not a secret, it grants nothing.
    pub public_key: String,
    pub token_version: i64,
    pub created_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
}

#[async_trait]
pub trait ChangeStore: Send + Sync + std::fmt::Debug {
    /// The realtime public key of an environment.
    async fn realtime_change_key(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>>;
    /// The environment a realtime public key names.
    async fn realtime_change_key_by_public(
        &self,
        public_key: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>>;
    /// Stores `key` unless the environment has one; the environment's key either way.
    async fn ensure_realtime_change_key(
        &self,
        key: &RealtimeChangeKey,
    ) -> StoreResult<RealtimeChangeKey>;
    /// Replaces the public key of an environment; none when it has none.
    async fn rotate_realtime_change_key(
        &self,
        application: Uuid,
        environment: &str,
        public_key: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>>;
    /// Raises the token version of an environment: every changes token issued before is
    /// revoked. None when it has no key.
    async fn revoke_realtime_change_tokens(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>>;
    /// The realtime tails of an environment (ADR-0170 §5), by resource.
    async fn realtime_tails(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<RealtimeTailState>>;
    /// Takes or renews the lease of a stream's realtime tail (ADR-0170 §5) for `holder` until
    /// `until` (the row is created `starting` when missing): the tail's state while `holder`
    /// holds it, none while another control plane does.
    async fn claim_realtime_tail(
        &self,
        key: StreamKey<'_>,
        tenant: Uuid,
        holder: &str,
        until: OffsetDateTime,
    ) -> StoreResult<Option<RealtimeTailState>>;
    /// Records where a realtime tail stands; false (nothing written) when `holder` no longer
    /// holds its lease.
    async fn save_realtime_tail(
        &self,
        key: StreamKey<'_>,
        holder: &str,
        (status, error, cursor): (&str, Option<&str>, Option<&str>),
    ) -> StoreResult<bool>;
    /// Gives a realtime tail's lease back.
    async fn release_realtime_tail(&self, key: StreamKey<'_>, holder: &str) -> StoreResult<()>;
    /// Forgets the realtime tails of an environment whose resource is not in `keep`.
    async fn forget_realtime_tails(
        &self,
        application: Uuid,
        environment: &str,
        keep: &[String],
    ) -> StoreResult<()>;
    /// Takes or renews the lease of a stream for `owner` until `until` (the row is created
    /// `starting` when missing); false while another control plane holds it.
    async fn claim_change_stream(
        &self,
        key: StreamKey<'_>,
        engine: &str,
        owner: &str,
        until: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Gives the lease back.
    async fn release_change_stream(&self, key: StreamKey<'_>, owner: &str) -> StoreResult<()>;
    /// Records what a pass saw.
    async fn save_change_stream(
        &self,
        (application, environment): (Uuid, &str),
        state: &ChangeStreamState,
    ) -> StoreResult<()>;
    /// The streams of an environment, by resource.
    async fn change_streams(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ChangeStreamState>>;
    /// Forgets the streams of an environment whose resource is not in `keep`.
    async fn forget_change_streams(
        &self,
        application: Uuid,
        environment: &str,
        keep: &[String],
    ) -> StoreResult<()>;
}

type StreamRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
    String,
);

fn optional_ts(value: Option<&str>) -> StoreResult<Option<OffsetDateTime>> {
    value.map(ts).transpose()
}

type KeyRow = (String, String, String, String, i64, String, Option<String>);

const KEY_COLUMNS: &str = "SELECT tenant_id, application_id, environment, public_key, \
     token_version, created_at, rotated_at FROM realtime_change_keys";

fn key_of(
    (tenant, application, environment, public_key, token_version, created, rotated): KeyRow,
) -> StoreResult<RealtimeChangeKey> {
    Ok(RealtimeChangeKey {
        tenant_id: super::sqlite::uuid(&tenant)?,
        application_id: super::sqlite::uuid(&application)?,
        environment,
        public_key,
        token_version,
        created_at: ts(&created)?,
        rotated_at: optional_ts(rotated.as_deref())?,
    })
}

impl SqliteStore {
    async fn change_key_of(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>> {
        let row: Option<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{KEY_COLUMNS} WHERE application_id = ? AND environment = ?"
        )))
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&self.pool)
        .await?;
        row.map(key_of).transpose()
    }
}

#[async_trait]
impl ChangeStore for SqliteStore {
    async fn realtime_change_key(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>> {
        self.change_key_of(application, environment).await
    }

    async fn realtime_change_key_by_public(
        &self,
        public_key: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>> {
        let row: Option<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{KEY_COLUMNS} WHERE public_key = ?"
        )))
        .bind(public_key)
        .fetch_optional(&self.pool)
        .await?;
        row.map(key_of).transpose()
    }

    async fn ensure_realtime_change_key(
        &self,
        key: &RealtimeChangeKey,
    ) -> StoreResult<RealtimeChangeKey> {
        sqlx::query(
            "INSERT INTO realtime_change_keys (tenant_id, application_id, environment, \
             public_key, token_version, created_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment) DO NOTHING",
        )
        .bind(key.tenant_id.to_string())
        .bind(key.application_id.to_string())
        .bind(&key.environment)
        .bind(&key.public_key)
        .bind(key.token_version)
        .bind(clock::format(key.created_at))
        .execute(&self.pool)
        .await?;
        self.change_key_of(key.application_id, &key.environment)
            .await?
            .ok_or(super::StoreError::NotFound)
    }

    async fn rotate_realtime_change_key(
        &self,
        application: Uuid,
        environment: &str,
        public_key: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>> {
        sqlx::query(
            "UPDATE realtime_change_keys SET public_key = ?, rotated_at = ? \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(public_key)
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?;
        self.change_key_of(application, environment).await
    }

    async fn revoke_realtime_change_tokens(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<RealtimeChangeKey>> {
        sqlx::query(
            "UPDATE realtime_change_keys SET token_version = token_version + 1 \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?;
        self.change_key_of(application, environment).await
    }

    async fn realtime_tails(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<RealtimeTailState>> {
        let rows: Vec<(String, String, Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT resource, status, error, cursor, updated_at FROM database_realtime_tails \
             WHERE application_id = ? AND environment = ? ORDER BY resource",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(resource, status, error, cursor, updated)| {
                Ok(RealtimeTailState {
                    resource,
                    status,
                    error,
                    cursor,
                    updated_at: ts(&updated)?,
                })
            })
            .collect()
    }

    async fn claim_realtime_tail(
        &self,
        (application, environment, resource): StreamKey<'_>,
        tenant: Uuid,
        holder: &str,
        until: OffsetDateTime,
    ) -> StoreResult<Option<RealtimeTailState>> {
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO database_realtime_tails (tenant_id, application_id, environment, \
             resource, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(tenant.to_string())
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        let taken = sqlx::query(
            "UPDATE database_realtime_tails SET holder = ?, lease_until = ? \
             WHERE application_id = ? AND environment = ? AND resource = ? \
             AND (holder IS NULL OR holder = ? OR lease_until IS NULL OR lease_until < ?)",
        )
        .bind(holder)
        .bind(clock::format(until))
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(holder)
        .bind(&now)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if taken != 1 {
            return Ok(None);
        }
        let row: Option<(String, Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT status, error, cursor, updated_at FROM database_realtime_tails \
             WHERE application_id = ? AND environment = ? AND resource = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(status, error, cursor, updated)| {
            Ok(RealtimeTailState {
                resource: resource.to_owned(),
                status,
                error,
                cursor,
                updated_at: ts(&updated)?,
            })
        })
        .transpose()
    }

    async fn save_realtime_tail(
        &self,
        (application, environment, resource): StreamKey<'_>,
        holder: &str,
        (status, error, cursor): (&str, Option<&str>, Option<&str>),
    ) -> StoreResult<bool> {
        let saved = sqlx::query(
            "UPDATE database_realtime_tails SET status = ?, error = ?, cursor = ?, updated_at = ? \
             WHERE application_id = ? AND environment = ? AND resource = ? AND holder = ?",
        )
        .bind(status)
        .bind(error)
        .bind(cursor)
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(holder)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(saved == 1)
    }

    async fn release_realtime_tail(
        &self,
        (application, environment, resource): StreamKey<'_>,
        holder: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE database_realtime_tails SET holder = NULL, lease_until = NULL \
             WHERE application_id = ? AND environment = ? AND resource = ? AND holder = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(holder)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn forget_realtime_tails(
        &self,
        application: Uuid,
        environment: &str,
        keep: &[String],
    ) -> StoreResult<()> {
        let keep = serde_json::to_string(keep).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "DELETE FROM database_realtime_tails WHERE application_id = ? AND environment = ? \
             AND resource NOT IN (SELECT value FROM json_each(?))",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(keep)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn claim_change_stream(
        &self,
        (application, environment, resource): StreamKey<'_>,
        engine: &str,
        owner: &str,
        until: OffsetDateTime,
    ) -> StoreResult<bool> {
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO database_change_streams (application_id, environment, resource, engine, \
             updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(engine)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        let taken = sqlx::query(
            "UPDATE database_change_streams SET lease_owner = ?, lease_until = ?, engine = ? \
             WHERE application_id = ? AND environment = ? AND resource = ? \
             AND (lease_owner IS NULL OR lease_owner = ? OR lease_until IS NULL OR lease_until < ?)",
        )
        .bind(owner)
        .bind(clock::format(until))
        .bind(engine)
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(owner)
        .bind(&now)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(taken == 1)
    }

    async fn release_change_stream(
        &self,
        (application, environment, resource): StreamKey<'_>,
        owner: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE database_change_streams SET lease_owner = NULL, lease_until = NULL \
             WHERE application_id = ? AND environment = ? AND resource = ? AND lease_owner = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(owner)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn save_change_stream(
        &self,
        (application, environment): (Uuid, &str),
        s: &ChangeStreamState,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE database_change_streams SET engine = ?, status = ?, error = ?, reset_at = ?, \
             head = ?, pending = ?, oldest_pending_at = ?, updated_at = ? \
             WHERE application_id = ? AND environment = ? AND resource = ?",
        )
        .bind(&s.engine)
        .bind(&s.status)
        .bind(&s.error)
        .bind(s.reset_at.map(clock::format))
        .bind(&s.head)
        .bind(i64::try_from(s.pending).unwrap_or(i64::MAX))
        .bind(s.oldest_pending_at.map(clock::format))
        .bind(clock::format(s.updated_at))
        .bind(application.to_string())
        .bind(environment)
        .bind(&s.resource)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn change_streams(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ChangeStreamState>> {
        let rows: Vec<StreamRow> = sqlx::query_as(
            "SELECT resource, engine, status, error, reset_at, head, pending, oldest_pending_at, \
             updated_at FROM database_change_streams \
             WHERE application_id = ? AND environment = ? ORDER BY resource",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(resource, engine, status, error, reset_at, head, pending, oldest, updated)| {
                    Ok(ChangeStreamState {
                        resource,
                        engine,
                        status,
                        error,
                        reset_at: optional_ts(reset_at.as_deref())?,
                        head,
                        pending: u64::try_from(pending).unwrap_or(0),
                        oldest_pending_at: optional_ts(oldest.as_deref())?,
                        updated_at: ts(&updated)?,
                    })
                },
            )
            .collect()
    }

    async fn forget_change_streams(
        &self,
        application: Uuid,
        environment: &str,
        keep: &[String],
    ) -> StoreResult<()> {
        let keep = serde_json::to_string(keep).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "DELETE FROM database_change_streams WHERE application_id = ? AND environment = ? \
             AND resource NOT IN (SELECT value FROM json_each(?))",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(keep)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
