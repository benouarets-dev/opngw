//! Durable workflow instances, their steps and events (ADR-0087).

use crate::store::db::DbConn;
use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::clock;

/// A workflow instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowInstance {
    pub id: Uuid,
    /// The id code gave it (ADR-0091), unique per workflow and environment; else `id` as text.
    pub name: String,
    pub tenant: Uuid,
    pub application: Uuid,
    pub environment: String,
    pub workflow: String,
    /// `queued`, `running`, `sleeping`, `waiting`, `retrying`, `complete`, `errored` or
    /// `terminated`.
    pub status: String,
    /// JSON.
    pub params: String,
    /// JSON.
    pub output: Option<String>,
    pub error: Option<String>,
    pub attempt: u32,
    pub next_at: Option<OffsetDateTime>,
    pub wait_step: Option<String>,
    pub wait_event: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    /// Since when it is paused: the engine does not call it (ADR-0091).
    pub paused_at: Option<OffsetDateTime>,
    /// A call holds it until then.
    pub lease_until: Option<OffsetDateTime>,
    /// Calls of it so far (since it was created, restarted or retried); at
    /// [`crate::workflows::MAX_INSTANCE_CALLS`] it ends `errored`.
    pub calls: u32,
}

impl WorkflowInstance {
    /// Whether it has ended.
    #[must_use]
    pub fn finished(&self) -> bool {
        matches!(self.status.as_str(), "complete" | "errored" | "terminated")
    }

    /// Whether a call holds it at `now`.
    #[must_use]
    pub fn busy(&self, now: OffsetDateTime) -> bool {
        self.lease_until.is_some_and(|until| until > now)
    }
}

/// What a restart found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    Restarted,
    /// A call holds the instance.
    Busy,
    NotFound,
}

/// One step of an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStep {
    pub seq: u32,
    pub name: String,
    /// `complete`, `failed` (it threw; retried until its limit), `sleeping` or `waiting`.
    pub status: String,
    /// JSON.
    pub output: Option<String>,
    pub error: Option<String>,
    pub attempts: u32,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

/// What a call changed about an instance.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstanceUpdate {
    pub status: String,
    pub next_at: Option<OffsetDateTime>,
    pub attempt: u32,
    pub wait_step: Option<String>,
    pub wait_event: Option<String>,
    pub output: Option<String>,
    pub error: Option<String>,
    /// The step the change is about, for the history (`wait_step` when it waits).
    pub step: Option<String>,
    /// More fields of the history entry, e.g. a retry's `attempts` and `delay_ms`.
    pub history: Vec<(&'static str, serde_json::Value)>,
}

/// What a retry found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Queued again; this many steps that failed for good were dropped.
    Retried(u64),
    /// Only an errored instance is retried.
    NotErrored,
    NotFound,
}

/// One entry of an instance's history (ADR-0087 addendum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub seq: i64,
    pub at: OffsetDateTime,
    /// `created`, `call`, `step`, `sleeping`, `waiting`, `retrying`, `complete`, `errored`,
    /// `terminated`, `paused`, `resumed`, `restarted`, `retried` or `event`.
    pub kind: String,
    pub step: Option<String>,
    /// JSON.
    pub detail: Option<String>,
}

/// Entries of an instance's history that are kept (the newest).
pub const HISTORY_ENTRIES: i64 = 2000;

/// Most steps of one instance.
pub const MAX_STEPS: u32 = 1024;
/// How long finished instances are kept.
pub const HISTORY_DAYS: i64 = 30;

#[async_trait]
pub trait WorkflowStore: Send + Sync + std::fmt::Debug {
    /// Records a new instance, `queued` to run now.
    async fn create_instance(&self, instance: &WorkflowInstance) -> StoreResult<()>;
    async fn workflow_instance(&self, id: Uuid) -> StoreResult<Option<WorkflowInstance>>;
    /// An instance of an environment's workflow by the id code gave it.
    async fn workflow_instance_named(
        &self,
        (application, environment, workflow): (Uuid, &str, &str),
        name: &str,
    ) -> StoreResult<Option<WorkflowInstance>>;
    /// Pauses an instance that has not ended; returns whether it changed.
    async fn pause_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool>;
    /// Lets a paused instance go on; returns whether it changed.
    async fn resume_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool>;
    /// Starts an instance again from its first step with its params, unless a call holds it.
    async fn restart_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<Restart>;
    /// Queues an errored instance again with its finished steps: the steps that failed for good
    /// after its last finished step are dropped, so they run again with fresh attempts.
    async fn retry_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<Retry>;
    /// Appends to an instance's history.
    async fn record_history(
        &self,
        instance: Uuid,
        at: OffsetDateTime,
        (kind, step): (&str, Option<&str>),
        detail: Option<&serde_json::Value>,
    ) -> StoreResult<()>;
    /// An instance's history after entry `after`, oldest first.
    async fn workflow_history(
        &self,
        instance: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<HistoryEntry>>;
    /// Instances of an environment's workflow, newest first, optionally of one status.
    async fn workflow_instances(
        &self,
        (application, environment, workflow): (Uuid, &str, &str),
        status: Option<&str>,
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<WorkflowInstance>, i64)>;
    async fn workflow_steps(&self, instance: Uuid) -> StoreResult<Vec<WorkflowStep>>;
    /// Instances whose next call is due and that no call holds, oldest first.
    async fn due_instances(
        &self,
        now: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<WorkflowInstance>>;
    /// Instances of an environment a call holds now.
    async fn leased_instances(
        &self,
        (application, environment): (Uuid, &str),
        now: OffsetDateTime,
    ) -> StoreResult<i64>;
    /// Holds an instance for a call until `until` unless another call holds it or it ended, and
    /// counts the call; returns whether this call got it.
    async fn lease_instance(
        &self,
        id: Uuid,
        until: OffsetDateTime,
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Records finished steps (in order, after the existing ones) and a step's state; a step of
    /// the same name is replaced.
    async fn record_step(&self, instance: Uuid, step: &WorkflowStep) -> StoreResult<()>;
    /// Applies the outcome of a call and lets go of the instance; a finished status records the
    /// time it ended. Does nothing to an instance that was terminated meanwhile.
    async fn update_instance(
        &self,
        id: Uuid,
        update: &InstanceUpdate,
        now: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Ends an instance that has not ended; returns whether it did.
    async fn terminate_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool>;
    /// Stores an event for an instance; an instance waiting for its type is due at once.
    async fn add_event(
        &self,
        instance: Uuid,
        kind: &str,
        payload: &str,
        now: OffsetDateTime,
    ) -> StoreResult<Uuid>;
    /// Takes the oldest unconsumed event of a type.
    async fn take_event(
        &self,
        instance: Uuid,
        kind: &str,
        now: OffsetDateTime,
    ) -> StoreResult<Option<String>>;
    /// Removes instances that ended before `before`.
    async fn prune_workflows(&self, before: OffsetDateTime) -> StoreResult<u64>;
}

/// An in-memory store for the engine's tests: instances without the applications they belong to.
#[cfg(test)]
pub(crate) async fn test_store() -> SqliteStore {
    // SQLite only: the engine's tests switch foreign keys off, which PostgreSQL has no
    // per-database switch for.
    let store = SqliteStore::open("sqlite::memory:").await.unwrap();
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&store.pool)
        .await
        .unwrap();
    store
}

/// Appends an entry to an instance's history and drops the oldest beyond [`HISTORY_ENTRIES`].
async fn append(
    conn: &mut DbConn,
    instance: Uuid,
    at: OffsetDateTime,
    (kind, step): (&str, Option<&str>),
    detail: Option<String>,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO workflow_history (instance_id, seq, at, type, step, detail) \
         SELECT ?1, COALESCE(MAX(seq), 0) + 1, ?2, ?3, ?4, ?5 FROM workflow_history \
         WHERE instance_id = ?1",
    )
    .bind(instance.to_string())
    .bind(clock::format(at))
    .bind(kind)
    .bind(step)
    .bind(detail)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM workflow_history WHERE instance_id = ?1 AND seq <= \
         (SELECT MAX(seq) FROM workflow_history WHERE instance_id = ?1) - ?2",
    )
    .bind(instance.to_string())
    .bind(HISTORY_ENTRIES)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// JSON of the fields of `detail` that are set; `None` without any.
fn detail(fields: &[(&str, serde_json::Value)]) -> Option<String> {
    let map: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    (!map.is_empty()).then(|| serde_json::Value::Object(map).to_string())
}

#[derive(sqlx::FromRow)]
struct InstanceRow {
    id: String,
    name: Option<String>,
    tenant_id: String,
    application_id: String,
    environment: String,
    workflow: String,
    status: String,
    params: String,
    output: Option<String>,
    error: Option<String>,
    attempt: i64,
    next_at: Option<String>,
    wait_step: Option<String>,
    wait_event: Option<String>,
    created_by: Option<String>,
    created_at: String,
    updated_at: String,
    finished_at: Option<String>,
    paused_at: Option<String>,
    lease_until: Option<String>,
    calls: i64,
}

impl InstanceRow {
    fn into_instance(self) -> StoreResult<WorkflowInstance> {
        Ok(WorkflowInstance {
            name: self.name.unwrap_or_else(|| self.id.clone()),
            id: uuid(&self.id)?,
            tenant: uuid(&self.tenant_id)?,
            application: uuid(&self.application_id)?,
            environment: self.environment,
            workflow: self.workflow,
            status: self.status,
            params: self.params,
            output: self.output,
            error: self.error,
            attempt: u32::try_from(self.attempt)
                .map_err(|_| StoreError::Corrupt(format!("attempt {}", self.attempt)))?,
            next_at: self.next_at.as_deref().map(ts).transpose()?,
            wait_step: self.wait_step,
            wait_event: self.wait_event,
            created_by: self.created_by.as_deref().map(uuid).transpose()?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
            finished_at: self.finished_at.as_deref().map(ts).transpose()?,
            paused_at: self.paused_at.as_deref().map(ts).transpose()?,
            lease_until: self.lease_until.as_deref().map(ts).transpose()?,
            calls: u32::try_from(self.calls).unwrap_or(u32::MAX),
        })
    }
}

/// A query of instances: the columns, then `$rest`.
macro_rules! instances {
    ($rest:literal) => {
        concat!(
            "SELECT id, name, tenant_id, application_id, environment, workflow, status, params, \
             output, error, attempt, next_at, wait_step, wait_event, created_by, created_at, \
             updated_at, finished_at, paused_at, lease_until, calls FROM workflow_instances ",
            $rest
        )
    };
}

/// Instances of an environment's workflow, optionally of one status.
macro_rules! listed {
    ($head:literal, $tail:literal) => {
        concat!(
            $head,
            " WHERE application_id = ?1 AND environment = ?2 AND workflow = ?3 \
             AND (?4 IS NULL OR status = ?4)",
            $tail
        )
    };
}

#[derive(sqlx::FromRow)]
struct StepRow {
    seq: i64,
    name: String,
    status: String,
    output: Option<String>,
    error: Option<String>,
    attempts: i64,
    started_at: String,
    finished_at: Option<String>,
}

#[async_trait]
impl WorkflowStore for SqliteStore {
    async fn create_instance(&self, i: &WorkflowInstance) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO workflow_instances (id, name, tenant_id, application_id, environment, \
             workflow, status, params, attempt, next_at, created_by, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, 0, ?, ?, ?, ?)",
        )
        .bind(i.id.to_string())
        .bind(&i.name)
        .bind(i.tenant.to_string())
        .bind(i.application.to_string())
        .bind(&i.environment)
        .bind(&i.workflow)
        .bind(&i.params)
        .bind(clock::format(i.created_at))
        .bind(i.created_by.map(|u| u.to_string()))
        .bind(clock::format(i.created_at))
        .bind(clock::format(i.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        let by = serde_json::json!(i.created_by);
        append(
            &mut *self.pool.acquire().await?,
            i.id,
            i.created_at,
            ("created", None),
            detail(&[("by", by)]),
        )
        .await
    }

    async fn workflow_instance_named(
        &self,
        (application, environment, workflow): (Uuid, &str, &str),
        name: &str,
    ) -> StoreResult<Option<WorkflowInstance>> {
        let row: Option<InstanceRow> = sqlx::query_as(instances!(
            "WHERE application_id = ? AND environment = ? AND workflow = ? AND name = ?"
        ))
        .bind(application.to_string())
        .bind(environment)
        .bind(workflow)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.map(InstanceRow::into_instance).transpose()
    }

    async fn pause_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool> {
        let done = sqlx::query(
            "UPDATE workflow_instances SET paused_at = ?1, updated_at = ?1 WHERE id = ?2 \
             AND paused_at IS NULL AND status NOT IN ('complete', 'errored', 'terminated')",
        )
        .bind(clock::format(now))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        let changed = done.rows_affected() == 1;
        if changed {
            let mut conn = self.pool.acquire().await?;
            append(&mut conn, id, now, ("paused", None), None).await?;
        }
        Ok(changed)
    }

    async fn resume_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool> {
        let done = sqlx::query(
            "UPDATE workflow_instances SET paused_at = NULL, updated_at = ?1 WHERE id = ?2 \
             AND paused_at IS NOT NULL AND status NOT IN ('complete', 'errored', 'terminated')",
        )
        .bind(clock::format(now))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        let changed = done.rows_affected() == 1;
        if changed {
            let mut conn = self.pool.acquire().await?;
            append(&mut conn, id, now, ("resumed", None), None).await?;
        }
        Ok(changed)
    }

    async fn restart_instance(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<Restart> {
        let now = clock::format(at);
        let mut tx = self.pool.begin_write().await?;
        let lease: Option<(Option<String>,)> =
            sqlx::query_as("SELECT lease_until FROM workflow_instances WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        match lease {
            None => return Ok(Restart::NotFound),
            Some((Some(until),)) if until > now => return Ok(Restart::Busy),
            Some(_) => {}
        }
        for delete in [
            "DELETE FROM workflow_steps WHERE instance_id = ?",
            "DELETE FROM workflow_events WHERE instance_id = ?",
        ] {
            sqlx::query(delete)
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "UPDATE workflow_instances SET status = 'queued', output = NULL, error = NULL, \
             attempt = 0, next_at = ?1, wait_step = NULL, wait_event = NULL, lease_until = NULL, \
             paused_at = NULL, finished_at = NULL, calls = 0, updated_at = ?1 WHERE id = ?2",
        )
        .bind(&now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        append(&mut tx, id, at, ("restarted", None), None).await?;
        tx.commit().await?;
        Ok(Restart::Restarted)
    }

    async fn retry_instance(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<Retry> {
        let now = clock::format(at);
        let mut tx = self.pool.begin_write().await?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM workflow_instances WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        match status.as_deref() {
            None => return Ok(Retry::NotFound),
            Some("errored") => {}
            Some(_) => return Ok(Retry::NotErrored),
        }
        let dropped = sqlx::query(
            "DELETE FROM workflow_steps WHERE instance_id = ?1 AND status = 'failed' \
             AND error IS NOT NULL AND seq > COALESCE((SELECT MAX(seq) FROM workflow_steps \
             WHERE instance_id = ?1 AND status = 'complete'), 0)",
        )
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query(
            "UPDATE workflow_instances SET status = 'queued', output = NULL, error = NULL, \
             attempt = 0, next_at = ?1, wait_step = NULL, wait_event = NULL, lease_until = NULL, \
             paused_at = NULL, finished_at = NULL, calls = 0, updated_at = ?1 WHERE id = ?2",
        )
        .bind(&now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        let dropped_json = serde_json::json!(dropped);
        append(
            &mut tx,
            id,
            at,
            ("retried", None),
            detail(&[("dropped_steps", dropped_json)]),
        )
        .await?;
        tx.commit().await?;
        Ok(Retry::Retried(dropped))
    }

    async fn record_history(
        &self,
        instance: Uuid,
        at: OffsetDateTime,
        entry: (&str, Option<&str>),
        detail: Option<&serde_json::Value>,
    ) -> StoreResult<()> {
        let mut conn = self.pool.acquire().await?;
        append(
            &mut conn,
            instance,
            at,
            entry,
            detail.map(ToString::to_string),
        )
        .await
    }

    async fn workflow_history(
        &self,
        instance: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<HistoryEntry>> {
        let rows: Vec<(i64, String, String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT seq, at, type, step, detail FROM workflow_history \
             WHERE instance_id = ? AND seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(instance.to_string())
        .bind(after)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, at, kind, step, detail)| {
                Ok(HistoryEntry {
                    seq,
                    at: ts(&at)?,
                    kind,
                    step,
                    detail,
                })
            })
            .collect()
    }

    async fn workflow_instance(&self, id: Uuid) -> StoreResult<Option<WorkflowInstance>> {
        let row: Option<InstanceRow> = sqlx::query_as(instances!("WHERE id = ?"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(InstanceRow::into_instance).transpose()
    }

    async fn workflow_instances(
        &self,
        (application, environment, workflow): (Uuid, &str, &str),
        status: Option<&str>,
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<WorkflowInstance>, i64)> {
        let total: i64 = sqlx::query_scalar(listed!("SELECT COUNT(*) FROM workflow_instances", ""))
            .bind(application.to_string())
            .bind(environment)
            .bind(workflow)
            .bind(status)
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<InstanceRow> = sqlx::query_as(listed!(
            "SELECT id, name, tenant_id, application_id, environment, workflow, status, params, \
             output, error, attempt, next_at, wait_step, wait_event, created_by, created_at, \
             updated_at, finished_at, paused_at, lease_until, calls FROM workflow_instances",
            " ORDER BY created_at DESC, id LIMIT ?5 OFFSET ?6"
        ))
        .bind(application.to_string())
        .bind(environment)
        .bind(workflow)
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let instances = rows
            .into_iter()
            .map(InstanceRow::into_instance)
            .collect::<StoreResult<_>>()?;
        Ok((instances, total))
    }

    async fn workflow_steps(&self, instance: Uuid) -> StoreResult<Vec<WorkflowStep>> {
        let rows: Vec<StepRow> = sqlx::query_as(
            "SELECT seq, name, status, output, error, attempts, started_at, finished_at \
             FROM workflow_steps WHERE instance_id = ? ORDER BY seq",
        )
        .bind(instance.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(WorkflowStep {
                    seq: u32::try_from(r.seq)
                        .map_err(|_| StoreError::Corrupt(format!("seq {}", r.seq)))?,
                    name: r.name,
                    status: r.status,
                    output: r.output,
                    error: r.error,
                    attempts: u32::try_from(r.attempts).unwrap_or(u32::MAX),
                    started_at: ts(&r.started_at)?,
                    finished_at: r.finished_at.as_deref().map(ts).transpose()?,
                })
            })
            .collect()
    }

    async fn due_instances(
        &self,
        now: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<WorkflowInstance>> {
        let now = clock::format(now);
        let rows: Vec<InstanceRow> = sqlx::query_as(instances!(
            "WHERE status IN ('queued', 'running', 'sleeping', 'waiting', 'retrying') \
             AND next_at IS NOT NULL AND next_at <= ?1 AND paused_at IS NULL \
             AND (lease_until IS NULL OR lease_until <= ?1) ORDER BY next_at, id LIMIT ?2"
        ))
        .bind(&now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(InstanceRow::into_instance).collect()
    }

    async fn leased_instances(
        &self,
        (application, environment): (Uuid, &str),
        now: OffsetDateTime,
    ) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM workflow_instances WHERE application_id = ? \
             AND environment = ? AND lease_until > ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(clock::format(now))
        .fetch_one(&self.pool)
        .await?)
    }

    async fn lease_instance(
        &self,
        id: Uuid,
        until: OffsetDateTime,
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let done = sqlx::query(
            "UPDATE workflow_instances SET lease_until = ?, updated_at = ?, calls = calls + 1 \
             WHERE id = ? AND status NOT IN ('complete', 'errored', 'terminated') \
             AND paused_at IS NULL AND (lease_until IS NULL OR lease_until <= ?)",
        )
        .bind(clock::format(until))
        .bind(clock::format(now))
        .bind(id.to_string())
        .bind(clock::format(now))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    async fn record_step(&self, instance: Uuid, step: &WorkflowStep) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let existing: Option<i64> =
            sqlx::query_scalar("SELECT seq FROM workflow_steps WHERE instance_id = ? AND name = ?")
                .bind(instance.to_string())
                .bind(&step.name)
                .fetch_optional(&mut *tx)
                .await?;
        let seq = if let Some(seq) = existing {
            seq
        } else {
            let next: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM workflow_steps WHERE instance_id = ?",
            )
            .bind(instance.to_string())
            .fetch_one(&mut *tx)
            .await?;
            if next > i64::from(MAX_STEPS) {
                return Err(StoreError::Conflict);
            }
            next
        };
        sqlx::query(
            "INSERT INTO workflow_steps (instance_id, seq, name, status, output, error, \
             attempts, started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (instance_id, seq) DO UPDATE SET status = excluded.status, \
             output = excluded.output, error = excluded.error, attempts = excluded.attempts, \
             finished_at = excluded.finished_at",
        )
        .bind(instance.to_string())
        .bind(seq)
        .bind(&step.name)
        .bind(&step.status)
        .bind(&step.output)
        .bind(&step.error)
        .bind(i64::from(step.attempts))
        .bind(clock::format(step.started_at))
        .bind(step.finished_at.map(clock::format))
        .execute(&mut *tx)
        .await?;
        let fields = [
            ("status", serde_json::json!(step.status)),
            ("attempts", serde_json::json!(step.attempts)),
            ("error", serde_json::json!(step.error)),
        ];
        append(
            &mut tx,
            instance,
            step.finished_at.unwrap_or(step.started_at),
            ("step", Some(&step.name)),
            detail(&fields),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_instance(
        &self,
        id: Uuid,
        u: &InstanceUpdate,
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        let finished = matches!(u.status.as_str(), "complete" | "errored" | "terminated");
        let done = sqlx::query(
            "UPDATE workflow_instances SET status = ?, next_at = ?, attempt = ?, wait_step = ?, \
             wait_event = ?, output = COALESCE(?, output), error = ?, lease_until = NULL, \
             updated_at = ?, finished_at = CASE WHEN ? = 1 THEN ? ELSE finished_at END \
             WHERE id = ? AND status <> 'terminated'",
        )
        .bind(&u.status)
        .bind(u.next_at.map(clock::format))
        .bind(i64::from(u.attempt))
        .bind(&u.wait_step)
        .bind(&u.wait_event)
        .bind(&u.output)
        .bind(&u.error)
        .bind(clock::format(now))
        .bind(finished)
        .bind(clock::format(now))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        // A step finished in the call is in the history already; `queued` only means "go on".
        if done.rows_affected() == 1 && u.status != "queued" {
            let mut fields = vec![
                ("next_at", serde_json::json!(u.next_at.map(clock::format))),
                ("event", serde_json::json!(u.wait_event)),
                (
                    "attempt",
                    serde_json::json!((u.attempt > 0).then_some(u.attempt)),
                ),
                ("error", serde_json::json!(u.error)),
            ];
            fields.extend(u.history.iter().cloned());
            let mut conn = self.pool.acquire().await?;
            append(
                &mut conn,
                id,
                now,
                (&u.status, u.wait_step.as_deref().or(u.step.as_deref())),
                detail(&fields),
            )
            .await?;
        }
        Ok(())
    }

    async fn terminate_instance(&self, id: Uuid, now: OffsetDateTime) -> StoreResult<bool> {
        let done = sqlx::query(
            "UPDATE workflow_instances SET status = 'terminated', next_at = NULL, \
             updated_at = ?1, finished_at = ?1 WHERE id = ?2 \
             AND status NOT IN ('complete', 'errored', 'terminated')",
        )
        .bind(clock::format(now))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        let changed = done.rows_affected() == 1;
        if changed {
            let mut conn = self.pool.acquire().await?;
            append(&mut conn, id, now, ("terminated", None), None).await?;
        }
        Ok(changed)
    }

    async fn add_event(
        &self,
        instance: Uuid,
        kind: &str,
        payload: &str,
        now: OffsetDateTime,
    ) -> StoreResult<Uuid> {
        let id = Uuid::new_v4();
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO workflow_events (id, instance_id, type, payload, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(instance.to_string())
        .bind(kind)
        .bind(payload)
        .bind(clock::format(now))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE workflow_instances SET next_at = ? WHERE id = ? AND status = 'waiting' \
             AND wait_event = ?",
        )
        .bind(clock::format(now))
        .bind(instance.to_string())
        .bind(kind)
        .execute(&mut *tx)
        .await?;
        let fields = [("type", serde_json::json!(kind))];
        append(&mut tx, instance, now, ("event", None), detail(&fields)).await?;
        tx.commit().await?;
        Ok(id)
    }

    async fn take_event(
        &self,
        instance: Uuid,
        kind: &str,
        now: OffsetDateTime,
    ) -> StoreResult<Option<String>> {
        let row: Option<(String, String)> = sqlx::query_as(
            "UPDATE workflow_events SET consumed_at = ? WHERE id = (SELECT id FROM \
             workflow_events WHERE instance_id = ? AND type = ? AND consumed_at IS NULL \
             ORDER BY created_at, id LIMIT 1) RETURNING id, payload",
        )
        .bind(clock::format(now))
        .bind(instance.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(_, payload)| payload))
    }

    async fn prune_workflows(&self, before: OffsetDateTime) -> StoreResult<u64> {
        let done = sqlx::query(
            "DELETE FROM workflow_instances WHERE finished_at IS NOT NULL AND finished_at < ?",
        )
        .bind(clock::format(before))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }
}
