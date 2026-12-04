//! Cron fires, components that run on demand and invocations of sleeping environments
//! (ADR-0087).

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{ts, uuid};
use super::{SqliteStore, StoreResult};
use crate::clock;

/// Which fire of which trigger: application, environment, component, expression and minute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronFire {
    pub tenant: Uuid,
    pub application: Uuid,
    pub environment: String,
    pub component: String,
    pub cron: String,
    pub scheduled_at: OffsetDateTime,
}

/// How a fire ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronOutcome {
    pub succeeded: bool,
    pub http_status: Option<u16>,
    pub duration_ms: u64,
    /// At most 4 KiB.
    pub error: Option<String>,
    /// The workflow instance the fire started.
    pub instance: Option<Uuid>,
}

/// A recorded fire, for the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronRun {
    pub environment: String,
    pub component: String,
    pub cron: String,
    pub scheduled_at: OffsetDateTime,
    /// `running`, `succeeded` or `failed`.
    pub status: String,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    pub duration_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub error: Option<String>,
    pub instance: Option<Uuid>,
}

/// Fires kept per trigger.
pub const CRON_HISTORY: i64 = 100;

#[async_trait]
pub trait TriggerStore: Send + Sync + std::fmt::Debug {
    /// Records a fire as `running` unless it was recorded before; returns whether this call did.
    async fn claim_cron_fire(&self, fire: &CronFire, now: OffsetDateTime) -> StoreResult<bool>;
    /// Records how a fire ended and drops the oldest fires of its trigger beyond
    /// [`CRON_HISTORY`].
    async fn finish_cron_fire(
        &self,
        fire: &CronFire,
        outcome: &CronOutcome,
        now: OffsetDateTime,
    ) -> StoreResult<()>;
    /// The newest fires of an application, newest first.
    async fn cron_runs(
        &self,
        application: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<CronRun>, i64)>;
    /// The newest fire of every trigger of an environment.
    async fn last_cron_runs(
        &self,
        (application, environment): (Uuid, &str),
    ) -> StoreResult<Vec<CronRun>>;

    /// Makes `components` of an environment the ones that run only on demand (their workloads
    /// leave the runner's assignment while they have none); others of the environment are
    /// forgotten. Returns whether the runner's assignment changed.
    async fn set_on_demand(
        &self,
        (application, environment, node): (Uuid, &str, Uuid),
        components: &[String],
    ) -> StoreResult<bool>;
    /// Gives an on-demand component demand until at least `until`; returns the runner whose
    /// assignment changed (the component was not assigned before), or `None`.
    async fn demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
        until: OffsetDateTime,
    ) -> StoreResult<Option<Uuid>>;
    /// Sets the end of a component's demand to `until` (after its invocation, a short linger).
    async fn release_demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
        until: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Ends every demand that has passed; returns the runners whose assignment changed.
    async fn expire_demand(&self, now: OffsetDateTime) -> StoreResult<Vec<Uuid>>;
    /// Whether a component runs only on demand.
    async fn on_demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
    ) -> StoreResult<bool>;
    /// Raises a runner's assignment version so it reads its assignment again.
    async fn bump_assignment(&self, node: Uuid) -> StoreResult<()>;

    /// Counts invocations in flight of a sleeping-capable environment (`delta` ±1); the first
    /// one of a wake marks it as woken for an invocation.
    async fn count_invocation(
        &self,
        (application, environment): (Uuid, &str),
        delta: i64,
    ) -> StoreResult<()>;
    /// Records why an environment was woken (`request` or `invocation`).
    async fn set_woken_for(
        &self,
        (application, environment): (Uuid, &str),
        reason: &str,
    ) -> StoreResult<()>;
}

fn run_of(
    (
        environment,
        component,
        cron,
        scheduled_at,
        status,
        started_at,
        finished_at,
        duration_ms,
        http_status,
        error,
        instance,
    ): RunRow,
) -> StoreResult<CronRun> {
    Ok(CronRun {
        environment,
        component,
        cron,
        scheduled_at: ts(&scheduled_at)?,
        status,
        started_at: ts(&started_at)?,
        finished_at: finished_at.as_deref().map(ts).transpose()?,
        duration_ms: duration_ms.and_then(|d| u64::try_from(d).ok()),
        http_status: http_status.and_then(|s| u16::try_from(s).ok()),
        error,
        instance: instance.as_deref().map(uuid).transpose()?,
    })
}

type RunRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

#[async_trait]
impl TriggerStore for SqliteStore {
    async fn claim_cron_fire(&self, fire: &CronFire, now: OffsetDateTime) -> StoreResult<bool> {
        let done = sqlx::query(
            "INSERT INTO cron_runs (application_id, environment, component, cron, scheduled_at, \
             tenant_id, status, started_at) VALUES (?, ?, ?, ?, ?, ?, 'running', ?) \
             ON CONFLICT DO NOTHING",
        )
        .bind(fire.application.to_string())
        .bind(&fire.environment)
        .bind(&fire.component)
        .bind(&fire.cron)
        .bind(clock::format(fire.scheduled_at))
        .bind(fire.tenant.to_string())
        .bind(clock::format(now))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    async fn finish_cron_fire(
        &self,
        fire: &CronFire,
        outcome: &CronOutcome,
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "UPDATE cron_runs SET status = ?, finished_at = ?, duration_ms = ?, http_status = ?, \
             error = ?, instance_id = ? WHERE application_id = ? AND environment = ? \
             AND component = ? AND cron = ? AND scheduled_at = ?",
        )
        .bind(if outcome.succeeded {
            "succeeded"
        } else {
            "failed"
        })
        .bind(clock::format(now))
        .bind(i64::try_from(outcome.duration_ms).unwrap_or(i64::MAX))
        .bind(outcome.http_status.map(i64::from))
        .bind(&outcome.error)
        .bind(outcome.instance.map(|i| i.to_string()))
        .bind(fire.application.to_string())
        .bind(&fire.environment)
        .bind(&fire.component)
        .bind(&fire.cron)
        .bind(clock::format(fire.scheduled_at))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM cron_runs WHERE application_id = ?1 AND environment = ?2 \
             AND component = ?3 AND cron = ?4 AND scheduled_at NOT IN (SELECT scheduled_at \
             FROM cron_runs WHERE application_id = ?1 AND environment = ?2 AND component = ?3 \
             AND cron = ?4 ORDER BY scheduled_at DESC LIMIT ?5)",
        )
        .bind(fire.application.to_string())
        .bind(&fire.environment)
        .bind(&fire.component)
        .bind(&fire.cron)
        .bind(CRON_HISTORY)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn cron_runs(
        &self,
        application: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<CronRun>, i64)> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM cron_runs WHERE application_id = ?")
                .bind(application.to_string())
                .fetch_one(&self.pool)
                .await?;
        let rows: Vec<RunRow> = sqlx::query_as(
            "SELECT environment, component, cron, scheduled_at, status, started_at, finished_at, \
             duration_ms, http_status, error, instance_id FROM cron_runs \
             WHERE application_id = ? ORDER BY scheduled_at DESC, component, cron \
             LIMIT ? OFFSET ?",
        )
        .bind(application.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let runs = rows.into_iter().map(run_of).collect::<StoreResult<_>>()?;
        Ok((runs, total))
    }

    async fn last_cron_runs(
        &self,
        (application, environment): (Uuid, &str),
    ) -> StoreResult<Vec<CronRun>> {
        let rows: Vec<RunRow> = sqlx::query_as(
            "SELECT environment, component, cron, scheduled_at, status, started_at, finished_at, \
             duration_ms, http_status, error, instance_id FROM cron_runs AS c \
             WHERE application_id = ?1 AND environment = ?2 AND scheduled_at = \
             (SELECT MAX(scheduled_at) FROM cron_runs WHERE application_id = ?1 \
             AND environment = ?2 AND component = c.component AND cron = c.cron)",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(run_of).collect()
    }

    async fn set_on_demand(
        &self,
        (application, environment, node): (Uuid, &str, Uuid),
        components: &[String],
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: Vec<(String, String)> = sqlx::query_as(
            "SELECT component, node_id FROM component_demand WHERE application_id = ? \
             AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&mut *tx)
        .await?;
        let node_text = node.to_string();
        let unchanged = current.len() == components.len()
            && current
                .iter()
                .all(|(c, n)| components.contains(c) && *n == node_text);
        if unchanged {
            return Ok(false);
        }
        sqlx::query("DELETE FROM component_demand WHERE application_id = ? AND environment = ?")
            .bind(application.to_string())
            .bind(environment)
            .execute(&mut *tx)
            .await?;
        for component in components {
            sqlx::query(
                "INSERT INTO component_demand (application_id, environment, component, node_id) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(component)
            .bind(&node_text)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
        until: OffsetDateTime,
    ) -> StoreResult<Option<Uuid>> {
        let until = clock::format(until);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT node_id, until FROM component_demand WHERE application_id = ? \
             AND environment = ? AND component = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(component)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((node, current)) = row else {
            return Ok(None);
        };
        if current.as_ref().is_some_and(|c| *c >= until) {
            return Ok(None);
        }
        sqlx::query(
            "UPDATE component_demand SET until = ? WHERE application_id = ? AND environment = ? \
             AND component = ?",
        )
        .bind(&until)
        .bind(application.to_string())
        .bind(environment)
        .bind(component)
        .execute(&mut *tx)
        .await?;
        let changed = current.is_none();
        if changed {
            bump(&mut tx, &node).await?;
        }
        tx.commit().await?;
        Ok(if changed { Some(uuid(&node)?) } else { None })
    }

    async fn release_demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
        until: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE component_demand SET until = ? WHERE application_id = ? AND environment = ? \
             AND component = ? AND until IS NOT NULL",
        )
        .bind(clock::format(until))
        .bind(application.to_string())
        .bind(environment)
        .bind(component)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn expire_demand(&self, now: OffsetDateTime) -> StoreResult<Vec<Uuid>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let nodes: Vec<String> = sqlx::query_scalar(
            "UPDATE component_demand SET until = NULL WHERE until IS NOT NULL AND until <= ? \
             RETURNING node_id",
        )
        .bind(clock::format(now))
        .fetch_all(&mut *tx)
        .await?;
        let mut out = Vec::new();
        for node in nodes {
            let id = uuid(&node)?;
            if !out.contains(&id) {
                bump(&mut tx, &node).await?;
                out.push(id);
            }
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn on_demand(
        &self,
        (application, environment, component): (Uuid, &str, &str),
    ) -> StoreResult<bool> {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM component_demand WHERE application_id = ? AND environment = ? \
             AND component = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(component)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }

    async fn bump_assignment(&self, node: Uuid) -> StoreResult<()> {
        let mut conn = self.pool.acquire().await?;
        bump(&mut conn, &node.to_string()).await
    }

    async fn count_invocation(
        &self,
        (application, environment): (Uuid, &str),
        delta: i64,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE environment_scale SET invocations = MAX(0, invocations + ?1), \
             invoked_at = CASE WHEN ?1 < 0 THEN ?2 ELSE invoked_at END \
             WHERE application_id = ?3 AND environment = ?4",
        )
        .bind(delta)
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_woken_for(
        &self,
        (application, environment): (Uuid, &str),
        reason: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE environment_scale SET woken_for = ? WHERE application_id = ? \
             AND environment = ?",
        )
        .bind(reason)
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

async fn bump(conn: &mut sqlx::SqliteConnection, node: &str) -> StoreResult<()> {
    sqlx::query(
        "UPDATE nodes SET assignment_version = assignment_version + 1 WHERE id = ? \
         AND role = 'runner'",
    )
    .bind(node)
    .execute(conn)
    .await?;
    Ok(())
}
