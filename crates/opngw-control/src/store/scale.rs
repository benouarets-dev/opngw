//! Scale to zero (ADR-0085): the sleep state of application environments that turned it on.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::clock;

/// Where an environment is in its sleep cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScaleState {
    /// The sleeping components run and get traffic.
    Running,
    /// Idle: their pools are empty, the containers finish requests in flight.
    Stopping,
    /// Asleep: their containers are removed.
    Idle,
    /// Woken: their containers start again.
    Starting,
}

impl ScaleState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Idle => "idle",
            Self::Starting => "starting",
        }
    }

    fn parse(text: &str) -> StoreResult<Self> {
        Ok(match text {
            "running" => Self::Running,
            "stopping" => Self::Stopping,
            "idle" => Self::Idle,
            "starting" => Self::Starting,
            other => return Err(StoreError::Corrupt(format!("scale state {other:?}"))),
        })
    }
}

/// What the manifest of the live deployment says about an environment's sleep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleConfig {
    pub application: Uuid,
    pub environment: String,
    pub tenant: Uuid,
    /// The runner of the live deployment.
    pub node: Uuid,
    /// Components that sleep, sorted.
    pub participants: Vec<String>,
    pub idle_seconds: u64,
}

/// One environment with scale to zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentScale {
    pub config: ScaleConfig,
    pub state: ScaleState,
    /// Newest request any gateway reported.
    pub last_activity_at: Option<OffsetDateTime>,
    pub changed_at: OffsetDateTime,
    pub woken_at: Option<OffsetDateTime>,
    pub cold_starts: u64,
    pub last_cold_start_ms: Option<u64>,
    /// Why it was last woken: `request` or `invocation` (ADR-0087).
    pub woken_for: Option<String>,
    /// Invocations of its components in flight (ADR-0087).
    pub invocations: u64,
    /// When the last invocation ended.
    pub invoked_at: Option<OffsetDateTime>,
}

#[async_trait]
pub trait ScaleStore: Send + Sync + std::fmt::Debug {
    /// Every environment with scale to zero.
    async fn scaled_environments(&self) -> StoreResult<Vec<EnvironmentScale>>;
    /// Records the configuration; a new environment starts `running` at `now`, an existing one
    /// keeps its state.
    async fn configure_scale(&self, config: &ScaleConfig, now: OffsetDateTime) -> StoreResult<()>;
    /// Forgets an environment (scale to zero turned off, or no live deployment).
    async fn remove_scale(&self, application: Uuid, environment: &str) -> StoreResult<()>;
    /// Moves an environment from `from` to `to` if it is still in `from`; returns whether it
    /// moved. Entering `starting` records the wake time; `starting → running` counts a cold
    /// start and its duration.
    async fn transition_scale(
        &self,
        application: Uuid,
        environment: &str,
        from: ScaleState,
        to: ScaleState,
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Moves an environment to `running` from any state (a deployment runs it).
    async fn force_running(
        &self,
        application: Uuid,
        environment: &str,
        now: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Raises the last activity to `at` (never lowers it).
    async fn record_activity(
        &self,
        application: Uuid,
        environment: &str,
        at: OffsetDateTime,
    ) -> StoreResult<()>;
}

#[derive(sqlx::FromRow)]
struct Row {
    application_id: String,
    environment: String,
    tenant_id: String,
    node_id: String,
    participants: String,
    idle_seconds: i64,
    state: String,
    last_activity_at: Option<String>,
    changed_at: String,
    woken_at: Option<String>,
    cold_starts: i64,
    last_cold_start_ms: Option<i64>,
    woken_for: Option<String>,
    invocations: i64,
    invoked_at: Option<String>,
}

impl Row {
    fn into_scale(self) -> StoreResult<EnvironmentScale> {
        let number =
            |n: i64| u64::try_from(n).map_err(|_| StoreError::Corrupt(format!("scale number {n}")));
        Ok(EnvironmentScale {
            config: ScaleConfig {
                application: uuid(&self.application_id)?,
                environment: self.environment,
                tenant: uuid(&self.tenant_id)?,
                node: uuid(&self.node_id)?,
                participants: serde_json::from_str(&self.participants)
                    .map_err(|e| StoreError::Corrupt(format!("participants: {e}")))?,
                idle_seconds: number(self.idle_seconds)?,
            },
            state: ScaleState::parse(&self.state)?,
            last_activity_at: self.last_activity_at.as_deref().map(ts).transpose()?,
            changed_at: ts(&self.changed_at)?,
            woken_at: self.woken_at.as_deref().map(ts).transpose()?,
            cold_starts: number(self.cold_starts)?,
            last_cold_start_ms: self.last_cold_start_ms.map(number).transpose()?,
            woken_for: self.woken_for,
            invocations: number(self.invocations)?,
            invoked_at: self.invoked_at.as_deref().map(ts).transpose()?,
        })
    }
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[async_trait]
impl ScaleStore for SqliteStore {
    async fn scaled_environments(&self) -> StoreResult<Vec<EnvironmentScale>> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT application_id, environment, tenant_id, node_id, participants, idle_seconds, \
             state, last_activity_at, changed_at, woken_at, cold_starts, last_cold_start_ms, \
             woken_for, invocations, invoked_at FROM environment_scale ORDER BY application_id, environment",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(Row::into_scale).collect()
    }

    async fn configure_scale(&self, config: &ScaleConfig, now: OffsetDateTime) -> StoreResult<()> {
        let participants = serde_json::to_string(&config.participants)
            .map_err(|e| StoreError::Corrupt(format!("participants: {e}")))?;
        sqlx::query(
            "INSERT INTO environment_scale (application_id, environment, tenant_id, node_id, \
             participants, idle_seconds, state, changed_at) VALUES (?, ?, ?, ?, ?, ?, 'running', ?) \
             ON CONFLICT (application_id, environment) DO UPDATE SET tenant_id = excluded.tenant_id, \
             node_id = excluded.node_id, participants = excluded.participants, \
             idle_seconds = excluded.idle_seconds",
        )
        .bind(config.application.to_string())
        .bind(&config.environment)
        .bind(config.tenant.to_string())
        .bind(config.node.to_string())
        .bind(participants)
        .bind(int(config.idle_seconds))
        .bind(clock::format(now))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn remove_scale(&self, application: Uuid, environment: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM environment_scale WHERE application_id = ? AND environment = ?")
            .bind(application.to_string())
            .bind(environment)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn transition_scale(
        &self,
        application: Uuid,
        environment: &str,
        from: ScaleState,
        to: ScaleState,
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let now_text = clock::format(now);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let woken: Option<Option<String>> = sqlx::query_scalar(
            "SELECT woken_at FROM environment_scale WHERE application_id = ? AND environment = ? \
             AND state = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(from.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(woken) = woken else {
            return Ok(false);
        };
        let cold_start_ms = match (from, to, woken) {
            (ScaleState::Starting, ScaleState::Running, Some(woken)) => {
                let elapsed = now - ts(&woken)?;
                Some(int(u64::try_from(elapsed.whole_milliseconds()).unwrap_or(0)))
            }
            _ => None,
        };
        sqlx::query(
            "UPDATE environment_scale SET state = ?, changed_at = ?, \
             woken_at = CASE WHEN ? THEN ? ELSE woken_at END, \
             cold_starts = cold_starts + CASE WHEN ? IS NULL THEN 0 ELSE 1 END, \
             last_cold_start_ms = COALESCE(?, last_cold_start_ms) \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(to.as_str())
        .bind(&now_text)
        .bind(to == ScaleState::Starting)
        .bind(&now_text)
        .bind(cold_start_ms)
        .bind(cold_start_ms)
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn force_running(
        &self,
        application: Uuid,
        environment: &str,
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE environment_scale SET state = 'running', changed_at = ? \
             WHERE application_id = ? AND environment = ? AND state <> 'running'",
        )
        .bind(clock::format(now))
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_activity(
        &self,
        application: Uuid,
        environment: &str,
        at: OffsetDateTime,
    ) -> StoreResult<()> {
        let at = clock::format(at);
        sqlx::query(
            "UPDATE environment_scale SET last_activity_at = ? WHERE application_id = ? \
             AND environment = ? AND (last_activity_at IS NULL OR last_activity_at < ?)",
        )
        .bind(&at)
        .bind(application.to_string())
        .bind(environment)
        .bind(&at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
