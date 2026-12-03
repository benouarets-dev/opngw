//! Bindings of application environments (ADR-0083): which buckets, SQLite databases and
//! standalone PostgreSQL databases an environment reaches through the bindings proxy.

use async_trait::async_trait;
use uuid::Uuid;

use super::sqlite::uuid;
use super::{SqliteStore, StoreResult};
use crate::clock;

/// One binding of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentBinding {
    /// Resource name; the name the binding has in the environment's network.
    pub name: String,
    /// `bucket`, `sqlite` or `postgres`.
    pub kind: String,
    /// Bucket id, SQLite database id or standalone PostgreSQL instance id.
    pub target: String,
    /// Where the gateways forward (storage or database node); `None` for PostgreSQL.
    pub address: Option<String>,
}

/// A binding as the gateways need it: whose it is and where it leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingRoute {
    pub application: Uuid,
    pub environment: String,
    pub name: String,
    pub kind: String,
    /// `host:port` targets; empty for a PostgreSQL database whose container does not run.
    pub targets: Vec<String>,
}

/// An environment that binds a standalone PostgreSQL database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundEnvironment {
    pub application: Uuid,
    pub application_name: String,
    pub environment: String,
    pub resource: String,
}

/// The bindings of one environment assigned to a runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerEnvironment {
    pub tenant: Uuid,
    pub application: Uuid,
    pub environment: String,
    pub bindings: Vec<EnvironmentBinding>,
}

#[async_trait]
pub trait BindingStore: Send + Sync + std::fmt::Debug {
    /// Replaces the bindings of an environment.
    async fn set_environment_bindings(
        &self,
        (tenant, application, environment): (Uuid, Uuid, &str),
        bindings: &[EnvironmentBinding],
    ) -> StoreResult<()>;
    /// Environments with a workload on the runner that bind a standalone PostgreSQL instance
    /// (by instance id), by application and environment.
    async fn instance_bindings(&self, instance: Uuid) -> StoreResult<Vec<BoundEnvironment>>;
    /// The environments assigned to a runner that have bindings.
    async fn runner_bindings(&self, node: Uuid) -> StoreResult<Vec<RunnerEnvironment>>;
    /// Every binding of an environment that runs somewhere, with its targets (snapshot).
    async fn binding_routes(&self) -> StoreResult<Vec<BindingRoute>>;
}

#[async_trait]
impl BindingStore for SqliteStore {
    async fn set_environment_bindings(
        &self,
        (tenant, application, environment): (Uuid, Uuid, &str),
        bindings: &[EnvironmentBinding],
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "DELETE FROM environment_bindings WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?;
        let now = clock::format(clock::now());
        for binding in bindings {
            sqlx::query(
                "INSERT INTO environment_bindings (application_id, environment, tenant_id, name, \
                 kind, target, address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(tenant.to_string())
            .bind(&binding.name)
            .bind(&binding.kind)
            .bind(&binding.target)
            .bind(&binding.address)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn instance_bindings(&self, instance: Uuid) -> StoreResult<Vec<BoundEnvironment>> {
        // Only environments that still run something count (a removed environment keeps its
        // rows until the application is removed).
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT b.application_id, a.name, b.environment, b.name FROM environment_bindings b \
             JOIN applications a ON a.id = b.application_id \
             WHERE b.kind = 'postgres' AND b.target = ? AND EXISTS (SELECT 1 FROM \
             runner_workloads w WHERE w.application_id = b.application_id \
             AND w.environment = b.environment) \
             ORDER BY a.name, b.environment, b.name",
        )
        .bind(instance.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(application, application_name, environment, resource)| {
                Ok(BoundEnvironment {
                    application: uuid(&application)?,
                    application_name,
                    environment,
                    resource,
                })
            })
            .collect()
    }

    async fn runner_bindings(&self, node: Uuid) -> StoreResult<Vec<RunnerEnvironment>> {
        let rows: Vec<RunnerRow> = sqlx::query_as(
            "SELECT b.tenant_id, b.application_id, b.environment, b.name, b.kind, b.target, \
                 b.address FROM environment_bindings b WHERE EXISTS (SELECT 1 FROM \
                 runner_workloads w WHERE w.node_id = ?1 AND w.application_id = b.application_id \
                 AND w.environment = b.environment) \
                 OR EXISTS (SELECT 1 FROM environment_scale s WHERE s.node_id = ?1 \
                 AND s.application_id = b.application_id AND s.environment = b.environment) \
                 ORDER BY b.application_id, b.environment, b.name",
        )
        .bind(node.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<RunnerEnvironment> = Vec::new();
        for (tenant, application, environment, name, kind, target, address) in rows {
            let (tenant, application) = (uuid(&tenant)?, uuid(&application)?);
            let binding = EnvironmentBinding {
                name,
                kind,
                target,
                address,
            };
            match out.last_mut() {
                Some(last)
                    if last.application == application && last.environment == environment =>
                {
                    last.bindings.push(binding);
                }
                _ => out.push(RunnerEnvironment {
                    tenant,
                    application,
                    environment,
                    bindings: vec![binding],
                }),
            }
        }
        Ok(out)
    }

    async fn binding_routes(&self) -> StoreResult<Vec<BindingRoute>> {
        let mut conn = self.pool.acquire().await?;
        routes(&mut conn).await
    }
}

/// Bindings of environments that run on a runner, with their targets: the stored address, or
/// for PostgreSQL the published address of the instance's running container.
/// application, environment, name, kind, stored address, published address
type RouteRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);
/// tenant, application, environment, name, kind, target, address
type RunnerRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
);

pub(super) async fn routes(conn: &mut sqlx::SqliteConnection) -> StoreResult<Vec<BindingRoute>> {
    let rows: Vec<RouteRow> = sqlx::query_as(
        "SELECT b.application_id, b.environment, b.name, b.kind, b.address, c.address \
             FROM environment_bindings b \
             LEFT JOIN postgres_instances i ON b.kind = 'postgres' AND i.id = b.target \
             LEFT JOIN runner_containers c ON c.workload_id = i.workload_id \
             AND c.node_id = i.node_id AND c.replica = 0 AND c.address IS NOT NULL \
             AND c.state IN ('running', 'healthy') \
             WHERE EXISTS (SELECT 1 FROM runner_workloads w \
             WHERE w.application_id = b.application_id AND w.environment = b.environment) \
             ORDER BY b.application_id, b.environment, b.name",
    )
    .fetch_all(&mut *conn)
    .await?;
    rows.into_iter()
        .map(
            |(application, environment, name, kind, address, published)| {
                Ok(BindingRoute {
                    application: uuid(&application)?,
                    environment,
                    name,
                    kind,
                    targets: address.or(published).into_iter().collect(),
                })
            },
        )
        .collect::<StoreResult<_>>()
}
