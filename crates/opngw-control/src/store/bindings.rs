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
    /// `bucket`, `sqlite`, `postgres`, `service` (ADR-0087), `kv`, `queue`, `workflow` or
    /// `durable_object` (ADR-0121), `browser` (ADR-0130; for the runners its target is the
    /// tenant's limits as JSON).
    pub kind: String,
    /// Bucket id, SQLite database id, standalone PostgreSQL instance id, for a service
    /// `<application id>/<environment>/<component>`, for a Durable Object namespace
    /// `<component>/<class>/<runtime>`.
    pub target: String,
    /// Where the gateways forward (storage or database node); `None` for PostgreSQL and services.
    pub address: Option<String>,
    /// A service's target workload, or the isolate of a Durable Object namespace in workerd: the
    /// gateways forward to its ready instances.
    pub workload: Option<String>,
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
                 kind, target, address, workload, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(tenant.to_string())
            .bind(&binding.name)
            .bind(&binding.kind)
            .bind(&binding.target)
            .bind(&binding.address)
            .bind(&binding.workload)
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
                 b.address, b.workload FROM environment_bindings b WHERE EXISTS (SELECT 1 FROM \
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
        let mut limits = std::collections::HashMap::new();
        for (tenant, application, environment, name, kind, mut target, address, workload) in rows {
            let (tenant, application) = (uuid(&tenant)?, uuid(&application)?);
            // A browser carries its tenant's current limits (ADR-0130 §1), so a change reaches
            // the runners as a new binding set.
            if kind == "browser" {
                if let std::collections::hash_map::Entry::Vacant(entry) = limits.entry(tenant) {
                    entry.insert(super::browser::get(&self.pool, tenant).await?);
                }
                let networks =
                    super::browser::egress(&self.pool, application, &environment).await?;
                target = limits[&tenant].settings(tenant, &networks);
            }
            let binding = EnvironmentBinding {
                name,
                kind,
                target,
                address,
                workload,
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
/// tenant, application, environment, name, kind, target, address, workload
type RunnerRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

pub(super) async fn routes(conn: &mut sqlx::SqliteConnection) -> StoreResult<Vec<BindingRoute>> {
    let rows: Vec<RouteRow> = sqlx::query_as(
        "SELECT b.application_id, b.environment, b.name, b.kind, b.address, \
             COALESCE(c.address, s.address) FROM environment_bindings b \
             LEFT JOIN postgres_instances i ON b.kind = 'postgres' AND i.id = b.target \
             LEFT JOIN runner_containers c ON c.workload_id = i.workload_id \
             AND c.node_id = i.node_id AND c.replica = 0 AND c.address IS NOT NULL \
             AND c.state IN ('running', 'healthy') \
             LEFT JOIN runner_containers s ON b.kind IN ('service', 'durable_object') \
             AND s.workload_id = b.workload \
             AND s.address IS NOT NULL AND s.state IN ('running', 'healthy') \
             WHERE EXISTS (SELECT 1 FROM runner_workloads w \
             WHERE w.application_id = b.application_id AND w.environment = b.environment) \
             ORDER BY b.application_id, b.environment, b.name",
    )
    .fetch_all(&mut *conn)
    .await?;
    // A service has a row per ready instance of its target: one route with every target.
    let mut out: Vec<BindingRoute> = Vec::new();
    for (application, environment, name, kind, address, published) in rows {
        let application = uuid(&application)?;
        let target = address.or(published);
        match out.last_mut() {
            Some(last)
                if last.application == application
                    && last.environment == environment
                    && last.name == name =>
            {
                last.targets.extend(target);
                last.targets.sort();
                last.targets.dedup();
            }
            _ => out.push(BindingRoute {
                application,
                environment,
                name,
                kind,
                targets: target.into_iter().collect(),
            }),
        }
    }
    Ok(out)
}
