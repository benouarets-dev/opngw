//! Bindings of application environments (ADR-0083): which buckets, SQLite databases and
//! standalone PostgreSQL databases an environment reaches through the bindings proxy.

use crate::store::db::DbConn;
use async_trait::async_trait;
use uuid::Uuid;

use super::sqlite::uuid;
use super::{SqliteStore, StoreResult};
use crate::clock;

/// Every kind of [`EnvironmentBinding`] that provisioning stores; the table has no CHECK of its
/// own (migration 0154), a test makes sure provisioning uses no other.
pub const BINDING_KINDS: &[&str] = &[
    "bucket",
    "sqlite",
    "postgres",
    "service",
    "kv",
    "queue",
    "workflow",
    crate::provision::OBJECT_BINDING,
    "email",
    "images",
    "vectorize",
    "browser",
    "realtime",
    "analytics_engine",
];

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
    /// SQLite: the database nodes holding a copy, per region, the primary's first (ADR-0125
    /// addendum); gateways of a region try those before `targets`.
    pub regional: Vec<(String, Vec<String>)>,
    /// A service binding to a component with `mtls`: its name, which the gateway checks in the
    /// target's certificate (ADR-0162 §3).
    pub tls_name: Option<String>,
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
        let mut tx = self.pool.begin_write().await?;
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
/// application, environment, name, kind, stored address, published address, target, the
/// service target's workload spec
type RouteRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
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

pub(super) async fn routes(conn: &mut DbConn) -> StoreResult<Vec<BindingRoute>> {
    let rows: Vec<RouteRow> = sqlx::query_as(
        "SELECT b.application_id, b.environment, b.name, b.kind, b.address, \
             COALESCE(c.address, s.address), b.target, t.spec FROM environment_bindings b \
             LEFT JOIN postgres_instances i ON b.kind = 'postgres' AND i.id = b.target \
             LEFT JOIN runner_containers c ON c.workload_id = i.workload_id \
             AND c.node_id = i.node_id AND c.replica = 0 AND c.address IS NOT NULL \
             AND c.state IN ('running', 'healthy') \
             LEFT JOIN runner_containers s ON b.kind IN ('service', 'durable_object') \
             AND s.workload_id = b.workload \
             AND s.address IS NOT NULL AND s.state IN ('running', 'healthy') \
             LEFT JOIN runner_workloads t ON b.kind = 'service' AND t.id = b.workload \
             WHERE EXISTS (SELECT 1 FROM runner_workloads w \
             WHERE w.application_id = b.application_id AND w.environment = b.environment) \
             ORDER BY b.application_id, b.environment, b.name",
    )
    .fetch_all(&mut *conn)
    .await?;
    // SQLite bindings reach the database nodes of their region first (ADR-0125 addendum).
    let replication = super::databases::replication_settings(&mut *conn).await?;
    let nodes = if replication.is_empty() {
        Vec::new()
    } else {
        super::databases::database_nodes(&mut *conn).await?
    };
    let regional = |kind: &str, target: &str| -> Vec<(String, Vec<String>)> {
        let Some((mode, primary_region, replica_regions)) = (kind == "sqlite")
            .then(|| Uuid::parse_str(target).ok())
            .flatten()
            .and_then(|id| replication.get(&id))
        else {
            return Vec::new();
        };
        crate::databases::regional_targets(
            &nodes,
            crate::databases::Replication {
                mode,
                primary_region: primary_region.as_deref(),
                replica_regions,
            },
        )
    };
    // A service has a row per ready instance of its target: one route with every target.
    let mut out: Vec<BindingRoute> = Vec::new();
    for (application, environment, name, kind, address, published, target, spec) in rows {
        let application = uuid(&application)?;
        let tls_name = service_tls_name(spec.as_deref());
        let binding_target = target;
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
                regional: regional(&kind, &binding_target),
                name,
                kind,
                targets: target.into_iter().collect(),
                tls_name,
            }),
        }
    }
    Ok(out)
}

/// The name a service target's certificate carries when it serves TLS with its identity
/// (`mtls`, so `OPNGW_MTLS` in its workload; ADR-0162 §3): its component name.
fn service_tls_name(spec: Option<&str>) -> Option<String> {
    spec.and_then(|spec| serde_json::from_str::<opngw_core::workload::Workload>(spec).ok())
        .filter(|w| w.env.contains_key(crate::hosting::MTLS_VARIABLE))
        .map(|w| w.component)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_with_mtls_are_named_for_the_gateways() {
        let workload = |env: &str| {
            format!(
                r#"{{"id":"w","tenant":"t","application":"a","environment":"production","component":"pay","image":"x","replicas":1,"network":"n","env":{{{env}}}}}"#
            )
        };
        assert!(
            serde_json::from_str::<opngw_core::workload::Workload>(&workload("")).is_ok(),
            "the test workload parses"
        );
        assert_eq!(
            service_tls_name(Some(&workload(r#""OPNGW_MTLS":"required""#))).as_deref(),
            Some("pay")
        );
        assert_eq!(service_tls_name(Some(&workload(""))), None);
        assert_eq!(service_tls_name(None), None);
    }

    /// Each `kind: "…"` of an environment binding in provisioning, and the kinds of the KV and
    /// queue bindings it builds from tuples.
    fn provisioned_kinds() -> Vec<String> {
        let source = include_str!("../provision.rs");
        let source = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut kinds: Vec<String> = source
            .split("EnvironmentBinding {")
            .skip(1)
            .filter_map(|rest| {
                let field = rest.split("kind:").nth(1)?.trim_start();
                let literal = field.strip_prefix('"')?;
                Some(literal.split('"').next()?.to_owned())
            })
            .collect();
        for tuple in ["\"kv\")", "\"queue\")"] {
            assert!(
                source.contains(tuple),
                "provisioning no longer builds {tuple}"
            );
            kinds.push(tuple.trim_end_matches(')').trim_matches('"').to_owned());
        }
        assert!(source.contains("kind: OBJECT_BINDING.into()"));
        kinds.push(crate::provision::OBJECT_BINDING.to_owned());
        kinds
    }

    #[test]
    fn provisioning_stores_only_known_kinds() {
        let kinds = provisioned_kinds();
        assert!(kinds.len() >= 12, "{kinds:?}");
        for kind in &kinds {
            assert!(
                BINDING_KINDS.contains(&kind.as_str()),
                "provisioning stores the binding kind {kind}: add it to BINDING_KINDS"
            );
        }
        for kind in BINDING_KINDS {
            assert!(
                kinds.iter().any(|k| k == kind),
                "{kind} is not provisioned any more"
            );
        }
    }

    /// Migration 0133 had a CHECK of the kinds of its time: deployments with email, images,
    /// vectorize or browser bindings failed with "CHECK constraint failed".
    #[tokio::test]
    async fn every_binding_kind_can_be_stored() {
        let store = SqliteStore::open_for_tests().await.unwrap();
        let (org, tenant, app) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'o', 'o', ?)",
        )
        .bind(org.to_string())
        .bind(&now)
        .execute(&store.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenants (id, organization_id, name, slug, created_at) \
             VALUES (?, ?, 't', 't', ?)",
        )
        .bind(tenant.to_string())
        .bind(org.to_string())
        .bind(&now)
        .execute(&store.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO applications (id, tenant_id, name, manifest, created_at, updated_at) \
             VALUES (?, ?, 'shop', '', ?, ?)",
        )
        .bind(app.to_string())
        .bind(tenant.to_string())
        .bind(&now)
        .bind(&now)
        .execute(&store.pool)
        .await
        .unwrap();
        let bindings: Vec<EnvironmentBinding> = BINDING_KINDS
            .iter()
            .map(|kind| EnvironmentBinding {
                name: format!("b-{kind}"),
                kind: (*kind).to_owned(),
                target: "target".into(),
                address: None,
                workload: None,
            })
            .collect();
        store
            .set_environment_bindings((tenant, app, "production"), &bindings)
            .await
            .unwrap();
        let mut stored: Vec<String> =
            sqlx::query_scalar("SELECT kind FROM environment_bindings WHERE application_id = ?")
                .bind(app.to_string())
                .fetch_all(&store.pool)
                .await
                .unwrap();
        stored.sort();
        let mut expected: Vec<String> = BINDING_KINDS.iter().map(|k| (*k).to_owned()).collect();
        expected.sort();
        assert_eq!(stored, expected);
        // Index names are compared on SQLite; the PostgreSQL schema is checked against it as a whole
        // (scripts/pg-schema-compare.py, ADR-0150 §4).
        if store.engine() == crate::store::db::Engine::Sqlite {
            let indexes: Vec<String> = sqlx::query_scalar(
                "SELECT name FROM sqlite_master WHERE type = 'index' \
                 AND tbl_name = 'environment_bindings' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .fetch_all(&store.pool)
            .await
            .unwrap();
            assert_eq!(
                indexes,
                [
                    "environment_bindings_target",
                    "environment_bindings_workload"
                ]
            );
        }
    }
}
