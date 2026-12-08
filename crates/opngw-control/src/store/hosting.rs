//! Application secrets and deployments of hosted applications (M18, ADR-0054).

use std::collections::BTreeMap;

use async_trait::async_trait;
use opngw_core::workload::Workload;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Metadata of an application secret; the value never leaves the store unsealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSecret {
    pub environment: String,
    pub name: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Which of an application's deployments to list; `None` matches every one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentFilter {
    pub environment: Option<String>,
    pub status: Option<DeploymentStatus>,
}

/// Where a deployment stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentStatus {
    /// Images of components built from source are being built.
    Building,
    /// Created; the driver has not assigned anything yet.
    Pending,
    /// The release step runs next to the previous version.
    Releasing,
    /// The new containers start; the previous ones serve until they are ready.
    RollingOut,
    /// Live.
    Succeeded,
    /// Stopped; the previous version (if any) is assigned again.
    Failed,
    /// A newer deployment of the environment started before this one finished.
    Superseded,
}

impl DeploymentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::Pending => "pending",
            Self::Releasing => "releasing",
            Self::RollingOut => "rolling_out",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Superseded => "superseded",
        }
    }

    /// Every status, in the order a deployment passes through them.
    pub const ALL: [Self; 7] = [
        Self::Building,
        Self::Pending,
        Self::Releasing,
        Self::RollingOut,
        Self::Succeeded,
        Self::Failed,
        Self::Superseded,
    ];

    /// The status named `text` ([`Self::as_str`]).
    #[must_use]
    pub fn named(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == text)
    }

    fn parse(text: &str) -> StoreResult<Self> {
        Ok(match text {
            "building" => Self::Building,
            "pending" => Self::Pending,
            "releasing" => Self::Releasing,
            "rolling_out" => Self::RollingOut,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "superseded" => Self::Superseded,
            other => return Err(StoreError::Corrupt(format!("deployment status {other}"))),
        })
    }

    /// Whether the driver still works on it.
    #[must_use]
    pub const fn active(self) -> bool {
        matches!(
            self,
            Self::Building | Self::Pending | Self::Releasing | Self::RollingOut
        )
    }
}

/// Where an application's code lives (ADR-0058).
#[derive(Clone, PartialEq, Eq)]
pub struct AppSource {
    pub application_id: Uuid,
    /// HTTPS URL of the Git repository.
    pub repository: String,
    pub branch: String,
    /// Directory of `opngw.yaml` and the build contexts inside the repository; empty for the root.
    pub path: String,
    /// Access token for a private repository, sealed with the vault.
    pub sealed_token: Option<Vec<u8>>,
    /// GitHub App installation that reads the repository (instead of a token).
    pub installation_id: Option<i64>,
    /// Deploy when the branch receives a push (connected GitHub repositories).
    pub auto_deploy: bool,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for AppSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppSource")
            .field("application_id", &self.application_id)
            .field("repository", &self.repository)
            .field("branch", &self.branch)
            .field("path", &self.path)
            .field("token", &self.sealed_token.as_ref().map(|_| "[sealed]"))
            .field("installation_id", &self.installation_id)
            .field("auto_deploy", &self.auto_deploy)
            .finish_non_exhaustive()
    }
}

/// What to build: the Git context and the image to push.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildSpec {
    pub repository: String,
    /// Branch, tag or commit.
    pub reference: String,
    /// Context directory inside the repository.
    pub context: String,
    /// Dockerfile relative to the context; empty when `dockerfile_text` is used.
    pub dockerfile: String,
    /// A generated Dockerfile (framework presets, ADR-0101).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dockerfile_text: String,
    #[serde(default)]
    pub args: BTreeMap<String, String>,
    /// Name the image is pushed under (build registry).
    pub image: String,
}

/// The preview of one open pull request (ADR-0100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPreview {
    pub application_id: Uuid,
    pub number: u64,
    /// `<base>-pr-<number>`.
    pub environment: String,
    /// Head branch of the pull request.
    pub branch: String,
    /// Head commit at the last update.
    pub sha: String,
    pub title: String,
    /// The pull request on GitHub.
    pub url: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct PreviewRow {
    application_id: String,
    number: i64,
    environment: String,
    branch: String,
    sha: String,
    title: String,
    url: String,
    created_at: String,
    updated_at: String,
}

impl PreviewRow {
    fn into_preview(self) -> StoreResult<AppPreview> {
        Ok(AppPreview {
            application_id: uuid(&self.application_id)?,
            number: u64::try_from(self.number).unwrap_or(0),
            environment: self.environment,
            branch: self.branch,
            sha: self.sha,
            title: self.title,
            url: self.url,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

/// One image build of one component for one deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBuild {
    pub id: Uuid,
    pub deployment_id: Uuid,
    pub application_id: Uuid,
    pub node_id: Uuid,
    pub component: String,
    pub spec: BuildSpec,
    /// `queued`, `running`, `succeeded` or `failed`.
    pub status: String,
    pub digest: Option<String>,
    pub error: Option<String>,
    pub log: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// One rollout of an application environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDeployment {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment: String,
    /// The manifest as deployed.
    pub manifest: String,
    /// The repository commit the manifest, the OpenAPI documents and the builds were read from,
    /// resolved once when the deployment started (ADR-0054 addendum 2026-12-08); `None` without a
    /// connected repository and for deployments made before.
    pub commit_sha: Option<String>,
    /// Image per component.
    pub images: BTreeMap<String, String>,
    /// Release steps, run once before the services start.
    pub releases: Vec<Workload>,
    pub services: Vec<Workload>,
    /// Runner node.
    pub node_id: Uuid,
    pub status: DeploymentStatus,
    pub message: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Includes the API versions of `api` components ([`super::ApiVersionStore`]) and the deployment
/// DNS binding ([`super::DnsBindingStore`], ADR-0168 §3).
/// An isolate raised to a larger memory class after its V8 heap ran out (ADR-0086 addendum
/// 2026-12-08, option A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolateRaise {
    pub application_id: Uuid,
    pub environment: String,
    pub component: String,
    /// The effective budget.
    pub memory_bytes: u64,
    /// Classes above the manifest's budget (at most 2).
    pub steps: u32,
    /// The restart handled last.
    pub restarted_at: OffsetDateTime,
    /// Why the last raise was refused: `max_steps`, `max_memory` or `no_capacity`.
    pub refused: Option<String>,
}

#[async_trait]
pub trait HostingStore:
    super::ApiVersionStore + super::DnsBindingStore + Send + Sync + std::fmt::Debug
{
    /// Secrets of an application, by environment and name.
    async fn app_secrets(&self, application: Uuid) -> StoreResult<Vec<AppSecret>>;
    /// The sealed value and its last change.
    async fn app_secret_value(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
    ) -> StoreResult<Option<(Vec<u8>, OffsetDateTime)>>;
    /// Creates or replaces a secret.
    async fn set_app_secret(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        sealed_value: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_app_secret(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Variable values of an application: environment, name, value.
    async fn app_variables(&self, application: Uuid) -> StoreResult<Vec<(String, String, String)>>;
    async fn set_app_variable(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        value: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_app_variable(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    async fn app_source(&self, application: Uuid) -> StoreResult<Option<AppSource>>;
    /// Sources with automatic deployment for a repository (any letter case) and branch, with
    /// the tenant of each application.
    async fn auto_deploy_sources(
        &self,
        repository: &str,
        branch: &str,
    ) -> StoreResult<Vec<(Uuid, AppSource)>>;
    async fn set_app_source(&self, source: &AppSource, audit: AuditEntry) -> StoreResult<()>;
    async fn delete_app_source(&self, application: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Stores a new deployment with its builds; unfinished deployments of the same environment
    /// are superseded.
    async fn create_app_deployment(
        &self,
        deployment: &AppDeployment,
        builds: &[AppBuild],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Builds of a deployment, by component.
    async fn deployment_builds(&self, deployment: Uuid) -> StoreResult<Vec<AppBuild>>;
    /// Hands out the queued builds of a runner (they become `running`). With `restart`, builds
    /// the runner had taken before are queued again first (it lost them when it restarted).
    async fn claim_builds(&self, node: Uuid, restart: bool) -> StoreResult<Vec<AppBuild>>;
    /// A build of this runner that is running (it may send output; ADR-0102).
    async fn running_build(&self, node: Uuid, id: Uuid) -> StoreResult<Option<AppBuild>>;
    /// Records the result of a running build of this runner; false if there is none.
    async fn finish_build(
        &self,
        node: Uuid,
        id: Uuid,
        digest: Option<&str>,
        error: Option<&str>,
        log: &str,
    ) -> StoreResult<bool>;
    /// Replaces a building deployment's manifest: a cf CLI project's, translated from the
    /// configuration its build wrote (ADR-0122 addendum 2026-12-05).
    async fn set_deployment_manifest(&self, id: Uuid, manifest: &str) -> StoreResult<bool>;
    /// Gives a building deployment its images and workloads and moves it to `pending`.
    async fn set_deployment_workloads(
        &self,
        id: Uuid,
        images: &BTreeMap<String, String>,
        releases: &[Workload],
        services: &[Workload],
    ) -> StoreResult<bool>;
    /// A page of an application's deployments, newest first, and the total.
    async fn app_deployments(
        &self,
        application: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<AppDeployment>, i64)> {
        self.filtered_app_deployments(application, &DeploymentFilter::default(), offset, limit)
            .await
    }
    /// A page of an application's deployments matching `filter`, newest first, and how many
    /// match in all.
    async fn filtered_app_deployments(
        &self,
        application: Uuid,
        filter: &DeploymentFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<AppDeployment>, i64)>;
    async fn app_deployment(
        &self,
        application: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<AppDeployment>>;
    /// Deployments the driver still works on, oldest first.
    async fn active_app_deployments(&self) -> StoreResult<Vec<AppDeployment>>;
    /// The live deployment of an environment: the newest that succeeded.
    async fn live_app_deployment(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<AppDeployment>>;
    /// The live deployment of every application environment.
    async fn live_app_deployments(&self) -> StoreResult<Vec<AppDeployment>>;
    /// The runner that holds an environment's Durable Object storage (ADR-0091).
    async fn object_storage(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<Uuid>>;
    /// Records the runner of an environment's Durable Object storage unless one is recorded;
    /// returns the recorded runner.
    async fn pin_object_storage(
        &self,
        (tenant, application, environment): (Uuid, Uuid, &str),
        node: Uuid,
    ) -> StoreResult<Uuid>;
    /// Stored routing of live application environments: application, environment, tenant and
    /// the JSON of `gateway::TenantRouting`.
    async fn application_routing(&self) -> StoreResult<Vec<(Uuid, String, Uuid, String)>>;
    /// Tenants left out of the snapshot: suspended by billing or waiting for their deletion.
    async fn suspended_tenants(&self) -> StoreResult<std::collections::BTreeSet<Uuid>>;
    /// Replaces all stored application routing.
    async fn replace_application_routing(
        &self,
        rows: &[(Uuid, String, Uuid, String)],
    ) -> StoreResult<()>;
    /// Moves a deployment on; only while it is still active (a superseded one stays so). A
    /// deployment that succeeds supersedes the environment's previous live one. Returns whether
    /// it changed.
    async fn set_app_deployment_status(
        &self,
        id: Uuid,
        status: DeploymentStatus,
        message: Option<&str>,
    ) -> StoreResult<bool>;
    /// Stores the OpenAPI documents (JSON) of a deployment's `api` components (ADR-0082).
    async fn set_deployment_openapi(
        &self,
        deployment: Uuid,
        documents: &BTreeMap<String, String>,
    ) -> StoreResult<()>;
    /// The OpenAPI documents (JSON) of a deployment, by component.
    async fn deployment_openapi(&self, deployment: Uuid) -> StoreResult<BTreeMap<String, String>>;
    /// Replicas set per environment and component without a commit (ADR-0082).
    async fn replica_overrides(&self, application: Uuid)
    -> StoreResult<Vec<(String, String, u32)>>;
    /// Sets (`Some`) or removes (`None`) a replica override.
    async fn set_replica_override(
        &self,
        application: Uuid,
        environment: &str,
        component: &str,
        replicas: Option<u32>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Replaces the services of a deployment (a replica change of the live version).
    async fn set_deployment_services(&self, id: Uuid, services: &[Workload]) -> StoreResult<bool>;
    /// Isolates raised after their V8 heap ran out (ADR-0086 addendum 2026-12-08).
    async fn isolate_raises(&self, application: Uuid) -> StoreResult<Vec<IsolateRaise>>;
    /// Records a raise (or a refused one) with its audit record.
    async fn record_isolate_raise(
        &self,
        raise: &IsolateRaise,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Open pull request previews of an application (ADR-0100), newest number first.
    async fn app_previews(&self, application: Uuid) -> StoreResult<Vec<AppPreview>>;
    /// Records a preview or its new head.
    async fn upsert_app_preview(&self, preview: &AppPreview, audit: AuditEntry) -> StoreResult<()>;
    /// Removes an environment: its deployments are superseded; its secrets, variables, replica
    /// overrides, preview record, bindings, workflow instances, cron runs and Durable Object
    /// records are deleted. Returns the runners its deployments ran on.
    async fn retire_environment(
        &self,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>>;
}

#[derive(FromRow)]
struct SecretRow {
    environment: String,
    name: String,
    created_at: String,
    updated_at: String,
}

#[derive(FromRow)]
struct DeploymentRow {
    id: String,
    tenant_id: String,
    application_id: String,
    environment: String,
    manifest: String,
    commit_sha: Option<String>,
    images: String,
    releases: String,
    services: String,
    node_id: String,
    status: String,
    message: Option<String>,
    created_by: Option<String>,
    created_at: String,
    updated_at: String,
}

fn json<T: serde::de::DeserializeOwned>(text: &str) -> StoreResult<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("deployment: {e}")))
}

fn text<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(format!("deployment: {e}")))
}

impl DeploymentRow {
    fn into_deployment(self) -> StoreResult<AppDeployment> {
        Ok(AppDeployment {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            application_id: uuid(&self.application_id)?,
            environment: self.environment,
            manifest: self.manifest,
            commit_sha: self.commit_sha,
            images: json(&self.images)?,
            releases: json(&self.releases)?,
            services: json(&self.services)?,
            node_id: uuid(&self.node_id)?,
            status: DeploymentStatus::parse(&self.status)?,
            message: self.message,
            created_by: self.created_by.as_deref().map(uuid).transpose()?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

macro_rules! deployment_columns {
    () => {
        "id, tenant_id, application_id, environment, manifest, commit_sha, images, releases, \
         services, node_id, status, message, created_by, created_at, updated_at"
    };
}

macro_rules! source_columns {
    () => {
        "application_id, repository, branch, path, sealed_token, installation_id, auto_deploy, \
         updated_at"
    };
}

#[derive(FromRow)]
struct SourceRow {
    application_id: String,
    repository: String,
    branch: String,
    path: String,
    sealed_token: Option<Vec<u8>>,
    installation_id: Option<i64>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    auto_deploy: bool,
    updated_at: String,
}

#[derive(FromRow)]
struct TenantSourceRow {
    tenant_id: String,
    #[sqlx(flatten)]
    source: SourceRow,
}

impl SourceRow {
    fn into_source(self) -> StoreResult<AppSource> {
        Ok(AppSource {
            application_id: uuid(&self.application_id)?,
            repository: self.repository,
            branch: self.branch,
            path: self.path,
            sealed_token: self.sealed_token,
            installation_id: self.installation_id,
            auto_deploy: self.auto_deploy,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

macro_rules! build_columns {
    () => {
        "id, deployment_id, application_id, node_id, component, spec, status, digest, error, \
         log, created_at, updated_at"
    };
}

#[derive(FromRow)]
struct BuildRow {
    id: String,
    deployment_id: String,
    application_id: String,
    node_id: String,
    component: String,
    spec: String,
    status: String,
    digest: Option<String>,
    error: Option<String>,
    log: Option<String>,
    created_at: String,
    updated_at: String,
}

impl BuildRow {
    fn into_build(self) -> StoreResult<AppBuild> {
        Ok(AppBuild {
            id: uuid(&self.id)?,
            deployment_id: uuid(&self.deployment_id)?,
            application_id: uuid(&self.application_id)?,
            node_id: uuid(&self.node_id)?,
            component: self.component,
            spec: json(&self.spec)?,
            status: self.status,
            digest: self.digest,
            error: self.error,
            log: self.log,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

fn deployments(rows: Vec<DeploymentRow>) -> StoreResult<Vec<AppDeployment>> {
    rows.into_iter()
        .map(DeploymentRow::into_deployment)
        .collect()
}

#[async_trait]
impl HostingStore for SqliteStore {
    async fn app_secrets(&self, application: Uuid) -> StoreResult<Vec<AppSecret>> {
        let rows: Vec<SecretRow> = sqlx::query_as(
            "SELECT environment, name, created_at, updated_at FROM application_secrets \
             WHERE application_id = ? ORDER BY environment, name",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(AppSecret {
                    environment: r.environment,
                    name: r.name,
                    created_at: ts(&r.created_at)?,
                    updated_at: ts(&r.updated_at)?,
                })
            })
            .collect()
    }

    async fn app_secret_value(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
    ) -> StoreResult<Option<(Vec<u8>, OffsetDateTime)>> {
        let row: Option<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT sealed_value, updated_at FROM application_secrets \
             WHERE application_id = ? AND environment = ? AND name = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(value, updated)| Ok((value, ts(&updated)?)))
            .transpose()
    }

    async fn set_app_secret(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        sealed_value: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO application_secrets (application_id, environment, name, sealed_value, \
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, name) \
             DO UPDATE SET sealed_value = excluded.sealed_value, updated_at = excluded.updated_at",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(name)
        .bind(sealed_value)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_app_secret(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "DELETE FROM application_secrets \
             WHERE application_id = ? AND environment = ? AND name = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(name)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn app_variables(&self, application: Uuid) -> StoreResult<Vec<(String, String, String)>> {
        Ok(sqlx::query_as(
            "SELECT environment, name, value FROM application_variables \
             WHERE application_id = ? ORDER BY environment, name",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?)
    }

    async fn set_app_variable(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        value: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO application_variables (application_id, environment, name, value, \
             updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (application_id, environment, name) \
             DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(name)
        .bind(value)
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_app_variable(
        &self,
        application: Uuid,
        environment: &str,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "DELETE FROM application_variables \
             WHERE application_id = ? AND environment = ? AND name = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(name)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn app_source(&self, application: Uuid) -> StoreResult<Option<AppSource>> {
        let row: Option<SourceRow> = sqlx::query_as(concat!(
            "SELECT ",
            source_columns!(),
            " FROM application_sources WHERE application_id = ?"
        ))
        .bind(application.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(SourceRow::into_source).transpose()
    }

    async fn auto_deploy_sources(
        &self,
        repository: &str,
        branch: &str,
    ) -> StoreResult<Vec<(Uuid, AppSource)>> {
        let normalize = |url: &str| {
            let url = url.trim_end_matches('/');
            url.strip_suffix(".git").unwrap_or(url).to_ascii_lowercase()
        };
        let wanted = normalize(repository);
        let rows: Vec<TenantSourceRow> = sqlx::query_as(
            "SELECT a.tenant_id, s.application_id, s.repository, s.branch, s.path, \
             s.sealed_token, s.installation_id, s.auto_deploy, s.updated_at \
             FROM application_sources s JOIN applications a ON a.id = s.application_id \
             WHERE s.auto_deploy = 1 AND s.branch = ?",
        )
        .bind(branch)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .filter(|r| normalize(&r.source.repository) == wanted)
            .map(|r| Ok((uuid(&r.tenant_id)?, r.source.into_source()?)))
            .collect()
    }

    async fn set_app_source(&self, source: &AppSource, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO application_sources (application_id, repository, branch, path, \
             sealed_token, installation_id, auto_deploy, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (application_id) \
             DO UPDATE SET repository = excluded.repository, branch = excluded.branch, \
             path = excluded.path, sealed_token = excluded.sealed_token, \
             installation_id = excluded.installation_id, auto_deploy = excluded.auto_deploy, \
             updated_at = excluded.updated_at",
        )
        .bind(source.application_id.to_string())
        .bind(&source.repository)
        .bind(&source.branch)
        .bind(&source.path)
        .bind(source.sealed_token.as_deref())
        .bind(source.installation_id)
        .bind(source.auto_deploy)
        .bind(clock::format(source.updated_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_app_source(&self, application: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query("DELETE FROM application_sources WHERE application_id = ?")
            .bind(application.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn deployment_builds(&self, deployment: Uuid) -> StoreResult<Vec<AppBuild>> {
        let rows: Vec<BuildRow> = sqlx::query_as(concat!(
            "SELECT ",
            build_columns!(),
            " FROM application_builds WHERE deployment_id = ? ORDER BY component"
        ))
        .bind(deployment.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(BuildRow::into_build).collect()
    }

    async fn claim_builds(&self, node: Uuid, restart: bool) -> StoreResult<Vec<AppBuild>> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(clock::now());
        if restart {
            sqlx::query(
                "UPDATE application_builds SET status = 'queued', updated_at = ? \
                 WHERE node_id = ? AND status = 'running'",
            )
            .bind(&now)
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
        }
        let rows: Vec<BuildRow> = sqlx::query_as(concat!(
            "SELECT ",
            build_columns!(),
            " FROM application_builds WHERE node_id = ? AND status = 'queued' \
             ORDER BY created_at, id"
        ))
        .bind(node.to_string())
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE application_builds SET status = 'running', updated_at = ? \
             WHERE node_id = ? AND status = 'queued'",
        )
        .bind(&now)
        .bind(node.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter().map(BuildRow::into_build).collect()
    }

    async fn running_build(&self, node: Uuid, id: Uuid) -> StoreResult<Option<AppBuild>> {
        let row: Option<BuildRow> = sqlx::query_as(concat!(
            "SELECT ",
            build_columns!(),
            " FROM application_builds WHERE id = ? AND node_id = ? AND status = 'running'"
        ))
        .bind(id.to_string())
        .bind(node.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(BuildRow::into_build).transpose()
    }

    async fn finish_build(
        &self,
        node: Uuid,
        id: Uuid,
        digest: Option<&str>,
        error: Option<&str>,
        log: &str,
    ) -> StoreResult<bool> {
        let status = if digest.is_some() {
            "succeeded"
        } else {
            "failed"
        };
        let result = sqlx::query(
            "UPDATE application_builds SET status = ?, digest = ?, error = ?, log = ?, \
             updated_at = ? WHERE id = ? AND node_id = ? AND status = 'running'",
        )
        .bind(status)
        .bind(digest)
        .bind(error)
        .bind(log)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .bind(node.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_deployment_manifest(&self, id: Uuid, manifest: &str) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE application_deployments SET manifest = ?, updated_at = ? \
             WHERE id = ? AND status = 'building'",
        )
        .bind(manifest)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_deployment_workloads(
        &self,
        id: Uuid,
        images: &BTreeMap<String, String>,
        releases: &[Workload],
        services: &[Workload],
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE application_deployments SET images = ?, releases = ?, services = ?, \
             status = 'pending', updated_at = ? WHERE id = ? AND status = 'building'",
        )
        .bind(text(images)?)
        .bind(text(&releases)?)
        .bind(text(&services)?)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_app_deployment(
        &self,
        d: &AppDeployment,
        builds: &[AppBuild],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "UPDATE application_deployments SET status = 'superseded', updated_at = ? \
             WHERE application_id = ? AND environment = ? \
             AND status IN ('building', 'pending', 'releasing', 'rolling_out')",
        )
        .bind(clock::format(d.created_at))
        .bind(d.application_id.to_string())
        .bind(&d.environment)
        .execute(&mut *tx)
        .await?;
        sqlx::query(concat!(
            "INSERT INTO application_deployments (",
            deployment_columns!(),
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(d.id.to_string())
        .bind(d.tenant_id.to_string())
        .bind(d.application_id.to_string())
        .bind(&d.environment)
        .bind(&d.manifest)
        .bind(d.commit_sha.as_deref())
        .bind(text(&d.images)?)
        .bind(text(&d.releases)?)
        .bind(text(&d.services)?)
        .bind(d.node_id.to_string())
        .bind(d.status.as_str())
        .bind(d.message.as_deref())
        .bind(d.created_by.map(|id| id.to_string()))
        .bind(clock::format(d.created_at))
        .bind(clock::format(d.updated_at))
        .execute(&mut *tx)
        .await?;
        for b in builds {
            sqlx::query(concat!(
                "INSERT INTO application_builds (",
                build_columns!(),
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ))
            .bind(b.id.to_string())
            .bind(b.deployment_id.to_string())
            .bind(b.application_id.to_string())
            .bind(b.node_id.to_string())
            .bind(&b.component)
            .bind(text(&b.spec)?)
            .bind(&b.status)
            .bind(b.digest.as_deref())
            .bind(b.error.as_deref())
            .bind(b.log.as_deref())
            .bind(clock::format(b.created_at))
            .bind(clock::format(b.updated_at))
            .execute(&mut *tx)
            .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn filtered_app_deployments(
        &self,
        application: Uuid,
        filter: &DeploymentFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<AppDeployment>, i64)> {
        // Conditions only for the filters given: no untyped `? IS NULL` (portable SQL, ADR-0150).
        let mut condition = String::from("application_id = ?");
        if filter.environment.is_some() {
            condition.push_str(" AND environment = ?");
        }
        if filter.status.is_some() {
            condition.push_str(" AND status = ?");
        }
        let count = format!("SELECT COUNT(*) FROM application_deployments WHERE {condition}");
        let mut total =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count)).bind(application.to_string());
        if let Some(environment) = &filter.environment {
            total = total.bind(environment.as_str());
        }
        if let Some(status) = filter.status {
            total = total.bind(status.as_str());
        }
        let total = total.fetch_one(&self.pool).await?;
        let select = format!(
            "SELECT {} FROM application_deployments WHERE {condition} \
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            deployment_columns!()
        );
        let mut rows = sqlx::query_as::<_, DeploymentRow>(sqlx::AssertSqlSafe(select))
            .bind(application.to_string());
        if let Some(environment) = &filter.environment {
            rows = rows.bind(environment.as_str());
        }
        if let Some(status) = filter.status {
            rows = rows.bind(status.as_str());
        }
        let rows = rows.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((deployments(rows)?, total))
    }

    async fn app_deployment(
        &self,
        application: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<AppDeployment>> {
        let row: Option<DeploymentRow> = sqlx::query_as(concat!(
            "SELECT ",
            deployment_columns!(),
            " FROM application_deployments WHERE application_id = ? AND id = ?"
        ))
        .bind(application.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(DeploymentRow::into_deployment).transpose()
    }

    async fn active_app_deployments(&self) -> StoreResult<Vec<AppDeployment>> {
        let rows: Vec<DeploymentRow> = sqlx::query_as(concat!(
            "SELECT ",
            deployment_columns!(),
            " FROM application_deployments \
             WHERE status IN ('building', 'pending', 'releasing', 'rolling_out') ORDER BY created_at, id"
        ))
        .fetch_all(&self.pool)
        .await?;
        deployments(rows)
    }

    async fn live_app_deployment(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<AppDeployment>> {
        let row: Option<DeploymentRow> = sqlx::query_as(concat!(
            "SELECT ",
            deployment_columns!(),
            " FROM application_deployments WHERE application_id = ? AND environment = ? \
             AND status = 'succeeded' ORDER BY created_at DESC, id DESC LIMIT 1"
        ))
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DeploymentRow::into_deployment).transpose()
    }

    async fn live_app_deployments(&self) -> StoreResult<Vec<AppDeployment>> {
        let rows: Vec<DeploymentRow> = sqlx::query_as(concat!(
            "SELECT ",
            deployment_columns!(),
            " FROM application_deployments d WHERE status = 'succeeded' AND NOT EXISTS \
             (SELECT 1 FROM application_deployments n WHERE n.application_id = d.application_id \
             AND n.environment = d.environment AND n.status = 'succeeded' \
             AND (n.created_at > d.created_at OR (n.created_at = d.created_at AND n.id > d.id))) \
             ORDER BY application_id, environment"
        ))
        .fetch_all(&self.pool)
        .await?;
        deployments(rows)
    }

    async fn object_storage(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<Uuid>> {
        let node: Option<String> = sqlx::query_scalar(
            "SELECT node_id FROM object_storage WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&self.pool)
        .await?;
        node.as_deref().map(uuid).transpose()
    }

    async fn pin_object_storage(
        &self,
        (tenant, application, environment): (Uuid, Uuid, &str),
        node: Uuid,
    ) -> StoreResult<Uuid> {
        sqlx::query(
            "INSERT INTO object_storage (application_id, environment, tenant_id, node_id, \
             created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(tenant.to_string())
        .bind(node.to_string())
        .bind(crate::clock::format(crate::clock::now()))
        .execute(&self.pool)
        .await?;
        self.object_storage(application, environment)
            .await?
            .ok_or(StoreError::NotFound)
    }

    async fn application_routing(&self) -> StoreResult<Vec<(Uuid, String, Uuid, String)>> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT application_id, environment, tenant_id, routing FROM application_routing \
             ORDER BY application_id, environment",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(app, env, tenant, routing)| Ok((uuid(&app)?, env, uuid(&tenant)?, routing)))
            .collect()
    }

    async fn suspended_tenants(&self) -> StoreResult<std::collections::BTreeSet<Uuid>> {
        let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(
            super::billing::SUSPENDED_TENANTS.to_owned(),
        ))
        .fetch_all(&self.pool)
        .await?;
        ids.iter().map(|id| uuid(id)).collect()
    }

    async fn replace_application_routing(
        &self,
        rows: &[(Uuid, String, Uuid, String)],
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM application_routing")
            .execute(&mut *tx)
            .await?;
        for (app, env, tenant, routing) in rows {
            sqlx::query(
                "INSERT INTO application_routing (application_id, environment, tenant_id, \
                 routing) VALUES (?, ?, ?, ?)",
            )
            .bind(app.to_string())
            .bind(env)
            .bind(tenant.to_string())
            .bind(routing)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn set_app_deployment_status(
        &self,
        id: Uuid,
        status: DeploymentStatus,
        message: Option<&str>,
    ) -> StoreResult<bool> {
        let now = clock::format(clock::now());
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "UPDATE application_deployments SET status = ?, message = ?, updated_at = ? \
             WHERE id = ? AND status IN ('building', 'pending', 'releasing', 'rolling_out')",
        )
        .bind(status.as_str())
        .bind(message)
        .bind(&now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        let changed = result.rows_affected() > 0;
        // One live deployment per environment: the one before it has been replaced now.
        if changed && status == DeploymentStatus::Succeeded {
            sqlx::query(
                "UPDATE application_deployments SET status = 'superseded', updated_at = ? \
                 WHERE status = 'succeeded' AND id != ? \
                 AND (application_id, environment) = \
                 (SELECT application_id, environment FROM application_deployments WHERE id = ?)",
            )
            .bind(&now)
            .bind(id.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn set_deployment_openapi(
        &self,
        deployment: Uuid,
        documents: &BTreeMap<String, String>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        for (component, document) in documents {
            sqlx::query(
                "INSERT INTO application_openapi (deployment_id, component, document) \
                 VALUES (?, ?, ?) ON CONFLICT (deployment_id, component) \
                 DO UPDATE SET document = excluded.document",
            )
            .bind(deployment.to_string())
            .bind(component)
            .bind(document)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn deployment_openapi(&self, deployment: Uuid) -> StoreResult<BTreeMap<String, String>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT component, document FROM application_openapi WHERE deployment_id = ?",
        )
        .bind(deployment.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().collect())
    }

    async fn replica_overrides(
        &self,
        application: Uuid,
    ) -> StoreResult<Vec<(String, String, u32)>> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT environment, component, replicas FROM application_replicas \
             WHERE application_id = ? ORDER BY environment, component",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(e, c, r)| (e, c, u32::try_from(r).unwrap_or(0)))
            .collect())
    }

    async fn set_replica_override(
        &self,
        application: Uuid,
        environment: &str,
        component: &str,
        replicas: Option<u32>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if let Some(replicas) = replicas {
            sqlx::query(
                "INSERT INTO application_replicas (application_id, environment, component, \
                 replicas, updated_at) VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT (application_id, environment, component) \
                 DO UPDATE SET replicas = excluded.replicas, updated_at = excluded.updated_at",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(component)
            .bind(i64::from(replicas))
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "DELETE FROM application_replicas \
                 WHERE application_id = ? AND environment = ? AND component = ?",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(component)
            .execute(&mut *tx)
            .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn isolate_raises(&self, application: Uuid) -> StoreResult<Vec<IsolateRaise>> {
        let rows: Vec<(String, String, i64, i64, String, Option<String>)> = sqlx::query_as(
            "SELECT environment, component, memory_bytes, steps, restarted_at, refused \
             FROM application_isolate_raises WHERE application_id = ? \
             ORDER BY environment, component",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(environment, component, memory, steps, at, refused)| {
                Ok(IsolateRaise {
                    application_id: application,
                    environment,
                    component,
                    memory_bytes: u64::try_from(memory).unwrap_or(0),
                    steps: u32::try_from(steps).unwrap_or(0),
                    restarted_at: ts(&at)?,
                    refused,
                })
            })
            .collect()
    }

    async fn record_isolate_raise(
        &self,
        raise: &IsolateRaise,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO application_isolate_raises (application_id, environment, component, \
             memory_bytes, steps, restarted_at, refused, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, component) DO UPDATE SET \
             memory_bytes = excluded.memory_bytes, steps = excluded.steps, \
             restarted_at = excluded.restarted_at, refused = excluded.refused, \
             updated_at = excluded.updated_at",
        )
        .bind(raise.application_id.to_string())
        .bind(&raise.environment)
        .bind(&raise.component)
        .bind(i64::try_from(raise.memory_bytes).unwrap_or(i64::MAX))
        .bind(i64::from(raise.steps))
        .bind(clock::format(raise.restarted_at))
        .bind(raise.refused.as_deref())
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_deployment_services(&self, id: Uuid, services: &[Workload]) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE application_deployments SET services = ?, updated_at = ? WHERE id = ?",
        )
        .bind(text(&services)?)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn app_previews(&self, application: Uuid) -> StoreResult<Vec<AppPreview>> {
        let rows: Vec<PreviewRow> = sqlx::query_as(
            "SELECT application_id, number, environment, branch, sha, title, url, created_at, \
             updated_at FROM application_previews WHERE application_id = ? ORDER BY number DESC",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(PreviewRow::into_preview).collect()
    }

    async fn upsert_app_preview(&self, p: &AppPreview, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO application_previews (application_id, number, environment, branch, sha, \
             title, url, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, number) DO UPDATE SET branch = excluded.branch, \
             sha = excluded.sha, title = excluded.title, url = excluded.url, \
             updated_at = excluded.updated_at",
        )
        .bind(p.application_id.to_string())
        .bind(i64::try_from(p.number).unwrap_or(i64::MAX))
        .bind(&p.environment)
        .bind(&p.branch)
        .bind(&p.sha)
        .bind(&p.title)
        .bind(&p.url)
        .bind(clock::format(p.created_at))
        .bind(clock::format(p.updated_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn retire_environment(
        &self,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>> {
        let mut tx = self.pool.begin_write().await?;
        let nodes: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT node_id FROM application_deployments \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE application_deployments SET status = 'superseded', updated_at = ? \
             WHERE application_id = ? AND environment = ? AND status != 'superseded'",
        )
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?;
        for statement in [
            "DELETE FROM application_secrets WHERE application_id = ? AND environment = ?",
            "DELETE FROM application_variables WHERE application_id = ? AND environment = ?",
            "DELETE FROM application_replicas WHERE application_id = ? AND environment = ?",
            "DELETE FROM application_previews WHERE application_id = ? AND environment = ?",
            // What else the environment had (ADR-0120 addendum): bindings, sleep state, demand,
            // cron runs, workflow instances (their steps, events and history cascade), Durable
            // Object storage, backup and host records, queue deliveries, restore requests.
            "DELETE FROM environment_bindings WHERE application_id = ? AND environment = ?",
            "DELETE FROM environment_scale WHERE application_id = ? AND environment = ?",
            "DELETE FROM component_demand WHERE application_id = ? AND environment = ?",
            "DELETE FROM cron_runs WHERE application_id = ? AND environment = ?",
            "DELETE FROM workflow_instances WHERE application_id = ? AND environment = ?",
            "DELETE FROM object_storage WHERE application_id = ? AND environment = ?",
            "DELETE FROM object_backups WHERE application_id = ? AND environment = ?",
            // Its object hosts as the runner last reported them (ADR-0121).
            "DELETE FROM object_hosts WHERE application_id = ? AND environment = ?",
            "DELETE FROM queue_deliveries WHERE application_id = ? AND environment = ?",
            "DELETE FROM database_change_streams WHERE application_id = ? AND environment = ?",
            "DELETE FROM database_webhooks WHERE application_id = ? AND environment = ?",
            "DELETE FROM database_webhook_deliveries WHERE application_id = ? AND environment = ?",
            "DELETE FROM application_postgres_restores WHERE application_id = ? \
             AND environment = ?",
        ] {
            sqlx::query(statement)
                .bind(application.to_string())
                .bind(environment)
                .execute(&mut *tx)
                .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        nodes.iter().map(|n| uuid(n)).collect()
    }
}
