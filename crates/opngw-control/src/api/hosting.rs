//! Secrets and deployments of hosted applications (M18, ADR-0054). Secret values are write-only;
//! a deployment takes the stored manifest and one image digest per built component and runs on
//! a runner node.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use opngw_core::NodeRole;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::Permission;
use crate::store::{AppDeployment, Application, DeploymentFilter, DeploymentStatus};

/// Longest secret value.
const MAX_SECRET_BYTES: usize = 64 * 1024;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/applications/{id}/secrets", get(secrets))
        .route("/tenants/{tenant}/applications/{id}/inputs", get(inputs))
        .route(
            "/tenants/{tenant}/applications/{id}/sign-in/{environment}/{resource}",
            put(set_sign_in),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/source",
            get(source).put(set_source).delete(delete_source),
        )
        .route("/tenants/{tenant}/applications/import", post(import))
        .route("/tenants/{tenant}/applications/{id}/logs", get(logs))
        .route("/tenants/{tenant}/applications/{id}/scale", get(scale))
        .route("/tenants/{tenant}/managed-routes", get(managed_routes))
        .route(
            "/tenants/{tenant}/applications/{id}/variables/{environment}/{name}",
            put(set_variable).delete(delete_variable),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}",
            put(set_secret).delete(delete_secret),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/deployments",
            get(deployments).post(deploy),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/deployments/{deployment}",
            get(deployment),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/deployments/{deployment}/redeploy",
            post(redeploy),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/postgres/{environment}/{resource}/restore",
            post(restore_postgres),
        )
}

/// A point in time to restore a PostgreSQL resource to.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresRestoreInput {
    /// RFC 3339; within the last seven days (the backups kept).
    pub at: String,
}

/// Restores an environment's PostgreSQL resource to a point in time (ADR-0070): the request is
/// recorded and the environment's latest deployment is rolled out again; the runner stops the
/// instance, rebuilds its data from the backups, and the instance recovers to that time. Every
/// change after it is lost.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/postgres/{environment}/{resource}/restore",
    tag = "applications", request_body = PostgresRestoreInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path)),
    responses((status = 201, body = DeploymentView)))]
pub async fn restore_postgres(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, resource)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<PostgresRestoreInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let manifest = opngw_core::manifest::parse(&app.manifest)
        .map_err(|_| ApiError::bad_request("the stored manifest is not valid for this opngw"))?;
    if manifest
        .resources
        .get(&resource)
        .is_none_or(|r| !r.runs_postgres())
    {
        return Err(ApiError::not_found());
    }
    let at = time::OffsetDateTime::parse(
        input.at.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| ApiError::bad_request("at is an RFC 3339 time"))?;
    let now = crate::clock::now();
    if at > now || at < now - time::Duration::days(7) {
        return Err(ApiError::bad_request(
            "PostgreSQL can be restored to a time within the last seven days",
        ));
    }
    let (deployments, _) = state.hosting.app_deployments(id, 0, 200).await?;
    let earlier = deployments
        .into_iter()
        .find(|d| d.environment == environment)
        .ok_or_else(|| ApiError::bad_request("the environment has no deployment to restore"))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.postgres.restore",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "environment": environment,
        "resource": resource,
        "at": crate::clock::format(at),
    }));
    state
        .databases
        .request_postgres_restore((id, &environment, &resource), (Uuid::new_v4(), at), entry)
        .await?;
    let input = DeployInput {
        environment: earlier.environment,
        images: earlier.images,
    };
    let deployer = Deployer::Person {
        authed: &authed,
        org,
    };
    let deployment = deploy_current(&state, &deployer, app, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(warned_view(&state, deployment).await?),
    ))
}

/// Which backup of an environment's Durable Objects to restore, and where (ADR-0092).
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectRestoreInput {
    /// A backup's id, `latest` (the default), or `none`: start the objects empty (only together
    /// with a move to another runner).
    #[serde(default)]
    pub backup: Option<String>,
    /// The runner to move the objects to; allowed only when the runner that holds them is not an
    /// approved runner any more. Left out, such a move goes to the runner with the fewest
    /// workloads.
    #[serde(default)]
    pub runner: Option<Uuid>,
}

/// The backup a restore puts in place: an id, the newest (`latest`, the default), or none
/// (`none`, only with a move).
async fn restore_backup(
    state: &AppStateRef,
    (id, environment): (Uuid, &str),
    backup: Option<&str>,
    target: Option<Uuid>,
) -> ApiResult<Option<i64>> {
    Ok(match backup.map(str::trim) {
        Some("none") if target.is_none() => {
            return Err(ApiError::bad_request(
                "backup none starts the objects empty and needs a move to another runner",
            ));
        }
        Some("none") => None,
        None | Some("" | "latest") => {
            let newest = state
                .runners
                .object_backups((id, environment), None, 1)
                .await?;
            let Some(newest) = newest.first() else {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "no_backup",
                    "the environment's Durable Objects have no backup; with a move, backup none starts them empty",
                ));
            };
            Some(newest.id)
        }
        Some(wanted) => {
            let wanted = wanted
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("backup is an id, latest or none"))?;
            let kept = state
                .runners
                .object_backups((id, environment), wanted.checked_add(1), 1)
                .await?;
            if kept.first().is_none_or(|b| b.id != wanted) {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "backup_not_found",
                    "no such backup of the environment's Durable Objects",
                ));
            }
            Some(wanted)
        }
    })
}

/// Restores an environment's Durable Objects from a backup (ADR-0092), in place or, when the
/// runner that held them is gone, onto another runner: the request is recorded (and the
/// environment pinned to the new runner), and the latest deployment is rolled out again. The
/// runner stops the object host, puts the backup in place and starts it. Every change after the
/// backup is lost.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects/restore",
    tag = "applications", request_body = ObjectRestoreInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 201, body = DeploymentView)))]
pub async fn restore_objects(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<ObjectRestoreInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let storage = state
        .runners
        .object_storage_info(id, &environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let nodes = state.config.nodes().await?;
    let runner_ok = |node: Uuid| {
        nodes
            .iter()
            .any(|n| n.id == node && n.role == NodeRole::Runner && n.approved)
    };
    let held = runner_ok(storage.node);
    let target = match input.runner {
        Some(node) if node == storage.node && !held => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "object_storage_unavailable",
                "the runner that holds the environment's Durable Objects is not an approved runner any more; restore onto another runner",
            ));
        }
        Some(node) if node == storage.node => None,
        Some(_) if held => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "object_storage_available",
                "the runner that holds the environment's Durable Objects is still an approved runner; restore in place, or remove that runner first",
            ));
        }
        Some(node) => {
            let suitable = nodes
                .iter()
                .find(|n| n.id == node && n.role == NodeRole::Runner && n.approved);
            match suitable {
                None => return Err(ApiError::bad_request("runner is not an approved runner")),
                Some(n) if !hosts_isolates(n.software_version.as_deref()) => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "no_isolate_runner",
                        format!(
                            "Durable Objects need a runner from agent {ISOLATE_RUNNER} on; update the runner"
                        ),
                    ));
                }
                Some(_) => Some(node),
            }
        }
        None if held => None,
        None => Some(least_loaded_runner(&state, &Need::ISOLATE_HOST).await?),
    };
    let backup =
        restore_backup(&state, (id, &environment), input.backup.as_deref(), target).await?;
    let (deployments, _) = state.hosting.app_deployments(id, 0, 200).await?;
    let earlier = deployments
        .into_iter()
        .find(|d| d.environment == environment)
        .ok_or_else(|| ApiError::bad_request("the environment has no deployment to restore"))?;
    let restore = backup.map(|backup| {
        crate::store::ObjectRestore::requested(Uuid::new_v4(), backup, crate::clock::now())
    });
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.objects.restore",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "environment": environment,
        "backup": backup.map(|b| b.to_string()),
        "from_runner": storage.node,
        "runner": target.unwrap_or(storage.node),
    }));
    state
        .runners
        .request_object_restore((id, &environment), restore.as_ref(), target, entry)
        .await?;
    let input = DeployInput {
        environment: earlier.environment,
        images: earlier.images,
    };
    let deployer = Deployer::Person {
        authed: &authed,
        org,
    };
    let deployment = deploy_current(&state, &deployer, app, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(warned_view(&state, deployment).await?),
    ))
}

/// A secret without its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretView {
    pub environment: String,
    /// The name the manifest references.
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A secret value (write-only).
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    /// Up to 64 KiB of text.
    pub value: String,
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretInput").finish_non_exhaustive()
    }
}

/// Which environment's inputs to show.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct InputsQuery {
    /// Default: the first environment of the manifest.
    pub environment: Option<String>,
}

/// A secret the manifest declares or references.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretInputView {
    pub name: String,
    /// `generated` (opngw creates it), `computed` (from other values at every deployment) or
    /// `input` (has to be provided).
    pub source: &'static str,
    pub description: Option<String>,
    /// Whether the environment has a value.
    pub set: bool,
}

/// A variable the manifest declares.
#[derive(Debug, Serialize, ToSchema)]
pub struct VariableInputView {
    pub name: String,
    pub description: Option<String>,
    pub default: Option<String>,
    /// Value set for the environment.
    pub value: Option<String>,
}

/// What an environment needs, and what it has.
#[derive(Debug, Serialize, ToSchema)]
pub struct InputsView {
    pub environment: String,
    pub secrets: Vec<SecretInputView>,
    pub variables: Vec<VariableInputView>,
    /// Inputs without a value; a deployment is refused until they are set.
    pub missing: Vec<crate::hosting::MissingInput>,
    /// Sign-in resources: the user directory and client they use (ADR-0076).
    pub sign_in: Vec<SignInView>,
}

/// The user directory and client of a sign-in resource in an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInView {
    pub resource: String,
    /// Directory the manifest names, used while none is chosen.
    pub wanted: String,
    /// Domain of the sign-in pages if opngw creates that directory.
    pub domain: Option<String>,
    /// Chosen directory; `None` until the first deployment or a choice in the settings.
    pub directory: Option<Named>,
    /// Chosen client; `None`: the next deployment creates one.
    pub client: Option<Named>,
}

/// Something with an id and a name.
#[derive(Debug, Serialize, ToSchema)]
pub struct Named {
    pub id: Uuid,
    pub name: String,
}

/// The directory (and optionally an existing client) a sign-in resource uses.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignInInput {
    pub directory: Uuid,
    /// An existing web client of that directory; its secret is replaced at the next deployment.
    /// Without it the next deployment creates a client.
    #[serde(default)]
    pub client: Option<Uuid>,
}

/// A variable value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VariableInput {
    pub value: String,
}

/// A new deployment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeployInput {
    /// Environment from the manifest, e.g. `production`.
    pub environment: String,
    /// Image per component, pinned by digest (`registry/name@sha256:…`); required for
    /// components built from source, optional for those with an `image`.
    #[serde(default)]
    pub images: BTreeMap<String, String>,
}

/// State of one container of a deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContainerView {
    pub component: String,
    pub replica: u32,
    /// `pulling`, `starting`, `running`, `healthy`, `unhealthy`, `exited` or `failed`.
    pub state: String,
    /// Whether the container runs this deployment's version.
    pub current: bool,
    pub exit_code: Option<i64>,
    pub message: Option<String>,
    /// The container (or the isolate's host) stopped while serving and was started again
    /// (ADR-0086 addendum 2026-12-08); absent while its current generation never stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart: Option<RestartView>,
    /// An isolate's V8 heap as the runner samples it; absent for containers and where the
    /// runner cannot tell (then the console shows it as not available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap: Option<HeapView>,
    pub updated_at: String,
}

/// When and why a container or an isolate's host was last started again.
#[derive(Debug, Serialize, ToSchema)]
pub struct RestartView {
    /// RFC 3339 time of the latest restart.
    pub at: String,
    /// `memory` (killed for its memory limit), `pids_limit` (hit its process limit), `heap` (an
    /// isolate reached its V8 heap limit), `crashed` (exited otherwise, see `exit_code`) or
    /// `stalled` (stopped answering).
    pub reason: String,
    /// Restarts of the current generation.
    pub count: u32,
    /// The exit code of a `crashed` stop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
}

/// An isolate's V8 heap: the most it used in the current generation and its limit.
#[derive(Debug, Serialize, ToSchema)]
pub struct HeapView {
    pub used_peak_bytes: u64,
    pub limit_bytes: u64,
}

/// A deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentView {
    pub id: Uuid,
    pub environment: String,
    /// `pending`, `releasing`, `rolling_out`, `succeeded`, `failed` or `superseded`.
    pub status: &'static str,
    pub message: Option<String>,
    /// Image per component.
    pub images: BTreeMap<String, String>,
    /// The repository commit (full SHA) the manifest, the OpenAPI documents and the builds were
    /// read from; `null` without a connected repository and for deployments made before commits
    /// were recorded.
    pub commit_sha: Option<String>,
    /// Runner node.
    pub node_id: Uuid,
    pub created_by: Option<Uuid>,
    pub created_at: String,
    pub updated_at: String,
    /// Containers on the runner (only on single reads).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Vec<ContainerView>>,
    /// Image builds (only on single reads).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builds: Option<Vec<BuildView>>,
    /// What the status does not tell, e.g. routes the gateways withhold (`routes_withheld`)
    /// although the deployment `succeeded`; empty for failed and superseded deployments.
    pub warnings: Vec<crate::hosting::DeploymentWarning>,
    /// DNS status of the deployment's hosts (ADR-0168 §3; only on single reads, and only once
    /// its environment's DNS binding was synced).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<crate::store::DeploymentDnsStatus>,
}

/// One image build of a deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildView {
    pub component: String,
    /// `queued`, `running`, `succeeded` or `failed`.
    pub status: String,
    pub digest: Option<String>,
    pub error: Option<String>,
    /// End of the build output.
    pub log: Option<String>,
    pub updated_at: String,
}

/// Where an application's code lives; the token is never returned.
#[derive(Debug, Serialize, ToSchema)]
pub struct SourceView {
    pub repository: String,
    pub branch: String,
    /// Directory of `opngw.yaml` and the build contexts; empty for the root.
    pub path: String,
    /// Whether a token for a private repository is stored.
    pub has_token: bool,
    /// GitHub installation that reads the repository.
    pub installation_id: Option<i64>,
    /// Pushes to the branch deploy.
    pub auto_deploy: bool,
    pub updated_at: String,
}

/// A repository to build from.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
    /// HTTPS URL, e.g. `https://github.com/acme/shop`.
    pub repository: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub path: String,
    /// Token for a private repository: absent keeps the stored one, empty removes it.
    #[serde(default)]
    pub token: Option<String>,
    /// Read the repository through this GitHub installation of the tenant (instead of a token).
    #[serde(default)]
    pub installation_id: Option<i64>,
    /// Deploy on every push to the branch (only with an installation).
    #[serde(default)]
    pub auto_deploy: bool,
    /// The route's host of a Workers project whose Wrangler file has no routes (ADR-0122); kept
    /// by later deployments.
    #[serde(default)]
    pub host: Option<String>,
}

impl std::fmt::Debug for SourceInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceInput")
            .field("repository", &self.repository)
            .field("branch", &self.branch)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn default_branch() -> String {
    "main".into()
}

/// A page of deployments, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentPage {
    pub deployments: Vec<DeploymentView>,
    pub total: i64,
}

pub(super) fn view(d: AppDeployment) -> DeploymentView {
    DeploymentView {
        id: d.id,
        environment: d.environment,
        status: d.status.as_str(),
        message: d.message,
        images: d.images,
        commit_sha: d.commit_sha,
        node_id: d.node_id,
        created_by: d.created_by,
        created_at: crate::clock::format(d.created_at),
        updated_at: crate::clock::format(d.updated_at),
        containers: None,
        builds: None,
        warnings: Vec::new(),
        dns: None,
    }
}

/// The tenant's token issuers and user directories as the gateways know them: a user directory
/// only once its domain is verified.
pub(super) async fn known_directories(
    state: &super::AppState,
    tenant: Uuid,
) -> ApiResult<Vec<crate::hosting::KnownDirectory>> {
    let mut known: Vec<_> = state
        .config
        .directories(tenant)
        .await?
        .into_iter()
        .map(|d| crate::hosting::KnownDirectory {
            id: d.id,
            name: d.name,
            served: true,
        })
        .collect();
    known.extend(state.realms.realms(tenant).await?.into_iter().map(|r| {
        crate::hosting::KnownDirectory {
            id: r.id,
            name: r.name,
            served: r.domain_verified_at.is_some(),
        }
    }));
    Ok(known)
}

/// The view of a deployment with its warnings (a new one already tells what it will withhold).
pub(super) async fn warned_view(
    state: &super::AppState,
    d: AppDeployment,
) -> ApiResult<DeploymentView> {
    let directories = known_directories(state, d.tenant_id).await?;
    let schema = schema_warnings(state, d.application_id).await?;
    let mut list = warnings(&d, &directories, &schema);
    list.extend(memory_warning(state, &d).await?);
    if !matches!(
        d.status,
        DeploymentStatus::Failed | DeploymentStatus::Superseded
    ) {
        let raises = state.hosting.isolate_raises(d.application_id).await?;
        list.extend(crate::isolate_raise::warnings(&raises, &d.environment));
    }
    if !matches!(
        d.status,
        DeploymentStatus::Failed | DeploymentStatus::Superseded
    ) {
        let containers = state
            .runners
            .application_containers(d.application_id)
            .await?;
        list.extend(crate::hosting::heap_exhausted(&d, &containers));
    }
    Ok(DeploymentView {
        warnings: list,
        ..view(d)
    })
}

/// The memory budget of the deployment's runner (M18): unknown, over it, or (before the
/// deployment is live) over it while the rollout runs old and new side by side.
async fn memory_warning(
    state: &super::AppState,
    d: &AppDeployment,
) -> ApiResult<Option<crate::hosting::DeploymentWarning>> {
    if matches!(
        d.status,
        DeploymentStatus::Failed | DeploymentStatus::Superseded
    ) {
        return Ok(None);
    }
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return Ok(None);
    };
    let Some(node) = state
        .config
        .nodes()
        .await?
        .into_iter()
        .find(|n| n.id == d.node_id)
    else {
        return Ok(None);
    };
    let mut workloads = crate::memory_budget::manifest_workloads(
        d.tenant_id,
        d.application_id,
        &manifest,
        &d.environment,
    );
    crate::hosting::apply_replicas(state, d.application_id, &d.environment, &mut workloads)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let need = Need {
        isolates: false,
        sandboxed: None,
        memory: Some(MemoryNeed {
            application: d.application_id,
            environment: d.environment.clone(),
            workloads,
            deployment: Some(d.id),
        }),
    };
    let Some(fit) = memory_fit(state, &node, &need).await? else {
        return Ok(None);
    };
    let warning = fit.warning();
    // A live deployment's own rollout is over.
    Ok(warning.filter(|w| w.reason != "rollout_peak" || d.status != DeploymentStatus::Succeeded))
}

/// What the last deployment of each environment of an application could not apply of its
/// directory schema (ADR-0076 addendum "directory schema").
pub(super) async fn schema_warnings(
    state: &super::AppState,
    application: Uuid,
) -> ApiResult<BTreeMap<String, Vec<crate::hosting::DeploymentWarning>>> {
    Ok(crate::directory_schema::parse_warnings(
        state.store.directory_schema_warnings(application).await?,
    ))
}

/// The warnings of a deployment that is or may become live: routes the gateways withhold, and
/// what its environment's last deployment could not apply of the directory schema.
pub(super) fn warnings(
    d: &AppDeployment,
    directories: &[crate::hosting::KnownDirectory],
    schema: &BTreeMap<String, Vec<crate::hosting::DeploymentWarning>>,
) -> Vec<crate::hosting::DeploymentWarning> {
    if matches!(
        d.status,
        DeploymentStatus::Failed | DeploymentStatus::Superseded
    ) {
        return Vec::new();
    }
    let mut list = opngw_core::manifest::parse(&d.manifest).map_or_else(
        |_| Vec::new(),
        |manifest| {
            let mut list = crate::hosting::withheld_routes(&manifest, &d.environment, directories);
            list.extend(crate::hosting::raised_isolate_budgets(
                &manifest,
                &d.environment,
            ));
            list
        },
    );
    list.extend(schema.get(&d.environment).into_iter().flatten().cloned());
    list
}

/// The warnings of an environment's live deployment: [`warnings`] and [`realtime_warnings`].
pub(super) fn live_warnings(
    hub: &crate::realtime_changes::Hub,
    d: &AppDeployment,
    directories: &[crate::hosting::KnownDirectory],
    schema: &BTreeMap<String, Vec<crate::hosting::DeploymentWarning>>,
) -> Vec<crate::hosting::DeploymentWarning> {
    let mut list = warnings(d, directories, schema);
    list.extend(realtime_warnings(hub, d));
    list
}

/// The realtime tables of a live deployment every subscriber sees every row of (ADR-0170 §2):
/// SQLite tables whose rule is `all` (by its manifest), PostgreSQL tables without row-level
/// security as the checks of this process last read them (`hub`); none for a deployment that is
/// not live.
fn realtime_warnings(
    hub: &crate::realtime_changes::Hub,
    d: &AppDeployment,
) -> Vec<crate::hosting::DeploymentWarning> {
    if d.status != DeploymentStatus::Succeeded {
        return Vec::new();
    }
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for (resource, spec, engine) in crate::changes::streams_of(&manifest) {
        if spec.realtime.is_none() {
            continue;
        }
        let stream = (d.application_id, d.environment.clone(), resource.clone());
        let known = hub.row_security(&stream);
        for table in
            crate::changes::realtime_tables_without_row_security(&spec, engine, Some(&known))
        {
            list.push(crate::hosting::DeploymentWarning {
                code: "realtime_no_row_security",
                reason: match engine {
                    crate::changes::Engine::Postgres => crate::changes::NO_ROW_SECURITY,
                    crate::changes::Engine::Sqlite => "rule_all",
                },
                directory: String::new(),
                hosts: Vec::new(),
                routes: Vec::new(),
                entries: vec![format!("database:{resource}"), format!("table:{table}")],
                message: crate::changes::no_row_security_message(&table),
                suggested_memory: None,
            });
        }
    }
    list
}

/// Checks a repository URL, branch and path; no credentials in the URL.
fn checked_source(input: &SourceInput) -> ApiResult<()> {
    let url = &input.repository;
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    if url.len() > 400
        || host.is_empty()
        || host.contains('@')
        || url.contains(char::is_whitespace)
        || url.contains(['#', '?'])
    {
        return Err(ApiError::bad_request(
            "repository: an https:// URL without credentials (use token)",
        ));
    }
    if input.branch.is_empty()
        || input.branch.len() > 200
        || input.branch.contains(char::is_whitespace)
        || input.branch.contains("..")
        || input.branch.starts_with('-')
    {
        return Err(ApiError::bad_request("branch: a branch, tag or commit"));
    }
    if input.path.len() > 200
        || input.path.split('/').any(|p| p == "..")
        || input.path.starts_with('/')
        || input.path.contains(char::is_whitespace)
    {
        return Err(ApiError::bad_request(
            "path: a directory inside the repository",
        ));
    }
    if input
        .token
        .as_ref()
        .is_some_and(|t| t.len() > 1024 || t.contains(char::is_whitespace))
    {
        return Err(ApiError::bad_request(
            "token: at most 1024 characters, no spaces",
        ));
    }
    Ok(())
}

/// The installation of a source must be usable in the tenant (its organization's, or a personal
/// one of someone who works in it, ADR-0084); a personal installation is connected only by its
/// own person, unless the source already reads through it. Automatic deployment needs one.
async fn checked_installation(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    input: &SourceInput,
    current: Option<i64>,
) -> ApiResult<Option<i64>> {
    let Some(id) = input.installation_id else {
        if input.auto_deploy {
            return Err(ApiError::bad_request(
                "auto_deploy needs a connected GitHub installation",
            ));
        }
        return Ok(None);
    };
    let usable = state
        .github
        .tenant_github_installations(tenant, None)
        .await?
        .into_iter()
        .find(|i| i.installation_id == id);
    match usable.map(|i| i.owner) {
        Some(crate::store::InstallationOwner::Organization(_)) => Ok(Some(id)),
        Some(crate::store::InstallationOwner::User(user))
            if user == authed.actor.user.id || current == Some(id) =>
        {
            Ok(Some(id))
        }
        _ => Err(ApiError::bad_request(
            "installation_id is not a GitHub installation of this tenant's organization or of \
             your account",
        )),
    }
}

fn source_view(source: crate::store::AppSource) -> SourceView {
    SourceView {
        repository: source.repository,
        branch: source.branch,
        path: source.path,
        has_token: source.sealed_token.is_some(),
        installation_id: source.installation_id,
        auto_deploy: source.auto_deploy,
        updated_at: crate::clock::format(source.updated_at),
    }
}

async fn application(state: &AppStateRef, tenant: Uuid, id: Uuid) -> ApiResult<Application> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
}

fn environments(app: &Application) -> Vec<String> {
    opngw_core::manifest::parse(&app.manifest).map_or_else(
        |_| Vec::new(),
        |m| m.environments.into_iter().map(|e| e.name).collect(),
    )
}

fn secret_name(name: &str) -> ApiResult<()> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::bad_request(
            "secret names use letters, digits, - and _ (at most 128)",
        ));
    }
    Ok(())
}

/// Secrets of an application (names only).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/secrets",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [SecretView])))]
pub async fn secrets(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<SecretView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    let secrets = state.hosting.app_secrets(id).await?;
    Ok(Json(
        secrets
            .into_iter()
            .map(|s| SecretView {
                environment: s.environment,
                name: s.name,
                created_at: crate::clock::format(s.created_at),
                updated_at: crate::clock::format(s.updated_at),
            })
            .collect(),
    ))
}

/// Sets a secret value of one environment; containers that use it are replaced on the next
/// deployment.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}",
    tag = "applications", request_body = SecretInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 204)))]
pub async fn set_secret(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, name)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<SecretInput>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = application(&state, tenant, id).await?;
    secret_name(&name)?;
    if !environments(&app).contains(&environment) {
        return Err(ApiError::bad_request(format!(
            "no environment {environment:?} in the manifest"
        )));
    }
    if input.value.is_empty() || input.value.len() > MAX_SECRET_BYTES {
        return Err(ApiError::bad_request("a secret value has 1 byte to 64 KiB"));
    }
    // The URL of an external database is read at every deployment; refuse a broken one now.
    if let Some(spec) = opngw_core::manifest::parse(&app.manifest)
        .ok()
        .and_then(|m| {
            name.strip_suffix("-url")
                .and_then(|r| m.resources.get(r).cloned())
        })
        .filter(|s| {
            s.provider == opngw_core::manifest::ResourceProvider::External
                && matches!(
                    s.kind,
                    opngw_core::manifest::ResourceKind::Postgres
                        | opngw_core::manifest::ResourceKind::Mysql
                )
        })
    {
        crate::provision::connection(spec.kind, &input.value)
            .map_err(|e| ApiError::bad_request(format!("{name}: {e}")))?;
    }
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    let sealed =
        crate::hosting::seal_secret(vault, id, &environment, &name, input.value.as_bytes())
            .map_err(|e| ApiError::internal(&e))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.secret.set",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": environment, "name": name }));
    state
        .hosting
        .set_app_secret(id, &environment, &name, &sealed, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a secret.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 204)))]
pub async fn delete_secret(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, name)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    application(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.secret.delete",
        format!("application:{id}"),
    )
    .before(serde_json::json!({ "environment": environment, "name": name }));
    state
        .hosting
        .delete_app_secret(id, &environment, &name, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Which deployments of an application to list, and the page.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct DeploymentQuery {
    /// Only deployments of this environment (one of the manifest's, or one with deployments).
    pub environment: Option<String>,
    /// Only deployments in this status: `building`, `pending`, `releasing`, `rolling_out`,
    /// `succeeded`, `failed` or `superseded`.
    pub status: Option<String>,
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

/// Deployments of an application, newest first, optionally of one environment and in one
/// status; `total` counts the matching ones. An unknown status answers 422 `invalid_status`, an
/// environment that is neither in the manifest nor has deployments 422 `unknown_environment`.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/deployments",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), DeploymentQuery),
    responses((status = 200, body = DeploymentPage)))]
pub async fn deployments(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeploymentQuery>,
) -> ApiResult<Json<DeploymentPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    let status = match query.status.as_deref() {
        None => None,
        Some(text) => Some(DeploymentStatus::named(text).ok_or_else(|| {
            let known: Vec<&str> = DeploymentStatus::ALL.iter().map(|s| s.as_str()).collect();
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_status",
                format!("status must be one of {}", known.join(", ")),
            )
        })?),
    };
    let filter = DeploymentFilter {
        environment: query.environment.clone(),
        status,
    };
    let (offset, limit) = (query.offset.max(0), query.limit.unwrap_or(50).clamp(1, 200));
    let (list, total) = state
        .hosting
        .filtered_app_deployments(id, &filter, offset, limit)
        .await?;
    if let Some(environment) = &filter.environment
        && total == 0
        && !environments(&app).contains(environment)
    {
        let (_, any) = state
            .hosting
            .filtered_app_deployments(
                id,
                &DeploymentFilter {
                    environment: Some(environment.clone()),
                    status: None,
                },
                0,
                1,
            )
            .await?;
        if any == 0 {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unknown_environment",
                format!("the application has no environment {environment}"),
            ));
        }
    }
    let directories = known_directories(&state, tenant).await?;
    let schema = schema_warnings(&state, id).await?;
    Ok(Json(DeploymentPage {
        deployments: list
            .into_iter()
            .map(|d| DeploymentView {
                warnings: warnings(&d, &directories, &schema),
                ..view(d)
            })
            .collect(),
        total,
    }))
}

/// One deployment with the state of its containers; an isolate whose host stopped while serving
/// and was started again carries `restart` (`at`, `reason` `memory`, `crashed` or `stalled`,
/// `count`) until a new generation replaces it (ADR-0086 addendum 2026-12-08).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/deployments/{deployment}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("deployment" = Uuid, Path)),
    responses((status = 200, body = DeploymentView)))]
pub async fn deployment(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, deployment)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<DeploymentView>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    deployment_view(&state, id, deployment)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// A deployment with its containers and builds; `None` when the application has no such one.
pub(super) async fn deployment_view(
    state: &AppStateRef,
    id: Uuid,
    deployment: Uuid,
) -> ApiResult<Option<DeploymentView>> {
    let Some(d) = state.hosting.app_deployment(id, deployment).await? else {
        return Ok(None);
    };
    let fingerprints: BTreeMap<String, (String, String)> = d
        .releases
        .iter()
        .chain(&d.services)
        .map(|w| (w.id.clone(), (w.component.clone(), w.fingerprint())))
        .collect();
    let containers = state
        .runners
        .application_containers(id)
        .await?
        .into_iter()
        .filter(|c| c.node_id == d.node_id)
        .filter_map(|c| {
            let (component, fingerprint) = fingerprints.get(&c.workload_id)?;
            Some(ContainerView {
                component: component.clone(),
                replica: c.replica,
                current: &c.fingerprint == fingerprint,
                state: c.state,
                exit_code: c.exit_code,
                message: c.message,
                restart: c.restart.map(|r| RestartView {
                    at: crate::clock::format(r.at),
                    reason: r.reason,
                    count: r.count,
                    exit_code: r.exit_code,
                }),
                heap: c.heap.map(|h| HeapView {
                    used_peak_bytes: h.used_peak_bytes,
                    limit_bytes: h.limit_bytes,
                }),
                updated_at: crate::clock::format(c.updated_at),
            })
        })
        .collect();
    let builds = state
        .hosting
        .deployment_builds(d.id)
        .await?
        .into_iter()
        .map(|b| BuildView {
            component: b.component,
            status: b.status,
            digest: b.digest,
            error: b.error,
            log: b.log,
            updated_at: crate::clock::format(b.updated_at),
        })
        .collect();
    let directories = known_directories(state, d.tenant_id).await?;
    let schema = schema_warnings(state, d.application_id).await?;
    let dns = state.hosting.deployment_dns_status(d.id).await?;
    Ok(Some(DeploymentView {
        containers: Some(containers),
        builds: Some(builds),
        warnings: warnings(&d, &directories, &schema),
        dns,
        ..view(d)
    }))
}

pub(super) fn prepare_error(error: crate::hosting::PrepareError) -> ApiError {
    use crate::hosting::PrepareError;
    match error {
        PrepareError::Missing(missing) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_inputs",
            missing
                .iter()
                .map(|m| match &m.description {
                    Some(d) => format!("{} {}: {d}", m.kind, m.name),
                    None => format!("{} {}", m.kind, m.name),
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        PrepareError::Approval(pending) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "approval_required",
            pending
                .iter()
                .map(|p| p.summary.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        PrepareError::NoVault => ApiError::unavailable("the vault is not configured"),
        PrepareError::Refused(message) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "cannot_prepare", message)
        }
        PrepareError::Internal(e) => ApiError::internal(&e),
    }
}

/// The runner of an environment. With Durable Objects (ADR-0091) it is the runner that holds
/// their storage, recorded at the first such deployment; otherwise see [`choose_runner`].
async fn runner(
    state: &AppStateRef,
    (tenant, app): (Uuid, Uuid),
    environment: &str,
    (isolates, objects, sandboxed): (bool, bool, bool),
    workloads: Vec<opngw_core::workload::Workload>,
) -> ApiResult<Uuid> {
    let need = Need {
        isolates,
        sandboxed: if sandboxed {
            Some(crate::sandbox::verified_runners(state.runners.as_ref()).await?)
        } else {
            None
        },
        memory: Some(MemoryNeed {
            application: app,
            environment: environment.to_owned(),
            workloads,
            deployment: None,
        }),
    };
    if !objects {
        return choose_runner(state, app, environment, &need).await;
    }
    if let Some(node) = state.hosting.object_storage(app, environment).await? {
        let found = state
            .config
            .nodes()
            .await?
            .into_iter()
            .find(|n| n.id == node && n.role == NodeRole::Runner && n.approved);
        return match found {
            Some(n) if !hosts_isolates(n.software_version.as_deref()) => Err(ApiError::new(
                StatusCode::CONFLICT,
                "no_isolate_runner",
                format!(
                    "isolate components need a runner from agent {ISOLATE_RUNNER} on; update the runner that holds the environment's Durable Objects"
                ),
            )),
            Some(n) if !need.sandbox_ok(n.id) => Err(no_sandboxed_runner(
                "the runner that holds the environment's Durable Objects",
            )),
            Some(n) => {
                check_memory(state, &n, &need).await?;
                Ok(node)
            }
            None => Err(ApiError::new(
                StatusCode::CONFLICT,
                "object_storage_unavailable",
                format!(
                    "the runner {node} that holds the environment's Durable Objects is not an approved runner any more; restore the objects onto another runner"
                ),
            )),
        };
    }
    let need = Need {
        isolates: true,
        ..need
    };
    let chosen = choose_runner(state, app, environment, &need).await?;
    Ok(state
        .hosting
        .pin_object_storage((tenant, app, environment), chosen)
        .await?)
}

/// What a deployment needs of its runner.
struct Need {
    /// Isolate components (ADR-0086).
    isolates: bool,
    /// Sandboxed components (ADR-0169): the runners with a verified gVisor sandbox.
    sandboxed: Option<std::collections::BTreeSet<Uuid>>,
    /// The environment's workloads, for placement by memory budget (M18); none: not checked.
    memory: Option<MemoryNeed>,
}

/// What an environment's deployment asks of a runner's memory.
struct MemoryNeed {
    application: Uuid,
    environment: String,
    workloads: Vec<opngw_core::workload::Workload>,
    /// The deployment these workloads are of, once stored: it is not the environment's old
    /// version.
    deployment: Option<Uuid>,
}

impl Need {
    /// A runner that hosts isolates and Durable Objects, sandboxed or not.
    const ISOLATE_HOST: Self = Self {
        isolates: true,
        sandboxed: None,
        memory: None,
    };

    fn sandbox_ok(&self, node: Uuid) -> bool {
        self.sandboxed.as_ref().is_none_or(|v| v.contains(&node))
    }
}

fn no_sandboxed_runner(which: &str) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        crate::sandbox::NO_RUNNER,
        format!(
            "sandboxed components need a runner with a verified gVisor sandbox, and {which} has none; install gVisor on it (./install.sh --sandbox gvisor) and wait for its probe"
        ),
    )
}

fn without_isolates() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "no_isolate_runner",
        format!(
            "isolate components need a runner from agent {ISOLATE_RUNNER} on; update the runner"
        ),
    )
}

/// The runner of an environment: the live deployment's, else an approved runner with the
/// fewest workloads. With isolates, only a runner that hosts them (ADR-0086); with sandboxed
/// components, only one with a verified gVisor sandbox (ADR-0169).
async fn choose_runner(
    state: &AppStateRef,
    app: Uuid,
    environment: &str,
    need: &Need,
) -> ApiResult<Uuid> {
    if let Some(live) = state.hosting.live_app_deployment(app, environment).await? {
        if need.isolates {
            let node = state
                .config
                .nodes()
                .await?
                .into_iter()
                .find(|n| n.id == live.node_id);
            if !node.is_some_and(|n| hosts_isolates(n.software_version.as_deref())) {
                return Err(without_isolates());
            }
        }
        if !need.sandbox_ok(live.node_id) {
            return Err(no_sandboxed_runner("the runner of the live deployment"));
        }
        if let Some(node) = state
            .config
            .nodes()
            .await?
            .into_iter()
            .find(|n| n.id == live.node_id)
        {
            check_memory(state, &node, need).await?;
        }
        return Ok(live.node_id);
    }
    least_loaded_runner(state, need).await
}

/// How the environment of `need` fits the memory budget of `node` (M18); none when `need` asks
/// for no check.
async fn memory_fit(
    state: &super::AppState,
    node: &crate::gateway::Node,
    need: &Need,
) -> ApiResult<Option<crate::memory_budget::Fit>> {
    let Some(memory) = &need.memory else {
        return Ok(None);
    };
    let (own, others) = planned_workloads(
        state,
        node.id,
        Some((memory.application, &memory.environment)),
        memory.deployment,
    )
    .await?;
    let (old, others) = (
        crate::memory_budget::demand(&own),
        crate::memory_budget::demand(&others),
    );
    let reported = state.runners.runner_memory().await?;
    let capacity = crate::memory_budget::capacity(
        reported.iter().find(|m| m.node_id == node.id),
        memory_reserve(state),
        crate::clock::now(),
    );
    Ok(Some(crate::memory_budget::Fit {
        node: node.id,
        name: node.name.clone(),
        capacity,
        others,
        old,
        new: crate::memory_budget::demand(&memory.workloads),
    }))
}

/// The workloads a runner has or is about to get: its assignment, with the environments that
/// have a deployment in progress on it counted as that deployment asks (its manifest and replica
/// overrides). Split into `environment`'s own (as assigned now) and everybody else's.
pub(super) async fn planned_workloads(
    state: &super::AppState,
    node: Uuid,
    environment: Option<(Uuid, &str)>,
    skip: Option<Uuid>,
) -> ApiResult<(
    Vec<opngw_core::workload::Workload>,
    Vec<opngw_core::workload::Workload>,
)> {
    let (_, assigned) = state.runners.assignment(node).await?;
    let is_own = |a: Uuid, e: &str| environment.is_some_and(|(app, env)| app == a && env == e);
    let mut planned = Vec::new();
    let mut own_planned = None;
    let mut in_progress = std::collections::BTreeSet::new();
    // Newest first: the newest deployment in progress of an environment counts.
    let mut active = state.hosting.active_app_deployments().await?;
    active.reverse();
    for d in active {
        let key = (d.application_id.to_string(), d.environment.clone());
        let own = is_own(d.application_id, &d.environment);
        if d.node_id != node
            || Some(d.id) == skip
            || in_progress.contains(&key)
            || (own && own_planned.is_some())
        {
            continue;
        }
        let workloads = deployment_workloads(state, &d).await?;
        if own {
            own_planned = Some(workloads);
        } else {
            planned.extend(workloads);
            in_progress.insert(key);
        }
    }
    let mut own = Vec::new();
    for w in assigned {
        let app = Uuid::parse_str(&w.application).unwrap_or_default();
        if is_own(app, &w.environment) {
            own.push(w);
        } else if !in_progress.contains(&(w.application.clone(), w.environment.clone())) {
            planned.push(w);
        }
    }
    // Not running yet: the environment takes what its deployment in progress asks for, else its
    // live deployment's.
    if own.is_empty()
        && let Some((application, env)) = environment
    {
        if let Some(workloads) = own_planned {
            own = workloads;
        } else if let Some(live) = state.hosting.live_app_deployment(application, env).await?
            && live.node_id == node
        {
            own = deployment_workloads(state, &live).await?;
        }
    }
    Ok((own, planned))
}

/// A deployment's workloads as far as memory goes: its manifest and the replica overrides.
async fn deployment_workloads(
    state: &super::AppState,
    d: &AppDeployment,
) -> ApiResult<Vec<opngw_core::workload::Workload>> {
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return Ok(Vec::new());
    };
    let mut workloads = crate::memory_budget::manifest_workloads(
        d.tenant_id,
        d.application_id,
        &manifest,
        &d.environment,
    );
    crate::hosting::apply_replicas(state, d.application_id, &d.environment, &mut workloads)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    Ok(workloads)
}

/// Refuses with `409 no_runner_capacity` when the environment needs more than `node` has left
/// (and more than it takes now: a redeploy that needs no more is only warned about).
async fn check_memory(
    state: &super::AppState,
    node: &crate::gateway::Node,
    need: &Need,
) -> ApiResult<()> {
    match memory_fit(state, node, need).await? {
        Some(fit) if fit.verdict() == crate::memory_budget::Verdict::Over => Err(fit.refusal()),
        _ => Ok(()),
    }
}

/// Whether the runner of a live deployment has the memory for an isolate component raised to
/// `memory` (ADR-0086 addendum 2026-12-08, option A); a runner that has not reported its memory
/// takes it.
pub(crate) async fn raise_fits(
    state: &super::AppState,
    d: &AppDeployment,
    component: &str,
    memory: u64,
) -> ApiResult<bool> {
    let Some(node) = state
        .config
        .nodes()
        .await?
        .into_iter()
        .find(|n| n.id == d.node_id)
    else {
        return Ok(true);
    };
    let (own, _) = planned_workloads(
        state,
        node.id,
        Some((d.application_id, &d.environment)),
        None,
    )
    .await?;
    let workloads = own
        .into_iter()
        .map(|mut w| {
            if w.component == component && w.isolate.is_some() {
                w.memory_bytes = Some(memory);
            }
            w
        })
        .collect();
    let need = Need {
        isolates: false,
        sandboxed: None,
        memory: Some(MemoryNeed {
            application: d.application_id,
            environment: d.environment.clone(),
            workloads,
            deployment: None,
        }),
    };
    Ok(!matches!(
        memory_fit(state, &node, &need).await?,
        Some(fit) if fit.verdict() == crate::memory_budget::Verdict::Over
    ))
}

/// Refuses replicas of a live environment's component that would take its runner over the memory
/// budget (M18); fewer never are.
pub(super) async fn check_replicas(
    state: &super::AppState,
    application: Uuid,
    environment: &str,
    component: &str,
    replicas: u32,
) -> ApiResult<()> {
    // The runner of the environment: its live deployment's, else the one in progress.
    let node_id = match state
        .hosting
        .live_app_deployment(application, environment)
        .await?
    {
        Some(live) => Some(live.node_id),
        None => state
            .hosting
            .active_app_deployments()
            .await?
            .into_iter()
            .rev()
            .find(|d| d.application_id == application && d.environment == environment)
            .map(|d| d.node_id),
    };
    let Some(node) = (match node_id {
        Some(id) => state.config.nodes().await?.into_iter().find(|n| n.id == id),
        None => None,
    }) else {
        return Ok(());
    };
    let (own, _) =
        planned_workloads(state, node.id, Some((application, environment)), None).await?;
    let workloads = own
        .into_iter()
        .map(|mut w| {
            if w.component == component && w.isolate.is_none() {
                w.replicas = replicas;
            }
            w
        })
        .collect();
    let need = Need {
        isolates: false,
        sandboxed: None,
        memory: Some(MemoryNeed {
            application,
            environment: environment.to_owned(),
            workloads,
            deployment: None,
        }),
    };
    check_memory(state, &node, &need).await
}

/// `[hosting] memory_reserve_bytes`.
fn memory_reserve(state: &super::AppState) -> Option<u64> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.memory_reserve_bytes)
}

/// The approved runner that has what the deployment needs: of those whose memory budget it fits,
/// the one with the most left (spread); else one that has not reported its memory, with the
/// fewest workloads; else `409 no_runner_capacity` for the runner with the most left.
async fn least_loaded_runner(state: &AppStateRef, need: &Need) -> ApiResult<Uuid> {
    use crate::memory_budget::Verdict;
    let mut best: Option<(usize, Uuid)> = None;
    let mut roomiest: Option<(u64, Uuid)> = None;
    let mut closest: Option<crate::memory_budget::Fit> = None;
    // A runner the environment is on already (a deployment in progress): it stays there when it
    // needs no more than it takes.
    let mut stays: Option<Uuid> = None;
    let (mut without_isolate_host, mut without_sandbox) = (false, false);
    for node in state.config.nodes().await? {
        if node.role != NodeRole::Runner || !node.approved {
            continue;
        }
        if need.isolates && !hosts_isolates(node.software_version.as_deref()) {
            without_isolate_host = true;
            continue;
        }
        if !need.sandbox_ok(node.id) {
            without_sandbox = true;
            continue;
        }
        match memory_fit(state, &node, need).await? {
            Some(fit) if fit.verdict() == Verdict::Fits => {
                if !fit.old.components.is_empty() {
                    stays = Some(node.id);
                }
                let left = fit.free().unwrap_or(0).saturating_sub(fit.needed());
                if roomiest.is_none_or(|(most, _)| left > most) {
                    roomiest = Some((left, node.id));
                }
                continue;
            }
            Some(fit) if fit.verdict() == Verdict::OverAsBefore => {
                stays = Some(node.id);
                continue;
            }
            Some(fit) if fit.verdict() != Verdict::Unknown => {
                if closest
                    .as_ref()
                    .is_none_or(|c| fit.free().unwrap_or(0) > c.free().unwrap_or(0))
                {
                    closest = Some(fit);
                }
                continue;
            }
            _ => {}
        }
        let load = state.runners.assignment(node.id).await?.1.len();
        if best.is_none_or(|(least, _)| load < least) {
            best = Some((load, node.id));
        }
    }
    if let Some(id) = stays.or(roomiest.map(|(_, id)| id)) {
        return Ok(id);
    }
    if let (None, Some(fit)) = (best, closest) {
        return Err(fit.refusal());
    }
    best.map(|(_, id)| id).ok_or_else(|| {
        if without_sandbox {
            return no_sandboxed_runner("no approved runner");
        }
        if without_isolate_host {
            return without_isolates();
        }
        ApiError::new(
            StatusCode::CONFLICT,
            "no_runner",
            "no approved runner node; join one with a runner setup key",
        )
    })
}

/// The first agent release whose runner hosts isolates (ADR-0086).
const ISOLATE_RUNNER: &str = "0.1.5";

/// Whether a runner of this software version hosts isolates.
fn hosts_isolates(version: Option<&str>) -> bool {
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let core = v.trim().trim_start_matches('v');
        let core = core.split(['-', '+']).next()?;
        let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
        Some((parts.next()??, parts.next()??, parts.next()??))
    };
    match (version.and_then(parse), parse(ISOLATE_RUNNER)) {
        (Some(have), Some(need)) => have >= need,
        _ => false,
    }
}

/// Validates and stores a deployment; the driver rolls it out.
/// Who starts a deployment.
pub(super) enum Deployer<'a> {
    Person {
        authed: &'a Authed,
        org: Uuid,
    },
    /// A push to the connected branch (GitHub delivery id).
    Push {
        delivery: &'a str,
    },
    /// The control plane itself, e.g. a PostgreSQL minor upgrade (ADR-0106).
    System {
        reason: &'a str,
    },
}

impl Deployer<'_> {
    fn audit(&self, tenant: Uuid, action: &'static str, subject: String) -> AuditEntry {
        match self {
            Self::Person { authed, org } => audit(authed, *org, tenant, action, subject),
            Self::Push { delivery } => AuditEntry::new(None, action, subject)
                .tenant(tenant)
                .before(serde_json::json!({ "github_delivery": delivery })),
            Self::System { reason } => AuditEntry::new(None, action, subject)
                .tenant(tenant)
                .before(serde_json::json!({ "reason": reason })),
        }
    }

    fn user(&self) -> Option<Uuid> {
        match self {
            Self::Person { authed, .. } => Some(authed.actor.user.id),
            Self::Push { .. } | Self::System { .. } => None,
        }
    }
}

/// The requested images plus the pinned image of every PostgreSQL resource (ADR-0068).
fn postgres_images(
    state: &AppStateRef,
    manifest: &opngw_core::manifest::Manifest,
    requested: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, Vec<String>> {
    let mut images = requested.clone();
    for (name, spec) in &manifest.resources {
        if !spec.runs_postgres() {
            continue;
        }
        let version = spec.version.as_deref().unwrap_or_default();
        let image = state
            .hosting_config
            .as_ref()
            .and_then(|h| h.postgres_images.get(version))
            .ok_or_else(|| {
                vec![format!(
                    "resources.{name}: PostgreSQL {version} is not configured \
                     ([hosting] postgres_images)"
                )]
            })?;
        images.insert(name.clone(), image.clone());
    }
    Ok(images)
}

/// Each PostgreSQL instance keeps the image it is pinned to (ADR-0106): a newer configured image
/// reaches it only through an upgrade.
async fn pin_postgres_images(
    state: &AppStateRef,
    app: &Application,
    environment: &str,
    manifest: &opngw_core::manifest::Manifest,
    images: &mut BTreeMap<String, String>,
) -> ApiResult<()> {
    for (name, spec) in &manifest.resources {
        if !spec.runs_postgres() {
            continue;
        }
        let Some(configured) = images.get(name).cloned() else {
            continue;
        };
        let version = spec
            .version
            .clone()
            .unwrap_or_else(|| opngw_core::manifest::POSTGRES_DEFAULT.to_owned());
        let workload = crate::hosting::workload_id(app.id, environment, name);
        let image = crate::postgres_upgrade::deployment_image(
            state,
            (app.tenant_id, &workload),
            &version,
            &configured,
        )
        .await?;
        refuse_missing_extensions(manifest, name, &image)?;
        images.insert(name.clone(), image);
    }
    Ok(())
}

/// `pgvector` and `PostGIS` exist only in opngw's PostgreSQL image (ADR-0126 §1): an instance pinned
/// to the official image is upgraded first.
fn refuse_missing_extensions(
    manifest: &opngw_core::manifest::Manifest,
    name: &str,
    image: &str,
) -> ApiResult<()> {
    let official =
        image.starts_with("docker.io/library/postgres:") || image.starts_with("postgres:");
    let missing: Vec<String> = opngw_core::manifest::instance_extensions(&manifest.resources, name)
        .into_iter()
        .filter(|e| opngw_core::manifest::IMAGE_EXTENSIONS.contains(&e.as_str()))
        .collect();
    if official && !missing.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "extension_unavailable",
            format!(
                "resources.{name}: {} needs opngw's PostgreSQL image, but the instance runs \
                 {image}; upgrade the database to the configured image first (ADR-0106)",
                missing.join(" and ")
            ),
        ));
    }
    Ok(())
}

/// Deploys an environment again with the images of its newest deployment, as the control plane
/// (ADR-0106: a PostgreSQL instance's image changed). Returns the new deployment's id.
///
/// # Errors
///
/// The application or a deployment of the environment is missing, or the deployment is refused.
pub(crate) async fn redeploy_environment(
    state: &AppStateRef,
    (tenant, id): (Uuid, Uuid),
    environment: &str,
    reason: &str,
) -> ApiResult<Uuid> {
    let app = application(state, tenant, id).await?;
    let (deployments, _) = state.hosting.app_deployments(id, 0, 200).await?;
    let earlier = deployments
        .into_iter()
        .find(|d| d.environment == environment)
        .ok_or_else(|| ApiError::bad_request("the environment has no deployment"))?;
    let input = DeployInput {
        environment: earlier.environment,
        images: earlier.images,
    };
    // The commit of the deployment it repeats, so builds and documents do not move on.
    let deployment = start_at(
        state,
        &Deployer::System { reason },
        &app,
        &app.manifest,
        input,
        earlier.commit_sha.as_deref(),
    )
    .await?;
    Ok(deployment.id)
}

/// Deploys an environment's live deployment again by a person, with its own manifest, images,
/// commit and OpenAPI documents (ADR-0170 §6: realtime changes applied at once), so nothing of
/// `opngw.yaml` that is not deployed goes out; `reference` is a preview's commit, for live
/// deployments made before commits were recorded. Returns the new deployment.
///
/// # Errors
///
/// The deployment is refused.
pub(super) async fn redeploy_as(
    state: &AppStateRef,
    (authed, org): (&Authed, Uuid),
    app: &Application,
    (live, reference): (&AppDeployment, Option<&str>),
) -> ApiResult<AppDeployment> {
    let input = DeployInput {
        environment: live.environment.clone(),
        images: live.images.clone(),
    };
    let documents = state.hosting.deployment_openapi(live.id).await?;
    start_pinned(
        state,
        &Deployer::Person { authed, org },
        app,
        &live.manifest,
        input,
        Pin::Snapshot {
            commit: live.commit_sha.as_deref().or(reference),
            documents,
        },
    )
    .await
}

/// Images of the organization's own registry are pulled from the internal registry by the runners
/// (ADR-0077); images of other organizations' registries are refused.
async fn organization_images(
    state: &AppStateRef,
    tenant: Uuid,
    images: BTreeMap<String, String>,
) -> ApiResult<Result<BTreeMap<String, String>, Vec<String>>> {
    let (Some(registry), Some(hosting)) = (&state.registry, &state.hosting_config) else {
        return Ok(Ok(images));
    };
    let org = match state.store.tenant(tenant).await? {
        Some(tenant) => state.store.organization(tenant.organization_id).await?,
        None => None,
    }
    .ok_or_else(ApiError::not_found)?;
    let mut problems = Vec::new();
    let mut pulled = BTreeMap::new();
    for (component, image) in images {
        match crate::registry::runner_image(
            &image,
            &registry.public_host,
            &hosting.pull_registry,
            (org.id, &org.slug),
        ) {
            Some(image) => {
                pulled.insert(component, image);
            }
            None => problems.push(format!(
                "images.{component}: {image:?} belongs to another organization's registry"
            )),
        }
    }
    Ok(if problems.is_empty() {
        Ok(pulled)
    } else {
        Err(problems)
    })
}

/// Refuses a deployment whose resources need what the installation does not have, with every
/// missing capability at once: `422 runtime_incompatible` with `diagnostics` (ADR-0166 §4).
/// The operator's gVisor policy (`[hosting] sandbox`, ADR-0169 §4).
fn sandbox_policy(state: &AppStateRef) -> crate::config::SandboxPolicy {
    state.hosting_config.as_ref().map_or_default(|h| h.sandbox)
}

/// Whether an approved runner has a verified gVisor sandbox.
async fn any_verified_runner(state: &AppStateRef) -> ApiResult<bool> {
    let verified = crate::sandbox::verified_runners(state.runners.as_ref()).await?;
    Ok(state
        .config
        .nodes()
        .await?
        .iter()
        .any(|n| n.role == NodeRole::Runner && n.approved && verified.contains(&n.id)))
}

async fn preflight(
    state: &AppStateRef,
    manifest: &opngw_core::manifest::Manifest,
) -> ApiResult<()> {
    let capabilities = crate::runtime_compat::capabilities(state).await?;
    let mut found =
        crate::runtime_compat::check(manifest, &capabilities, &|r| format!("resources.{r}"));
    // gVisor (ADR-0169 §6): a sandboxed component needs an approved, verified runner.
    let policy = sandbox_policy(state);
    found.extend(crate::sandbox::unsupported(manifest));
    if !crate::sandbox::sandboxed_components(policy, manifest).is_empty() {
        let any_verified = any_verified_runner(state).await?;
        found.extend(
            crate::sandbox::check(policy, manifest, any_verified)
                .into_iter()
                .filter(|d| d.level == opngw_wrangler::Level::Error),
        );
    }
    if found.is_empty() {
        return Ok(());
    }
    let message = format!(
        "this installation cannot serve the deployment's resources:\n{}",
        found
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let diagnostics: Vec<super::wrangler::DiagnosticView> = found
        .into_iter()
        .map(super::wrangler::diagnostic_view)
        .collect();
    Err(ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "runtime_incompatible",
        message,
    )
    .with_diagnostics(serde_json::to_value(diagnostics).unwrap_or_default()))
}

/// Where a deployment's repository content comes from (ADR-0054 addendum 2026-12-08).
pub(super) enum Pin<'a> {
    /// A branch, tag or commit (default: the source's branch), resolved to one commit when the
    /// deployment starts; the OpenAPI documents and the builds read that commit.
    Reference(Option<&'a str>),
    /// An earlier deployment's commit and OpenAPI documents (a rollback): the documents are not
    /// read again; builds, if any are missing, read the commit.
    Snapshot {
        commit: Option<&'a str>,
        documents: BTreeMap<String, String>,
    },
}

/// Validates and stores a deployment built from `reference` of the repository (default: the
/// source's branch), e.g. a pull request's head for its preview (ADR-0100).
pub(super) async fn start_at(
    state: &AppStateRef,
    deployer: &Deployer<'_>,
    app: &Application,
    manifest_text: &str,
    input: DeployInput,
    reference: Option<&str>,
) -> ApiResult<AppDeployment> {
    start_pinned(
        state,
        deployer,
        app,
        manifest_text,
        input,
        Pin::Reference(reference),
    )
    .await
}

/// The commit `reference` (default: the source's branch) of the application's repository points
/// at now; `None` without a connected repository. A full commit id is taken as it is; GitHub
/// repositories are asked through the REST API, other Git hosts through Git's smart HTTP
/// reference advertisement.
///
/// # Errors
///
/// `502 repository_unreachable`, or `422 reference_not_found` when the reference does not exist.
pub(super) async fn resolve_commit(
    state: &AppStateRef,
    source: &crate::store::AppSource,
    reference: Option<&str>,
    token: Option<&str>,
) -> ApiResult<String> {
    let reference = reference.unwrap_or(&source.branch);
    let lower = reference.to_ascii_lowercase();
    if crate::git_refs::is_commit(&lower) {
        return Ok(lower);
    }
    let unreachable =
        |e: String| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e);
    let found = if let Some(repository) = crate::github::Repository::parse(&source.repository) {
        let api = state
            .hosting_config
            .as_ref()
            .map_or("https://api.github.com", |h| h.github_api.as_str());
        crate::github::GitHub::new(api)
            .commit(&repository, reference, token)
            .await
            .map_err(unreachable)?
    } else {
        let hosting = state.hosting_config.as_ref();
        let ca_pem = match hosting.and_then(|h| h.repository_ca_file.as_ref()) {
            Some(path) => Some(tokio::fs::read_to_string(path).await.map_err(|e| {
                ApiError::internal(&format!("repository_ca_file {}: {e}", path.display()))
            })?),
            None => None,
        };
        let access = crate::git_refs::Access {
            allow_private: hosting.is_some_and(|h| h.allow_private_repositories),
            ca_pem,
        };
        crate::git_refs::resolve(
            &crate::hosting::git_url(&source.repository),
            reference,
            token,
            &access,
        )
        .await
        .map_err(unreachable)?
    };
    found.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reference_not_found",
            format!(
                "{reference} was not found in {} (a private repository needs a token)",
                source.repository
            ),
        )
    })
}

/// The commit and OpenAPI documents of a new deployment. A reference that cannot be resolved
/// refuses the deployment only when it reads the repository (builds or OpenAPI documents);
/// otherwise it goes ahead without a commit.
async fn pinned_content(
    state: &AppStateRef,
    app: &Application,
    manifest: &opngw_core::manifest::Manifest,
    pin: Pin<'_>,
    reads_repository: bool,
) -> ApiResult<Result<(Option<String>, BTreeMap<String, String>), Vec<String>>> {
    let reference = match pin {
        Pin::Snapshot { commit, documents } => {
            return Ok(Ok((commit.map(str::to_owned), documents)));
        }
        Pin::Reference(reference) => reference,
    };
    let commit = match state.hosting.app_source(app.id).await? {
        None => None,
        Some(source) => {
            let resolved = match super::environments::repository_token(state, &source).await {
                Ok(token) => resolve_commit(state, &source, reference, token.as_deref()).await,
                Err(e) => Err(e),
            };
            match resolved {
                Ok(commit) => Some(commit),
                Err(e) if !reads_repository => {
                    tracing::warn!(application = %app.id, error = ?e, "deployment without a commit");
                    None
                }
                Err(e) => return Err(e),
            }
        }
    };
    let documents = match super::environments::openapi_documents(
        state,
        app,
        manifest,
        commit.as_deref().or(reference),
    )
    .await?
    {
        Ok(documents) => documents,
        Err(problems) => return Ok(Err(problems)),
    };
    Ok(Ok((commit, documents)))
}

/// Validates and stores a deployment whose repository content comes from `pin`.
#[allow(clippy::too_many_lines)]
pub(super) async fn start_pinned(
    state: &AppStateRef,
    deployer: &Deployer<'_>,
    app: &Application,
    manifest_text: &str,
    input: DeployInput,
    pin: Pin<'_>,
) -> ApiResult<AppDeployment> {
    let invalid = |problems: Vec<String>| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_deployment",
            problems.join("\n"),
        )
    };
    let original_manifest = manifest_text;
    // The deployment keeps the manifest with the environment's own hosts (ADR-0137): routing,
    // certificates and sign-in read them from it.
    let rendered = opngw_core::manifest::render_environment(manifest_text, &input.environment)
        .map_err(|problems| invalid(problems.iter().map(ToString::to_string).collect()))?;
    let manifest_text = rendered.as_str();
    let manifest = opngw_core::manifest::parse(manifest_text)
        .map_err(|problems| invalid(problems.iter().map(ToString::to_string).collect()))?;
    if let Deployer::Person { authed, .. } = deployer {
        super::github_oidc::allow_environment(authed, &input.environment)?;
    }
    super::reserved::check_manifest(state, app.tenant_id, &manifest).await?;
    let mut requested = postgres_images(state, &manifest, &input.images).map_err(invalid)?;
    pin_postgres_images(state, app, &input.environment, &manifest, &mut requested).await?;
    let (images, unbuilt) = crate::hosting::plan_images(&manifest, &requested).map_err(invalid)?;
    // Before anything is provisioned: components without an image need a repository to build.
    if !unbuilt.is_empty() && state.hosting.app_source(app.id).await?.is_none() {
        return Err(source_missing(&unbuilt));
    }
    let images = organization_images(state, app.tenant_id, images)
        .await?
        .map_err(invalid)?;
    let reads_repository =
        !unbuilt.is_empty() || manifest.components.iter().any(|c| c.openapi.is_some());
    let fallback = match &pin {
        Pin::Reference(reference) => *reference,
        Pin::Snapshot { .. } => None,
    };
    let (commit, documents) = pinned_content(state, app, &manifest, pin, reads_repository)
        .await?
        .map_err(invalid)?;
    // Builds and a deployment that waits for an approval read the same commit.
    let reference = commit.as_deref().or(fallback);
    let tenant = app.tenant_id;
    let subject = format!("application:{}", app.id);
    let entry = |action: &'static str| deployer.audit(tenant, action, subject.clone());
    // Classes moved from other applications keep those applications' keys (ADR-0134 §2).
    let mut manifest = manifest;
    crate::provision::resolve_object_transfers(
        state,
        app.tenant_id,
        &input.environment,
        &mut manifest,
    )
    .await
    .map_err(|e| invalid(vec![e]))?;
    // Before anything is provisioned: what the resources need from the installation (ADR-0166
    // §4). Only new deployments are checked; running ones are never touched.
    preflight(state, &manifest).await?;
    let variables = match crate::hosting::prepare(
        state,
        (app.tenant_id, app.id),
        &manifest,
        &input.environment,
        &entry,
    )
    .await
    {
        Ok(variables) => variables,
        // Management access waits for a person (ADR-0138): the deployment starts once approved.
        Err(crate::hosting::PrepareError::Approval(pending)) => {
            return Err(super::grants::await_approval(
                state,
                (deployer.user(), original_manifest),
                &input,
                reference,
                pending,
            )
            .await);
        }
        Err(e) => return Err(prepare_error(e)),
    };
    let secrets: BTreeMap<String, time::OffsetDateTime> = state
        .hosting
        .app_secrets(app.id)
        .await?
        .into_iter()
        .filter(|s| s.environment == input.environment)
        .map(|s| (s.name, s.updated_at))
        .collect();
    let isolates = manifest
        .components
        .iter()
        .any(|c| c.kind == opngw_core::manifest::ComponentKind::Isolate);
    let objects = manifest
        .resources
        .values()
        .any(|r| r.kind == opngw_core::manifest::ResourceKind::DurableObject);
    // gVisor (ADR-0169 §2): sandboxed components need a verified runner; with "preferred" and
    // none verified, any runner (the preflight let it through).
    let sandboxed = !crate::sandbox::sandboxed_components(sandbox_policy(state), &manifest)
        .is_empty()
        && (sandbox_policy(state) != crate::config::SandboxPolicy::Preferred
            || any_verified_runner(state).await?);
    // Placement by memory budget (M18): the environment's workloads as the manifest and the
    // replica overrides ask for them.
    let mut demand = crate::memory_budget::manifest_workloads(
        app.tenant_id,
        app.id,
        &manifest,
        &input.environment,
    );
    crate::hosting::apply_replicas(state, app.id, &input.environment, &mut demand)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let node_id = runner(
        state,
        (app.tenant_id, app.id),
        &input.environment,
        (isolates, objects, sandboxed),
        demand,
    )
    .await?;
    // Realtime changes are checked per subscriber by the runner (ADR-0170 §6): never delivered
    // unchecked, so a runner without the feature refuses the deployment.
    super::changes::realtime_preflight(state, &manifest, node_id).await?;
    // Class hosts of container components need a runner that runs them (ADR-0121).
    if !manifest.class_host_components().is_empty() {
        let version = state
            .config
            .nodes()
            .await?
            .into_iter()
            .find(|n| n.id == node_id)
            .and_then(|n| n.software_version);
        if !crate::hosting::version_at_least(version.as_deref(), crate::hosting::CLASS_HOST_RUNNER)
        {
            return Err(invalid(vec![format!(
                "Durable Object classes of container components need agent {} or newer on the \
                 runner (it reports {})",
                crate::hosting::CLASS_HOST_RUNNER,
                version.as_deref().unwrap_or("no version")
            )]));
        }
    }
    let now = crate::clock::now();
    let id = Uuid::now_v7();
    let builds = if unbuilt.is_empty() {
        Vec::new()
    } else {
        builds(
            state,
            app,
            &manifest,
            &unbuilt,
            (id, node_id),
            (reference, &input.environment),
        )
        .await
        .map_err(invalid)?
    };
    // With builds, the workloads follow once the images exist (the driver builds them then).
    let (releases, services) = if builds.is_empty() {
        crate::hosting::workloads(
            app.tenant_id,
            app.id,
            &manifest,
            &input.environment,
            &images,
            &secrets,
            &variables,
        )
        .map_err(invalid)?
    } else {
        (Vec::new(), Vec::new())
    };
    let mut services = services;
    crate::hosting::apply_replicas(state, app.id, &input.environment, &mut services)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    crate::provision::postgres_restores(state, app.id, &input.environment, &mut services)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    crate::provision::object_restores(state, app.id, &input.environment, &mut services)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    crate::provision::object_transfers(
        state,
        (app.tenant_id, app.id),
        &input.environment,
        &manifest,
        &mut services,
    )
    .await
    .map_err(|e| invalid(vec![e]))?;
    let deployment = AppDeployment {
        id,
        tenant_id: app.tenant_id,
        application_id: app.id,
        environment: input.environment,
        manifest: manifest_text.to_owned(),
        commit_sha: commit.clone(),
        images,
        releases,
        services,
        node_id,
        status: if builds.is_empty() {
            DeploymentStatus::Pending
        } else {
            DeploymentStatus::Building
        },
        message: None,
        created_by: deployer.user(),
        created_at: now,
        updated_at: now,
    };
    let entry = deployer
        .audit(
            app.tenant_id,
            "application.deploy",
            format!("application:{}", app.id),
        )
        .after(serde_json::json!({
            "deployment": deployment.id,
            "environment": deployment.environment,
            "images": deployment.images,
            "commit_sha": deployment.commit_sha,
        }));
    state
        .hosting
        .create_app_deployment(&deployment, &builds, entry)
        .await?;
    if !documents.is_empty() {
        state
            .hosting
            .set_deployment_openapi(deployment.id, &documents)
            .await?;
    }
    // Wake the runner for its builds.
    state.runner_hub.notify();
    Ok(deployment)
}

/// 422 `source_missing`: components without an image and no repository to build them from.
fn source_missing(unbuilt: &[String]) -> ApiError {
    let components: Vec<String> = unbuilt.iter().map(|c| format!("images.{c}")).collect();
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "source_missing",
        format!(
            "{}: no image and no repository to build from; connect a repository or pass --image",
            components.join(", ")
        ),
    )
}

/// Build jobs for the components without an image, from the application's repository.
async fn builds(
    state: &AppStateRef,
    app: &Application,
    manifest: &opngw_core::manifest::Manifest,
    unbuilt: &[String],
    (deployment, node): (Uuid, Uuid),
    (reference, environment): (Option<&str>, &str),
) -> Result<Vec<crate::store::AppBuild>, Vec<String>> {
    let required = || {
        unbuilt
            .iter()
            .map(|c| format!("images.{c}: an image is required (components built from source)"))
            .collect::<Vec<_>>()
    };
    let Some(registries) = &state.hosting_config else {
        return Err(required());
    };
    let Ok(Some(mut source)) = state.hosting.app_source(app.id).await else {
        let mut problems = required();
        problems.push("or connect a repository to build them".into());
        return Err(problems);
    };
    if let Some(reference) = reference {
        reference.clone_into(&mut source.branch);
    }
    // Runners build a generated Dockerfile from agent 0.1.6 on (ADR-0101).
    let generates = state
        .config
        .nodes()
        .await
        .ok()
        .and_then(|nodes| nodes.into_iter().find(|n| n.id == node))
        .is_some_and(|n| {
            crate::hosting::version_at_least(
                n.software_version.as_deref(),
                crate::hosting::PRESET_RUNNER,
            )
        });
    let tenant = app.tenant_id.simple().to_string();
    let tag = deployment.simple().to_string();
    let now = crate::clock::now();
    let mut builds = Vec::new();
    let mut problems = Vec::new();
    for name in unbuilt {
        let Some(component) = manifest.components.iter().find(|c| &c.name == name) else {
            continue;
        };
        let image = format!(
            "{}/{}/{}/{}:{}",
            registries.build_registry,
            &tenant[tenant.len() - 12..],
            app.name,
            component.name,
            &tag[tag.len() - 12..]
        );
        let spec = crate::hosting::build_spec(component, &source, image).map(|mut spec| {
            // The Wrangler environment a Workers project builds for: a preview builds as its
            // base environment (ADR-0122 §4).
            if component.preset == Some(opngw_core::manifest::Preset::Wrangler) {
                let target = opngw_core::manifest::preview_of(environment)
                    .map_or(environment, |(base, _)| base);
                spec.args
                    .insert("OPNGW_ENVIRONMENT".to_owned(), target.to_owned());
                // Never cached: the step that prints the configuration a cf CLI project's build
                // wrote (ADR-0122 addendum 2026-12-05).
                spec.args
                    .insert("OPNGW_BUILD".to_owned(), deployment.to_string());
            }
            spec
        });
        match spec {
            Ok(spec) if !spec.dockerfile_text.is_empty() && !generates => problems.push(format!(
                "components.{}: building preset {} needs a runner from agent {} on; update the \
                 runner or add build.dockerfile",
                component.name,
                component
                    .preset
                    .map_or("", opngw_core::manifest::Preset::as_str),
                crate::hosting::PRESET_RUNNER
            )),
            Ok(spec) => builds.push(crate::store::AppBuild {
                id: Uuid::now_v7(),
                deployment_id: deployment,
                application_id: app.id,
                node_id: node,
                component: component.name.clone(),
                spec,
                status: "queued".into(),
                digest: None,
                error: None,
                log: None,
                created_at: now,
                updated_at: now,
            }),
            Err(problem) => problems.push(problem),
        }
    }
    if problems.is_empty() {
        Ok(builds)
    } else {
        Err(problems)
    }
}

/// Deploys the manifest to an environment: read again from the connected repository at the
/// commit its branch points at now, which the OpenAPI documents and builds read too.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/{id}/deployments",
    tag = "applications", request_body = DeployInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = DeploymentView)))]
pub async fn deploy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DeployInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let deployer = Deployer::Person {
        authed: &authed,
        org,
    };
    let app = application(&state, tenant, id).await?;
    let deployment = deploy_current(&state, &deployer, app, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(warned_view(&state, deployment).await?),
    ))
}

/// Deploys the current `opngw.yaml`, read again from the connected repository at the commit its
/// branch points at now (else the stored one); the documents and builds read that commit too.
async fn deploy_current(
    state: &AppStateRef,
    deployer: &Deployer<'_>,
    app: Application,
    input: DeployInput,
) -> ApiResult<AppDeployment> {
    let (app, commit) = synced(state, deployer, app, None).await?;
    start_at(
        state,
        deployer,
        &app,
        &app.manifest,
        input,
        commit.as_deref(),
    )
    .await
}

/// What a redeployment takes besides the earlier deployment's images.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedeploySource {
    /// The earlier deployment's manifest, OpenAPI documents and commit: a rollback to exactly
    /// what it deployed, without reading the repository.
    #[default]
    Deployment,
    /// The current `opngw.yaml` (read again from the connected repository at the commit its
    /// branch points at now, else the stored one) with the earlier deployment's images.
    Current,
}

/// Options of a redeployment; the body may be omitted.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RedeployInput {
    /// `deployment` (default) or `current`.
    #[serde(default)]
    pub source: RedeploySource,
}

/// Deploys an earlier deployment again (redeploy, rollback). By default it is a true rollback:
/// the earlier deployment's images, manifest, OpenAPI documents and commit, nothing read from the
/// repository (ADR-0054 addendum 2026-12-08). Database schemas, data, secrets and variables are
/// not rolled back. With `"source": "current"` the earlier images go out with the current
/// `opngw.yaml` instead.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/deployments/{deployment}/redeploy",
    tag = "applications", request_body = RedeployInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("deployment" = Uuid, Path)),
    responses((status = 201, body = DeploymentView)))]
pub async fn redeploy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, deployment)): Path<(Uuid, Uuid, Uuid)>,
    input: Option<Json<RedeployInput>>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let source = input.map_or_default(|Json(i)| i.source);
    let earlier = state
        .hosting
        .app_deployment(id, deployment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let deployer = Deployer::Person {
        authed: &authed,
        org,
    };
    let app = application(&state, tenant, id).await?;
    let deployment = match source {
        RedeploySource::Deployment => {
            let documents = state.hosting.deployment_openapi(earlier.id).await?;
            let input = DeployInput {
                environment: earlier.environment,
                images: earlier.images,
            };
            start_pinned(
                &state,
                &deployer,
                &app,
                &earlier.manifest,
                input,
                Pin::Snapshot {
                    commit: earlier.commit_sha.as_deref(),
                    documents,
                },
            )
            .await?
        }
        RedeploySource::Current => {
            let input = DeployInput {
                environment: earlier.environment,
                images: earlier.images,
            };
            deploy_current(&state, &deployer, app, input).await?
        }
    };
    Ok((
        StatusCode::CREATED,
        Json(warned_view(&state, deployment).await?),
    ))
}

/// Secrets and variables an environment needs: generated, computed and those to provide.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/inputs",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), InputsQuery),
    responses((status = 200, body = InputsView)))]
pub async fn inputs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<InputsQuery>,
) -> ApiResult<Json<InputsView>> {
    use opngw_core::manifest::SecretSource;
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    let manifest = opngw_core::manifest::parse(&app.manifest).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_manifest",
            "the stored manifest is not valid for this opngw",
        )
    })?;
    let environment = match query.environment {
        Some(env) if manifest.environments.iter().any(|e| e.name == env) => env,
        Some(env) => {
            return Err(ApiError::bad_request(format!(
                "no environment {env:?} in the manifest"
            )));
        }
        None => manifest
            .environments
            .first()
            .map_or_else(String::new, |e| e.name.clone()),
    };
    let set: std::collections::BTreeSet<String> = state
        .hosting
        .app_secrets(id)
        .await?
        .into_iter()
        .filter(|s| s.environment == environment)
        .map(|s| s.name)
        .collect();
    let values: BTreeMap<String, String> = state
        .hosting
        .app_variables(id)
        .await?
        .into_iter()
        .filter(|(env, ..)| *env == environment)
        .map(|(_, name, value)| (name, value))
        .collect();
    let mut secrets: Vec<SecretInputView> = manifest
        .secrets
        .iter()
        .map(|(name, spec)| SecretInputView {
            name: name.clone(),
            source: match spec.source {
                SecretSource::Generate { .. } => "generated",
                SecretSource::Template(_) => "computed",
                SecretSource::Input => "input",
            },
            description: spec.description.clone(),
            set: set.contains(name),
        })
        .collect();
    secrets.extend(
        crate::hosting::referenced(&manifest)
            .into_iter()
            .map(|name| SecretInputView {
                set: set.contains(&name),
                name,
                source: "input",
                description: None,
            }),
    );
    let variables: Vec<VariableInputView> = manifest
        .variables
        .iter()
        .map(|(name, spec)| VariableInputView {
            name: name.clone(),
            description: spec.description.clone(),
            default: spec.default.clone(),
            value: values.get(name).cloned(),
        })
        .collect();
    let missing = secrets
        .iter()
        .filter(|s| s.source == "input" && !s.set)
        .map(|s| crate::hosting::MissingInput {
            kind: "secret",
            name: s.name.clone(),
            description: s.description.clone(),
        })
        .chain(
            variables
                .iter()
                .filter(|v| v.value.is_none() && v.default.is_none())
                .map(|v| crate::hosting::MissingInput {
                    kind: "variable",
                    name: v.name.clone(),
                    description: v.description.clone(),
                }),
        )
        .collect();
    Ok(Json(InputsView {
        sign_in: sign_in_views(&state, tenant, &manifest, &values).await?,
        environment,
        secrets,
        variables,
        missing,
    }))
}

/// The user directory and client each sign-in resource uses in the environment of `values`.
async fn sign_in_views(
    state: &super::AppState,
    tenant: Uuid,
    manifest: &opngw_core::manifest::Manifest,
    values: &BTreeMap<String, String>,
) -> ApiResult<Vec<SignInView>> {
    let mut sign_in = Vec::new();
    for (resource, spec) in &manifest.resources {
        let Some(wanted) = &spec.sign_in else {
            continue;
        };
        let bound = |suffix: &str| {
            values
                .get(&format!("{resource}-{suffix}"))
                .and_then(|v| Uuid::parse_str(v).ok())
        };
        let realm = match bound("directory-id") {
            Some(realm) => state
                .realms
                .realm(realm)
                .await?
                .filter(|r| r.tenant_id == tenant),
            None => None,
        };
        let client = match (&realm, bound("client-id")) {
            (Some(realm), Some(client)) => state.realms.realm_client(realm.id, client).await?,
            _ => None,
        };
        sign_in.push(SignInView {
            resource: resource.clone(),
            wanted: wanted.directory.clone(),
            domain: wanted.domain.clone(),
            directory: realm.map(|r| Named {
                id: r.id,
                name: r.name,
            }),
            client: client.map(|c| Named {
                id: c.id,
                name: c.name,
            }),
        });
    }
    Ok(sign_in)
}

/// Chooses the user directory (and optionally an existing client) of a sign-in resource; the next
/// deployment uses them (ADR-0076).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/sign-in/{environment}/{resource}",
    tag = "applications", request_body = SignInInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path)),
    responses((status = 204)))]
pub async fn set_sign_in(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, resource)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<SignInInput>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = application(&state, tenant, id).await?;
    let manifest = opngw_core::manifest::parse(&app.manifest).ok();
    if manifest
        .as_ref()
        .and_then(|m| m.resources.get(&resource))
        .is_none_or(|r| r.sign_in.is_none())
    {
        return Err(ApiError::not_found());
    }
    if !environments(&app).contains(&environment) {
        return Err(ApiError::bad_request(format!(
            "no environment {environment:?} in the manifest"
        )));
    }
    let realm = state
        .realms
        .realm(input.directory)
        .await?
        .filter(|r| r.tenant_id == tenant)
        .ok_or_else(|| ApiError::bad_request("no such user directory in this tenant"))?;
    if let Some(client) = input.client {
        let client = state
            .realms
            .realm_client(realm.id, client)
            .await?
            .ok_or_else(|| ApiError::bad_request("no such application in that directory"))?;
        if client.kind != crate::realm::ClientKind::Web {
            return Err(ApiError::bad_request(
                "sign-in needs a web application (with a secret)",
            ));
        }
    }
    let entry = || {
        audit(
            &authed,
            org,
            tenant,
            "application.sign_in.set",
            format!("application:{id}"),
        )
        .after(
            serde_json::json!({ "environment": environment, "resource": resource,
            "directory": realm.id, "client": input.client }),
        )
    };
    let directory_var = format!("{resource}-directory-id");
    let client_var = format!("{resource}-client-id");
    state
        .hosting
        .set_app_variable(
            id,
            &environment,
            &directory_var,
            &realm.id.to_string(),
            entry(),
        )
        .await?;
    match input.client {
        Some(client) => {
            state
                .hosting
                .set_app_variable(id, &environment, &client_var, &client.to_string(), entry())
                .await?;
        }
        None => ignore_missing(
            state
                .hosting
                .delete_app_variable(id, &environment, &client_var, entry())
                .await,
        )?,
    }
    // The secret belongs to the former client: the next deployment issues or creates one.
    let secret = format!("{resource}-{}", opngw_core::manifest::OIDC_SECRET);
    ignore_missing(
        state
            .hosting
            .delete_app_secret(id, &environment, &secret, entry())
            .await,
    )?;
    Ok(StatusCode::NO_CONTENT)
}

fn ignore_missing(result: Result<(), crate::store::StoreError>) -> ApiResult<()> {
    match result {
        Ok(()) | Err(crate::store::StoreError::NotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Sets a variable of one environment.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/variables/{environment}/{name}",
    tag = "applications", request_body = VariableInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 204)))]
pub async fn set_variable(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, name)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<VariableInput>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = application(&state, tenant, id).await?;
    let manifest = opngw_core::manifest::parse(&app.manifest).ok();
    if !manifest
        .as_ref()
        .is_some_and(|m| m.variables.contains_key(&name))
    {
        return Err(ApiError::bad_request(format!(
            "the manifest declares no variable {name:?}"
        )));
    }
    if !environments(&app).contains(&environment) {
        return Err(ApiError::bad_request(format!(
            "no environment {environment:?} in the manifest"
        )));
    }
    if input.value.len() > 4096 || input.value.contains('\0') {
        return Err(ApiError::bad_request("a value has at most 4096 bytes"));
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.variable.set",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": environment, "name": name, "value": input.value }));
    state
        .hosting
        .set_app_variable(id, &environment, &name, &input.value, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a variable value (its default applies again).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}/variables/{environment}/{name}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 204)))]
pub async fn delete_variable(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, name)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    application(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.variable.delete",
        format!("application:{id}"),
    )
    .before(serde_json::json!({ "environment": environment, "name": name }));
    state
        .hosting
        .delete_app_variable(id, &environment, &name, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Scale to zero of one environment (ADR-0085).
#[derive(Debug, Serialize, ToSchema)]
pub struct ScaleView {
    pub environment: String,
    /// `running`, `stopping`, `idle` (asleep) or `starting`.
    pub state: crate::store::ScaleState,
    /// Components that sleep.
    pub components: Vec<String>,
    pub idle_seconds: u64,
    /// Newest request a gateway reported.
    pub last_activity_at: Option<String>,
    /// Last state change.
    pub changed_at: String,
    pub cold_starts: u64,
    /// Time from the wake request until every sleeping component was ready, last cold start.
    pub last_cold_start_ms: Option<u64>,
}

/// Environments of an application that scale to zero, with their state.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/scale",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [ScaleView])))]
pub async fn scale(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<ScaleView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    let rows = state.runners.scaled_environments().await?;
    Ok(Json(
        rows.into_iter()
            .filter(|r| r.config.application == id)
            .map(|r| ScaleView {
                environment: r.config.environment,
                state: r.state,
                components: r.config.participants,
                idle_seconds: r.config.idle_seconds,
                last_activity_at: r.last_activity_at.map(crate::clock::format),
                changed_at: crate::clock::format(r.changed_at),
                cold_starts: r.cold_starts,
                last_cold_start_ms: r.last_cold_start_ms,
            })
            .collect(),
    ))
}

/// The repository an application is built from.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/source",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = SourceView)))]
pub async fn source(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<SourceView>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    let source = state
        .hosting
        .app_source(id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(source_view(source)))
}

/// Seals a token for an application's source, keeping or removing the stored one as asked.
fn sealed_token(
    state: &AppStateRef,
    application: Uuid,
    token: Option<&str>,
    current: Option<Vec<u8>>,
) -> ApiResult<Option<Vec<u8>>> {
    match token {
        None => Ok(current),
        Some("") => Ok(None),
        Some(token) => {
            let vault = state
                .vault
                .as_ref()
                .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
            crate::hosting::seal_source_token(vault, application, token)
                .map(Some)
                .map_err(|e| ApiError::internal(&e))
        }
    }
}

/// Connects (or changes) the repository an application is built from.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/source",
    tag = "applications", request_body = SourceInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = SourceView)))]
pub async fn set_source(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<SourceInput>,
) -> ApiResult<Json<SourceView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    application(&state, tenant, id).await?;
    checked_source(&input)?;
    let current = state.hosting.app_source(id).await?;
    let installation_id = checked_installation(
        &state,
        &authed,
        tenant,
        &input,
        current.as_ref().and_then(|s| s.installation_id),
    )
    .await?;
    let current = current.and_then(|s| s.sealed_token);
    let source = crate::store::AppSource {
        application_id: id,
        repository: input.repository.trim_end_matches('/').to_owned(),
        branch: input.branch,
        path: input.path.trim_matches('/').to_owned(),
        sealed_token: sealed_token(&state, id, input.token.as_deref(), current)?,
        installation_id,
        auto_deploy: input.auto_deploy,
        updated_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.source.set",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "repository": source.repository,
        "branch": source.branch,
        "path": source.path,
        "token": source.sealed_token.is_some(),
        "installation_id": source.installation_id,
        "auto_deploy": source.auto_deploy,
    }));
    state.hosting.set_app_source(&source, entry).await?;
    Ok(Json(source_view(source)))
}

/// Disconnects the repository.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}/source",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_source(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    application(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.source.delete",
        format!("application:{id}"),
    );
    state.hosting.delete_app_source(id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The application with the `opngw.yaml` of its connected repository, and the commit it was read
/// from: a deployment follows the branch, so the branch is resolved to its commit once
/// (`pinned`: a push's commit instead) and a changed manifest is stored (audited) before it is
/// deployed (ADR-0054 addendum 2026-12-08). Applications without a source keep the stored
/// manifest; so do those of other Git hosts than GitHub, whose files cannot be read directly
/// (ADR-0058). An unreadable or invalid manifest refuses the deployment.
async fn synced(
    state: &AppStateRef,
    deployer: &Deployer<'_>,
    mut app: Application,
    pinned: Option<&str>,
) -> ApiResult<(Application, Option<String>)> {
    let Some(source) = state.hosting.app_source(app.id).await? else {
        return Ok((app, None));
    };
    // A personal installation counts only while its person works in the tenant (ADR-0084).
    if let Some(id) = source.installation_id
        && !state
            .github
            .tenant_github_installations(app.tenant_id, None)
            .await?
            .iter()
            .any(|i| i.installation_id == id)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "installation_unavailable",
            "the GitHub installation of this source is no longer available to this tenant; \
             connect the repository again",
        ));
    }
    // One token (the installation's, else the stored one) for the commit and the files.
    let token = super::environments::repository_token(state, &source).await?;
    let commit = resolve_commit(state, &source, pinned, token.as_deref()).await?;
    if crate::github::Repository::parse(&source.repository).is_none() {
        return Ok((app, Some(commit)));
    }
    let input = SourceInput {
        repository: source.repository,
        branch: commit.clone(),
        path: source.path,
        token,
        installation_id: None,
        auto_deploy: source.auto_deploy,
        host: None,
    };
    let (text, manifest) = read_manifest(state, &input, None, Some(&app.manifest)).await?;
    if text == app.manifest {
        return Ok((app, Some(commit)));
    }
    let entry = deployer
        .audit(
            app.tenant_id,
            "application.update",
            format!("application:{}", app.id),
        )
        .before(serde_json::json!({ "name": app.name }))
        .after(serde_json::json!({ "name": manifest.name, "from": input.repository }));
    app.name = manifest.name;
    app.manifest = text;
    app.updated_at = crate::clock::now();
    state.applications.update_application(&app, entry).await?;
    Ok((app, Some(commit)))
}

/// Reads and parses `opngw.yaml` of a GitHub repository (through the installation if given).
async fn read_manifest(
    state: &AppStateRef,
    input: &SourceInput,
    installation_id: Option<i64>,
    previous: Option<&str>,
) -> ApiResult<(String, opngw_core::manifest::Manifest)> {
    let repository = crate::github::Repository::parse(&input.repository).ok_or_else(|| {
        ApiError::bad_request(
            "only GitHub repositories can be imported directly; create the application from its \
             opngw.yaml and connect the repository",
        )
    })?;
    let api = state
        .hosting_config
        .as_ref()
        .map_or("https://api.github.com", |h| h.github_api.as_str());
    let path = input.path.trim_matches('/');
    let file = if path.is_empty() {
        "opngw.yaml".to_owned()
    } else {
        format!("{path}/opngw.yaml")
    };
    let installation_token = match installation_id {
        Some(id) => Some(
            super::github::installation_token(state, id)
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e))?,
        ),
        None => None,
    };
    let token = input.token.as_deref().filter(|t| !t.is_empty());
    let read_token = installation_token.as_deref().or(token);
    let github = crate::github::GitHub::new(api);
    let text = github
        .file(&repository, &input.branch, &file, read_token)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e))?;
    let Some(text) = text else {
        // No opngw.yaml: a Workers project's Wrangler file, translated (ADR-0122).
        let read = |name: String| {
            let (github, repository, branch, file) = (
                &github,
                &repository,
                &input.branch,
                super::environments::join_path(path, &name),
            );
            async move {
                github
                    .file(repository, branch, &file, read_token)
                    .await
                    .map_err(|e| {
                        ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e)
                    })
            }
        };
        return super::wrangler::project_manifest(read, input.host.as_deref(), previous)
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "no_manifest",
                    format!(
                        "neither {file} nor a Wrangler configuration (wrangler.json, \
                         wrangler.jsonc, wrangler.toml) found on {} (a private repository needs \
                         a token)",
                        input.branch
                    ),
                )
            });
    };
    let manifest = opngw_core::manifest::parse(&text).map_err(|problems| {
        let lines: Vec<String> = problems.iter().map(ToString::to_string).collect();
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_manifest",
            format!("{file}:\n{}", lines.join("\n")),
        )
    })?;
    Ok((text, manifest))
}

/// Creates an application from a GitHub repository: reads its `opngw.yaml` and connects the
/// repository for builds.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/import",
    tag = "applications", request_body = SourceInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = SourceView)))]
pub async fn import(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<SourceInput>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    checked_source(&input)?;
    let installation_id = checked_installation(&state, &authed, tenant, &input, None).await?;
    let (text, manifest) = read_manifest(&state, &input, installation_id, None).await?;
    super::reserved::check_manifest(&state, tenant, &manifest).await?;
    let path = input.path.trim_matches('/');
    let token = input.token.as_deref().filter(|t| !t.is_empty());
    let now = crate::clock::now();
    let app = Application {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        name: manifest.name,
        manifest: text,
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.create",
        format!("application:{}", app.id),
    )
    .after(serde_json::json!({ "name": app.name, "repository": input.repository }));
    state.applications.create_application(&app, entry).await?;
    let source = crate::store::AppSource {
        application_id: app.id,
        repository: input.repository.trim_end_matches('/').to_owned(),
        branch: input.branch,
        path: path.to_owned(),
        sealed_token: sealed_token(&state, app.id, token, None)?,
        installation_id,
        auto_deploy: input.auto_deploy,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.source.set",
        format!("application:{}", app.id),
    )
    .after(serde_json::json!({
        "repository": source.repository,
        "branch": source.branch,
        "path": source.path,
        "token": source.sealed_token.is_some(),
        "installation_id": source.installation_id,
        "auto_deploy": source.auto_deploy,
    }));
    state.hosting.set_app_source(&source, entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": app.id, "name": app.name, "source": source_view(source) })),
    ))
}

/// Which logs to show.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct LogsQuery {
    /// Default: the first environment of the manifest.
    pub environment: Option<String>,
    pub component: String,
    /// Lines per container (default 200, at most 1000).
    pub tail: Option<u32>,
}

/// A line of a container's output.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogLineView {
    pub replica: u32,
    /// `stdout` or `stderr`.
    pub stream: String,
    pub time: String,
    pub text: String,
}

/// Recent output of a component's containers.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogsView {
    pub environment: String,
    pub component: String,
    /// Oldest first.
    pub lines: Vec<LogLineView>,
}

/// Recent output of a component's running containers, read from the runner on request (logs are
/// not stored by the control plane). Needs `config:deploy`: output may contain personal data.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/logs",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), LogsQuery),
    responses((status = 200, body = LogsView)))]
pub async fn logs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<LogsQuery>,
) -> ApiResult<Json<LogsView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let environment = match query.environment {
        Some(env) => env,
        None => environments(&app).into_iter().next().unwrap_or_default(),
    };
    // The live version, else the newest deployment that has workloads.
    let deployment = match state.hosting.live_app_deployment(id, &environment).await? {
        Some(live) => Some(live),
        None => state
            .hosting
            .app_deployments(id, 0, 50)
            .await?
            .0
            .into_iter()
            .find(|d| d.environment == environment && !d.services.is_empty()),
    };
    let deployment = deployment.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_deployed",
            format!("{environment} has not been deployed yet"),
        )
    })?;
    let workload = deployment
        .services
        .iter()
        .find(|w| w.component == query.component)
        .ok_or_else(|| ApiError::bad_request(format!("no component {:?}", query.component)))?;
    let mut lines = state
        .runner_hub
        .logs(deployment.node_id, &workload.id, query.tail.unwrap_or(200))
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "runner_unavailable", e))?;
    lines.sort_by(|a, b| a.time.cmp(&b.time));
    Ok(Json(LogsView {
        environment,
        component: query.component,
        lines: lines
            .into_iter()
            .map(|l| LogLineView {
                replica: l.replica,
                stream: l.stream,
                time: l.time,
                text: l.text,
            })
            .collect(),
    }))
}

/// Deploys every application whose connected source has automatic deployment for this repository
/// and branch: the environment that follows the branch, else the default one when the branch is
/// the source's. Failures are logged per application; the webhook answers anyway.
pub(super) async fn deploy_push(
    state: &AppStateRef,
    repository: &str,
    (branch, after): (&str, Option<&str>),
    delivery: &str,
) -> ApiResult<()> {
    for (tenant, source) in state
        .hosting
        .auto_deploy_sources(repository, branch)
        .await?
    {
        let Some(app) = state
            .applications
            .application(tenant, source.application_id)
            .await?
        else {
            continue;
        };
        let deployer = Deployer::Push { delivery };
        // Exactly the pushed commit, even if the branch moved on since.
        let (app, commit) = match synced(state, &deployer, app, after).await {
            Ok(synced) => synced,
            Err(err) => {
                tracing::warn!(application = %source.application_id, error = ?err, "push deployment refused");
                continue;
            }
        };
        let Ok(manifest) = opngw_core::manifest::parse(&app.manifest) else {
            continue;
        };
        let environment = manifest
            .environment_for_branch(Some(branch))
            .map(|e| e.name.clone());
        let Some(environment) = environment else {
            continue;
        };
        let input = DeployInput {
            environment,
            images: BTreeMap::new(),
        };
        match start_at(
            state,
            &deployer,
            &app,
            &app.manifest,
            input,
            commit.as_deref(),
        )
        .await
        {
            Ok(d) => {
                tracing::info!(application = %app.id, deployment = %d.id, branch, "push deployed");
            }
            Err(err) => {
                tracing::warn!(application = %app.id, error = ?err, "push deployment refused");
            }
        }
    }
    Ok(())
}

/// A route the gateway serves for a hosted application (managed by its deployment).
#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedRouteView {
    pub application_id: Uuid,
    pub application: String,
    pub environment: String,
    pub host: Option<String>,
    pub prefix: String,
    /// Public, or which credentials it needs (`api_key`, `oauth`, `mtls`, `zero_trust`).
    pub access: Vec<&'static str>,
    /// Ready containers behind it.
    pub targets: usize,
}

/// Routes of the tenant's live applications, as the gateway serves them.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/managed-routes", tag = "applications",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = [ManagedRouteView])))]
pub async fn managed_routes(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<ManagedRouteView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let mut list = Vec::new();
    for (application, environment, owner, text) in state.hosting.application_routing().await? {
        if owner != tenant {
            continue;
        }
        let Ok(routing) = serde_json::from_str::<crate::gateway::TenantRouting>(&text) else {
            continue;
        };
        let name = state
            .applications
            .application(tenant, application)
            .await?
            .map_or_else(|| application.to_string(), |a| a.name);
        for route in routing.routes {
            let targets = routing
                .pools
                .iter()
                .find(|p| p.name == route.pool)
                .map_or(0, |p| p.targets.len());
            let a = &route.access;
            let access = [
                (a.public, "public"),
                (a.api_key.is_some(), "api_key"),
                (a.oauth.is_some(), "oauth"),
                (a.mtls.is_some(), "mtls"),
                (a.zero_trust.is_some(), "zero_trust"),
            ]
            .into_iter()
            .filter_map(|(on, name)| on.then_some(name))
            .collect();
            list.push(ManagedRouteView {
                application_id: application,
                application: name.clone(),
                environment: environment.clone(),
                host: route.host,
                prefix: route.prefix,
                access,
                targets,
            });
        }
    }
    list.sort_by(|a, b| (&a.host, &a.prefix).cmp(&(&b.host, &b.prefix)));
    Ok(Json(list))
}

#[cfg(test)]
mod tests {
    use super::hosts_isolates;

    #[test]
    fn isolates_need_a_recent_runner() {
        assert!(hosts_isolates(Some("0.1.5")));
        assert!(hosts_isolates(Some("0.2.0")));
        assert!(hosts_isolates(Some("v0.1.6-beta.1")));
        assert!(!hosts_isolates(Some("0.1.4")));
        assert!(!hosts_isolates(Some("unknown")));
        assert!(!hosts_isolates(None));
    }
}
