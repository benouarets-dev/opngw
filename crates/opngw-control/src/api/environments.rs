//! Environments of hosted applications (M18): the environments view, pull request previews
//! (ADR-0100), live logs, deployment events and health (ADR-0102),
//! (ADR-0100), replicas changed without a commit and the OpenAPI documents of `api` components
//! (ADR-0082).

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use axum::{Json, Router};
use opngw_core::manifest::{ComponentKind, Manifest, SecretSource};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::Permission;
use crate::store::{AppPreview, AppSource, Application};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/applications/{id}/replicas",
            get(replicas).put(set_replicas),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/openapi/{component}",
            get(openapi),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments",
            get(environments),
        )
        .route(
            "/tenants/{tenant}/applications/detect",
            axum::routing::post(detect),
        )
        .route(
            "/tenants/{tenant}/applications/translate",
            axum::routing::post(super::wrangler::translate),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/logs/stream",
            get(logs_stream),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/deployments/{deployment}/events",
            get(deployment_events),
        )
        .route("/tenants/{tenant}/applications/{id}/metrics", get(metrics))
        .route(
            "/tenants/{tenant}/applications/{id}/previews/{number}",
            axum::routing::put(open_preview).delete(delete_preview),
        )
}

pub(super) async fn application(
    state: &AppStateRef,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<Application> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
}

pub(super) fn parsed(app: &Application) -> ApiResult<Manifest> {
    opngw_core::manifest::parse(&app.manifest).map_err(|_| {
        ApiError::new(
            StatusCode::CONFLICT,
            "invalid_manifest",
            "the stored manifest is not valid",
        )
    })
}

/// The token that reads the application's repository: from its GitHub installation, else the
/// stored one.
pub(super) async fn repository_token(
    state: &AppStateRef,
    source: &AppSource,
) -> ApiResult<Option<String>> {
    if let Some(id) = source.installation_id {
        return super::github::installation_token(state, id)
            .await
            .map(Some)
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e));
    }
    let Some(sealed) = &source.sealed_token else {
        return Ok(None);
    };
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    crate::hosting::open_source_token(vault, source.application_id, sealed)
        .map(Some)
        .map_err(|e| ApiError::internal(&e))
}

/// Reads a file of the application's repository at `reference`; `None` when it does not exist.
pub(super) async fn repository_file(
    state: &AppStateRef,
    source: &AppSource,
    reference: &str,
    file: &str,
) -> ApiResult<Option<String>> {
    let repository = crate::github::Repository::parse(&source.repository).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_repository",
            "only GitHub repositories can be read directly",
        )
    })?;
    let api = state
        .hosting_config
        .as_ref()
        .map_or("https://api.github.com", |h| h.github_api.as_str());
    let token = repository_token(state, source).await?;
    crate::github::GitHub::new(api)
        .file(&repository, reference, file, token.as_deref())
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e))
}

/// `base` and `relative` joined into one repository path.
pub(crate) fn join_path(base: &str, relative: &str) -> String {
    base.split('/')
        .chain(relative.split('/'))
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// The OpenAPI documents of the manifest's `api` components as JSON, read from the repository at
/// `reference` (default: the source's branch) and checked like uploaded ones (ADR-0082).
///
/// # Errors
///
/// One problem per document that is missing or invalid, or that has no repository to come from.
pub(super) async fn openapi_documents(
    state: &AppStateRef,
    app: &Application,
    manifest: &Manifest,
    reference: Option<&str>,
) -> ApiResult<Result<BTreeMap<String, String>, Vec<String>>> {
    let wanted: Vec<_> = manifest
        .components
        .iter()
        .filter_map(|c| Some((c, c.openapi.as_ref()?)))
        .collect();
    if wanted.is_empty() {
        return Ok(Ok(BTreeMap::new()));
    }
    let Some(source) = state.hosting.app_source(app.id).await? else {
        return Ok(Err(wanted
            .iter()
            .map(|(c, _)| {
                format!(
                    "components.{}.openapi: connect the repository the document is read from",
                    c.name
                )
            })
            .collect()));
    };
    let reference = reference.unwrap_or(&source.branch);
    let mut documents = BTreeMap::new();
    let mut problems = Vec::new();
    for (component, openapi) in wanted {
        let base = match &component.source {
            opngw_core::manifest::Source::Build(build) => join_path(&source.path, &build.context),
            opngw_core::manifest::Source::Image(_) => source.path.clone(),
        };
        let file = join_path(&base, &openapi.path);
        let problem = |message: String| format!("components.{}.openapi: {message}", component.name);
        let text = match repository_file(state, &source, reference, &file).await {
            Ok(Some(text)) => text,
            Ok(None) => {
                problems.push(problem(format!("{file} not found on {reference}")));
                continue;
            }
            Err(err) => {
                problems.push(problem(format!("{file}: {}", err.message())));
                continue;
            }
        };
        let checked = opngw_core::manifest::document_json(&text).and_then(|document| {
            super::config::check_schema(&document).map_err(|e| e.message().to_owned())?;
            serde_json::to_string(&document).map_err(|e| e.to_string())
        });
        match checked {
            Ok(json) => {
                documents.insert(component.name.clone(), json);
            }
            Err(message) => problems.push(problem(format!("{file}: {message}"))),
        }
    }
    Ok(if problems.is_empty() {
        Ok(documents)
    } else {
        Err(problems)
    })
}

/// Which document of a component.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OpenApiQuery {
    /// A version (`info.version`) that went live in the environment (ADR-0082 addendum
    /// 2026-12-06); default: the live document.
    pub version: Option<String>,
}

/// The OpenAPI document of an `api` component as its environment runs it, or of one of its
/// versions (ADR-0082).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/openapi/{component}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("component" = String, Path), OpenApiQuery),
    responses((status = 200, body = serde_json::Value)))]
pub async fn openapi(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, component)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<OpenApiQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    if let Some(version) = &query.version {
        let text = state
            .hosting
            .api_version_document(id, (&environment, &component, version))
            .await?
            .ok_or_else(ApiError::not_found)?;
        let document =
            serde_json::from_str(&text).map_err(|e| ApiError::internal(&e.to_string()))?;
        return Ok(Json(document));
    }
    let live = state
        .hosting
        .live_app_deployment(id, &environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let documents = state.hosting.deployment_openapi(live.id).await?;
    let text = documents.get(&component).ok_or_else(ApiError::not_found)?;
    let document = serde_json::from_str(text).map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(Json(document))
}

/// Replicas of one component in one environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReplicasView {
    pub environment: String,
    pub component: String,
    /// What `opngw.yaml` sets (the environment's override included).
    pub manifest: u32,
    /// Set without a commit (console, app, API); wins over the manifest.
    #[serde(rename = "override")]
    pub override_replicas: Option<u32>,
    /// What runs.
    pub replicas: u32,
}

/// A replica change of one component in one environment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplicasInput {
    pub environment: String,
    pub component: String,
    /// `null` removes the override, so the manifest decides again.
    pub replicas: Option<u32>,
}

/// Replicas the manifest sets for a component in an environment.
fn manifest_replicas(manifest: &Manifest, environment: &str, component: &str) -> Option<u32> {
    let c = manifest.components.iter().find(|c| c.name == component)?;
    if c.kind == ComponentKind::Workflow || c.postgres {
        return None;
    }
    let env = manifest
        .environments
        .iter()
        .find(|e| e.name == environment)?;
    Some(
        env.overrides
            .get(component)
            .and_then(|o| o.replicas)
            .unwrap_or(c.replicas),
    )
}

async fn replica_views(state: &AppStateRef, app: &Application) -> ApiResult<Vec<ReplicasView>> {
    let manifest = parsed(app)?;
    let overrides = state.hosting.replica_overrides(app.id).await?;
    let mut views = Vec::new();
    for env in &manifest.environments {
        for component in &manifest.components {
            let Some(base) = manifest_replicas(&manifest, &env.name, &component.name) else {
                continue;
            };
            let set = overrides
                .iter()
                .find(|(e, c, _)| *e == env.name && *c == component.name)
                .map(|(_, _, r)| *r);
            views.push(ReplicasView {
                environment: env.name.clone(),
                component: component.name.clone(),
                manifest: base,
                override_replicas: set,
                replicas: set.unwrap_or(base),
            });
        }
    }
    Ok(views)
}

/// Replicas per environment and component: from the manifest and set without a commit.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/replicas",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [ReplicasView])))]
pub async fn replicas(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<ReplicasView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    Ok(Json(replica_views(&state, &app).await?))
}

/// Sets the replicas of a component in an environment without a commit (ADR-0082). The live
/// version changes right away; later deployments keep the override until it is removed.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/replicas",
    tag = "applications", request_body = ReplicasInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [ReplicasView]),
        (status = 409, description = "no_runner_capacity: more replicas than the runner's memory budget leaves room for", body = super::ErrorBody)))]
pub async fn set_replicas(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ReplicasInput>,
) -> ApiResult<Json<Vec<ReplicasView>>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let manifest = parsed(&app)?;
    let base =
        manifest_replicas(&manifest, &input.environment, &input.component).ok_or_else(|| {
            ApiError::bad_request(format!(
                "no component {:?} with replicas in environment {:?}",
                input.component, input.environment
            ))
        })?;
    if input
        .replicas
        .is_some_and(|r| r > opngw_core::manifest::MAX_REPLICAS)
    {
        return Err(ApiError::bad_request(format!(
            "replicas: 0–{}",
            opngw_core::manifest::MAX_REPLICAS
        )));
    }
    super::hosting::check_replicas(
        &state,
        id,
        &input.environment,
        &input.component,
        input.replicas.unwrap_or(base),
    )
    .await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.replicas.set",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "environment": input.environment,
        "component": input.component,
        "replicas": input.replicas,
    }));
    state
        .hosting
        .set_replica_override(
            id,
            &input.environment,
            &input.component,
            input.replicas,
            entry,
        )
        .await?;
    apply_live(
        &state,
        &app,
        &input.environment,
        &input.component,
        base,
        input.replicas,
    )
    .await?;
    Ok(Json(replica_views(&state, &app).await?))
}

/// Changes the replicas of the live version; a sleeping environment takes them when it wakes.
async fn apply_live(
    state: &AppStateRef,
    app: &Application,
    environment: &str,
    component: &str,
    base: u32,
    replicas: Option<u32>,
) -> ApiResult<()> {
    let Some(live) = state
        .hosting
        .live_app_deployment(app.id, environment)
        .await?
    else {
        return Ok(());
    };
    // The live version's own manifest decides when the override is removed.
    let deployed = opngw_core::manifest::parse(&live.manifest)
        .ok()
        .and_then(|m| manifest_replicas(&m, environment, component))
        .unwrap_or(base);
    let mut services = live.services.clone();
    let mut changed = false;
    for w in services.iter_mut().filter(|w| w.component == component) {
        let wanted = replicas.unwrap_or(deployed);
        changed |= w.replicas != wanted;
        w.replicas = wanted;
    }
    if !changed {
        return Ok(());
    }
    state
        .hosting
        .set_deployment_services(live.id, &services)
        .await?;
    let asleep = state.runners.scaled_environments().await?.iter().any(|s| {
        s.config.application == app.id
            && s.config.environment == environment
            && matches!(
                s.state,
                crate::store::ScaleState::Stopping | crate::store::ScaleState::Idle
            )
    });
    if !asleep {
        state
            .runners
            .assign(live.node_id, app.tenant_id, app.id, environment, &services)
            .await?;
        state.runner_hub.notify();
    }
    Ok(())
}

/// A pull request event from GitHub, as far as previews need it.
#[derive(Debug)]
pub(super) struct PullRequest<'a> {
    pub action: &'a str,
    pub number: u64,
    /// HTML URL of the base repository.
    pub repository: &'a str,
    pub base: &'a str,
    pub head: &'a str,
    pub sha: &'a str,
    pub title: &'a str,
    pub url: &'a str,
    /// The head lives in another repository (a fork): never deployed, its code would get the
    /// environment's secrets.
    pub fork: bool,
}

impl<'a> PullRequest<'a> {
    pub(super) fn from_event(event: &'a serde_json::Value) -> Option<Self> {
        let pr = &event["pull_request"];
        let base_repo = pr["base"]["repo"]["full_name"].as_str()?;
        Some(Self {
            action: event["action"].as_str()?,
            number: event["number"].as_u64().or_else(|| pr["number"].as_u64())?,
            repository: event["repository"]["html_url"].as_str()?,
            base: pr["base"]["ref"].as_str()?,
            head: pr["head"]["ref"].as_str()?,
            sha: pr["head"]["sha"].as_str().unwrap_or_default(),
            title: pr["title"].as_str().unwrap_or_default(),
            url: pr["html_url"].as_str().unwrap_or_default(),
            fork: pr["head"]["repo"]["full_name"].as_str() != Some(base_repo),
        })
    }
}

/// Handles a pull request event: opened, reopened and synchronized pull requests deploy their
/// preview, closed ones remove it (ADR-0100). Applications follow when their source has
/// automatic deployment for the repository and the pull request's base branch, and their
/// manifest has an environment with `pull_requests: true`.
pub(super) async fn pull_request(
    state: &AppStateRef,
    pr: &PullRequest<'_>,
    delivery: &str,
) -> ApiResult<()> {
    for (tenant, source) in state
        .hosting
        .auto_deploy_sources(pr.repository, pr.base)
        .await?
    {
        let Some(app) = state
            .applications
            .application(tenant, source.application_id)
            .await?
        else {
            continue;
        };
        let result = match pr.action {
            "opened" | "reopened" | "synchronize" if !pr.fork => {
                deploy_preview(state, &app, &source, pr, delivery).await
            }
            "closed" => {
                let entry = delivery_audit(
                    app.tenant_id,
                    "application.preview.remove",
                    app.id,
                    delivery,
                );
                remove_preview(state, &app, pr.number, entry)
                    .await
                    .map(|_| ())
            }
            _ => Ok(()),
        };
        if let Err(err) = result {
            tracing::warn!(application = %app.id, pull_request = pr.number, error = ?err, "preview not updated");
        }
    }
    Ok(())
}

/// The audit entry of a change made by a GitHub delivery.
fn delivery_audit(tenant: Uuid, action: &'static str, app: Uuid, delivery: &str) -> AuditEntry {
    AuditEntry::new(None, action, format!("application:{app}"))
        .tenant(tenant)
        .before(serde_json::json!({ "github_delivery": delivery }))
}

/// Gives a preview the asked secrets and variables of its base environment that it does not
/// have yet; generated secrets, templates and resources are its own.
async fn copy_inputs(
    state: &AppStateRef,
    app: &Application,
    manifest: &Manifest,
    (base, preview): (&str, &str),
    delivery: &str,
) -> ApiResult<()> {
    let wanted: std::collections::BTreeSet<String> = crate::hosting::referenced(manifest)
        .into_iter()
        .chain(
            manifest
                .secrets
                .iter()
                .filter(|(_, s)| s.source == SecretSource::Input)
                .map(|(n, _)| n.clone()),
        )
        .collect();
    let secrets = state.hosting.app_secrets(app.id).await?;
    let has = |env: &str, name: &str| {
        secrets
            .iter()
            .any(|s| s.environment == env && s.name == name)
    };
    let copy: Vec<&String> = wanted
        .iter()
        .filter(|n| has(base, n) && !has(preview, n))
        .collect();
    if !copy.is_empty() {
        let vault = state
            .vault
            .as_ref()
            .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
        for name in copy {
            let value = crate::hosting::open_stored(state, vault, app.id, base, name)
                .await
                .map_err(|e| ApiError::internal(&format!("{e:?}")))?;
            let entry = delivery_audit(app.tenant_id, "application.secret.set", app.id, delivery);
            crate::hosting::store_secret(state, vault, (app.id, preview, name), &value, entry)
                .await
                .map_err(|e| ApiError::internal(&format!("{e:?}")))?;
        }
    }
    let variables = state.hosting.app_variables(app.id).await?;
    for (env, name, value) in &variables {
        if env != base || variables.iter().any(|(e, n, _)| e == preview && n == name) {
            continue;
        }
        let entry = delivery_audit(app.tenant_id, "application.variable.set", app.id, delivery);
        state
            .hosting
            .set_app_variable(app.id, preview, name, value, entry)
            .await?;
    }
    Ok(())
}

async fn deploy_preview(
    state: &AppStateRef,
    app: &Application,
    source: &AppSource,
    pr: &PullRequest<'_>,
    delivery: &str,
) -> ApiResult<()> {
    let path = source.path.trim_matches('/');
    let file = if path.is_empty() {
        "opngw.yaml".to_owned()
    } else {
        format!("{path}/opngw.yaml")
    };
    let (text, manifest) =
        if let Some(text) = repository_file(state, source, pr.head, &file).await? {
            let manifest = opngw_core::manifest::parse(&text).map_err(|problems| {
                let lines: Vec<String> = problems.iter().map(ToString::to_string).collect();
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_manifest",
                    lines.join("\n"),
                )
            })?;
            (text, manifest)
        } else {
            // A Workers project's Wrangler file, translated (ADR-0122).
            let read = |name: String| {
                let file = join_path(path, &name);
                async move { repository_file(state, source, pr.head, &file).await }
            };
            super::wrangler::project_manifest(read, None, Some(&app.manifest))
                .await?
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "no_manifest",
                        format!("{file} not found on {}", pr.head),
                    )
                })?
        };
    let preview = PreviewInput {
        number: pr.number,
        base: Some(pr.base),
        branch: pr.head,
        sha: pr.sha,
        title: pr.title,
        url: pr.url,
        images: BTreeMap::new(),
        reference: Some(pr.head),
    };
    let entry = delivery_audit(app.tenant_id, "application.preview.set", app.id, delivery);
    let deployer = super::hosting::Deployer::Push { delivery };
    let Some(d) = open(state, app, (&manifest, &text), preview, (&deployer, entry)).await? else {
        return Ok(());
    };
    tracing::info!(application = %app.id, deployment = %d.id, pull_request = pr.number, "preview deployed");
    Ok(())
}

/// What a preview deploys: from a pull request, or opened by hand.
struct PreviewInput<'a> {
    number: u64,
    /// The branch the pull request goes into: its environment is the databases' base.
    base: Option<&'a str>,
    branch: &'a str,
    sha: &'a str,
    title: &'a str,
    url: &'a str,
    images: BTreeMap<String, String>,
    /// The repository reference builds read; none: the source's branch.
    reference: Option<&'a str>,
}

/// Records a preview, plans its database branches (ADR-0120) and deploys it. `None` when the
/// manifest takes no previews.
async fn open(
    state: &AppStateRef,
    app: &Application,
    (manifest, text): (&Manifest, &str),
    input: PreviewInput<'_>,
    (deployer, entry): (&super::hosting::Deployer<'_>, AuditEntry),
) -> ApiResult<Option<crate::store::AppDeployment>> {
    let Some(base) = manifest.previews() else {
        return Ok(None);
    };
    let environment = opngw_core::manifest::preview_environment(&base.name, input.number);
    // The databases come from the environment the base branch deploys (ADR-0120).
    let source = manifest
        .environment_for_branch(input.base)
        .map_or(base.name.as_str(), |e| e.name.as_str());
    let mut branch_audit = entry.clone();
    branch_audit.action = "application.database.branch";
    crate::branches::plan(
        state,
        (app.tenant_id, app.id),
        manifest,
        (source, &environment),
        branch_audit,
    )
    .await
    .map_err(|e| match e {
        crate::branches::PlanError::Quota => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "branch_quota",
            format!(
                "at most {} previews of an application have database branches; close a pull \
                 request first",
                crate::branches::MAX_BRANCHED_PREVIEWS
            ),
        ),
        crate::branches::PlanError::Removing => ApiError::new(
            StatusCode::CONFLICT,
            "preview_removing",
            "the preview is being removed; try again in a minute",
        ),
        crate::branches::PlanError::Unsupported(message) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "preview_unsupported",
            message,
        ),
        crate::branches::PlanError::Taken => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the preview's branches exist already",
        ),
        crate::branches::PlanError::Internal(message) => ApiError::internal(&message),
    })?;
    let delivery = match deployer {
        super::hosting::Deployer::Push { delivery } => *delivery,
        _ => "",
    };
    copy_inputs(state, app, manifest, (&base.name, &environment), delivery).await?;
    let now = crate::clock::now();
    let created_at = state
        .hosting
        .app_previews(app.id)
        .await?
        .into_iter()
        .find(|p| p.number == input.number)
        .map_or(now, |p| p.created_at);
    let preview = AppPreview {
        application_id: app.id,
        number: input.number,
        environment: environment.clone(),
        branch: input.branch.to_owned(),
        sha: input.sha.chars().take(64).collect(),
        title: input.title.chars().take(200).collect(),
        url: input.url.chars().take(400).collect(),
        created_at,
        updated_at: now,
    };
    let entry = entry.after(
        serde_json::json!({ "number": input.number, "branch": input.branch, "sha": input.sha }),
    );
    state.hosting.upsert_app_preview(&preview, entry).await?;
    let deploy = super::hosting::DeployInput {
        environment,
        images: input.images,
    };
    super::hosting::start_at(state, deployer, app, text, deploy, input.reference)
        .await
        .map(Some)
}

/// Removes the preview of a pull request: its containers stop, its routes, secrets and
/// variables go (ADR-0100).
async fn remove_preview(
    state: &AppStateRef,
    app: &Application,
    number: u64,
    entry: AuditEntry,
) -> ApiResult<bool> {
    let Some(preview) = state
        .hosting
        .app_previews(app.id)
        .await?
        .into_iter()
        .find(|p| p.number == number)
    else {
        return Ok(false);
    };
    let entry =
        entry.after(serde_json::json!({ "number": number, "environment": preview.environment }));
    // PostgreSQL branches are dropped first; the environment goes once that is done (ADR-0120).
    let waits =
        crate::branches::start_removal(state, (app.tenant_id, app.id), &preview.environment)
            .await
            .map_err(|e| ApiError::internal(&e))?;
    if waits {
        let mut entry = entry;
        entry.after = entry.after.map(|mut after| {
            after["waits_for_branches"] = serde_json::Value::Bool(true);
            after
        });
        state.store.record_audit(entry).await?;
        return Ok(true);
    }
    crate::branches::retire(state, (app.tenant_id, app.id), &preview.environment, entry).await?;
    Ok(true)
}

/// The pull request of a preview.
#[derive(Debug, Serialize, ToSchema)]
pub struct PullRequestView {
    pub number: u64,
    pub title: String,
    pub url: String,
    pub sha: String,
}

/// The newest deployment of an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentDeployment {
    pub id: Uuid,
    /// `building`, `pending`, `releasing`, `rolling_out`, `succeeded`, `failed` or `superseded`.
    pub status: &'static str,
    pub message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// One environment of an application.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentView {
    pub name: String,
    /// `production` (the default branch), `branch`, `previews` (takes pull requests) or
    /// `preview` (one pull request).
    pub kind: &'static str,
    /// Branch that deploys here (for a preview: the pull request's head).
    pub branch: Option<String>,
    pub pull_request: Option<PullRequestView>,
    /// Public addresses of its routes (`https://host/prefix`).
    pub urls: Vec<String>,
    /// The newest deployment.
    pub deployment: Option<EnvironmentDeployment>,
    /// The deployment that serves traffic.
    pub live: Option<Uuid>,
    /// Warnings of the live deployment, e.g. routes the gateways withhold (`routes_withheld`)
    /// or realtime tables every subscriber sees every row of (`realtime_no_row_security`).
    pub warnings: Vec<crate::hosting::DeploymentWarning>,
    /// The runner that holds the environment's Durable Objects (ADR-0091); recorded at its first
    /// deployment with a `durable_object` resource, none before.
    pub object_storage: Option<ObjectStorageView>,
    /// A preview's database branches (ADR-0120): SQLite databases and PostgreSQL instances;
    /// empty for other environments.
    pub databases: Vec<DatabaseBranchView>,
    /// A preview's buckets (`kind` `bucket`, mode `empty` or `copy`) and sign-in resources
    /// (`kind` `oidc`, mode `empty`: an own user directory, `shared`: an own client of the
    /// base's) (ADR-0120 addendum); empty for other environments.
    pub resources: Vec<DatabaseBranchView>,
    /// The deployment DNS binding (ADR-0168 §3): the provider and zone its hosts are published
    /// in; none without one.
    pub dns: Option<super::app_dns::DnsBindingView>,
}

/// A preview's branch of one resource (ADR-0120 and its addendum): "branched from production at
/// 14:02".
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseBranchView {
    pub resource: String,
    /// `sqlite`, `postgres`, `bucket` or `oidc`.
    pub kind: String,
    /// `schema`, `copy`, `empty` or `shared` (the manifest's `branch`).
    pub mode: &'static str,
    /// `pending`, `copying`, `ready`, `failed` or `removing`.
    pub status: String,
    /// The environment it was branched from.
    pub source_environment: String,
    pub created_at: String,
    /// When its data was taken from the base (PostgreSQL: the start of `pg_dump`; SQLite: when
    /// the branch was first served); none while it is made, or for an empty branch.
    pub branched_at: Option<String>,
    /// Progress, or why it failed or started empty.
    pub message: Option<String>,
    /// Size of the copied dump (PostgreSQL), bytes copied (buckets).
    pub bytes: Option<u64>,
    /// The preview's own bucket (buckets) or user directory or client (sign-in), once made.
    pub target: Option<String>,
}

impl From<crate::store::DatabaseBranch> for DatabaseBranchView {
    fn from(b: crate::store::DatabaseBranch) -> Self {
        Self {
            resource: b.resource,
            kind: b.kind,
            mode: b.mode.as_str(),
            status: b.status,
            source_environment: b.source_environment,
            created_at: crate::clock::format(b.created_at),
            branched_at: b.branched_at.map(crate::clock::format),
            message: b.message,
            bytes: b.bytes,
            target: b.target_id,
        }
    }
}

/// Where an environment's Durable Objects are stored (ADR-0091): every deployment of the
/// environment goes to this runner.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectStorageView {
    /// The runner (node id).
    pub runner: Uuid,
    /// Its name; none when the node is gone.
    pub runner_name: Option<String>,
    /// Whether it is still an approved runner; otherwise deployments fail with `409
    /// object_storage_unavailable` until the objects are restored onto another runner.
    pub available: bool,
    /// The environment's directory in the runner's `objects` volume
    /// (`<tenant>/<application>/<environment>`), one directory per namespace below it.
    pub directory: String,
}

/// The Durable Object storage of each of `environments` that has one.
async fn object_storage(
    state: &AppStateRef,
    (tenant, application): (Uuid, Uuid),
    environments: &[&str],
) -> ApiResult<BTreeMap<String, ObjectStorageView>> {
    let mut pinned = BTreeMap::new();
    for environment in environments {
        if let Some(node) = state
            .hosting
            .object_storage(application, environment)
            .await?
        {
            pinned.insert((*environment).to_owned(), node);
        }
    }
    if pinned.is_empty() {
        return Ok(BTreeMap::new());
    }
    let nodes = state.config.nodes().await?;
    Ok(pinned
        .into_iter()
        .map(|(environment, runner)| {
            let node = nodes.iter().find(|n| n.id == runner);
            let view = ObjectStorageView {
                runner,
                runner_name: node.map(|n| n.name.clone()),
                available: node
                    .is_some_and(|n| n.role == opngw_core::NodeRole::Runner && n.approved),
                directory: format!("{tenant}/{application}/{environment}"),
            };
            (environment, view)
        })
        .collect())
}

/// Public addresses of the manifest's routes in `environment`.
fn urls(manifest: &Manifest, environment: &str) -> Vec<String> {
    let preview = opngw_core::manifest::preview_of(environment).map(|(_, n)| n);
    let mut urls: Vec<String> = manifest
        .components
        .iter()
        .flat_map(|c| &c.routes)
        .filter_map(|r| {
            // The environment's own host (ADR-0137), then the preview's.
            let host = manifest.environment_host(environment, &r.host);
            let host = match preview {
                Some(n) => opngw_core::manifest::preview_host(&host, n)?,
                None if host.starts_with("*.") => return None,
                None => host,
            };
            let prefix = if r.prefix == "/" {
                ""
            } else {
                r.prefix.as_str()
            };
            Some(format!("https://{host}{prefix}"))
        })
        .collect();
    urls.sort();
    urls.dedup();
    urls
}

/// The application's environments: those of the manifest and one per open pull request, with
/// their addresses, newest deployment and the runner that holds their Durable Objects.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/environments",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [EnvironmentView])))]
pub async fn environments(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<EnvironmentView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    let manifest = parsed(&app)?;
    let default_branch = state.hosting.app_source(id).await?.map(|s| s.branch);
    let (deployments, _) = state.hosting.app_deployments(id, 0, 500).await?;
    let newest = |env: &str| deployments.iter().find(|d| d.environment == env);
    let serving = |env: &str| {
        deployments
            .iter()
            .find(|d| d.environment == env && d.status == crate::store::DeploymentStatus::Succeeded)
    };
    let live = |env: &str| serving(env).map(|d| d.id);
    let directories = super::hosting::known_directories(&state, tenant).await?;
    let schema = super::hosting::schema_warnings(&state, id).await?;
    let warnings = |env: &str| {
        serving(env).map_or_else(Vec::new, |d| {
            super::hosting::live_warnings(&state.realtime.changes, d, &directories, &schema)
        })
    };
    let deployment = |env: &str| {
        newest(env).map(|d| EnvironmentDeployment {
            id: d.id,
            status: d.status.as_str(),
            message: d.message.clone(),
            created_at: crate::clock::format(d.created_at),
            updated_at: crate::clock::format(d.updated_at),
        })
    };
    let mut views: Vec<EnvironmentView> = manifest
        .environments
        .iter()
        .map(|e| EnvironmentView {
            name: e.name.clone(),
            kind: match (&e.branch, e.pull_requests) {
                (_, true) => "previews",
                (Some(_), false) => "branch",
                (None, false) => "production",
            },
            branch: e
                .branch
                .clone()
                .or_else(|| (!e.pull_requests).then(|| default_branch.clone()).flatten()),
            pull_request: None,
            urls: if e.pull_requests {
                Vec::new()
            } else {
                urls(&manifest, &e.name)
            },
            deployment: deployment(&e.name),
            live: live(&e.name),
            warnings: warnings(&e.name),
            object_storage: None,
            databases: Vec::new(),
            resources: Vec::new(),
            dns: None,
        })
        .collect();
    let mut branches = crate::branches::by_environment(&state, id).await?;
    for p in state.hosting.app_previews(id).await? {
        let (databases, resources): (Vec<DatabaseBranchView>, Vec<DatabaseBranchView>) = branches
            .remove(&p.environment)
            .unwrap_or_default()
            .into_iter()
            .map(DatabaseBranchView::from)
            .partition(|b| matches!(b.kind.as_str(), "sqlite" | "postgres"));
        // A preview runs its pull request's manifest.
        let own =
            newest(&p.environment).and_then(|d| opngw_core::manifest::parse(&d.manifest).ok());
        views.push(EnvironmentView {
            urls: urls(own.as_ref().unwrap_or(&manifest), &p.environment),
            deployment: deployment(&p.environment),
            live: live(&p.environment),
            warnings: warnings(&p.environment),
            name: p.environment,
            kind: "preview",
            branch: Some(p.branch),
            pull_request: Some(PullRequestView {
                number: p.number,
                title: p.title,
                url: p.url,
                sha: p.sha,
            }),
            object_storage: None,
            databases,
            resources,
            dns: None,
        });
    }
    let names: Vec<&str> = views.iter().map(|v| v.name.as_str()).collect();
    let mut storage = object_storage(&state, (tenant, id), &names).await?;
    let mut bindings = super::app_dns::binding_views(&state, tenant, id).await?;
    for view in &mut views {
        view.object_storage = storage.remove(&view.name);
        view.dns = bindings.remove(&view.name);
    }
    Ok(Json(views))
}

/// A preview opened by hand (ADR-0120).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewOpenInput {
    /// The branch it shows; builds read it from the application's repository.
    pub branch: String,
    /// The branch it would go into (default: the default branch); its environment is where the
    /// preview's database branches come from.
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    /// Ready images by component (no build for them), as for a deployment.
    #[serde(default)]
    pub images: BTreeMap<String, String>,
}

/// Opens or updates the preview `number` by hand, without a pull request: what the GitHub App
/// does for an opened pull request, with the application's stored manifest (ADR-0120). Its
/// database branches are made from the base environment at the first call.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}/previews/{number}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("number" = u64, Path)),
    request_body = PreviewOpenInput,
    responses((status = 201, body = super::hosting::DeploymentView),
        (status = 422, description = "the manifest takes no previews, old database nodes cannot copy a SQLite branch, or `branch_quota`")))]
pub async fn open_preview(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, number)): Path<(Uuid, Uuid, u64)>,
    Json(input): Json<PreviewOpenInput>,
) -> ApiResult<(StatusCode, Json<super::hosting::DeploymentView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    if number == 0 || number > u64::from(u32::MAX) {
        return Err(ApiError::bad_request(
            "the preview number is 1 to 4294967295",
        ));
    }
    if input.branch.trim().is_empty() || input.branch.len() > 255 {
        return Err(ApiError::bad_request("branch: 1 to 255 characters"));
    }
    let manifest = parsed(&app)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.preview.set",
        format!("application:{id}"),
    );
    let deployer = super::hosting::Deployer::Person {
        authed: &authed,
        org,
    };
    let title = input.title.unwrap_or_default();
    let preview = PreviewInput {
        number,
        base: input.base.as_deref(),
        branch: &input.branch,
        sha: "",
        title: &title,
        url: "",
        images: input.images,
        reference: Some(&input.branch),
    };
    let d = open(
        &state,
        &app,
        (&manifest, &app.manifest),
        preview,
        (&deployer, entry),
    )
    .await?
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "no_previews",
            "no environment of the manifest takes pull requests (pull_requests: true)",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        Json(super::hosting::warned_view(&state, d).await?),
    ))
}

/// Removes the preview of a pull request by hand (it also goes when the pull request closes).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}/previews/{number}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("number" = u64, Path)),
    responses((status = 204)))]
pub async fn delete_preview(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, number)): Path<(Uuid, Uuid, u64)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.preview.remove",
        format!("application:{id}"),
    );
    if remove_preview(&state, &app, number, entry).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// A repository directory to look at.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DetectInput {
    /// HTTPS URL of a GitHub repository.
    pub repository: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    /// Directory of the application inside the repository; empty for the root.
    #[serde(default)]
    pub path: String,
    /// Read through this GitHub installation of the tenant (private repositories).
    #[serde(default)]
    pub installation_id: Option<i64>,
    /// Or with this token (private repositories without an installation); never stored.
    #[serde(default)]
    pub token: Option<String>,
}

impl std::fmt::Debug for DetectInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetectInput")
            .field("repository", &self.repository)
            .field("branch", &self.branch)
            .field("path", &self.path)
            .field("installation_id", &self.installation_id)
            .finish_non_exhaustive()
    }
}

fn default_branch() -> String {
    "main".into()
}

/// What a repository directory holds.
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectView {
    /// The directory has an `opngw.yaml`; it takes precedence over any preset.
    pub manifest: bool,
    /// Suggested framework preset (`nextjs`, `astro`, `vinext`, `angular`, `static`, `go`,
    /// `fastapi`, `hono`, `express`), if one fits.
    pub preset: Option<String>,
    /// `application` or `api`, from the preset.
    pub kind: Option<String>,
    /// Port of the generated image.
    pub port: Option<u16>,
    /// A starter `opngw.yaml` with the preset (none when the repository has a manifest); for a
    /// Workers project (preset `wrangler`) the translation of its Wrangler file (ADR-0122).
    pub starter: Option<String>,
    /// The framework of a Workers project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<super::wrangler::FrameworkView>,
    /// What the translation of a Workers project found (ADR-0122 §8).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<super::wrangler::DiagnosticView>,
}

/// An application name from a repository name: a DNS label.
fn app_name(repository: &str) -> String {
    let raw = repository
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut name: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(63)
        .collect();
    if !name.starts_with(|c: char| c.is_ascii_lowercase()) {
        name.insert_str(0, "app-");
        name.truncate(63);
    }
    name.trim_end_matches('-').to_owned()
}

/// Suggests a framework preset for a GitHub repository directory (ADR-0101): a checked-in
/// `opngw.yaml` wins; else `package.json`, `go.mod`, `requirements.txt`, `pyproject.toml` and
/// `index.html` decide, and a starter manifest with the preset is returned.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/detect",
    tag = "applications", request_body = DetectInput, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = DetectView)))]
pub async fn detect(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<DetectInput>,
) -> ApiResult<Json<DetectView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if let Some(id) = input.installation_id
        && !state
            .github
            .tenant_github_installations(tenant, None)
            .await?
            .iter()
            .any(|i| i.installation_id == id)
    {
        return Err(ApiError::forbidden());
    }
    let repository = crate::github::Repository::parse(&input.repository).ok_or_else(|| {
        ApiError::bad_request("repository: a https://github.com/<owner>/<repo> URL")
    })?;
    let token = match input.installation_id {
        Some(id) => Some(
            super::github::installation_token(&state, id)
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e))?,
        ),
        None => input.token.clone().filter(|t| !t.is_empty()),
    };
    let api = state
        .hosting_config
        .as_ref()
        .map_or("https://api.github.com", |h| h.github_api.as_str());
    let github = crate::github::GitHub::new(api);
    let path = input.path.trim_matches('/');
    let read = |file: &str| {
        let file = join_path(path, file);
        let (github, repository, branch, token) =
            (&github, &repository, &input.branch, token.as_deref());
        async move {
            github
                .file(repository, branch, &file, token)
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "repository_unreachable", e))
        }
    };
    if read("opngw.yaml").await?.is_some() {
        return Ok(Json(DetectView {
            manifest: true,
            preset: None,
            kind: None,
            port: None,
            starter: None,
            framework: None,
            diagnostics: Vec::new(),
        }));
    }
    // A Workers project: the isolate is the target, the Wrangler file the source (ADR-0122).
    let project = super::wrangler::read_project(|file| read(&file)).await?;
    if opngw_wrangler::config_file(|f| project.contains_key(f)).is_some()
        || project.contains_key("cloudflare.config.ts")
    {
        let t = opngw_wrangler::translate(&opngw_wrangler::Input {
            files: project,
            host: None,
        });
        return Ok(Json(DetectView {
            manifest: false,
            preset: Some(opngw_core::manifest::Preset::Wrangler.as_str().to_owned()),
            kind: Some(ComponentKind::Isolate.as_str().to_owned()),
            port: None,
            starter: t.manifest,
            framework: t.framework.as_ref().map(super::wrangler::framework_view),
            diagnostics: t
                .diagnostics
                .into_iter()
                .map(super::wrangler::diagnostic_view)
                .collect(),
        }));
    }
    let mut files = BTreeMap::new();
    for file in opngw_core::manifest::DETECT_FILES {
        if let Some(text) = read(file).await? {
            files.insert(file.to_owned(), text);
        }
    }
    let preset = opngw_core::manifest::detect_preset(&files);
    let starter = preset
        .map(|p| opngw_core::manifest::starter(&app_name(&input.repository), p.kind(), Some(p)))
        .transpose()
        .map_err(ApiError::bad_request)?;
    Ok(Json(DetectView {
        manifest: false,
        preset: preset.map(|p| p.as_str().to_owned()),
        kind: preset.map(|p| p.kind().as_str().to_owned()),
        port: preset.and_then(opngw_core::manifest::Preset::port),
        starter,
        framework: None,
        diagnostics: Vec::new(),
    }))
}

/// How often the streams look again.
const STREAM_POLL: std::time::Duration = std::time::Duration::from_secs(2);
/// Longest stream; clients reconnect after it.
const STREAM_LIFETIME: std::time::Duration = std::time::Duration::from_mins(30);

type EventStream = Sse<
    axum::response::sse::KeepAliveStream<
        tokio_stream::wrappers::ReceiverStream<Result<Event, std::convert::Infallible>>,
    >,
>;

/// Which output to follow.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct StreamQuery {
    /// Default: the first environment of the manifest.
    pub environment: Option<String>,
    pub component: String,
}

/// A line of a component's output, as streamed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, ToSchema)]
pub struct StreamLine {
    pub component: String,
    pub replica: u32,
    /// `stdout` or `stderr`.
    pub stream: String,
    pub time: String,
    pub text: String,
}

fn stream_channel() -> (
    tokio::sync::mpsc::Sender<Result<Event, std::convert::Infallible>>,
    EventStream,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let sse = Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)));
    (tx, sse)
}

/// Follows a component's output live as server-sent events (`event: line`, JSON
/// [`StreamLine`]): the last 100 lines first, then new ones every two seconds, for at most 30
/// minutes. An `event: error` with a message ends the stream when the runner can't be reached.
/// Needs `config:deploy` like the logs.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/logs/stream",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), StreamQuery),
    responses((status = 200, content_type = "text/event-stream", body = StreamLine)))]
pub async fn logs_stream(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<StreamQuery>,
) -> ApiResult<EventStream> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = application(&state, tenant, id).await?;
    let environment = match query.environment {
        Some(env) => env,
        None => parsed(&app)?
            .environments
            .first()
            .map_or_else(String::new, |e| e.name.clone()),
    };
    let deployment = state
        .hosting
        .live_app_deployment(id, &environment)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_deployed",
                format!("{environment} has no live deployment"),
            )
        })?;
    let workload = deployment
        .services
        .iter()
        .find(|w| w.component == query.component)
        .ok_or_else(|| ApiError::bad_request(format!("no component {:?}", query.component)))?
        .id
        .clone();
    let (tx, sse) = stream_channel();
    let component = query.component;
    tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        // Lines of the last answer: a line is sent once, when it first shows up.
        let mut previous = std::collections::HashSet::new();
        let mut tail = 100;
        while started.elapsed() < STREAM_LIFETIME && !tx.is_closed() {
            match state
                .runner_hub
                .logs(deployment.node_id, &workload, tail)
                .await
            {
                Ok(mut lines) => {
                    lines.sort_by(|a, b| a.time.cmp(&b.time));
                    let mut current = std::collections::HashSet::new();
                    for l in lines {
                        let line = StreamLine {
                            component: component.clone(),
                            replica: l.replica,
                            stream: l.stream,
                            time: l.time,
                            text: l.text,
                        };
                        if !current.insert(line.clone()) || previous.contains(&line) {
                            continue;
                        }
                        let Ok(event) = Event::default().event("line").json_data(&line) else {
                            continue;
                        };
                        if tx.send(Ok(event)).await.is_err() {
                            return;
                        }
                    }
                    previous = current;
                }
                Err(message) => {
                    let _ = tx
                        .send(Ok(Event::default().event("error").data(message)))
                        .await;
                    return;
                }
            }
            tail = 200;
            tokio::time::sleep(STREAM_POLL).await;
        }
    });
    Ok(sse)
}

/// Output of a running build, as streamed with the deployment (ADR-0102).
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildOutputEvent {
    pub build: Uuid,
    pub component: String,
    /// The text replaces what the client has for this build (the first event of a build, or
    /// output in between was no longer kept); otherwise it is appended.
    pub reset: bool,
    pub text: String,
    /// Output is missing: earlier output was dropped (only the last 64 KiB are kept) or a
    /// runner skipped some.
    pub truncated: bool,
    /// No more live output follows (1 MiB per build); the end of the log comes with the build's
    /// result.
    pub capped: bool,
}

/// Follows a deployment as server-sent events: `event: deployment` with the deployment, its
/// containers and its builds (status and the end of each build's output) whenever something
/// changes, and `event: build_output` ([`BuildOutputEvent`]) with the output of running builds
/// as it arrives (from runners that send it), until the deployment is finished (succeeded,
/// failed or superseded) or 30 minutes passed.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/deployments/{deployment}/events",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("deployment" = Uuid, Path)),
    responses((status = 200, content_type = "text/event-stream", body = BuildOutputEvent)))]
pub async fn deployment_events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, deployment)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<EventStream> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    state
        .hosting
        .app_deployment(id, deployment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (tx, sse) = stream_channel();
    tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        let mut output = state.runner_hub.build_output.subscribe();
        // Offset of each build's output the client has.
        let mut sent = std::collections::HashMap::new();
        let mut last = String::new();
        let mut next_view = started;
        while started.elapsed() < STREAM_LIFETIME && !tx.is_closed() {
            for (build, delta) in state.runner_hub.build_output.since(deployment, &sent) {
                sent.insert(build, delta.end);
                let event = BuildOutputEvent {
                    build,
                    component: delta.component,
                    reset: delta.reset,
                    text: delta.text,
                    truncated: delta.truncated,
                    capped: delta.capped,
                };
                let Ok(event) = Event::default().event("build_output").json_data(&event) else {
                    continue;
                };
                if tx.send(Ok(event)).await.is_err() {
                    return;
                }
            }
            if tokio::time::Instant::now() >= next_view {
                let Ok(Some(view)) = super::hosting::deployment_view(&state, id, deployment).await
                else {
                    return;
                };
                let finished = matches!(view.status, "succeeded" | "failed" | "superseded");
                let text = serde_json::to_string(&view).unwrap_or_default();
                if text != last {
                    let event = Event::default().event("deployment").data(text.clone());
                    if tx.send(Ok(event)).await.is_err() {
                        return;
                    }
                    last = text;
                }
                if finished {
                    return;
                }
                next_view = tokio::time::Instant::now() + STREAM_POLL;
            }
            tokio::select! {
                result = output.changed() => if result.is_err() { return },
                () = tokio::time::sleep_until(next_view) => {}
            }
        }
    });
    Ok(sse)
}

/// Health of one component in an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComponentMetrics {
    pub component: String,
    /// Instances the live version asks for.
    pub replicas: u32,
    /// Containers of the live version that run.
    pub running: u32,
    /// Containers that pass their readiness check (or run, without one).
    pub ready: u32,
    /// Containers that exited, failed or are unhealthy.
    pub failing: u32,
    /// The newest problem a runner reported.
    pub message: Option<String>,
}

/// Scale to zero of the environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScaleMetrics {
    pub state: crate::store::ScaleState,
    pub cold_starts: u64,
    pub last_cold_start_ms: Option<u64>,
    pub last_activity_at: Option<String>,
}

/// What the runner and the gateways report about an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsView {
    pub environment: String,
    /// The live deployment.
    pub deployment: Option<Uuid>,
    pub components: Vec<ComponentMetrics>,
    pub scale: Option<ScaleMetrics>,
    /// Requests the gateways counted for the routed components (ADR-0158).
    pub requests: super::app_requests::RequestMetrics,
}

/// Which environment, and the range of the request metrics.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct MetricsQuery {
    /// Default: the first environment of the manifest.
    pub environment: Option<String>,
    /// RFC 3339 or Unix seconds; default: one hour before `to`.
    pub from: Option<String>,
    /// RFC 3339 or Unix seconds; default: now.
    pub to: Option<String>,
    /// Seconds per point (`300`, or `30s`, `5m`, `1h`, `1d`), rounded up to the stored resolution
    /// (a minute within the last 2 days, else an hour); default: about 60 points. At most 1440
    /// points per answer.
    pub step: Option<String>,
    /// Only this routed component's requests.
    pub component: Option<String>,
}

/// Health of an environment's live version: containers per component as the runner reports them,
/// scale to zero with its cold starts, and the requests the gateways counted in a range (ADR-0158).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/metrics",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), MetricsQuery),
    responses((status = 200, body = MetricsView),
        (status = 400, description = "unreadable range or step, or too many points"),
        (status = 404, description = "unknown application or component")))]
pub async fn metrics(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<MetricsQuery>,
) -> ApiResult<Json<MetricsView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    let manifest = parsed(&app)?;
    let environment = match query.environment {
        Some(env) => env,
        None => manifest
            .environments
            .first()
            .map_or_else(String::new, |e| e.name.clone()),
    };
    let range = super::app_requests::RangeQuery {
        from: query.from.as_deref(),
        to: query.to.as_deref(),
        step: query.step.as_deref(),
        component: query.component.as_deref(),
    };
    let requests = super::app_requests::request_metrics(
        &state,
        (tenant, id),
        &manifest,
        &environment,
        &range,
        crate::clock::now().unix_timestamp(),
    )
    .await?;
    let live = state.hosting.live_app_deployment(id, &environment).await?;
    let mut components = Vec::new();
    if let Some(live) = &live {
        let containers = state.runners.application_containers(id).await?;
        for w in &live.services {
            let fingerprint = w.fingerprint();
            let mine: Vec<_> = containers
                .iter()
                .filter(|c| c.node_id == live.node_id && c.workload_id == w.id)
                .collect();
            let current = mine.iter().filter(|c| c.fingerprint == fingerprint);
            let count = |f: &dyn Fn(&str) -> bool| {
                u32::try_from(current.clone().filter(|c| f(&c.state)).count()).unwrap_or(u32::MAX)
            };
            components.push(ComponentMetrics {
                component: w.component.clone(),
                replicas: w.replicas,
                running: count(&|s| matches!(s, "running" | "healthy" | "unhealthy")),
                ready: count(&|s| s == "healthy" || (s == "running" && w.health.is_none())),
                failing: count(&|s| matches!(s, "exited" | "failed" | "unhealthy")),
                message: mine
                    .iter()
                    .filter(|c| c.message.is_some())
                    .max_by_key(|c| c.updated_at)
                    .and_then(|c| c.message.clone()),
            });
        }
    }
    let scale = state
        .runners
        .scaled_environments()
        .await?
        .into_iter()
        .find(|s| s.config.application == id && s.config.environment == environment)
        .map(|s| ScaleMetrics {
            state: s.state,
            cold_starts: s.cold_starts,
            last_cold_start_ms: s.last_cold_start_ms,
            last_activity_at: s.last_activity_at.map(crate::clock::format),
        });
    Ok(Json(MetricsView {
        environment,
        deployment: live.map(|d| d.id),
        components,
        scale,
        requests,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_names_come_from_the_repository() {
        assert_eq!(app_name("https://github.com/acme/My_Shop.git"), "my-shop");
        assert_eq!(app_name("https://github.com/acme/42"), "app-42");
    }

    #[test]
    fn pull_request_events_name_head_base_and_forks() {
        let event = serde_json::json!({
            "action": "synchronize",
            "number": 42,
            "repository": { "html_url": "https://github.com/acme/shop" },
            "pull_request": {
                "title": "New checkout",
                "html_url": "https://github.com/acme/shop/pull/42",
                "base": { "ref": "main", "repo": { "full_name": "acme/shop" } },
                "head": { "ref": "checkout", "sha": "abc123", "repo": { "full_name": "acme/shop" } },
            },
        });
        let pr = PullRequest::from_event(&event).unwrap();
        assert_eq!(
            (pr.number, pr.base, pr.head, pr.sha),
            (42, "main", "checkout", "abc123")
        );
        assert!(!pr.fork);
        let mut fork = event.clone();
        fork["pull_request"]["head"]["repo"]["full_name"] = "mallory/shop".into();
        assert!(PullRequest::from_event(&fork).unwrap().fork);
        assert!(PullRequest::from_event(&serde_json::json!({ "action": "opened" })).is_none());
    }

    #[test]
    fn preview_urls_use_their_own_hosts() {
        let manifest = opngw_core::manifest::parse(
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    image: nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    port: 80\n    routes:\n      - { host: shop.example.com, access: { public: true } }\n      - { host: shop.example.com, prefix: /api, access: { public: true } }\n      - { host: '*.shop.example.com', access: { public: true } }\n",
        )
        .unwrap();
        assert_eq!(
            urls(&manifest, "production"),
            ["https://shop.example.com", "https://shop.example.com/api"]
        );
        assert_eq!(
            urls(&manifest, "preview-pr-3"),
            [
                "https://pr-3-shop.example.com",
                "https://pr-3-shop.example.com/api"
            ]
        );
    }
}
