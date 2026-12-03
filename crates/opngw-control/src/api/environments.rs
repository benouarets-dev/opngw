//! Environments of hosted applications (M18): replicas changed without a commit and the
//! OpenAPI documents of `api` components (ADR-0082).

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use opngw_core::manifest::{ComponentKind, Manifest};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::store::{AppSource, Application};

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
}

async fn application(state: &AppStateRef, tenant: Uuid, id: Uuid) -> ApiResult<Application> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
}

fn parsed(app: &Application) -> ApiResult<Manifest> {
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

/// The OpenAPI document of an `api` component as its environment runs it (ADR-0082).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/openapi/{component}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("component" = String, Path)),
    responses((status = 200, body = serde_json::Value)))]
pub async fn openapi(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, component)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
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
    responses((status = 200, body = [ReplicasView])))]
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
