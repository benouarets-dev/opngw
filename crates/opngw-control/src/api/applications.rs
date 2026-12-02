//! Hosted applications of a tenant (PLAN §6.9, M18, ADR-0052). An application is created from a
//! starter (API, application or workflow) or by importing an `opngw.yaml`; every write validates
//! the manifest and reports all problems with their positions.

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opngw_core::manifest::{self, ComponentKind, Diagnostic, Manifest, Preset};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::store::Application;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/applications", get(list).post(create))
        .route("/tenants/{tenant}/applications/validate", post(validate))
        .route(
            "/tenants/{tenant}/applications/{id}",
            get(read).put(update).delete(remove),
        )
        // A manifest may have up to 256 KiB; the JSON around it adds escapes.
        .layer(DefaultBodyLimit::max(2 * manifest::MAX_BYTES))
}

/// A new application: a starter or an imported manifest.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplicationInput {
    /// `opngw.yaml` to import; authoritative when present.
    #[serde(default)]
    pub manifest: Option<String>,
    /// A starter with one component, when there is no manifest yet.
    #[serde(default)]
    pub starter: Option<StarterInput>,
}

/// What the creation wizard asks for.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StarterInput {
    /// Application name (a DNS label).
    pub name: String,
    /// `api`, `application` or `workflow`.
    pub kind: String,
    /// Framework preset, e.g. `nextjs`, `fastapi` or `python`; a Dockerfile without one.
    #[serde(default)]
    pub preset: Option<String>,
}

/// A manifest to store or check.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ManifestInput {
    /// `opngw.yaml` text.
    pub manifest: String,
}

/// A problem in a manifest.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiagnosticView {
    /// Line (1-based; 0 when unknown).
    pub line: u64,
    /// Column (1-based; 0 when unknown).
    pub column: u64,
    /// Place in the document, e.g. `components.web.port`.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

/// Result of a check.
#[derive(Debug, Serialize, ToSchema)]
pub struct Validation {
    /// No problems.
    pub valid: bool,
    /// Every problem, by position.
    pub diagnostics: Vec<DiagnosticView>,
}

/// A component as listed.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComponentView {
    /// Name; also the internal name.
    pub name: String,
    /// `api`, `application`, `workflow` or `worker`.
    pub kind: &'static str,
    /// Framework preset.
    pub preset: Option<&'static str>,
    /// Listening port.
    pub port: Option<u16>,
    /// Public routes as `host/prefix`.
    pub routes: Vec<String>,
    /// A PostgreSQL instance from `resources` (backed up, restorable).
    pub postgres: bool,
}

/// An application.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationView {
    pub id: Uuid,
    /// Name from the manifest.
    pub name: String,
    /// Components by name.
    pub components: Vec<ComponentView>,
    /// Environment names.
    pub environments: Vec<String>,
    /// `opngw.yaml` as stored (only on single reads and writes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    /// The newest deployment, if any.
    pub latest_deployment: Option<LatestDeployment>,
    pub created_at: String,
    pub updated_at: String,
}

/// The newest deployment of an application (for status at a glance).
#[derive(Debug, Serialize, ToSchema)]
pub struct LatestDeployment {
    pub id: Uuid,
    pub environment: String,
    /// `building`, `pending`, `releasing`, `rolling_out`, `succeeded`, `failed` or `superseded`.
    pub status: &'static str,
    pub created_at: String,
}

/// A page of applications.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationPage {
    /// Applications, by name.
    pub applications: Vec<ApplicationView>,
    /// How many match in all.
    pub total: i64,
}

fn diagnostics(problems: Vec<Diagnostic>) -> Vec<DiagnosticView> {
    problems
        .into_iter()
        .map(|d| DiagnosticView {
            line: d.line,
            column: d.column,
            path: d.path,
            message: d.message,
        })
        .collect()
}

/// Parses a manifest or answers 422 with every problem, one per line.
fn checked(text: &str) -> ApiResult<Manifest> {
    manifest::parse(text).map_err(|problems| {
        let lines: Vec<String> = problems.iter().map(ToString::to_string).collect();
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_manifest",
            lines.join("\n"),
        )
    })
}

fn view(app: Application, with_manifest: bool) -> ApplicationView {
    // Stored manifests were valid when written; a newer opngw that rejects one still lists it.
    let parsed = manifest::parse(&app.manifest).ok();
    let (components, environments) = parsed.map_or_else(
        || (Vec::new(), Vec::new()),
        |m| {
            let components = m
                .components
                .into_iter()
                .map(|c| ComponentView {
                    name: c.name,
                    kind: c.kind.as_str(),
                    preset: c.preset.map(Preset::as_str),
                    port: c.port,
                    routes: c
                        .routes
                        .into_iter()
                        .map(|r| format!("{}{}", r.host, r.prefix))
                        .collect(),
                    postgres: c.postgres,
                })
                .collect();
            let environments = m.environments.into_iter().map(|e| e.name).collect();
            (components, environments)
        },
    );
    ApplicationView {
        id: app.id,
        name: app.name,
        components,
        environments,
        manifest: with_manifest.then_some(app.manifest),
        latest_deployment: None,
        created_at: crate::clock::format(app.created_at),
        updated_at: crate::clock::format(app.updated_at),
    }
}

async fn latest(state: &AppStateRef, application: Uuid) -> ApiResult<Option<LatestDeployment>> {
    let (deployments, _) = state.hosting.app_deployments(application, 0, 1).await?;
    Ok(deployments.into_iter().next().map(|d| LatestDeployment {
        id: d.id,
        environment: d.environment,
        status: d.status.as_str(),
        created_at: crate::clock::format(d.created_at),
    }))
}

fn starter(input: &StarterInput) -> ApiResult<String> {
    let kind: ComponentKind = serde_json::from_value(serde_json::Value::String(input.kind.clone()))
        .map_err(|_| ApiError::bad_request("kind must be api, application or workflow"))?;
    let preset = input
        .preset
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|p| {
            serde_json::from_value::<Preset>(serde_json::Value::String(p.clone()))
                .map_err(|_| ApiError::bad_request(format!("unknown preset {p:?}")))
        })
        .transpose()?;
    manifest::starter(input.name.trim(), kind, preset).map_err(ApiError::bad_request)
}

/// Applications of the tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications", tag = "applications",
    params(("tenant" = Uuid, Path), PageQuery), responses((status = 200, body = ApplicationPage)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<ApplicationPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let (apps, total) = state
        .applications
        .applications(tenant, &query.q, offset, limit)
        .await?;
    let mut views = Vec::with_capacity(apps.len());
    for app in apps {
        let id = app.id;
        let mut view = view(app, false);
        view.latest_deployment = latest(&state, id).await?;
        views.push(view);
    }
    Ok(Json(ApplicationPage {
        applications: views,
        total,
    }))
}

/// Checks a manifest without storing it.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/validate", tag = "applications",
    params(("tenant" = Uuid, Path)), request_body = ManifestInput,
    responses((status = 200, body = Validation)))]
pub async fn validate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ManifestInput>,
) -> ApiResult<Json<Validation>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(match manifest::parse(&input.manifest) {
        Ok(_) => Validation {
            valid: true,
            diagnostics: Vec::new(),
        },
        Err(problems) => Validation {
            valid: false,
            diagnostics: diagnostics(problems),
        },
    }))
}

/// Creates an application from a starter or an imported manifest.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications", tag = "applications",
    params(("tenant" = Uuid, Path)), request_body = ApplicationInput,
    responses((status = 201, body = ApplicationView)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ApplicationInput>,
) -> ApiResult<(StatusCode, Json<ApplicationView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let text = match (input.manifest, input.starter) {
        (Some(text), None) => text,
        (None, Some(starter_input)) => starter(&starter_input)?,
        _ => return Err(ApiError::bad_request("send either manifest or starter")),
    };
    let parsed = checked(&text)?;
    let now = crate::clock::now();
    let app = Application {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        name: parsed.name,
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
    .after(serde_json::json!({ "name": app.name }));
    state.applications.create_application(&app, entry).await?;
    Ok((StatusCode::CREATED, Json(view(app, true))))
}

/// An application with its manifest.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = ApplicationView)))]
pub async fn read(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ApplicationView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let latest = latest(&state, app.id).await?;
    let mut view = view(app, true);
    view.latest_deployment = latest;
    Ok(Json(view))
}

/// Replaces the manifest; the name follows it.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/applications/{id}", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), request_body = ManifestInput,
    responses((status = 200, body = ApplicationView)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ManifestInput>,
) -> ApiResult<Json<ApplicationView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let parsed = checked(&input.manifest)?;
    let mut app = state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let before = app.name.clone();
    app.name = parsed.name;
    app.manifest = input.manifest;
    app.updated_at = crate::clock::now();
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.update",
        format!("application:{id}"),
    )
    .before(serde_json::json!({ "name": before }))
    .after(serde_json::json!({ "name": app.name }));
    state.applications.update_application(&app, entry).await?;
    Ok(Json(view(app, true)))
}

/// Deletes an application.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.delete",
        format!("application:{id}"),
    );
    state
        .applications
        .delete_application(tenant, id, entry)
        .await?;
    // Runners remove the containers of the deleted application.
    state.runner_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}
