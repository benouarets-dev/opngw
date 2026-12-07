//! Hosted applications of a tenant (PLAN §6.9, M18, ADR-0052). An application is created from a
//! starter (API, application or workflow) or by importing an `opngw.yaml`; every write validates
//! the manifest and reports all problems with their positions.

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opngw_core::manifest::{
    self, Component, ComponentKind, Diagnostic, Manifest, Preset, ResourceKind, ResourceProvider,
    ResourceSpec,
};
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
    /// The database resource `db`: `sqlite` (the default), `postgres` or `none`.
    #[serde(default)]
    pub database: Option<String>,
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
    /// A PostgreSQL instance from `resources` (backed up, restorable); the resource of the same
    /// name, not a component of its own.
    pub postgres: bool,
    /// Resources the component uses through their variables or secrets (`${db-host}`,
    /// `db-password`), by name.
    pub bindings: Vec<String>,
    /// Resources the component can reach when it runs, by name: its `bindings` and the resources
    /// whose `reach` takes it in (`environment`: every component; `isolates`: `kind: isolate`
    /// components). Empty for a PostgreSQL instance.
    pub reaches: Vec<String>,
}

/// A resource the application declares (`resources:` in `opngw.yaml`) and who uses it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResourceView {
    /// Name; the prefix of the variables and secrets it provides.
    pub name: String,
    /// `bucket`, `sqlite`, `postgres`, `mysql`, `oidc`, `service`, `kv`, `queue`, `workflow` or
    /// `durable_object`.
    pub kind: &'static str,
    /// `opngw` (created and run by opngw) or `external` (connection details asked for).
    pub provider: &'static str,
    /// Major version (PostgreSQL).
    pub version: Option<String>,
    /// Components whose variables or secrets refer to it (`${db-host}`, `db-password`), by name.
    pub used_by: Vec<String>,
    /// Which components can reach it when they run: `environment` (a binding of every component
    /// of the environment, `env.<name>` in the SDKs and `OPNGW_BINDINGS`, ADR-0083; a Durable
    /// Object namespace of every component but workflows, ADR-0121) or `variables` (only the
    /// components in `used_by`). `isolates` (every `kind: isolate` component) is no longer
    /// answered since ADR-0121.
    pub reach: &'static str,
    /// The components that can reach it when they run, by name: `used_by` and the components
    /// its `reach` takes in.
    pub reachable_by: Vec<String>,
    /// The class of a `kind: durable_object` resource (ADR-0091).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    /// The component that defines `class_name` (`kind: durable_object`): an isolate or a
    /// container component (ADR-0121).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// Where the namespace's objects live (`kind: durable_object`, ADR-0121): `isolate`
    /// (workerd) or `container` (the component's class host).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<&'static str>,
    /// The class's language (`kind: durable_object`): `javascript` for isolates; for a class host
    /// what its SDK reported (`typescript`, `go`, `python`, `rust`), `null` until then.
    // Absent for other kinds, `null` while unknown: three cases the JSON keeps apart.
    #[allow(clippy::option_option)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<Option<String>>,
    /// The workflow component a `kind: workflow` resource starts (ADR-0091).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
}

/// An application.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationView {
    pub id: Uuid,
    /// Name from the manifest.
    pub name: String,
    /// Components by name.
    pub components: Vec<ComponentView>,
    /// Resources (bindings) by name.
    pub resources: Vec<ResourceView>,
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

const fn kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Bucket => "bucket",
        ResourceKind::Sqlite => "sqlite",
        ResourceKind::Postgres => "postgres",
        ResourceKind::Mysql => "mysql",
        ResourceKind::Oidc => "oidc",
        ResourceKind::Service => "service",
        ResourceKind::Kv => "kv",
        ResourceKind::Queue => "queue",
        ResourceKind::Workflow => "workflow",
        ResourceKind::DurableObject => "durable_object",
        ResourceKind::Email => "email",
        ResourceKind::Vectorize => "vectorize",
        ResourceKind::Browser => "browser",
        ResourceKind::Realtime => "realtime",
        ResourceKind::AnalyticsEngine => "analytics_engine",
        ResourceKind::Images => "images",
        ResourceKind::Stream => "stream",
        ResourceKind::Media => "media",
        ResourceKind::ManagementAccess => "management_access",
    }
}

/// Whether a component uses a resource: a variable refers to one of its values (`${db-host}`) or a
/// secret of it fills a variable (`db-password`).
fn binds(component: &Component, resource: &str) -> bool {
    let prefix = format!("{resource}-");
    let reference = format!("${{{prefix}");
    component.env.values().any(|v| v.contains(&reference))
        || component.secrets.values().any(|s| s.starts_with(&prefix))
}

/// Which components reach a resource when they run (see [`ResourceView::reach`]), as the
/// deployment hands out `OPNGW_BINDINGS` (`hosting::workloads`).
fn reach(spec: &ResourceSpec) -> &'static str {
    if spec.kind == ResourceKind::DurableObject || spec.is_binding() || spec.runs_postgres() {
        "environment"
    } else {
        "variables"
    }
}

/// Whether a component reaches a resource when it runs: through a variable or secret, or because
/// the resource is a binding of every component (Durable Objects: of every component but
/// workflows, ADR-0121).
fn reaches(component: &Component, name: &str, spec: &ResourceSpec) -> bool {
    !component.postgres
        && match reach(spec) {
            "environment" => {
                spec.kind != ResourceKind::DurableObject
                    || component.kind != ComponentKind::Workflow
                    || binds(component, name)
            }
            _ => binds(component, name),
        }
}

/// The languages of the class hosts' classes, as their SDKs reported them (ADR-0121 §16).
async fn class_languages(state: &AppStateRef, view: &mut ApplicationView) -> ApiResult<()> {
    if !view
        .resources
        .iter()
        .any(|r| r.runtime == Some("container"))
    {
        return Ok(());
    }
    let languages = state.runners.object_host_languages(view.id).await?;
    for resource in &mut view.resources {
        if resource.runtime == Some("container") {
            resource.language = Some(
                resource
                    .component
                    .as_ref()
                    .and_then(|c| languages.get(c).cloned()),
            );
        }
    }
    Ok(())
}

fn view(app: Application, with_manifest: bool) -> ApplicationView {
    // Stored manifests were valid when written; a newer opngw that rejects one still lists it.
    let parsed = manifest::parse(&app.manifest).ok();
    let (components, resources, environments) = parsed.map_or_else(
        || (Vec::new(), Vec::new(), Vec::new()),
        |m| {
            let resources: Vec<ResourceView> = m
                .resources
                .iter()
                .map(|(name, spec)| ResourceView {
                    name: name.clone(),
                    kind: kind_name(spec.kind),
                    provider: match spec.provider {
                        ResourceProvider::Opngw => "opngw",
                        ResourceProvider::External => "external",
                    },
                    version: spec.version.clone(),
                    used_by: m
                        .components
                        .iter()
                        .filter(|c| !c.postgres && binds(c, name))
                        .map(|c| c.name.clone())
                        .collect(),
                    reach: reach(spec),
                    reachable_by: m
                        .components
                        .iter()
                        .filter(|c| reaches(c, name, spec))
                        .map(|c| c.name.clone())
                        .collect(),
                    class_name: spec.durable_object.as_ref().map(|o| o.class_name.clone()),
                    component: spec.durable_object.as_ref().map(|o| o.component.clone()),
                    runtime: m.object_runtime(spec).map(manifest::ObjectRuntime::as_str),
                    language: match m.object_runtime(spec) {
                        Some(manifest::ObjectRuntime::Isolate) => {
                            Some(Some("javascript".to_owned()))
                        }
                        Some(manifest::ObjectRuntime::Container) => Some(None),
                        None => None,
                    },
                    workflow: spec.workflow.clone(),
                })
                .collect();
            let components = m
                .components
                .iter()
                .map(|c| ComponentView {
                    name: c.name.clone(),
                    kind: c.kind.as_str(),
                    preset: c.preset.map(Preset::as_str),
                    port: c.port,
                    routes: c
                        .routes
                        .iter()
                        .map(|r| format!("{}{}", r.host, r.prefix))
                        .collect(),
                    postgres: c.postgres,
                    bindings: if c.postgres {
                        Vec::new()
                    } else {
                        m.resources
                            .keys()
                            .filter(|name| binds(c, name))
                            .cloned()
                            .collect()
                    },
                    reaches: m
                        .resources
                        .iter()
                        .filter(|(name, spec)| reaches(c, name, spec))
                        .map(|(name, _)| name.clone())
                        .collect(),
                })
                .collect();
            let environments = m.environments.into_iter().map(|e| e.name).collect();
            (components, resources, environments)
        },
    );
    ApplicationView {
        id: app.id,
        name: app.name,
        components,
        resources,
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
    let database = match input.database.as_deref().filter(|d| !d.is_empty()) {
        None => manifest::StarterDatabase::default(),
        Some(d) => serde_json::from_value(serde_json::Value::String(d.to_owned()))
            .map_err(|_| ApiError::bad_request("database must be sqlite, postgres or none"))?,
    };
    manifest::starter_with(input.name.trim(), kind, preset, database).map_err(ApiError::bad_request)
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
        class_languages(&state, &mut view).await?;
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
    super::reserved::check_manifest(&state, tenant, &parsed).await?;
    super::app_dns::check_manifest(&state, tenant, &parsed).await?;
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
    class_languages(&state, &mut view).await?;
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
    super::reserved::check_manifest(&state, tenant, &parsed).await?;
    super::app_dns::check_manifest(&state, tenant, &parsed).await?;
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
    // Its DNS records go with it (ADR-0168 §3): only those opngw owns and that hold its value.
    super::app_dns::spawn_withdraw_application(
        std::sync::Arc::clone(&state),
        (org, tenant, Some(authed.actor.user.id)),
        id,
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_list_the_components_bound_to_them() {
        let manifest = r#"
version: 1
name: shop
resources:
  db: { kind: postgres, version: "18" }
  files: { kind: bucket }
  cache: { kind: sqlite }
  config: { kind: kv }
  legacy: { kind: mysql, provider: external }
components:
  api:
    kind: api
    image: ghcr.io/acme/api@sha256:0000000000000000000000000000000000000000000000000000000000000000
    port: 8080
    depends_on: [db]
    env:
      S3_BUCKET: "${files-bucket}"
    secrets:
      DATABASE_URL: db-url
  web:
    kind: application
    image: ghcr.io/acme/web@sha256:0000000000000000000000000000000000000000000000000000000000000000
    port: 3000
"#;
        let app = Application {
            id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            name: "shop".into(),
            manifest: manifest.into(),
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        };
        manifest::parse(manifest).unwrap();
        let view = view(app, false);
        let resources: Vec<(&str, &str, Vec<&str>)> = view
            .resources
            .iter()
            .map(|r| {
                (
                    r.name.as_str(),
                    r.kind,
                    r.used_by.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            resources,
            [
                ("cache", "sqlite", vec![]),
                ("config", "kv", vec![]),
                ("db", "postgres", vec!["api"]),
                ("files", "bucket", vec!["api"]),
                ("legacy", "mysql", vec![]),
            ]
        );
        let api = view.components.iter().find(|c| c.name == "api").unwrap();
        assert_eq!(api.bindings, ["db", "files"]);
        // The PostgreSQL instance is the resource, flagged on its component.
        let db = view.components.iter().find(|c| c.name == "db").unwrap();
        assert!(db.postgres && db.bindings.is_empty() && db.reaches.is_empty());
        // At run time every component gets the bindings (OPNGW_BINDINGS); an external database
        // only reaches the components that refer to it.
        let reach: Vec<(&str, &str, Vec<&str>)> = view
            .resources
            .iter()
            .map(|r| {
                (
                    r.name.as_str(),
                    r.reach,
                    r.reachable_by.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            reach,
            [
                ("cache", "environment", vec!["api", "web"]),
                ("config", "environment", vec!["api", "web"]),
                ("db", "environment", vec!["api", "web"]),
                ("files", "environment", vec!["api", "web"]),
                ("legacy", "variables", vec![]),
            ]
        );
        let web = view.components.iter().find(|c| c.name == "web").unwrap();
        assert_eq!(web.reaches, ["cache", "config", "db", "files"]);
    }
}
